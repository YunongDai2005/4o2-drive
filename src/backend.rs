use anyhow::{Result, ensure};
use http_body_util::{BodyExt, Full, Limited, combinators::UnsyncBoxBody};
use hyper::{Request, Uri, body::Bytes, header::CONTENT_TYPE};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::{Value, json};
use std::{net::IpAddr, time::Duration};
use url::Url;

use crate::{Error, state::Config};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = UnsyncBoxBody<Bytes, std::io::Error>;
pub fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|e| match e {})
        .boxed_unsync()
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Ollama,
    OpenaiCompat,
    Raw,
}

impl Kind {
    pub fn default_url(self) -> &'static str {
        match self {
            Self::Ollama => "http://127.0.0.1:11434",
            Self::OpenaiCompat => "http://127.0.0.1:8080",
            Self::Raw => "http://127.0.0.1:8080/bytes",
        }
    }
}

// Skip model cards, templates and parameter arrays when reading metadata.
#[derive(Deserialize)]
struct Probe {
    error: Option<IgnoredAny>,
    details: Option<IgnoredAny>,
    remote_host: Option<String>,
    remote_model: Option<String>,
    data: Option<Vec<Model>>,
}
#[derive(Deserialize)]
struct Model {
    id: String,
}

pub struct Backend {
    client: Client<HttpConnector, Body>,
    kind: Kind,
    endpoint: Uri,
    metadata: Uri,
    model: String,
    trusted: bool,
}

fn local_name(model: &str) -> bool {
    let name = model.to_ascii_lowercase();
    !name.contains(":cloud") && !name.contains("-cloud")
}

impl Backend {
    pub fn new(config: &Config) -> Result<Self> {
        let mut url = Url::parse(&config.upstream_url)?;
        if url.host_str() == Some("localhost") {
            url.set_host(Some("127.0.0.1"))?;
        }
        let ip: IpAddr = url
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
            .parse()?;
        ensure!(
            ip.is_loopback()
                && url.scheme() == "http"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "expected a loopback HTTP engine URL"
        );
        ensure!(
            !config.trust_local_compat
                || (config.backend == Kind::OpenaiCompat && local_name(&config.model)),
            "trust requires a local compatible model"
        );
        let base = url.as_str().trim_end_matches('/');
        let (metadata, endpoint) = match config.backend {
            Kind::Raw => (url.as_str().to_owned(), url.as_str().to_owned()),
            Kind::Ollama => (format!("{base}/api/show"), format!("{base}/api/chat")),
            Kind::OpenaiCompat => {
                // These are engine endpoints. They are never served by Drive.
                let base = base.strip_suffix("/v1").unwrap_or(base);
                (
                    format!("{base}/v1/models"),
                    format!("{base}/v1/chat/completions"),
                )
            }
        };
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(3)));
        connector.set_nodelay(true);
        let client = Client::builder(TokioExecutor::new())
            .retry_canceled_requests(false)
            .build(connector);
        Ok(Self {
            client,
            kind: config.backend,
            endpoint: endpoint.parse()?,
            metadata: metadata.parse()?,
            model: config.model.clone(),
            trusted: config.trust_local_compat,
        })
    }

    async fn probe(&self) -> Result<bool, Error> {
        let request = match self.kind {
            Kind::Raw => {
                // A raw service has no shared discovery protocol. Test only the
                // configured local socket, without submitting a sample job.
                let host = self.endpoint.host().ok_or(Error::Backend)?;
                let ip: IpAddr = host
                    .trim_matches(['[', ']'])
                    .parse()
                    .map_err(|_| Error::Backend)?;
                tokio::net::TcpStream::connect((ip, self.endpoint.port_u16().unwrap_or(80)))
                    .await
                    .map_err(|_| Error::Backend)?;
                return Ok(true);
            }
            Kind::Ollama => Request::post(&self.metadata)
                .header(CONTENT_TYPE, "application/json")
                .body(full(json!({"model":self.model}).to_string())),
            Kind::OpenaiCompat => Request::get(&self.metadata).body(full(Bytes::new())),
        }
        .map_err(|_| Error::Backend)?;
        let r = self
            .client
            .request(request)
            .await
            .map_err(|_| Error::Backend)?;
        if !r.status().is_success() {
            return Err(Error::Backend);
        }
        let data = Limited::new(r.into_body(), 1024 * 1024)
            .collect()
            .await
            .map_err(|_| Error::Backend)?
            .to_bytes();
        if !data.trim_ascii_start().starts_with(b"{") {
            return Err(Error::Backend);
        }
        let info: Probe = serde_json::from_slice(&data).map_err(|_| Error::Backend)?;
        if info.error.is_some() {
            return Err(Error::Backend);
        }
        if self.kind == Kind::Ollama {
            return Ok(info.details.is_some()
                && local_name(&self.model)
                && info.remote_host.is_none_or(|s| s.is_empty())
                && info.remote_model.is_none_or(|s| s.is_empty()));
        }
        if !info
            .data
            .is_some_and(|list| list.iter().any(|m| m.id == self.model))
        {
            return Err(Error::Backend);
        }
        Ok(self.trusted)
    }

    pub fn capability(&self) -> &'static str {
        if self.kind == Kind::Raw {
            "bytes"
        } else {
            "text"
        }
    }

    pub async fn status(&self) -> Value {
        let check = tokio::time::timeout(Duration::from_secs(3), self.probe())
            .await
            .ok()
            .and_then(Result::ok);
        json!({"kind":self.kind,"ready":check==Some(true),"capability":self.capability(),
            "localVerified":self.kind==Kind::Ollama && check==Some(true),"probe":true})
    }

    // Only text needs an adapter. Raw calls never enter a JSON parser.
    async fn text(&self, body: Body) -> Result<Body, Error> {
        let data = Limited::new(body, 65536)
            .collect()
            .await
            .map_err(|_| Error::BadRequest)?
            .to_bytes();
        let (task, input): (String, String) =
            serde_json::from_slice(&data).map_err(|_| Error::BadRequest)?;
        if task.trim().is_empty() || input.trim().is_empty() {
            return Err(Error::BadRequest);
        }
        let mut request = json!({"model":self.model,"stream":true,"messages":[
            {"role":"system","content":task},{"role":"user","content":input}]});
        if self.kind == Kind::Ollama {
            request["options"] = json!({"num_predict":512});
            request["truncate"] = json!(false);
        } else {
            request["max_tokens"] = json!(512);
            request["store"] = json!(false);
        }
        Ok(full(request.to_string()))
    }

    pub async fn open(&self, raw: bool, body: Body) -> Result<(u8, Body), Error> {
        if (self.kind == Kind::Raw) != raw {
            return Err(Error::NotFound);
        }
        let (body, mime, tag, limit) = if raw {
            (
                Limited::new(body, 512 << 20)
                    .map_err(std::io::Error::other)
                    .boxed_unsync(),
                "application/octet-stream",
                0,
                512 << 20,
            )
        } else {
            let body = self.text(body).await?;
            if !self.probe().await? {
                return Err(Error::CloudBlocked);
            }
            (
                body,
                "application/json",
                if self.kind == Kind::Ollama { 2 } else { 1 },
                1 << 20,
            )
        };
        let request = Request::post(&self.endpoint)
            .header(CONTENT_TYPE, mime)
            .body(body)
            .map_err(|_| Error::Backend)?;
        let response = self
            .client
            .request(request)
            .await
            .map_err(|_| Error::Backend)?;
        if !response.status().is_success() {
            return Err(Error::Backend);
        }
        Ok((
            tag,
            Limited::new(response.into_body(), limit)
                .map_err(std::io::Error::other)
                .boxed_unsync(),
        ))
    }
}
