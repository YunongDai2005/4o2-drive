use std::{
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Result, ensure};
use http_body_util::Full;
use hyper::{
    Request, Uri,
    body::Bytes,
    header::{ACCEPT, CONTENT_TYPE, HeaderValue},
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder, MaybeHttpsStream};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};
use serde_json::{Value, json};
use tokio::{sync::Mutex, time::Instant};
use tower::{Service, ServiceExt};
use url::Url;

use crate::{Error, RunRequest, frame::Frame, output::Output, state::Config};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Ollama,
    OpenaiCompat,
}

impl Kind {
    pub fn default_url(self) -> &'static str {
        match self {
            Self::Ollama => "http://127.0.0.1:11434",
            Self::OpenaiCompat => "http://127.0.0.1:8080",
        }
    }
}

type Socket = <HttpsConnector<HttpConnector> as Service<Uri>>::Response;
type ModelClient = Client<ModelConnector, Full<Bytes>>;
const CONNECT: Duration = Duration::from_secs(3);

enum Dialer {
    Plain(HttpConnector),
    Tls(HttpsConnector<HttpConnector>),
}

// The pool clones this handle for each checkout. Allocate a timed connection
// future only when it actually needs a new socket.
#[derive(Clone)]
struct ModelConnector(Arc<Dialer>);

impl Service<Uri> for ModelConnector {
    type Response = Socket;
    type Error = tower::BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Socket, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // Each dial awaits readiness on its own connector via oneshot.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let dialer = self.0.clone();
        Box::pin(async move {
            tokio::time::timeout(CONNECT, async {
                match dialer.as_ref() {
                    Dialer::Plain(http) => {
                        Ok(MaybeHttpsStream::Http(http.clone().oneshot(uri).await?))
                    }
                    Dialer::Tls(https) => https.clone().oneshot(uri).await,
                }
            })
            .await?
        })
    }
}

pub struct Backend {
    client: ModelClient,
    metadata_uri: Uri,
    chat_uri: Uri,
    pub kind: Kind,
    model: String,
    local_candidate: bool,
    trust_local_compat: bool,
    // One configured model per process. Never cache failed probes.
    show: Mutex<Option<(Instant, bool)>>,
}

fn cloud_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains(":cloud") || name.contains("-cloud")
}

fn remote_model(show: &Value) -> bool {
    ["remote_host", "remote_model"]
        .iter()
        .any(|field| match &show[field] {
            Value::Null => false,
            Value::String(value) => !value.is_empty(),
            _ => true,
        })
}

// Same HTTP/1 pool, WebPKI trust roots, TLS 1.2/1.3 and connection deadline.
// Hyper has no ambient proxy discovery, redirects, or request replay middleware.
fn model_client(https: bool) -> ModelClient {
    let mut http = HttpConnector::new();

    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(CONNECT));
    http.set_keepalive(Some(Duration::from_secs(15)));
    http.set_keepalive_interval(Some(Duration::from_secs(15)));
    http.set_keepalive_retries(Some(3));
    let connector = if https {
        let tls = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_only()
            .enable_http1()
            .wrap_connector(http);
        Dialer::Tls(tls)
    } else {
        http.enforce_http(true);
        Dialer::Plain(http)
    };
    Client::builder(TokioExecutor::new())
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .build(ModelConnector(Arc::new(connector)))
}

// Emit the two wire formats from borrowed fields. Neither the prompt nor a
// caller-supplied schema is cloned into a second JSON tree.
struct Chat<'a>(&'a Backend, &'a RunRequest);

impl Serialize for Chat<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Message<'a> {
            role: &'static str,
            content: &'a str,
        }
        #[derive(Serialize)]
        struct Options {
            temperature: f32,
            num_predict: u32,
        }
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Format<'a> {
            JsonObject,
            JsonSchema { json_schema: Schema<'a> },
        }
        #[derive(Serialize)]
        struct Schema<'a> {
            name: &'static str,
            schema: crate::output::WireSchema<'a>,
            strict: bool,
        }

        let Self(backend, req) = self;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("model", &backend.model)?;
        map.serialize_entry("stream", &false)?;
        map.serialize_entry(
            "messages",
            &[
                Message {
                    role: "system",
                    content: &req.system_prompt,
                },
                Message {
                    role: "user",
                    content: &req.input,
                },
            ],
        )?;
        let object = matches!(req.output, Output::JsonObject);
        let schema = req.output.schema();
        match backend.kind {
            Kind::Ollama => {
                map.serialize_entry(
                    "options",
                    &Options {
                        temperature: 0.0,
                        num_predict: req.max_tokens,
                    },
                )?;
                map.serialize_entry("truncate", &false)?;
                if let Some(schema) = schema {
                    map.serialize_entry("format", &schema)?;
                } else if object {
                    map.serialize_entry("format", "json")?;
                }
            }
            Kind::OpenaiCompat => {
                map.serialize_entry("temperature", &0.0)?;
                map.serialize_entry("max_tokens", &req.max_tokens)?;
                if let Some(schema) = schema {
                    let format = Format::JsonSchema {
                        json_schema: Schema {
                            name: "answer",
                            schema,
                            strict: true,
                        },
                    };
                    map.serialize_entry("response_format", &format)?;
                } else if object {
                    map.serialize_entry("response_format", &Format::JsonObject)?;
                }
            }
        }
        map.end()
    }
}

impl Backend {
    pub fn new(config: &Config) -> Result<Self> {
        let url = Url::parse(&config.upstream_url)?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "expected an HTTP(S) upstream base URL"
        );
        let host = url.host_str().unwrap().trim_matches(['[', ']']);
        let loopback =
            host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        ensure!(
            !config.trust_local_compat
                || (loopback && config.backend == Kind::OpenaiCompat && !cloud_name(&config.model)),
            "--trust-local-compat requires a loopback OpenAI-compatible service and a non-cloud model"
        );
        let mut base = url.as_str().trim_end_matches('/');
        if config.backend == Kind::OpenaiCompat {
            base = base.strip_suffix("/v1").unwrap_or(base);
        }
        let (metadata, chat) = match config.backend {
            Kind::Ollama => ("/api/show", "/api/chat"),
            Kind::OpenaiCompat => ("/v1/models", "/v1/chat/completions"),
        };
        Ok(Self {
            client: model_client(url.scheme() == "https"),
            metadata_uri: format!("{base}{metadata}").parse()?,
            chat_uri: format!("{base}{chat}").parse()?,
            kind: config.backend,
            model: config.model.clone(),
            local_candidate: loopback && !cloud_name(&config.model),
            trust_local_compat: config.trust_local_compat,
            show: Mutex::new(None),
        })
    }

    async fn request(&self, uri: &Uri, body: Option<Vec<u8>>) -> Result<Frame, Error> {
        const MAX: usize = 4 * 1024 * 1024;
        let request = match body {
            Some(body) => Request::post(uri)
                .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                .header(ACCEPT, HeaderValue::from_static("*/*"))
                .body(Full::new(Bytes::from(body))),
            None => Request::get(uri)
                .header(ACCEPT, HeaderValue::from_static("*/*"))
                .body(Full::default()),
        }
        .map_err(|_| Error::Backend)?;
        let response = self
            .client
            .request(request)
            .await
            .map_err(|_| Error::Backend)?;
        if !response.status().is_success() {
            return Err(Error::Backend);
        }
        Frame::http(response.into_body(), MAX, true)
            .await
            .map_err(|_| Error::Backend)
    }

    async fn metadata(&self, body: Option<Vec<u8>>) -> Result<Value, Error> {
        let frame = self.request(&self.metadata_uri, body).await?;
        crate::completion::object(frame.bytes())
    }

    async fn probe(&self) -> Result<bool, Error> {
        match self.kind {
            Kind::Ollama => {
                let mut cache = self.show.lock().await;
                if let Some((at, verified)) = *cache
                    && at.elapsed() < Duration::from_secs(15)
                {
                    return Ok(verified);
                }
                let body =
                    serde_json::to_vec(&json!({"model":self.model})).map_err(|_| Error::Backend)?;
                let info = self.metadata(Some(body)).await?;
                let verified = self.local_candidate && !remote_model(&info);
                *cache = Some((Instant::now(), verified));
                Ok(verified)
            }
            Kind::OpenaiCompat => {
                let models = self.metadata(None).await?;
                if !models["data"]
                    .as_array()
                    .is_some_and(|list| list.iter().any(|v| v["id"] == self.model))
                {
                    return Err(Error::Backend);
                }
                Ok(self.trust_local_compat)
            }
        }
    }

    pub async fn status(&self) -> Value {
        let result = tokio::time::timeout(Duration::from_secs(3), self.probe())
            .await
            .ok()
            .and_then(Result::ok);
        // A llama-server model ID may be a local filesystem path.
        let model = self.model.rsplit(['/', '\\']).next().unwrap_or_default();
        json!({"kind":self.kind, "ready":result.is_some(), "defaultModel":model,
            "localVerified":result.unwrap_or(false), "modalities":["text"]})
    }

    pub async fn run(&self, req: &mut RunRequest) -> Result<(Frame, bool), Error> {
        if req.require_local_only
            && (!self.local_candidate
                || (self.kind == Kind::OpenaiCompat && !self.trust_local_compat))
        {
            return Err(Error::CloudBlocked);
        }
        let local = match self.kind {
            _ if req.require_local_only => self.probe().await?,
            Kind::Ollama => self.probe().await.unwrap_or(false),
            Kind::OpenaiCompat => self.trust_local_compat,
        };
        if req.require_local_only && !local {
            return Err(Error::CloudBlocked);
        }

        let mut bytes = Vec::with_capacity(req.input.len() + req.system_prompt.len() + 256);
        serde_json::to_writer(&mut bytes, &Chat(self, req)).map_err(|_| Error::Backend)?;
        req.input = String::new();
        req.system_prompt = String::new();
        let frame = self.request(&self.chat_uri, Some(bytes)).await?;
        Ok((frame, local))
    }
}
