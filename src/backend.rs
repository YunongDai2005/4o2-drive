use std::{net::IpAddr, time::Duration};

use anyhow::{Result, ensure};
use clap::ValueEnum;
use reqwest::{Client, RequestBuilder, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{sync::Mutex, time::Instant};

use crate::{
    Error, RunRequest,
    output::{Answer, Output},
    state::Config,
};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ValueEnum)]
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

pub struct Backend {
    client: Client,
    base: String,
    pub kind: Kind,
    model: String,
    loopback: bool,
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

async fn read_json(request: RequestBuilder) -> Result<Value, Error> {
    let mut response = request.send().await.map_err(|_| Error::Backend)?;
    if !response.status().is_success() {
        return Err(Error::Backend);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Backend)? {
        if bytes.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(Error::Backend);
        }
        bytes.extend_from_slice(&chunk);
    }
    let json: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Backend)?;
    if !json.is_object() || !json["error"].is_null() {
        return Err(Error::Backend);
    }
    Ok(json)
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
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .build()?;
        Ok(Self {
            client,
            base: base.into(),
            kind: config.backend,
            model: config.model.clone(),
            loopback,
            trust_local_compat: config.trust_local_compat,
            show: Mutex::new(None),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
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
                let info = read_json(
                    self.client
                        .post(self.url("/api/show"))
                        .json(&json!({"model":self.model})),
                )
                .await?;
                let verified = self.loopback && !cloud_name(&self.model) && !remote_model(&info);
                *cache = Some((Instant::now(), verified));
                Ok(verified)
            }
            Kind::OpenaiCompat => {
                let models = read_json(self.client.get(self.url("/v1/models"))).await?;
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

    pub async fn run(&self, req: &RunRequest) -> Result<(Answer, bool), Error> {
        if req.require_local_only
            && (cloud_name(&self.model)
                || !self.loopback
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

        let mut body = json!({"model": self.model, "stream":false,
            "messages":[{"role":"system","content":req.system_prompt},{"role":"user","content":req.input}]});
        let object = matches!(req.output, Output::JsonObject);
        let path = match self.kind {
            Kind::Ollama => {
                body["options"] = json!({"temperature":0.0, "num_predict":req.max_tokens});
                body["truncate"] = json!(false);
                if let Some(schema) = req.output.schema() {
                    body["format"] = schema;
                } else if object {
                    body["format"] = json!("json");
                }
                "/api/chat"
            }
            Kind::OpenaiCompat => {
                body["temperature"] = json!(0.0);
                body["max_tokens"] = json!(req.max_tokens);
                if let Some(schema) = req.output.schema() {
                    body["response_format"] = json!({"type":"json_schema",
                        "json_schema":{"name":"answer","schema":schema,"strict":true}});
                } else if object {
                    body["response_format"] = json!({"type":"json_object"});
                }
                "/v1/chat/completions"
            }
        };
        let response = read_json(self.client.post(self.url(path)).json(&body)).await?;
        let (message, reason) = match self.kind {
            Kind::Ollama => {
                if response["done"] == false {
                    return Err(Error::InvalidOutput);
                }
                (&response["message"], &response["done_reason"])
            }
            Kind::OpenaiCompat => {
                let choice = &response["choices"][0];
                (&choice["message"], &choice["finish_reason"])
            }
        };
        if (!reason.is_null()
            && !matches!(reason.as_str(), Some("stop" | "end_turn" | "stop_sequence")))
            || !message["refusal"].is_null()
            || message["tool_calls"]
                .as_array()
                .is_some_and(|calls| !calls.is_empty())
        {
            return Err(Error::InvalidOutput);
        }
        let content = message["content"].as_str().ok_or(Error::InvalidOutput)?;
        Ok((req.output.validate(content)?, local))
    }
}
