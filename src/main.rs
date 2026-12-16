#![forbid(unsafe_code)]
mod backend;
mod cli;
mod completion;
mod frame;
mod output;
mod server;
mod state;

use anyhow::{Result, ensure};
use cli::{Cli, Command};
use hyper::{StatusCode, body::Bytes};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{borrow::Cow, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout},
};

use backend::{Backend, Kind};
use output::Output;
use state::{Config, State, Store};

const PROTOCOL: &str = "4o2-drive.v1";
const WT_PATH: &str = "/4o2-drive/v1";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Error {
    OriginDenied,
    Unauthorized,
    BadRequest,
    CloudBlocked,
    InvalidOutput,
    Backend,
    Timeout,
    NotFound,
}
impl Error {
    fn reply(self) -> (StatusCode, Value) {
        use StatusCode as S;
        let (status, code, message) = match self {
            Self::OriginDenied => (S::FORBIDDEN, "origin_denied", "Origin is not allowed"),
            Self::Unauthorized => (
                S::UNAUTHORIZED,
                "unauthorized",
                "Missing or invalid device token",
            ),
            Self::BadRequest => (
                S::BAD_REQUEST,
                "bad_request",
                "Invalid or oversized request",
            ),
            Self::CloudBlocked => (
                S::FORBIDDEN,
                "cloud_model_blocked",
                "Local execution cannot be verified",
            ),
            Self::InvalidOutput => (
                S::UNPROCESSABLE_ENTITY,
                "invalid_output",
                "Output did not meet the contract",
            ),
            Self::Backend => (
                S::BAD_GATEWAY,
                "backend_unavailable",
                "Model service unavailable",
            ),
            Self::Timeout => (S::GATEWAY_TIMEOUT, "timeout", "Time budget exceeded"),
            Self::NotFound => (S::NOT_FOUND, "not_found", "Unknown operation"),
        };
        (
            status,
            json!({"ok":false,"protocol":PROTOCOL,"error":{"code":code,"message":message}}),
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunRequest {
    request_id: String,
    task_id: String,
    revision: u64,
    system_prompt: String,
    input: String,
    max_tokens: u32,
    output: Output,
    budget_ms: i64,
    require_local_only: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Header<'a> {
    ok: bool,
    protocol: &'static str,
    request_id: &'a str,
    device_id: &'a str,
    backend_kind: Kind,
    local_verified: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Success<'a> {
    #[serde(flatten)]
    header: Header<'a>,
    output_text: &'a str,
    output_label: Option<&'a str>,
    output_json: Option<Value>,
    elapsed_ms: u128,
}

struct Drive {
    store: Arc<Store>,
    device_id: String,
    config: Config,
    backend: Backend,
    slots: Semaphore,
}

impl Drive {
    // Authenticate each request, even on an established connection. Never fall
    // back to the startup token if the private snapshot is missing or unreadable.
    async fn authenticate(&self, token: Option<&str>) -> Result<State, Error> {
        let token = token.ok_or(Error::Unauthorized)?;
        let store = self.store.clone();
        let state = tokio::task::spawn_blocking(move || store.load())
            .await
            .map_err(|_| Error::Unauthorized)?
            .map_err(|_| Error::Unauthorized)?;
        if state.device_id == self.device_id
            && bool::from(state.token.as_bytes().ct_eq(token.as_bytes()))
        {
            Ok(state)
        } else {
            Err(Error::Unauthorized)
        }
    }

    async fn status(&self, state: &State) -> Result<Bytes, Error> {
        let value = state
            .status(self.backend.status().await, OffsetDateTime::now_utc())
            .map_err(|_| Error::Backend)?;
        Ok(Bytes::from(value.to_string()))
    }

    async fn run(&self, mut req: RunRequest) -> Result<Bytes, Error> {
        let start = Instant::now();
        if req.request_id.is_empty()
            || req.task_id.is_empty()
            || req.revision == 0
            || req.max_tokens == 0
        {
            return Err(Error::BadRequest);
        }
        let budget = Duration::from_millis(req.budget_ms.clamp(250, 30000) as u64);
        // Keep admission, metadata checks and generation in this request's
        // future. Cancellation drops both the permit and upstream I/O.
        timeout(budget, async {
            let permit = self.slots.acquire().await.map_err(|_| Error::Backend)?;
            req.output.check()?;
            let (frame, local) = self.backend.run(&mut req).await?;
            let header = Header {
                ok: true,
                protocol: PROTOCOL,
                request_id: &req.request_id,
                device_id: &self.device_id,
                backend_kind: self.backend.kind,
                local_verified: local,
            };
            let (content, span) = frame.content(self.backend.kind)?;
            let decoded;
            let answer = match content {
                Cow::Owned(text) => {
                    // Do not retain the escaped envelope during validation
                    // and serialization of the already decoded answer.
                    drop(frame);
                    decoded = text;
                    req.output.validate(&decoded)?
                }
                Cow::Borrowed(text) => {
                    let answer = req.output.validate(text)?;
                    if matches!(req.output, Output::Text)
                        && let Some(range) = span
                    {
                        drop(permit);
                        return header.wrap_text(frame, range, start.elapsed().as_millis());
                    }
                    answer
                }
            };
            drop(permit);
            let elapsed_ms = start.elapsed().as_millis();
            let reply = Success {
                header,
                output_text: answer.text,
                output_label: answer.label,
                output_json: answer.json,
                elapsed_ms,
            };
            let mut bytes = Vec::with_capacity(reply.output_text.len() + 256);
            serde_json::to_writer(&mut bytes, &reply).map_err(|_| Error::Backend)?;
            Ok(Bytes::from(bytes))
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

// Only serve and doctor need an event loop. Keep parallelism for concurrent
// validation and TLS without starting one worker per core for a two-slot drive.
fn runtime(workers: usize) -> std::io::Result<tokio::runtime::Runtime> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cores.min(workers))
        .enable_all()
        .build()
}

fn main() -> Result<()> {
    let (args, command) = Cli::parse();
    let store = Store::open(args.state_dir)?;
    let update = store.lock_updates()?;
    let owner = store.try_own()?;
    let offline = owner.is_some();
    let exists = store.exists()?;
    let mut state = if exists {
        store.load()?
    } else {
        ensure!(
            offline && !matches!(command, Command::RotateToken),
            "no device state, run init first"
        );
        State::new()?
    };
    let config = &mut state.config;
    let previous = config.clone();
    if let Some(name) = args.device_name {
        config.device_name = name;
    }
    for origin in args.allow_origin {
        if !config.allowed_origins.contains(&origin) {
            config.allowed_origins.push(origin);
        }
    }
    if offline && let Some(ip) = args.lan_ip {
        config.lan_ip = Some(ip);
    }
    if let Some(model) = args.model {
        config.model = model;
    }
    if let Some(kind) = args.backend
        && config.backend != kind
    {
        config.backend = kind;
        config.upstream_url = kind.default_url().into();
    }
    if let Some(url) = args.upstream_url {
        config.upstream_url = url;
    }
    if let Some(addr) = args.http_bind {
        config.http_bind = addr;
    }
    if let Some(addr) = args.wt_bind {
        config.wt_bind = addr;
    }
    if args.no_https {
        config.https_bind = None;
        config.https_host = None;
        config.https_cert = None;
        config.https_key = None;
    }
    if let Some(addr) = args.https_bind {
        config.https_bind = Some(addr);
    }
    if let (Some(cert), Some(key)) = (args.https_cert, args.https_key) {
        config.https_cert = Some(std::path::absolute(cert)?);
        config.https_key = Some(std::path::absolute(key)?);
    }
    if let Some(host) = args.https_host {
        config.https_host = Some(host);
    }
    if let Some(n) = args.max_concurrency {
        config.max_concurrency = n;
    }
    if config.backend != previous.backend
        || config.model != previous.model
        || config.upstream_url != previous.upstream_url
    {
        config.trust_local_compat = false;
    }
    if let Some(trust) = args.trust_local_compat {
        config.trust_local_compat = trust;
    }
    if matches!(command, Command::RotateToken) {
        ensure!(
            *config == previous && args.lan_ip.is_none(),
            "rotate-token cannot change settings"
        );
        ensure!(
            offline || state.supports_live_revocation,
            "the running server cannot reload tokens. Stop it, run rotate-token and restart with the new binary"
        );
        state.rotate_token()?;
        store.save(&state)?;
        println!("All previous tokens revoked. Run 4o2-drive pair and re-pair each trusted app.");
        return Ok(());
    }
    ensure!(
        offline
            || (matches!(command, Command::Pair { .. } | Command::Doctor) && *config == previous),
        "stop serve before changing configuration"
    );
    config.validate()?;
    let backend = Backend::new(config)?;
    let refresh =
        offline && (!exists || *config != previous || !matches!(command, Command::Doctor));
    drop(previous);
    if refresh {
        state.refresh(OffsetDateTime::now_utc())?;
    }
    if let Command::Serve { cert_check_seconds } = command {
        return runtime(state.config.max_concurrency.max(2))?.block_on(server::serve(
            state,
            store,
            update,
            backend,
            Duration::from_secs(cert_check_seconds),
        ));
    }
    // An address override during serve applies only to the exported bundle.
    let bundle = match args.lan_ip {
        Some(ip) if !offline => state.bundle_for(ip)?,
        _ => state.bundle()?,
    };
    let acknowledge = matches!(command, Command::Pair { .. }) && state.needs_pairing;
    if acknowledge {
        state.needs_pairing = false;
    }
    if refresh || acknowledge {
        store.save(&state)?;
    }
    drop(update);
    drop(owner);
    match command {
        Command::Init => println!(
            "Initialized {}. Use 4o2-drive pair to pair an app.",
            bundle.device_id
        ),
        Command::Pair { json: true } => println!("{}", serde_json::to_string(&bundle)?),
        Command::Pair { json: false } => {
            let code = bundle.code()?;
            ensure!(
                state::parse_pairing_code(&code)? == bundle,
                "invalid pairing bundle"
            );
            println!(
                "Keep both values private. Start 4o2-drive serve and paste this code into a trusted 4O2 app.\n{code}\n\nPairingBundle\n{}",
                serde_json::to_string_pretty(&bundle)?
            );
        }
        Command::Doctor => {
            let mut status = state.status(
                runtime(1)?.block_on(backend.status()),
                OffsetDateTime::now_utc(),
            )?;
            status["httpLoopbackUrl"] = json!(bundle.http_loopback_url);
            status["httpsUrl"] = json!(bundle.https_url);
            status["webtransportUrl"] = json!(bundle.webtransport_url);
            println!("{}", serde_json::to_string_pretty(&status)?);
            ensure!(
                status["backend"]["ready"] == true,
                "check your engine, upstream URL and model ID"
            );
        }
        Command::Serve { .. } | Command::RotateToken => unreachable!(),
    }
    Ok(())
}

impl Header<'_> {
    fn wrap_text(
        &self,
        frame: frame::Frame,
        range: frame::Quoted,
        elapsed_ms: u128,
    ) -> Result<Bytes, Error> {
        let mut envelope = Vec::with_capacity(256);
        serde_json::to_writer(&mut envelope, self).map_err(|_| Error::Backend)?;
        if envelope.pop() != Some(b'}') {
            return Err(Error::Backend);
        }
        envelope.extend_from_slice(br#","outputText":"#);
        let split = envelope.len();
        envelope.extend_from_slice(br#","outputLabel":null,"outputJson":null,"elapsedMs":"#);
        serde_json::to_writer(&mut envelope, &elapsed_ms).map_err(|_| Error::Backend)?;
        envelope.push(b'}');
        let (head, tail) = envelope.split_at(split);
        Ok(frame.wrap(range, head, tail))
    }
}
