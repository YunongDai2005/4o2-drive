mod backend;
mod output;
mod server;
mod state;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use hyper::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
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

#[derive(Parser)]
#[command(name = "4o2-drive", version, about = "Local and LAN compute for 4O2")]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Private state directory (default ~/.config/4o2-drive)
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    /// Device label, safe to display to paired apps
    #[arg(long, global = true)]
    device_name: Option<String>,
    /// Add a serialized origin (repeat to add more)
    #[arg(long, global = true)]
    allow_origin: Vec<String>,
    /// Override the advertised IPv4 address for wildcard listeners
    #[arg(long, global = true)]
    lan_ip: Option<Ipv4Addr>,
    #[arg(long, global = true)]
    model: Option<String>,
    #[arg(long, value_enum, global = true)]
    backend: Option<Kind>,
    #[arg(long, global = true)]
    upstream_url: Option<String>,
    /// Loopback HTTP address (initially 127.0.0.1:14402)
    #[arg(long, global = true)]
    http_bind: Option<SocketAddr>,
    /// QUIC address (initially 0.0.0.0:14403)
    #[arg(long, global = true)]
    wt_bind: Option<SocketAddr>,
    /// Enable a TLS REST listener on this address
    #[arg(long, global = true)]
    https_bind: Option<SocketAddr>,
    /// Server certificate chain PEM for HTTPS only (defaults to the device leaf)
    #[arg(long, global = true, requires = "https_key")]
    https_cert: Option<PathBuf>,
    /// Private key PEM for HTTPS only
    #[arg(long, global = true, requires = "https_cert")]
    https_key: Option<PathBuf>,
    /// DNS name advertised for a custom HTTPS certificate
    #[arg(long, global = true)]
    https_host: Option<String>,
    /// Disable a previously configured TLS REST listener
    #[arg(long, global = true, conflicts_with = "https_bind")]
    no_https: bool,
    /// Attest that the selected loopback OpenAI-compatible service runs this model locally
    #[arg(long, global=true, num_args=0..=1, require_equals=true, default_missing_value="true")]
    trust_local_compat: Option<bool>,
    /// Maximum simultaneous model calls (initially 2)
    #[arg(long, global = true)]
    max_concurrency: Option<usize>,
}

#[derive(Subcommand)]
enum Command {
    /// Create or update private device state
    Init,
    /// Print a secret pairing bundle and compact code
    Pair {
        /// Print only the minified PairingBundle
        #[arg(long)]
        json: bool,
    },
    /// Check the configured backend without sending prompts
    Doctor,
    /// Revoke all existing pairings, including while serving
    RotateToken,
    /// Start the HTTP and WebTransport listeners
    Serve {
        /// Seconds between certificate checks (1–3600)
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=3600))]
        cert_check_seconds: u64,
    },
}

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

struct Drive {
    store: Store,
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

    async fn status(&self, state: &State) -> Result<Value, Error> {
        state
            .status(self.backend.status().await, OffsetDateTime::now_utc())
            .map_err(|_| Error::Backend)
    }

    async fn run(&self, mut req: RunRequest) -> Result<Value, Error> {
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
        // future. Cancellation drops both the permit and any reqwest I/O.
        let (answer, local) = timeout(budget, async {
            let _permit = self.slots.acquire().await.map_err(|_| Error::Backend)?;
            req.output.check()?;
            self.backend.run(&req).await
        })
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(
            json!({"ok":true,"protocol":PROTOCOL,"requestId":req.request_id,
            "deviceId":self.device_id, "backendKind":self.backend.kind, "localVerified":local,
            "outputText":answer.text,"outputLabel":answer.label,"outputJson":answer.json,
            "elapsedMs":start.elapsed().as_millis()}),
        )
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::parse();
    let store = Store::open(args.state_dir)?;
    let update = store.lock_updates()?;
    let owner = store.try_own()?;
    let offline = owner.is_some();
    let exists = store.exists()?;
    let mut state = if exists {
        store.load()?
    } else {
        ensure!(
            offline && !matches!(args.command, Command::RotateToken),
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
    if matches!(args.command, Command::RotateToken) {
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
            || (matches!(args.command, Command::Pair { .. } | Command::Doctor)
                && *config == previous),
        "stop serve before changing configuration"
    );
    config.validate()?;
    let backend = Backend::new(config)?;
    let refresh =
        offline && (!exists || *config != previous || !matches!(args.command, Command::Doctor));
    if refresh {
        state.refresh(OffsetDateTime::now_utc())?;
    }
    if let Command::Serve { cert_check_seconds } = args.command {
        return server::serve(
            state,
            store,
            update,
            backend,
            Duration::from_secs(cert_check_seconds),
        )
        .await;
    }
    // An address override during serve applies only to the exported bundle.
    let bundle = match args.lan_ip {
        Some(ip) if !offline => state.bundle_for(ip)?,
        _ => state.bundle()?,
    };
    let acknowledge = matches!(args.command, Command::Pair { .. }) && state.needs_pairing;
    if acknowledge {
        state.needs_pairing = false;
    }
    if refresh || acknowledge {
        store.save(&state)?;
    }
    drop(update);
    drop(owner);
    match args.command {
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
            let mut status = state.status(backend.status().await, OffsetDateTime::now_utc())?;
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
