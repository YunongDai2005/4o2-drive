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
use state::{PairingBundle, Store};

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
    /// Start the HTTP and WebTransport listeners
    Serve,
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
    bundle: PairingBundle,
    backend: Backend,
    slots: Semaphore,
}

impl Drive {
    fn authenticate(&self, token: Option<&str>) -> Result<(), Error> {
        let expected = self.bundle.token.as_bytes();
        let actual = token.unwrap_or_default().as_bytes();
        if bool::from(expected.ct_eq(actual)) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    async fn status(&self) -> Value {
        json!({"ok":true,"protocol":PROTOCOL, "deviceId":self.bundle.device_id,
            "deviceName":self.bundle.device_name,"backend":self.backend.status().await,
            "certSha256Base64":self.bundle.cert_sha256_base64,"certExpiresAt":self.bundle.cert_expires_at})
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
            "deviceId":self.bundle.device_id, "backendKind":self.backend.kind, "localVerified":local,
            "outputText":answer.text,"outputLabel":answer.label,"outputJson":answer.json,
            "elapsedMs":start.elapsed().as_millis()}),
        )
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Cli::parse();
    let store = Store::open(args.state_dir)?;
    let mut state = store.load()?;
    // Pairing a running server can select another SAN, but cannot rotate
    // credentials or modify the allowlist behind the server's back.
    if !store.writable
        && let Some(ip) = args.lan_ip
    {
        state.advertise(ip)?;
    }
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
    if store.writable
        && let Some(ip) = args.lan_ip
    {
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
    ensure!(
        store.writable
            || (matches!(args.command, Command::Pair { .. } | Command::Doctor)
                && *config == previous),
        "stop serve before changing configuration"
    );
    config.validate()?;
    let backend = Backend::new(config)?;
    if store.writable {
        state.refresh(OffsetDateTime::now_utc())?;
    }
    if matches!(args.command, Command::Serve) {
        return server::serve(state, store, backend).await;
    }
    if store.writable {
        store.save(&state)?;
    }
    let bundle = state.bundle()?;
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
            let status = backend.status().await;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"deviceId":bundle.device_id,
                "protocol":PROTOCOL,"backend":status, "certExpiresAt":bundle.cert_expires_at,
                "httpLoopbackUrl":bundle.http_loopback_url,"httpsUrl":bundle.https_url,
                "webtransportUrl":bundle.webtransport_url}))?
            );
            ensure!(
                status["ready"] == true,
                "check your engine, upstream URL and model ID"
            );
        }
        Command::Serve => unreachable!(),
    }
    Ok(())
}
