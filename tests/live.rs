//! Run the actual CLI on OS-assigned loopback ports, including QUIC and TLS.
use std::{
    convert::Infallible,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use reqwest::{Client, Method, RequestBuilder};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::timeout,
};
use wtransport::{ClientConfig, Connection, Endpoint, endpoint::ConnectOptions, tls::Sha256Digest};

const BIN: &str = env!("CARGO_BIN_EXE_4o2-drive");
const WAIT: Duration = Duration::from_secs(5);
const ORIGIN: &str = "https://game.example";

#[derive(Default)]
struct Mock {
    requests: Mutex<Vec<(String, Value)>>,
    early: std::sync::atomic::AtomicBool,
    started: Notify,
    cancelled: Notify,
}

struct InFlight(Arc<Mock>);
impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.cancelled.notify_one();
    }
}

impl Mock {
    async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mock = self.clone();
            tokio::spawn(async move {
                let handler = service_fn(move |req| mock.clone().respond(req));
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), handler)
                    .await;
            });
        }
    }

    async fn respond(
        self: Arc<Self>,
        req: Request<Incoming>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let path = req.uri().path().to_owned();
        assert!(!req.headers().contains_key("authorization"));
        if self.early.load(std::sync::atomic::Ordering::Relaxed) {
            req.into_body().frame().await.unwrap().unwrap();
            self.started.notify_one();
            return Ok(Response::new(Full::new(Bytes::from_static(b"first"))));
        }
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        if path == "/" {
            return Ok(Response::new(Full::new(bytes)));
        }
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        self.requests
            .lock()
            .unwrap()
            .push((path.clone(), body.clone()));
        let reply = match path.as_str() {
            "/api/show" => match body["model"].as_str().unwrap() {
                "alias-host" => json!({"details":{},"remote_host":"https://cloud.example"}),
                "alias-model" => json!({"details":{},"remote_model":"cloud-model"}),
                "empty" => json!({}),
                "remapped" if self.count("/api/show") > 1 => {
                    json!({"details":{},"remote_model":"other"})
                }
                "missing" => json!({"error":"private file path"}),
                _ => {
                    json!({"details":{"format":"gguf"}, "remote_host":"","modelfile":"/private/secret"})
                }
            },
            "/v1/models" => json!({"data":[{"id":"demo"},{"id":"hidden-model"}]}),
            "/api/chat" | "/v1/chat/completions" => {
                let input = body["messages"][1]["content"].as_str().unwrap();
                if input == "hang" {
                    let _pending = InFlight(self.clone());
                    self.started.notify_one();
                    std::future::pending::<()>().await;
                }
                if path == "/api/chat" {
                    json!({"done":true,"message":{"content":input}})
                } else {
                    let event = json!({"choices":[{"delta":{"content":input}}]});
                    return Ok(Response::new(Full::new(Bytes::from(format!(
                        "data: {event}\\n\\ndata: [DONE]\\n\\n"
                    )))));
                }
            }
            _ => panic!("unexpected request {path}"),
        };
        Ok(Response::new(Full::new(Bytes::from(reply.to_string()))))
    }

    fn count(&self, path: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == path)
            .count()
    }
    fn last(&self) -> (String, Value) {
        self.requests.lock().unwrap().last().unwrap().clone()
    }
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Fixture {
    _process: Process,
    dir: TempDir,
    bundle: Value,
    mock: Arc<Mock>,
    client: Client,
}

fn cli(dir: &TempDir, args: &[&str]) -> Vec<u8> {
    let output = Command::new(BIN)
        .args(args)
        .arg("--state-dir")
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

impl Fixture {
    async fn start(model: &str, extra: &[&str]) -> Self {
        Self::start_with_cert(model, extra, false).await
    }

    async fn start_with_cert(model: &str, extra: &[&str], expiring: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = Arc::new(Mock::default());
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(mock.clone().serve(listener));
        cli(
            &dir,
            &[
                "init",
                "--lan-ip",
                "127.0.0.1",
                "--device-name",
                "Desk",
                "--allow-origin",
                ORIGIN,
            ],
        );
        if expiring {
            // Cross the real renewal boundary a few seconds after startup.
            let path = dir.path().join("state.json");
            let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let mut params = rcgen::CertificateParams::new(vec![
                "localhost".into(),
                "127.0.0.1".into(),
                "::1".into(),
            ])
            .unwrap();
            let now = time::OffsetDateTime::now_utc();
            params.not_before = now - time::Duration::days(11);
            params.not_after = now + time::Duration::hours(48) + time::Duration::seconds(3);
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            state["cert"] = json!(STANDARD.encode(params.self_signed(&key).unwrap().der()));
            state["key"] = json!(STANDARD.encode(key.serialize_der()));
            std::fs::write(path, state.to_string()).unwrap();
        }
        let mut process = Process(
            Command::new(BIN)
                .args(["serve", "--state-dir"])
                .arg(dir.path())
                .args([
                    "--http-bind",
                    "127.0.0.1:0",
                    "--wt-bind",
                    "127.0.0.1:0",
                    "--model",
                    model,
                    "--upstream-url",
                    &base,
                ])
                .args(extra)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut started = String::new();
        BufReader::new(process.0.stdout.take().unwrap())
            .read_line(&mut started)
            .unwrap();
        assert!(started.starts_with("Listening on "));
        let bundle: Value = serde_json::from_slice(&cli(&dir, &["pair", "--json"])).unwrap();
        let client = Self::pinned_client(&dir);
        Self {
            _process: process,
            dir,
            bundle,
            mock,
            client,
        }
    }
    fn pinned_client(dir: &TempDir) -> Client {
        let persisted: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("state.json")).unwrap()).unwrap();
        let der = STANDARD
            .decode(persisted["cert"].as_str().unwrap())
            .unwrap();
        Client::builder()
            .no_proxy()
            .timeout(WAIT)
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_der(&der).unwrap())
            .build()
            .unwrap()
    }
    fn token(&self) -> &str {
        self.bundle["token"].as_str().unwrap()
    }
    fn http(&self, path: &str) -> String {
        format!("{}{path}", self.bundle["httpLoopbackUrl"].as_str().unwrap())
    }
    fn post(&self) -> RequestBuilder {
        self.client
            .post(self.http("/v2/invoke/text"))
            .bearer_auth(self.token())
    }
    fn status(&self) -> RequestBuilder {
        self.client
            .get(self.http("/v2/status"))
            .bearer_auth(self.token())
    }
    async fn connect(
        &self,
        origin: &str,
        wrong_pin: bool,
    ) -> Result<Connection, wtransport::error::ConnectingError> {
        let mut pin: [u8; 32] = STANDARD
            .decode(self.bundle["certSha256Base64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        if wrong_pin {
            pin[0] ^= 1;
        }
        let config = ClientConfig::builder()
            .with_bind_address("127.0.0.1:0".parse().unwrap())
            .with_server_certificate_hashes([Sha256Digest::new(pin)])
            .build();
        let client = Endpoint::client(config).unwrap();
        let url = self.bundle["webtransportUrl"].as_str().unwrap();
        timeout(
            WAIT,
            client.connect(
                ConnectOptions::builder(url)
                    .add_header("origin", origin)
                    .build(),
            ),
        )
        .await
        .unwrap()
    }
}

fn run(input: &str) -> Value {
    json!(["Classify", input])
}
async fn response(request: RequestBuilder, status: u16) -> Value {
    let response = request.send().await.unwrap();
    assert_eq!(response.status().as_u16(), status);
    let value: Value = response.json().await.unwrap();
    assert_eq!(value["ok"], status == 200);
    assert_eq!(value["protocol"], "4o2-drive.v2");
    value
}

#[tokio::test]
async fn pairing_and_http_security() {
    let f = Fixture::start("demo", &[]).await;
    let pairing = String::from_utf8(cli(&f.dir, &["pair"])).unwrap();
    let code = pairing
        .lines()
        .find_map(|line| line.strip_prefix("4o2drive2_"))
        .unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(code).unwrap();
    assert!(bytes == cli(&f.dir, &["pair", "--json"]).trim_ascii());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["state.json", "state.lock", "update.lock"] {
            assert_eq!(
                f.dir
                    .path()
                    .join(name)
                    .metadata()
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
    let url = f.http("/v2/invoke/text");
    let preflight = f
        .client
        .request(Method::OPTIONS, &url)
        .header("origin", ORIGIN)
        .header("access-control-request-private-network", "true")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 204);
    for (key, expected) in [
        ("access-control-allow-origin", ORIGIN),
        ("access-control-allow-methods", "GET, POST, OPTIONS"),
        (
            "access-control-allow-headers",
            "Authorization, Content-Type, Idempotency-Key",
        ),
        ("access-control-allow-private-network", "true"),
        ("access-control-max-age", "600"),
        ("vary", "Origin"),
    ] {
        assert_eq!(preflight.headers()[key], expected);
    }
    for req in [
        f.client.request(Method::OPTIONS, &url),
        f.client.post(&url),
        f.status(),
    ] {
        let obj = response(req.header("origin", "https://4o2.org.evil"), 403).await;
        assert_eq!(obj["error"]["code"], "origin_denied");
    }
    for req in [
        f.client.get(f.http("/v2/status")),
        f.client.post(&url).bearer_auth("bad"),
    ] {
        assert_eq!(response(req, 401).await["error"]["code"], "unauthorized");
    }
    for body in [vec![b' '; 65537], b"{".to_vec()] {
        assert_eq!(
            response(f.post().body(body), 400).await["error"]["code"],
            "bad_request"
        );
    }
    assert_eq!(f.mock.count("/api/chat"), 0);
    let response = f
        .status()
        .header("origin", "http://localhost:4190")
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.headers()["access-control-allow-origin"],
        "http://localhost:4190"
    );
    let status: Value = response.json().await.unwrap();
    assert!((12 * 86400..=13 * 86400).contains(&status["certRemainingSeconds"].as_i64().unwrap()));
    assert_eq!(
        status,
        json!({"ok":true,"protocol":"4o2-drive.v2","deviceId":f.bundle["deviceId"],
        "certRemainingSeconds":status["certRemainingSeconds"],"certRenewalRequired":false,
        "deviceName":"Desk","certSha256Base64":f.bundle["certSha256Base64"],"certExpiresAt":f.bundle["certExpiresAt"],
        "backend":{"kind":"ollama","ready":true,"localVerified":true,"capability":"text","probe":true}})
    );
}

#[tokio::test]
async fn https_and_text_adapters() {
    let f = Fixture::start("demo", &["--https-bind", "127.0.0.1:0"]).await;
    let url = format!("{}/v2/invoke/text", f.bundle["httpsUrl"].as_str().unwrap());
    let input = "a line\\n舟";
    let reply = f
        .client
        .post(url)
        .bearer_auth(f.token())
        .json(&run(input))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.headers()["content-type"], "application/x-ndjson");
    let value: Value = reply.json().await.unwrap();
    assert_eq!(value["message"]["content"], input);
    let (path, body) = f.mock.last();
    assert_eq!(path, "/api/chat");
    assert_eq!(body["stream"], true);
    assert_eq!(body["options"]["num_predict"], 512);
    assert_eq!(
        body["messages"],
        json!([{"role":"system","content":"Classify"},{"role":"user","content":input}])
    );
    let f = Fixture::start(
        "demo",
        &["--backend", "openai-compat", "--trust-local-compat"],
    )
    .await;
    let reply = f.post().json(&run(input)).send().await.unwrap();
    assert_eq!(reply.headers()["content-type"], "text/event-stream");
    assert!(reply.text().await.unwrap().contains("[DONE]"));
    assert_eq!(f.mock.last().1["store"], false);
}

#[tokio::test]
async fn model_remap_invalidates_locality_before_the_second_prompt() {
    let f = Fixture::start("remapped", &[]).await;
    let first = f.post().json(&run("one")).send().await.unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(
        first.json::<Value>().await.unwrap()["message"]["content"],
        "one"
    );
    response(f.post().json(&run("two")), 403).await;
    assert_eq!(f.mock.count("/api/show"), 2);
    assert_eq!(f.mock.count("/api/chat"), 1);
}

#[tokio::test]
async fn requires_local_engine_before_forwarding_text() {
    for model in [
        "m:cloud",
        "m:1b-cloud",
        "alias-host",
        "alias-model",
        "empty",
        "missing",
    ] {
        let f = Fixture::start(model, &[]).await;
        let status = if model == "missing" { 502 } else { 403 };
        response(f.post().json(&run("hi")), status).await;
        assert_eq!(f.mock.count("/api/chat"), 0);
    }
    for (model, extra, code) in [
        ("demo", vec!["--backend", "openai-compat"], 403),
        (
            "unknown",
            vec!["--backend", "openai-compat", "--trust-local-compat"],
            502,
        ),
    ] {
        let f = Fixture::start(model, &extra).await;
        response(f.post().json(&run("hi")), code).await;
        assert_eq!(f.mock.count("/v1/chat/completions"), 0);
    }
}

async fn write_stream(connection: &Connection, bytes: &[u8]) -> wtransport::RecvStream {
    let (mut send, recv) = connection.open_bi().await.unwrap().await.unwrap();
    send.write_all(bytes).await.unwrap();
    send.finish().await.unwrap();
    recv
}

fn frame(tag: u8, token: &str, data: &[u8]) -> Vec<u8> {
    [&[tag][..], token.as_bytes(), data].concat()
}
async fn exchange(connection: &Connection, message: &[u8]) -> Vec<u8> {
    timeout(WAIT, async {
        let mut recv = write_stream(connection, message).await;
        let mut bytes = Vec::new();
        let mut buf = [0; 4096];
        while let Some(n) = recv.read(&mut buf).await.unwrap() {
            bytes.extend_from_slice(&buf[..n]);
        }
        bytes
    })
    .await
    .unwrap()
}
async fn wt_status(session: &Connection, token: &str) -> Value {
    let bytes = exchange(session, &frame(0, token, &[])).await;
    assert_eq!(bytes[2], 3);
    let mut obj: Value = serde_json::from_slice(&bytes[3..]).unwrap();
    obj["status"] = json!(u16::from_be_bytes([bytes[0], bytes[1]]));
    obj
}

#[tokio::test]
async fn webtransport_pin_origin_status_and_split_header() {
    let f = Fixture::start("demo", &[]).await;
    assert!(f.connect(ORIGIN, true).await.is_err());
    assert!(f.connect("https://denied.example", false).await.is_err());
    let connection = f.connect(ORIGIN, false).await.unwrap();
    assert_eq!(
        wt_status(&connection, f.token()).await["deviceId"],
        f.bundle["deviceId"]
    );
    let msg = frame(1, f.token(), run("sample").to_string().as_bytes());
    let (mut tx, mut rx) = connection.open_bi().await.unwrap().await.unwrap();
    for block in msg.chunks(3) {
        tx.write_all(block).await.unwrap();
    }
    tx.finish().await.unwrap();
    let mut header = [0; 3];
    rx.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [0, 200, 2]);
    let mut data = Vec::new();
    let mut buf = [0; 8];
    while let Some(n) = rx.read(&mut buf).await.unwrap() {
        data.extend_from_slice(&buf[..n]);
    }
    let value: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(value["message"]["content"], "sample");
    assert_eq!(
        exchange(&connection, &[1, 2]).await[0..2],
        400u16.to_be_bytes()
    );
}

#[tokio::test]
async fn raw_echo_and_operation_scope_on_both_transports() {
    let f = Fixture::start("demo", &["--backend", "raw"]).await;
    let session = f.connect(ORIGIN, false).await.unwrap();
    let payload = (0..=255)
        .cycle()
        .take(2 * 1024 * 1024 + 19)
        .collect::<Vec<u8>>();
    let answer = exchange(&session, &frame(2, f.token(), &payload)).await;
    assert_eq!(answer[..3], [0, 200, 0]);
    assert!(answer[3..] == payload);
    let reply = f
        .client
        .post(f.http("/v2/invoke/bytes"))
        .bearer_auth(f.token())
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    assert!(reply.bytes().await.unwrap() == payload);
    response(f.post().json(&run("no")), 404).await;
    let f = Fixture::start("demo", &[]).await;
    response(
        f.client
            .post(f.http("/v2/invoke/bytes"))
            .bearer_auth(f.token()),
        404,
    )
    .await;
}

#[tokio::test]
async fn changed_or_unreadable_private_snapshot_fails_closed() {
    let f = Fixture::start("demo", &[]).await;
    let session = f.connect(ORIGIN, false).await.unwrap();
    let path = f.dir.path().join("state.json");
    let old = std::fs::read(&path).unwrap();
    let mut changed: Value = serde_json::from_slice(&old).unwrap();
    changed["config"]["model"] = json!("different");
    for v in [vec![], changed.to_string().into_bytes()] {
        std::fs::write(&path, v).unwrap();
        response(f.status(), 401).await;
        assert_eq!(wt_status(&session, f.token()).await["status"], 401);
    }
    std::fs::write(path, old).unwrap();
    response(f.status(), 200).await;
}
#[tokio::test]
async fn http_disconnect_cancels_upstream_and_releases_slot() {
    let f = Fixture::start("demo", &["--max-concurrency", "1"]).await;
    let mut tcp = TcpStream::connect(f.http("").trim_start_matches("http://"))
        .await
        .unwrap();
    let body = run("hang").to_string();
    let req = format!(
        "POST /v2/invoke/text HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{body}",
        f.token(),
        body.len()
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    timeout(WAIT, f.mock.started.notified()).await.unwrap();
    drop(tcp);
    timeout(Duration::from_secs(2), f.mock.cancelled.notified())
        .await
        .expect("upstream kept running after TCP close");
    assert_eq!(
        f.post().json(&run("hi")).send().await.unwrap().status(),
        200
    );
}

#[tokio::test]
async fn quic_abort_releases_shared_http_slot() {
    let f = Fixture::start("demo", &["--max-concurrency", "1"]).await;
    let connection = f.connect(ORIGIN, false).await.unwrap();
    let recv = write_stream(
        &connection,
        &frame(1, f.token(), run("hang").to_string().as_bytes()),
    )
    .await;
    timeout(WAIT, f.mock.started.notified()).await.unwrap();
    response(f.post().json(&run("hi")), 429).await;
    recv.stop(0u32.into());
    timeout(WAIT, f.mock.cancelled.notified()).await.unwrap();
    assert_eq!(
        f.post().json(&run("hi")).send().await.unwrap().status(),
        200
    );
}

#[test]
fn cli_preserves_help_precedence_and_exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    for (args, code) in [
        (&["--version"][..], 0),
        (&["help", "pair"], 0),
        (&["help", ""], 2),
        (&["--backend", "invalid", "init", "--help"], 0),
        (&["--backend=invalid", "init", "--help"], 2),
        (&["--backend", "invalid", "init"], 2),
        (&["--model", "a", "--model", "b", "help", "init"], 0),
        (&["init", "--model", "a", "--model", "b", "-h"], 2),
        (&["init", "--max-concurrency", "0"], 1),
        // If parsing regresses, the invalid bind must still prevent serving.
        (
            &[
                "serve",
                "--cert-check-seconds",
                "0",
                "--http-bind",
                "0.0.0.0:0",
            ],
            2,
        ),
        (&["--json", "pair"], 2),
        (&["rotate-token"], 1),
    ] {
        let out = Command::new(BIN)
            .arg("--state-dir")
            .arg(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}");
        assert!(!dir.path().join("state.json").exists());
    }
}

#[test]
fn cli_subcommand_overrides_parent_options_and_keeps_repeated_origins() {
    let dir = tempfile::tempdir().unwrap();
    cli(
        &dir,
        &[
            "--model=old",
            "--allow-origin",
            "https://parent.example",
            "--backend=openai-compat",
            "--trust-local-compat",
            "init",
            "--model",
            "new",
            "--trust-local-compat=false",
            "--allow-origin=https://one.example",
            "--allow-origin",
            "https://two.example",
        ],
    );
    let state: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("state.json")).unwrap()).unwrap();
    let config = &state["config"];
    assert_eq!(config["model"], "new");
    assert_eq!(config["backend"], "openai-compat");
    assert_eq!(config["trust_local_compat"], false);
    let origins = config["allowed_origins"].as_array().unwrap();
    assert!(!origins.iter().any(|s| s == "https://parent.example"));
    assert!(origins.ends_with(&[json!("https://one.example"), json!("https://two.example")]));
}

#[test]
fn cli_rejects_insecure_settings_and_corrupt_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let rejects = |args: &[&str]| {
        let out = Command::new(BIN)
            .arg("init")
            .args(args)
            .arg("--state-dir")
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(!out.status.success());
    };
    rejects(&["--allow-origin", "*"]);
    rejects(&["--http-bind", "0.0.0.0:14402"]);
    rejects(&["--max-concurrency", "0"]);
    rejects(&[
        "--backend",
        "openai-compat",
        "--trust-local-compat",
        "--upstream-url",
        "https://remote.example",
    ]);
    rejects(&[
        "--backend",
        "openai-compat",
        "--trust-local-compat",
        "--model",
        "m:cloud",
    ]);
    cli(&dir, &["init"]);
    let path = dir.path().join("state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["token"] = json!("");
    std::fs::write(&path, state.to_string()).unwrap();
    rejects(&[]);
}

#[tokio::test]
async fn custom_https_leaf_is_independent_of_webtransport_pin() {
    let temp = tempfile::tempdir().unwrap();
    let cert_path = temp.path().join("cert.pem");
    let key_path = temp.path().join("key.pem");
    let leaf = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pem = |name: &str, der: &[u8]| {
        format!(
            "-----BEGIN {name}-----\n{}\n-----END {name}-----\n",
            STANDARD.encode(der)
        )
    };
    std::fs::write(&cert_path, pem("CERTIFICATE", leaf.cert.der())).unwrap();
    std::fs::write(
        &key_path,
        pem("PRIVATE KEY", &leaf.signing_key.serialize_der()),
    )
    .unwrap();
    let f = Fixture::start(
        "demo",
        &[
            "--https-bind",
            "127.0.0.1:0",
            "--https-host",
            "localhost",
            "--https-cert",
            cert_path.to_str().unwrap(),
            "--https-key",
            key_path.to_str().unwrap(),
        ],
    )
    .await;
    let client = Client::builder()
        .no_proxy()
        .timeout(WAIT)
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_der(leaf.cert.der()).unwrap())
        .build()
        .unwrap();
    let url = f.bundle["httpsUrl"].as_str().unwrap();
    assert!(url.starts_with("https://localhost:"));
    let result = response(
        client
            .get(format!("{url}/v2/status"))
            .bearer_auth(f.token()),
        200,
    )
    .await;
    assert_eq!(result["certSha256Base64"], f.bundle["certSha256Base64"]);
    f.connect(ORIGIN, false).await.unwrap();
}

#[tokio::test]
async fn rotate_token_revokes_http_and_open_webtransport_session_immediately() {
    let mut f = Fixture::start("demo", &[]).await;
    let session = f.connect(ORIGIN, false).await.unwrap();
    let old = f.token().to_owned();
    response(f.status(), 200).await;
    assert_eq!(wt_status(&session, &old).await["ok"], true);

    let notice = String::from_utf8(cli(&f.dir, &["rotate-token"])).unwrap();
    assert!(!notice.contains("drv_tok_"));
    for request in [f.status(), f.post().json(&run("puppy"))] {
        assert_eq!(
            response(request, 401).await["error"]["code"],
            "unauthorized"
        );
    }
    assert_eq!(wt_status(&session, &old).await["status"], 401);
    let denied = exchange(&session, &frame(1, &old, run("no").to_string().as_bytes())).await;
    assert_eq!(&denied[..2], &401u16.to_be_bytes());
    assert_eq!(f.mock.count("/api/chat"), 0);

    let fresh: Value = serde_json::from_slice(&cli(&f.dir, &["pair", "--json"])).unwrap();
    assert!(fresh["token"] != old);
    f.bundle["token"] = fresh["token"].clone();
    assert!(f.bundle == fresh);
    response(f.status(), 200).await;
    assert_eq!(wt_status(&session, f.token()).await["ok"], true);
    let new_session = f.connect(ORIGIN, false).await.unwrap();
    assert_eq!(wt_status(&new_session, &old).await["status"], 401);
    assert_eq!(wt_status(&new_session, f.token()).await["ok"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_renewal_preserves_sessions_and_reloads_tls_and_quic() {
    let mut f = Fixture::start_with_cert(
        "demo",
        &["--https-bind", "127.0.0.1:0", "--cert-check-seconds", "1"],
        true,
    )
    .await;
    let session = f.connect(ORIGIN, false).await.unwrap();
    let old = wt_status(&session, f.token()).await;
    assert!(old["certRemainingSeconds"].as_i64().unwrap() <= 48 * 3600 + 3);
    let https = format!("{}/v2/status", f.bundle["httpsUrl"].as_str().unwrap());
    response(
        Fixture::pinned_client(&f.dir)
            .get(&https)
            .bearer_auth(f.token()),
        200,
    )
    .await;

    // A CLI write before the maintenance tick must survive the rotation.
    cli(&f.dir, &["rotate-token"]);
    f.bundle = serde_json::from_slice(&cli(&f.dir, &["pair", "--json"])).unwrap();
    let current = timeout(Duration::from_secs(12), async {
        loop {
            let status = response(f.status(), 200).await;
            if status["certSha256Base64"] != old["certSha256Base64"] {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("certificate did not rotate while serving");
    let doctor: Value = serde_json::from_slice(&cli(&f.dir, &["doctor"])).unwrap();
    for report in [&current, &doctor, &wt_status(&session, f.token()).await] {
        assert_eq!(report["deviceId"], old["deviceId"]);
        assert_eq!(report["certSha256Base64"], current["certSha256Base64"]);
        assert_eq!(report["certExpiresAt"], current["certExpiresAt"]);
        assert_eq!(report["certRenewalRequired"], true);
        assert!(
            (12 * 86400..=13 * 86400).contains(&report["certRemainingSeconds"].as_i64().unwrap())
        );
    }
    assert!(
        f.connect(ORIGIN, false).await.is_err(),
        "old WebTransport pin still accepted"
    );
    assert!(
        f.client
            .get(&https)
            .bearer_auth(f.token())
            .send()
            .await
            .is_err()
    );
    let after = response(
        Fixture::pinned_client(&f.dir)
            .get(&https)
            .bearer_auth(f.token()),
        200,
    )
    .await;
    assert_eq!(after["certSha256Base64"], current["certSha256Base64"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(f.dir.path().join("state.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let fresh: Value = serde_json::from_slice(&cli(&f.dir, &["pair", "--json"])).unwrap();
    f.bundle["certSha256Base64"] = current["certSha256Base64"].clone();
    f.bundle["certExpiresAt"] = current["certExpiresAt"].clone();
    assert!(f.bundle == fresh);
    let reconnected = f.connect(ORIGIN, false).await.unwrap();
    assert_eq!(
        wt_status(&reconnected, f.token()).await["certRenewalRequired"],
        false
    );
    assert_eq!(
        response(f.status(), 200).await["certRenewalRequired"],
        false
    );
}

#[test]
fn legacy_server_cannot_silently_keep_a_revoked_token() {
    let dir = tempfile::tempdir().unwrap();
    cli(&dir, &["init", "--lan-ip", "127.0.0.1"]);
    let path = dir.path().join("state.json");
    let mut legacy: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let object = legacy.as_object_mut().unwrap();
    object.remove("needs_pairing");
    object.remove("supports_live_revocation");
    let original = legacy.to_string();
    std::fs::write(&path, &original).unwrap();

    // The original server held state.lock but authenticated a cached token.
    let lock = std::fs::File::options()
        .read(true)
        .write(true)
        .open(dir.path().join("state.lock"))
        .unwrap();
    lock.lock().unwrap();
    let result = Command::new(BIN)
        .args(["rotate-token", "--state-dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("cannot reload tokens"));
    assert!(std::fs::read_to_string(&path).unwrap() == original);
    drop(lock);

    cli(&dir, &["rotate-token"]);
    let fresh: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(fresh["token"] != legacy["token"]);
    for key in ["device_id", "cert", "key", "config"] {
        assert!(fresh[key] == legacy[key]);
    }
}

#[tokio::test]
async fn raw_early_answer_cannot_finish_a_broken_http_upload() {
    use tokio::io::AsyncReadExt;
    let f = Fixture::start("demo", &["--backend", "raw"]).await;
    f.mock
        .early
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let mut tcp = TcpStream::connect(f.http("").trim_start_matches("http://"))
        .await
        .unwrap();
    let req = format!(
        "POST /v2/invoke/bytes HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n",
        f.token()
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    timeout(WAIT, f.mock.started.notified()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Malformed final chunk after the engine returned its whole response.
    let _ = tcp.write_all(b"z\r\n").await;
    let mut bytes = Vec::new();
    let _ = timeout(WAIT, tcp.read_to_end(&mut bytes)).await.unwrap();
    let response = String::from_utf8_lossy(&bytes).to_lowercase();
    if response.starts_with("http/1.1 200") {
        assert!(response.contains("transfer-encoding: chunked"));
        assert!(!response.contains("\r\n0\r\n\r\n"));
    }
}
