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
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        self.requests
            .lock()
            .unwrap()
            .push((path.clone(), body.clone()));
        let reply = match path.as_str() {
            "/api/show" => match body["model"].as_str().unwrap() {
                "alias-host" => json!({"remote_host":"https://cloud.example"}),
                "alias-model" => json!({"remote_model":"cloud-model"}),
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
                let content = match input {
                    "puppy" => r#"{"label":"Dog."}"#,
                    "json" => "```json\n{\"animal\":\"dog\"}\n```",
                    other => other,
                };
                let reason = if input == "cut" { "length" } else { "stop" };
                if path == "/api/chat" {
                    json!({"done":true,"done_reason":reason,"message":{"content":content}})
                } else {
                    json!({"choices":[{"finish_reason":reason,"message":{"content":content}}]})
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
            .post(self.http("/v1/run"))
            .bearer_auth(self.token())
    }
    fn status(&self) -> RequestBuilder {
        self.client
            .get(self.http("/v1/status"))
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
    json!({"requestId":"req_123","taskId":"task_abc","revision":1,"systemPrompt":"Classify",
        "input":input,"maxTokens":64,"output":{"kind":"labels","labels":["cat","dog"],"schema":null},
        "budgetMs":5000,"requireLocalOnly":true})
}

async fn response(request: RequestBuilder, status: u16) -> Value {
    let response = request.send().await.unwrap();
    assert_eq!(response.status().as_u16(), status);
    let value: Value = response.json().await.unwrap();
    assert_eq!(value["ok"], status == 200);
    assert_eq!(value["protocol"], "4o2-drive.v1");
    value
}

#[tokio::test]
async fn pairing_and_http_security() {
    let f = Fixture::start("demo", &[]).await;
    let pairing = String::from_utf8(cli(&f.dir, &["pair"])).unwrap();
    let code = pairing
        .lines()
        .find_map(|line| line.strip_prefix("4o2drive1_"))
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
    let url = f.http("/v1/run");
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
            "Authorization, Content-Type",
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
        f.client.get(f.http("/v1/status")),
        f.client.post(&url).bearer_auth("bad"),
    ] {
        assert_eq!(response(req, 401).await["error"]["code"], "unauthorized");
    }
    for body in [vec![b' '; 262145], b"{".to_vec()] {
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
        json!({"ok":true,"protocol":"4o2-drive.v1","deviceId":f.bundle["deviceId"],
        "certRemainingSeconds":status["certRemainingSeconds"],"certRenewalRequired":false,
        "deviceName":"Desk","certSha256Base64":f.bundle["certSha256Base64"],"certExpiresAt":f.bundle["certExpiresAt"],
        "backend":{"kind":"ollama","ready":true,"localVerified":true,"defaultModel":"demo","modalities":["text"]}})
    );
}

#[tokio::test]
async fn https_and_ollama_contract() {
    let f = Fixture::start("demo", &["--https-bind", "127.0.0.1:0"]).await;
    let url = format!("{}/v1/run", f.bundle["httpsUrl"].as_str().unwrap());
    let value = response(
        f.client
            .post(url)
            .bearer_auth(f.token())
            .json(&run("puppy")),
        200,
    )
    .await;
    assert!(value["elapsedMs"].is_u64());
    assert_eq!(
        value,
        json!({"ok":true,"protocol":"4o2-drive.v1","requestId":"req_123","deviceId":f.bundle["deviceId"],
        "backendKind":"ollama","localVerified":true,"outputText":"dog","outputLabel":"dog",
        "outputJson":null,"elapsedMs":value["elapsedMs"]})
    );
    let (path, body) = f.mock.last();
    assert_eq!(path, "/api/chat");
    assert_eq!(body["stream"], false);
    assert_eq!(body["options"], json!({"temperature":0.0,"num_predict":64}));
    assert_eq!(
        body["messages"],
        json!([{"role":"system","content":"Classify"},{"role":"user","content":"puppy"}])
    );
    assert_eq!(
        body["format"],
        json!({"type":"object","properties":{"label":{"type":"string","enum":["cat","dog"]}},
        "required":["label"],"additionalProperties":false})
    );
    assert_eq!(
        response(f.post().json(&run("rabbit")), 422).await["error"]["code"],
        "invalid_output"
    );
    let mut req = run("json");
    req["output"] = json!({"kind":"json_object"});
    let result = response(f.post().json(&req), 200).await;
    assert_eq!(result["outputJson"], json!({"animal":"dog"}));
    assert_eq!(f.mock.last().1["format"], "json");
    req["output"] = json!({"kind":"json_schema","schema":{"type":"object","required":["missing"]}});
    assert_eq!(
        response(f.post().json(&req), 422).await["error"]["code"],
        "invalid_output"
    );
    assert_eq!(f.mock.last().1["format"], req["output"]["schema"]);
    req["input"] = json!("cut");
    req["output"] = json!({"kind":"text"});
    assert_eq!(
        response(f.post().json(&req), 422).await["error"]["code"],
        "invalid_output"
    );
    assert_eq!(f.mock.count("/api/show"), 1);
}

#[tokio::test]
async fn cloud_models_blocked_before_prompt_and_failed_checks_fail_closed() {
    for model in [
        "m:cloud",
        "m:1b-cloud",
        "alias-host",
        "alias-model",
        "missing",
    ] {
        let f = Fixture::start(model, &[]).await;
        let (status, code) = if model == "missing" {
            (502, "backend_unavailable")
        } else {
            (403, "cloud_model_blocked")
        };
        let reply = response(f.post().json(&run("private input")), status).await;
        assert_eq!(reply["error"]["code"], code);
        assert!(!reply.to_string().contains("private"));
        assert_eq!(f.mock.count("/api/chat"), 0);
        if model.contains("cloud") {
            assert_eq!(f.mock.count("/api/show"), 0);
        } else {
            assert_eq!(f.mock.last().1, json!({"model":model}));
        }
        let status = response(f.status(), 200).await;
        assert_eq!(status["backend"]["ready"], model != "missing");
        assert_eq!(status["backend"]["localVerified"], false);
    }
}

#[tokio::test]
async fn openai_compatible_adapter_does_not_claim_locality() {
    let f = Fixture::start("demo", &["--backend", "openai-compat"]).await;
    let status = response(f.status(), 200).await;
    assert_eq!(status["backend"]["ready"], true);
    assert_eq!(status["backend"]["localVerified"], false);
    assert!(!status.to_string().contains("hidden-model"));
    let mut req = run("puppy");
    assert_eq!(
        response(f.post().json(&req), 403).await["error"]["code"],
        "cloud_model_blocked"
    );
    assert_eq!(f.mock.count("/v1/chat/completions"), 0);
    req["requireLocalOnly"] = json!(false);
    let result = response(f.post().json(&req), 200).await;
    assert_eq!(result["backendKind"], "openai-compat");
    assert_eq!(result["localVerified"], false);
    assert_eq!(result["outputLabel"], "dog");
    let (path, body) = f.mock.last();
    assert_eq!(path, "/v1/chat/completions");
    assert_eq!(body["response_format"]["type"], "json_schema");
    assert_eq!(
        body["response_format"]["json_schema"]["schema"]["properties"]["label"]["enum"],
        json!(["cat", "dog"])
    );
    assert_eq!(body["stream"], false);
    assert_eq!(body["max_tokens"], 64);
    assert_eq!(body["temperature"], 0.0);
    req["input"] = json!("json");
    req["output"] = json!({"kind":"json_object"});
    assert_eq!(
        response(f.post().json(&req), 200).await["outputJson"]["animal"],
        "dog"
    );
    assert_eq!(
        f.mock.last().1["response_format"],
        json!({"type":"json_object"})
    );
    req["output"] = json!({"kind":"text"});
    req["input"] = json!("test");
    assert_eq!(
        response(f.post().json(&req), 200).await["outputText"],
        "test"
    );
    assert!(f.mock.last().1.get("response_format").is_none());
}

async fn write_stream(connection: &Connection, bytes: &[u8]) -> wtransport::RecvStream {
    let (mut send, recv) = connection.open_bi().await.unwrap().await.unwrap();
    send.write_all(bytes).await.unwrap();
    send.finish().await.unwrap();
    recv
}

async fn exchange(connection: &Connection, bytes: &[u8]) -> Value {
    timeout(WAIT, async {
        let mut recv = write_stream(connection, bytes).await;
        let mut bytes = Vec::new();
        let mut buf = [0; 1024];
        while let Some(n) = recv.read(&mut buf).await.unwrap() {
            bytes.extend_from_slice(&buf[..n]);
        }
        serde_json::from_slice(&bytes).unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn webtransport_pin_origin_and_bidi_streams() {
    let f = Fixture::start("demo", &[]).await;
    assert!(f.connect(ORIGIN, true).await.is_err());
    assert!(f.connect("https://denied.example", false).await.is_err());
    let connection = f.connect(ORIGIN, false).await.unwrap();
    let msg = json!({"op":"status","token":f.token()});
    let status = exchange(&connection, msg.to_string().as_bytes()).await;
    let mut http = response(f.status(), 200).await;
    // HTTP and QUIC can straddle a wall-clock second.
    let remaining = status["certRemainingSeconds"].as_i64().unwrap();
    assert!((remaining - 5..=remaining).contains(&http["certRemainingSeconds"].as_i64().unwrap()));
    http["certRemainingSeconds"] = remaining.into();
    assert_eq!(status, http);
    let bad = exchange(&connection, br#"{"op":"status","token":"bad"}"#).await;
    assert_eq!(bad["error"]["code"], "unauthorized");
    assert_eq!(bad["protocol"], "4o2-drive.v1");
    let mut msg = run("puppy");
    msg["op"] = json!("run");
    assert_eq!(
        exchange(&connection, msg.to_string().as_bytes()).await["error"]["code"],
        "unauthorized"
    );
    msg["token"] = json!(f.token());
    let mut wt_reply = exchange(&connection, msg.to_string().as_bytes()).await;
    let http_reply = response(f.post().json(&run("puppy")), 200).await;
    assert!(wt_reply["elapsedMs"].is_number());
    wt_reply["elapsedMs"] = http_reply["elapsedMs"].clone();
    assert_eq!(wt_reply, http_reply);
    let mut oversized = msg.to_string().into_bytes();
    oversized.resize(262145, b' ');
    assert_eq!(
        exchange(&connection, &oversized).await["error"]["code"],
        "bad_request"
    );
    assert_eq!(f.mock.count("/api/chat"), 2);
}

#[tokio::test]
async fn http_disconnect_cancels_upstream_and_releases_slot() {
    let f = Fixture::start("demo", &["--max-concurrency", "1"]).await;
    let mut tcp = TcpStream::connect(f.http("").trim_start_matches("http://"))
        .await
        .unwrap();
    let body = run("hang").to_string();
    let req = format!(
        "POST /v1/run HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{body}",
        f.token(),
        body.len()
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    timeout(WAIT, f.mock.started.notified()).await.unwrap();
    drop(tcp);
    timeout(Duration::from_secs(2), f.mock.cancelled.notified())
        .await
        .expect("upstream kept running after TCP close");
    response(f.post().json(&run("puppy")), 200).await;
}

#[tokio::test]
async fn webtransport_abort_cancels_and_queue_shares_http_deadline() {
    let f = Fixture::start("demo", &["--max-concurrency", "1"]).await;
    let connection = f.connect(ORIGIN, false).await.unwrap();
    let mut msg = run("hang");
    msg["op"] = json!("run");
    msg["token"] = json!(f.token());
    let recv = write_stream(&connection, msg.to_string().as_bytes()).await;
    timeout(WAIT, f.mock.started.notified()).await.unwrap();
    let mut queued = run("puppy");
    queued["budgetMs"] = json!(1);
    let start = tokio::time::Instant::now();
    assert_eq!(
        response(f.post().json(&queued), 504).await["error"]["code"],
        "timeout"
    );
    assert!(start.elapsed() >= Duration::from_millis(240));
    assert_eq!(f.mock.count("/api/chat"), 1);
    recv.stop(0u32.into());
    timeout(Duration::from_secs(2), f.mock.cancelled.notified())
        .await
        .expect("upstream kept running after STOP_SENDING");
    response(f.post().json(&run("puppy")), 200).await;
}

#[tokio::test]
async fn budget_expiration_drops_inference() {
    let f = Fixture::start("demo", &[]).await;
    let mut req = run("hang");
    req["budgetMs"] = json!(300);
    assert_eq!(
        response(f.post().json(&req), 504).await["error"]["code"],
        "timeout"
    );
    timeout(Duration::from_secs(2), f.mock.cancelled.notified())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_compat_verifies_selected_model_and_doctor_redacts_secrets() {
    let f = Fixture::start(
        "demo",
        &["--backend", "openai-compat", "--trust-local-compat"],
    )
    .await;
    let report = String::from_utf8(cli(&f.dir, &["doctor"])).unwrap();
    assert!(!report.contains(f.token()) && !report.contains("hidden-model"));
    assert_eq!(
        serde_json::from_str::<Value>(&report).unwrap()["backend"]["localVerified"],
        true
    );
    let result = response(f.post().json(&run("puppy")), 200).await;
    assert_eq!(result["localVerified"], true);
    assert_eq!(result["outputLabel"], "dog");
    let missing = Fixture::start(
        "other",
        &["--backend", "openai-compat", "--trust-local-compat"],
    )
    .await;
    response(missing.post().json(&run("puppy")), 502).await;
    assert_eq!(missing.mock.count("/v1/chat/completions"), 0);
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
            .get(format!("{url}/v1/status"))
            .bearer_auth(f.token()),
        200,
    )
    .await;
    assert_eq!(result["certSha256Base64"], f.bundle["certSha256Base64"]);
    f.connect(ORIGIN, false).await.unwrap();
}

async fn wt_status(session: &Connection, token: &str) -> Value {
    exchange(
        session,
        json!({"op":"status", "token":token}).to_string().as_bytes(),
    )
    .await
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
    let mut job = run("puppy");
    job["op"] = json!("run");
    job["token"] = json!(old);
    for denied in [
        wt_status(&session, &old).await,
        exchange(&session, job.to_string().as_bytes()).await,
    ] {
        assert_eq!(denied["status"], 401);
        assert_eq!(denied["error"]["code"], "unauthorized");
    }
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
    let https = format!("{}/v1/status", f.bundle["httpsUrl"].as_str().unwrap());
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

#[path = "cases/streams.rs"]
mod streams;
