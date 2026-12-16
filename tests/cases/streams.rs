use super::*;
use std::fs;

fn job(f: &Fixture, id: usize, input: &str) -> Value {
    let mut j = run(input);
    j["output"] = json!({"kind":"text"});
    j["requestId"] = json!(format!("job-{id}"));
    j["token"] = json!(f.token());
    j["op"] = json!("run");
    j
}

#[tokio::test]
async fn missing_corrupt_or_changed_snapshot_denies_both_transports_until_recovery() {
    let f = Fixture::start("demo", &[]).await;
    let conn = f.connect(ORIGIN, false).await.unwrap();
    let path = f.dir.path().join("state.json");
    let backup = f.dir.path().join("moved.json");
    let original = fs::read(&path).unwrap();
    let mut snapshot: Value = serde_json::from_slice(&original).unwrap();
    let req = job(&f, 1, "ok");
    let deny = || async {
        response(f.post().json(&req), 401).await;
        let res = exchange(&conn, req.to_string().as_bytes()).await;
        assert_eq!(res["status"], 401);
        assert_eq!(res["error"]["code"], "unauthorized");
    };
    assert_eq!(wt_status(&conn, f.token()).await["ok"], true);
    fs::rename(&path, &backup).unwrap();
    deny().await;
    fs::rename(backup, &path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        deny().await;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    for broken in [
        b"{".to_vec(),
        [original.as_slice(), b" extra"].concat(),
        original[..original.len() / 2].to_vec(),
    ] {
        fs::write(&path, broken).unwrap();
        deny().await;
    }
    for (k, v) in [
        ("device_id", json!("different")),
        ("token", json!("drv_tok_")),
        ("config", Value::Null),
    ] {
        let mut broken = snapshot.clone();
        broken[k] = v;
        fs::write(&path, broken.to_string()).unwrap();
        deny().await;
    }
    assert_eq!(f.mock.count("/api/chat"), 0);
    snapshot["extra"] = json!("x".repeat(8192));
    fs::write(&path, snapshot.to_string()).unwrap();
    response(f.post().json(&req), 200).await;
    assert_eq!(
        exchange(&conn, req.to_string().as_bytes()).await["outputText"],
        "ok"
    );
    fs::write(path, original).unwrap();
    response(f.status(), 200).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_stream_does_not_mix_or_block_independent_http_and_quic_runs() {
    let f = Fixture::start("demo", &["--max-concurrency", "4"]).await;
    let conn = f.connect(ORIGIN, false).await.unwrap();
    let mut stalled = job(&f, 0, "hang");
    stalled["budgetMs"] = 30000.into();
    let recv = write_stream(&conn, stalled.to_string().as_bytes()).await;
    timeout(WAIT, f.mock.started.notified()).await.unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for id in 1..=32 {
        let input = format!("stream-{id}-🐶-\n\"{}", "abcd".repeat(id * 64));
        let mut j = job(&f, id, &input);
        let conn = conn.clone();
        let http = f.post();
        tasks.spawn(async move {
            let reply = if id % 2 == 0 {
                exchange(&conn, j.to_string().as_bytes()).await
            } else {
                j.as_object_mut().unwrap().remove("op");
                j.as_object_mut().unwrap().remove("token");
                response(http.json(&j), 200).await
            };
            assert_eq!(reply["requestId"], j["requestId"]);
            assert!(reply["outputText"] == input);
            assert_eq!(reply["localVerified"], true);
        });
    }
    while let Some(res) = tasks.join_next().await {
        res.unwrap();
    }
    recv.stop(0u32.into());
    timeout(WAIT, f.mock.cancelled.notified()).await.unwrap();
    assert_eq!(f.mock.count("/api/chat"), 33);
    response(f.post().json(&run("puppy")), 200).await;
    let snapshot = fs::read_to_string(f.dir.path().join("state.json")).unwrap();
    assert!(!snapshot.contains("stream-") && !snapshot.contains("puppy"));
}

#[tokio::test]
async fn fragmented_exact_cap_fin_and_recovery() {
    let f = Fixture::start("demo", &[]).await;
    let conn = f.connect(ORIGIN, false).await.unwrap();
    let input = "🦀 repeated\r\n";
    let mut bytes = job(&f, 1, input).to_string().into_bytes();
    bytes.resize(256 * 1024, b' ');
    let (mut send, mut recv) = conn.open_bi().await.unwrap().await.unwrap();
    let split = bytes.iter().position(|&c| c == 0xf0).unwrap() + 1;
    send.write_all(&bytes[..split]).await.unwrap();
    tokio::task::yield_now().await;
    for part in bytes[split..].chunks(997) {
        send.write_all(part).await.unwrap();
    }
    // Bytes alone must not trigger inference before FIN.
    assert_eq!(f.mock.count("/api/chat"), 0);
    send.finish().await.unwrap();
    let mut answer = Vec::new();
    let mut buf = [0; 37];
    while let Some(n) = timeout(WAIT, recv.read(&mut buf)).await.unwrap().unwrap() {
        answer.extend_from_slice(&buf[..n]);
    }
    assert_eq!(
        serde_json::from_slice::<Value>(&answer).unwrap()["outputText"],
        input
    );
    bytes.push(b' ');
    assert_eq!(exchange(&conn, &bytes).await["status"], 400);
    for bad in [&b"{"[..], &b"\xff"[..], &b"{} {}"[..]] {
        assert_eq!(exchange(&conn, bad).await["status"], 400);
    }
    assert_eq!(
        exchange(&conn, br#"{"op":"run","token":"wrong","input":42}"#).await["status"],
        401
    );
    let malformed = json!({"token":f.token(),"op":"run","input":42});
    assert_eq!(
        exchange(&conn, malformed.to_string().as_bytes()).await["status"],
        400
    );
    assert_eq!(wt_status(&conn, f.token()).await["ok"], true);
    assert_eq!(f.mock.count("/api/chat"), 1);
}

#[tokio::test]
async fn webtransport_preserves_v1_last_key_and_operation_order() {
    let f = Fixture::start("demo", &[]).await;
    let conn = f.connect(ORIGIN, false).await.unwrap();
    let compact = job(&f, 17, "kept").to_string();
    let body = &compact[1..compact.len() - 1];
    let prior = format!(r#"{{"token":"old","op":"status","input":false,"requestId":null,{body}}}"#);
    let answer = exchange(&conn, prior.as_bytes()).await;
    assert_eq!(answer["requestId"], "job-17");
    assert_eq!(answer["outputText"], "kept");
    let other = format!(r#"{{{body},"op":"status","input":false}}"#);
    assert_eq!(exchange(&conn, other.as_bytes()).await["ok"], true);
    for (fragment, expected) in [
        (r#""token":"retired""#, 401),
        (r#""token":null"#, 401),
        (r#""op":"unsupported""#, 400),
        (r#""input":null"#, 400),
        (r#""ignored":"\uD800""#, 400),
        (r#""op":"unsupported","token":"retired""#, 401),
    ] {
        let frame = format!(r#"{{{body},{fragment}}}"#);
        assert_eq!(exchange(&conn, frame.as_bytes()).await["status"], expected);
    }
    assert_eq!(f.mock.count("/api/chat"), 1);
    let last = format!(r#"{{{body},"input":"updated","requestId":"final"}}"#);
    let answer = exchange(&conn, last.as_bytes()).await;
    assert_eq!(answer["requestId"], "final");
    assert_eq!(answer["outputText"], "updated");
    assert_eq!(f.mock.count("/api/chat"), 2);
}
