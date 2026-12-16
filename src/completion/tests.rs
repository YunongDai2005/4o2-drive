use super::*;
use serde_json::json;

// Independent oracle matching the baseline's whole-document semantics.
fn reference(kind: Kind, bytes: &[u8]) -> Result<String, Error> {
    let response: Value = serde_json::from_slice(bytes).map_err(|_| Error::Backend)?;
    if !response.is_object() || !response["error"].is_null() {
        return Err(Error::Backend);
    }
    let (message, reason) = match kind {
        Kind::Ollama if response["done"] == false => return Err(Error::InvalidOutput),
        Kind::Ollama => (&response["message"], &response["done_reason"]),
        Kind::OpenaiCompat => {
            let first = &response["choices"][0];
            (&first["message"], &first["finish_reason"])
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
    message["content"]
        .as_str()
        .map(str::to_owned)
        .ok_or(Error::InvalidOutput)
}

fn verify(bytes: &[u8]) {
    for kind in [Kind::Ollama, Kind::OpenaiCompat] {
        assert_eq!(
            parse(kind, bytes).map(Cow::into_owned),
            reference(kind, bytes),
            "compat = {} on {}",
            matches!(kind, Kind::OpenaiCompat),
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn full_json_semantics_for_selected_and_skipped_fields() {
    let fields = [
        "/error",
        "/done",
        "/done_reason",
        "/message",
        "/message/content",
        "/message/refusal",
        "/message/tool_calls",
        "/message/unused",
        "/choices",
        "/choices/0",
        "/choices/0/message",
        "/choices/0/message/content",
        "/choices/0/message/refusal",
        "/choices/0/message/tool_calls",
        "/choices/0/finish_reason",
        "/choices/1",
        "/ignored",
    ];
    let message = json!({"content":"文🦀","refusal":null,"tool_calls":[],"unused":0});
    let valid = json!({"error":null,"done":true,"done_reason":"stop","message":message,
        "choices":[{"message":message,"finish_reason":"stop"},{}],"ignored":0});
    for val in json!([null,true,false,0,-9,0.1,1e38,"","stop","end_turn","stop_sequence",
        "length","👩‍💻\t\n\\\"",[],[null],[{}],{},{"content":"valid"}])
    .as_array()
    .unwrap()
    {
        verify(&serde_json::to_vec(val).unwrap());
        for field in fields {
            let mut sample = valid.clone();
            *sample.pointer_mut(field).unwrap() = val.clone();
            verify(&serde_json::to_vec(&sample).unwrap());
        }
    }
}

#[test]
fn duplicates_malformed_shapes_and_metadata_are_not_skipped() {
    for s in [
        r#"{"message":{"content":"first","content":"second"}}"#,
        r#"{"message":{"content":"first"},"message":{"role":"assistant"}}"#,
        r#"{"message":{"content":"first","refusal":true,"refusal":null},"done":false,"done":true}"#,
        r#"{"choices":[{"message":{"content":"ok"},"finish_reason":"stop","finish_reason":false}]}"#,
        r#"{"choices":[{"message":{"content":"first"}}],"choices":[]}"#,
        r#"{"choices":[{"message":{"content":"ok"}},{"content":"\uD800"}]}"#,
        r#"{"message":{"content":"ok"},"ignored":{"\uD800":1}}"#,
        r#"{"message":{"content":"ok"},"ignored":1e9999}"#,
        r#"{"messa\u0067e":{"cont\u0065nt":"ok\ud83d\udc36"}}"#,
        r#"{"error":"no","message":{"content":"ok"},"error":null}"#,
        r#"{"message":{"content":"ok"}} {}"#,
        r#"{"message":{"content":"ok"},}"#,
    ] {
        verify(s.as_bytes());
    }
    verify(b"{\"message\":{\"content\":\"ok\"},\"ignored\":\"\xff\"}");
    for depth in [0, 1, 124, 125, 126, 127, 128, 2048] {
        let s = format!(
            r#"{{"message":{{"content":"ok"}},"ignored":{}9{}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        verify(s.as_bytes());
    }
}

#[test]
fn borrow_plain_and_decode_escaped_content() {
    assert!(matches!(
        parse(Kind::Ollama, br#"{"message":{"content":"abc"}}"#),
        Ok(Cow::Borrowed("abc"))
    ));
    assert!(
        matches!(parse(Kind::OpenaiCompat, br#"{"choices":[{"message":{"content":"a\nb"}}]}"#),
        Ok(Cow::Owned(s)) if s == "a\nb")
    );
}
