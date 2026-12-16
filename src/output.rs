use crate::Error;
use regex_lite::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

type Patterns = HashMap<String, Regex>;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Output {
    Text,
    Labels {
        labels: Vec<String>,
    },
    JsonObject,
    JsonSchema {
        schema: Value,
        #[serde(skip)]
        patterns: Patterns,
    },
}

pub struct Answer<'a> {
    pub text: &'a str,
    pub label: Option<&'a str>,
    pub json: Option<Value>,
}

// JS String.trim includes BOM, but not NEXT LINE (which is a label line break).
fn trim(text: &str) -> &str {
    text.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

fn multiline(text: &str) -> bool {
    text.contains(['\r', '\n', '\x0b', '\x0c', '\u{85}', '\u{2028}', '\u{2029}'])
}

pub fn normalize_label<'a>(raw: &str, labels: &'a [String]) -> Option<&'a str> {
    let mut text = trim(raw);
    if text.is_empty() || multiline(text) {
        return None;
    }
    let exact = |s: &str| labels.iter().find(|label| *label == s).map(String::as_str);
    if let Some(literal) = exact(text) {
        return Some(literal);
    }
    for wrapper in ["\"", "'", "`", "**"] {
        if text.starts_with(wrapper) && text.ends_with(wrapper) {
            text = trim(text.get(wrapper.len()..text.len() - wrapper.len())?);
            break;
        }
    }
    if !labels.iter().any(|label| label.ends_with('.')) {
        text = text.strip_suffix('.').unwrap_or(text);
    }
    if let Some(label) = exact(text) {
        return Some(label);
    }
    // Unicode case mappings can cross the ASCII boundary (e.g. Kelvin sign).
    let ascii = text.is_ascii() && labels.iter().all(|s| s.is_ascii());
    let lower = (!ascii).then(|| text.to_lowercase());
    let mut matches = labels.iter().filter(|s| match &lower {
        None => s.eq_ignore_ascii_case(text),
        Some(folded) => s.to_lowercase() == *folded,
    });
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

// Match the entire fenced answer. Never look for a JSON substring inside prose.
fn clean_json(text: &str) -> &str {
    const FENCE: &str = "```";
    if let Some(body) = trim(text)
        .strip_prefix(FENCE)
        .and_then(|s| s.strip_suffix(FENCE))
        && let Some((language, value)) = body.split_once('\n')
    {
        let language = language
            .strip_suffix('\r')
            .unwrap_or(language)
            .trim_end_matches([' ', '\t']);
        if language.is_empty()
            || language.eq_ignore_ascii_case("json")
            || language.eq_ignore_ascii_case("application/json")
        {
            return trim(value);
        }
    }
    text
}

pub enum WireSchema<'a> {
    User(&'a Value),
    Labels(&'a [String]),
}

impl Serialize for WireSchema<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Object<'a> {
            r#type: &'static str,
            properties: Properties<'a>,
            required: [&'static str; 1],
            #[serde(rename = "additionalProperties")]
            additional_properties: bool,
        }
        #[derive(Serialize)]
        struct Properties<'a> {
            label: Label<'a>,
        }
        #[derive(Serialize)]
        struct Label<'a> {
            r#type: &'static str,
            r#enum: &'a [String],
        }
        match self {
            Self::User(schema) => schema.serialize(serializer),
            Self::Labels(labels) => Object {
                r#type: "object",
                properties: Properties {
                    label: Label {
                        r#type: "string",
                        r#enum: labels,
                    },
                },
                required: ["label"],
                additional_properties: false,
            }
            .serialize(serializer),
        }
    }
}

impl Output {
    pub fn check(&mut self) -> Result<(), Error> {
        match self {
            Self::Labels { labels } => {
                if !(1..=32).contains(&labels.len()) {
                    return Err(Error::BadRequest);
                }
                for label in labels.iter_mut() {
                    let trimmed = trim(label);
                    if trimmed.len() != label.len() {
                        *label = trimmed.to_owned();
                    }
                }
                if labels
                    .iter()
                    .any(|l| l.is_empty() || l.len() > 64 || multiline(l))
                    || labels.iter().map(String::len).sum::<usize>() > 1024
                    || labels.iter().collect::<HashSet<_>>().len() != labels.len()
                {
                    return Err(Error::BadRequest);
                }
            }
            Self::JsonSchema { schema, patterns } => {
                if !schema.is_object() || !supported_schema(schema, patterns) {
                    return Err(Error::BadRequest);
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn schema(&self) -> Option<WireSchema<'_>> {
        match self {
            Self::JsonSchema { schema, .. } => Some(WireSchema::User(schema)),
            Self::Labels { labels } => Some(WireSchema::Labels(labels)),
            _ => None,
        }
    }

    pub fn validate<'a>(&'a self, text: &'a str) -> Result<Answer<'a>, Error> {
        let invalid = Error::InvalidOutput;
        if trim(text).is_empty() {
            return Err(invalid);
        }
        let mut answer = Answer {
            text,
            label: None,
            json: None,
        };
        match self {
            Self::Text => {}
            Self::Labels { labels } => {
                // Literal labels win, even when the label itself looks like JSON.
                let label = normalize_label(text, labels)
                    .or_else(|| {
                        let obj: Value = serde_json::from_str(clean_json(text)).ok()?;
                        if obj.as_object()?.len() != 1 {
                            return None;
                        }
                        normalize_label(obj["label"].as_str()?, labels)
                    })
                    .ok_or(invalid)?;
                answer.text = label;
                answer.label = Some(label);
            }
            Self::JsonObject | Self::JsonSchema { .. } => {
                let clean = clean_json(text);
                let value: Value = serde_json::from_str(clean).map_err(|_| invalid)?;
                let valid = match self {
                    Self::JsonSchema { schema, patterns } => {
                        matches_schema(schema, &value, patterns)
                    }
                    _ => value.is_object(),
                };
                if !valid {
                    return Err(invalid);
                }
                answer.text = clean;
                answer.json = Some(value);
            }
        }
        Ok(answer)
    }
}

// Deliberately small, offline schema subset. Reject unknown constraints before
// inference instead of silently weakening the requested output contract.
fn supported_schema(schema: &Value, patterns: &mut Patterns) -> bool {
    if schema.is_boolean() {
        return true;
    }
    let valid_type = |v: &Value| {
        matches!(
            v.as_str(),
            Some("object" | "array" | "string" | "integer" | "number" | "boolean" | "null")
        )
    };
    let Some(map) = schema.as_object() else {
        return false;
    };
    map.iter().all(|(key, v)| match key.as_str() {
        "title" | "description" => v.is_string(),
        "$schema" => matches!(
            v.as_str(),
            Some(
                "https://json-schema.org/draft/2020-12/schema"
                    | "https://json-schema.org/draft/2019-09/schema"
                    | "http://json-schema.org/draft-07/schema#"
                    | "http://json-schema.org/draft-04/schema#"
            )
        ),
        "type" => {
            valid_type(v)
                || v.as_array().is_some_and(|types| {
                    (1..=7).contains(&types.len()) && types.iter().all(valid_type)
                })
        }
        "minItems" | "maxItems" | "minLength" | "maxLength" => v.is_u64(),
        "minimum" | "maximum" => v.is_number(),
        "pattern" => {
            let Some(pattern) = v.as_str() else {
                return false;
            };
            if patterns.contains_key(pattern) {
                return true;
            }
            if patterns.len() >= 32 || pattern.len() > 1024 {
                return false;
            }
            let Ok(compiled) = RegexBuilder::new(pattern)
                .size_limit(32 * 1024)
                .nest_limit(32)
                .build()
            else {
                return false;
            };
            patterns.insert(pattern.into(), compiled);
            true
        }
        "properties" => v
            .as_object()
            .is_some_and(|p| p.values().all(|child| supported_schema(child, patterns))),
        "required" => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
        "additionalProperties" | "items" => supported_schema(v, patterns),
        "enum" => v.as_array().is_some_and(|a| (1..=256).contains(&a.len())),
        "const" => true,
        _ => false,
    })
}

fn matches_schema(schema: &Value, value: &Value, patterns: &Patterns) -> bool {
    if let Some(allow) = schema.as_bool() {
        return allow;
    }
    if schema["enum"]
        .as_array()
        .is_some_and(|set| !set.contains(value))
        || schema
            .get("const")
            .is_some_and(|constant| constant != value)
    {
        return false;
    }
    let typed = |t: &Value| match t.as_str() {
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("number") => value.is_number(),
        Some("integer") => value.as_f64().is_some_and(|n| n.fract() == 0.0),
        Some("boolean") => value.is_boolean(),
        Some("null") => value.is_null(),
        _ => false,
    };
    if let Some(types) = schema.get("type")
        && !(typed(types)
            || types
                .as_array()
                .is_some_and(|options| options.iter().any(typed)))
    {
        return false;
    }
    let within = |n: usize, min: &str, max: &str| {
        n as u64 >= schema[min].as_u64().unwrap_or(0)
            && n as u64 <= schema[max].as_u64().unwrap_or(u64::MAX)
    };
    if let Some(s) = value.as_str() {
        return within(s.chars().count(), "minLength", "maxLength")
            && schema["pattern"]
                .as_str()
                .is_none_or(|p| patterns.get(p).is_some_and(|re| re.is_match(s)));
    }
    if let Some(n) = value.as_f64() {
        return schema["minimum"].as_f64().is_none_or(|min| n >= min)
            && schema["maximum"].as_f64().is_none_or(|max| n <= max);
    }
    if let Some(obj) = value.as_object() {
        if let Some(keys) = schema["required"].as_array()
            && keys
                .iter()
                .any(|key| !obj.contains_key(key.as_str().unwrap()))
        {
            return false;
        }
        return obj.iter().all(|(key, v)| {
            if let Some(child) = schema["properties"].get(key) {
                return matches_schema(child, v, patterns);
            }
            match &schema["additionalProperties"] {
                Value::Bool(allow) => *allow,
                sub @ Value::Object(_) => matches_schema(sub, v, patterns),
                _ => true,
            }
        });
    }
    if let Some(items) = value.as_array() {
        return within(items.len(), "minItems", "maxItems")
            && schema.get("items").is_none_or(|rule| {
                items
                    .iter()
                    .all(|item| matches_schema(rule, item, patterns))
            });
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn labels_match_gateway_rules() {
        let labels = ["cat", "dog"].map(String::from);
        for raw in [
            "dog",
            " \"Dog.\" ",
            "'DOG'",
            "**dog.**",
            "`DoG`",
            "\u{feff}dog",
        ] {
            assert_eq!(normalize_label(raw, &labels), Some("dog"));
        }
        for raw in [
            "rabbit",
            "a dog",
            "dog\ncat",
            "DoG!",
            "dog..",
            "**'dog'**",
            "dog\u{85}",
            "\"",
        ] {
            assert_eq!(normalize_label(raw, &labels), None);
        }
        let labels = ["Dog", "dog", "**Dog**", "cat."].map(String::from);
        assert_eq!(normalize_label("DOG", &labels), None);
        assert_eq!(normalize_label("Dog", &labels), Some("Dog"));
        assert_eq!(normalize_label("**Dog**", &labels), Some("**Dog**"));
        assert_eq!(normalize_label("dog.", &labels), None);
        assert_eq!(normalize_label("CAT.", &labels), Some("cat."));
        let kelvin = ["K", "dog"].map(String::from);
        assert_eq!(normalize_label("k", &kelvin), Some("K"));
        let ambiguous = ["K", "K"].map(String::from);
        assert_eq!(normalize_label("k", &ambiguous), None);
    }

    #[test]
    fn labels_enforce_utf8_limits_and_extract_only_one_field() {
        for labels in [
            vec![],
            vec!["x".into(), " x ".into()],
            vec!["é".repeat(33)],
            vec!["x\ry".into()],
            (0..33).map(|i| i.to_string()).collect(),
            (0..20).map(|i| format!("{i:060}")).collect(),
        ] {
            assert!(Output::Labels { labels }.check().is_err());
        }
        let mut output = Output::Labels {
            labels: vec![" dog ".into()],
        };
        output.check().unwrap();
        assert_eq!(output.validate(r#"{"label":"Dog."}"#).unwrap().text, "dog");
        for raw in [
            r#"{"label":"dog","other":1}"#,
            r#"{"label":"rabbit"}"#,
            "rabbit",
        ] {
            assert!(matches!(output.validate(raw), Err(Error::InvalidOutput)));
        }
    }

    #[test]
    fn json_fences_are_whole_answer_only() {
        let raw = r#"{"cat": true}"#;
        for tag in ["", "JSON", "application/json"] {
            let fenced = format!(" ```{tag} \t\r\n {raw}\r\n``` ");
            let result = Output::JsonObject.validate(&fenced).unwrap();
            assert_eq!(result.json, Some(json!({"cat":true})));
            assert_eq!(result.text, raw);
        }
        for raw in [
            "[]",
            "null",
            "prefix {}",
            "{} suffix",
            "{",
            " ```js\n{}\n```",
        ] {
            assert!(Output::JsonObject.validate(raw).is_err());
        }
        assert!(Output::Text.validate("\t\n").is_err());
        assert_eq!(Output::Text.validate(" hi ").unwrap().text, " hi ");
    }

    #[test]
    fn schema_rejects_wrong_types_missing_properties_and_unknown_constraints() {
        let mut output = Output::JsonSchema {
            patterns: Patterns::new(),
            schema: json!({"type":"object",
            "required":["category","counts"], "additionalProperties":false,
            "properties":{"category":{"type":"string","enum":["dog","cat"]},
            "counts":{"type":"array","items":{"type":"integer"}}}}),
        };
        output.check().unwrap();
        assert!(
            output
                .validate(r#"{"category":"dog","counts":[1]}"#)
                .is_ok()
        );
        for raw in [
            r#"{"category":"dog"}"#,
            r#"{"category":"dog","counts":[0.2]}"#,
            r#"{"category":"rabbit","counts":[]}"#,
            r#"{"category":"dog","counts":[],"x":1}"#,
        ] {
            assert!(matches!(output.validate(raw), Err(Error::InvalidOutput)));
        }
        for schema in [
            json!({"$ref":"https://example.com/"}),
            json!({"type":"unknown"}),
            json!({"required":[5]}),
        ] {
            assert!(
                Output::JsonSchema {
                    schema,
                    patterns: Patterns::new()
                }
                .check()
                .is_err()
            );
        }
    }

    #[test]
    fn sdk_schema_handles_bounded_arrays_unicode_strings_and_optional_branches() {
        let mut output: Output = serde_json::from_value(json!({"kind":"json_schema",
            "schema":{"type":"array","minItems":1,"maxItems":2,
                "items":{"type":["string","integer"],"pattern":"^🐶", "minLength":2,"maxLength":3,
                    "minimum":0,"maximum":5}}}))
        .unwrap();
        output.check().unwrap();
        assert!(output.validate(r#"["🐶犬",5]"#).is_ok());
        for invalid in [
            r#"["🐶"]"#,
            r#"["dog"]"#,
            "[0,1,2]",
            "[6]",
            "[-1]",
            "[true]",
            "[]",
        ] {
            assert!(output.validate(invalid).is_err());
        }
        let mut output: Output = serde_json::from_value(json!({"kind":"json_schema",
            "schema":{"properties":{"optional":{"pattern":"["}}}}))
        .unwrap();
        assert!(output.check().is_err());
    }
}
