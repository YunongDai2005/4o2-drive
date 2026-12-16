//! Project only the contracted fields of a completion. Every value, including
//! unselected choices and metadata, still goes through serde_json's ordinary
//! JSON, UTF-8, numeric and nesting checks.
use crate::{Error, backend::Kind};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use std::{borrow::Cow, fmt};

pub fn object(bytes: &[u8]) -> Result<Value, Error> {
    let json: Value = serde_json::from_slice(bytes).map_err(|_| Error::Backend)?;
    if !json.is_object() || !json["error"].is_null() {
        return Err(Error::Backend);
    }
    Ok(json)
}

pub fn parse(kind: Kind, bytes: &[u8]) -> Result<Cow<'_, str>, Error> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let selected = Read::Root(kind)
        .deserialize(&mut json)
        .map_err(|_| Error::Backend)?;
    json.end().map_err(|_| Error::Backend)?;
    match selected {
        Part::Text(text) => Ok(text),
        Part::Invalid => Err(Error::InvalidOutput),
        _ => Err(Error::Backend),
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum Key {
    Error,
    Done,
    DoneReason,
    Choices,
    FinishReason,
    Message,
    Content,
    Refusal,
    ToolCalls,
    #[serde(other)]
    Extra,
}

#[derive(Clone, Copy)]
enum Read {
    Root(Kind),
    Choices,
    Choice,
    Message,
    String,
    // Validate, keeping only the scalar distinctions needed by v1.
    Other,
}

enum Part<'a> {
    Other,
    Null,
    False,
    NonemptyArray,
    Text(Cow<'a, str>),
    Invalid,
}

impl<'de> DeserializeSeed<'de> for Read {
    type Value = Part<'de>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Read {
    type Value = Part<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        use Kind::{Ollama, OpenaiCompat};
        use Read::*;
        // Assign each property independently, including replacement by an
        // invalid value. This preserves Value's last-key-wins semantics.
        let (mut backend_error, mut unfinished, mut bad_reason, mut refusal, mut tools) =
            (false, false, false, false, false);
        let mut answer = Part::Other;
        while let Some(key) = map.next_key::<Key>()? {
            match (self, key) {
                (Root(_), Key::Error) => {
                    backend_error = !matches!(map.next_value_seed(Other)?, Part::Null)
                }
                (Root(Ollama), Key::Done) => {
                    unfinished = matches!(map.next_value_seed(Other)?, Part::False)
                }
                (Root(Ollama), Key::DoneReason) | (Choice, Key::FinishReason) => {
                    bad_reason = match map.next_value_seed(String)? {
                        Part::Null => false,
                        Part::Text(s) => {
                            !matches!(s.as_ref(), "stop" | "end_turn" | "stop_sequence")
                        }
                        _ => true,
                    }
                }
                (Root(OpenaiCompat), Key::Choices) => answer = map.next_value_seed(Choices)?,
                (Root(Ollama) | Choice, Key::Message) => answer = map.next_value_seed(Message)?,
                (Message, Key::Content) => answer = map.next_value_seed(String)?,
                (Message, Key::Refusal) => {
                    refusal = !matches!(map.next_value_seed(Other)?, Part::Null)
                }
                (Message, Key::ToolCalls) => {
                    tools = matches!(map.next_value_seed(Other)?, Part::NonemptyArray)
                }
                _ => {
                    map.next_value_seed(Other)?;
                }
            }
        }
        if backend_error || !matches!(self, Root(_) | Choice | Message) {
            return Ok(Part::Other);
        }
        if unfinished || bad_reason || refusal || tools || !matches!(answer, Part::Text(_)) {
            return Ok(Part::Invalid);
        }
        Ok(answer)
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
        let choices = matches!(self, Self::Choices);
        let Some(first) =
            seq.next_element_seed(if choices { Self::Choice } else { Self::Other })?
        else {
            return Ok(Part::Other);
        };
        while seq.next_element_seed(Self::Other)?.is_some() {}
        Ok(if choices { first } else { Part::NonemptyArray })
    }

    fn visit_borrowed_str<E>(self, s: &'de str) -> Result<Self::Value, E> {
        Ok(if matches!(self, Self::String) {
            Part::Text(Cow::Borrowed(s))
        } else {
            Part::Other
        })
    }
    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E> {
        Ok(if matches!(self, Self::String) {
            Part::Text(Cow::Owned(s.to_owned()))
        } else {
            Part::Other
        })
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Part::Null)
    }
    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(if value { Part::Other } else { Part::False })
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(Part::Other)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(Part::Other)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Part::Other)
    }
}

#[cfg(test)]
mod tests;
