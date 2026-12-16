//! Bounded, ordered assembly. Keep the first transport buffer by reference.
//! Allocate a contiguous buffer only if the message crosses a chunk boundary.
use crate::{Error, backend::Kind, completion};
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Incoming};
use std::{borrow::Cow, ops::Range};

/// Only the projection of a complete JSON string can produce this span.
pub struct Quoted(Range<usize>);

#[derive(Default)]
pub struct Frame {
    first: Bytes,
    joined: Vec<u8>,
    start: usize,
}

impl Frame {
    pub async fn http(mut body: Incoming, limit: usize, reply: bool) -> Result<Self, ()> {
        let hint = body.size_hint().exact().unwrap_or(0).min(limit as u64) as usize;
        // Reserve output headroom only for multi-part model replies.
        let mut frame = Self {
            start: if reply { 160 } else { 0 },
            ..Self::default()
        };
        while let Some(part) = body.frame().await {
            if let Ok(chunk) = part.map_err(|_| ())?.into_data() {
                frame.push(chunk, limit, hint)?;
            }
        }
        Ok(frame)
    }

    pub fn push(&mut self, chunk: Bytes, limit: usize, hint: usize) -> Result<(), ()> {
        let len = self.bytes().len();
        if len > limit || chunk.len() > limit - len {
            return Err(());
        }
        if chunk.is_empty() {
            return Ok(());
        }
        if len == 0 {
            self.first = chunk;
        } else {
            if !self.first.is_empty() {
                // An untrusted size hint cannot force a full reservation on the first byte.
                let tail = if self.start == 0 { 0 } else { 80 };
                self.joined =
                    Vec::with_capacity(self.start + hint.min(limit).max(len + chunk.len()) + tail);
                self.joined.resize(self.start, 0);
                self.joined.extend_from_slice(&self.first);
                self.first = Bytes::new();
            }
            self.joined.extend_from_slice(&chunk);
        }
        Ok(())
    }

    pub fn bytes(&self) -> &[u8] {
        if self.joined.is_empty() {
            &self.first
        } else {
            &self.joined[self.start..]
        }
    }

    pub fn content(&self, kind: Kind) -> Result<(Cow<'_, str>, Option<Quoted>), Error> {
        let text = completion::parse(kind, self.bytes())?;
        // serde_json returns a borrowed &str only for a complete unescaped
        // string in the source. All escape decoding produces owned text.
        let span = match &text {
            Cow::Borrowed(value)
                if !self.joined.is_empty() && value.len() >= self.joined.len() / 2 =>
            {
                self.quoted(value)
            }
            _ => None,
        };
        Ok((text, span))
    }

    fn quoted(&self, text: &str) -> Option<Quoted> {
        // Addresses are used only to compute an index. Check the actual
        // slice and both delimiters before accepting it. No raw loads.
        let i = text
            .as_ptr()
            .addr()
            .checked_sub(self.joined.as_ptr().addr())?;
        let j = i.checked_add(text.len())?;
        let range = i.checked_sub(1)?..j.checked_add(1)?;
        let quoted = self.joined.get(range.clone())?;
        (quoted.first() == Some(&b'"')
            && quoted.last() == Some(&b'"')
            && std::ptr::eq(self.joined.get(i..j)?, text.as_bytes()))
        .then_some(Quoted(range))
    }

    // The borrow has ended. Only the final initialized response window is
    // exposed to the transport. Never grow a buffer for a large request ID.
    pub fn wrap(mut self, Quoted(range): Quoted, head: &[u8], tail: &[u8]) -> Bytes {
        if range.start < head.len() || self.joined.capacity() - range.end < tail.len() {
            let mut out = Vec::with_capacity(head.len() + range.len() + tail.len());
            out.extend_from_slice(head);
            out.extend_from_slice(&self.joined[range]);
            out.extend_from_slice(tail);
            return Bytes::from(out);
        }
        let start = range.start - head.len();
        // No upstream metadata is left alongside the output in the
        // transport's shared allocation.
        self.joined[..start].fill(0);
        self.joined[start..range.start].copy_from_slice(head);
        self.joined[range.end..].fill(0);
        self.joined.truncate(range.end);
        self.joined.extend_from_slice(tail);
        Bytes::from(self.joined).slice(start..)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assembled(text: &str) -> Frame {
        let mut frame = Frame {
            start: 160,
            ..Frame::default()
        };
        let data = serde_json::to_vec(&serde_json::json!({
            "ignored":"secret-start","message":{"content":text},"tail":"secret-end"
        }))
        .unwrap();
        for part in data.chunks(41) {
            frame
                .push(Bytes::copy_from_slice(part), 4096, data.len())
                .unwrap();
        }
        frame
    }

    #[test]
    fn joined_plain_answer_reuses_storage_but_never_forwards_metadata() {
        let text = "汉🦀".repeat(128);
        let frame = assembled(&text);
        let (content, span) = frame.content(Kind::Ollama).unwrap();
        assert_eq!(content, text);
        let start = content.as_ptr().addr();
        drop(content);
        assert!(frame.quoted(&text).is_none());
        let body = frame.wrap(span.unwrap(), b"[", b"]");
        assert_eq!(start, body[2..].as_ptr().addr());
        assert_eq!(body, format!(r#"["{text}"]"#));
    }

    #[test]
    fn escaped_small_and_overlong_headers_take_safe_paths() {
        for text in [
            "abc".to_owned(),
            r"a\b\c".repeat(160),
            "a\"b\"c".repeat(160),
        ] {
            let frame = assembled(&text);
            let (content, span) = frame.content(Kind::Ollama).unwrap();
            assert_eq!(content, text);
            assert!(span.is_none());
        }
        let text = "hello".repeat(200);
        let frame = assembled(&text);
        let span = frame.content(Kind::Ollama).unwrap().1.unwrap();
        let head = "x".repeat(4096);
        let body = frame.wrap(span, head.as_bytes(), b"<end>");
        assert_eq!(body, format!(r#"{head}"{text}"<end>"#));
    }

    #[test]
    fn single_chunk_shares_storage_and_overflow_is_atomic() {
        let mut frame = Frame::default();
        let one = Bytes::from_static(b"1234");
        let ptr = one.as_ptr();
        frame.push(one, 8, usize::MAX).unwrap();
        assert_eq!(ptr, frame.bytes().as_ptr());
        assert!(frame.push(Bytes::from_static(b"56789"), 8, 0).is_err());
        frame.push(Bytes::new(), 8, 0).unwrap();
        frame
            .push(Bytes::from_static(b"56"), 8, usize::MAX)
            .unwrap();
        frame.push(Bytes::from_static(b"78"), 8, 0).unwrap();
        assert_eq!(frame.bytes(), b"12345678");
        assert!(frame.push(Bytes::from_static(b"9"), 8, 0).is_err());
    }
}
