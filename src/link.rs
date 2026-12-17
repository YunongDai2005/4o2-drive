//! Origin-scoped attachment. No grant list or application data on disk.
//! Enrollment is either owner-confirmed loopback or an atomic, expiring
//! invitation redeemed inside a certificate-pinned WebTransport session.
use crate::{
    Drive, Error,
    state::{State, random, valid_origin},
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::hmac::{self, HMAC_SHA256, Key, Tag};
use serde::{Deserialize, Serialize};
use std::{
    io::{IsTerminal, stdin},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use tokio::sync::oneshot;

#[derive(Serialize, Deserialize)]
pub struct Invitation {
    origin: String,
    until: i64,
    digest: String,
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

// This key never authenticates an ordinary bearer request. Bind the app,
// selected engine and transport even when several origins are allowed.
fn app_key(state: &State, origin: &str, wt: bool) -> Result<Tag, Error> {
    let c = &state.config;
    let allowed = if origin.is_empty() {
        !wt
    } else {
        c.allows(origin) && trusted(origin)
    };
    if !allowed || state.link_key.is_empty() {
        return Err(Error::OriginDenied);
    }
    let scope = serde_json::to_vec(&(
        "4o2-link.v2",
        &state.device_id,
        &state.token,
        origin,
        wt,
        c.backend,
        &c.upstream_url,
        &c.model,
    ))
    .map_err(|_| Error::Unauthorized)?;
    Ok(hmac::sign(
        &Key::new(HMAC_SHA256, state.link_key.as_bytes()),
        &scope,
    ))
}

fn trusted(origin: &str) -> bool {
    !origin.contains('*')
        && valid_origin(origin)
        && (origin.starts_with("https://")
            || ["http://localhost", "http://127.0.0.1", "http://[::1]"]
                .iter()
                .any(|s| {
                    origin
                        .strip_prefix(s)
                        .is_some_and(|v| v.is_empty() || v.starts_with(':'))
                }))
}

fn mac(key: &Tag, domain: u8, data: &[u8]) -> Tag {
    let mut h = hmac::Context::with_key(&Key::new(HMAC_SHA256, key.as_ref()));
    h.update(&[domain]);
    h.update(data);
    h.sign()
}

// A native caller already owns the private profile. Give it a challenge,
// expected server answer and single operation proof, without the root key.
pub fn ticket(state: &State) -> Result<()> {
    ensure!(
        !std::io::stdout().is_terminal(),
        "use the CLI --local option"
    );
    let key =
        app_key(state, "", false).map_err(|_| anyhow::anyhow!("restart Drive with V2 links"))?;
    let op = if state.config.backend == crate::backend::Kind::Raw {
        2
    } else {
        1
    };
    let mut nonce = random::<19>()?;
    nonce[..4].copy_from_slice(&(now() as u32).to_be_bytes());
    let challenge = [nonce.as_slice(), &state.boot].concat();
    let proof = [nonce.as_slice(), mac(&key, op, &challenge).as_ref()].concat();
    println!(
        "{}",
        serde_json::json!({
            "base": format!("http://{}", state.config.http_bind),
            "token": format!("lnk_{}", B64.encode(proof)),
            "answer": B64.encode([state.boot.as_slice(), mac(&key, 0, &challenge).as_ref()].concat()),
            "name": if op == 2 { "bytes" } else { "text" }
        })
    );
    Ok(())
}

pub fn invite(state: &mut State, origin: &str) -> Result<String> {
    let key = app_key(state, origin, true)
        .map_err(|_| anyhow::anyhow!("use an allowed exact app origin with a running V2 Drive"))?;
    let addr = state.config.wt_bind;
    let ip = match addr.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => ip,
        _ => state.address(),
    };
    ensure!(
        addr.is_ipv4() && (ip.is_loopback() || ip.is_private() || ip.is_link_local()),
        "select a local IPv4 address"
    );
    state.enable_window()?;
    let mut code = ip.octets().to_vec();
    code.extend_from_slice(&addr.port().to_be_bytes());
    code.extend_from_slice(&state.pins()?[..32]);
    code.extend_from_slice(&random::<19>()?);
    state.invitation = Some(Invitation {
        origin: origin.into(),
        until: now() + 120,
        digest: B64.encode(mac(&key, 3, &code[6..])),
    });
    Ok(format!("4d_{}", B64.encode(code)))
}

// Only a live comparison can consume a line. Keep draining the terminal
// between requests, including after an HTTP disconnect or approval timeout.
type Prompt = Arc<Mutex<Option<oneshot::Sender<bool>>>>;

pub struct Links {
    confirm: Option<Prompt>,
    // Only replay tags for the short proof lifetime, shared by all sockets.
    seen: Mutex<Vec<(i64, [u8; 16])>>,
}

impl Links {
    pub fn new(confirm: bool) -> Result<Self> {
        ensure!(
            !confirm || stdin().is_terminal(),
            "use --confirm in a terminal"
        );
        let prompt: Prompt = Arc::default();
        if confirm {
            let pending = prompt.clone();
            std::thread::Builder::new().spawn(move || {
                let mut line = String::new();
                while let Ok(1..) = stdin().read_line(&mut line) {
                    let Ok(mut current) = pending.lock() else {
                        break;
                    };
                    if let Some(tx) = current.take() {
                        let _ = tx.send(matches!(line.as_str(), "\n" | "\r\n"));
                    }
                    line.clear();
                }
            })?;
        }
        Ok(Self {
            confirm: confirm.then_some(prompt),
            seen: Mutex::default(),
        })
    }

    async fn approve(&self, origin: &str, code: &[u8]) -> Result<(), Error> {
        if code.len() != 6 || !code.iter().all(u8::is_ascii_digit) {
            return Err(Error::BadRequest);
        }
        let (tx, rx) = oneshot::channel();
        {
            let prompt = self.confirm.as_ref().ok_or(Error::OriginDenied)?;
            let mut pending = prompt.lock().map_err(|_| Error::Unauthorized)?;
            if pending.as_ref().is_some_and(|tx| !tx.is_closed()) {
                return Err(Error::Busy);
            }
            let code = std::str::from_utf8(code).map_err(|_| Error::BadRequest)?;
            eprintln!(
                "Allow {origin} to use this engine? Press Return only if {code} matches your app. Type n then Return to decline. Expires in 60 s."
            );
            *pending = Some(tx);
        }
        match tokio::time::timeout(Duration::from_secs(60), rx).await {
            Ok(Ok(true)) => Ok(()),
            _ => Err(Error::Unauthorized),
        }
    }

    // Proof = UTC seconds (4 BE) || random (8) || pin cursor (7) || MAC (32).
    // Domain 0 proves the listener, 1 and 2 authorize one text or byte call. Domain 4 only reads the engine kind.
    pub fn verify(
        &self,
        state: &State,
        origin: &str,
        wt: bool,
        op: u8,
        proof: &[u8],
    ) -> Result<(), Error> {
        if proof.len() != 51 || !matches!(op, 1 | 2 | 4) {
            return Err(Error::Unauthorized);
        }
        let key = app_key(state, origin, wt)?;
        let at = u32::from_be_bytes(proof[..4].try_into().unwrap()) as i64;
        let time = now();
        // Bind cleartext loopback permits to this specific server run.
        let nonce = &proof[..19];
        let signed = if wt {
            mac(&key, op, nonce)
        } else {
            mac(&key, op, &[nonce, &state.boot].concat())
        };
        if (time - at).abs() > 60 || !bool::from(signed.as_ref().ct_eq(&proof[19..])) {
            return Err(Error::Unauthorized);
        }
        let mut seen = self.seen.lock().map_err(|_| Error::Unauthorized)?;
        seen.retain(|(expiry, _)| *expiry >= time);
        if seen.iter().any(|(_, tag)| tag == &proof[19..35]) {
            return Err(Error::Unauthorized);
        }
        if seen.len() >= 4096 {
            return Err(Error::Busy);
        }
        seen.push((at + 60, proof[19..35].try_into().unwrap()));
        Ok(())
    }
}

impl Drive {
    pub async fn local_link(
        &self,
        origin: &str,
        claim: bool,
        data: &[u8],
    ) -> Result<hyper::body::Bytes, Error> {
        let state = self.snapshot().await?;
        // W requests loopback QUIC. The server can also be bound exclusively
        // to a LAN address, in which case this local link uses plain loopback.
        let addr = state.config.wt_bind;
        let size = if claim { 6 } else { 19 };
        let request = data.strip_suffix(b"W").filter(|v| v.len() == size);
        let wt = request.is_some()
            && addr.is_ipv4()
            && (addr.ip().is_unspecified() || addr.ip() == std::net::Ipv4Addr::LOCALHOST);
        let key = app_key(&state, origin, wt)?;
        let data = request.unwrap_or(data);
        let mut reply = Vec::new();
        if claim {
            self.links.approve(origin, data).await?;
            let current = app_key(&self.snapshot().await?, origin, wt)?;
            if !bool::from(key.as_ref().ct_eq(current.as_ref())) {
                return Err(Error::Unauthorized);
            }
            reply.extend_from_slice(key.as_ref());
        } else if data.len() != 19 {
            return Err(Error::BadRequest);
        }
        if wt {
            reply.extend_from_slice(&addr.port().to_be_bytes());
            reply.extend(state.pins().map_err(|_| Error::Unauthorized)?);
        } else if !claim {
            reply.extend_from_slice(&state.boot);
        }
        if !claim {
            let tag = mac(&key, 0, &[data, &reply].concat());
            reply.extend_from_slice(tag.as_ref());
        }
        Ok(reply.into())
    }

    pub async fn redeem(&self, origin: &str, ticket: &[u8]) -> Result<Vec<u8>, Error> {
        let store = self.store.clone();
        let origin = origin.to_owned();
        let ticket = ticket.to_vec();
        let state = self.snapshot().await?;
        tokio::task::spawn_blocking(move || {
            let _lock = store.lock_updates().map_err(|_| Error::Unauthorized)?;
            let mut fresh = store.load().map_err(|_| Error::Unauthorized)?;
            let invite = fresh.invitation.take().ok_or(Error::Unauthorized)?;
            let key = app_key(&fresh, &origin, true)?;
            if fresh.device_id != state.device_id
                || fresh.config != state.config
                || invite.until <= now()
                || invite.origin != origin
                || !bool::from(
                    invite
                        .digest
                        .as_bytes()
                        .ct_eq(B64.encode(mac(&key, 3, &ticket)).as_bytes()),
                )
            {
                return Err(Error::Unauthorized);
            }
            let mut grant = key.as_ref().to_vec();
            grant.extend(fresh.pins().map_err(|_| Error::Unauthorized)?);
            store.save(&fresh).map_err(|_| Error::Unauthorized)?;
            Ok(grant)
        })
        .await
        .map_err(|_| Error::Unauthorized)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ORIGIN: &str = "https://4o2.org";

    #[test]
    fn scoped_proofs_expire_and_revoke() {
        let mut state = State::new().unwrap();
        state.start_links().unwrap();
        let links = Links::new(false).unwrap();
        let key = app_key(&state, ORIGIN, true).unwrap();
        let proof = |at: i64| {
            let mut nonce = random::<19>().unwrap();
            nonce[..4].copy_from_slice(&(at as u32).to_be_bytes());
            [nonce.as_slice(), mac(&key, 1, &nonce).as_ref()].concat()
        };
        let check = |s: &State, p: &[u8]| links.verify(s, ORIGIN, true, 1, p);
        for at in [now() - 62, now() + 62] {
            assert_eq!(check(&state, &proof(at)), Err(Error::Unauthorized));
        }
        let p = proof(now());
        assert!(
            links
                .verify(&state, "http://localhost:3000", true, 1, &p)
                .is_err()
        );
        assert!(links.verify(&state, ORIGIN, false, 1, &p).is_err());
        assert!(links.verify(&state, ORIGIN, true, 2, &p).is_err());
        assert!(links.verify(&state, ORIGIN, true, 1, &p[..50]).is_err());
        assert!(check(&state, &p).is_ok());
        assert_eq!(check(&state, &p), Err(Error::Unauthorized));
        let p = proof(now());
        state.config.model.push('a');
        assert!(check(&state, &p).is_err());
        state.config.model.pop();
        state.start_links().unwrap();
        assert!(check(&state, &p).is_ok());
        state.rotate_token().unwrap();
        assert!(check(&state, &proof(now())).is_err());
    }

    #[test]
    fn only_concrete_trustworthy_origins_can_enrol() {
        let mut state = State::new().unwrap();
        state.start_links().unwrap();
        state
            .config
            .allowed_origins
            .push("http://example.test".to_string());
        for origin in [
            "",
            "*",
            "null",
            "http://localhost:*",
            "http://example.test",
            "https://4o2.org/",
            "https://other.test",
        ] {
            assert!(invite(&mut state, origin).is_err());
        }
        assert!(state.invitation.is_none());
    }
}
