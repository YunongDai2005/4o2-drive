//! Prefix settlement for an ordered, message-delimited output stream.
//! The host admits the operation once and supplies distinct, pinned Ed25519 keys.
mod curve;
pub use curve::{Cursor, Curve};
use ring::{
    digest,
    signature::{self, Ed25519KeyPair, KeyPair},
};

pub const HEADER: usize = 65;
pub const PROOF: usize = 165;
pub const ACK: usize = 64;
pub type Proof = [u8; PROOF];
pub type Header = [u8; HEADER];

#[derive(Debug, PartialEq, Eq)]
pub struct Error;
pub type Result<T> = std::result::Result<T, Error>;
fn ensure(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error) }
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = digest::Context::new(&digest::SHA256);
    for p in parts {
        h.update(p);
    }
    let mut out = [0; 32];
    out.copy_from_slice(h.finish().as_ref());
    out
}

#[derive(Debug, PartialEq, Eq)]
pub struct Claim {
    pub count: u32,
    pub complete: bool,
    pub amount: u32,
}

pub struct Contract {
    id: [u8; 32],
    caller: [u8; 32],
    supplier: [u8; 32],
    curve: Curve,
}

impl Contract {
    pub fn bind(
        wire: &[u8],
        operation: &[u8; 32],
        caller: [u8; 32],
        supplier: [u8; 32],
    ) -> Result<Self> {
        let curve = Curve::decode(wire)?;
        ensure(caller != supplier)?;
        curve.cursor()?;
        let id = hash(&[b"4O2/Prefix/1\0", operation, &caller, &supplier, wire]);
        Ok(Self {
            id,
            caller,
            supplier,
            curve,
        })
    }
    pub fn id(&self) -> [u8; 32] {
        self.id
    }
    pub fn curve(&self) -> &Curve {
        &self.curve
    }
    fn message(&self, role: u8, p: &Proof) -> [u8; 70] {
        let mut m = [0; 70];
        m[0] = role;
        m[1..33].copy_from_slice(&self.id);
        m[33..].copy_from_slice(&p[..37]);
        m
    }
    fn describe(&self, p: &Proof) -> Result<Claim> {
        let count = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
        let complete = p[0] == 1;
        let t = &self.curve;
        let x = count.div_ceil(t.quantum);
        ensure(
            p[0] <= 1
                && (complete || (count > 0 && x < t.ceiling() && count.is_multiple_of(t.quantum))),
        )?;
        let amount = t.amount(x, complete)?;
        Ok(Claim {
            count,
            complete,
            amount,
        })
    }
    fn verify(&self, p: &Proof, role: u8) -> Result<()> {
        let (key, sig) = if role == b'S' {
            (&self.supplier, &p[37..101])
        } else {
            (&self.caller, &p[101..])
        };
        signature::UnparsedPublicKey::new(&signature::ED25519, key)
            .verify(&self.message(role, p), sig)
            .map_err(|_| Error)
    }
    /// Verify one metadata certificate without fetching a stream or plaintext.
    pub fn inspect(&self, raw: &[u8]) -> Result<Claim> {
        let p: &Proof = raw.try_into().map_err(|_| Error)?;
        let claim = self.describe(p)?;
        self.verify(p, b'S')?;
        self.verify(p, b'C')?;
        Ok(claim)
    }
    pub fn sender<'a>(&'a self, key: &'a Ed25519KeyPair) -> Result<Sender<'a>> {
        ensure(key.public_key().as_ref() == self.supplier)?;
        Ok(Sender {
            state: State::new(self, key)?,
            pending: None,
            unsaved: 0,
        })
    }
    pub fn receiver<'a>(&'a self, key: &'a Ed25519KeyPair) -> Result<Receiver<'a>> {
        ensure(key.public_key().as_ref() == self.caller)?;
        Ok(Receiver {
            state: State::new(self, key)?,
        })
    }

    /// Opt-in Drive path for an already assembled reply. Borrow each range
    /// from the existing Bytes. Dropping this future cancels new releases.
    /// The host fences before writes and supplies a durable metadata sink.
    pub async fn send_buffered(
        &self,
        key: &Ed25519KeyPair,
        reply: &[u8],
        mut exchange: impl AsyncFnMut(Header, &[u8]) -> Result<[u8; ACK]>,
        mut persist: impl AsyncFnMut(Proof) -> Result<()>,
    ) -> Result<Proof> {
        let mut tx = self.sender(key)?;
        let length = u32::try_from(reply.len()).map_err(|_| Error)?;
        self.curve
            .amount(length.div_ceil(self.curve.quantum), true)?;
        let mut rest = reply;
        loop {
            let (body, tail) = rest.split_at(rest.len().min(tx.capacity()));
            let header = tx.frame(body, tail.is_empty())?;
            let ack = exchange(header, body).await?;
            let (proof, save) = tx.verified(&ack)?;
            if save {
                persist(proof).await?;
            }
            if tail.is_empty() {
                return Ok(proof);
            }
            tx.state.stopped = false;
            rest = tail;
        }
    }
}

struct State<'a> {
    contract: &'a Contract,
    key: &'a Ed25519KeyPair,
    root: [u8; 32],
    count: u32,
    plan: Cursor<'a>,
    stopped: bool,
}
impl<'a> State<'a> {
    fn new(contract: &'a Contract, key: &'a Ed25519KeyPair) -> Result<Self> {
        Ok(Self {
            contract,
            key,
            root: contract.id,
            count: 0,
            plan: contract.curve.cursor()?,
            stopped: false,
        })
    }
    fn capacity(&self) -> usize {
        if self.stopped {
            0
        } else {
            (self.plan.limit() * self.contract.curve.quantum - self.count) as usize
        }
    }
    // Failure seals the endpoint. Caller lends only the current payload.
    fn record(&mut self, data: &[u8], kind: u8) -> Result<(Proof, Claim)> {
        let available = self.capacity();
        ensure(!self.stopped)?;
        self.stopped = true;
        ensure(data.len() <= available)?;
        let mut p = [0; PROOF];
        p[0] = kind;
        self.count += data.len() as u32;
        p[1..5].copy_from_slice(&self.count.to_be_bytes());
        let claim = self.contract.describe(&p)?;
        if !claim.complete {
            self.plan.step(self.count / self.contract.curve.quantum)?;
        }
        self.root = hash(&[&self.root, data]);
        p[5..37].copy_from_slice(&self.root);
        Ok((p, claim))
    }
}

/// Drive side. Transmit exactly the immutable bytes passed to frame, after the
/// returned header. An external cancellation simply drops the endpoint.
pub struct Sender<'a> {
    state: State<'a>,
    pending: Option<Proof>,
    unsaved: usize,
}
impl Sender<'_> {
    pub fn capacity(&self) -> usize {
        self.state.capacity()
    }
    pub fn frame(&mut self, data: &[u8], complete: bool) -> Result<Header> {
        let (mut p, _) = self.state.record(data, u8::from(complete))?;
        let sig = self.state.key.sign(&self.state.contract.message(b'S', &p));
        p[37..101].copy_from_slice(sig.as_ref());
        let mut header = [0; HEADER];
        header[0] = p[0];
        header[1..].copy_from_slice(sig.as_ref());
        self.pending = Some(p);
        Ok(header)
    }

    /// The callback must return true only after a durable replace or an
    /// equivalent irrevocable acceptance. Never advance after a failed save.
    pub fn acknowledge(
        &mut self,
        signature: &[u8],
        save: impl FnOnce(&Proof) -> bool,
    ) -> Result<Proof> {
        let (p, required) = self.verified(signature)?;
        if required {
            ensure(save(&p))?;
        }
        self.state.stopped = p[0] == 1;
        Ok(p)
    }

    fn verified(&mut self, signature: &[u8]) -> Result<(Proof, bool)> {
        let mut p = self.pending.take().ok_or(Error)?;
        ensure(signature.len() == ACK)?;
        p[101..].copy_from_slice(signature);
        self.state.contract.verify(&p, b'C')?;
        self.unsaved += 1;
        let required = self.unsaved > self.state.contract.curve.lag || p[0] == 1;
        if required {
            self.unsaved = 0;
        }
        Ok((p, required))
    }
}

pub struct Receiver<'a> {
    state: State<'a>,
}
impl Receiver<'_> {
    pub fn capacity(&self) -> usize {
        self.state.capacity()
    }
    /// Approve the authenticated bytes and price before signing. Send only
    /// proof[101..] back on this ordered stream.
    pub fn accept(
        &mut self,
        header: &Header,
        data: &[u8],
        approve: impl FnOnce(&[u8], &Claim) -> bool,
    ) -> Result<Proof> {
        let (mut p, claim) = self.state.record(data, header[0])?;
        p[37..101].copy_from_slice(&header[1..]);
        self.state.contract.verify(&p, b'S')?;
        ensure(approve(data, &claim))?;
        let sig = self.state.key.sign(&self.state.contract.message(b'C', &p));
        p[101..].copy_from_slice(sig.as_ref());
        self.state.stopped = claim.complete;
        Ok(p)
    }
}
