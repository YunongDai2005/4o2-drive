//! Q1. The host supplies authenticated manifests and durable transactions.
//! The local ring adapter fixes SHA-256 and Ed25519 for every verification.
use ring::{digest, signature};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Denied;
type Result<T> = core::result::Result<T, Denied>;

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Denied) }
}
fn be(a: &[u8], at: usize) -> usize {
    u16::from_be_bytes([a[at], a[at + 1]]) as usize
}
fn canonical(bits: &[u8], ticks: usize) -> bool {
    ticks != 0
        && ticks <= 65535
        && bits.len() == ticks.div_ceil(8)
        && (ticks & 7 == 0 || bits[bits.len() - 1] >> (ticks & 7) == 0)
}

/// Byte 0 is the stop flag. Rejections leave every bit intact.
pub fn mark(row: &mut [u8], ticks: usize, lo: usize, hi: usize) -> Result<()> {
    require(row.first() == Some(&0) && canonical(&row[1..], ticks) && lo < hi && hi <= ticks)?;
    let (a, b) = (1 + lo / 8, 1 + (hi - 1) / 8);
    let left = 255u8 << (lo & 7);
    let right = 255u8 >> ((8 - (hi & 7)) & 7);
    if a == b {
        require(row[a] & left & right == 0)?;
        row[a] |= left & right;
    } else {
        require((row[a] & left) | (row[b] & right) == 0 && row[a + 1..b].iter().all(|&x| x == 0))?;
        row[a] |= left;
        row[b] |= right;
        row[a + 1..b].fill(255);
    }
    Ok(())
}

pub struct Policy<'a> {
    raw: &'a [u8],
    id: [u8; 32],
    n: usize,
    f: usize,
    d: usize,
    m: usize,
    ticks: usize,
}

/// Stable store address. Never share a row between witnesses, routes or epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Book {
    Witness([u8; 32], u8),
    Executor([u8; 32], u8),
}

/// A synchronous host transaction. Return success ONLY after durable commit.
pub trait Store {
    fn edit(&mut self, key: Book, apply: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<()>;
}

pub struct Page {
    key: Book,
    ticks: usize,
    lo: usize,
    hi: usize,
}
impl Page {
    pub fn bounds(&self) -> (usize, usize) {
        (self.lo, self.hi)
    }
    pub fn take(&self, db: &mut impl Store, lo: usize, hi: usize) -> Result<()> {
        require(self.lo <= lo && hi <= self.hi)?;
        db.edit(self.key, |row| mark(row, self.ticks, lo, hi))
    }
}

impl<'a> Policy<'a> {
    /// This function validates the format. Authenticate the policy out of band.
    fn parse(raw: &'a [u8]) -> Result<Self> {
        require(raw.len() >= 30 && &raw[..4] == b"4Q01" && raw[4..20].iter().any(|&x| x != 0))?;
        let [n, f, d, m] = [24, 25, 26, 27].map(|i| raw[i] as usize);
        let ticks = be(raw, 28);
        require(
            (1..=12).contains(&n)
                && (1..=32).contains(&f)
                && (1..=4).contains(&d)
                && (1..=64).contains(&m)
                && ticks != 0
                && raw.len() == 30 + 32 * n + 2 * f + m * (34 + 4 * d),
        )?;
        let p = Self {
            raw,
            id: digest::digest(&digest::SHA256, raw)
                .as_ref()
                .try_into()
                .map_err(|_| Denied)?,
            n,
            f,
            d,
            m,
            ticks,
        };
        for i in 0..n {
            require(p.key(i).iter().any(|&x| x != 0) && (0..i).all(|j| p.key(j) != p.key(i)))?;
        }
        for i in 0..f {
            require(p.fault(i) < 1 << n && (i == 0 || p.fault(i - 1) < p.fault(i)))?;
        }
        let mut used = 0;
        for r in 0..m {
            let q = p.mask(r);
            require(
                (0..f).all(|i| q & !p.fault(i) != 0)
                    && p.scope(r).iter().any(|&x| x != 0)
                    && (0..d).any(|j| p.cost(r, j) != 0),
            )?;
            used |= q;
        }
        require(used == (1 << n) - 1)?;
        Ok(p)
    }
    pub fn id(&self) -> [u8; 32] {
        self.id
    }
    pub fn row_size(&self) -> usize {
        1 + self.ticks.div_ceil(8)
    }
    fn key(&self, i: usize) -> &[u8] {
        &self.raw[30 + i * 32..62 + i * 32]
    }
    fn fault(&self, i: usize) -> usize {
        be(self.raw, 30 + 32 * self.n + 2 * i)
    }
    fn at(&self, r: usize) -> usize {
        30 + 32 * self.n + 2 * self.f + r * (34 + 4 * self.d)
    }
    fn mask(&self, r: usize) -> usize {
        be(self.raw, self.at(r))
    }
    fn scope(&self, r: usize) -> &[u8] {
        let a = self.at(r) + 2;
        &self.raw[a..a + 32]
    }
    fn cost(&self, r: usize, j: usize) -> u64 {
        let a = self.at(r) + 34 + 4 * j;
        ((be(self.raw, a) << 16) | be(self.raw, a + 2)) as u64
    }
    fn range(&self, h: &[u8]) -> Result<(usize, usize, usize)> {
        require(h.len() == 5)?;
        let (r, lo, hi) = (h[0] as usize, be(h, 1), be(h, 3));
        require(r < self.m && lo < hi && hi <= self.ticks)?;
        Ok((r, lo, hi))
    }
    fn transcript(&self, out: &mut [u8], tag: u8, i: usize) {
        out[..4].copy_from_slice(&[52, 81, 1, tag]);
        out[4..36].copy_from_slice(&self.id);
        out[36] = i as u8;
    }
    /// Returns bytes to sign with the indicated witness key AFTER the edit committed.
    pub fn vote(&self, db: &mut impl Store, i: usize, header: &[u8]) -> Result<[u8; 42]> {
        let (r, lo, hi) = self.range(header)?;
        require(i < self.n && self.mask(r) & (1 << i) != 0)?;
        db.edit(Book::Witness(self.id, i as u8), |row| {
            mark(row, self.ticks, lo, hi)
        })?;
        let mut out = [0; 42];
        self.transcript(&mut out, b'V', i);
        out[37..].copy_from_slice(header);
        Ok(out)
    }
    /// On success sign out, then send out[36..] followed by the signature.
    pub fn stop(&self, db: &mut impl Store, i: usize, out: &mut [u8]) -> Result<()> {
        require(i < self.n && out.len() == 36 + self.row_size())?;
        db.edit(Book::Witness(self.id, i as u8), |row| {
            require(!row.is_empty() && row[0] <= 1 && canonical(&row[1..], self.ticks))?;
            row[0] = 1;
            out[37..].copy_from_slice(&row[1..]);
            Ok(())
        })?;
        self.transcript(out, b'S', i);
        Ok(())
    }
    /// Verify every signature against the installed route and scope.
    pub fn page(&self, route: u8, scope: &[u8; 32], packet: &[u8]) -> Result<Page> {
        let header = packet.get(..5).ok_or(Denied)?;
        let (r, lo, hi) = self.range(header)?;
        let q = self.mask(r);
        require(
            r == route as usize
                && self.scope(r) == scope
                && packet.len() == 5 + 64 * q.count_ones() as usize,
        )?;
        let mut at = 5;
        let mut msg = [0; 42];
        msg[37..].copy_from_slice(header);
        for i in 0..self.n {
            if q & (1 << i) != 0 {
                self.transcript(&mut msg, b'V', i);
                require(verify(self.key(i), &msg, &packet[at..at + 64]))?;
                at += 64;
            }
        }
        Ok(Page {
            key: Book::Executor(self.id, route),
            ticks: self.ticks,
            lo,
            hi,
        })
    }
}

impl Policy<'_> {
    /// Sizes for (out in u64s, work in u64s, signed message scratch in bytes).
    pub fn sizes(&self) -> (usize, usize, usize) {
        (self.d * self.f, 1 << self.n, 36 + self.row_size())
    }
    /// Cold path. Only use out after success. Empty reports compute initial funding.
    pub fn exposure(
        &self,
        reports: &[&[u8]],
        out: &mut [u64],
        dp: &mut [u64],
        msg: &mut [u8],
    ) -> Result<()> {
        let (outputs, states, space) = self.sizes();
        require(
            reports.len() <= self.n
                && out.len() == outputs
                && dp.len() >= states
                && msg.len() >= space,
        )?;
        let msg = &mut msg[..space];
        let mut maps = [None; 12];
        for &report in reports {
            require(report.len() == 64 + self.row_size())?;
            let i = report[0] as usize;
            let (head, sig) = report.split_at(self.row_size());
            require(i < self.n && maps[i].is_none() && canonical(&head[1..], self.ticks))?;
            self.transcript(msg, b'S', i);
            msg[37..].copy_from_slice(&head[1..]);
            require(verify(self.key(i), msg, sig))?;
            maps[i] = Some(&head[1..]);
        }
        dp[0] = 0;
        for f in 0..self.f {
            let honest = states - 1 - self.fault(f);
            let mut cores = [0usize; 64];
            for (r, h) in cores[..self.m].iter_mut().enumerate() {
                *h = self.mask(r) & honest;
            }
            for j in 0..self.d {
                // Independent recurrence: try every core contained in S.
                for s in 1..states {
                    if s & !honest != 0 {
                        continue;
                    }
                    let mut best = 0;
                    for (r, &h) in cores[..self.m].iter().enumerate() {
                        if s & h == h {
                            best = best.max(dp[s ^ h] + self.cost(r, j));
                        }
                    }
                    dp[s] = best;
                }
                let mut sum = 0;
                if reports.is_empty() {
                    sum = dp[honest] * self.ticks as u64;
                } else {
                    for t in 0..self.ticks {
                        let mut s = honest;
                        for (i, bits) in maps[..self.n].iter().enumerate() {
                            if let Some(b) = bits
                                && b[t / 8] & (1 << (t & 7)) == 0
                            {
                                s &= !(1 << i);
                            }
                        }
                        sum += dp[s];
                    }
                }
                out[f * self.d + j] = sum;
            }
        }
        Ok(())
    }
}

/// The policy must come from the trusted installer.
pub fn pin(raw: &[u8]) -> Result<Policy<'_>> {
    Policy::parse(raw)
}

pub fn verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(msg, sig)
        .is_ok()
}
pub fn page(p: &Policy<'_>, route: u8, scope: &[u8; 32], proof: &[u8]) -> Result<Page> {
    p.page(route, scope, proof)
}

/// One host instance. Do not persist or clone volatile rights.
pub struct Credit(usize);
impl Credit {
    pub fn prepay(page: &Page, db: &mut impl Store, lo: usize, hi: usize) -> Result<Self> {
        page.take(db, lo, hi)?;
        Ok(Self(hi - lo))
    }
    pub fn admit(&mut self) -> Result<()> {
        self.0 = self.0.checked_sub(1).ok_or(Denied)?;
        Ok(())
    }
}
