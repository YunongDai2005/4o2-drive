use super::{Error, Result, ensure};

#[derive(Debug)]
struct Band {
    start: u32,
    end: u32,
    rate: u32,
    add: i32,
    base: u32,
    top: u32,
    after: u32,
}

/// A validated, monotone marginal tariff with signed completion adjustments.
#[derive(Debug)]
pub struct Curve {
    pub(super) quantum: u32,
    span: u32,
    pub(super) minimum: u32,
    pub(super) lag: usize,
    ahead: u32,
    loss: u32,
    n: u32,
    bands: Vec<Band>,
    required: u32,
}

impl Curve {
    /// Six big-endian u32 fields followed by one to 32 (u32,u32,i32) bands.
    pub fn decode(wire: &[u8]) -> Result<Self> {
        ensure((36..=408).contains(&wire.len()) && wire.len().is_multiple_of(12))?;
        let mut raw = wire.as_chunks::<4>().0.iter();
        let mut word = || {
            let a = raw.next().ok_or(Error)?;
            Ok::<_, Error>(u32::from_be_bytes(*a))
        };
        let quantum = word()?;
        let span = word()?;
        let minimum = word()?;
        let lag = word()? as usize;
        let ahead = word()?;
        let loss = word()?;
        ensure(
            lag <= 31 && quantum > 0 && span > 0 && u64::from(quantum) * u64::from(span) <= 65536,
        )?;
        let mut bands = Vec::with_capacity(wire.len() / 12 - 2);
        let (mut n, mut total) = (0, 0u32);
        for _ in 2..wire.len() / 12 {
            let (end, rate, add) = (word()?, word()?, word()? as i32);
            ensure(n < end && i64::from(add) <= i64::from(ahead))?;
            let top = total
                .checked_add((end - n).checked_mul(rate).ok_or(Error)?)
                .ok_or(Error)?;
            (total + rate).checked_add_signed(add).ok_or(Error)?;
            top.checked_add_signed(add).ok_or(Error)?;
            bands.push(Band {
                start: n,
                end,
                rate,
                add,
                base: total,
                top,
                after: u32::MAX,
            });
            n = end;
            total = top;
        }
        ensure(n.checked_mul(quantum).is_some() && minimum <= n)?;
        let mut low = u32::MAX;
        for b in bands.iter_mut().rev() {
            b.after = low;
            low = low.min((b.base + b.rate).saturating_add_signed(b.add));
        }
        let mut curve = Self {
            quantum,
            span,
            minimum,
            lag,
            ahead,
            loss,
            n,
            bands,
            required: 0,
        };
        // Affine endpoint test. No allocation proportional to the prefix ceiling.
        let mut need = 0;
        let shift = lag as u32 + 1;
        let mut sample = |x: u32| {
            if x < n {
                let z = x.saturating_add(shift).min(n);
                need = need.max(curve.price(z).saturating_sub(curve.upper(x)));
            }
        };
        for end in [0, minimum]
            .into_iter()
            .chain(curve.bands.iter().map(|b| b.end))
        {
            for k in [end, end.saturating_sub(shift)] {
                sample(k);
                sample(k.saturating_add(1));
            }
        }
        sample(n - 1);
        curve.required = need;
        Ok(curve)
    }

    /// Maximum position in units of quantum (JS n).
    pub fn units(&self) -> u32 {
        self.n
    }

    /// Largest legal terminal amount, including closing adjustments (JS ceiling).
    pub fn ceiling(&self) -> u32 {
        self.bands
            .iter()
            .filter(|b| b.end >= self.minimum)
            .map(|b| b.top.saturating_add_signed(b.add))
            .max()
            .unwrap()
    }
    pub fn required_loss(&self) -> u32 {
        self.required
    }

    // Private helpers take only grid coordinates already checked against n.
    fn band(&self, x: u32) -> &Band {
        &self.bands[self.bands.partition_point(|b| b.end < x)]
    }
    fn price(&self, x: u32) -> u32 {
        let b = self.band(x);
        b.base + (x - b.start) * b.rate
    }
    fn finish(&self, x: u32) -> u32 {
        if x == 0 {
            0
        } else {
            self.price(x).saturating_add_signed(self.band(x).add)
        }
    }
    fn upper(&self, x: u32) -> u32 {
        if x == 0 {
            return 0;
        }
        let z = x.max(self.minimum);
        self.price(x)
            .saturating_add(self.ahead)
            .min(self.finish(z))
            .min(self.band(z).after)
    }
    fn reach(&self, x: u32) -> u32 {
        let limit = self.upper(x).saturating_add(self.loss);
        let i = self.bands.partition_point(|b| b.top <= limit);
        if let Some(b) = self.bands.get(i) {
            // b.top > limit >= b.base implies a strictly positive rate.
            b.start + (limit - b.base) / b.rate
        } else {
            self.n
        }
    }

    pub fn amount(&self, x: u32, complete: bool) -> Result<u32> {
        ensure(x <= self.n && (!complete || x >= self.minimum))?;
        if complete {
            return Ok(self.finish(x));
        }
        ensure(self.loss >= self.required)?;
        if x == 0 {
            return Ok(0);
        }
        let (upper, price) = (self.upper(x), self.price(x));
        if upper <= price {
            return Ok(upper);
        }
        let fast = x
            .saturating_add((self.lag as u32 + 1) * self.span)
            .min(self.n);
        if self.price(fast) <= price.saturating_add(self.loss) {
            return Ok(price);
        }
        // Unit predecessors dominate every other history ending at x.
        let mut c = self.cursor()?;
        c.at = x;
        for (j, right) in c.rights[..=self.lag].iter_mut().rev().enumerate() {
            *right = self.reach(x.saturating_sub(j as u32));
        }
        let mut y = x;
        for j in 0..=self.lag {
            y = c.limit();
            if y == self.n {
                break;
            }
            if j < self.lag {
                c.step(y)?;
            }
        }
        Ok(price.max(self.price(y).saturating_sub(self.loss)))
    }

    pub fn cursor(&self) -> Result<Cursor<'_>> {
        ensure(self.loss >= self.required)?;
        Ok(Cursor {
            tariff: self,
            at: 0,
            rights: [self.reach(0); 32],
        })
    }
}

/// Only the latest lag+1 bounds matter. No payload or receipt log.
pub struct Cursor<'a> {
    tariff: &'a Curve,
    at: u32,
    rights: [u32; 32],
}
impl Cursor<'_> {
    pub fn limit(&self) -> u32 {
        let t = self.tariff;
        let mut y = self.at.saturating_add(t.span).min(t.n);
        for (j, &r) in self.rights[..=t.lag].iter().enumerate() {
            if r < t.n {
                y = y.min(r.saturating_sub(j as u32));
            }
        }
        y
    }
    pub fn step(&mut self, x: u32) -> Result<()> {
        ensure(self.at < x && x <= self.limit())?;
        let lag = self.tariff.lag;
        self.rights.copy_within(1..lag + 1, 0);
        self.rights[lag] = self.tariff.reach(x);
        self.at = x;
        Ok(())
    }
}
