//! No third-party dependencies. Install under the authenticated owner, outside
//! a request. A single class, epoch and immutable set of maker authorizations.
// Private to a validated, single-writer book. A pair never crosses an owner row.
#[inline]
fn step(state: &mut [u32], pairs: &[[u16; 2]], start: u32, price: u32) -> bool {
    if state[pairs[0][1] as usize] != start {
        return false;
    }
    for &[give, _] in pairs {
        if state[give as usize] < price {
            return false;
        }
    }
    for &[give, take] in pairs {
        state[give as usize] -= price;
        state[take as usize] += price;
    }
    true
}

pub type Lot = (u16, u16, u32); // owner, venue, prepaid inventory
pub type Offer = (u16, u16); // give, take (lot indices)
pub type Binding<'a> = (u16, u16, u32, &'a [u16]); // from, target, q, offer indices

struct Route {
    pairs: Box<[[u16; 2]]>,
    owner: u16,
    venue: u16,
    price: u32,
}

pub struct Book {
    cells: Box<[u32]>,
    routes: Vec<Route>,
    blocked: bool,
}

/// One-shot permission. Deliberately neither Copy nor Clone. Do not
/// serialize, reissue or use as an idempotency receipt from a provider.
#[must_use]
pub struct Permit {
    owner: u16,
    venue: u16,
    price: u32,
    start: u32,
}

impl Permit {
    pub fn dispatch<T>(self, run: impl FnOnce(u16, u16, u32, u32) -> T) -> T {
        run(self.owner, self.venue, self.price, self.start)
    }
}

#[derive(Debug, PartialEq)]
pub enum Error {
    Policy,
    Declined,
    Storage,
}

impl Book {
    /// Exclusively for provisioning distinct prepaid inventory. A recovered
    /// domain instead calls restore with its authenticated latest image.
    pub fn new(lots: &[Lot], orders: &[Offer], calls: &[Binding<'_>]) -> Result<Self, Error> {
        Self::load(lots, orders, calls, None)
    }

    /// The host authenticates domain, policy and freshness. A valid old
    /// snapshot of the same domain cannot be detected from marginals alone.
    pub fn restore(
        lots: &[Lot],
        orders: &[Offer],
        calls: &[Binding<'_>],
        image: &[u32],
    ) -> Result<Self, Error> {
        Self::load(lots, orders, calls, Some(image))
    }

    fn load(
        lots: &[Lot],
        orders: &[Offer],
        calls: &[Binding<'_>],
        image: Option<&[u32]>,
    ) -> Result<Self, Error> {
        if lots.is_empty() || lots.len() >= 65536 {
            return Err(Error::Policy);
        }
        if image.is_some_and(|s| s.len() < lots.len() || s.len() > 65536) {
            return Err(Error::Storage);
        }
        // Cold, bounded direct indexing. Use compact installation IDs.
        // Cursor zero is impossible because at least one lot precedes it.
        #[derive(Clone, Copy, Default)]
        struct Row {
            paid: u16,
            head: u16,
            initial: u32,
            free: u32,
        }
        let mut rows = vec![Row::default(); 1 + lots.iter().map(|x| x.0).max().unwrap() as usize];
        let mut cols = vec![(0u32, 0u32); 1 + lots.iter().map(|x| x.1).max().unwrap() as usize];
        let mut prev = vec![u16::MAX; lots.len()];
        let mut count = lots.len();
        for (i, &(o, v, n)) in lots.iter().enumerate() {
            let r = &mut rows[o as usize];
            let c = &mut cols[v as usize];
            if r.paid == 0 {
                r.paid = u16::try_from(count).map_err(|_| Error::Policy)?;
                count += 1;
            } else {
                prev[i] = r.head;
            }
            r.head = i as u16;
            r.initial = r.initial.checked_add(n).ok_or(Error::Policy)?;
            c.0 = c.0.checked_add(n).ok_or(Error::Policy)?;
            if let Some(s) = image {
                r.free = r.free.checked_add(s[i]).ok_or(Error::Storage)?;
                c.1 = c.1.checked_add(s[i]).ok_or(Error::Storage)?;
            }
        }
        if image.is_some_and(|s| s.len() != count) || cols.iter().any(|&(a, b)| b > a) {
            return Err(Error::Storage);
        }
        let mut seen = vec![0usize; cols.len()];
        for r in &rows {
            if r.paid == 0 {
                continue;
            }
            if image.is_some_and(|s| r.free.checked_add(s[r.paid as usize]) != Some(r.initial)) {
                return Err(Error::Storage);
            }
            let mut j = r.head;
            while j != u16::MAX {
                let v = lots[j as usize].1 as usize;
                if seen[v] == r.paid as usize {
                    return Err(Error::Policy);
                }
                seen[v] = r.paid as usize;
                j = prev[j as usize];
            }
        }
        seen.fill(0);
        let lot = |i: u16| lots.get(i as usize).ok_or(Error::Policy);
        for &(give, take) in orders {
            if lot(give)?.0 != lot(take)?.0 || give == take {
                return Err(Error::Policy);
            }
        }
        let mut routes = Vec::with_capacity(calls.len());
        for (i, &(from, target, price, hops)) in calls.iter().enumerate() {
            if price == 0 || price > i32::MAX as u32 || hops.len() >= cols.len() {
                return Err(Error::Policy);
            }
            let &(owner, mut at, _) = lot(from)?;
            seen[at as usize] = i + 1;
            let mut pairs = Vec::with_capacity(hops.len() + 1);
            pairs.push([from, rows[owner as usize].paid]);
            for &j in hops {
                let &(give, take) = orders.get(j as usize).ok_or(Error::Policy)?;
                if lot(take)?.1 != at {
                    return Err(Error::Policy);
                }
                at = lot(give)?.1;
                if seen[at as usize] == i + 1 {
                    return Err(Error::Policy);
                }
                seen[at as usize] = i + 1;
                pairs.push([give, take]);
            }
            if target != at {
                return Err(Error::Policy);
            }
            routes.push(Route {
                pairs: pairs.into_boxed_slice(),
                owner,
                venue: at,
                price,
            });
        }
        let cells = match image {
            Some(s) => Box::from(s),
            None => {
                let mut s = vec![0; count];
                for (i, lot) in lots.iter().enumerate() {
                    s[i] = lot.2;
                }
                s.into_boxed_slice()
            }
        };
        Ok(Self {
            cells,
            routes,
            blocked: false,
        })
    }

    pub fn image(&self) -> &[u32] {
        &self.cells
    }

    pub fn packed_bytes(&self) -> usize {
        4 * (self.cells.len() + self.routes.iter().map(|r| r.pairs.len()).sum::<usize>())
    }

    /// Hold the writer lock across this call. The callback must commit
    /// synchronously or fail closed. In-memory only for one disposable epoch.
    #[inline]
    pub fn admit(
        &mut self,
        binding: usize,
        sequence: u32,
        limit: u32,
        persist: impl FnOnce(&[u32]) -> bool,
    ) -> Result<Permit, Error> {
        if self.blocked {
            return Err(Error::Storage);
        }
        let r = self.routes.get(binding).ok_or(Error::Declined)?;
        if limit != r.price || !step(&mut self.cells, &r.pairs, sequence, limit) {
            return Err(Error::Declined);
        }
        self.blocked = true;
        if !persist(&self.cells) {
            return Err(Error::Storage);
        }
        self.blocked = false;
        Ok(Permit {
            owner: r.owner,
            venue: r.venue,
            price: r.price,
            start: sequence,
        })
    }
}

/// Find a shortest installed maker path on a snapshot. Admission rechecks every
/// balance under the book's writer lock. The path is a quote, never a permit.
pub fn match_path(
    lots: &[Lot],
    offers: &[Offer],
    state: &[u32],
    from: u16,
    target: u16,
    price: u32,
) -> Option<Vec<u16>> {
    use std::collections::{BTreeMap, VecDeque};
    if !(1..=i32::MAX as u32).contains(&price) || *state.get(from as usize)? < price {
        return None;
    }
    let start = lots.get(from as usize)?.1;
    let mut edges = BTreeMap::<u16, Vec<(u16, u16)>>::new();
    for (j, &(give, take)) in offers.iter().enumerate() {
        let &(owner, to, _) = lots.get(give as usize)?;
        let &(maker, wanted, _) = lots.get(take as usize)?;
        if owner == maker && *state.get(give as usize)? >= price {
            edges
                .entry(wanted)
                .or_default()
                .push((to, u16::try_from(j).ok()?));
        }
    }
    let mut pred = BTreeMap::from([(start, (start, 0))]);
    let mut queue = VecDeque::from([start]);
    while let Some(mut v) = queue.pop_front() {
        if v == target {
            let mut hops = Vec::new();
            while v != start {
                let &(previous, order) = pred.get(&v)?;
                hops.push(order);
                v = previous;
            }
            hops.reverse();
            return Some(hops);
        }
        for &(to, j) in edges.get(&v).into_iter().flatten() {
            if let std::collections::btree_map::Entry::Vacant(entry) = pred.entry(to) {
                entry.insert((v, j));
                queue.push_back(to);
            }
        }
    }
    None
}

/// Local guest example. Classify quantized features without a paid dispatch.
pub fn guest(prototypes: &[&[u8]], sample: &[u8]) -> Option<u8> {
    if prototypes.len() > 256 || prototypes.iter().any(|p| p.len() != sample.len()) {
        return None;
    }
    prototypes
        .iter()
        .enumerate()
        .min_by_key(|(_, p)| {
            p.iter()
                .zip(sample)
                .map(|(x, y)| u64::from(x.abs_diff(*y)).pow(2))
                .sum::<u64>()
        })
        .map(|(i, _)| i as u8)
}
