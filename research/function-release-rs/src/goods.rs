//! Several books tied by one conversion (docs/horizon/02-multigood-clearing.md,
//! "The opening: when the coupling is one number").
//!
//! K goods each have a book of the usual limit orders. The venue converts
//! `set` units of money into one unit of every good, and back. If it mints
//! y sets (y < 0: it merges), book i clears at any price in
//! [lo_i(y), lo_i(y − 1)], where lo_i(y) = min{p : D_i(p) ≤ S_i + y} is the
//! book's least clearing price with y more units for sale; and the venue is
//! content only if the prices add up to `set`. Φ(y) = Σ_i lo_i(y) does not
//! increase, the intervals tile, and y* is the least y with Φ(y) ≤ set.
//!
//! The search opens only 1[Φ(y) > set] = 1[y < y*] at public points y,
//! a function of y*. Each lo_i(y) is a count of the levels m at which
//! E_i(m) − y > 0; E_i(m) − y does not increase in m, so the count comes
//! from the hidden block search of `turning` and is never opened. At y* the
//! prices are lo_i(y*) raised, in the public order of the goods, as far as
//! lo_i(y* − 1) allows until they add up to `set`; the raise is the
//! telescoped clamp again (r_i = M_i − M_{i+1}, M_i = max(slack − W_i, 0),
//! W_i the room of the goods before i), so neither lo_i(y*) nor the room is
//! opened. Then each book's fills are the clamp of `clear.rs` with S_i + y*
//! for sale.
//!
//! A book with too little demand cannot take the sets minted at any price.
//! As in the note's script, a claim that nobody wants is worth nothing and
//! costs nothing to hold: at price 0 units may be left over (free disposal).
//! With that, book i clears at p exactly when lo_i(y) ≤ p ≤ lo_i(y − 1); the
//! venue keeps what is left. Without it some books have no equilibrium at
//! all (`goods_tests`).
//!
//! Public: y*, the K prices, and the number of orders in each book (a slot
//! names its book). Each owner learns its fill.
use super::*;
use clear::Placed;

/// K books, one per good, and a venue that converts `set` units of money
/// into one unit of every good, and back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coupling {
    pub goods: usize,
    pub set: u32,
}

/// Labels of the coupled search's comparisons: the test of Φ(y) against the
/// set's price, and the comparisons of the raise.
const SETS: Labels = ["sets", "sets-high", "sets-low"];
const RAISE: Labels = ["raise", "raise-high", "raise-low"];

impl Coupling {
    /// The bound on every compared value when `units` is the most units of
    /// all orders: |E_i(m) − y| with y in [−units − 1, units], and
    /// |Φ(y) − set| and the raise's values, at most K·T.
    pub(crate) fn bound(&self, units: usize, levels: usize) -> usize {
        (2 * units + 1).max(self.goods * levels)
    }
    /// The points of each step of the multi-way search for the least y in
    /// [lo, hi] at which a non-increasing test turns.
    pub(crate) fn points(lo: i64, hi: i64, ways: i64) -> (i64, Vec<i64>) {
        let part = (hi - lo + 1 + ways - 1) / ways;
        let points = (1..ways)
            .map(|b| lo + b * part - 1)
            .filter(|&y| y < hi)
            .collect();
        (part, points)
    }
    /// Steps and points of the search over [−units, units], at most.
    fn search_size(units: usize, ways: usize) -> (usize, usize) {
        let mut n = 2 * units + 1;
        let mut steps = 0;
        while n > 1 {
            n = n.div_ceil(ways);
            steps += 1
        }
        (steps, steps * (ways - 1))
    }
    /// Comparisons and products (beside the tables' own) of a batch of b
    /// orders of at most `max` units each.
    pub(crate) fn counts(&self, b: usize, max: usize, levels: usize, fan: u32) -> (usize, usize) {
        let k = self.goods;
        let level = Clamp::of(levels);
        let (_, points) = Self::search_size(b * max, 1 << fan);
        let mut cmp = points * (k * level.comparisons() + 1);
        let mut mul = points * k * levels;
        // lo_i(y*), lo_i(y* − 1), and the raise.
        cmp += 2 * k * level.comparisons() + k - 1;
        mul += 2 * k * levels + k - 1;
        // The fills, for the worst split of b orders among K books; each
        // book's sequence has 2n side-aware places plus one for units left
        // unsold, plus one side-splitting product per order.
        let (c, m) = worst_split(k, b);
        (cmp + c, mul + b + m)
    }
}

/// The most comparisons, and the most products, that the clamps of K books
/// need for b orders in all, over every split of the orders among the books.
fn worst_split(k: usize, b: usize) -> (usize, usize) {
    let best = |f: &dyn Fn(Clamp) -> usize| {
        let mut row: Vec<usize> = (0..=b).map(|n| f(Clamp::of(2 * n + 1))).collect();
        for _ in 1..k {
            row = (0..=b)
                .map(|n| {
                    (0..=n)
                        .map(|m| row[n - m] + f(Clamp::of(2 * m + 1)))
                        .max()
                        .unwrap_or(0)
                })
                .collect()
        }
        row[b]
    };
    (best(&|c| c.comparisons()), best(&|c| c.products()))
}

impl Engine {
    /// The coupled search: returns the K prices and y*, and leaves every
    /// order's units at and above its book's price in `at` and `strict`.
    pub(crate) fn coupled(
        &mut self,
        live: &mut [Placed],
        c: Coupling,
        units: usize,
    ) -> Result<(Vec<usize>, i64)> {
        let k = self.k;
        let t = self.cfg.levels;
        let bound = c.bound(units, t) as u32;
        self.reach(live, 0)?;
        // E_i(m): units of book i bid strictly above m, less its supply.
        let mut ex: Vec<Vec<Row>> = vec![];
        for g in 0..c.goods {
            let mut e = vec![self.constant(0); t];
            for d in live.iter().filter(|d| d.good == g) {
                k.axpy(&mut e[t - 1], k.p - 1, &d.supply)
            }
            for m in (0..t - 1).rev() {
                let mut row = e[m + 1].clone();
                for d in live.iter().filter(|d| d.good == g) {
                    k.axpy(&mut row, 1, &d.digits[0][m + 1])
                }
                e[m] = row
            }
            ex.push(e)
        }
        let shifted = |e: &Self, y: i64| -> Vec<Vec<Row>> {
            let minus_y = if y >= 0 {
                k.sub(0, y as u32)
            } else {
                (-y) as u32 % k.p
            };
            ex.iter()
                .map(|book| {
                    book.iter()
                        .map(|x| e.add(x, &e.constant(minus_y)))
                        .collect()
                })
                .collect()
        };
        // y* by a multi-way search; every opened bit is 1[y < y*].
        let (mut lo, mut hi) = (-(units as i64), units as i64);
        let ways = 1i64 << self.cfg.fan;
        let mut tested = 0;
        while lo < hi {
            let (part, points) = Coupling::points(lo, hi, ways);
            let seqs: Vec<Vec<Row>> = points.iter().flat_map(|&y| shifted(self, y)).collect();
            let turned = self.turnings(&seqs, bound)?;
            let tests: Vec<(usize, Row)> = turned
                .chunks(c.goods)
                .enumerate()
                .map(|(q, books)| {
                    let mut phi = self.constant(k.sub(0, c.set));
                    for b in books {
                        k.axpy(&mut phi, 1, &b.positives(self))
                    }
                    (tested + q, phi)
                })
                .collect();
            tested += tests.len();
            let index: Vec<usize> = tests.iter().map(|x| x.0).collect();
            let bits = self.gts_as(SETS, tests, bound)?;
            let items = index
                .into_iter()
                .zip(bits)
                .map(|(q, b)| open("sets-sign", q, b))
                .collect();
            let signs = self.open_all(items)?;
            let above = signs.iter().take_while(|&&b| b == 1).count();
            if signs[above..].iter().any(|&b| b != 0) {
                return Err(Error::Sign);
            }
            lo += above as i64 * part;
            hi = hi.min(lo + part - 1);
        }
        let y = lo;
        // lo_i(y*) and lo_i(y* − 1), hidden.
        let mut seqs = shifted(self, y);
        seqs.extend(shifted(self, y - 1));
        let counts: Vec<Row> = self
            .turnings(&seqs, bound)?
            .iter()
            .map(|t| t.positives(self))
            .collect();
        let (low, high) = counts.split_at(c.goods);
        // The raise: M_0 = slack ≥ 0, M_i = max(slack − W_i, 0), M_K = 0
        // because the tops add up to more than the set's price.
        let mut slack = self.constant(c.set);
        for l in low {
            slack = self.sub(&slack, l)
        }
        let mut room = self.constant(0);
        let mut rests = vec![];
        for g in 0..c.goods - 1 {
            room = self.add(&room, &self.sub(&high[g], &low[g]));
            rests.push((g, self.sub(&slack, &room)))
        }
        let mut m = vec![slack];
        if !rests.is_empty() {
            let xs: Vec<Row> = rests.iter().map(|r| r.1.clone()).collect();
            let signs = self.gts_as(RAISE, rests, bound)?;
            let reqs = signs
                .into_iter()
                .zip(xs)
                .enumerate()
                .map(|(g, (s, x))| ("raise", g, s, x))
                .collect();
            m.extend(self.products(reqs)?);
        }
        m.push(self.constant(0));
        let items = (0..c.goods)
            .map(|g| open("price", g, self.add(&low[g], &self.sub(&m[g], &m[g + 1]))))
            .collect();
        let prices = self.open_all(items)?;
        if prices.iter().any(|&p| p as usize >= t) {
            return Err(Error::Sign);
        }
        let prices: Vec<usize> = prices.into_iter().map(|p| p as usize).collect();
        for d in live.iter_mut() {
            let p = prices[d.good];
            let mut strict = self.constant(0);
            for row in &d.digits[0][p + 1..] {
                k.axpy(&mut strict, 1, row)
            }
            d.strict = strict;
            d.at = d.digits[0][p].clone();
        }
        Ok((prices, y))
    }
}
