//! Offline protocol with abort. Rows are private point-to-point messages
//! (one entry per recipient) until explicitly broadcast via checked().
use crate::{draw::Draw, field::*};

pub struct Triple(pub Row, pub Row, pub Row);
pub struct Table {
    pub mask: Row,
    pub hi: Vec<Row>,
    pub lo: Vec<Row>,
}
#[derive(Default, Debug, Clone, Copy)]
pub struct Traffic {
    pub private: usize,
    pub broadcasts: usize,
    pub rounds: usize,
    pub pairs: usize,
    pub products: usize,
    pub candidates: usize,
}
#[derive(Default)]
pub struct Stock {
    pub triples: Vec<Triple>,
    pub tables: Vec<Table>,
    pub traffic: Traffic,
}
struct Pair(Row, Row);
struct Factory {
    low: Code,
    high: Code,
    pairs: Vec<Pair>,
    traffic: Traffic,
    fault: Mutation,
}
#[derive(PartialEq, Clone, Copy)]
pub enum Mutation {
    None,
    Deal,
    Link,
    Product,
}

// Coordinates 0..degree are uniform samples. Extend to 1..n.
struct Encoder {
    weights: Vec<Row>,
}
impl Encoder {
    fn new(k: Field, n: usize, d: usize) -> Self {
        let xs: Row = (0..=d as u32).collect();
        Self {
            weights: (d + 1..=n).map(|x| k.lagrange(&xs, x as u32)).collect(),
        }
    }
    fn deal(&self, k: Field, n: usize, x: u32, r: &mut Draw) -> Row {
        let mut samples = vec![x];
        samples.extend((0..n - self.weights.len()).map(|_| r.next(k)));
        let mut out = samples[1..].to_vec();
        out.extend(self.weights.iter().map(|w| k.dot(w, &samples)));
        out
    }
}

impl Factory {
    fn new(k: Field, f: usize, count: usize, seed: u64, fault: Mutation) -> Option<Self> {
        let n = 3 * f + 1;
        let low = Code::new(k, n, f);
        let high = Code::new(k, n, 2 * f);
        let a = Encoder::new(k, n, f);
        let b = Encoder::new(k, n, 2 * f);
        let chunks = count.div_ceil(n - f);
        // At least 128 bits for one bad dealer's linear consistency test.
        let checks = 128usize.div_ceil(k.p.ilog2() as usize);
        let mut deals = Vec::new();
        for dealer in 0..n {
            let mut r = Draw::new(seed, b"dealer", dealer);
            let mut lo = vec![];
            let mut hi = vec![];
            for i in 0..chunks + checks {
                let x = r.next(k);
                let corrupt = i == 0 && dealer == 0;
                let y = if corrupt && fault == Mutation::Link {
                    k.add(x, 1)
                } else {
                    x
                };
                let mut row = a.deal(k, n, x, &mut r);
                if corrupt && fault == Mutation::Deal {
                    row[1] = k.add(row[1], 1)
                }
                lo.push(row);
                hi.push(b.deal(k, n, y, &mut r));
            }
            deals.push((lo, hi))
        }
        // Ideal beacon AFTER private delivery. Sacrifice an independent
        // pair per dealer and audit so the check broadcasts reveal no
        // linear constraint on the usable pairs of an honest dealer.
        let mut beacon = Draw::new(seed, b"offline checks", 0);
        for j in 0..checks {
            let cs: Row = (0..chunks).map(|_| beacon.next(k)).collect();
            for (lo, hi) in &deals {
                let audit = |rows: &[Row]| {
                    let mut s = k.combine(&rows[..chunks], &cs);
                    k.axpy(&mut s, 1, &rows[chunks + j]);
                    s
                };
                if low.checked(&audit(lo))? != high.checked(&audit(hi))? {
                    return None;
                }
            }
        }
        // Any n-f honest columns of this Vandermonde matrix have full
        // rank. Mix locally, separately at each recipient.
        let mut pairs = Vec::with_capacity(count);
        let mut coeff = vec![1; n];
        for _ in 0..n - f {
            for i in 0..chunks {
                let mut l = vec![0u64; n];
                let mut h = vec![0u64; n];
                for ((lo, hi), &c) in deals.iter().zip(&coeff) {
                    for j in 0..n {
                        l[j] += lo[i][j] as u64 * c as u64;
                        h[j] += hi[i][j] as u64 * c as u64;
                    }
                }
                let reduce = |v: Vec<u64>| v.into_iter().map(|x| (x % k.p as u64) as u32).collect();
                pairs.push(Pair(reduce(l), reduce(h)));
            }
            for (j, c) in coeff.iter_mut().enumerate() {
                *c = k.mul(*c, j as u32 + 1)
            }
        }
        Some(Self {
            low,
            high,
            pairs,
            fault,
            traffic: Traffic {
                private: 2 * (n - 1) * (chunks + checks),
                broadcasts: 2 * n * checks,
                pairs: chunks * (n - f),
                rounds: 2,
                ..Traffic::default()
            },
        })
    }
    fn random(&mut self) -> Row {
        self.pairs.pop().unwrap().0
    }
    fn product(&mut self, x: &Row, y: &Row) -> Option<Row> {
        let k = self.low.k;
        let Pair(mut lo, mut hi) = self.pairs.pop()?;
        for ((a, &b), &c) in hi.iter_mut().zip(x).zip(y) {
            *a = k.add(*a, k.mul(b, c))
        }
        self.traffic.products += 1;
        self.traffic.broadcasts += 1;
        // A degree-2f broadcast can detect f errors, not correct them.
        if self.fault == Mutation::Product {
            hi[0] = k.add(hi[0], 1)
        }
        let z = self.high.checked(&hi)?;
        for a in &mut lo {
            *a = k.sub(z, *a)
        }
        Some(lo)
    }
    fn reveal(&mut self, row: &Row) -> Option<u32> {
        self.traffic.broadcasts += 1;
        self.low.checked(row)
    }
    // x / sqrt(open(x^2)) is uniform on {-1,1} for x != 0.
    fn bit(&mut self) -> Option<Option<Row>> {
        let k = self.low.k;
        let mut x = self.random();
        let sq = self.product(&x, &x)?;
        let v = self.reveal(&sq)?;
        if v == 0 {
            return Some(None);
        }
        let root = k.pow(v, (k.p + 1) / 4);
        let scale = k.inv(k.mul(2, root));
        for y in &mut x {
            *y = k.add(k.mul(*y, scale), k.p.div_ceil(2))
        }
        Some(Some(x))
    }
    fn digit(&mut self, bits: &[Row]) -> Option<Vec<Row>> {
        let k = self.low.k;
        let (top, rest) = bits.split_last()?;
        let mut table = vec![top.iter().map(|&x| k.sub(1, x)).collect(), top.clone()];
        for bit in rest.iter().rev() {
            let mut children = vec![];
            for mut parent in table {
                let right = self.product(&parent, bit)?;
                k.axpy(&mut parent, k.p - 1, &right);
                children.extend([parent, right]);
            }
            table = children
        }
        Some(table)
    }
}

pub fn prepare(
    k: Field,
    f: usize,
    comparisons: usize,
    triples: usize,
    seed: u64,
    fault: Mutation,
) -> Option<Stock> {
    let bits = k.p.ilog2() as usize + 1;
    assert_eq!(k.p, (1 << bits) - 1);
    let split = bits.div_ceil(2);
    let entries = (1 << split) + (1 << (bits - split));
    // Provision two spare tables for small batches where a reject
    // has probability <= 1/8192. Shortages fail closed before release.
    let candidates = comparisons + if comparisons <= 8 && bits >= 13 { 2 } else { 8 };
    let draws = bits * candidates + 32;
    let count = 3 * triples + 2 * draws + candidates * (entries - 3);
    let mut factory = Factory::new(k, f, count, seed, fault)?;
    let mut stock = Stock::default();
    for _ in 0..triples {
        let a = factory.random();
        let b = factory.random();
        let c = factory.product(&a, &b)?;
        stock.triples.push(Triple(a, b, c));
    }
    let mut pool = vec![];
    for _ in 0..draws {
        if let Some(x) = factory.bit()? {
            pool.push(x)
        }
    }
    if pool.len() < bits * candidates {
        return None;
    }
    for chunk in pool.chunks_exact(bits).take(candidates) {
        let lo = factory.digit(&chunk[..split])?;
        let hi = factory.digit(&chunk[split..])?;
        // Exclude the all-ones representation of p. Only the reject
        // flag is opened. No table selected by a secret index is read.
        let reject = factory.product(lo.last()?, hi.last()?)?;
        if factory.reveal(&reject)? != 0 {
            continue;
        }
        let mask = k.combine(chunk, &(0..bits).map(|i| 1 << i).collect::<Row>());
        stock.tables.push(Table { mask, lo, hi });
    }
    if stock.tables.len() < comparisons {
        return None;
    }
    stock.tables.truncate(comparisons);
    // Square and open, parallel digit trees, multiply and open rejection.
    // Triple products fit in the square round.
    factory.traffic.rounds += 2 + (split - 1) + 2;
    factory.traffic.candidates = candidates;
    stock.traffic = factory.traffic;
    Some(stock)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frel_preprocessing() {
        let k = Field::new(127, 3);
        let code = Code::new(k, 7, 2);
        let stock = prepare(k, 2, 20, 24, 12, Mutation::None).unwrap();
        let read = |r: &Row| code.checked(r).unwrap();
        for Triple(a, b, c) in stock.triples {
            assert_eq!(k.mul(read(&a), read(&b)), read(&c))
        }
        for t in stock.tables {
            let r = read(&t.mask) as usize;
            for (digit, z) in [(t.hi, r / 16), (t.lo, r % 16)] {
                for (i, a) in digit.iter().enumerate() {
                    assert_eq!(read(a), u32::from(i == z))
                }
            }
        }
    }
    #[test]
    fn frel_bad_preprocessing_aborts() {
        for fault in [Mutation::Deal, Mutation::Link, Mutation::Product] {
            assert!(prepare(Field::new(127, 3), 2, 2, 3, 12, fault).is_none());
        }
    }
}
