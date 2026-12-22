//! Linear function release over construction A (route M). A trader with a
//! vector x over T ticks publishes y = x + r mod p and Shamir-shares the
//! mask r among the n members of an Aggregate tag, one ML-KEM wrap each.
//! For a finalized batch, member j decapsulates its wraps privately, adds
//! its shares and releases only that sum, then punctures the tag. Any t
//! correct sums give the sum of the masks, hence the sum of the vectors;
//! with more sums, up to (m − t)/2 wrong ones are corrected.
//!
//! A member's sum must hold each order's mask share once. Two rules keep a
//! copied order from adding an honest share again, which would put a
//! multiple of that order's vector into the result:
//! - every pad is keyed to the order digest h_o, which covers the header,
//!   the context, y and all n KEM ciphertexts, so a wrap moved under
//!   another y or beside another ciphertext unpads to noise;
//! - a batch in which the same KEM ciphertext is addressed to the same
//!   member twice is refused before anyone decapsulates.
//!
//! The first rule cannot see a copy that changes only padded shares, and
//! error correction absorbs up to (m − t)/2 of those, so the second rule
//! is the one that must hold.
//!
//! Not provided: verifiable sharing (a trader can deal an inconsistent
//! sharing and spoil the batch, and correction then blames honest members),
//! input validity (nothing proves x is in range or funded), authentication
//! of sum releases (left to the vote signature), protection against a
//! batch stuffed with the adversary's own orders, and any rule for which
//! of two orders that share a ciphertext a batch builder should keep.
use crate::master::Master;
use crate::policy::Roster;
use crate::schedule::{Commitment, Epoch, Member, PublishedKey};
use crate::tag::{Kind, Tag};
use crate::{Error, random};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, sha3_256, shake256};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const KEM: usize = 1088;
const NAME: &[u8] = b"pqtr/v2/linear";

/// A prime field given by its reduction from u64.
pub(crate) trait Field {
    const P: u64;
    /// x mod P for any x < 2^64.
    fn reduce(x: u64) -> u64;
}

/// p = 2^32 − 5. Ticks are 32-bit; sums wrap modulo p.
pub(crate) struct F32;

impl Field for F32 {
    const P: u64 = (1 << 32) - 5;
    /// 2^32 ≡ 5: fold twice, then one masked subtraction. No division.
    fn reduce(x: u64) -> u64 {
        let x = (x >> 32) * 5 + (x & 0xffff_ffff);
        let x = (x >> 32) * 5 + (x & 0xffff_ffff);
        let d = x.wrapping_sub(Self::P);
        let keep = 0u64.wrapping_sub(d >> 63);
        (x & keep) | (d & !keep)
    }
}

fn add<F: Field>(a: u64, b: u64) -> u64 {
    F::reduce(a + b)
}
fn sub<F: Field>(a: u64, b: u64) -> u64 {
    F::reduce(a + F::P - b)
}
fn mul<F: Field>(a: u64, b: u64) -> u64 {
    F::reduce(a * b)
}
fn inv<F: Field>(a: u64) -> u64 {
    let (mut r, mut base, mut e) = (1, a, F::P - 2);
    while e > 0 {
        if e & 1 == 1 {
            r = mul::<F>(r, base);
        }
        base = mul::<F>(base, base);
        e >>= 1;
    }
    r
}

/// y = x + r.
pub(crate) fn mask<F: Field>(x: &[u64], r: &[u64]) -> Vec<u64> {
    x.iter().zip(r).map(|(&a, &b)| add::<F>(a, b)).collect()
}

/// Shares at x = 1..=n of the vector `secret`; coeffs[k] holds the
/// degree-(k+1) coefficients for every tick.
pub(crate) fn share<F: Field>(secret: &[u64], coeffs: &[Vec<u64>], n: usize) -> Vec<Vec<u64>> {
    (1..=n as u64)
        .map(|x| {
            secret
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    coeffs
                        .iter()
                        .rev()
                        .fold(0, |acc, c| add::<F>(mul::<F>(acc, x), c[i]))
                })
                .zip(secret)
                .map(|(h, &s)| add::<F>(mul::<F>(h, x), s))
                .collect()
        })
        .collect()
}

/// A member's release: the sum of its shares.
pub(crate) fn accumulate<F: Field>(acc: &mut [u64], share: &[u64]) {
    for (a, &s) in acc.iter_mut().zip(share) {
        *a = add::<F>(*a, s);
    }
}

/// Lagrange coefficients at `at` for distinct xs: the value there of the
/// polynomial through (xs, ys) is the dot product with ys.
fn lagrange_at<F: Field>(xs: &[u64], at: u64) -> Vec<u64> {
    xs.iter()
        .enumerate()
        .map(|(i, &xi)| {
            let (num, den) = xs
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .fold((1, 1), |(n, d), (_, &xj)| {
                    (mul::<F>(n, sub::<F>(at, xj)), mul::<F>(d, sub::<F>(xi, xj)))
                });
            mul::<F>(num, inv::<F>(den))
        })
        .collect()
}

/// Solve A·z = b over F (Gaussian elimination, free variables zero).
fn solve<F: Field>(mut a: Vec<Vec<u64>>, mut b: Vec<u64>) -> Option<Vec<u64>> {
    let (rows, cols) = (a.len(), a.first().map_or(0, |r| r.len()));
    let mut pivots = Vec::new();
    let mut r = 0;
    for c in 0..cols {
        let Some(p) = (r..rows).find(|&i| a[i][c] != 0) else {
            continue;
        };
        a.swap(r, p);
        b.swap(r, p);
        let iv = inv::<F>(a[r][c]);
        for v in &mut a[r][c..] {
            *v = mul::<F>(*v, iv);
        }
        b[r] = mul::<F>(b[r], iv);
        let pivot = a[r].clone();
        for i in 0..rows {
            if i != r && a[i][c] != 0 {
                let f = a[i][c];
                for (v, &pv) in a[i][c..].iter_mut().zip(&pivot[c..]) {
                    *v = sub::<F>(*v, mul::<F>(f, pv));
                }
                b[i] = sub::<F>(b[i], mul::<F>(f, b[r]));
            }
        }
        pivots.push(c);
        r += 1;
        if r == rows {
            break;
        }
    }
    if b[r..].iter().any(|&v| v != 0) {
        return None;
    }
    let mut z = vec![0; cols];
    for (i, &c) in pivots.iter().enumerate() {
        z[c] = b[i];
    }
    Some(z)
}

/// Berlekamp–Welch on scalars: the positions that disagree with the unique
/// degree < t polynomial within distance e, or None.
fn error_positions<F: Field>(xs: &[u64], ys: &[u64], t: usize, e: usize) -> Option<Vec<usize>> {
    let m = xs.len();
    // Unknowns: Q (e + t coefficients), E without its leading 1 (e).
    let mut a = Vec::with_capacity(m);
    let mut b = Vec::with_capacity(m);
    for (&x, &y) in xs.iter().zip(ys) {
        let pw: Vec<u64> = (0..=e + t)
            .scan(1, |p, _| {
                let v = *p;
                *p = mul::<F>(*p, x);
                Some(v)
            })
            .collect();
        let mut row: Vec<u64> = pw[..e + t].to_vec();
        row.extend(pw[..e].iter().map(|&p| sub::<F>(0, mul::<F>(y, p))));
        a.push(row);
        b.push(mul::<F>(y, pw[e]));
    }
    let z = solve::<F>(a, b)?;
    let (q, el) = z.split_at(e + t);
    let mut ep = el.to_vec();
    ep.push(1);
    // Divide Q by E; require no remainder and degree < t.
    let mut rem = q.to_vec();
    let mut quot = vec![0; t.max(1)];
    for d in (e..rem.len()).rev() {
        let c = rem[d];
        if c == 0 {
            continue;
        }
        let k = d - e;
        if k >= t {
            return None;
        }
        quot[k] = c;
        for (i, &ec) in ep.iter().enumerate() {
            rem[k + i] = sub::<F>(rem[k + i], mul::<F>(c, ec));
        }
    }
    if rem.iter().any(|&v| v != 0) {
        return None;
    }
    let bad: Vec<usize> = (0..m)
        .filter(|&i| {
            let v = quot
                .iter()
                .rev()
                .fold(0, |acc, &c| add::<F>(mul::<F>(acc, xs[i]), c));
            v != ys[i]
        })
        .collect();
    (bad.len() <= e).then_some(bad)
}

/// Σ masks from member sums: interpolate from t points and require every
/// other point to agree; on disagreement, locate up to (m − t)/2 wrong
/// sums with Berlekamp–Welch on a public random combination of ticks, drop
/// them, and require the rest to agree on every tick.
pub(crate) fn decode<F: Field>(
    points: &[(u64, Vec<u64>)],
    t: usize,
    seed: &Hash,
) -> Result<Vec<u64>, Error> {
    let m = points.len();
    if m < t || t == 0 {
        return Err(Error::InsufficientReleases);
    }
    // Coefficients depend only on the coordinates, so compute them once per
    // point and reuse them for every tick.
    let fit = |pts: &[&(u64, Vec<u64>)]| -> Option<Vec<u64>> {
        let xs: Vec<u64> = pts[..t].iter().map(|p| p.0).collect();
        let ticks = pts[0].1.len();
        let dot = |w: &[u64], i: usize| {
            pts[..t]
                .iter()
                .zip(w)
                .fold(0, |acc, (q, &wi)| add::<F>(acc, mul::<F>(q.1[i], wi)))
        };
        for p in &pts[t..] {
            let w = lagrange_at::<F>(&xs, p.0);
            if (0..ticks).any(|i| dot(&w, i) != p.1[i]) {
                return None;
            }
        }
        let w = lagrange_at::<F>(&xs, 0);
        Some((0..ticks).map(|i| dot(&w, i)).collect())
    };
    let all: Vec<&(u64, Vec<u64>)> = points.iter().collect();
    if let Some(v) = fit(&all) {
        return Ok(v);
    }
    let e = (m - t) / 2;
    if e == 0 {
        return Err(Error::Inconsistent);
    }
    let ticks = points[0].1.len();
    let mut lambda = vec![0u8; 8 * ticks];
    shake256(&[b"pqtr/v2/linear-combine", seed], &mut lambda);
    let combo: Vec<u64> = points
        .iter()
        .map(|p| {
            p.1.iter().enumerate().fold(0, |acc, (i, &v)| {
                let l = F::reduce(u64::from_le_bytes(
                    lambda[8 * i..8 * i + 8].try_into().unwrap(),
                ));
                add::<F>(acc, mul::<F>(l, v))
            })
        })
        .collect();
    let xs: Vec<u64> = points.iter().map(|p| p.0).collect();
    let bad = error_positions::<F>(&xs, &combo, t, e).ok_or(Error::Inconsistent)?;
    let good: Vec<&(u64, Vec<u64>)> = points
        .iter()
        .enumerate()
        .filter(|(i, _)| !bad.contains(i))
        .map(|(_, p)| p)
        .collect();
    fit(&good).ok_or(Error::Inconsistent)
}

/// Uniform field elements from a fresh seed, by rejection.
fn uniform(seed: &[u8; 32], label: &[u8], count: usize) -> Zeroizing<Vec<u64>> {
    let mut out = Zeroizing::new(Vec::with_capacity(count));
    let mut block = 0u32;
    while out.len() < count {
        let mut buf = Zeroizing::new(vec![0u8; 4 * (count - out.len() + 8)]);
        shake256(&[label, seed, &block.to_le_bytes()], &mut buf);
        for c in buf.chunks(4) {
            let v = u64::from(u32::from_le_bytes(c.try_into().unwrap()));
            if v < F32::P && out.len() < count {
                out.push(v);
            }
        }
        block += 1;
    }
    out
}

/// Released by one member for one batch: the sum of its mask shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SumRelease {
    pub member: Member,
    pub tag: Tag,
    pub batch: Hash,
    pub sum: Vec<u32>,
}

/// The sharing policy for one Aggregate tag: a roster, a threshold and the
/// vector length.
pub struct LinearPolicy {
    roster: Roster,
    t: usize,
    ticks: usize,
    header: Vec<u8>,
}

impl LinearPolicy {
    pub fn new(
        tag: Tag,
        t: usize,
        ticks: usize,
        members: &[(Commitment, PublishedKey)],
    ) -> Result<Self, Error> {
        if tag.kind != Kind::Aggregate || ticks == 0 || ticks > 1 << 20 {
            return Err(Error::InvalidAccess);
        }
        let roster = Roster::new(tag, members)?;
        if !(1..=roster.len()).contains(&t) {
            return Err(Error::InvalidAccess);
        }
        let mut policy = b"pqtr/v2/linear-policy".to_vec();
        policy.extend((t as u16).to_le_bytes());
        policy.extend((ticks as u32).to_le_bytes());
        policy.extend((roster.len() as u16).to_le_bytes());
        let mut keys = BTreeSet::new();
        for m in &roster.members {
            if !keys.insert(m.key_hash) {
                return Err(Error::InvalidAccess);
            }
            policy.extend(m.commitment.member.to_le_bytes());
            policy.extend(m.commitment.count.to_le_bytes());
            policy.extend(m.commitment.root);
            policy.extend(m.key_hash);
        }
        let mut header = NAME.to_vec();
        header.extend(tag.encode());
        header.extend(sha3_256(&[&policy]));
        Ok(Self {
            roster,
            t,
            ticks,
            header,
        })
    }

    pub fn tag(&self) -> Tag {
        self.roster.tag
    }

    fn prefix(&self, ctx: &[u8]) -> Vec<u8> {
        let mut h = self.header.clone();
        h.extend(sha3_256(&[b"pqtr/v2/context", ctx]));
        h
    }

    /// Bytes of one order.
    pub fn order_len(&self) -> usize {
        self.wraps_at() + self.roster.len() * (KEM + 4 * self.ticks)
    }

    /// Header, context digest and masked vector come first.
    fn wraps_at(&self) -> usize {
        self.header.len() + 32 + 4 * self.ticks
    }

    /// Member j's KEM ciphertext and padded share in an order.
    fn wrap<'a>(&self, order: &'a [u8], j: usize) -> (&'a [u8], &'a [u8]) {
        let len = KEM + 4 * self.ticks;
        let at = self.wraps_at() + len * j;
        order[at..at + len].split_at(KEM)
    }

    /// h_o. `head` is the order up to its first wrap: header, context
    /// digest and y. All lengths are fixed by the policy.
    fn order_digest<'a>(head: &'a [u8], cts: impl Iterator<Item = &'a [u8]>) -> Hash {
        let mut parts: Vec<&[u8]> = vec![b"pqtr/v2/linear-order", head];
        parts.extend(cts);
        sha3_256(&parts)
    }

    fn pad(&self, ss: &[u8; 32], order: &Hash, j: usize, v: &mut [u8]) {
        let mut p = Zeroizing::new(vec![0u8; 4 * self.ticks]);
        shake256(
            &[b"pqtr/v2/linear-wrap", ss, order, &(j as u32).to_le_bytes()],
            &mut p,
        );
        for (a, b) in v.iter_mut().zip(p.iter()) {
            *a ^= b;
        }
    }

    /// Seal one vector. Every entry must be below p = 2^32 − 5.
    pub fn seal(&self, ctx: &[u8], x: &[u32]) -> Result<Vec<u8>, Error> {
        if x.len() != self.ticks || x.iter().any(|&v| u64::from(v) >= F32::P) {
            return Err(Error::InvalidEncoding);
        }
        let seed = random()?;
        let r = uniform(&seed, b"pqtr/v2/linear-mask", self.ticks);
        let coeffs: Vec<Vec<u64>> = (0..self.t - 1)
            .map(|k| {
                let mut label = b"pqtr/v2/linear-coeff".to_vec();
                label.extend((k as u32).to_le_bytes());
                uniform(&seed, &label, self.ticks).to_vec()
            })
            .collect();
        let x64: Vec<u64> = x.iter().map(|&v| u64::from(v)).collect();
        let y = mask::<F32>(&x64, &r);
        let shares = Zeroizing::new(share::<F32>(&r, &coeffs, self.roster.len()));
        let mut out = self.prefix(ctx);
        out.extend(y.iter().flat_map(|&v| (v as u32).to_le_bytes()));
        // Every encapsulation comes before any pad: the pads are keyed to
        // all of the ciphertexts.
        let mut encapsulations = Vec::with_capacity(self.roster.len());
        for m in &self.roster.members {
            let coins = random()?;
            let (ct, ss) = kem::encapsulate(&m.key, *coins);
            encapsulations.push((ct, Zeroizing::new(ss)));
        }
        let digest = Self::order_digest(&out, encapsulations.iter().map(|(ct, _)| ct.as_ref()));
        for (j, ((ct, ss), s)) in encapsulations.iter().zip(shares.iter()).enumerate() {
            let mut v: Vec<u8> = s.iter().flat_map(|&e| (e as u32).to_le_bytes()).collect();
            self.pad(ss, &digest, j, &mut v);
            out.extend_from_slice(ct.as_ref());
            out.extend(v);
        }
        Ok(out)
    }

    /// Check a batch, then digest it: the batch digest and every order's
    /// h_o, in batch order. Each order byte is hashed once.
    fn digests(&self, ctx: &[u8], orders: &[&[u8]]) -> Result<(Hash, Vec<Hash>), Error> {
        let prefix = self.prefix(ctx);
        let mut seen = BTreeSet::new();
        let mut parts: Vec<u8> = b"pqtr/v2/linear-batch".to_vec();
        let mut keyed = Vec::with_capacity(orders.len());
        for &o in orders {
            if o.len() != self.order_len() || !o.starts_with(&prefix) {
                return Err(Error::InvalidEncoding);
            }
            let wraps: Vec<_> = (0..self.roster.len()).map(|j| self.wrap(o, j)).collect();
            for (j, &(ct, _)) in wraps.iter().enumerate() {
                if !seen.insert((j, ct)) {
                    return Err(Error::RepeatedCiphertext);
                }
            }
            let h = Self::order_digest(&o[..self.wraps_at()], wraps.iter().map(|w| w.0));
            let mut entry: Vec<&[u8]> = vec![&h];
            entry.extend(wraps.iter().map(|w| w.1));
            parts.extend(sha3_256(&entry));
            keyed.push(h);
        }
        Ok((sha3_256(&[&parts]), keyed))
    }

    /// The batch digest: orders in batch order. A batch that addresses one
    /// KEM ciphertext to the same member in two orders is refused; that
    /// covers a repeated order.
    pub fn batch(&self, ctx: &[u8], orders: &[&[u8]]) -> Result<Hash, Error> {
        self.digests(ctx, orders).map(|d| d.0)
    }

    /// Member `j`'s sum over a batch that `digests` accepted, with its
    /// private key. `keyed` holds the orders' digests.
    fn member_sum(
        &self,
        j: usize,
        sk: &kem::MlKem768PrivateKey,
        orders: &[&[u8]],
        keyed: &[Hash],
    ) -> Result<Zeroizing<Vec<u64>>, Error> {
        let mut acc = Zeroizing::new(vec![0u64; self.ticks]);
        for (&o, digest) in orders.iter().zip(keyed) {
            let (ct, padded) = self.wrap(o, j);
            let ct = kem::MlKem768Ciphertext::try_from(ct).map_err(|_| Error::InvalidEncoding)?;
            let ss = Zeroizing::new(kem::decapsulate(sk, &ct));
            let mut v = Zeroizing::new(padded.to_vec());
            self.pad(&ss, digest, j, &mut v);
            let share: Zeroizing<Vec<u64>> = Zeroizing::new(
                v.chunks(4)
                    .map(|c| u64::from(u32::from_le_bytes(c.try_into().unwrap())))
                    .collect(),
            );
            if share.iter().any(|&e| e >= F32::P) {
                return Err(Error::Inconsistent);
            }
            accumulate::<F32>(&mut acc, &share);
        }
        Ok(acc)
    }

    /// Σx over the batch from the members' sums.
    pub fn combine(
        &self,
        ctx: &[u8],
        orders: &[&[u8]],
        sums: &[SumRelease],
    ) -> Result<Vec<u32>, Error> {
        let batch = self.batch(ctx, orders)?;
        let mut members = BTreeSet::new();
        let mut points = Vec::new();
        for s in sums {
            let Some(j) = self
                .roster
                .members
                .iter()
                .position(|m| m.commitment.member == s.member)
            else {
                return Err(Error::WrongMember);
            };
            if s.tag != self.tag() || s.batch != batch || s.sum.len() != self.ticks {
                return Err(Error::WrongPolicy);
            }
            if !members.insert(s.member) {
                return Err(Error::DuplicateRelease);
            }
            if s.sum.iter().any(|&v| u64::from(v) >= F32::P) {
                return Err(Error::InvalidEncoding);
            }
            points.push((
                (j + 1) as u64,
                s.sum.iter().map(|&v| u64::from(v)).collect(),
            ));
        }
        let mut seed_parts = batch.to_vec();
        for s in sums {
            seed_parts.extend(s.member.to_le_bytes());
            seed_parts.extend(s.sum.iter().flat_map(|v| v.to_le_bytes()));
        }
        let masks = decode::<F32>(&points, self.t, &sha3_256(&[&seed_parts]))?;
        let prefix = self.prefix(ctx);
        let mut total = vec![0u64; self.ticks];
        for o in orders {
            let y: Vec<u64> = o[prefix.len()..prefix.len() + 4 * self.ticks]
                .chunks(4)
                .map(|c| u64::from(u32::from_le_bytes(c.try_into().unwrap())))
                .collect();
            if y.iter().any(|&v| v >= F32::P) {
                return Err(Error::InvalidEncoding);
            }
            accumulate::<F32>(&mut total, &y);
        }
        Ok(total
            .iter()
            .zip(&masks)
            .map(|(&a, &b)| sub::<F32>(a, b) as u32)
            .collect())
    }
}

impl Master {
    /// Decapsulate this member's wraps in the batch, release only their
    /// sum, then puncture the tag. A second call for the tag fails.
    pub fn release_sum(
        &mut self,
        epoch: &Epoch,
        policy: &LinearPolicy,
        ctx: &[u8],
        orders: &[&[u8]],
    ) -> Result<SumRelease, Error> {
        let member = epoch.commitment().member;
        let tag = policy.tag();
        let j = policy
            .roster
            .members
            .iter()
            .position(|m| m.commitment.member == member)
            .ok_or(Error::WrongMember)?;
        let (batch, keyed) = policy.digests(ctx, orders)?;
        let pair = self.key_pair(epoch, tag)?;
        if pair.pk() != policy.roster.members[j].key.as_ref() {
            return Err(Error::KeyMismatch);
        }
        let sum = policy.member_sum(j, pair.private_key(), orders, &keyed)?;
        drop(pair);
        self.puncture(tag);
        Ok(SumRelease {
            member,
            tag,
            batch,
            sum: sum.iter().map(|&v| v as u32).collect(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A five-element field, small enough to enumerate every mask.
    pub(crate) struct F5;
    impl Field for F5 {
        const P: u64 = 5;
        fn reduce(x: u64) -> u64 {
            x % 5
        }
    }

    #[test]
    fn reduction_matches_division() {
        for x in [
            0,
            1,
            F32::P - 1,
            F32::P,
            F32::P + 1,
            u64::MAX,
            (F32::P - 1) * (F32::P - 1),
            1 << 32,
            (1 << 32) + 4,
        ] {
            assert_eq!(F32::reduce(x), x % F32::P, "{x}");
        }
        assert_eq!(mul::<F32>(inv::<F32>(12345), 12345), 1);
    }

    /// The whole public view of a two-order batch (both masked vectors and
    /// all three member sums), plus everything one corrupted member decrypts,
    /// depends on the orders only through their sum. Exact, over every mask
    /// and every coefficient in a five-element field, through the same
    /// mask, share and accumulate code as the real field.
    #[test]
    fn view_depends_only_on_the_sum() {
        use std::collections::BTreeMap;
        let n = 3;
        let view = |x1: u64, x2: u64| {
            let mut hist: BTreeMap<Vec<u64>, u32> = BTreeMap::new();
            for r1 in 0..5 {
                for r2 in 0..5 {
                    for a1 in 0..5 {
                        for a2 in 0..5 {
                            let s1 = share::<F5>(&[r1], &[vec![a1]], n);
                            let s2 = share::<F5>(&[r2], &[vec![a2]], n);
                            let mut v = mask::<F5>(&[x1], &[r1]);
                            v.extend(mask::<F5>(&[x2], &[r2]));
                            v.push(s1[0][0]);
                            v.push(s2[0][0]);
                            for j in 0..n {
                                let mut acc = vec![0];
                                accumulate::<F5>(&mut acc, &s1[j]);
                                accumulate::<F5>(&mut acc, &s2[j]);
                                v.push(acc[0]);
                            }
                            *hist.entry(v).or_default() += 1;
                        }
                    }
                }
            }
            hist
        };
        for sum in 0..5 {
            let reference = view(0, sum);
            for x1 in 1..5 {
                assert_eq!(view(x1, (sum + 5 - x1) % 5), reference, "sum {sum} x1 {x1}");
            }
            assert_ne!(view(0, (sum + 1) % 5), reference);
        }
    }

    #[test]
    fn decoding_corrects_up_to_half_the_redundancy() {
        let t = 3;
        let secret = vec![17u64, 99, F32::P - 1];
        let coeffs = vec![vec![5u64, 6, 7], vec![123, 0, 456]];
        let shares = share::<F32>(&secret, &coeffs, 9);
        let points = |bad: &[usize]| -> Vec<(u64, Vec<u64>)> {
            shares
                .iter()
                .enumerate()
                .map(|(j, s)| {
                    let mut s = s.clone();
                    if bad.contains(&j) {
                        s[1] = add::<F32>(s[1], 1);
                    }
                    ((j + 1) as u64, s)
                })
                .collect()
        };
        let seed = [3; 32];
        assert_eq!(decode::<F32>(&points(&[]), t, &seed).unwrap(), secret);
        assert_eq!(
            decode::<F32>(&points(&[0, 8, 4]), t, &seed).unwrap(),
            secret
        );
        assert_eq!(
            decode::<F32>(&points(&[1, 2, 3, 4]), t, &seed),
            Err(Error::Inconsistent)
        );
        assert_eq!(
            decode::<F32>(&points(&[])[..2], t, &seed),
            Err(Error::InsufficientReleases)
        );
        // Exactly t points cannot detect anything.
        assert_ne!(decode::<F32>(&points(&[1])[..3], t, &seed).unwrap(), secret);
    }

    struct Fixture {
        masters: Vec<Master>,
        epochs: Vec<Epoch>,
        policy: LinearPolicy,
    }

    fn fixture(n: usize, t: usize, ticks: usize) -> Fixture {
        use crate::schedule::Member;
        use pqtr_core::Slot;
        let agg = Tag::new(
            Kind::Aggregate,
            Slot {
                chain_id: 1,
                epoch: 1,
                round: 1,
                outcome: 0,
            },
        );
        let masters: Vec<Master> = (0..n).map(|_| Master::generate().unwrap()).collect();
        let epochs: Vec<Epoch> = masters
            .iter()
            .enumerate()
            .map(|(i, m)| m.commit(i as Member, &[agg]).unwrap())
            .collect();
        let members: Vec<_> = epochs
            .iter()
            .map(|e| (e.commitment(), e.publish(agg).unwrap()))
            .collect();
        let policy = LinearPolicy::new(agg, t, ticks, &members).unwrap();
        Fixture {
            masters,
            epochs,
            policy,
        }
    }

    /// What member j unpads from an order standing alone.
    fn unpadded(f: &Fixture, j: usize, order: &[u8]) -> Result<Vec<u64>, Error> {
        let batch = [order];
        let (_, keyed) = f.policy.digests(b"", &batch)?;
        let pair = f.masters[j].key_pair(&f.epochs[j], f.policy.tag())?;
        f.policy
            .member_sum(j, pair.private_key(), &batch, &keyed)
            .map(|s| s.to_vec())
    }

    /// Every member's decrypted mask share differs from the mask itself and
    /// from every other member's: one share alone says nothing.
    #[test]
    fn members_receive_distinct_shares() {
        let f = fixture(4, 3, 16);
        let order = f.policy.seal(b"", &[0; 16]).unwrap();
        let shares: Vec<Vec<u64>> = (0..4).map(|j| unpadded(&f, j, &order).unwrap()).collect();
        let at = f.policy.prefix(b"").len();
        let y: Vec<u64> = order[at..at + 64]
            .chunks(4)
            .map(|c| u64::from(u32::from_le_bytes(c.try_into().unwrap())))
            .collect();
        for j in 0..4 {
            // x = 0, so y = r.
            assert!(shares[j].iter().zip(&y).all(|(a, b)| a != b), "member {j}");
            for k in 0..j {
                assert!(shares[j].iter().zip(&shares[k]).all(|(a, b)| a != b));
            }
        }
    }

    /// A wrap gives its share only inside the order it was sealed in. After
    /// one changed bit in any tick of y, or in any other member's KEM
    /// ciphertext, a member unpads something else or an out-of-range value.
    /// Padded shares are outside the digest (a pad cannot key itself), which
    /// is what the batch rule is for.
    #[test]
    fn pad_is_keyed_to_y_and_every_ciphertext() {
        let (n, ticks) = (4, 16);
        let f = fixture(n, 3, ticks);
        let order = f.policy.seal(b"", &[7; 16]).unwrap();
        let honest: Vec<Vec<u64>> = (0..n).map(|j| unpadded(&f, j, &order).unwrap()).collect();
        let y_at = f.policy.prefix(b"").len();
        let wrap_at = |k: usize| f.policy.wraps_at() + k * (KEM + 4 * ticks);
        let same =
            |j: usize, moved: &[u8]| unpadded(&f, j, moved).ok().as_ref() == Some(&honest[j]);
        for tick in 0..ticks {
            let mut moved = order.clone();
            moved[y_at + 4 * tick] ^= 1;
            for j in 0..n {
                assert!(!same(j, &moved), "y tick {tick}, member {j}");
            }
        }
        for k in 0..n {
            let mut moved = order.clone();
            moved[wrap_at(k) + KEM - 1] ^= 1;
            for j in (0..n).filter(|&j| j != k) {
                assert!(!same(j, &moved), "ciphertext {k}, member {j}");
            }
        }
        let mut moved = order.clone();
        moved[wrap_at(n - 1) + KEM] ^= 1;
        for j in 0..n - 1 {
            assert!(same(j, &moved), "member {j}");
        }
    }
}
