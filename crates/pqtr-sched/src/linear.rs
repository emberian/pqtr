//! Linear function release over construction A (route M). A trader with a
//! vector x over T ticks publishes y = x + r mod p and Shamir-shares the
//! mask r among the n members of an Aggregate tag, one ML-KEM wrap each.
//! For the batch that the tag's lane fixed, member j decapsulates its wraps
//! privately, adds its shares and releases only that sum, signed, then
//! punctures the tag. Any t correct sums give the sum of the masks, hence
//! the sum of the vectors; with more sums, up to (m − t)/2 wrong ones are
//! corrected.
//!
//! One batch per tag, the same for every member. The secrecy of an order
//! is the secrecy of its mask given the sum of the masks of one batch. If
//! some members summed a batch B and others B without one order, t sums of
//! each would give both totals, and their difference is that order. So a
//! member does not choose its batch: it sums the batch whose digest its
//! lane's [Decision] carries, which exists only after the local commit of
//! the block that listed the orders, and it refuses every other batch
//! before it decapsulates anything. Puncturing then makes the release the
//! member's only one.
//!
//! A sum release is signed with a one-time key that the member's schedule
//! commits in the tag's leaf (an aggregate seed is never released, so the
//! leaf holds this key's holder where other leaves hold a seed hash, and
//! no hash of an aggregate seed is published). The signature covers the
//! batch digest and the sum, under a key that is this member's for this
//! tag alone. Two releases of one
//! member that differ ([SumEquivocation]), or one for a batch the chain
//! did not fix ([crate::Resolver::verify_wrong_batch]), convict the member.
//!
//! A member's sum must hold each order's mask share once, and whatever
//! else a batch builder makes it hold must be something the builder could
//! have computed without the share. Three rules:
//! - every pad is keyed to the order digest h_o, which covers the header,
//!   the context, y and all n KEM ciphertexts, so a wrap moved under
//!   another y or beside another ciphertext unpads to noise;
//! - a batch in which the same KEM ciphertext is addressed to the same
//!   member twice is refused before anyone decapsulates;
//! - the pad is added in the field: a wrap carries u = s + v mod p, where
//!   v is uniform field elements from the member's KEM secret, h_o and the
//!   member's position, and the member takes s = u − v.
//!
//! The padded shares are outside h_o (a pad cannot key itself), so a copy
//! of an order that changes only padded shares passes the batch rule in
//! place of the original. With the third rule such a copy moves that
//! member's sum by u′ − u, which is public. A pad that is XORed into the
//! bytes of the share does not have this property: the member then sums
//! s ⊕ δ, which is not s plus a constant, and its sum beside the other
//! members' sums gives s.
//!
//! Every word of an order (the masked vector and the padded shares) must
//! be below p, which anyone checks. Unpadding is then total, and whether a
//! member releases for a batch depends on the batch's bytes alone, never
//! on what the member decrypts.
//!
//! Not provided: verifiable sharing (a trader can deal an inconsistent
//! sharing and spoil the batch, and correction then blames honest members),
//! input validity (nothing proves x is in range or funded), protection
//! against a batch stuffed with the adversary's own orders, and any rule
//! for which of two orders that share a ciphertext a batch builder should
//! keep. A signed sum is the member's statement, not a correct sum: a
//! member can sign a wrong one, and a builder that alters a padded share
//! moves an honest member's signed sum by the public difference. Decoding
//! corrects both.
use crate::lanes::Decision;
use crate::master::Master;
use crate::ots::OneTimeSignature;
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

/// The little-endian 32-bit words of `bytes`.
fn words(bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
    bytes
        .chunks(4)
        .map(|c| u64::from(u32::from_le_bytes(c.try_into().unwrap())))
}

/// Move the words of `stream` that are below p to `out`, until it holds
/// `count`. A word at or above p is skipped, not reduced, so every kept
/// word is uniform in the field.
fn keep_below_p(stream: &[u8], count: usize, out: &mut Vec<u64>) {
    for v in words(stream) {
        if v < F32::P && out.len() < count {
            out.push(v);
        }
    }
}

/// Uniform field elements by rejection from SHAKE256 over `input` and a
/// block counter.
fn uniform(input: &[&[u8]], count: usize) -> Zeroizing<Vec<u64>> {
    let mut out = Zeroizing::new(Vec::with_capacity(count));
    let mut block = 0u32;
    while out.len() < count {
        let mut buf = Zeroizing::new(vec![0u8; 4 * (count - out.len() + 8)]);
        let counter = block.to_le_bytes();
        let mut parts = input.to_vec();
        parts.push(&counter);
        shake256(&parts, &mut buf);
        keep_below_p(&buf, count, &mut out);
        block += 1;
    }
    out
}

/// What a wrap carries for a share s under the pad v: u = s + v.
fn padded(share: &[u64], pad: &[u64]) -> Vec<u64> {
    share
        .iter()
        .zip(pad)
        .map(|(&s, &v)| add::<F32>(s, v))
        .collect()
}

/// s = u − v, for any words u below p.
fn unpadded(wire: &[u64], pad: &[u64]) -> Zeroizing<Vec<u64>> {
    Zeroizing::new(
        wire.iter()
            .zip(pad)
            .map(|(&u, &v)| sub::<F32>(u, v))
            .collect(),
    )
}

/// Released by one member for one batch: the sum of its mask shares,
/// signed with the one-time key of the member's leaf for the tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SumRelease {
    pub member: Member,
    pub tag: Tag,
    pub batch: Hash,
    pub sum: Vec<u32>,
    pub signature: OneTimeSignature,
}

impl SumRelease {
    /// What the signature covers: the batch digest and the sum. The key is
    /// the one of the member's leaf for the tag and signs nothing else, so
    /// the signature names both.
    fn message(batch: &Hash, sum: &[u32]) -> Hash {
        let words: Vec<u8> = sum.iter().flat_map(|v| v.to_le_bytes()).collect();
        sha3_256(&[b"pqtr/v2/linear-sum", batch, &words])
    }
}

/// Two releases of one member for one tag that differ in batch or sum,
/// both signed with the leaf's one-time key. An honest member signs once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SumEquivocation(pub SumRelease, pub SumRelease);

/// The sharing policy for one Aggregate tag: a roster, a threshold and the
/// vector length.
pub struct LinearPolicy {
    roster: Roster,
    /// Per member, the holder of the one-time key that signs its release.
    signers: Vec<Hash>,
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
        // The roster keeps the members in the order given. In an aggregate
        // leaf the first hash is the release key's holder; the roster has
        // checked it against the member's root, which the policy names.
        let signers: Vec<Hash> = members.iter().map(|(_, p)| p.seed_hash).collect();
        let mut header = NAME.to_vec();
        header.extend(tag.encode());
        header.extend(sha3_256(&[&policy]));
        Ok(Self {
            roster,
            signers,
            t,
            ticks,
            header,
        })
    }

    pub fn tag(&self) -> Tag {
        self.roster.tag
    }

    /// The policy's name: a digest of the tag, the threshold, the vector
    /// length and every member's record and key. An aggregate lane is
    /// founded for it.
    pub fn id(&self) -> Hash {
        sha3_256(&[b"pqtr/v2/linear-policy-id", &self.header])
    }

    /// Check one release on its own: a member of the roster, this tag, a
    /// sum of field elements of the policy's length, and the signature of
    /// the member's release key. Returns the member's position.
    pub fn verify_sum(&self, s: &SumRelease) -> Result<usize, Error> {
        let j = self
            .roster
            .members
            .iter()
            .position(|m| m.commitment.member == s.member)
            .ok_or(Error::WrongMember)?;
        if s.tag != self.tag() || s.sum.len() != self.ticks {
            return Err(Error::WrongPolicy);
        }
        if s.sum.iter().any(|&v| u64::from(v) >= F32::P) {
            return Err(Error::InvalidEncoding);
        }
        let msg = SumRelease::message(&s.batch, &s.sum);
        if !s.signature.verify(&self.signers[j], &msg) {
            return Err(Error::BadSignature);
        }
        Ok(j)
    }

    /// Check evidence that a member signed two different releases for this
    /// tag. Returns the member.
    pub fn verify_equivocation(&self, e: &SumEquivocation) -> Result<Member, Error> {
        let (a, b) = (&e.0, &e.1);
        if a.member != b.member || (a.batch == b.batch && a.sum == b.sum) {
            return Err(Error::NotEquivocation);
        }
        self.verify_sum(a)?;
        self.verify_sum(b)?;
        Ok(a.member)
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

    /// Member j's pad in one order: one uniform field element per tick.
    fn pad(&self, ss: &[u8; 32], order: &Hash, j: usize) -> Zeroizing<Vec<u64>> {
        uniform(
            &[b"pqtr/v2/linear-wrap", ss, order, &(j as u32).to_le_bytes()],
            self.ticks,
        )
    }

    /// Seal one vector. Every entry must be below p = 2^32 − 5.
    pub fn seal(&self, ctx: &[u8], x: &[u32]) -> Result<Vec<u8>, Error> {
        if x.len() != self.ticks || x.iter().any(|&v| u64::from(v) >= F32::P) {
            return Err(Error::InvalidEncoding);
        }
        let seed = random()?;
        let r = uniform(&[b"pqtr/v2/linear-mask", &*seed], self.ticks);
        let coeffs: Vec<Vec<u64>> = (0..self.t - 1)
            .map(|k| {
                let mut label = b"pqtr/v2/linear-coeff".to_vec();
                label.extend((k as u32).to_le_bytes());
                uniform(&[&label, &*seed], self.ticks).to_vec()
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
            let u = padded(s, &self.pad(ss, &digest, j));
            out.extend_from_slice(ct.as_ref());
            out.extend(u.iter().flat_map(|&e| (e as u32).to_le_bytes()));
        }
        Ok(out)
    }

    /// Check a batch, then digest it: the batch digest and every order's
    /// h_o, in batch order. Each order byte is hashed once. Every refusal
    /// here is a function of the batch's bytes.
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
            // Every word is a field element: one encoding per order, and
            // no member's unpadding can fail.
            let y = &o[prefix.len()..self.wraps_at()];
            if words(y).any(|v| v >= F32::P) {
                return Err(Error::InvalidEncoding);
            }
            if wraps.iter().any(|w| words(w.1).any(|v| v >= F32::P)) {
                return Err(Error::InvalidEncoding);
            }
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
    /// private key. `keyed` holds the orders' digests. Nothing here fails
    /// on such a batch: the ciphertext length is the policy's.
    fn member_sum(
        &self,
        j: usize,
        sk: &kem::MlKem768PrivateKey,
        orders: &[&[u8]],
        keyed: &[Hash],
    ) -> Result<Zeroizing<Vec<u64>>, Error> {
        let mut acc = Zeroizing::new(vec![0u64; self.ticks]);
        for (&o, digest) in orders.iter().zip(keyed) {
            let (ct, wire) = self.wrap(o, j);
            let ct = kem::MlKem768Ciphertext::try_from(ct).map_err(|_| Error::InvalidEncoding)?;
            let ss = Zeroizing::new(kem::decapsulate(sk, &ct));
            let wire: Vec<u64> = words(wire).collect();
            accumulate::<F32>(&mut acc, &unpadded(&wire, &self.pad(&ss, digest, j)));
        }
        Ok(acc)
    }

    /// Σx over the batch from the members' sums. Every release must be
    /// signed by its member for this batch; a release that is not refuses
    /// the call, so a caller drops it and may keep it as evidence.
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
            let j = self.verify_sum(s)?;
            if s.batch != batch {
                return Err(Error::WrongPolicy);
            }
            if !members.insert(s.member) {
                return Err(Error::DuplicateRelease);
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
            let y: Vec<u64> = words(&o[prefix.len()..self.wraps_at()]).collect();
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
    /// The release rule for an aggregate lane: decapsulate this member's
    /// wraps in the decided batch, release only their sum, signed, then
    /// puncture the tag. `orders` must be the batch the decision fixed;
    /// any other batch is refused before anything is decapsulated, and
    /// leaves the member able to release for the right one. A [Decision]
    /// exists only after the local commit of the block that fixed the
    /// batch. A second call for the tag fails.
    pub fn release_sum(
        &mut self,
        epoch: &Epoch,
        policy: &LinearPolicy,
        ctx: &[u8],
        orders: &[&[u8]],
        decision: &Decision,
    ) -> Result<SumRelease, Error> {
        let member = epoch.commitment().member;
        let tag = policy.tag();
        let j = policy
            .roster
            .members
            .iter()
            .position(|m| m.commitment.member == member)
            .ok_or(Error::WrongMember)?;
        if decision.tag() != tag {
            return Err(Error::WrongSlot);
        }
        let (batch, keyed) = policy.digests(ctx, orders)?;
        if decision.batch() != Some(batch) {
            return Err(Error::WrongBatch);
        }
        let (pair, signer) = self.key_pair(epoch, tag)?;
        if pair.pk() != policy.roster.members[j].key.as_ref() {
            return Err(Error::KeyMismatch);
        }
        let sum = policy.member_sum(j, pair.private_key(), orders, &keyed)?;
        drop(pair);
        let sum: Vec<u32> = sum.iter().map(|&v| v as u32).collect();
        let signature = signer.sign(&SumRelease::message(&batch, &sum));
        self.puncture(tag);
        Ok(SumRelease {
            member,
            tag,
            batch,
            sum,
            signature,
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

    /// The decision of a lane that fixed this batch; of one that closed
    /// with no batch if the batch rule refuses it.
    fn fixed(policy: &LinearPolicy, batch: &[&[u8]]) -> Decision {
        Decision::for_batch(policy.tag(), policy.batch(b"", batch).ok())
    }

    /// What member j unpads from an order standing alone.
    fn share_of(f: &Fixture, j: usize, order: &[u8]) -> Result<Vec<u64>, Error> {
        let batch = [order];
        let (_, keyed) = f.policy.digests(b"", &batch)?;
        let (pair, _) = f.masters[j].key_pair(&f.epochs[j], f.policy.tag())?;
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
        let shares: Vec<Vec<u64>> = (0..4).map(|j| share_of(&f, j, &order).unwrap()).collect();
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
    /// ciphertext, a member unpads something else (or the order has a word
    /// out of range and is refused). Padded shares are outside the digest
    /// (a pad cannot key itself): a change to one member's leaves the
    /// others' shares as they were.
    #[test]
    fn pad_is_keyed_to_y_and_every_ciphertext() {
        let (n, ticks) = (4, 16);
        let f = fixture(n, 3, ticks);
        let order = f.policy.seal(b"", &[7; 16]).unwrap();
        let honest: Vec<Vec<u64>> = (0..n).map(|j| share_of(&f, j, &order).unwrap()).collect();
        let y_at = f.policy.prefix(b"").len();
        let wrap_at = |k: usize| f.policy.wraps_at() + k * (KEM + 4 * ticks);
        let same =
            |j: usize, moved: &[u8]| share_of(&f, j, moved).ok().as_ref() == Some(&honest[j]);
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

    #[test]
    fn rejection_skips_words_at_or_above_p() {
        let p = F32::P as u32;
        let stream: Vec<u8> = [p - 1, p, 0, u32::MAX, 7, p + 1, 9]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let mut out = Vec::new();
        keep_below_p(&stream, 4, &mut out);
        assert_eq!(out, [F32::P - 1, 0, 7, 9]);
        out.clear();
        keep_below_p(&stream, 2, &mut out);
        assert_eq!(out, [F32::P - 1, 0]);
        let drawn = uniform(&[b"label", &[1; 32]], 4096);
        assert!(drawn.len() == 4096 && drawn.iter().all(|&v| v < F32::P));
        assert_eq!(drawn, uniform(&[b"label", &[1; 32]], 4096));
        assert_ne!(drawn, uniform(&[b"label", &[2; 32]], 4096));
    }

    /// Where member j's padded share lies in an order.
    fn wire_at(f: &Fixture, j: usize) -> std::ops::Range<usize> {
        let len = 4 * f.policy.ticks;
        let at = f.policy.wraps_at() + j * (KEM + len) + KEM;
        at..at + len
    }

    /// `order` with member j's padded words replaced by `to(word)`.
    fn rewrite(f: &Fixture, order: &mut [u8], j: usize, to: impl Fn(u64) -> u64) {
        for c in order[wire_at(f, j)].chunks_mut(4) {
            let u = u64::from(u32::from_le_bytes((&*c).try_into().unwrap()));
            c.copy_from_slice(&(to(u) as u32).to_le_bytes());
        }
    }

    /// All 32 bits flipped. Below p unless the word was below 5.
    fn flip(u: u64) -> u64 {
        u ^ 0xffff_ffff
    }

    /// An order whose padded shares all stay below p when flipped: all but
    /// about one sealing in 2^27 at these sizes.
    fn seal_flippable(f: &Fixture, x: &[u32]) -> Vec<u8> {
        loop {
            let o = f.policy.seal(b"", x).unwrap();
            if (0..f.masters.len()).all(|j| words(&o[wire_at(f, j)]).all(|u| flip(u) < F32::P)) {
                return o;
            }
        }
    }

    /// Every member's sum over a batch, without releasing.
    fn sums(f: &Fixture, batch: &[&[u8]]) -> Vec<Vec<u64>> {
        let (_, keyed) = f.policy.digests(b"", batch).unwrap();
        (0..f.masters.len())
            .map(|j| {
                let (pair, _) = f.masters[j].key_pair(&f.epochs[j], f.policy.tag()).unwrap();
                f.policy
                    .member_sum(j, pair.private_key(), batch, &keyed)
                    .unwrap()
                    .to_vec()
            })
            .collect()
    }

    /// An order of the batch builder's own: sealed by it, then with some
    /// padded shares overwritten, so not even a consistent sharing.
    fn own_order(f: &Fixture, k: usize, ticks: usize) -> Vec<u8> {
        let x: Vec<u32> = (0..ticks as u32).map(|i| 1000 * k as u32 + i).collect();
        let mut o = f.policy.seal(b"", &x).unwrap();
        rewrite(f, &mut o, k % f.masters.len(), |_| {
            0x0101_0101 * (k as u64 + 1)
        });
        o
    }

    /// The format, from the outside: member j's wrap is its KEM ciphertext
    /// and, per tick, share + pad mod p, where the pad is the words of
    /// SHAKE256(`pqtr/v2/linear-wrap` ‖ ss_j ‖ h_o ‖ j ‖ block 0) and the
    /// shares lie on a polynomial of degree below t through y − x at zero.
    #[test]
    fn a_wrap_is_the_share_plus_the_keyed_pad() {
        let (n, t, ticks) = (5, 3, 4);
        let f = fixture(n, t, ticks);
        let x = [1, 2, 0xdead_beef, (F32::P - 1) as u32];
        let (order, pads) = loop {
            let order = f.policy.seal(b"", &x).unwrap();
            let (_, keyed) = f.policy.digests(b"", &[&order]).unwrap();
            let pads: Vec<Vec<u64>> = (0..n)
                .map(|j| {
                    let (pair, _) = f.masters[j].key_pair(&f.epochs[j], f.policy.tag()).unwrap();
                    let ct = kem::MlKem768Ciphertext::try_from(f.policy.wrap(&order, j).0).unwrap();
                    let ss = kem::decapsulate(pair.private_key(), &ct);
                    let mut stream = vec![0u8; 4 * ticks];
                    shake256(
                        &[
                            b"pqtr/v2/linear-wrap",
                            &ss,
                            &keyed[0],
                            &(j as u32).to_le_bytes(),
                            &0u32.to_le_bytes(),
                        ],
                        &mut stream,
                    );
                    words(&stream).collect()
                })
                .collect();
            // A stream word at or above p is skipped; take a sealing
            // without one.
            if pads.iter().flatten().all(|&v| v < F32::P) {
                break (order, pads);
            }
        };
        let y_at = f.policy.prefix(b"").len();
        let y: Vec<u64> = words(&order[y_at..f.policy.wraps_at()]).collect();
        let shares: Vec<Vec<u64>> = (0..n)
            .map(|j| {
                words(&order[wire_at(&f, j)])
                    .zip(&pads[j])
                    .map(|(u, &v)| sub::<F32>(u, v))
                    .collect()
            })
            .collect();
        let xs: Vec<u64> = (1..=t as u64).collect();
        let through = |at: u64, i: usize| {
            lagrange_at::<F32>(&xs, at)
                .iter()
                .zip(&shares)
                .fold(0, |acc, (&w, s)| add::<F32>(acc, mul::<F32>(w, s[i])))
        };
        for i in 0..ticks {
            assert_eq!(through(0, i), sub::<F32>(y[i], u64::from(x[i])), "tick {i}");
            for j in t..n {
                assert_eq!(
                    through((j + 1) as u64, i),
                    shares[j][i],
                    "tick {i}, member {j}"
                );
            }
        }
        for j in 0..n {
            assert_eq!(share_of(&f, j, &order).unwrap(), shares[j], "member {j}");
        }
    }

    /// What adding the pad in the field gives. Take an honest order and
    /// replace padded shares, for any members, by any words below p. The
    /// copy passes the batch rule in place of the original, and each
    /// member's sum moves by exactly new word − old word, with another
    /// honest order and the builder's own orders in the batch. The sums
    /// over the altered batch are therefore a public function of the sums
    /// over the original one: the copy shows its builder nothing that the
    /// original batch does not.
    #[test]
    fn an_altered_padded_share_moves_the_sum_by_a_public_amount() {
        let (n, t, ticks) = (5, 3, 3);
        let f = fixture(n, t, ticks);
        let o1 = seal_flippable(&f, &[123_456_789, 0, (F32::P - 1) as u32]);
        let o2 = f.policy.seal(b"", &[987_654_321, 7, 7]).unwrap();
        let own = own_order(&f, 1, ticks);
        let before = sums(&f, &[&o1, &o2, &own]);
        let changes: [(&str, fn(u64) -> u64); 5] = [
            ("every bit flipped", flip),
            ("zero", |_| 0),
            ("p - 1", |_| F32::P - 1),
            ("plus one", |u| add::<F32>(u, 1)),
            ("unchanged", |u| u),
        ];
        let sets: Vec<Vec<usize>> = (0..n)
            .map(|j| vec![j])
            .chain([vec![0, 2], vec![1, 3, 4], (0..n).collect()])
            .collect();
        for (name, to) in changes {
            for set in &sets {
                let mut copy = o1.clone();
                for &j in set {
                    rewrite(&f, &mut copy, j, to);
                }
                let after = sums(&f, &[&copy, &o2, &own]);
                for j in 0..n {
                    let moved: Vec<u64> = words(&copy[wire_at(&f, j)])
                        .zip(words(&o1[wire_at(&f, j)]))
                        .zip(&before[j])
                        .map(|((new, old), &s)| add::<F32>(s, sub::<F32>(new, old)))
                        .collect();
                    assert_eq!(
                        after[j], moved,
                        "{name}, members {set:?}, sum of member {j}"
                    );
                }
            }
        }
    }

    /// The attack that a pad XORed into the share's bytes allows, as its
    /// builder would run it against that code; returns the vector it
    /// computes for the first order and the vector that was sealed.
    ///
    /// The batch holds a copy of an honest order in which the padded
    /// shares of `flips` have every bit flipped, a second honest order and
    /// `own` orders of the builder's. Every member releases through
    /// `release_sum`. The builder takes its own orders' contributions out
    /// of the sums and fits the sum polynomial to the members it left
    /// alone. Under XOR a flipped member j would have added 4 − s − … in
    /// place of its share s of the first order (2^32 − 1 − s = 4 − s mod
    /// p), so its sum misses the polynomial by 4 − 2s, which gives s.
    /// Those shares, with the `corrupted` member's own, are t points of
    /// the first order's mask polynomial.
    fn isolate(flips: &[usize], corrupted: Option<usize>, own: usize) -> (Vec<u64>, Vec<u64>) {
        let (n, t, ticks) = (4, 2, 2);
        assert!(flips.len() + usize::from(corrupted.is_some()) >= t && n - flips.len() >= t);
        let mut f = fixture(n, t, ticks);
        let x1 = [123_456_789u32, 5];
        let o1 = seal_flippable(&f, &x1);
        let o2 = f.policy.seal(b"", &[987_654_321, 7]).unwrap();
        let owned: Vec<Vec<u8>> = (0..own).map(|k| own_order(&f, k, ticks)).collect();
        let mut copy = o1.clone();
        for &j in flips {
            rewrite(&f, &mut copy, j, flip);
        }
        let mut batch: Vec<&[u8]> = vec![&copy, &o2];
        for (k, o) in owned.iter().enumerate() {
            batch.insert(k % 3, o);
        }
        f.policy
            .batch(b"", &batch)
            .expect("the batch rule admits the altered copy");
        // What the builder knows before any release: what its own orders
        // give each member, and the corrupted member's share of order 1.
        let mut mine = vec![vec![0u64; ticks]; n];
        for o in &owned {
            for (j, acc) in mine.iter_mut().enumerate() {
                accumulate::<F32>(acc, &share_of(&f, j, o).unwrap());
            }
        }
        let mut known: Vec<(u64, Vec<u64>)> = corrupted
            .map(|c| ((c + 1) as u64, share_of(&f, c, &o1).unwrap()))
            .into_iter()
            .collect();
        let released: Vec<Vec<u64>> = (0..n)
            .map(|j| {
                let r = f.masters[j]
                    .release_sum(&f.epochs[j], &f.policy, b"", &batch, &fixed(&f.policy, &batch))
                    .unwrap();
                (0..ticks)
                    .map(|i| sub::<F32>(u64::from(r.sum[i]), mine[j][i]))
                    .collect()
            })
            .collect();
        let value = |points: &[(u64, Vec<u64>)], at: u64, i: usize| {
            let xs: Vec<u64> = points[..t].iter().map(|p| p.0).collect();
            lagrange_at::<F32>(&xs, at)
                .iter()
                .zip(points)
                .fold(0, |acc, (&w, p)| add::<F32>(acc, mul::<F32>(w, p.1[i])))
        };
        let untouched: Vec<(u64, Vec<u64>)> = (0..n)
            .filter(|j| !flips.contains(j))
            .map(|j| ((j + 1) as u64, released[j].clone()))
            .collect();
        for &j in flips {
            let at = (j + 1) as u64;
            let share = (0..ticks)
                .map(|i| {
                    let miss = sub::<F32>(released[j][i], value(&untouched, at, i));
                    mul::<F32>(sub::<F32>(4, miss), inv::<F32>(2))
                })
                .collect();
            known.push((at, share));
        }
        let y_at = f.policy.prefix(b"").len();
        let recovered = words(&o1[y_at..f.policy.wraps_at()])
            .enumerate()
            .map(|(i, y)| sub::<F32>(y, value(&known, 0, i)))
            .collect();
        (recovered, x1.iter().map(|&v| u64::from(v)).collect())
    }

    /// One flipped member and one corrupted member (n = 4, t = 2): the
    /// case first run against the XOR pad, for each honest member in turn.
    #[test]
    fn a_flipped_padded_share_isolates_no_order() {
        for j in 0..3 {
            let (recovered, x) = isolate(&[j], Some(3), 0);
            assert_ne!(recovered, x, "member {j} flipped");
        }
    }

    /// t members flipped and nobody corrupted (n ≥ 2t).
    #[test]
    fn flips_for_several_members_isolate_no_order() {
        for flips in [[0, 1], [0, 2], [1, 3], [2, 3]] {
            let (recovered, x) = isolate(&flips, None, 0);
            assert_ne!(recovered, x, "members {flips:?} flipped");
        }
    }

    /// The same with orders of the builder's own in the batch.
    #[test]
    fn flips_beside_the_builders_own_orders_isolate_no_order() {
        for (flips, corrupted, own) in [
            (vec![0], Some(3), 1),
            (vec![2], Some(0), 3),
            (vec![0, 1], None, 2),
            (vec![1, 2], Some(3), 4),
        ] {
            let (recovered, x) = isolate(&flips, corrupted, own);
            assert_ne!(recovered, x, "members {flips:?} flipped, {own} own orders");
        }
    }

    /// An order with a word at or above p, in the masked vector or in any
    /// member's padded share, is refused by the batch rule, by the
    /// combiner and by every member. The refusal is a function of the
    /// order's bytes and costs a member nothing: all of them still release
    /// for a batch without that order.
    #[test]
    fn a_word_out_of_range_is_refused_before_any_release() {
        let (n, t, ticks) = (4, 2, 2);
        let mut f = fixture(n, t, ticks);
        let (x1, x2) = ([3u32, 4], [10u32, 20]);
        let good = f.policy.seal(b"", &x1).unwrap();
        let other = f.policy.seal(b"", &x2).unwrap();
        let y_at = f.policy.prefix(b"").len();
        let mut places: Vec<usize> = (0..ticks).map(|i| y_at + 4 * i).collect();
        for j in 0..n {
            places.extend(wire_at(&f, j).step_by(4));
        }
        for at in places {
            for word in [F32::P as u32, u32::MAX] {
                let mut bad = good.clone();
                bad[at..at + 4].copy_from_slice(&word.to_le_bytes());
                let batch: [&[u8]; 2] = [&other, &bad];
                assert_eq!(
                    f.policy.batch(b"", &batch),
                    Err(Error::InvalidEncoding),
                    "{at}"
                );
                assert_eq!(
                    f.policy.combine(b"", &batch, &[]),
                    Err(Error::InvalidEncoding)
                );
                for j in 0..n {
                    assert_eq!(
                        f.masters[j].release_sum(&f.epochs[j], &f.policy, b"", &batch, &fixed(&f.policy, &batch)),
                        Err(Error::InvalidEncoding),
                        "word at {at}, member {j}"
                    );
                }
            }
        }
        let batch: [&[u8]; 2] = [&other, &good];
        let releases: Vec<SumRelease> = (0..n)
            .map(|j| {
                f.masters[j]
                    .release_sum(&f.epochs[j], &f.policy, b"", &batch, &fixed(&f.policy, &batch))
                    .unwrap()
            })
            .collect();
        assert_eq!(f.policy.combine(b"", &batch, &releases).unwrap(), [13, 24]);
    }

    /// A release names the padded shares its member summed: the batch
    /// digest covers them, so sums released for one batch do not combine
    /// with a batch that differs in one padded word.
    #[test]
    fn a_release_names_the_padded_shares_it_summed() {
        let (n, t, ticks) = (4, 2, 2);
        let mut f = fixture(n, t, ticks);
        let o1 = f.policy.seal(b"", &[3, 4]).unwrap();
        let o2 = f.policy.seal(b"", &[10, 20]).unwrap();
        let batch: [&[u8]; 2] = [&o1, &o2];
        let releases: Vec<SumRelease> = (0..n)
            .map(|j| {
                f.masters[j]
                    .release_sum(&f.epochs[j], &f.policy, b"", &batch, &fixed(&f.policy, &batch))
                    .unwrap()
            })
            .collect();
        assert_eq!(f.policy.combine(b"", &batch, &releases).unwrap(), [13, 24]);
        for j in 0..n {
            let mut copy = o1.clone();
            rewrite(&f, &mut copy, j, |u| add::<F32>(u, 1));
            let altered: [&[u8]; 2] = [&copy, &o2];
            assert_ne!(f.policy.batch(b"", &altered), f.policy.batch(b"", &batch));
            assert_eq!(
                f.policy.combine(b"", &altered, &releases),
                Err(Error::WrongPolicy),
                "member {j}"
            );
        }
    }

    /// Why every member must sum the same batch. Two members sum a batch of
    /// two orders and the other two sum it without the first order; each
    /// pair is a threshold, so both totals decode, and their difference is
    /// the first order's vector. The sums here are taken with the private
    /// keys directly: `release_sum` never produces the second pair.
    #[test]
    fn two_batches_of_one_tag_would_open_an_order() {
        let (n, t, ticks) = (4, 2, 2);
        let f = fixture(n, t, ticks);
        let (x1, x2) = ([123_456_789u32, 5], [987_654_321u32, 7]);
        let o1 = f.policy.seal(b"", &x1).unwrap();
        let o2 = f.policy.seal(b"", &x2).unwrap();
        let (both, one): ([&[u8]; 2], [&[u8]; 1]) = ([&o1, &o2], [&o2]);
        let masks = |batch: &[&[u8]], members: [usize; 2]| -> Vec<u64> {
            let s = sums(&f, batch);
            let points: Vec<(u64, Vec<u64>)> = members
                .iter()
                .map(|&j| ((j + 1) as u64, s[j].clone()))
                .collect();
            decode::<F32>(&points, t, &[0; 32]).unwrap()
        };
        let y_at = f.policy.prefix(b"").len();
        let y1: Vec<u64> = words(&o1[y_at..f.policy.wraps_at()]).collect();
        let (r_both, r_one) = (masks(&both, [0, 1]), masks(&one, [2, 3]));
        let opened: Vec<u64> = (0..ticks)
            .map(|i| sub::<F32>(y1[i], sub::<F32>(r_both[i], r_one[i])))
            .collect();
        assert_eq!(opened, [u64::from(x1[0]), u64::from(x1[1])]);
    }

    /// The rule that prevents it: a member sums the batch its lane's
    /// decision carries and refuses every other one before it decapsulates,
    /// so the refusal leaves its one release unspent.
    #[test]
    fn a_member_sums_only_the_decided_batch() {
        let (n, t, ticks) = (4, 2, 2);
        let mut f = fixture(n, t, ticks);
        let o1 = f.policy.seal(b"", &[3, 4]).unwrap();
        let o2 = f.policy.seal(b"", &[10, 20]).unwrap();
        let (both, one, swapped): ([&[u8]; 2], [&[u8]; 1], [&[u8]; 2]) =
            ([&o1, &o2], [&o2], [&o2, &o1]);
        let decision = fixed(&f.policy, &both);
        assert_eq!(decision.batch(), Some(f.policy.batch(b"", &both).unwrap()));
        let closed = Decision::for_batch(f.policy.tag(), None);
        let mut elsewhere = f.policy.tag();
        elsewhere.slot.round += 1;
        let other_lane = Decision::for_batch(elsewhere, decision.batch());
        let mut releases = Vec::new();
        for j in 0..n {
            let (m, e) = (&mut f.masters[j], &f.epochs[j]);
            assert_eq!(
                m.release_sum(e, &f.policy, b"", &one, &decision),
                Err(Error::WrongBatch)
            );
            assert_eq!(
                m.release_sum(e, &f.policy, b"", &swapped, &decision),
                Err(Error::WrongBatch)
            );
            assert_eq!(
                m.release_sum(e, &f.policy, b"", &both, &closed),
                Err(Error::WrongBatch)
            );
            assert_eq!(
                m.release_sum(e, &f.policy, b"", &both, &other_lane),
                Err(Error::WrongSlot)
            );
            releases.push(m.release_sum(e, &f.policy, b"", &both, &decision).unwrap());
            assert_eq!(
                m.release_sum(e, &f.policy, b"", &both, &decision),
                Err(Error::Punctured)
            );
        }
        assert!(releases.iter().all(|r| Some(r.batch) == decision.batch()));
        assert_eq!(f.policy.combine(b"", &both, &releases).unwrap(), [13, 24]);
    }

    /// An aggregate leaf holds the release key's holder where other leaves
    /// hold a seed hash, and the release is signed with that key over the
    /// batch and the sum. The key is the member's own: under another
    /// member's name the signature fails.
    #[test]
    fn a_sum_release_is_signed_by_the_leaf_key() {
        use pqtr_core::keccak;
        let (n, t, ticks) = (4, 2, 2);
        let mut f = fixture(n, t, ticks);
        let tag = f.policy.tag();
        let o1 = f.policy.seal(b"", &[3, 4]).unwrap();
        let batch: [&[u8]; 1] = [&o1];
        for j in 0..n {
            let published = f.epochs[j].publish(tag).unwrap();
            let seed = f.masters[j].seed(j as Member, tag).unwrap();
            assert_ne!(published.seed_hash, keccak(&[seed.as_ref()]));
            let (pair, signer) = f.masters[j].key_pair(&f.epochs[j], tag).unwrap();
            assert_eq!(published.seed_hash, signer.holder());
            assert_eq!(published.seed_hash, f.policy.signers[j]);
            assert_eq!(pair.pk(), &published.key);
            let r = f.masters[j]
                .release_sum(&f.epochs[j], &f.policy, b"", &batch, &fixed(&f.policy, &batch))
                .unwrap();
            let msg = SumRelease::message(&r.batch, &r.sum);
            assert!(r.signature.verify(&published.seed_hash, &msg));
            assert_eq!(f.policy.verify_sum(&r), Ok(j));
            // Each signed field is covered.
            let mut other = r.clone();
            other.sum[1] = (other.sum[1] + 1) % F32::P as u32;
            assert_eq!(f.policy.verify_sum(&other), Err(Error::BadSignature));
            let mut other = r.clone();
            other.batch[31] ^= 1;
            assert_eq!(f.policy.verify_sum(&other), Err(Error::BadSignature));
            let mut other = r.clone();
            other.member = ((j + 1) % n) as Member;
            assert_eq!(f.policy.verify_sum(&other), Err(Error::BadSignature));
            let mut other = r.clone();
            other.sum[0] = F32::P as u32;
            assert_eq!(f.policy.verify_sum(&other), Err(Error::InvalidEncoding));
            let mut other = r.clone();
            other.tag.slot.round += 1;
            assert_eq!(f.policy.verify_sum(&other), Err(Error::WrongPolicy));
            let mut other = r.clone();
            other.member = n as Member;
            assert_eq!(f.policy.verify_sum(&other), Err(Error::WrongMember));
        }
        // A master of another schedule holds another signing key.
        let stranger = Master::generate().unwrap();
        assert_eq!(
            stranger.key_pair(&f.epochs[0], tag).err(),
            Some(Error::WrongRoot)
        );
    }
}
