//! One maker's dealing of one ML-KEM-768 key: Shamir shares of the packed
//! secret vector for a holder body, a hash commitment per share, the public
//! combination polynomials that let each holder (and, at release, anyone)
//! check a share, and a proof that what the shares rebuild is the short
//! secret of the posted encapsulation key.
//!
//! The statement proved, for a posted key ek = (t-hat, rho_A):
//!   there is s in {-2..2}^768 with t - A s in {-2..2}^768, and the
//!   committed shares rebuild pack(s).
//! Shortness is exact (the vanishing polynomial x(x^2-1)(x^2-4) on each of
//! the 1536 coefficients), so a key that passes decapsulates like a stock
//! key. The proof is VOLE-in-the-head over GF(3329) with a degree-5 check
//! (QuickSilver's polynomial check, eprint 2021/076 section 5) and uses
//! only SHAKE and SHA3.
//!
//! How the shares are tied to the proof. The maker commits every share by
//! hash and commits the witness (s, beta) inside the proof before the
//! challenge d exists. It then publishes, for u < rho,
//!   R_u(X) = B_u(X) + sum_m d[u][m] Y_m(X),
//! where Y_m shares pack(s)[m] and B_u is a blinding polynomial with
//! B_u(0) = beta_u (the check of eprint 2023/992 figure 1, with rho
//! combinations over the small field in place of one large-field challenge).
//! A share passes if it opens its hash and satisfies those rho equations at
//! its point. The proof shows beta_u + sum_m d[u][m] pack(s)[m] = R_u(0).
//! For a fixed set T of `threshold` committed shares that all pass, the value
//! they interpolate differs from pack(s) with probability at most q^-rho
//! over d. `Params::new` sizes rho so that this holds for every T at once,
//! which covers a maker who learns d and only then decides which
//! `holders - threshold` holders will stay silent about a bad share.
//! Against holders corrupted before d exists, rho near bits / 11.7 + 1 is
//! enough (the honest holders are one fixed set).
use crate::fq::{Drbg, F, ONE, Q, ZERO, eval, pack12, red, sample, small};
use crate::vole::{RepCommit, Seed, commit_rep, rebuild_rep};
use pqtr_core::{Hash, sha3_256};
use pqtr_mpc::ring::{self, Matrix};
use pqtr_sched::Tag;

/// Coefficients of the secret vector s.
pub const N_S: usize = 768;
/// Field elements of pack(s): five coefficients per element, base 5.
pub const PACKED: usize = 154;
/// Coefficients range-checked: s and e.
const WIRES: usize = 2 * N_S;
const DIGITS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Holders in the body, at points 1..=holders.
    pub holders: usize,
    /// Shares that rebuild; the sharing polynomials have degree threshold - 1.
    pub threshold: usize,
    /// Combinations that tie shares to the proof.
    pub rho: usize,
    /// The tree of one repetition has 2^log_n leaves.
    pub log_n: u32,
    /// Repetitions.
    pub tau: usize,
    /// Random combinations of the 1536 range constraints per repetition.
    pub rho_gamma: usize,
}

fn log2_binomial(n: usize, k: usize) -> f64 {
    (0..k)
        .map(|i| ((n - i) as f64 / (i + 1) as f64).log2())
        .sum()
}

impl Params {
    /// Parameters for which forging a dealing costs about 2^bits hash calls.
    /// A forged dealing costs liveness for one key and convicts its maker at
    /// release; it never helps anyone read early.
    pub fn new(holders: usize, threshold: usize, bits: u32, log_n: u32) -> Self {
        assert!((1..=holders).contains(&threshold) && holders < Q as usize);
        assert!((3..=11).contains(&log_n));
        let per_rep = ((1u64 << log_n) as f64 / 5.0).log2();
        let tau = (bits as f64 / per_rep).ceil() as usize;
        let tickets = log2_binomial(holders, threshold) + (tau as f64).log2();
        let rho = ((bits as f64 + tickets) / (Q as f64).log2()).ceil() as usize;
        // The combinations of one repetition must not vanish on a false
        // witness by luck: with fewer, a prover grinds the second challenge
        // until some repetitions need no guess, then grinds the third for
        // the rest, and pays the sum of the two costs, not the product.
        let rho_gamma = (bits as f64 / (Q as f64).log2()).ceil() as usize;
        Self {
            holders,
            threshold,
            rho,
            log_n,
            tau,
            rho_gamma,
        }
    }

    pub fn degree(&self) -> usize {
        self.threshold - 1
    }
    /// Holders 0..derived() compute their shares from their pair key; the
    /// rest are sent theirs.
    pub fn derived(&self) -> usize {
        self.threshold - 1
    }
    pub fn is_derived(&self, holder: u16) -> bool {
        (holder as usize) < self.derived()
    }
    /// Field elements in one holder's share.
    pub fn share_len(&self) -> usize {
        PACKED + self.rho
    }
    fn witness_len(&self) -> usize {
        N_S + self.rho
    }
    fn vole_len(&self) -> usize {
        self.witness_len() + 4 * self.rho_gamma
    }
    /// log2 of the chance that one attempt at a false proof passes its
    /// repetitions: a false degree-5 identity holds at 5 of N points at most.
    pub fn proof_bits(&self) -> f64 {
        self.tau as f64 * ((1u64 << self.log_n) as f64 / 5.0).log2()
    }
    /// log2 of the chance that the range combinations of one repetition
    /// all vanish on a witness that is out of range.
    pub fn combination_bits(&self) -> f64 {
        self.rho_gamma as f64 * (Q as f64).log2()
    }
    /// log2 of q^rho over the number of share sets (and repetitions) the
    /// bound is taken over.
    pub fn link_bits(&self) -> f64 {
        self.rho as f64 * (Q as f64).log2()
            - log2_binomial(self.holders, self.threshold)
            - (self.tau as f64).log2()
    }
}

/// What a dealing is about. `holders` names the holder body (a digest of its
/// members in point order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub maker: u32,
    pub tag: Tag,
    pub ek: [u8; 1184],
    pub holders: Hash,
}

impl Statement {
    pub fn digest(&self, p: &Params) -> Hash {
        let mut v = b"slotkeys/v1/statement".to_vec();
        v.extend(self.maker.to_le_bytes());
        v.extend(self.tag.encode());
        v.extend(self.ek);
        v.extend(self.holders);
        for x in [
            p.holders,
            p.threshold,
            p.rho,
            p.log_n as usize,
            p.tau,
            p.rho_gamma,
        ] {
            v.extend((x as u32).to_le_bytes());
        }
        sha3_256(&[&v])
    }
}

/// One holder's share: its evaluations of the 154 sharing polynomials and
/// of the rho blinding polynomials, and the salt of its hash commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    /// Zero-based; the holder's point is index + 1.
    pub index: u16,
    pub values: Vec<F>,
    pub salt: [u8; 16],
}

impl Share {
    pub fn point(&self) -> F {
        F(self.index + 1)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = pack12(&self.values);
        v.extend(self.salt);
        v
    }

    pub fn decode(index: u16, bytes: &[u8], p: &Params) -> Option<Self> {
        let n = crate::fq::packed_len(p.share_len());
        if bytes.len() != n + 16 {
            return None;
        }
        Some(Self {
            index,
            values: crate::fq::unpack12(&bytes[..n], p.share_len())?,
            salt: bytes[n..].try_into().ok()?,
        })
    }

    pub fn commitment(&self, statement: &Hash) -> Hash {
        sha3_256(&[
            b"slotkeys/v1/share",
            statement,
            &self.index.to_le_bytes(),
            &self.encode(),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rep {
    /// Witness minus the repetition's mask.
    pub corr: Vec<F>,
    /// Coefficients 1..=4 of each masked range polynomial.
    pub a_hi: Vec<F>,
    pub copath: Vec<Seed>,
    pub com_star: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub salt: [u8; 32],
    /// The last challenge. The verifier recomputes it from what it derives.
    pub ch3: Hash,
    pub reps: Vec<Rep>,
}

impl Proof {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.salt.to_vec();
        v.extend(self.ch3);
        for r in &self.reps {
            v.extend(pack12(&r.corr));
            v.extend(pack12(&r.a_hi));
            v.extend(r.copath.as_flattened());
            v.extend(r.com_star);
        }
        v
    }
}

/// The public part of a dealing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dealing {
    /// One hash per holder, in point order.
    pub commitments: Vec<Hash>,
    /// rho polynomials of degree below `threshold`, coefficients low to high.
    pub combos: Vec<Vec<F>>,
    pub proof: Proof,
}

impl Dealing {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.commitments.as_flattened().to_vec();
        for c in &self.combos {
            v.extend(pack12(c));
        }
        v.extend(self.proof.encode());
        v
    }
}

/// What verification leaves behind for checking shares.
#[derive(Clone, Debug)]
pub struct Checked {
    pub statement: Hash,
    /// rho rows of 154 challenge coefficients.
    d: Vec<Vec<F>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The posted key is not a canonical ML-KEM-768 encapsulation key.
    Key,
    /// A field of the dealing has the wrong shape.
    Shape,
    /// The proof does not verify.
    Proof,
}

/// Deviations of a dishonest maker, for tests. The default is honest.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tamper {
    /// Set each combination polynomial's constant term from the proof's
    /// witness, not from the polynomial that was shared.
    pub constant_from_witness: bool,
    /// Commit to a share for this holder that is off the polynomials.
    pub off_polynomial: Option<u16>,
    /// Share with polynomials of one degree more than allowed, and publish
    /// the combinations truncated to the allowed degree.
    pub extra_degree: bool,
    /// Bet that every repetition's closed leaf has this point: fold the
    /// degree-5 coefficient of each range combination into its constant
    /// term as if X were this value.
    pub guess: Option<u16>,
}

pub struct Dealt {
    pub dealing: Dealing,
    /// One per holder, to be sent privately.
    pub shares: Vec<Share>,
}

/// Five coefficients in -2..=2 per element: sum (s_j + 2) 5^j.
pub fn pack(s: &[F]) -> Vec<F> {
    assert_eq!(s.len(), N_S);
    s.chunks(DIGITS)
        .map(|c| c.iter().rev().fold(ZERO, |acc, &x| acc * F(5) + x + F(2)))
        .collect()
}

/// Inverse of [pack]; None if an element is not a base-5 number of the
/// right length.
pub fn unpack(y: &[F]) -> Option<Vec<F>> {
    if y.len() != PACKED {
        return None;
    }
    let mut s = Vec::with_capacity(N_S);
    for (m, v) in y.iter().enumerate() {
        let digits = DIGITS.min(N_S - DIGITS * m);
        let mut x = v.0;
        for _ in 0..digits {
            s.push(small((x % 5) as i32 - 2));
            x /= 5;
        }
        if x != 0 {
            return None;
        }
    }
    Some(s)
}

/// The secret vector s (coefficient domain) of a stock key pair.
pub fn secret_of(dk: &[u8; 2400]) -> Vec<F> {
    let mut s = vec![ZERO; N_S];
    assert!(ring::decode_canonical(&dk[..1152], &mut s));
    ring::inverse(&mut s);
    s
}

/// The public key as the proof uses it.
struct Key {
    matrix: Matrix,
    /// t in the coefficient domain.
    t: Vec<F>,
}

impl Key {
    fn parse(ek: &[u8; 1184]) -> Option<Self> {
        let mut t = vec![ZERO; N_S];
        if !ring::decode_canonical(&ek[..1152], &mut t) {
            return None;
        }
        ring::inverse(&mut t);
        Some(Self {
            matrix: Matrix::expand(ek[1152..].try_into().unwrap()),
            t,
        })
    }

    /// A x for x in the coefficient domain.
    fn mul(&self, x: &[F]) -> Vec<F> {
        let mut xh = x.to_vec();
        ring::ntt(&mut xh);
        let mut acc = vec![ZERO; N_S];
        self.matrix.add_product(&xh, &mut acc);
        ring::inverse(&mut acc);
        acc
    }
}

/// One holder's values: every sharing polynomial, then every blinding
/// polynomial, at its point.
fn evaluate(polys: &[Vec<F>], blinds: &[Vec<F>], x: F) -> Vec<F> {
    polys.iter().chain(blinds).map(|f| eval(f, x)).collect()
}

/// R_u = B_u + sum_m d[u][m] Y_m, the first `coeffs` coefficients.
fn combine(d: &[Vec<F>], polys: &[Vec<F>], blinds: &[Vec<F>], coeffs: usize) -> Vec<Vec<F>> {
    d.iter()
        .zip(blinds)
        .map(|(row, b)| {
            (0..coeffs)
                .map(|k| {
                    b[k] + red(row
                        .iter()
                        .zip(polys)
                        .map(|(c, f)| c.0 as u64 * f[k].0 as u64)
                        .sum())
                })
                .collect()
        })
        .collect()
}

fn hash_parts(label: &[u8], parts: &[&[u8]]) -> Hash {
    let mut all: Vec<&[u8]> = vec![label];
    all.extend_from_slice(parts);
    sha3_256(&all)
}

fn challenge(label: &[u8], seed: &Hash, n: usize) -> Vec<F> {
    sample(&[label, &seed[..]].concat(), n)
}

/// Per repetition, the index of the leaf that stays closed.
fn closed_leaves(ch3: &Hash, p: &Params) -> Vec<usize> {
    let mut bytes = vec![0u8; 2 * p.tau];
    libcrux_sha3::shake128_ema(&mut bytes, &[b"slotkeys/v1/open".as_slice(), ch3].concat());
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs
        .iter()
        .map(|b| u16::from_le_bytes(*b) as usize & ((1 << p.log_n) - 1))
        .collect()
}

/// Public coefficients of the linking equations: row u holds, per
/// coefficient of s, d[u][j / 5] 5^(j % 5); and the constant that the
/// offsets (+2) contribute.
fn link_weights(d: &[Vec<F>]) -> (Vec<Vec<F>>, Vec<F>) {
    let mut weights = Vec::with_capacity(d.len());
    let mut constants = Vec::with_capacity(d.len());
    for row in d {
        let mut w = Vec::with_capacity(N_S);
        let mut c = ZERO;
        for j in 0..N_S {
            let x = row[j / DIGITS] * F(5).pow((j % DIGITS) as u16);
            w.push(x);
            c = c + x * F(2);
        }
        weights.push(w);
        constants.push(c);
    }
    (weights, constants)
}

fn dot(a: &[F], b: &[F]) -> F {
    red(a.iter().zip(b).map(|(x, y)| x.0 as u64 * y.0 as u64).sum())
}

fn first_challenge(
    st: &Hash,
    commitments: &[Hash],
    salt: &[u8; 32],
    hs: &[Hash],
    corrs: &[&[F]],
) -> Hash {
    let packed: Vec<u8> = corrs.iter().flat_map(|c| pack12(c)).collect();
    hash_parts(
        b"slotkeys/v1/ch1",
        &[
            &st[..],
            commitments.as_flattened(),
            &salt[..],
            hs.as_flattened(),
            &packed,
        ],
    )
}

fn second_challenge(ch1: &Hash, combos: &[Vec<F>]) -> Hash {
    let packed: Vec<u8> = combos.iter().flat_map(|c| pack12(c)).collect();
    hash_parts(b"slotkeys/v1/ch2", &[&ch1[..], &packed])
}

fn third_challenge(ch2: &Hash, responses: &[Vec<F>]) -> Hash {
    let packed: Vec<u8> = responses.iter().flat_map(|c| pack12(c)).collect();
    hash_parts(b"slotkeys/v1/ch3", &[&ch2[..], &packed])
}

/// The share of a derived holder: a function of its pair key for this tag,
/// the statement and its index. The holder computes it itself; nothing is
/// sent. Anyone given the pair key's revealed leaf can compute it too.
pub fn derived_share(pair_key: &[u8; 32], statement: &Hash, index: u16, p: &Params) -> Share {
    let input = [
        b"slotkeys/v1/derived".as_slice(),
        pair_key,
        statement,
        &index.to_le_bytes(),
    ]
    .concat();
    let values = sample(&input, p.share_len());
    let salt: [u8; 16] = libcrux_sha3::shake256(&[input.as_slice(), b"salt"].concat());
    Share {
        index,
        values,
        salt,
    }
}

/// The Lagrange basis on `xs` in coefficient form: row i is the polynomial
/// that is 1 at xs[i] and 0 at the other points.
fn lagrange_basis(xs: &[F]) -> Vec<Vec<F>> {
    let n = xs.len();
    // P(X) = prod (X - x_k), low to high.
    let mut full = vec![ONE];
    for &x in xs {
        let mut next = vec![ZERO; full.len() + 1];
        for (k, &c) in full.iter().enumerate() {
            next[k + 1] = next[k + 1] + c;
            next[k] = next[k] - c * x;
        }
        full = next;
    }
    xs.iter()
        .map(|&xi| {
            // P(X) / (X - xi) by synthetic division, high to low.
            let mut q = vec![ZERO; n];
            let mut carry = ZERO;
            for k in (1..=n).rev() {
                carry = full[k] + carry * xi;
                q[k - 1] = carry;
            }
            let scale = eval(&q, xi).inv();
            q.iter().map(|&c| c * scale).collect()
        })
        .collect()
}

/// Deal `s`, the secret vector of `st.ek`. `pair_key(h)` is the key the
/// maker shares with holder h for this tag.
pub fn deal(
    p: &Params,
    st: &Statement,
    s: &[F],
    rng: &mut Drbg,
    pair_key: &dyn Fn(u16) -> [u8; 32],
) -> Dealt {
    deal_with(p, st, s, s, rng, &Tamper::default(), pair_key)
}

/// A stand-in pair key for tests and benches that have no pairs.
pub fn test_pair_key(h: u16) -> [u8; 32] {
    sha3_256(&[b"slotkeys/v1/test-pair", &h.to_le_bytes()])
}

/// The maker's algorithm with its deviations exposed: `s_witness` goes into
/// the proof and `s_shared` into the shares.
///
/// The first `threshold - 1` holders' shares are [derived_share]s. With the
/// secret at zero they fix every sharing polynomial at degree below
/// `threshold`, which is therefore uniform given the secret, as if its
/// coefficients had been drawn. The other holders' shares are evaluations
/// and are sent.
pub fn deal_with(
    p: &Params,
    st: &Statement,
    s_witness: &[F],
    s_shared: &[F],
    rng: &mut Drbg,
    tamper: &Tamper,
    pair_key: &dyn Fn(u16) -> [u8; 32],
) -> Dealt {
    let key = Key::parse(&st.ek).expect("the maker's own key is canonical");
    let stmt = st.digest(p);

    let y = pack(s_shared);
    let beta = rng.field(p.rho);
    let derived: Vec<Share> = (0..p.derived() as u16)
        .map(|h| derived_share(&pair_key(h), &stmt, h, p))
        .collect();
    let mut xs = vec![ZERO];
    xs.extend(derived.iter().map(Share::point));
    let basis = lagrange_basis(&xs);
    let vanishing = xs.iter().fold(vec![ONE], |acc, &x| {
        let mut next = vec![ZERO; acc.len() + 1];
        for (k, &c) in acc.iter().enumerate() {
            next[k + 1] = next[k + 1] + c;
            next[k] = next[k] - c * x;
        }
        next
    });
    let interpolate = |at_zero: F, j: usize| -> Vec<F> {
        let mut acc = vec![0u64; p.threshold];
        for (i, row) in basis.iter().enumerate() {
            let v = if i == 0 {
                at_zero
            } else {
                derived[i - 1].values[j]
            };
            for (a, c) in acc.iter_mut().zip(row) {
                *a += v.0 as u64 * c.0 as u64;
            }
        }
        let mut f: Vec<F> = acc.into_iter().map(red).collect();
        if tamper.extra_degree {
            // One degree too many, through the secret and every derived share.
            f.push(ZERO);
            for (a, z) in f.iter_mut().zip(&vanishing) {
                *a = *a + F(1 + j as u16 % 7) * *z;
            }
        }
        f
    };
    let polys: Vec<Vec<F>> = y
        .iter()
        .enumerate()
        .map(|(j, &c)| interpolate(c, j))
        .collect();
    let blinds: Vec<Vec<F>> = beta
        .iter()
        .enumerate()
        .map(|(u, &c)| interpolate(c, PACKED + u))
        .collect();
    let mut shares: Vec<Share> = derived.clone();
    shares.extend((p.derived() as u16..p.holders as u16).map(|index| Share {
        index,
        values: evaluate(&polys, &blinds, F(index + 1)),
        salt: rng.bytes(),
    }));
    debug_assert!(
        derived
            .iter()
            .all(|d| evaluate(&polys, &blinds, d.point()) == d.values)
    );
    if let Some(i) = tamper.off_polynomial {
        let v = &mut shares[i as usize].values[0];
        *v = *v + ONE;
    }
    let commitments: Vec<Hash> = shares.iter().map(|s| s.commitment(&stmt)).collect();

    // Commit the witness (s, beta) under tau independent VOLE masks.
    let salt: [u8; 32] = rng.bytes();
    let reps: Vec<RepCommit> = (0..p.tau)
        .map(|k| commit_rep(&salt, k as u16, rng.bytes(), p.log_n, p.vole_len()))
        .collect();
    let witness: Vec<F> = s_witness.iter().chain(&beta).copied().collect();
    let corrs: Vec<Vec<F>> = reps
        .iter()
        .map(|r| witness.iter().zip(&r.u).map(|(&w, &u)| w - u).collect())
        .collect();
    let hs: Vec<Hash> = reps.iter().map(|r| r.h).collect();
    let corr_refs: Vec<&[F]> = corrs.iter().map(|c| &c[..]).collect();
    let ch1 = first_challenge(&stmt, &commitments, &salt, &hs, &corr_refs);

    // The share check, fixed only now.
    let d: Vec<Vec<F>> = challenge(b"slotkeys/v1/d", &ch1, p.rho * PACKED)
        .chunks(PACKED)
        .map(<[F]>::to_vec)
        .collect();
    let mut combos = combine(&d, &polys, &blinds, p.threshold);
    if tamper.constant_from_witness {
        let yw = pack(s_witness);
        for (u, c) in combos.iter_mut().enumerate() {
            c[0] = beta[u] + dot(&d[u], &yw);
        }
    }
    let ch2 = second_challenge(&ch1, &combos);
    let gamma = challenge(b"slotkeys/v1/gamma", &ch2, p.tau * p.rho_gamma * WIRES);
    let (weights, _) = link_weights(&d);

    // Per repetition: the masked range polynomials and the linking values.
    let mut e_witness = key.mul(s_witness);
    for (e, t) in e_witness.iter_mut().zip(&key.t) {
        *e = *t - *e;
    }
    let wires: Vec<F> = s_witness.iter().chain(&e_witness).copied().collect();
    let mut responses = Vec::with_capacity(p.tau);
    for (k, rep) in reps.iter().enumerate() {
        let (v_s, rest) = rep.v.split_at(N_S);
        let (v_beta, v_mask) = rest.split_at(p.rho);
        let u_mask = &rep.u[p.witness_len()..];
        let v_e: Vec<F> = key.mul(v_s).into_iter().map(|x| ZERO - x).collect();
        // Wire j is the line V_j + X w_j. Coefficients of
        // a^5 - 5 a^3 X^2 + 4 a X^4 for a = V + X w, degrees 0..=4; the
        // degree-5 coefficient is w^5 - 5 w^3 + 4 w, zero for w in -2..=2.
        let mut acc = vec![[0u64; 6]; p.rho_gamma];
        for (j, (&v, &w)) in v_s.iter().chain(&v_e).zip(&wires).enumerate() {
            let (v2, w2) = (v * v, w * w);
            let (v3, w3) = (v2 * v, w2 * w);
            let (v4, w4) = (v3 * v, w3 * w);
            let a = [
                v4 * v,
                F(5) * v4 * w,
                F(10) * v3 * w2 - F(5) * v3,
                F(10) * v2 * w3 - F(15) * v2 * w,
                F(5) * v * w4 - F(15) * v * w2 + F(4) * v,
                w4 * w - F(5) * w3 + F(4) * w,
            ];
            for (c, row) in acc.iter_mut().enumerate() {
                let g = gamma[(k * p.rho_gamma + c) * WIRES + j].0 as u64;
                for h in 0..6 {
                    row[h] += g * a[h].0 as u64;
                }
            }
        }
        let mut response = Vec::with_capacity(5 * p.rho_gamma + p.rho);
        for (c, row) in acc.iter().enumerate() {
            let (um, vm) = (&u_mask[4 * c..4 * c + 4], &v_mask[4 * c..4 * c + 4]);
            let mask = [vm[0], um[0] + vm[1], um[1] + vm[2], um[2] + vm[3], um[3]];
            let mut a: Vec<F> = (0..5).map(|h| red(row[h]) + mask[h]).collect();
            if let Some(g) = tamper.guess {
                a[0] = a[0] + red(row[5]) * F(g).pow(5);
            }
            response.extend(a);
        }
        for u in 0..p.rho {
            response.push(v_beta[u] + dot(&weights[u], v_s));
        }
        responses.push(response);
    }
    let ch3 = third_challenge(&ch2, &responses);

    let proof_reps = closed_leaves(&ch3, p)
        .into_iter()
        .enumerate()
        .map(|(k, i_star)| {
            let (copath, com_star) = reps[k].open(i_star);
            let a_hi = responses[k][..5 * p.rho_gamma]
                .chunks(5)
                .flat_map(|c| c[1..].to_vec())
                .collect();
            Rep {
                corr: corrs[k].clone(),
                a_hi,
                copath,
                com_star,
            }
        })
        .collect();
    for c in combos.iter_mut() {
        c.truncate(p.threshold);
    }
    Dealt {
        dealing: Dealing {
            commitments,
            combos,
            proof: Proof {
                salt,
                ch3,
                reps: proof_reps,
            },
        },
        shares,
    }
}

/// Check a dealing against its statement. Everything a holder or an opener
/// later needs to check a share is in the result.
pub fn verify(p: &Params, st: &Statement, dealing: &Dealing) -> Result<Checked, Fault> {
    let key = Key::parse(&st.ek).ok_or(Fault::Key)?;
    let proof = &dealing.proof;
    if dealing.commitments.len() != p.holders
        || dealing.combos.len() != p.rho
        || dealing
            .combos
            .iter()
            .any(|c| c.len() != p.threshold || c.iter().any(|x| x.0 >= Q))
        || proof.reps.len() != p.tau
        || proof.reps.iter().any(|r| {
            r.corr.len() != p.witness_len()
                || r.a_hi.len() != 4 * p.rho_gamma
                || r.copath.len() != p.log_n as usize
                || r.corr.iter().chain(&r.a_hi).any(|x| x.0 >= Q)
        })
    {
        return Err(Fault::Shape);
    }
    let stmt = st.digest(p);
    let closed = closed_leaves(&proof.ch3, p);
    let mut hs = Vec::with_capacity(p.tau);
    let mut qs = Vec::with_capacity(p.tau);
    for (k, r) in proof.reps.iter().enumerate() {
        let (h, q) = rebuild_rep(
            &proof.salt,
            k as u16,
            p.log_n,
            p.vole_len(),
            closed[k],
            &r.copath,
            &r.com_star,
        )
        .ok_or(Fault::Shape)?;
        hs.push(h);
        qs.push(q);
    }
    let corr_refs: Vec<&[F]> = proof.reps.iter().map(|r| &r.corr[..]).collect();
    let ch1 = first_challenge(&stmt, &dealing.commitments, &proof.salt, &hs, &corr_refs);
    let d: Vec<Vec<F>> = challenge(b"slotkeys/v1/d", &ch1, p.rho * PACKED)
        .chunks(PACKED)
        .map(<[F]>::to_vec)
        .collect();
    let ch2 = second_challenge(&ch1, &dealing.combos);
    let gamma = challenge(b"slotkeys/v1/gamma", &ch2, p.tau * p.rho_gamma * WIRES);
    let (weights, constants) = link_weights(&d);

    let mut responses = Vec::with_capacity(p.tau);
    for (k, r) in proof.reps.iter().enumerate() {
        let delta = F((closed[k] + 1) as u16);
        // The verifier's point of each witness line: Q + D corr = V + D w.
        let q = &qs[k];
        let q_w: Vec<F> = q[..p.witness_len()]
            .iter()
            .zip(&r.corr)
            .map(|(&q, &c)| q + delta * c)
            .collect();
        let (q_s, q_beta) = q_w.split_at(N_S);
        let q_mask = &q[p.witness_len()..];
        // e = t - A s, so its line passes through D t - A q_s.
        let q_e: Vec<F> = key
            .mul(q_s)
            .iter()
            .zip(&key.t)
            .map(|(&x, &t)| delta * t - x)
            .collect();
        let (d2, d4) = (delta * delta, delta.pow(4));
        let mut acc = vec![0u64; p.rho_gamma];
        for (j, &x) in q_s.iter().chain(&q_e).enumerate() {
            let x2 = x * x;
            let x3 = x2 * x;
            let g = x3 * x2 - F(5) * x3 * d2 + F(4) * x * d4;
            for (c, a) in acc.iter_mut().enumerate() {
                *a += gamma[(k * p.rho_gamma + c) * WIRES + j].0 as u64 * g.0 as u64;
            }
        }
        let mut response = Vec::with_capacity(5 * p.rho_gamma + p.rho);
        for (c, &a) in acc.iter().enumerate() {
            let mask = (0..4)
                .rev()
                .fold(ZERO, |m, h| m * delta + q_mask[4 * c + h]);
            let hi = &r.a_hi[4 * c..4 * c + 4];
            // The constant coefficient is whatever makes the polynomial
            // pass through the verifier's value; ch3 binds it.
            let tail = hi.iter().rev().fold(ZERO, |m, &x| (m + x) * delta);
            response.push(red(a) + mask - tail);
            response.extend_from_slice(hi);
        }
        for u in 0..p.rho {
            let target = dealing.combos[u][0];
            response.push(q_beta[u] + dot(&weights[u], q_s) + delta * (constants[u] - target));
        }
        responses.push(response);
    }
    if third_challenge(&ch2, &responses) != proof.ch3 {
        return Err(Fault::Proof);
    }
    Ok(Checked { statement: stmt, d })
}

impl Checked {
    /// Does this share open its commitment and satisfy the public
    /// combinations at its point? Hash and field arithmetic only.
    pub fn share_ok(&self, dealing: &Dealing, share: &Share) -> bool {
        let Some(c) = dealing.commitments.get(share.index as usize) else {
            return false;
        };
        share.values.len() == PACKED + self.d.len()
            && share.values.iter().all(|x| x.0 < Q)
            && share.commitment(&self.statement) == *c
            && self.on_combos(dealing, share)
    }

    /// The combination equations alone. Private: it indexes the share by the shape that
    /// [Checked::share_ok] has checked.
    fn on_combos(&self, dealing: &Dealing, share: &Share) -> bool {
        let x = share.point();
        self.d.iter().enumerate().all(|(u, row)| {
            eval(&dealing.combos[u], x)
                == share.values[PACKED + u] + dot(row, &share.values[..PACKED])
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packing_round_trips_and_refuses_overflow() {
        let s: Vec<F> = (0..N_S).map(|j| small((j * 7 % 5) as i32 - 2)).collect();
        let y = pack(&s);
        assert_eq!(y.len(), PACKED);
        assert!(y.iter().all(|v| v.0 < 3125));
        assert_eq!(unpack(&y).unwrap(), s);
        let mut bad = y.clone();
        bad[0] = F(3125);
        assert!(unpack(&bad).is_none());
        bad = y.clone();
        bad[PACKED - 1] = F(125);
        assert!(unpack(&bad).is_none());
    }

    #[test]
    fn parameters() {
        for (c, r, bits, log_n) in [
            (171, 137, 64, 8),
            (171, 137, 128, 8),
            (111, 92, 64, 11),
            (7, 5, 64, 8),
        ] {
            let p = Params::new(c, r, bits, log_n);
            assert!(
                p.proof_bits() >= bits as f64 && p.link_bits() >= bits as f64,
                "{p:?}"
            );
            assert!(p.combination_bits() >= bits as f64);
            // One fewer of either would fall short.
            let less = Params {
                tau: p.tau - 1,
                ..p
            };
            assert!(less.proof_bits() < bits as f64);
        }
        assert_eq!(Params::new(171, 137, 64, 8).tau, 12);
        assert_eq!(Params::new(171, 137, 128, 8).tau, 23);
    }

    /// Exact, for the sharing layer: whatever the challenge d, the shares at
    /// any threshold - 1 points together with all the published combinations
    /// have the same distribution for every secret. Shown by the bijection
    /// on the maker's randomness that absorbs a change of the secret: add
    /// delta L to one sharing polynomial and subtract d[u][m] delta L from
    /// each blinding polynomial, with L the polynomial that is 1 at zero
    /// and 0 at the exposed points. The view does not move.
    #[test]
    fn fewer_than_threshold_shares_and_the_combinations_hide_the_secret() {
        let (threshold, rho, packed) = (6usize, 3usize, 4usize);
        let mut rng = Drbg::new([21; 32]);
        for exposed in [
            vec![1u16, 2, 3, 4, 5],
            vec![9, 2, 30, 4, 17],
            vec![3328, 1, 77, 500, 2],
        ] {
            let polys: Vec<Vec<F>> = (0..packed).map(|_| rng.field(threshold)).collect();
            let blinds: Vec<Vec<F>> = (0..rho).map(|_| rng.field(threshold)).collect();
            let d: Vec<Vec<F>> = (0..rho).map(|_| rng.field(packed)).collect();
            // L = prod (1 - X / x_i) over the exposed points: degree threshold - 1.
            let mut l = vec![ONE];
            for &x in &exposed {
                let inv = F(x).inv();
                let mut next = vec![ZERO; l.len() + 1];
                for (k, &c) in l.iter().enumerate() {
                    next[k] = next[k] + c;
                    next[k + 1] = next[k + 1] - c * inv;
                }
                l = next;
            }
            assert_eq!((l.len(), l[0]), (threshold, ONE));
            let view = |polys: &[Vec<F>], blinds: &[Vec<F>]| {
                let shares: Vec<Vec<F>> = exposed
                    .iter()
                    .map(|&x| evaluate(polys, blinds, F(x)))
                    .collect();
                (shares, combine(&d, polys, blinds, threshold))
            };
            let before = view(&polys, &blinds);
            for m in 0..packed {
                let delta = F(1000 + m as u16);
                let (mut polys2, mut blinds2) = (polys.clone(), blinds.clone());
                for k in 0..threshold {
                    polys2[m][k] = polys2[m][k] + delta * l[k];
                    for u in 0..rho {
                        blinds2[u][k] = blinds2[u][k] - d[u][m] * delta * l[k];
                    }
                }
                assert_eq!(polys2[m][0], polys[m][0] + delta, "the secret moved");
                assert_eq!(view(&polys2, &blinds2), before, "the view did not");
            }
            // One more share and the secret is determined: interpolation.
            let mut points: Vec<F> = exposed.iter().map(|&x| F(x)).collect();
            points.push(F(1234));
            let w = crate::fq::lagrange_at_zero(&points);
            let got = points
                .iter()
                .zip(&w)
                .fold(ZERO, |acc, (&x, &w)| acc + w * eval(&polys[0], x));
            assert_eq!(got, polys[0][0]);
        }
    }

    /// The soundness error is real and is what the parameters say: a
    /// prover with an out-of-range witness that bets on the closed leaf
    /// passes exactly when the bet is right. One repetition, eight leaves.
    #[test]
    fn a_false_range_claim_passes_exactly_when_the_closed_leaf_is_guessed() {
        let p = Params {
            holders: 4,
            threshold: 3,
            rho: 2,
            log_n: 3,
            tau: 1,
            rho_gamma: 2,
        };
        let (ek, s) = stock_key(5);
        let st = statement(ek);
        let mut w = s.clone();
        w[100] = w[100] + small(7);
        let bet = Tamper {
            guess: Some(3),
            ..Tamper::default()
        };
        let (mut passed, mut hits) = (0, 0);
        for i in 0..240u32 {
            let dealt = deal_with(
                &p,
                &st,
                &w,
                &w,
                &mut Drbg::new(sha3_256(&[&i.to_le_bytes()])),
                &bet,
                &test_pair_key,
            );
            let hit = closed_leaves(&dealt.dealing.proof.ch3, &p)[0] + 1 == 3;
            assert_eq!(verify(&p, &st, &dealt.dealing).is_ok(), hit, "attempt {i}");
            passed += usize::from(hit);
            hits += 1;
        }
        // 240 attempts at 1/8: 30 expected.
        assert!((15..=48).contains(&passed), "{passed} of {hits}");
        // The same bet with an honest witness changes nothing.
        let dealt = deal_with(
            &p,
            &st,
            &s,
            &s,
            &mut Drbg::new([0; 32]),
            &bet,
            &test_pair_key,
        );
        assert!(verify(&p, &st, &dealt.dealing).is_ok());
    }

    fn stock_key(seed: u8) -> ([u8; 1184], Vec<F>) {
        let kp = libcrux_ml_kem::mlkem768::generate_key_pair([seed; 64]);
        (*kp.pk(), secret_of(kp.sk()))
    }

    fn statement(ek: [u8; 1184]) -> Statement {
        let slot = pqtr_core::Slot {
            chain_id: 1,
            epoch: 2,
            round: 3,
            outcome: 0,
        };
        Statement {
            maker: 9,
            tag: Tag::round(slot),
            ek,
            holders: [4; 32],
        }
    }

    #[test]
    fn an_honest_dealing_verifies_and_every_share_passes() {
        let p = Params::new(9, 6, 64, 8);
        let (ek, s) = stock_key(1);
        let st = statement(ek);
        let dealt = deal(&p, &st, &s, &mut Drbg::new([3; 32]), &test_pair_key);
        let checked = verify(&p, &st, &dealt.dealing).unwrap();
        for sh in &dealt.shares {
            assert!(checked.share_ok(&dealt.dealing, sh));
            let mut bad = sh.clone();
            bad.values[5] = bad.values[5] + ONE;
            assert!(!checked.share_ok(&dealt.dealing, &bad));
            assert_eq!(Share::decode(sh.index, &sh.encode(), &p).as_ref(), Some(sh));
        }
        // The derived holders' shares are what they compute alone.
        for h in 0..p.derived() as u16 {
            assert_eq!(
                dealt.shares[h as usize],
                derived_share(&test_pair_key(h), &checked.statement, h, &p)
            );
        }
        // Bound to its statement.
        let other = Statement {
            maker: 10,
            ..st.clone()
        };
        assert_eq!(verify(&p, &other, &dealt.dealing).err(), Some(Fault::Proof));
    }

    #[test]
    fn every_part_of_the_proof_is_checked() {
        let p = Params::new(5, 3, 64, 8);
        let (ek, s) = stock_key(2);
        let st = statement(ek);
        let dealt = deal(&p, &st, &s, &mut Drbg::new([8; 32]), &test_pair_key);
        assert!(verify(&p, &st, &dealt.dealing).is_ok());
        type Mutation = Box<dyn Fn(&mut Dealing)>;
        let mutations: Vec<Mutation> = vec![
            Box::new(|d| d.commitments[0][0] ^= 1),
            Box::new(|d| d.combos[0][0] = d.combos[0][0] + ONE),
            Box::new(|d| d.combos[1][2] = d.combos[1][2] + ONE),
            Box::new(|d| d.proof.salt[0] ^= 1),
            Box::new(|d| d.proof.ch3[31] ^= 1),
            Box::new(|d| d.proof.reps[0].corr[0] = d.proof.reps[0].corr[0] + ONE),
            Box::new(|d| d.proof.reps[3].corr[N_S] = d.proof.reps[3].corr[N_S] + ONE),
            Box::new(|d| d.proof.reps[1].a_hi[0] = d.proof.reps[1].a_hi[0] + ONE),
            Box::new(|d| d.proof.reps[2].copath[0][0] ^= 1),
            Box::new(|d| d.proof.reps[2].com_star[0] ^= 1),
        ];
        for (i, m) in mutations.iter().enumerate() {
            let mut bad = dealt.dealing.clone();
            m(&mut bad);
            assert_eq!(
                verify(&p, &st, &bad).err(),
                Some(Fault::Proof),
                "mutation {i}"
            );
        }
        let mut bad = dealt.dealing.clone();
        bad.proof.reps.pop();
        assert_eq!(verify(&p, &st, &bad).err(), Some(Fault::Shape));
    }

    #[test]
    fn a_witness_that_is_not_short_fails() {
        let p = Params::new(5, 3, 64, 8);
        let (ek, s) = stock_key(3);
        let st = statement(ek);
        // One coefficient off by one, still in -2..=2 or not: e leaves the range either way.
        for (j, delta) in [(0usize, 1i32), (17, 3), (767, -1)] {
            let mut w = s.clone();
            w[j] = w[j] + small(delta);
            let dealt = deal_with(
                &p,
                &st,
                &w,
                &w,
                &mut Drbg::new([j as u8; 32]),
                &Tamper::default(),
                &test_pair_key,
            );
            assert_eq!(
                verify(&p, &st, &dealt.dealing).err(),
                Some(Fault::Proof),
                "j = {j}"
            );
        }
        // The secret of another key.
        let (_, other) = stock_key(4);
        let dealt = deal_with(
            &p,
            &st,
            &other,
            &other,
            &mut Drbg::new([1; 32]),
            &Tamper::default(),
            &test_pair_key,
        );
        assert_eq!(verify(&p, &st, &dealt.dealing).err(), Some(Fault::Proof));
    }
}
