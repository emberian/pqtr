//! Tests for the message-passing protocol. Adversaries are closures over corrupt parties' traffic
//! (`FnAdversary`), not a menu; every test that injects deviations asserts that blame, exclusion and
//! slashing never name an honest party.
use super::*;
use crate::{
    beacon::derive_rho,
    bft::{Harness, InvalidShareEvidence, VoteVerifyError, encode_release, instance, released_share},
    ext::{EXT_DEG, Ext},
    field::{F, Q},
    pool::KeyPool,
    protocol::{AdvCtx, FnAdversary, Honest, Outgoing, PostBody, RootPost, Round},
    release::{Z_ELEMS, validate_dk_against_ek, z_from_shared},
    sharing::{dot, interpolate},
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Slot, sha3_256};
use std::collections::BTreeSet;

pub(crate) fn random32() -> [u8; 32] {
    let mut v = [0u8; 32];
    getrandom::fill(&mut v).unwrap();
    v
}

/// Small deterministic RNG for adversaries.
pub(crate) struct Rng(pub u64);
impl Rng {
    pub(crate) fn new() -> Self {
        let b = random32();
        Self(u64::from_le_bytes(b[..8].try_into().unwrap()) | 1)
    }
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub(crate) fn chance(&mut self, num: u64, den: u64) -> bool {
        self.next() % den < num
    }
    pub(crate) fn nonzero(&mut self) -> F {
        F(1 + (self.next() % (Q as u64 - 1)) as u16)
    }
}

pub(crate) fn adversary<G: FnMut(&AdvCtx<'_>, Pid, Outgoing) -> Outgoing>(corrupt: &[Pid], act: G) -> FnAdversary<G> {
    FnAdversary { corrupt: corrupt.iter().copied().collect(), act }
}

/// The key is a valid stock ML-KEM-768 key pair: release from honest shares only and from all
/// shares agree, `KeyValid` holds, and libcrux encapsulates and decapsulates.
pub(crate) fn assert_key_ok(p: Params, ek: &[u8; 1184], shares: &[Share], corrupt: &BTreeSet<Pid>) -> Zeroizing<[u8; 2400]> {
    let honest: Vec<Share> = shares.iter().filter(|s| !corrupt.contains(&s.index())).cloned().collect();
    let dk = p.release(ek, &honest).expect("honest shares release");
    let dk_all = p.release(ek, shares).expect("all shares release");
    assert_eq!(&dk[..], &dk_all[..]);
    validate_dk_against_ek(ek, &dk).unwrap();
    let pk = kem::MlKem768PublicKey::from(*ek);
    assert!(kem::validate_public_key(&pk));
    let (ct, ss) = kem::encapsulate(&pk, random32());
    let sk = kem::MlKem768PrivateKey::from(*dk);
    assert!(kem::validate_private_key(&sk, &ct));
    assert_eq!(kem::decapsulate(&sk, &ct), ss);
    dk
}

pub(crate) fn assert_blame_sound(report: &RunReport, corrupt: &BTreeSet<Pid>) {
    assert!(report.slashed.is_subset(corrupt), "slashed {:?} not within corrupt {:?}", report.slashed, corrupt);
    assert!(report.excluded.is_subset(corrupt), "excluded {:?} not within corrupt {:?}", report.excluded, corrupt);
    assert!(report.absent.is_subset(corrupt), "absent {:?} not within corrupt {:?} (no party was late)", report.absent, corrupt);
    for &(a, b) in &report.pairs {
        assert!(corrupt.contains(&a) || corrupt.contains(&b), "pair ({a},{b}) has no corrupt member");
    }
    for a in &report.attempts {
        match &a.reason {
            Some(AbortReason::Coin | AbortReason::Unanswered | AbortReason::Check(_)) => assert!(!a.dispute.excluded().is_empty(), "an abort excludes nobody"),
            _ => {}
        }
    }
    let reached: Vec<usize> = report.attempts.iter().enumerate().filter(|(_, a)| a.reached_output).map(|(i, _)| i).collect();
    assert_eq!(reached, vec![report.attempts.len() - 1], "exactly one attempt, the last, reaches the output phase");
}

use zeroize::Zeroizing;

// ============================================================================
// Building blocks
// ============================================================================

#[test]
fn exhaustive_quadratic_residue_symmetry() {
    assert_eq!(canonical_root_inv(F(0)), None);
    let non_residues = (1..Q).filter(|&y| canonical_root_inv(F(y)).is_none()).count();
    assert_eq!(non_residues, 1664);
    let mut counts = vec![[0usize; 2]; Q as usize];
    for r in 1..Q {
        let y = F(r) * F(r);
        let sign = F(r) * canonical_root_inv(y).unwrap();
        assert!(sign == F(1) || sign == F(Q - 1));
        let bit = (sign + F(1)) * F(1665);
        counts[y.0 as usize][bit.0 as usize] += 1;
    }
    assert!(counts.iter().all(|&c| c == [1, 1] || c == [0, 0]));
}

/// The randomness `r` behind `z`, interpolated at 0 from the first `f + 1` of `shares` (not through
/// the release code).
pub(crate) fn shared_r(p: Params, shares: &[Share]) -> Vec<F> {
    let basis = &shares[..p.f() + 1];
    let xs: Vec<F> = basis.iter().map(|s| F((s.index() + 1) as u16)).collect();
    let at0 = interpolate(&xs, &[F(0)]);
    (p.blocks()..p.share_len()).map(|i| dot(&at0, &basis.iter().map(|s| s.fields()[i]).collect::<Vec<_>>())).collect()
}

/// `z` of the released key is the integer of the shared `r` modulo `2^256`, and stock libcrux
/// answers an invalid ciphertext with the implicit-rejection key `J(z || c)` of FIPS 203.
pub(crate) fn assert_z_is_from_shared_randomness(p: Params, ek: &[u8; 1184], shares: &[Share], dk: &[u8; 2400]) {
    let r = shared_r(p, shares);
    assert_eq!(r.len(), Z_ELEMS);
    let z = z_from_shared(&r);
    assert_eq!(dk[2368..], z);
    let (ct, ss) = kem::encapsulate(&kem::MlKem768PublicKey::from(*ek), random32());
    let mut bad = [0u8; 1088];
    bad.copy_from_slice(ct.as_ref());
    bad[17] ^= 0x40;
    let rejected = kem::decapsulate(&kem::MlKem768PrivateKey::from(*dk), &kem::MlKem768Ciphertext::from(bad));
    let mut expect = [0u8; 32];
    pqtr_core::shake256(&[&z, &bad], &mut expect);
    assert_eq!(rejected, expect, "decapsulation of an invalid ciphertext is J(z || c)");
    assert_ne!(rejected, ss);
}

#[test]
fn honest_keygen_interop_libcrux_and_z_from_shared_randomness() {
    let p = Params::new(7).unwrap();
    let rhos = [random32(), random32()];
    let out = p.generate_keys(&rhos, &mut Honest).unwrap();
    assert_eq!(out.report.attempts.len(), 1);
    assert!(out.report.slashed.is_empty());
    let mut zs = BTreeSet::new();
    for (key, rho) in out.keys.iter().zip(&rhos) {
        assert_eq!(&key.ek[1152..], rho);
        assert_eq!(key.shares.len(), 7);
        assert!(key.shares.iter().all(|s| s.fields().len() == 768 + Z_ELEMS), "a share is 768 elements of ŝ and 34 of r");
        let dk = assert_key_ok(p, &key.ek, &key.shares, &BTreeSet::new());
        assert_z_is_from_shared_randomness(p, &key.ek, &key.shares, &dk);
        // The same `r` from another set of f + 1 shares: the rows have degree f.
        assert_eq!(shared_r(p, &key.shares), shared_r(p, &key.shares[4..]));
        zs.insert(dk[2368..].to_vec());
        // Any 2f + 1 shares release; 2f do not, though f + 1 determine the key.
        assert!(p.release(&key.ek, &key.shares[2..7]).is_ok());
        assert_eq!(p.release(&key.ek, &key.shares[..4]).err(), Some(ReleaseError::Insufficient));
    }
    assert_eq!(zs.len(), 2, "every key has its own z");
}

/// The map from `r` to `z` against values computed with another implementation (Python integers).
#[test]
fn z_from_shared_is_the_integer_of_r_modulo_2_to_256() {
    assert_eq!(z_from_shared(&[F(0); Z_ELEMS]), [0u8; 32]);
    let unit = |i: usize| -> Vec<F> { (0..Z_ELEMS).map(|j| F(u16::from(i == j))).collect() };
    assert_eq!(z_from_shared(&unit(0))[..2], [1, 0]);
    assert_eq!(z_from_shared(&unit(1))[..3], [0x01, 0x0d, 0]);
    // r_i = 7 i^2 + 3 i + 11 mod q: sum(r_i q^i) mod 2^256, little-endian.
    let r: Vec<F> = (0..Z_ELEMS as u32).map(|i| F(((7 * i * i + 3 * i + 11) % Q as u32) as u16)).collect();
    let hex = "918a9be2ed6532b29cf785c5e1522af4f5ff75242f9ff5a56234866a9dc86446";
    let want: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    assert_eq!(z_from_shared(&r)[..], want[..]);
    // Against schoolbook arithmetic on random inputs: digits of sum(r_i q^i) in base 256.
    for _ in 0..50 {
        let r = crate::sharing::random(Z_ELEMS);
        let mut digits = vec![0u32; 64];
        for x in r.iter().rev() {
            let mut carry = x.0 as u32;
            for d in digits.iter_mut() {
                let v = *d * Q as u32 + carry;
                *d = v & 0xff;
                carry = v >> 8;
            }
        }
        assert_eq!(z_from_shared(&r)[..], digits[..32].iter().map(|&d| d as u8).collect::<Vec<_>>()[..]);
        // The highest element matters: the map uses all of r.
        let mut other = r.to_vec();
        other[Z_ELEMS - 1] = other[Z_ELEMS - 1] + F(1);
        assert_ne!(z_from_shared(&r), z_from_shared(&other));
    }
}

/// What nothing public can check is fixed by `2f + 1` agreeing votes and by nothing less.
/// `f` wrong votes among all are corrected and named. `f` corrupt voters that see `f` honest votes
/// and put their own on a polynomial through them, with an `r` of their choice, get no key out:
/// not with those `2f` votes, and not when one more honest vote makes their polynomial the unique
/// decoding of the `2f + 1`.
/// The range test of `KeyValid` on a coefficient of `s` or `e`, for every field element.
#[test]
fn a_coefficient_is_small_exactly_in_minus_two_to_two() {
    for v in 0..Q {
        assert_eq!(bool::from(crate::release::not_small(F(v))), v > 2 && v < Q - 2, "{v}");
    }
}

#[test]
fn release_fixes_z_by_2f_plus_1_agreeing_votes_and_never_releases_a_forged_r() {
    for n in [7usize, 10, 13] {
        let p = Params::new(n).unwrap();
        let f = p.f();
        let key = p.generate_keys(&[random32()], &mut Honest).unwrap().keys.remove(0);
        let dk = p.release(&key.ek, &key.shares).unwrap();
        // f wrong shares of r (the shares of ŝ are right): corrected, and their voters named.
        let mut votes = key.shares.clone();
        for v in votes.iter_mut().take(f) {
            let mut data = v.fields().to_vec();
            data[768 + 5] = data[768 + 5] + F(1);
            *v = Share::from_raw(v.index(), data);
        }
        let rep = p.release_attributed(&key.ek, &votes).unwrap();
        assert_eq!(&rep.dk[..], &dk[..]);
        assert_eq!(rep.bad_validators, (0..f).collect::<Vec<_>>());
        assert_eq!(rep.agreeing, n - f);
        // Without one honest vote there are 2f agreeing votes: no key, though ŝ decodes.
        assert_eq!(p.release_attributed(&key.ek, &votes[..n - 1]).err(), Some(ReleaseError::Uncorrectable));
        // The forgery. Corrupt voters 0..f, honest voters f..2f seen by them: for every row of r
        // the polynomial through the f honest shares with another value at 0.
        let honest = &key.shares[f..2 * f];
        let mut xs: Vec<F> = honest.iter().map(|s| F((s.index() + 1) as u16)).collect();
        xs.push(F(0));
        let mut forged: Vec<Share> = (0..f)
            .map(|c| {
                let at = interpolate(&xs, &[F((c + 1) as u16)]);
                let mut data = key.shares[c].fields().to_vec();
                for i in 768..768 + Z_ELEMS {
                    let mut ys: Vec<F> = honest.iter().map(|s| s.fields()[i]).collect();
                    ys.push(F(1234));
                    data[i] = dot(&at, &ys);
                }
                Share::from_raw(c, data)
            })
            .collect();
        forged.extend_from_slice(honest);
        assert_eq!(shared_r(p, &forged), vec![F(1234); Z_ELEMS], "the 2f votes lie on the forged polynomials");
        assert_eq!(p.release_attributed(&key.ek, &forged).err(), Some(ReleaseError::Insufficient));
        forged.push(key.shares[2 * f].clone());
        assert_eq!(p.release_attributed(&key.ek, &forged).err(), Some(ReleaseError::Uncorrectable));
        // With every honest vote the forgers are corrected and named.
        forged.extend_from_slice(&key.shares[2 * f + 1..]);
        let rep = p.release_attributed(&key.ek, &forged).unwrap();
        assert_eq!(&rep.dk[..], &dk[..]);
        assert_eq!(rep.bad_validators, (0..f).collect::<Vec<_>>());
    }
}

/// What a corrupt party sees of the randomness `r` behind `z`, at toy size (`n = 4`, `f = 1`,
/// party 3 corrupt), on the protocol's own extraction and check code.
///
/// The honest dealers' polynomials that feed the rows of `r` and the blind of the degree check are
/// the variables. The view is: every share party 3 receives from them, the check value `C1` that
/// each of the four parties posts, and (more than the adversary has) the whole polynomial of
/// every bit candidate that shares a dealt chunk with those rows. Everything else party 3 sees
/// is a function of that and of values that do not depend on the variables. All of it is linear,
/// so `r` is uniform given the view exactly if adding the 34 secrets to the view raises the rank
/// by 34. With the shares of a second party in the view (`f + 1` shares) the secrets are
/// determined and the rank does not move.
#[test]
fn a_corrupt_party_s_view_leaves_the_randomness_of_z_uniform() {
    use crate::protocol::{BLIND, Party, PublicView};
    let (n, f) = (4usize, 1usize);
    let p = Params::new(n).unwrap();
    let plan = p.keygen_plan([9; 32], &[[1; 32]], (0..n).collect(), f, BTreeSet::new());
    let main = main_rows_for(1);
    let rows = BLIND + main + Z_ELEMS;
    let per_chunk = n - f;
    // Lengths of the deal messages, from an honest dealing.
    let lens: Vec<Vec<usize>> = (0..n).map(|d| Party::new(&plan, d, [d as u8; 32]).deal().iter().map(|(_, b)| b.len()).collect()).collect();
    // Chunks that hold a blind row or a row of r, and the other rows in them.
    let touched: Vec<usize> = (0..rows.div_ceil(per_chunk)).filter(|c| (c * per_chunk..(c + 1) * per_chunk).any(|r| r < BLIND || (BLIND + main..rows).contains(&r))).collect();
    let bystanders: Vec<usize> = touched.iter().flat_map(|c| c * per_chunk..(c + 1) * per_chunk).filter(|r| (BLIND..BLIND + main).contains(r)).collect();
    assert!(touched.len() >= (BLIND + Z_ELEMS) / per_chunk && !bystanders.is_empty());
    let view = PublicView {
        y: vec![F(0); main],
        missing_y: false,
        coin: [0; 32],
        gammas: vec![Ext::sample_shake(b"test-gamma", &[&[0]], rows - BLIND), Ext::sample_shake(b"test-gamma", &[&[1]], BLIND)],
        gamma_sq: Ext::sample_shake(b"test-gamma-sq", &[], main),
        valid_rows: None,
    };
    // One column per variable: dealer d < 3 adds `a + b x` to its polynomial of chunk c. Party 3
    // sees one share per (dealer, chunk).
    let pairs = (n - 1) * touched.len();
    let (mut seen, mut second, mut secrets) = (Vec::new(), Vec::new(), Vec::new());
    for d in 0..n - 1 {
        for (ci, &c) in touched.iter().enumerate() {
            for slope in [false, true] {
                let share = |j: usize| if slope { F((j + 1) as u16) } else { F(1) };
                let parties: Vec<Party<'_>> = (0..n)
                    .map(|j| {
                        let mut inbox: BTreeMap<Pid, Vec<F>> = (0..n).map(|from| (from, vec![F(0); lens[from][j]])).collect();
                        inbox.get_mut(&d).unwrap()[c] = share(j);
                        let mut party = Party::new(&plan, j, [0; 32]);
                        party.receive_deals(&inbox);
                        assert!(!party.complaint());
                        party
                    })
                    .collect();
                let row = |j: usize, r: usize| parties[j].payload_rows(0)[r - BLIND];
                // The view: party 3's share from this dealer; C1 of everybody; the bystanders' polynomials.
                let mut col = vec![F(0); pairs];
                col[d * touched.len() + ci] = share(3);
                for party in &parties {
                    let PostBody::Check { values, .. } = party.check(&view) else { unreachable!() };
                    col.extend(values[0].0);
                }
                col.extend(bystanders.iter().flat_map(|&r| [row(0, r), row(1, r)]));
                seen.push(col);
                // A second party's shares of the rows of r, and their secrets (points 1 and 2: 2 s_0 - s_1).
                second.push((BLIND + main..rows).map(|r| row(0, r)).collect::<Vec<_>>());
                secrets.push((BLIND + main..rows).map(|r| F(2) * row(0, r) - row(1, r)).collect::<Vec<_>>());
            }
        }
    }
    let vars = seen.len();
    let transpose = |cols: &[Vec<F>]| -> Vec<Vec<F>> { (0..cols[0].len()).map(|i| cols.iter().map(|col| col[i]).collect()).collect() };
    let (view_rows, secret_rows, second_rows) = (transpose(&seen), transpose(&secrets), transpose(&second));
    assert_eq!(rank(secret_rows.clone()), Z_ELEMS);
    let base = rank(view_rows.clone());
    let with = |extra: &[&Vec<Vec<F>>]| rank(view_rows.iter().chain(extra.iter().flat_map(|m| m.iter())).cloned().collect());
    assert_eq!(with(&[&secret_rows]), base + Z_ELEMS, "the view of one party says nothing about r");
    // Nothing else is left free, but the rows of the last chunk beyond the last row of r, which
    // the extraction drops.
    let dropped = touched.iter().flat_map(|c| c * per_chunk..(c + 1) * per_chunk).filter(|&r| r >= rows).count();
    assert_eq!(base + Z_ELEMS + dropped, vars);
    let two = with(&[&second_rows]);
    assert_eq!(with(&[&second_rows, &secret_rows]), two, "f + 1 shares determine r");
}

/// Centered coefficients of `s` and of `e = NTT^-1(t̂ - Â ŝ)` for a released key.
fn centered_s_e(ek: &[u8; 1184], dk: &[u8; 2400]) -> (Vec<i32>, Vec<i32>) {
    let mut s = vec![F(0); 768];
    assert!(ring::decode_canonical(&dk[..1152], &mut s));
    let mut neg_e = vec![F(0); 768];
    for (v, x) in neg_e.iter_mut().zip(ek[..1152].chunks_exact(3).flat_map(ring::unpack)) {
        *v = F(0) - F(x);
    }
    ring::Matrix::expand(ek[1152..].try_into().unwrap()).add_product(&s, &mut neg_e);
    ring::inverse(&mut s);
    ring::inverse(&mut neg_e);
    let center = |v: F| if v.0 > Q / 2 { v.0 as i32 - Q as i32 } else { v.0 as i32 };
    (s.iter().map(|&v| center(v)).collect(), neg_e.iter().map(|&v| -center(v)).collect())
}

/// Key recovery from `ek` alone under the hypothesis `e = sign * s`: then `t̂ = (Â + sign I) ŝ`, a
/// 3x3 linear system over `GF(3329)[X]/(X^2 - gamma)` in each of the 128 NTT factors. Returns `s` if
/// the solution is short.
fn recover_s_assuming_e_pm_s(ek: &[u8; 1184], sign: F) -> Option<Vec<i32>> {
    type E2 = (F, F);
    let t: Vec<F> = ek[..1152].chunks_exact(3).flat_map(ring::unpack).map(F).collect();
    let mat = ring::Matrix::expand(ek[1152..].try_into().unwrap());
    let mut s_hat = vec![F(0); 768];
    for pair in 0..128 {
        let g = ring::base_gamma(pair);
        let mul = |a: E2, b: E2| -> E2 { (a.0 * b.0 + g * (a.1 * b.1), a.0 * b.1 + a.1 * b.0) };
        let inv = |a: E2| -> Option<E2> {
            let norm = a.0 * a.0 - g * (a.1 * a.1);
            (norm != F(0)).then(|| (a.0 * norm.inv(), (F(0) - a.1) * norm.inv()))
        };
        let (k0, k1) = (2 * pair, 2 * pair + 1);
        let mut aug = [[(F(0), F(0)); 4]; 3];
        for r in 0..3 {
            for c in 0..3 {
                aug[r][c] = (mat.0[3 * r + c][k0], mat.0[3 * r + c][k1]);
            }
            aug[r][r].0 = aug[r][r].0 + sign;
            aug[r][3] = (t[256 * r + k0], t[256 * r + k1]);
        }
        for col in 0..3 {
            let piv = (col..3).find(|&r| aug[r][col] != (F(0), F(0)))?;
            aug.swap(col, piv);
            let ip = inv(aug[col][col])?;
            for cell in &mut aug[col] {
                *cell = mul(*cell, ip);
            }
            let prow = aug[col];
            for (r, row) in aug.iter_mut().enumerate() {
                if r != col {
                    let fac = row[col];
                    for (d, &pv) in row.iter_mut().zip(&prow) {
                        let x = mul(fac, pv);
                        *d = (d.0 - x.0, d.1 - x.1);
                    }
                }
            }
        }
        for c in 0..3 {
            s_hat[256 * c + k0] = aug[c][3].0;
            s_hat[256 * c + k1] = aug[c][3].1;
        }
    }
    ring::inverse(&mut s_hat);
    s_hat
        .iter()
        .map(|v| if v.0 > Q / 2 { v.0 as i32 - Q as i32 } else { v.0 as i32 })
        .map(|c| (-2..=2).contains(&c).then_some(c))
        .collect()
}

/// Distribution audit of released keys: support `[-2, 2]`, CBD₂ marginals {1, 4, 6, 4, 1}/16 for `s`
/// and `e` separately, `s` and `e` uncorrelated, and no key recoverable from `ek` under `e = ±s`.
fn audit_key_distribution(samples: &[([u8; 1184], Zeroizing<[u8; 2400]>)]) -> Result<(), String> {
    let mut hist = [[0usize; 5]; 2];
    let (mut dot, mut pairs) = (0i64, 0usize);
    for (ek, dk) in samples {
        if recover_s_assuming_e_pm_s(ek, F(1)).is_some() || recover_s_assuming_e_pm_s(ek, F(Q - 1)).is_some() {
            return Err("ek alone gives s under e = ±s".into());
        }
        let (s, e) = centered_s_e(ek, dk);
        for (&sv, &ev) in s.iter().zip(&e) {
            if !(-2..=2).contains(&sv) || !(-2..=2).contains(&ev) {
                return Err("coefficient outside [-2, 2]".into());
            }
            hist[0][(sv + 2) as usize] += 1;
            hist[1][(ev + 2) as usize] += 1;
            dot += (sv * ev) as i64;
            pairs += 1;
        }
    }
    for (name, h) in ["s", "e"].iter().zip(&hist) {
        let total: usize = h.iter().sum();
        let chi2: f64 = h
            .iter()
            .zip([1.0, 4.0, 6.0, 4.0, 1.0])
            .map(|(&o, w)| {
                let e = w / 16.0 * total as f64;
                (o as f64 - e).powi(2) / e
            })
            .sum();
        // 4 degrees of freedom: 30 is beyond the 1e-5 quantile.
        if chi2 > 30.0 {
            return Err(format!("{name} rejected against CBD2: chi2 {chi2:.1}, hist {h:?}"));
        }
    }
    // For independent CBD₂ values, s·e has mean 0 and variance 1.
    let z = dot as f64 / (pairs as f64).sqrt();
    if z.abs() > 6.0 {
        return Err(format!("s and e correlated: z = {z:.1}"));
    }
    Ok(())
}

/// 128 generated keys pass the distribution audit. A key with `e = s` (which stock libcrux accepts
/// and decapsulates with) fails it, and so does a protocol that derives `e` from the bits of `s`
/// (mutation run in the report).
#[test]
fn cbd2_distribution_and_e_equals_s_mutant_caught() {
    let p = Params::new(4).unwrap();
    let rhos: Vec<[u8; 32]> = (0..128).map(|_| random32()).collect();
    let out = p.generate_keys(&rhos, &mut Honest).unwrap();
    let samples: Vec<_> = out.keys.iter().map(|k| (k.ek, p.release(&k.ek, &k.shares).unwrap())).collect();
    assert_eq!(audit_key_distribution(&samples), Ok(()));

    let mut mutants = Vec::new();
    for _ in 0..8 {
        let rho = random32();
        let bits = crate::sharing::random(4 * 768);
        let mut s_hat: Vec<F> = bits.chunks_exact(4).map(|b| F(b[0].0 & 1) + F(b[1].0 & 1) - F(b[2].0 & 1) - F(b[3].0 & 1)).collect();
        ring::ntt(&mut s_hat);
        let mut t_hat = s_hat.clone(); // e = s
        ring::Matrix::expand(rho).add_product(&s_hat, &mut t_hat);
        let mut ek = [0u8; 1184];
        ring::encode(&t_hat, &mut ek[..1152]);
        ek[1152..].copy_from_slice(&rho);
        let mut dk = Zeroizing::new([0u8; 2400]);
        ring::encode(&s_hat, &mut dk[..1152]);
        dk[1152..2336].copy_from_slice(&ek);
        dk[2336..2368].copy_from_slice(&sha3_256(&[&ek]));
        let z = random32();
        dk[2368..].copy_from_slice(&z);
        // Stock libcrux and `KeyValid` both accept this key.
        validate_dk_against_ek(&ek, &dk).unwrap();
        let (ct, ss) = kem::encapsulate(&kem::MlKem768PublicKey::from(ek), random32());
        assert_eq!(kem::decapsulate(&kem::MlKem768PrivateKey::from(*dk), &ct), ss);
        // The public key alone gives the secret key.
        let (s, _) = centered_s_e(&ek, &dk);
        assert_eq!(recover_s_assuming_e_pm_s(&ek, F(1)), Some(s));
        mutants.push((ek, dk));
    }
    assert!(audit_key_distribution(&mutants).is_err());
    assert!(audit_key_distribution(&mutants[..1]).is_err());
}

/// Gaussian-elimination rank over GF(3329).
fn rank(mut m: Vec<Vec<F>>) -> usize {
    let (mut r, cols) = (0, m.first().map_or(0, Vec::len));
    for c in 0..cols {
        let Some(piv) = (r..m.len()).find(|&i| m[i][c] != F(0)) else { continue };
        m.swap(r, piv);
        let inv = m[r][c].inv();
        let prow: Vec<F> = m[r].iter().map(|&v| v * inv).collect();
        for (i, row) in m.iter_mut().enumerate() {
            if i != r && row[c] != F(0) {
                let fac = row[c];
                for (d, &pv) in row.iter_mut().zip(&prow) {
                    *d = *d - fac * pv;
                }
            }
        }
        m[r] = prow;
        r += 1;
    }
    r
}

/// Does a coalition's view of a sharing depend on the randomizer bijectively (exact rank `d` of the
/// randomizer-to-view map, so the view is uniform for every secret) and with full entropy?
fn audit_coalition_privacy(points: &[F], d: usize, coalition: &[usize], share: &dyn Fn(F, &[F]) -> Vec<F>) -> Result<(), &'static str> {
    assert_eq!(coalition.len(), d);
    let base = share(F(1664), &vec![F(0); d]);
    assert_eq!(base.len(), points.len());
    let jac: Vec<Vec<F>> = coalition
        .iter()
        .map(|&i| {
            (0..d)
                .map(|c| {
                    let mut unit = vec![F(0); d];
                    unit[c] = F(1);
                    share(F(1664), &unit)[i] - base[i]
                })
                .collect()
        })
        .collect();
    if rank(jac) != d {
        return Err("randomizer-to-coalition map is rank deficient");
    }
    let mut views = BTreeSet::new();
    for _ in 0..64 {
        let r = crate::sharing::random(d);
        views.insert(coalition.iter().map(|&i| share(F(7), &r)[i].0).collect::<Vec<_>>());
    }
    if views.len() < 64 {
        return Err("coalition views repeat");
    }
    Ok(())
}

/// Privacy of the dealt sharings: any `f` shares of a degree-`f` sharing are a bijective image of
/// the dealer's randomizer for every secret (exact rank), and the dealer program of the protocol
/// really uses a full-degree random polynomial. A dealer with a zeroed randomizer fails both.
#[test]
fn privacy_f_shares_reveal_nothing_and_zero_randomizer_mutant_fails() {
    use crate::protocol::Party;
    for n in [7usize, 16, 31] {
        let p = Params::new(n).unwrap();
        let f = p.f();
        let points = crate::sharing::parties(n);
        for coalition in [(0..f).collect::<Vec<_>>(), (n - f..n).collect(), (0..f).map(|i| (3 * i + 1) % n).collect()] {
            let real = |s: F, r: &[F]| crate::sharing::shamir_shares(s, r, &points);
            assert_eq!(audit_coalition_privacy(&points, f, &coalition, &real), Ok(()));
            let zeroed = |s: F, r: &[F]| crate::sharing::shamir_shares(s, &vec![F(0); r.len()], &points);
            assert!(audit_coalition_privacy(&points, f, &coalition, &zeroed).is_err());
            // f + 1 shares determine the secret: the same audit must fail one share above the threshold.
            let mut bigger = coalition.clone();
            bigger.push((0..n).find(|i| !coalition.contains(i)).unwrap());
            let jac: Vec<Vec<F>> = bigger.iter().map(|&i| (1..=f).map(|c| points[i].pow(c as u16)).collect()).collect();
            assert_eq!(rank(jac), f, "f + 1 shares have only f degrees of freedom left");
        }
        // The protocol's own dealer: every dealt polynomial of the x family has degree exactly f
        // (a zeroed randomizer gives constant shares), and its shares at any f parties differ across seeds.
        let plan = p.keygen_plan([n as u8; 32], &[[1; 32]], (0..n).collect(), f, BTreeSet::new());
        let lagrange_top = crate::sharing::weights(&points[..f + 1]);
        let mut views = BTreeSet::new();
        let mut full_degree = 0;
        for trial in 0..64u8 {
            let deals = Party::new(&plan, 0, [trial; 32]).deal();
            assert_eq!(deals.len(), n);
            let first_chunk: Vec<F> = deals.iter().map(|(_, body)| body[0]).collect();
            // Leading coefficient of the interpolant through the first f + 1 shares.
            if dot(&lagrange_top, &first_chunk[..f + 1]) != F(0) {
                full_degree += 1;
            }
            assert!(first_chunk.iter().any(|&v| v != first_chunk[0]), "constant shares: no randomizer");
            views.insert(first_chunk[n - f..].iter().map(|v| v.0).collect::<Vec<_>>());
        }
        assert!(full_degree >= 62, "dealt polynomials below degree f: {full_degree}/64");
        assert_eq!(views.len(), 64);
    }
}

/// Privacy of everything a corrupt collector sees, on a recorded transcript and with ground truth.
/// 1. In a real run, `f` corrupt parties record the square messages honest parties send them. A
///    message is `lambda_i x_i^2 + z_i`; divided by the public `lambda_i` it must look uniform:
///    about half the values are quadratic non-residues. Without the mask `z_i` every one of them is
///    a square (and `2f + 1` such values plus `f` shares give the key bits).
/// 2. With every seed known to the test, the masks of a collector's basis are non-zero, sum to
///    zero (so the collector's sum is `x(0)^2`), and differ between collectors; each honest check
///    opening differs from the unblinded combination by a blind that lies on a polynomial of the
///    right degree with the right kind of secret.
#[test]
fn transcript_independence_and_unmasked_mutants_caught() {
    use crate::protocol::{BLIND, Party, PublicView};
    let n = 7;
    let p = Params::new(n).unwrap();
    let f = p.f();
    let is_square = |v: F| v == F(0) || canonical_root_inv(v).is_some();

    // 1. Recorded transcript of a real run.
    let corrupt = BTreeSet::from([0usize, 1]);
    let mut seen: Vec<F> = Vec::new();
    let mut adv = adversary(&[0, 1], |ctx, me, out| {
        if ctx.round == Round::Announce && me == 0 {
            for c in [0usize, 1] {
                let (basis, lambda) = ctx.plan.square_basis(c);
                for m in ctx.inboxes.get(&c).into_iter().flatten() {
                    if m.round == Round::Square && m.from > 1 {
                        let inv = lambda[basis.iter().position(|&p| p == m.from).unwrap()].inv();
                        seen.extend(m.body.iter().map(|&v| v * inv));
                    }
                }
            }
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_eq!(out.report.attempts.len(), 1);
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    assert!(seen.len() > 5000, "recorded {} square messages", seen.len());
    let non_squares = seen.iter().filter(|&&v| !is_square(v)).count() as f64 / seen.len() as f64;
    assert!((0.45..0.55).contains(&non_squares), "square messages are not uniform: {non_squares:.3} non-residues");

    // 2. Ground truth: run the honest programs with seeds the test knows.
    let plan = p.keygen_plan([9; 32], &[[2; 32]], (0..n).collect(), f, BTreeSet::new());
    let seeds: Vec<[u8; 32]> = (0..n).map(|_| random32()).collect();
    let mut parties: Vec<Party<'_>> = (0..n).map(|i| Party::new(&plan, i, seeds[i])).collect();
    let deals: Vec<Vec<(Pid, Vec<F>)>> = parties.iter().map(Party::deal).collect();
    for (i, party) in parties.iter_mut().enumerate() {
        let inbox = deals.iter().enumerate().map(|(d, out)| (d, out[i].1.clone())).collect();
        party.receive_deals(&inbox);
        assert!(!party.complaint());
    }
    let points = crate::sharing::parties(n);
    // One key: the rows of the randomness behind z come after the bit candidates.
    let main = plan.square_blind_rows().unwrap().start - BLIND - Z_ELEMS;
    // Square messages to collectors 0 and 1 (rows m = k, k + n, k + 2n, ...) from their bases.
    let secret_at0 = interpolate(&points[..f + 1], &[F(0)]);
    let mut masks_by_king = Vec::new();
    for king in [0usize, 1] {
        let (basis, lambda) = plan.square_basis(king);
        assert_eq!(basis.len(), 2 * f + 1);
        let msgs: Vec<Vec<F>> = basis.iter().map(|&i| parties[i].squares().into_iter().find(|(to, _)| *to == king).unwrap().1).collect();
        assert!((0..n).filter(|i| !basis.contains(i)).all(|i| parties[i].squares().iter().all(|(to, _)| *to != king)), "only the basis sends");
        let mut masks = vec![Vec::new(); basis.len()];
        for (j, m) in (king..main).step_by(n).enumerate() {
            let x: Vec<F> = (0..n).map(|i| parties[i].payload_rows(0)[m]).collect();
            let x0 = dot(&secret_at0, &x[..f + 1]);
            let mask: Vec<F> = basis.iter().enumerate().map(|(b, &i)| msgs[b][j] - lambda[b] * x[i] * x[i]).collect();
            assert_eq!(mask.iter().fold(F(0), |a, &v| a + v), F(0), "the masks of a basis sum to zero");
            assert_eq!(msgs.iter().fold(F(0), |a, v| a + v[j]), x0 * x0, "the collector's sum is x(0)^2");
            for (b, &v) in mask.iter().enumerate() {
                masks[b].push(v);
            }
        }
        for (b, col) in masks.iter().enumerate() {
            let nonzero = col.iter().filter(|&&v| v != F(0)).count();
            assert!(nonzero + 3 >= col.len(), "member {} sends unmasked squares to collector {king}", basis[b]);
        }
        masks_by_king.push((basis.to_vec(), masks));
    }
    // Member 2 is in both bases: its masks towards the two collectors are unrelated, and the mask
    // stream of one pair differs per collector and per pair.
    let pos = |k: usize| masks_by_king[k].0.iter().position(|&p| p == 2).unwrap();
    assert_ne!(masks_by_king[0].1[pos(0)], masks_by_king[1].1[pos(1)]);
    let stream = |a: usize, b: usize, king: usize| -> Vec<F> {
        let mut next = parties[a].pair_mask(b, king);
        (0..16).map(|_| next()).collect()
    };
    assert_eq!(stream(2, 3, 0), stream(3, 2, 0), "both members of a pair derive the same stream");
    assert_ne!(stream(2, 3, 0), stream(2, 3, 1));
    assert_ne!(stream(2, 3, 0), stream(2, 4, 0));

    // Check openings under an arbitrary public view.
    let view = PublicView {
        y: (0..main).map(|m| F(1 + (m % 3000) as u16)).collect(),
        gammas: plan.types.iter().enumerate().map(|(t, spec)| Ext::sample_shake(b"test-gamma", &[&[t as u8]], spec.rows - BLIND)).collect(),
        gamma_sq: Ext::sample_shake(b"test-gamma-sq", &[], main),
        ..PublicView::default()
    };
    let opened: Vec<Vec<Ext>> = parties
        .iter()
        .map(|party| match party.check(&view) {
            PostBody::Check { values, complaint: false } => values,
            _ => panic!(),
        })
        .collect();
    let degree_and_secret = |d: usize, ys: &[Ext]| -> Ext {
        let m = interpolate(&points[..d + 1], &[&[F(0)][..], &points[d + 1..]].concat());
        for (c, want) in m.chunks_exact(d + 1).skip(1).zip(&ys[d + 1..]) {
            assert_eq!(&crate::sharing::dot_base_ext(c, &ys[..d + 1]), want, "blind above degree {d}");
        }
        crate::sharing::dot_base_ext(&m[..d + 1], &ys[..d + 1])
    };
    // (family combination, degree, zero secret) for the two openings: the degree check of the one
    // family, and the square check (whose blind is assembled from rows of that family).
    let unblinded = |i: usize, which: usize| -> Ext {
        let party = &parties[i];
        match which {
            0 => view.gammas[0].iter().zip(party.payload_rows(0)).fold(Ext::ZERO, |a, (g, &v)| a + g.scale(v)),
            _ => (0..main).fold(Ext::ZERO, |a, m| {
                let x = party.payload_rows(0)[m];
                a + view.gamma_sq[m].scale(x * x - view.y[m])
            }),
        }
    };
    for (which, d, zero) in [(0, f, false), (1, 2 * f, true)] {
        let blind: Vec<Ext> = (0..n).map(|i| opened[i][which] - unblinded(i, which)).collect();
        assert!(blind.iter().all(|b| !b.is_zero()), "opening {which} is not blinded");
        let secret = degree_and_secret(d, &blind);
        assert_eq!(secret.is_zero(), zero, "blind of opening {which} has the wrong kind of secret");
    }
}

// ============================================================================
// Regressions for the L21 audit (old findings P0-1 .. P1-6)
// ============================================================================

/// P0-1 regression: a corrupt collector shifts 14 announced squares by a kernel vector of a
/// challenge it predicts. Challenges now come from commit-reveal coins drawn after the
/// announcement, so the check fails, the dispute blames exactly the collector, and the re-run gives
/// a valid key.
#[test]
fn regression_kernel_shift_of_announced_squares_is_caught() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([1usize]);
    let mut attacked = false;
    let mut adv = adversary(&[1], |ctx, _party, mut out| {
        if ctx.round == Round::Announce
            && let Some(PostBody::Fields(ys)) = out.post.as_mut()
            && ys.len() > EXT_DEG
        {
            // The best the collector can do is predict the challenges from public data.
            let guess = Ext::sample_shake(b"pqtr/mpc/v1/unpacked-ek-chk", &[&ctx.plan.session], EXT_DEG + 1);
            for (y, d) in ys.iter_mut().zip(kernel_shift(&guess)) {
                *y = *y + d;
            }
            attacked = true;
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert!(attacked);
    assert_blame_sound(&out.report, &corrupt);
    assert_eq!(out.report.attempts[0].dispute.blamed, corrupt);
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

/// P0-1 regression (output phase): every corrupt party posts its `t̂` share shifted by a 14-coefficient
/// kernel vector. Decoding corrects it (no abort), the key is valid, and exactly the corrupt are slashed.
#[test]
fn regression_corrupt_t_hat_shares_are_corrected_not_aborted() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([0usize, 4]);
    let mut adv = adversary(&[0, 4], |ctx, _party, mut out| {
        if ctx.round == Round::Open
            && let Some(PostBody::Fields(t)) = out.post.as_mut()
        {
            let guess = Ext::sample_shake(b"guess", &[&ctx.plan.session], EXT_DEG + 1);
            for (v, d) in t.iter_mut().zip(kernel_shift(&guess)) {
                *v = *v + d;
            }
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_blame_sound(&out.report, &corrupt);
    assert_eq!(out.report.attempts.len(), 1);
    assert_eq!(out.report.slashed, corrupt);
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

/// Nonzero `delta in F^(EXT_DEG + 1)` with `sum delta_c * v_c = 0` in the challenge field.
pub(crate) fn kernel_shift(v: &[Ext]) -> Vec<F> {
    let cols = EXT_DEG + 1;
    let mut m: Vec<Vec<F>> = (0..EXT_DEG).map(|l| (0..cols).map(|c| v[c].0[l]).collect()).collect();
    let mut piv = Vec::new();
    let mut r = 0;
    for c in 0..cols {
        let Some(pr) = (r..EXT_DEG).find(|&rr| m[rr][c] != F(0)) else { continue };
        m.swap(r, pr);
        let inv = m[r][c].inv();
        for k in 0..cols {
            m[r][k] = m[r][k] * inv;
        }
        for rr in 0..EXT_DEG {
            if rr != r && m[rr][c] != F(0) {
                let fct = m[rr][c];
                for k in 0..cols {
                    let t = m[r][k] * fct;
                    m[rr][k] = m[rr][k] - t;
                }
            }
        }
        piv.push(c);
        r += 1;
        if r == EXT_DEG {
            break;
        }
    }
    let free = (0..cols).find(|c| !piv.contains(c)).unwrap();
    let mut d = vec![F(0); cols];
    d[free] = F(1);
    for (row, &pc) in piv.iter().enumerate() {
        d[pc] = F(0) - m[row][free];
    }
    d
}

/// P0-2/P0-3 regression: a corrupt dealer sends an honest validator a share off its polynomial
/// (the old transpose-pair and image attacks reduce to this once packing is gone). The extracted
/// rows fail their degree check, the dispute blames the dealer and never the honest recipient.
#[test]
fn regression_off_polynomial_deal_blames_dealer_not_recipient() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([2usize]);
    let mut adv = adversary(&[2], |ctx, _party, mut out| {
        if ctx.round == Round::Deal {
            for (to, body) in out.p2p.iter_mut() {
                if *to == 5 {
                    body[0] = body[0] + F(1);
                }
            }
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_blame_sound(&out.report, &corrupt);
    assert_eq!(out.report.attempts[0].dispute.blamed, corrupt);
    assert!(!out.report.slashed.contains(&5));
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

/// P0-4 regression: with no padding slots, `2f` witnesses force the witness polynomial of a block
/// to be the true one. The old construction (Q vanishing on the bound slots and `f` honest
/// witnesses) has only the zero solution, and arbitrary corrupt witness shares never yield
/// evidence against an honest validator. A row of the randomness behind `z` has no bound slot, so
/// there `2f` witnesses can lie on a polynomial of the corrupt witnesses' choosing: evidence
/// takes `2f + 1`.
#[test]
fn regression_evidence_cannot_frame_honest_validator() {
    let p = Params::new(7).unwrap(); // f = 2, witnesses >= 5
    let (n, f) = (7usize, 2usize);
    assert_eq!(p.evidence_min_witnesses(), 2 * f + 1);
    // Q of degree <= f with Q(0) = 0 and Q(alpha_h) = 0 at f honest witnesses: f + 1 conditions on
    // f + 1 coefficients, so Q = 0 (the interpolant through f + 1 zeros).
    let xs = [F(0), F(3), F(4)];
    let m = interpolate(&xs, &[F(1), F(2), F(6), F(7)]);
    assert!(m.chunks_exact(3).all(|c| dot(c, &[F(0); 3]) == F(0)));

    let h = Harness::new(5, 1, p, BeaconValue([1; 32]), &[1], 1, &mut Honest).unwrap();
    let cfg = h.sim.cfg.clone();
    let slot = Slot { chain_id: 5, epoch: 1, round: 1, outcome: 0 };
    let (entry, path, count) = h.pool.inclusion_proof(slot).unwrap();
    let shares: Vec<Share> = (0..n).map(|v| h.pool.validator_share(slot, v).unwrap()).collect();
    let digest = [9u8; 32];
    let mut rng = Rng::new();
    let corrupt = [0usize, 1];
    let honest_witnesses = [2usize, 3, 4];
    // On a row of r: the corrupt witnesses shift by a polynomial of degree f that vanishes at the
    // honest witnesses 2 and 3. The four votes lie on one polynomial of degree f, off which every
    // other honest share is. Four witnesses are not evidence.
    {
        let c = rng.nonzero();
        let q = |x: F| c * (x - F(3)) * (x - F(4));
        let vote = |v: usize| {
            let mut data = shares[v].fields().to_vec();
            if corrupt.contains(&v) {
                data[768 + 3] = data[768 + 3] + q(F((v + 1) as u16));
            }
            release_ratify(&h, v, 1, digest, slot, &Share::from_raw(v, data))
        };
        let four: Vec<Share> = [0usize, 1, 2, 3].iter().map(|&v| released_share(p, &cfg, &vote(v), slot).unwrap()).collect();
        assert_ne!(shared_r(p, &four[1..])[3], shared_r(p, &shares)[3], "the four witnesses agree on another r");
        assert_eq!(shared_r(p, &four[1..]), shared_r(p, &four[..3]));
        for accused in 4..n {
            let ev = InvalidShareEvidence {
                pool_entry: entry.clone(),
                entry_path: path.clone(),
                pool_count: count,
                accused: vote(accused),
                witnesses: [0usize, 1, 2, 3].iter().map(|&v| vote(v)).collect(),
            };
            assert_eq!(ev.verify(p, &h.pool.root(), &cfg), None, "honest {accused} framed on a row of r");
        }
        // Five witnesses, three of them honest, fix the row: a validator whose share of it is off
        // is convicted (voter 0, by the honest five), and nobody else is.
        let honest_five: Vec<pqtr_bft::msg::Ratify> = (2..7).map(vote).collect();
        let ev = |accused: usize| InvalidShareEvidence { pool_entry: entry.clone(), entry_path: path.clone(), pool_count: count, accused: vote(accused), witnesses: honest_five.clone() };
        assert_eq!(ev(0).verify(p, &h.pool.root(), &cfg), Some(0));
        assert_eq!(ev(6).verify(p, &h.pool.root(), &cfg), None);
    }
    // Corrupt witnesses sign shares shifted by a random degree-f polynomial with Q(0) = 0 (which keeps
    // ŝ, so KeyValid still passes), plus fully random shifts.
    for trial in 0..6 {
        let c1 = rng.nonzero();
        let c2 = rng.nonzero();
        let q = |x: F| c1 * x + c2 * x * x;
        let mut votes = Vec::new();
        for v in 0..n {
            let mut data = shares[v].fields().to_vec();
            if corrupt.contains(&v) {
                let row = rng.below(768);
                data[row] = if trial % 2 == 0 { data[row] + q(F((v + 1) as u16)) } else { data[row] + rng.nonzero() };
            }
            votes.push(release_ratify(&h, v, 1, digest, slot, &Share::from_raw(v, data)));
        }
        for accused in 5..n {
            let mut witnesses: Vec<pqtr_bft::msg::Ratify> = corrupt.iter().map(|&v| votes[v].clone()).collect();
            witnesses.extend(honest_witnesses.iter().map(|&v| votes[v].clone()));
            let ev = InvalidShareEvidence {
                pool_entry: entry.clone(),
                entry_path: path.clone(),
                pool_count: count,
                accused: votes[accused].clone(),
                witnesses,
            };
            assert_eq!(ev.verify(p, &h.pool.root(), &cfg), None, "honest {accused} framed");
        }
    }
}

/// P1-2 regression: `f` corrupt release votes shifted by any polynomial (including ones vanishing at
/// 0 and at `f` honest points) cannot change `dk` and are the only ones attributed.
#[test]
fn regression_release_hijack_impossible() {
    let p = Params::new(13).unwrap(); // f = 4
    let out = p.generate_keys(&[random32()], &mut Honest).unwrap();
    let key = &out.keys[0];
    let true_dk = p.release(&key.ek, &key.shares).unwrap();
    let mut rng = Rng::new();
    let alpha = |v: usize| F((v + 1) as u16);
    for trial in 0..8 {
        let corrupt: Vec<usize> = (0..4).map(|i| (i * 3 + trial) % 13).collect::<BTreeSet<_>>().into_iter().collect();
        // Delta(x) = c * x * prod_{h in R}(x - alpha_h) with |R| = f - 1 honest points keeps degree f
        // and Delta(0) = 0: the strongest shift that leaves the secret unchanged.
        let honest: Vec<usize> = (0..13).filter(|v| !corrupt.contains(v)).collect();
        let roots: Vec<usize> = honest[..3].to_vec();
        let c = rng.nonzero();
        let delta = |x: F| roots.iter().fold(c * x, |a, &h| a * (x - alpha(h)));
        let votes: Vec<Share> = (0..13)
            .map(|v| {
                let mut data = key.shares[v].fields().to_vec();
                if corrupt.contains(&v) {
                    for (r, d) in data.iter_mut().enumerate() {
                        *d = *d + if trial % 2 == 0 { delta(alpha(v)) } else { F((r as u16 * 7 + 1) % Q) };
                    }
                }
                Share::from_raw(v, data)
            })
            .collect();
        let rep = p.release_attributed(&key.ek, &votes).unwrap();
        assert_eq!(&rep.dk[..], &true_dk[..]);
        assert_eq!(rep.bad_validators, corrupt);
    }
}

/// P1-3 regression: a corrupt new-committee dealer gives an honest old validator a bad share of the
/// old-side mask. The old side is now degree-checked before `W` is opened: the dealer is blamed,
/// the honest old validator is not, and the reshared pool releases the same key.
#[test]
fn regression_reshare_bad_old_side_mask_blames_new_dealer() {
    let p1 = Params::new(7).unwrap();
    let p2 = Params::new(10).unwrap();
    let slot = Slot { chain_id: 1, epoch: 1, round: 1, outcome: 0 };
    let pool = KeyPool::generate(p1, BeaconValue([3; 32]), &[slot], &mut Honest).unwrap();
    let entry = pool.public_entry(slot).unwrap();
    let shares1: Vec<Share> = (0..7).map(|v| pool.validator_share(slot, v).unwrap()).collect();
    let dk = p1.release(&entry.ek, &shares1).unwrap();
    let bad_dealer = 7 + 2; // new validator 2
    let corrupt = BTreeSet::from([bad_dealer]);
    let mut adv = adversary(&[bad_dealer], |ctx, _party, mut out| {
        if ctx.round == Round::Deal {
            for (to, body) in out.p2p.iter_mut() {
                if *to == 5 {
                    body[0] = body[0] + F(1);
                }
            }
        }
        out
    });
    let (pool2, report) = pool.reshare_to(p2, &mut adv).unwrap();
    assert_blame_sound(&report, &corrupt);
    assert_eq!(report.attempts[0].dispute.blamed, corrupt);
    let shares2: Vec<Share> = (0..10).filter_map(|v| pool2.validator_share(slot, v)).collect();
    assert_eq!(&p2.release(&entry.ek, &shares2).unwrap()[..], &dk[..]);
    assert_eq!(pool2.root(), pool.root());
}

/// One random deviation of a corrupt party (or none): a changed, dropped, doubled or withheld
/// message, a false complaint, a withheld or altered answer to a complaint, a changed or missing
/// post, a tampered dispute reveal, a wrong or missing round root, or a message put into
/// somebody's inbox re-addressed, in another sender's name, or altered.
pub(crate) fn fuzz_tamper(arng: &mut Rng, aggressiveness: u64, n: usize, ctx: &AdvCtx<'_>, party: Pid, mut out: Outgoing) -> Outgoing {
    if !arng.chance(aggressiveness, 8) {
        return out;
    }
    // Complaints and answers: a false complaint about some senders, expected or not; an answer
    // withheld or altered.
    if matches!(ctx.round, Round::Complain(_)) && arng.chance(1, 2) {
        out.post = Some(PostBody::Complain((0..n).filter(|_| arng.chance(1, 4)).collect()));
        return out;
    }
    if matches!(ctx.round, Round::Answer(_)) && !out.relays.is_empty() && arng.chance(1, 2) {
        let i = arng.below(out.relays.len());
        if arng.chance(1, 2) {
            out.relays.remove(i);
        } else if let Some(x) = out.relays[i].body.first_mut() {
            *x = *x + F(1);
        }
        return out;
    }
    match arng.below(9) {
        0 => {
            let i = arng.below(out.p2p.len().max(1));
            if let Some((_, body)) = out.p2p.get_mut(i)
                && !body.is_empty()
            {
                let i = arng.below(body.len());
                body[i] = body[i] + arng.nonzero();
            }
        }
        1 => {
            if !out.p2p.is_empty() {
                let i = arng.below(out.p2p.len());
                out.p2p.remove(i);
            }
        }
        2 => {
            if let Some((to, body)) = out.p2p.first().cloned()
                && !body.is_empty()
            {
                // A second version of a message, delivered as well or only committed to.
                let mut alt = body;
                alt[0] = alt[0] + F(1);
                if arng.chance(1, 2) {
                    out.p2p.push((to, alt));
                } else {
                    out.withheld.push((to, alt));
                }
            }
        }
        3 => out.post = None,
        4 => match out.post.as_mut() {
            Some(PostBody::Fields(v)) if !v.is_empty() => {
                let i = arng.below(v.len());
                v[i] = v[i] + arng.nonzero();
            }
            Some(PostBody::Check { values, complaint }) => {
                if arng.chance(1, 2) {
                    *complaint = true;
                } else if !values.is_empty() {
                    let i = arng.below(values.len());
                    values[i] = values[i] + Ext::ONE;
                }
            }
            Some(PostBody::Reveal(r)) => r[0] ^= 1,
            Some(PostBody::Commit(c)) => c[0] ^= 1,
            Some(PostBody::Commits(c)) => {
                let i = arng.below(c.len());
                c[i][0] ^= 1;
            }
            _ => {}
        },
        5 => {
            if let Some(PostBody::Dispute(d)) = out.post.as_mut() {
                match arng.below(4) {
                    0 => d.seed[0] ^= 1,
                    1 => {
                        if !d.inbox.is_empty() {
                            let i = arng.below(d.inbox.len());
                            d.inbox.remove(i);
                        }
                    }
                    2 => {
                        if !d.inbox.is_empty() {
                            let i = arng.below(d.inbox.len());
                            if let Some(x) = d.inbox[i].body.first_mut() {
                                *x = *x + F(1);
                            }
                        }
                    }
                    _ => d.inbox.clear(),
                }
            }
        }
        6 => {
            out.p2p.clear();
            out.post = None;
        }
        7 => {
            out.root = if arng.chance(1, 2) {
                RootPost::Omit
            } else {
                RootPost::Raw(PostBody::Root { root: [7; 32], count: 3, sig: ctx.sign_root(ctx.round, party, 3, &[7; 32]).unwrap() })
            }
        }
        _ => {
            // A message some corrupt party received, re-addressed, in another sender's
            // name or with a changed body, put into somebody's inbox.
            let seen: Vec<_> = ctx.inboxes.values().flatten().collect();
            if !seen.is_empty() {
                let mut m = seen[arng.below(seen.len())].clone();
                match arng.below(3) {
                    0 => m.to = arng.below(n),
                    1 => m.from = arng.below(n),
                    _ => {
                        if let Some(x) = m.body.first_mut() {
                            *x = *x + F(1);
                        }
                    }
                }
                m.to = if arng.chance(1, 2) { m.to } else { arng.below(n) };
                out.inject.push(m);
            }
        }
    }
    out
}

/// P0-5 / P1-5 regression: arbitrary deviations by up to `f` parties in every round, including lies
/// in the dispute itself. Blame never names an honest party, generation always finishes, exactly one
/// attempt reaches the output phase, and the key is a valid ML-KEM-768 key.
#[test]
fn fuzz_arbitrary_deviations_never_blame_honest() {
    let mut rng = Rng::new();
    let (mut aborted, mut blamed, mut pairs, mut slashed_at_output) = (0usize, 0usize, 0usize, 0usize);
    for trial in 0..24 {
        let n = [4usize, 7, 10][trial % 3];
        let p = Params::new(n).unwrap();
        let mut corrupt = BTreeSet::new();
        while corrupt.len() < p.f() {
            corrupt.insert(rng.below(n));
        }
        let corrupt_v: Vec<Pid> = corrupt.iter().copied().collect();
        let mut arng = Rng::new();
        let aggressiveness = 1 + trial as u64 % 4;
        let mut adv = adversary(&corrupt_v, |ctx, party, out| fuzz_tamper(&mut arng, aggressiveness, n, ctx, party, out));
        let out = p.generate_keys(&[random32()], &mut adv).unwrap_or_else(|e| panic!("trial {trial}: {e:?}"));
        assert_blame_sound(&out.report, &corrupt);
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
        aborted += out.report.attempts.len() - 1;
        blamed += out.report.excluded.len();
        pairs += out.report.pairs.len();
        slashed_at_output += out.report.slashed.len() - out.report.excluded.intersection(&out.report.slashed).count();
    }
    eprintln!("fuzz: aborted attempts {aborted}, excluded {blamed}, pairs {pairs}, slashed only at output {slashed_at_output}");
    assert!(aborted > 0 && blamed > 0, "the fuzzer must actually trigger disputes");
}

/// P1-1 regression (choice among keys): the adversary watches for `t̂` and then does everything it can
/// to force a re-run (silence, garbage, no output posts). Generation never re-runs after the output
/// phase starts: one attempt reaches output and its key is the result.
#[test]
fn regression_no_rerun_after_t_hat_is_visible() {
    let p = Params::new(10).unwrap(); // f = 3
    let corrupt = BTreeSet::from([0usize, 5, 9]);
    let mut seen_t_hat = 0usize;
    let mut adv = adversary(&[0, 5, 9], |ctx, party, mut out| {
        if ctx.round == Round::Open {
            seen_t_hat += 1;
            match party {
                0 => out.post = None,
                5 => out.post = Some(PostBody::Fields(vec![F(1); 3])),
                _ => {
                    if let Some(PostBody::Fields(t)) = out.post.as_mut() {
                        for v in t.iter_mut() {
                            *v = *v + F(7);
                        }
                    }
                }
            }
        }
        out
    });
    let out = p.generate_keys(&[random32(), random32()], &mut adv).unwrap();
    assert!(seen_t_hat > 0);
    assert_blame_sound(&out.report, &corrupt);
    assert_eq!(out.report.attempts.len(), 1);
    // 5 posted something that is no share vector and 9 wrong shares: evidence. 0 posted nothing,
    // which a party that finality reached late does too: listed, not slashed.
    assert_eq!(out.report.slashed, BTreeSet::from([5, 9]));
    assert_eq!(out.report.absent, BTreeSet::from([0]));
    for k in &out.keys {
        assert_key_ok(p, &k.ek, &k.shares, &corrupt);
    }
}

/// Erasure (needed for adaptive security; `Adaptive_Core.thy`, requirement E1 with its ordering
/// condition). An adversary that corrupts a party at any moment gets what that party still holds.
/// Up to and including the check round every party holds its seed, its rows and its messages (the
/// dispute replay needs them). When the first share of `t̂` becomes visible, every honest party has
/// already erased all of that: the adversary watches the footprints of all parties in every round.
#[test]
fn every_honest_party_has_erased_before_any_share_of_t_hat_is_visible() {
    let p = Params::new(10).unwrap();
    let corrupt = BTreeSet::from([2usize, 7]);
    let mut before = 0usize;
    let mut after = 0usize;
    let mut adv = adversary(&[2, 7], |ctx, _me, out| {
        let t_hat_visible = ctx.chain.posts.iter().any(|post| post.round == Round::Open);
        for (q, fp) in ctx.footprints {
            if corrupt.contains(q) {
                continue;
            }
            if ctx.round == Round::Open {
                assert!(t_hat_visible, "the adversary moves after the honest parties of the round");
                assert!(!fp.seed && fp.rows == 0 && fp.pair_seeds == 0 && fp.inbox == 0 && fp.outbox == 0, "party {q} still holds {fp:?} with shares of the public key on the chain");
                after += 1;
            } else {
                assert!(!t_hat_visible);
                if ctx.round == Round::Check {
                    assert!(fp.seed && fp.rows > 6000 && fp.pair_seeds == 9 && fp.inbox > 0 && fp.outbox > 0, "party {q} erased before the checks were final: {fp:?}");
                    before += 1;
                }
            }
        }
        // The adversary's own parties are not erased: it keeps what it knows.
        assert!(ctx.corrupt_seeds.len() == 2);
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_eq!((before, after), (16, 16));
    assert_eq!(out.report.attempts.len(), 1);
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

/// Silence is absence, not fault, in the abortable phase as in the output phase.
///
/// Party 3 ends a session in eleven ways. Six are omissions: something is missing where it was
/// due, which is what a party looks like that a round reached late. The session cannot go on
/// with it, so it is excluded from the re-run and listed as absent; it is not slashed. Five are
/// posts that the chain shows to be wrong, and those are slashable. Where the fault of party 3
/// shows only in a dispute, party 4 opens one with a wrong check value of its own.
///
/// Then the bound. An excluded party does not come back, and a session cannot be ended without
/// someone being excluded: `f` corrupt parties that take turns withholding a coin end `f`
/// sessions and no more, and nobody is slashed for it.
#[test]
fn silence_is_absence_and_only_a_wrong_post_is_slashed() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize, 4]);
    let cases: [(&str, bool, bool); 11] = [
        ("no coin commitment", false, false),
        ("no coin reveal", false, false),
        ("a complaint left unanswered", false, false),
        ("no dispute reveal", false, true),
        ("no check post", false, false),
        ("nothing at all from the second round on", false, false),
        ("a reveal that does not open its commitment", true, false),
        ("a commitment that is not one", true, false),
        ("an answer it never committed to", true, false),
        ("a post in the dispute round that is no reveal", true, true),
        ("a check value that is not its program's", true, false),
    ];
    for (case, &(name, wrong, needs_dispute)) in cases.iter().enumerate() {
        let mut adv = adversary(&[3, 4], |ctx, me, mut out| {
            if !ctx.plan.committees[0].members.contains(&3) {
                return out;
            }
            let spoil_check = |out: &mut Outgoing| {
                if let Some(PostBody::Check { values, .. }) = out.post.as_mut() {
                    values[0].0[0] = values[0].0[0] + F(1);
                }
            };
            if me == 4 {
                if needs_dispute && ctx.round == Round::Check {
                    spoil_check(&mut out);
                }
                return out;
            }
            let withhold_deal_to_0 = |out: &mut Outgoing| {
                let at = out.p2p.iter().position(|(to, _)| *to == 0).unwrap();
                let m = out.p2p.remove(at);
                out.withheld.push(m);
            };
            match (case, ctx.round) {
                (0, Round::Commit) | (1, Round::Reveal) | (3, Round::Dispute) | (4, Round::Check) => out.post = None,
                (2 | 8, Round::Deal) => withhold_deal_to_0(&mut out),
                (2, Round::Answer(0)) => out.relays.clear(),
                (5, round) if round != Round::Deal => out = Outgoing::default(),
                (6, Round::Reveal) => out.post = Some(PostBody::Reveal([7; 32])),
                (7, Round::Commit) => out.post = Some(PostBody::Fields(vec![F(1)])),
                (8, Round::Answer(0)) => out.relays[0].body[0] = out.relays[0].body[0] + F(1),
                (9, Round::Dispute) => out.post = Some(PostBody::Fields(Vec::new())),
                (10, Round::Check) => spoil_check(&mut out),
                _ => {}
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        let r = &out.report;
        assert_blame_sound(r, &corrupt);
        assert_eq!(r.attempts.len(), 2, "{name}: one session is lost");
        let helper: BTreeSet<Pid> = if needs_dispute { BTreeSet::from([4]) } else { BTreeSet::new() };
        let mut gone = helper.clone();
        gone.insert(3);
        assert_eq!(r.excluded, gone, "{name}: whoever ends a session is not in the next one");
        let (mut slashed, mut absent) = (helper.clone(), BTreeSet::new());
        if wrong { slashed.insert(3) } else { absent.insert(3) };
        assert_eq!((&r.slashed, &r.absent), (&slashed, &absent), "{name}");
        assert_eq!((&r.attempts[0].dispute.blamed, &r.attempts[0].dispute.silent), (&slashed, &absent), "{name}");
        assert!(out.keys[0].shares.iter().all(|s| !gone.contains(&s.index())), "{name}: excluded validators hold no share");
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    }
    // Taking turns: in each session the corrupt member with the lowest index withholds its coin.
    let mut adv = adversary(&[3, 4], |ctx, me, mut out| {
        if ctx.round == Round::Reveal && ctx.plan.committees[0].members.iter().find(|m| corrupt.contains(m)) == Some(&me) {
            out.post = None;
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    let r = &out.report;
    assert_blame_sound(r, &corrupt);
    assert_eq!(r.attempts.len(), p.f() + 1, "f sessions are ended, and the next one completes");
    assert!(r.attempts[..p.f()].iter().all(|a| a.reason == Some(AbortReason::Coin) && a.dispute.silent.len() == 1 && a.dispute.blamed.is_empty()));
    assert_eq!((&r.excluded, &r.absent, r.slashed.len()), (&corrupt, &corrupt, 0));
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

/// Pairwise masks under attack. (a) A corrupt basis member shifts one square message (the same as
/// using a wrong mask): the collector's sum is wrong, the square check fails and the replay blames
/// exactly that member. (b) A corrupt member sends a pair seed that is not the one its program
/// derives: the masks of that pair no longer cancel, the check fails, and the replay blames the
/// sender of the seed, not the honest member who used what it received.
#[test]
fn pairwise_mask_deviations_are_blamed_on_the_deviator() {
    use crate::protocol::PAIR_SEED;
    let p = Params::new(7).unwrap();
    for variant in 0..2 {
        let corrupt = BTreeSet::from([3usize]);
        let mut attacked = false;
        let mut adv = adversary(&[3], |ctx, _me, mut out| {
            if attacked {
                return out;
            }
            if variant == 0 && ctx.round == Round::Square {
                let (_, body) = out.p2p.iter_mut().find(|(to, _)| *to == 0).unwrap();
                body[5] = body[5] + F(1);
                attacked = true;
            }
            if variant == 1 && ctx.round == Round::Deal {
                // A pair whose seed 3 chooses.
                let to = (0..7).find(|&q| q != 3 && crate::protocol::Plan::pair_seed_sender(3, q) == 3).unwrap();
                let (_, body) = out.p2p.iter_mut().find(|(t, _)| *t == to).unwrap();
                let len = body.len();
                body[len - PAIR_SEED] = body[len - PAIR_SEED] + F(1);
                attacked = true;
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        assert!(attacked);
        assert_blame_sound(&out.report, &corrupt);
        assert_eq!(out.report.attempts.len(), 2, "variant {variant}");
        assert!(matches!(out.report.attempts[0].reason, Some(AbortReason::Check(_))));
        assert_eq!(out.report.attempts[0].dispute.blamed, corrupt, "variant {variant}");
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    }
}

/// Relay posts under attack (found by modelling `resolve_dispute` in Isabelle: lemma
/// `unverified_relay_blames_honest`). In attempt 1 corrupt 3 withholds its deal to honest 0, 0
/// complains and 3 answers on the chain, which makes them a pair; corrupt 4 then withholds its
/// coin, so there is an attempt 2, which carries the pair's link on the chain. There, 3 posts its deal to 0 as a relay
/// that every reader must ignore, in one of three ways, and forces a dispute:
/// 0. its Merkle path does not open under the root 3 signed;
/// 1. the relay is valid but posted one round late, after 0 has processed its deals;
/// 2. the relay is a message of the previous session, valid there.
/// The recipient and the dispute resolver must read the same inbox. If they do not, the honest
/// recipient's posts differ from its replay and it is blamed.
#[test]
fn regression_unreadable_relay_never_blames_honest_recipient() {
    use crate::protocol::{Msg, commit_round};
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize, 4]);
    for variant in 0..3 {
        let mut previous: Option<Msg> = None;
        let mut adv = adversary(&[3, 4], |ctx, me, mut out| {
            if me == 4 {
                if ctx.round == Round::Reveal {
                    out.post = None;
                }
                return out;
            }
            let relayed = ctx.plan.relayed(0, me);
            let my_deal_to_0 = || ctx.sent[&me].iter().find(|m| m.round == Round::Deal && m.to == 0).cloned().unwrap();
            match ctx.round {
                Round::Deal => {
                    // Commit to the deal for 0, but do not deliver it (or relay it).
                    let i = out.p2p.iter().position(|(to, _)| *to == 0).unwrap();
                    let entry = out.p2p.remove(i);
                    out.withheld.push(entry);
                    if relayed && variant == 0 {
                        let entries: Vec<_> = out.p2p.iter().chain(&out.withheld).cloned().collect();
                        let (_, _, msgs) = commit_round(&ctx.plan.session, Round::Deal, me, &entries).unwrap();
                        let mut m = msgs.into_iter().find(|m| m.to == 0).unwrap();
                        m.path.siblings[0][0] ^= 1;
                        out.post = Some(PostBody::Relay(m));
                    }
                    if relayed && variant == 2 {
                        out.post = Some(PostBody::Relay(previous.clone().unwrap()));
                    }
                }
                Round::Square if !relayed => previous = Some(my_deal_to_0()),
                Round::Square if variant == 1 => out.post = Some(PostBody::Relay(my_deal_to_0())),
                // (Party 0 holds no deal of 3 and says so with its check values: a dispute follows.)
                _ => {}
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        let report = &out.report;
        assert_eq!(report.attempts[0].dispute.pairs, BTreeSet::from([(0, 3)]), "variant {variant}");
        assert_eq!((report.attempts[0].reason.clone(), report.attempts[0].dispute.silent.clone()), (Some(AbortReason::Coin), BTreeSet::from([4])), "variant {variant}");
        for (i, a) in report.attempts.iter().enumerate() {
            assert!(a.dispute.excluded().is_subset(&corrupt), "variant {variant}, attempt {i}: honest party excluded: {:?}", a.dispute);
        }
        assert_blame_sound(report, &corrupt);
        // A relay that does not open under its sender's root is a wrong post. A relay posted a
        // round late is a missing one: its sender is excluded as silent, and not slashed.
        let (blamed, silent) = if variant == 1 { (BTreeSet::new(), BTreeSet::from([3])) } else { (BTreeSet::from([3]), BTreeSet::new()) };
        assert_eq!((&report.attempts[1].dispute.blamed, &report.attempts[1].dispute.silent), (&blamed, &silent), "variant {variant}: the sender of the unreadable relay");
        assert_eq!((&report.slashed, &report.excluded), (&blamed, &corrupt), "variant {variant}");
        assert_eq!(report.attempts.len(), 3, "variant {variant}");
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    }
}

/// A message that arrives after its round. Corrupt 3 commits to its deal for honest 0 and
/// withholds it. 0 complains on the chain.
/// 0. 3 answers there, and one round later also delivers the message directly, with its valid
///    path. 0 and the replay read the answer and nothing else: one attempt, nobody blamed, and the
///    two are a pair from then on.
/// 1. 3 answers with a second version it also committed to, and delivers the first one late.
///    What 0 computed with is the answer; 3's own program sends the first version, so 3 is blamed.
/// 2. 3 does not answer and delivers the message late: 3 is blamed from the chain alone.
/// The honest recipient is never blamed. (It once was: it kept the late message and presented it.)
#[test]
fn regression_message_delivered_after_its_round_never_blames_the_recipient() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize]);
    for variant in 0..3 {
        let mut late = 0;
        let mut adv = adversary(&[3], |ctx, me, mut out| {
            if !ctx.plan.committees[0].members.contains(&0) || ctx.plan.relayed(0, me) {
                return out;
            }
            let committed = |ctx: &AdvCtx<'_>| -> Vec<crate::protocol::Msg> { ctx.sent[&me].iter().filter(|m| m.round == Round::Deal && m.to == 0).cloned().collect() };
            match ctx.round {
                Round::Deal => {
                    let i = out.p2p.iter().position(|(to, _)| *to == 0).unwrap();
                    let entry = out.p2p.remove(i);
                    let mut other = entry.1.clone();
                    other[0] = other[0] + F(1);
                    out.withheld.push(entry);
                    if variant == 1 {
                        out.withheld.push((0, other));
                    }
                }
                Round::Complain(0) => assert!(matches!(ctx.chain.get(Round::Complain(0), 0), Some(PostBody::Complain(list)) if list == &vec![3]), "0 complains about 3"),
                Round::Answer(0) => {
                    assert_eq!(out.relays.len(), 1, "the honest program answers the complaint");
                    match variant {
                        1 => out.relays = vec![committed(ctx).into_iter().find(|m| m.body != out.relays[0].body).unwrap()],
                        2 => out.relays.clear(),
                        _ => {}
                    }
                    // The direct message, now that its round is over.
                    out.inject.push(committed(ctx).remove(0));
                    late += 1;
                }
                _ => {}
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        assert_eq!(late, 1);
        assert_blame_sound(&out.report, &corrupt);
        let first = &out.report.attempts[0];
        match variant {
            0 => {
                assert_eq!(out.report.attempts.len(), 1);
                assert_eq!(out.report.pairs, BTreeSet::from([(0, 3)]));
                assert!(out.report.slashed.is_empty() && out.report.excluded.is_empty());
                assert!(out.report.traffic.by_round[&Round::Answer(0)].posts > 0);
            }
            1 => assert_eq!((matches!(first.reason, Some(AbortReason::Check(_))), first.dispute.blamed.clone()), (true, corrupt.clone())),
            _ => assert_eq!((first.reason.clone(), first.dispute.silent.clone(), out.report.slashed.len()), (Some(AbortReason::Unanswered), corrupt.clone(), 0)),
        }
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    }
}

/// A RATIFY of the harness that releases `share` of `slot` at `height` on the chain `digest`,
/// signed by member `seat`.
pub(crate) fn release_ratify(h: &Harness, seat: usize, height: u64, digest: [u8; 32], slot: Slot, share: &Share) -> pqtr_bft::msg::Ratify {
    pqtr_bft::msg::Ratify {
        instance: instance(h.chain_id),
        epoch: 0,
        height,
        closing: [0; 32],
        digest,
        seat: seat as u32,
        ext: pqtr_bft::msg::Extension { root: None, data: encode_release(slot, share) },
        sig: Default::default(),
    }
    .signed_by(&h.sim.members.secret[seat])
}

/// A release its validator did not sign is worth nothing: altered after signing, relabelled as
/// another validator's, of another slot, or in the RATIFY of another height. (Forged votes in a
/// commit and as evidence are `pqtr_bft`'s: `Subject::quorum` passes them over and
/// `Evidence::DoubleVote` does not convict on them.)
#[test]
fn a_release_its_validator_did_not_sign_is_worth_nothing() {
    let p = Params::new(7).unwrap();
    let mut h = Harness::new(11, 1, p, BeaconValue([5; 32]), &[1], 2, &mut Honest).unwrap();
    let fin = h.finalize_outcome(1, 0, &[]).unwrap();
    let slot = fin.winning_slot;
    let cfg = h.sim.cfg.clone();
    let of = |seat: usize| {
        h.sim.log.iter().find_map(|(m, x)| match x {
            pqtr_bft::msg::Msg::Ratify(r) if *m == seat && r.height == 1 => Some(r.clone()),
            _ => None,
        })
    };
    let r = of(0).unwrap();
    assert!(released_share(p, &cfg, &r, slot).is_ok());
    let mut tampered = r.clone();
    let last = tampered.ext.data.len() - 1;
    tampered.ext.data[last] ^= 1;
    assert_eq!(released_share(p, &cfg, &tampered, slot).err(), Some(VoteVerifyError::BadSignature));
    let mut relabelled = of(1).unwrap();
    relabelled.seat = 0;
    assert_eq!(released_share(p, &cfg, &relabelled, slot).err(), Some(VoteVerifyError::BadSignature));
    assert_eq!(released_share(p, &cfg, &r, Slot { outcome: 1, ..slot }).err(), Some(VoteVerifyError::WrongSlot));
    let share = h.pool.validator_share(slot, 2).unwrap();
    let premature = release_ratify(&h, 2, 0, [0; 32], slot, &share);
    assert_eq!(released_share(p, &cfg, &premature, slot).err(), Some(VoteVerifyError::WrongHeight));
    let mut empty = r.clone();
    empty.ext.data.clear();
    assert_eq!(released_share(p, &cfg, &empty, slot).err(), Some(VoteVerifyError::NotARelease));
}

/// Messages a party could not have acted on are ignored in a dispute. Corrupt 3 forces a first
/// dispute and is excluded; corrupt 4 forces a second one and presents, ahead of the real deal it
/// got from honest 0, either
/// 0. a copy with a changed body and the old Merkle path,
/// 1. the deal 0 sent it in the previous session, valid there,
/// 2. a message in 0's name with a correct path in a tree of the forger's own making, or
/// 3. the deal 0 sent to corrupt 3 in this session, re-addressed to 4.
/// If the resolver took either as what 0 sent, 0's replay would contradict it and 0 would be blamed.
#[test]
fn regression_forged_or_foreign_messages_in_a_dispute_are_ignored() {
    use crate::protocol::{Msg, commit_round};
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize, 4]);
    for variant in 0..4 {
        let mut previous: Option<Msg> = None;
        let mut adv = adversary(&[3, 4], |ctx, me, mut out| {
            let first_session = ctx.plan.committees[0].members.contains(&3);
            let deal_from_0 = || ctx.inboxes[&4].iter().find(|m| m.from == 0 && m.round == Round::Deal).cloned().unwrap();
            match ctx.round {
                Round::Check if (me == 3) == first_session => {
                    if let Some(PostBody::Check { complaint, .. }) = out.post.as_mut() {
                        *complaint = true;
                    }
                    if first_session {
                        previous = Some(deal_from_0());
                    }
                }
                // Variant 3 needs 3's inbox, so it is planted in the first dispute; the others in the second.
                Round::Dispute if me == 4 && first_session == (variant == 3) => {
                    let Some(PostBody::Dispute(d)) = out.post.as_mut() else { panic!() };
                    let mut changed = deal_from_0();
                    changed.body[0] = changed.body[0] + F(1);
                    let planted = match variant {
                        0 => changed,
                        1 => previous.clone().unwrap(),
                        2 => commit_round(&ctx.plan.session, Round::Deal, 0, &[(4, changed.body)]).unwrap().2.remove(0),
                        _ => {
                            let to_3 = ctx.inboxes[&3].iter().find(|m| m.from == 0 && m.round == Round::Deal).unwrap();
                            assert_ne!(to_3.body, deal_from_0().body);
                            Msg { to: 4, ..to_3.clone() }
                        }
                    };
                    d.inbox.insert(0, planted);
                }
                _ => {}
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        let report = &out.report;
        for (i, a) in report.attempts.iter().enumerate() {
            assert!(a.dispute.blamed.is_subset(&corrupt), "variant {variant}, attempt {i}: honest party blamed: {:?}", a.dispute.blamed);
        }
        assert_blame_sound(report, &corrupt);
        assert_eq!(report.attempts.len(), 3, "variant {variant}");
        assert_eq!(report.attempts[0].dispute.blamed, BTreeSet::from([3]), "variant {variant}");
        assert_eq!(report.attempts[1].dispute.blamed, BTreeSet::from([4]), "variant {variant}");
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    }
}

/// The release guard (audit P2-3). With more than `f` corrupt validators, or a validator restored
/// from an older disk, two decisions for one height can exist. A validator whose guard has a
/// release recorded for a height releases no other outcome there, also after a restart; the same
/// release again is fine; so is another height. A crash in the middle of a write leaves a short
/// tail whose release never happened; a damaged record of full length, the last one included,
/// stops the validator. On the chain: a validator whose guard holds another outcome for a height
/// puts no share into its RATIFY of that height.
#[test]
fn release_guard_releases_one_outcome_per_round_across_restarts() {
    use crate::guard::{GuardError, ReleaseGuard};
    use std::io::Write;
    let slot = |round: u64, outcome: u32| Slot { chain_id: 9, epoch: 2, round, outcome };
    let path = std::env::temp_dir().join(format!("pqtr-release-guard-{}", random32().iter().map(|b| format!("{b:02x}")).collect::<String>()));

    let mut guard = ReleaseGuard::open(&path).unwrap();
    guard.admit(slot(1, 0), &[1; 32]).unwrap();
    assert_eq!(guard.released(slot(1, 1)), Some((0, [1; 32])));
    assert!(matches!(guard.admit(slot(1, 1), &[2; 32]), Err(GuardError::Conflict { released_outcome: 0, .. })));
    assert!(matches!(guard.admit(slot(1, 0), &[2; 32]), Err(GuardError::Conflict { released_outcome: 0, .. })));
    drop(guard);

    // After a restart the validator has no memory but the log.
    let mut guard = ReleaseGuard::open(&path).unwrap();
    assert!(matches!(guard.admit(slot(1, 1), &[2; 32]), Err(GuardError::Conflict { released_outcome: 0, .. })));
    guard.admit(slot(1, 0), &[1; 32]).unwrap();
    guard.admit(slot(2, 1), &[3; 32]).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 2 * 96);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    drop(guard);

    // A short tail (a write cut off by a crash) is dropped, the round it was for is still free,
    // and the next record starts on a record boundary.
    let bytes = std::fs::read(&path).unwrap();
    std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(&[7u8; 95]).unwrap();
    let mut guard = ReleaseGuard::open(&path).unwrap();
    assert_eq!(guard.released(slot(2, 0)), Some((1, [3; 32])));
    assert_eq!(guard.released(slot(3, 0)), None);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 2 * 96);
    guard.admit(slot(3, 0), &[4; 32]).unwrap();
    drop(guard);
    let three = std::fs::read(&path).unwrap();
    assert_eq!(three.len(), 3 * 96);
    assert_eq!(ReleaseGuard::open(&path).unwrap().released(slot(3, 1)), Some((0, [4; 32])));
    // A last record of full length that fails its checksum is not a torn write: it may have been
    // synced and released under. Dropping it would free round 3 for another outcome.
    let mut damaged_last = three.clone();
    damaged_last[2 * 96 + 40] ^= 1;
    std::fs::write(&path, &damaged_last).unwrap();
    assert!(matches!(ReleaseGuard::open(&path), Err(GuardError::Damaged { record: 2 })));
    assert_eq!(std::fs::read(&path).unwrap(), damaged_last, "a damaged log is left as it is");
    let mut garbage_last = bytes.clone();
    garbage_last.extend_from_slice(&[0u8; 96]);
    std::fs::write(&path, &garbage_last).unwrap();
    assert!(matches!(ReleaseGuard::open(&path), Err(GuardError::Damaged { record: 2 })));
    let mut damaged_first = bytes;
    damaged_first[40] ^= 1;
    std::fs::write(&path, &damaged_first).unwrap();
    assert!(matches!(ReleaseGuard::open(&path), Err(GuardError::Damaged { record: 0 })));
    let _ = std::fs::remove_file(&path);

    // On the chain. Validator 3's guard already holds outcome 1 of height 1 on another block.
    let p = Params::new(4).unwrap();
    let mut h = Harness::new(9, 2, p, BeaconValue([3; 32]), &[1, 2], 2, &mut Honest).unwrap();
    let path = std::env::temp_dir().join(format!("pqtr-release-guard-{}", random32().iter().map(|b| format!("{b:02x}")).collect::<String>()));
    let mut guard = ReleaseGuard::open(&path).unwrap();
    guard.admit(slot(1, 1), &[9; 32]).unwrap();
    h.sim.nodes[3].as_mut().unwrap().app.guard = Some(guard);
    let fin = h.finalize_outcome(1, 0, &[]).unwrap();
    let app = &h.sim.nodes[3].as_ref().unwrap().app;
    assert!(matches!(app.refused[..], [(s, GuardError::Conflict { released_outcome: 1, .. })] if s == slot(1, 0)));
    let carried: BTreeSet<usize> = h.sim.log.iter().filter_map(|(m, x)| match x {
        pqtr_bft::msg::Msg::Ratify(r) if r.height == 1 && !r.ext.data.is_empty() => Some(*m),
        _ => None,
    }).collect();
    assert_eq!(carried, BTreeSet::from([0, 1, 2]), "validator 3 released nothing");
    // Its guard now refuses height 1 for any outcome; three releases open the key at n = 4.
    let entry = h.pool.public_entry(fin.winning_slot).unwrap();
    assert!(validate_dk_against_ek(&entry.ek, &fin.dk).is_ok());
    let _ = std::fs::remove_file(&path);
}

/// A forger does everything the scheme lets it do with its own key, in the name of an honest party.
/// During the deal round, corrupt 3 builds a Merkle tree over a square message "from 0 to 5" for the
/// next round, signs that tree's root itself, posts it, and sends the message with its correct path
/// to honest 5, where it arrives before 0's real square message. 5 does not store it, let alone
/// read it (it opens under no root that 0 signed, and 0's slot stays free for 0's message):
/// the run completes in one attempt and nobody is blamed, slashed or paired.
#[test]
fn forged_message_is_unreadable_and_blames_nobody() {
    use crate::protocol::{BLIND, commit_round};
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize]);
    let mut forged = 0;
    let mut adv = adversary(&[3], |ctx, me, mut out| {
        if ctx.round == Round::Deal {
            let main = ctx.plan.types[0].rows - BLIND;
            let body = vec![F(1); (5..main).step_by(7).count()];
            let (root, count, msgs) = commit_round(&ctx.plan.session, Round::Square, 0, &[(5, body)]).unwrap();
            assert!(ctx.sign_root(Round::Square, 0, count, &root).is_none(), "nobody signs for an honest party");
            let sig = ctx.sign_root(Round::Square, me, count, &root).unwrap();
            out.post = Some(PostBody::Root { root, count, sig });
            out.inject.extend(msgs);
            forged += 1;
        }
        if ctx.round == Round::Square {
            // As this round starts, 5 holds the seven deals and no forgery.
            assert_eq!(ctx.footprints[&5].inbox, 7, "the forgery was stored");
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_eq!(forged, 1);
    assert_eq!(out.report.attempts.len(), 1, "{:?}", out.report.attempts[0].reason);
    assert!(out.report.slashed.is_empty() && out.report.excluded.is_empty() && out.report.pairs.is_empty());
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

/// A sender whose round root is not validly signed has sent nothing. Corrupt 3 delivers honest
/// messages with correct paths, but posts its deal root
/// 0. with a damaged signature,
/// 1. with its own signature for another round, or
/// 2. not at all.
/// Every recipient treats 3 as silent and complains on the chain. No answer can open under a root
/// that is not validly signed, so the complaints stay unanswered and exactly 3 is blamed.
#[test]
fn round_root_without_a_valid_signature_silences_its_sender() {
    use crate::protocol::commit_round;
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize]);
    for variant in 0..3 {
        let mut done = false;
        let mut adv = adversary(&[3], |ctx, me, mut out| {
            if ctx.round == Round::Deal && !done {
                done = true;
                let (root, count, _) = commit_round(&ctx.plan.session, Round::Deal, me, &out.p2p).unwrap();
                out.root = match variant {
                    0 => {
                        let mut sig = ctx.sign_root(Round::Deal, me, count, &root).unwrap();
                        sig[100] ^= 1;
                        RootPost::Raw(PostBody::Root { root, count, sig })
                    }
                    1 => RootPost::Raw(PostBody::Root { root, count, sig: ctx.sign_root(Round::Square, me, count, &root).unwrap() }),
                    _ => RootPost::Omit,
                };
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        assert_blame_sound(&out.report, &corrupt);
        assert_eq!(out.report.attempts.len(), 2, "variant {variant}");
        assert_eq!(out.report.attempts[0].reason, Some(AbortReason::Unanswered), "variant {variant}");
        // A root post without the sender's signature on it is a wrong post; no root post is a
        // missing one. Either way the sender has sent nothing readable and cannot answer.
        let d = &out.report.attempts[0].dispute;
        assert_eq!(if variant == 2 { (&d.silent, d.blamed.len()) } else { (&d.blamed, d.silent.len()) }, (&corrupt, 0), "variant {variant}");
        assert_eq!(out.report.excluded, corrupt, "variant {variant}");
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    }
}

/// Field elements outside `[0, q)` are not field elements. A corrupt basis member sends its square
/// shares, or a corrupt collector posts its squares, with `q` added to every value (the same
/// residues). Honest parties must ignore such input, never compute on it, and never post a
/// non-canonical value themselves; the deviator is blamed.
#[test]
fn regression_non_canonical_field_elements_are_rejected() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize]);
    for variant in 0..2 {
        let mut attacked = false;
        let mut honest_non_canonical = Vec::new();
        let mut adv = adversary(&[3], |ctx, _me, mut out| {
            if !attacked && variant == 0 && ctx.round == Round::Square {
                for (_, body) in out.p2p.iter_mut() {
                    body.iter_mut().for_each(|v| v.0 += Q);
                }
                attacked = true;
            }
            if !attacked && variant == 1 && ctx.round == Round::Announce {
                let Some(PostBody::Fields(ys)) = out.post.as_mut() else { panic!() };
                ys.iter_mut().for_each(|v| v.0 += Q);
                attacked = true;
            }
            if matches!(ctx.round, Round::Check | Round::Open | Round::Dispute) {
                for post in &ctx.chain.posts {
                    let bad = match &post.body {
                        PostBody::Fields(v) => v.iter().any(|x| x.0 >= Q),
                        PostBody::Check { values, .. } => values.iter().any(|e| e.0.iter().any(|x| x.0 >= Q)),
                        _ => false,
                    };
                    if bad && post.from != 3 {
                        honest_non_canonical.push((post.round, post.from));
                    }
                }
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        assert!(attacked);
        assert!(honest_non_canonical.is_empty(), "variant {variant}: honest posts with values >= q: {honest_non_canonical:?}");
        assert_blame_sound(&out.report, &corrupt);
        assert_eq!(out.report.attempts.len(), 2, "variant {variant}");
        assert_eq!(out.report.attempts[0].dispute.blamed, corrupt, "variant {variant}");
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    }
}

/// A corrupt recipient behaves as if an honest dealer's message never arrived (it reruns its own
/// program without that message in every later round and in its dispute reveal).
/// 0. It says nothing when the message is due. The session fails its checks, the dealer presents
///    the message, and the recipient, which neither complained nor presents it, is blamed. (This
///    used to be a disputed pair with nobody blamed and the session re-run for free.)
/// 1. It complains on the chain. The dealer posts the message there, which costs one chain post;
///    the session goes on and completes, and the two are a pair with nobody blamed.
#[test]
fn a_message_said_to_be_missing_is_answered_on_the_chain_or_its_recipient_is_excluded() {
    use crate::protocol::{Party, public_view};
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize]);
    for variant in 0..2 {
        let mut adv = adversary(&[3], |ctx, me, mut out| {
            if !ctx.plan.committees[0].members.contains(&me) {
                return out;
            }
            if variant == 1 {
                if ctx.round == Round::Complain(0) {
                    out.post = Some(PostBody::Complain(vec![0]));
                }
                return out;
            }
            let mut deals = ctx.inbox(me, Round::Deal);
            deals.remove(&0);
            let mut party = Party::new(ctx.plan, me, ctx.corrupt_seeds[&me]);
            party.receive_deals(&deals);
            match ctx.round {
                Round::Square => out.p2p = party.squares(),
                Round::Announce => out.post = party.announce(&ctx.inbox(me, Round::Square)),
                Round::Check => {
                    let _ = party.announce(&ctx.inbox(me, Round::Square));
                    out.post = Some(party.check(&public_view(ctx.plan, ctx.chain).unwrap()));
                }
                Round::Dispute => {
                    if let Some(PostBody::Dispute(d)) = out.post.as_mut() {
                        d.inbox.retain(|m| !(m.from == 0 && m.round == Round::Deal));
                    }
                }
                _ => {}
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        assert_blame_sound(&out.report, &corrupt);
        if variant == 0 {
            // It neither complained nor presents the message: an omission, which a party that the
            // complaint round reached late shows too. Excluded, and not slashed.
            assert_eq!(out.report.attempts.len(), 2);
            assert_eq!((&out.report.attempts[0].dispute.silent, out.report.attempts[0].dispute.blamed.len()), (&corrupt, 0));
            assert!(out.report.pairs.is_empty());
            assert_eq!((&out.report.excluded, &out.report.absent, out.report.slashed.len()), (&corrupt, &corrupt, 0));
        } else {
            assert_eq!(out.report.attempts.len(), 1);
            assert_eq!(out.report.pairs, BTreeSet::from([(0, 3)]));
            assert!(out.report.slashed.is_empty() && out.report.excluded.is_empty());
            let answer = out.report.traffic.by_round[&Round::Answer(0)];
            assert!(answer.posts > 0 && answer.messages == 0);
        }
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
    }
}

/// A corrupt sender commits to two versions of a message for one recipient under one signed root
/// and delivers both in the round. The recipient acts on the first and presents both in the
/// dispute: two readable messages for one slot, which their sender signed. (A second version
/// that arrives after the round is not stored, and one that is never delivered harms nobody.)
#[test]
fn equivocation_in_dispute_is_blamed() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([4usize, 5]);
    let mut adv = adversary(&[4, 5], |ctx, party, mut out| {
        match ctx.round {
            Round::Deal if party == 4 => {
                let mut alt = out.p2p.iter().find(|(to, _)| *to == 1).unwrap().1.clone();
                alt[0] = alt[0] + F(1);
                out.p2p.push((1, alt));
            }
            Round::Check if party == 5 => {
                if let Some(PostBody::Check { complaint, .. }) = out.post.as_mut() {
                    *complaint = true;
                }
            }
            Round::Square if party == 4 => assert_eq!(ctx.sent[&4].iter().filter(|m| m.round == Round::Deal && m.to == 1).count(), 2),
            // It also posts no dispute reveal. A party with a wrong post is listed for that, and
            // not as absent as well.
            Round::Dispute if party == 4 => out.post = None,
            _ => {}
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_blame_sound(&out.report, &corrupt);
    assert_eq!((&out.report.attempts[0].dispute.blamed, out.report.attempts[0].dispute.silent.len()), (&corrupt, 0));
    assert_eq!((&out.report.slashed, out.report.absent.len()), (&corrupt, 0));
}

#[test]
fn proactive_refresh_keeps_key_and_blames_bad_mask_dealer() {
    let p = Params::new(7).unwrap();
    let slot = Slot { chain_id: 2, epoch: 1, round: 1, outcome: 0 };
    let mut pool = KeyPool::generate(p, BeaconValue([4; 32]), &[slot], &mut Honest).unwrap();
    let entry = pool.public_entry(slot).unwrap();
    let before: Vec<Share> = (0..7).map(|v| pool.validator_share(slot, v).unwrap()).collect();
    let dk = p.release(&entry.ek, &before).unwrap();
    let corrupt = BTreeSet::from([1usize]);
    let mut adv = adversary(&[1], |ctx, _p, mut out| {
        if ctx.round == Round::Deal {
            for (_, body) in out.p2p.iter_mut() {
                body[0] = body[0] + F(5); // nonzero secret: not a zero mask
            }
        }
        out
    });
    let report = pool.proactive_refresh(&mut adv).unwrap();
    assert_blame_sound(&report, &corrupt);
    assert_eq!(report.attempts[0].dispute.blamed, corrupt);
    let after: Vec<Share> = (0..7).filter_map(|v| pool.validator_share(slot, v)).collect();
    assert_ne!(after[0].fields(), before[0].fields());
    assert_eq!(&p.release(&entry.ek, &after).unwrap()[..], &dk[..]);
}

// ============================================================================
// BFT layer
// ============================================================================

/// A pool on a chain of 16 validators (f = 5). Height 1 decides outcome 0 while five corrupt
/// validators release shifted shares: the key opens from the record, the five are named, and the
/// evidence against each verifies and needs 2f + 1 witnesses. The other outcome stays sealed, and
/// a late attempt to release it finds the height decided. Height 2 then forks among more than f
/// validators that sign RATIFYs on two chains: each equivocator is convicted by its two RATIFYs,
/// and each branch's releases open that branch's key.
#[test]
fn end_to_end_bft_rounds_sealed_sibling_evidence_and_fork() {
    let p = Params::new(16).unwrap(); // f = 5
    let boot = IteratedHashDelay::evaluate(42, 1, &[0x11; 32], 32).verify(42, 1, &[0x11; 32], 32).unwrap();
    let mut harness = Harness::new(42, 1, p, boot, &[1, 2], 2, &mut Honest).unwrap();
    let r1_0 = Slot { chain_id: 42, epoch: 1, round: 1, outcome: 0 };
    let r1_1 = Slot { chain_id: 42, epoch: 1, round: 1, outcome: 1 };
    let tx0 = harness.seal_to_slot(r1_0, random32(), b"round 1 outcome 0").unwrap();
    let tx1 = harness.seal_to_slot(r1_1, random32(), b"round 1 outcome 1").unwrap();
    let bad = [(11, F(101)), (12, F(202)), (13, F(303)), (14, F(404)), (15, F(505))];
    let fin = harness.finalize_outcome(1, 0, &bad).unwrap();
    assert_eq!(fin.bad_validators, vec![11, 12, 13, 14, 15]);
    assert_eq!(fin.fraud_proofs.len(), 5);
    let cfg = harness.sim.cfg.clone();
    for (proof, &v) in fin.fraud_proofs.iter().zip(&[11usize, 12, 13, 14, 15]) {
        assert_eq!(proof.verify(p, &harness.pool.root(), &cfg), Some(v));
        let mut short = proof.clone();
        short.witnesses.truncate(2 * p.f());
        assert_eq!(short.verify(p, &harness.pool.root(), &cfg), None);
    }
    assert_eq!(tx0.decapsulate_and_open(&fin.dk).unwrap(), b"round 1 outcome 0");
    let next = Slot { chain_id: 42, epoch: 2, round: 200, outcome: 0 };
    assert_ne!(derive_rho(fin.next_beacon, next), derive_rho(boot, next));
    assert!(harness.sim.honest().all(|(_, n)| !n.app.holds_share(&r1_1)));
    assert!(tx1.decapsulate_and_open(&fin.dk).is_err());
    assert_eq!(harness.finalize_outcome(1, 1, &[]).err(), Some(ReleaseError::Insufficient));

    // The fork of height 2, signed by hand: 5 honest validators on each branch and 6 that sign
    // both. Two chains of height 2 exist only with more than f faulty.
    let r2_a = Slot { chain_id: 42, epoch: 1, round: 2, outcome: 0 };
    let r2_b = Slot { chain_id: 42, epoch: 1, round: 2, outcome: 1 };
    let ta = harness.seal_to_slot(r2_a, random32(), b"fork A").unwrap();
    let tb = harness.seal_to_slot(r2_b, random32(), b"fork B").unwrap();
    let (da, db) = (sha3_256(&[b"A"]), sha3_256(&[b"B"]));
    let equivocators = [10usize, 11, 12, 13, 14, 15];
    let branch = |honest: std::ops::Range<usize>, slot: Slot, digest: [u8; 32]| -> Vec<pqtr_bft::msg::Ratify> {
        honest.chain(equivocators).map(|v| release_ratify(&harness, v, 2, digest, slot, &harness.pool.validator_share(slot, v).unwrap())).collect()
    };
    let (votes_a, votes_b) = (branch(0..5, r2_a, da), branch(5..10, r2_b, db));
    let roster = cfg.roster(2).unwrap();
    for (a, b) in votes_a[5..].iter().zip(&votes_b[5..]) {
        let pair = pqtr_bft::evidence::Evidence::DoubleRatify(Box::new((a.clone(), b.clone())));
        assert_eq!(pair.convicts(&cfg.instance, roster), vec![a.seat]);
    }
    // Honest validators of different branches convict nobody.
    let cross = pqtr_bft::evidence::Evidence::DoubleRatify(Box::new((votes_a[0].clone(), votes_b[0].clone())));
    assert!(cross.convicts(&cfg.instance, roster).is_empty());
    let open = |votes: &[pqtr_bft::msg::Ratify], slot: Slot| {
        let shares: Vec<Share> = votes.iter().map(|r| released_share(p, &cfg, r, slot).unwrap()).collect();
        p.release_attributed(&harness.pool.public_entry(slot).unwrap().ek, &shares).unwrap().dk
    };
    assert_eq!(ta.decapsulate_and_open(&open(&votes_a, r2_a)).unwrap(), b"fork A");
    assert_eq!(tb.decapsulate_and_open(&open(&votes_b, r2_b)).unwrap(), b"fork B");
}

/// A share that goes on record after the key has opened is judged too. Validator 15 is taken over
/// before height 1 and stays silent; the key opens from the other fifteen RATIFYs in block 2.
/// Then 15 signs a RATIFY of height 1 with its share shifted, and block 3 records it: every honest
/// node names 15 with evidence that verifies against the RATIFYs that opened the key. Its true
/// share, recorded late in the same way, names nobody.
#[test]
fn a_bad_share_recorded_after_the_key_opened_is_evidence() {
    let p = Params::new(16).unwrap(); // f = 5
    for (shift, named) in [(F(9), vec![15usize]), (F(0), vec![])] {
        let mut h = Harness::new(17, 1, p, BeaconValue([0x17; 32]), &[1, 2], 1, &mut Honest).unwrap();
        assert!(h.sim.corrupt(15).is_some());
        let fin = h.finalize_outcome(1, 0, &[]).unwrap();
        let slot = fin.winning_slot;
        assert!(h.sim.honest().all(|(_, n)| n.app.keys.contains_key(&slot) && n.app.evidence.is_empty()));
        let chain = h.sim.honest().next().unwrap().1.chain().clone();
        let mut share = h.pool.validator_share(slot, 15).unwrap();
        for x in share.data.iter_mut() {
            *x = *x + shift;
        }
        let r = pqtr_bft::msg::Ratify {
            instance: instance(17),
            epoch: 0,
            height: 1,
            closing: chain.digest(0).unwrap(),
            digest: chain.digest(1).unwrap(),
            seat: 15,
            ext: pqtr_bft::msg::Extension { root: None, data: encode_release(slot, &share) },
            sig: Default::default(),
        };
        let msg = h.sim.sign_ratify(15, r);
        h.sim.inject(15, msg);
        h.run_until(3);
        let cfg = h.sim.cfg.clone();
        for (_, node) in h.sim.honest() {
            let on_record = (2..=3).any(|k| node.chain().at(k).unwrap().block.record().ratifies.iter().any(|x| x.seat == 15));
            assert!(on_record, "the late RATIFY is on record");
            assert_eq!(node.app.bad.get(&slot).cloned().unwrap_or_default(), named);
            let convicted: Vec<usize> = node.app.evidence.iter().filter_map(|e| e.verify(p, &h.pool.root(), &cfg)).collect();
            assert_eq!(convicted, named);
        }
    }
}

/// Release follows the validator's own decision on the chain. Precommits of one validator for two
/// blocks in two rounds are no evidence (re-locking); in one round they are. A commit below the
/// quorum decides nothing and releases nothing. A share in a RATIFY of another height is no
/// release of the slot.
#[test]
fn certificate_gated_release_and_relock_not_slashed() {
    use pqtr_bft::machine::Kind;
    use pqtr_bft::msg::{Commit, Msg, Vote};
    let p = Params::new(16).unwrap();
    let mut h = Harness::new(99, 1, p, BeaconValue([0x77; 32]), &[1], 2, &mut Honest).unwrap();
    let slot_v = Slot { chain_id: 99, epoch: 1, round: 1, outcome: 0 };
    let slot_vp = Slot { chain_id: 99, epoch: 1, round: 1, outcome: 1 };
    let tx_vp = h.seal_to_slot(slot_vp, random32(), b"winning").unwrap();
    let cfg = h.sim.cfg.clone();
    let roster = cfg.roster(1).unwrap().clone();
    let precommit = |seat: usize, round: u32, block: [u8; 32]| {
        let v = Vote::new(Kind::Precommit, cfg.instance, 0, 1, round, Some(block), seat as u32, Default::default());
        v.signed_by(&h.sim.members.secret[seat])
    };
    let (bv, bvp) = (sha3_256(&[b"v"]), sha3_256(&[b"vp"]));
    for i in 0..5 {
        let relock = pqtr_bft::evidence::Evidence::DoubleVote(Box::new((precommit(i, 0, bv), precommit(i, 1, bvp))));
        assert!(relock.convicts(&cfg.instance, &roster).is_empty());
    }
    let same_round = pqtr_bft::evidence::Evidence::DoubleVote(Box::new((precommit(11, 0, bv), precommit(11, 0, bvp))));
    assert_eq!(same_round.convicts(&cfg.instance, &roster), vec![11]);
    // Ten precommits of a block at n = 16 (quorum 11): no node decides on them.
    let block = {
        let node = h.sim.honest().next().unwrap().1;
        let header = pqtr_bft::msg::Header { instance: cfg.instance, epoch: 0, height: 1, parent: node.chain().head(), maker: 1, round: 0 };
        std::sync::Arc::new(pqtr_bft::msg::Block::new(header, vec![crate::bft::outcome_item(0)], Default::default(), None).unwrap())
    };
    let few: Vec<Vote> = (0..10).map(|i| precommit(i, 0, pqtr_bft::machine::Value::id(&*block))).collect();
    assert!(!Commit { round: 0, votes: few.clone() }.decides(&block, &roster));
    let i = h.sim.log.len();
    h.sim.log.push((0, Msg::Commit { block: block.clone(), commit: Commit { round: 0, votes: few } }));
    for m in 1..16 {
        assert_eq!(h.sim.deliver(i, m), Some(Err(pqtr_bft::node::Reject::Commit)));
    }
    assert!(h.sim.honest().all(|(_, n)| n.chain().height() == 0));
    let share = h.pool.validator_share(slot_v, 0).unwrap();
    let premature = release_ratify(&h, 0, 2, [0; 32], slot_v, &share);
    assert_eq!(released_share(p, &cfg, &premature, slot_v).err(), Some(VoteVerifyError::WrongHeight));
    let fin = h.finalize_outcome(1, 1, &[]).unwrap();
    assert_eq!(tx_vp.decapsulate_and_open(&fin.dk).unwrap(), b"winning");
    assert!(h.sim.honest().all(|(_, n)| !n.app.holds_share(&slot_v)));
}

/// Challenges are unknown until every participant has revealed: before the reveal round the view
/// does not exist, and changing any single reveal (with a matching commitment) changes every challenge.
#[test]
fn challenges_depend_on_every_reveal() {
    use crate::protocol::{Chain, Kind, Plan, Post, coin_commitment, public_view};
    let committee = crate::protocol::Committee { members: (0..4).collect(), degree: 1, corrupt_bound: 1 };
    let types = vec![crate::protocol::TypeSpec { dealers: 0, targets: vec![crate::protocol::Target { committee: 0, degree: 1, zero: true, slots: 1 }], rows: 40 }];
    let points = (0..4).map(|p| (p, F((p + 1) as u16))).collect();
    let plan = Plan::new([7; 32], Kind::Refresh, vec![committee], types, BTreeSet::new(), points);
    let coins: Vec<[u8; 32]> = (0..4).map(|_| random32()).collect();
    let chain_with = |coins: &[[u8; 32]], reveal: bool| {
        let mut c = Chain::default();
        for (p, coin) in coins.iter().enumerate() {
            c.push(Post { round: Round::Commit, from: p, body: PostBody::Commit(coin_commitment(&plan.session, p, coin)) });
        }
        if reveal {
            for (p, coin) in coins.iter().enumerate() {
                c.push(Post { round: Round::Reveal, from: p, body: PostBody::Reveal(*coin) });
            }
        }
        c
    };
    assert!(public_view(&plan, &chain_with(&coins, false)).is_none());
    let base = public_view(&plan, &chain_with(&coins, true)).unwrap();
    for p in 0..4 {
        let mut other = coins.clone();
        other[p][0] ^= 1;
        let v = public_view(&plan, &chain_with(&other, true)).unwrap();
        assert!(v.gammas[0].iter().zip(&base.gammas[0]).all(|(a, b)| a != b));
    }
}

/// Privacy of check openings (old P1-3 leak): in resharing, `W = X + M` is public. If the opened
/// check `C = sum gamma_r M_r + B` were unblinded (`B = 0`), `sum gamma_r W_r - C(0)` would equal
/// `sum gamma_r X_r`, a linear leak of the keys. With the blind it does not.
#[test]
fn reshare_check_opening_is_blinded() {
    use crate::protocol::public_view;
    let p1 = Params::new(7).unwrap();
    let slot = Slot { chain_id: 3, epoch: 1, round: 1, outcome: 0 };
    let pool = KeyPool::generate(p1, BeaconValue([5; 32]), &[slot], &mut Honest).unwrap();
    let entry = pool.public_entry(slot).unwrap();
    let shares: Vec<Share> = (0..7).map(|v| pool.validator_share(slot, v).unwrap()).collect();
    let dk = p1.release(&entry.ek, &shares).unwrap();
    let mut x = vec![F(0); 768];
    assert!(ring::decode_canonical(&dk[..1152], &mut x));
    let mut observed = None;
    let mut adv = adversary(&[0], |ctx, _p, out| {
        if ctx.round == Round::Open {
            let view = public_view(ctx.plan, ctx.chain).unwrap();
            let old = &ctx.plan.committees[0];
            let pts: Vec<F> = old.members.iter().map(|m| ctx.plan.points[m]).collect();
            let honest: Vec<usize> = (0..old.members.len()).filter(|&i| old.members[i] != 0).collect();
            let basis: Vec<F> = honest[..old.degree + 1].iter().map(|&i| pts[i]).collect();
            let lam = interpolate(&basis, &[F(0)]);
            let mut c0 = Ext::ZERO;
            let mut sum_w = Ext::ZERO;
            for (j, &i) in honest[..old.degree + 1].iter().enumerate() {
                let m = old.members[i];
                let Some(PostBody::Check { values, .. }) = ctx.chain.get(Round::Check, m) else { panic!() };
                c0 = c0 + values[0].scale(lam[j]);
                let Some(PostBody::Fields(w)) = ctx.chain.get(Round::Open, m) else { panic!() };
                for (g, &wr) in view.gammas[0].iter().zip(w) {
                    sum_w = sum_w + g.scale(wr * lam[j]);
                }
            }
            let sum_x = view.gammas[0].iter().zip(&x).fold(Ext::ZERO, |a, (g, &v)| a + g.scale(v));
            observed = Some((sum_w - c0, sum_x));
        }
        out
    });
    let _ = pool.reshare_to(Params::new(7).unwrap(), &mut adv).unwrap();
    let (leak, secret) = observed.expect("adversary saw the opening");
    assert_ne!(leak, secret, "check opening must be blinded");
}
