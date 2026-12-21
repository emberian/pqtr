//! Tests for the message-passing protocol. Adversaries are closures over corrupt parties' traffic
//! (`FnAdversary`), not a menu; every test that injects deviations asserts that blame, exclusion and
//! slashing never name an honest party.
use super::*;
use crate::{
    beacon::derive_rho,
    bft::{BftHarness, CommitCertificate, CommitEquivocationEvidence, CommitVote, InvalidShareEvidence, SignedReleaseVote, VoteVerifyError},
    ext::{EXT_DEG, Ext},
    field::{F, Q},
    pool::KeyPool,
    protocol::{AdvCtx, FnAdversary, Honest, Outgoing, PostBody, Round},
    release::{derive_z, validate_dk_against_ek},
    sharing::{dot, interpolate},
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Slot, sha3_256};
use std::collections::BTreeSet;

fn random32() -> [u8; 32] {
    let mut v = [0u8; 32];
    getrandom::fill(&mut v).unwrap();
    v
}

/// Small deterministic RNG for adversaries.
struct Rng(u64);
impl Rng {
    fn new() -> Self {
        let b = random32();
        Self(u64::from_le_bytes(b[..8].try_into().unwrap()) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.next() % den < num
    }
    fn nonzero(&mut self) -> F {
        F(1 + (self.next() % (Q as u64 - 1)) as u16)
    }
}

fn adversary<G: FnMut(&AdvCtx<'_>, Pid, Outgoing) -> Outgoing>(corrupt: &[Pid], act: G) -> FnAdversary<G> {
    FnAdversary { corrupt: corrupt.iter().copied().collect(), act }
}

/// The key is a valid stock ML-KEM-768 key pair: release from honest shares only and from all
/// shares agree, `KeyValid` holds, and libcrux encapsulates and decapsulates.
fn assert_key_ok(p: Params, ek: &[u8; 1184], shares: &[Share], corrupt: &BTreeSet<Pid>) -> Zeroizing<[u8; 2400]> {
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

fn assert_blame_sound(report: &RunReport, corrupt: &BTreeSet<Pid>) {
    assert!(report.slashed.is_subset(corrupt), "slashed {:?} not within corrupt {:?}", report.slashed, corrupt);
    assert!(report.excluded.is_subset(corrupt), "excluded {:?} not within corrupt {:?}", report.excluded, corrupt);
    for &(a, b) in &report.pairs {
        assert!(corrupt.contains(&a) || corrupt.contains(&b), "pair ({a},{b}) has no corrupt member");
    }
    for a in &report.attempts {
        match &a.reason {
            Some(AbortReason::Coin) => assert!(!a.dispute.blamed.is_empty(), "coin abort names nobody"),
            Some(AbortReason::Check(_)) => {
                assert!(!a.dispute.blamed.is_empty() || !a.dispute.pairs.is_empty(), "check abort names nobody")
            }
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

#[test]
fn honest_keygen_interop_libcrux_and_derived_z() {
    let p = Params::new(7).unwrap();
    let rhos = [random32(), random32()];
    let out = p.generate_keys(&rhos, &mut Honest).unwrap();
    assert_eq!(out.report.attempts.len(), 1);
    assert!(out.report.slashed.is_empty());
    for (key, rho) in out.keys.iter().zip(&rhos) {
        assert_eq!(&key.ek[1152..], rho);
        assert_eq!(key.shares.len(), 7);
        assert!(key.shares.iter().all(|s| s.fields().len() == 768), "z is not shared");
        let dk = assert_key_ok(p, &key.ek, &key.shares, &BTreeSet::new());
        assert_eq!(dk[2368..], derive_z(&key.ek, &dk[..1152]));
        // Any f + 1 shares reconstruct; f shares do not suffice.
        assert!(p.release(&key.ek, &key.shares[2..5]).is_ok());
        assert_eq!(p.release(&key.ek, &key.shares[..2]).err(), Some(ReleaseError::Insufficient));
    }
}

/// CBD₂ coefficients of `s` and `e` across generated keys match {1, 4, 6, 4, 1}/16.
#[test]
fn cbd2_distribution_chi_square() {
    let p = Params::new(4).unwrap();
    let rhos: Vec<[u8; 32]> = (0..6).map(|_| random32()).collect();
    let out = p.generate_keys(&rhos, &mut Honest).unwrap();
    let mut hist = [0usize; 5];
    for key in &out.keys {
        let dk = p.release(&key.ek, &key.shares).unwrap();
        let mut s = vec![F(0); 768];
        assert!(ring::decode_canonical(&dk[..1152], &mut s));
        let mut neg_e = vec![F(0); 768];
        for (v, x) in neg_e.iter_mut().zip(key.ek[..1152].chunks_exact(3).flat_map(ring::unpack)) {
            *v = F(0) - F(x);
        }
        ring::Matrix::expand(key.ek[1152..].try_into().unwrap()).add_product(&s, &mut neg_e);
        ring::inverse(&mut s);
        ring::inverse(&mut neg_e);
        for v in s.iter().chain(neg_e.iter().map(|x| x)) {
            let c = if v.0 > Q / 2 { v.0 as i32 - Q as i32 } else { v.0 as i32 };
            hist[(c + 2) as usize] += 1;
        }
    }
    let total: usize = hist.iter().sum();
    let expect = [1.0, 4.0, 6.0, 4.0, 1.0].map(|w| w / 16.0 * total as f64);
    let chi2: f64 = hist.iter().zip(expect).map(|(&o, e)| (o as f64 - e).powi(2) / e).sum();
    assert!(chi2 < 30.0, "chi2 {chi2} hist {hist:?}");
}

// ============================================================================
// Regressions for the L21 audit (old findings P0-1 .. P1-6)
// ============================================================================

/// P0-1 regression: a corrupt collector shifts 12 announced squares by a kernel vector of a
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
            && ys.len() >= 12
        {
            // The best the collector can do is predict the challenges from public data.
            let guess = Ext::sample_shake(b"pqtr/mpc/v1/unpacked-ek-chk", &[&ctx.plan.session], 12);
            for (y, d) in ys.iter_mut().zip(kernel12(&guess)) {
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

/// P0-1 regression (output phase): every corrupt party posts its `t̂` share shifted by a 12-coefficient
/// kernel vector. Decoding corrects it (no abort), the key is valid, and exactly the corrupt are slashed.
#[test]
fn regression_corrupt_t_hat_shares_are_corrected_not_aborted() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([0usize, 4]);
    let mut adv = adversary(&[0, 4], |ctx, _party, mut out| {
        if ctx.round == Round::Open
            && let Some(PostBody::Fields(t)) = out.post.as_mut()
        {
            let guess = Ext::sample_shake(b"guess", &[&ctx.plan.session], 12);
            for (v, d) in t.iter_mut().zip(kernel12(&guess)) {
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

/// Nonzero `delta in F^12` with `sum delta_c * v_c = 0` in GF(3329^11).
fn kernel12(v: &[Ext]) -> Vec<F> {
    let cols = 12;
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

/// P0-4 regression: with no padding slots, `2f` witnesses force the witness polynomial to be the
/// true one. The old construction (Q vanishing on the bound slots and `f` honest witnesses) has only
/// the zero solution, and arbitrary corrupt witness shares never yield evidence against an honest validator.
#[test]
fn regression_evidence_cannot_frame_honest_validator() {
    let p = Params::new(7).unwrap(); // f = 2, witnesses >= 4
    let (n, f) = (7usize, 2usize);
    assert_eq!(p.evidence_min_witnesses(), 2 * f);
    // Q of degree <= f with Q(0) = 0 and Q(alpha_h) = 0 at f honest witnesses: f + 1 conditions on
    // f + 1 coefficients, so Q = 0 (the interpolant through f + 1 zeros).
    let xs = [F(0), F(3), F(4)];
    let m = interpolate(&xs, &[F(1), F(2), F(6), F(7)]);
    assert!(m.chunks_exact(3).all(|c| dot(c, &[F(0); 3]) == F(0)));

    let mut h = BftHarness::new(5, 1, p, BeaconValue([1; 32]), &[1], 1, &mut Honest).unwrap();
    let slot = Slot { chain_id: 5, epoch: 1, round: 1, outcome: 0 };
    let (entry, path, count) = h.pool.inclusion_proof(slot).unwrap();
    let shares: Vec<Share> = (0..n).map(|v| h.pool.validator_share(slot, v).unwrap()).collect();
    let bh = [9u8; 32];
    let commits = (0..CommitCertificate::quorum_size(n)).map(|v| CommitVote::sign(&mut h.signers[v], 0, slot, bh).unwrap()).collect();
    let cert = CommitCertificate { consensus_round: 0, decided_slot: slot, finalized_block_hash: bh, commits };
    let mut rng = Rng::new();
    let corrupt = [0usize, 1];
    let honest_witnesses = [2usize, 3];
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
            votes.push(SignedReleaseVote::sign_after_decision(&mut h.signers[v], &h.roster, n, &cert, &Share::from_raw(v, data)).unwrap());
        }
        for accused in 4..n {
            let mut witnesses: Vec<SignedReleaseVote> = corrupt.iter().map(|&v| votes[v].clone()).collect();
            witnesses.extend(honest_witnesses.iter().map(|&v| votes[v].clone()));
            let ev = InvalidShareEvidence {
                pool_entry: entry.clone(),
                entry_path: path.clone(),
                pool_count: count,
                accused_vote: votes[accused].clone(),
                witness_votes: witnesses,
            };
            assert_eq!(ev.verify(p, &h.pool.root(), &h.roster), None, "honest {accused} framed");
        }
    }
}

/// P1-2 regression: `f` corrupt release votes shifted by any polynomial (including ones vanishing at
/// 0 and at `f` honest points) cannot change `dk` (z is derived) and are the only ones attributed.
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
        let mut adv = adversary(&corrupt_v, |ctx, party, mut out| {
            if !arng.chance(aggressiveness, 8) {
                return out;
            }
            match arng.below(7) {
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
                        let mut alt = body;
                        alt[0] = alt[0] + F(1);
                        out.p2p.push((to, alt));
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
                        } else if let Some(v) = values.first_mut() {
                            *v = *v + Ext::ONE;
                        }
                    }
                    Some(PostBody::Reveal(r)) => r[0] ^= 1,
                    Some(PostBody::Commit(c)) => c[0] ^= 1,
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
                                if !d.outbox.is_empty() {
                                    let i = arng.below(d.outbox.len());
                                    let m = d.outbox[i].clone();
                                    let mut body = m.body.clone();
                                    if !body.is_empty() {
                                        body[0] = body[0] + F(1);
                                    }
                                    if let Some(fake) = ctx.sign(m.round, party, m.to, body) {
                                        d.outbox[i] = fake;
                                    }
                                }
                            }
                            _ => d.outbox.clear(),
                        }
                    }
                }
                _ => {
                    out.p2p.clear();
                    out.post = None;
                }
            }
            out
        });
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
    assert_eq!(out.report.slashed, corrupt);
    for k in &out.keys {
        assert_key_ok(p, &k.ek, &k.shares, &corrupt);
    }
}

#[test]
fn coin_withholding_is_blamed_from_the_chain() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([6usize]);
    let mut adv = adversary(&[6], |ctx, _p, mut out| {
        if ctx.round == Round::Reveal {
            out.post = None;
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_blame_sound(&out.report, &corrupt);
    assert_eq!(out.report.attempts[0].reason, Some(AbortReason::Coin));
    assert!(out.report.excluded.contains(&6));
    assert!(out.keys[0].shares.iter().all(|s| s.index() != 6), "excluded validators hold no share");
}

/// A corrupt recipient consistently behaves as if an honest dealer's message never arrived (it
/// reruns its own program without that message in every later round and in its dispute reveal).
/// Nobody can tell which of the two lies: the link becomes a disputed pair, neither is slashed, and
/// the next attempt relays the pair's traffic over the chain and succeeds.
#[test]
fn hidden_message_creates_disputed_pair_not_blame() {
    use crate::protocol::{Party, inbox_map, public_view};
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize]);
    let mut adv = adversary(&[3], |ctx, me, mut out| {
        if ctx.plan.relayed(0, me) {
            return out; // after the dispute: behave honestly
        }
        let msgs: Vec<_> = ctx.inboxes.get(&me).cloned().unwrap_or_default();
        let mut deals = inbox_map(ctx.plan, ctx.chain, &msgs, me, Round::Deal);
        deals.remove(&0);
        let mut party = Party::new(ctx.plan, me, ctx.corrupt_seeds[&me]);
        party.receive_deals(&deals);
        match ctx.round {
            Round::Square => out.p2p = party.squares(),
            Round::Announce => out.post = party.announce(&inbox_map(ctx.plan, ctx.chain, &msgs, me, Round::Square)),
            Round::Check => {
                let _ = party.announce(&inbox_map(ctx.plan, ctx.chain, &msgs, me, Round::Square));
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
    assert_eq!(out.report.attempts.len(), 2);
    assert_eq!(out.report.attempts[0].dispute.blamed, BTreeSet::new());
    assert_eq!(out.report.attempts[0].dispute.pairs, BTreeSet::from([(0, 3)]));
    assert!(out.report.slashed.is_empty());
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

/// A corrupt sender presents, in the dispute, a different signed version of a message it sent.
#[test]
fn equivocation_in_dispute_is_blamed() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([4usize, 5]);
    let mut adv = adversary(&[4, 5], |ctx, party, mut out| {
        match ctx.round {
            Round::Check if party == 5 => {
                if let Some(PostBody::Check { complaint, .. }) = out.post.as_mut() {
                    *complaint = true;
                }
            }
            Round::Dispute if party == 4 => {
                if let Some(PostBody::Dispute(d)) = out.post.as_mut()
                    && let Some(m) = d.outbox.iter_mut().find(|m| m.to == 1)
                {
                    let mut body = m.body.clone();
                    body[0] = body[0] + F(1);
                    *m = ctx.sign(m.round, 4, m.to, body).unwrap();
                }
            }
            _ => {}
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_blame_sound(&out.report, &corrupt);
    assert!(out.report.attempts[0].dispute.blamed.contains(&4));
    assert!(out.report.attempts[0].dispute.blamed.contains(&5));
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

#[test]
fn end_to_end_bft_rounds_sealed_sibling_evidence_and_fork() {
    let p = Params::new(16).unwrap(); // f = 5
    let boot = IteratedHashDelay::evaluate(42, 1, &[0x11; 32], 32).verify(42, 1, &[0x11; 32], 32).unwrap();
    let mut harness = BftHarness::new(42, 1, p, boot, &[100, 101], 2, &mut Honest).unwrap();
    let r100_0 = Slot { chain_id: 42, epoch: 1, round: 100, outcome: 0 };
    let r100_1 = Slot { chain_id: 42, epoch: 1, round: 100, outcome: 1 };
    let tx0 = harness.seal_to_slot(r100_0, random32(), b"round 100 outcome 0").unwrap();
    let tx1 = harness.seal_to_slot(r100_1, random32(), b"round 100 outcome 1").unwrap();
    let all: Vec<usize> = (0..16).collect();
    let bad = [(11, F(101)), (12, F(202)), (13, F(303)), (14, F(404)), (15, F(505))];
    let fin = harness.finalize_outcome(100, 0, sha3_256(&[b"block-100"]), &all, &bad).unwrap();
    assert_eq!(fin.bad_validators, vec![11, 12, 13, 14, 15]);
    assert_eq!(fin.fraud_proofs.len(), 5);
    for (proof, &v) in fin.fraud_proofs.iter().zip(&[11usize, 12, 13, 14, 15]) {
        assert_eq!(proof.verify(p, &harness.pool.root(), &harness.roster), Some(v));
        let mut short = proof.clone();
        short.witness_votes.truncate(2 * p.f() - 1);
        assert_eq!(short.verify(p, &harness.pool.root(), &harness.roster), None);
    }
    assert_eq!(tx0.decapsulate_and_open(&fin.dk).unwrap(), b"round 100 outcome 0");
    let next = Slot { chain_id: 42, epoch: 2, round: 200, outcome: 0 };
    assert_ne!(derive_rho(fin.next_beacon, next), derive_rho(boot, next));
    assert!(harness.pool.is_erased_sibling(r100_1));
    assert!(tx1.decapsulate_and_open(&fin.dk).is_err());
    assert_eq!(harness.finalize_outcome(100, 1, sha3_256(&[b"late"]), &all, &[]).err(), Some(ReleaseError::Insufficient));

    let r101_a = Slot { chain_id: 42, epoch: 1, round: 101, outcome: 0 };
    let r101_b = Slot { chain_id: 42, epoch: 1, round: 101, outcome: 1 };
    let ta = harness.seal_to_slot(r101_a, random32(), b"fork A").unwrap();
    let tb = harness.seal_to_slot(r101_b, random32(), b"fork B").unwrap();
    let fork = harness
        .simulate_equivocating_fork(101, 0, sha3_256(&[b"A"]), &[0, 1, 2, 3, 4], 1, sha3_256(&[b"B"]), &[5, 6, 7, 8, 9], &[10, 11, 12, 13, 14, 15])
        .unwrap();
    assert_eq!(fork.attributed_equivocators, vec![10, 11, 12, 13, 14, 15]);
    for (proof, &v) in fork.equivocation_proofs.iter().zip(&[10usize, 11, 12, 13, 14, 15]) {
        assert_eq!(proof.verify(&harness.roster), Some(v));
    }
    assert_eq!(ta.decapsulate_and_open(&fork.dk_branch_a.unwrap()).unwrap(), b"fork A");
    assert_eq!(tb.decapsulate_and_open(&fork.dk_branch_b.unwrap()).unwrap(), b"fork B");
}

#[test]
fn certificate_gated_release_and_relock_not_slashed() {
    let p = Params::new(16).unwrap();
    let mut h = BftHarness::new(99, 1, p, BeaconValue([0x77; 32]), &[200], 2, &mut Honest).unwrap();
    let slot_v = Slot { chain_id: 99, epoch: 1, round: 200, outcome: 0 };
    let slot_vp = Slot { chain_id: 99, epoch: 1, round: 200, outcome: 1 };
    let block_v = sha3_256(&[b"v"]);
    let block_vp = sha3_256(&[b"vp"]);
    let tx_vp = h.seal_to_slot(slot_vp, random32(), b"winning").unwrap();
    for i in 0..5 {
        let a = CommitVote::sign(&mut h.signers[i], 0, slot_v, block_v).unwrap();
        let b = CommitVote::sign(&mut h.signers[i], 1, slot_vp, block_vp).unwrap();
        assert_eq!(CommitEquivocationEvidence { vote_a: a, vote_b: b }.verify(&h.roster), None);
    }
    let few: Vec<CommitVote> = (0..10).map(|i| CommitVote::sign(&mut h.signers[i], 2, slot_v, block_v).unwrap()).collect();
    let under = CommitCertificate { consensus_round: 2, decided_slot: slot_v, finalized_block_hash: block_v, commits: few };
    assert!(!under.verify(&h.roster, 16));
    let sh = h.pool.validator_share(slot_v, 0).unwrap();
    assert_eq!(SignedReleaseVote::sign_after_decision(&mut h.signers[0], &h.roster, 16, &under, &sh), None);
    let a = CommitVote::sign(&mut h.signers[11], 0, slot_v, block_v).unwrap();
    let b = CommitVote::sign(&mut h.signers[11], 0, slot_vp, block_vp).unwrap();
    assert_eq!(CommitEquivocationEvidence { vote_a: a, vote_b: b }.verify(&h.roster), Some(11));
    let commits: Vec<CommitVote> = (0..11).map(|i| CommitVote::sign(&mut h.signers[i], 3, slot_vp, block_vp).unwrap()).collect();
    let cert = CommitCertificate { consensus_round: 3, decided_slot: slot_vp, finalized_block_hash: block_vp, commits };
    assert!(cert.verify(&h.roster, 16));
    let sh = h.pool.validator_share(slot_vp, 0).unwrap();
    let mut vote = SignedReleaseVote::sign_after_decision(&mut h.signers[0], &h.roster, 16, &cert, &sh).unwrap();
    assert_eq!(vote.carrier_height, 201);
    vote.carrier_height = 200;
    assert_eq!(vote.parse_verified_share(p, &h.roster, slot_vp, &block_vp).err(), Some(VoteVerifyError::PrematureCarrierHeight));
    let fin = h.finalize_outcome(200, 1, block_vp, &(0..11).collect::<Vec<_>>(), &[]).unwrap();
    assert_eq!(tx_vp.decapsulate_and_open(&fin.dk).unwrap(), b"winning");
    assert!(h.pool.is_erased_sibling(slot_v));
}

/// Challenges are unknown until every participant has revealed: before the reveal round the view
/// does not exist, and changing any single reveal (with a matching commitment) changes every challenge.
#[test]
fn challenges_depend_on_every_reveal() {
    use crate::protocol::{Chain, Kind, Plan, Post, coin_commitment, public_view};
    let committee = crate::protocol::Committee { members: (0..4).collect(), degree: 1, corrupt_bound: 1 };
    let types = vec![crate::protocol::TypeSpec { dealers: 0, targets: vec![crate::protocol::Target { committee: 0, degree: 1, zero: true }], rows: 40 }];
    let points = (0..4).map(|p| (p, F((p + 1) as u16))).collect();
    let plan = Plan::new([7; 32], Kind::Refresh, vec![committee], types, BTreeSet::new(), points);
    let coins: Vec<[u8; 32]> = (0..4).map(|_| random32()).collect();
    let chain_with = |coins: &[[u8; 32]], reveal: bool| {
        let mut c = Chain::default();
        for (p, coin) in coins.iter().enumerate() {
            c.posts.push(Post { round: Round::Commit, from: p, body: PostBody::Commit(coin_commitment(&plan.session, p, coin)) });
        }
        if reveal {
            for (p, coin) in coins.iter().enumerate() {
                c.posts.push(Post { round: Round::Reveal, from: p, body: PostBody::Reveal(*coin) });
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
