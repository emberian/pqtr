//! Tests of the packed key generation (`crate::packed`). Adversaries are closures over the
//! corrupt parties' traffic, as in `tests.rs`; every test that makes them deviate asserts that
//! blame, exclusion and slashing never name an honest party and that the keys that come out are
//! valid ML-KEM-768 keys.
//!
//! The cases are those of the packing study's prototype (53 cases; its PF layout is not built, and
//! its cases for PF test the same checks through that layout). Where the prototype removes a
//! defence to show that an attack then works, the attack is here run against the real protocol,
//! with the adversary guessing what the defence hides; the mutation runs remove the defence in the
//! source and these tests then fail.
use super::tests::*;
use super::*;
use crate::{
    ext::{EXT_DEG, Ext},
    field::{F, Q},
    packed::{self, FMASK, FTILE, FTM, FX, FZ, Packed, PackedCheck, SEED_LEN},
    protocol::{AbortReason, AdvCtx, Chain, CheckFailure, Outgoing, Party, Post, PostBody, Round},
    sharing::{dot, interpolate},
};
use pqtr_core::sha3_256;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn pk(n: usize, ell: usize, ell_s: usize) -> Params {
    Params::with_widths(n, ell, ell_s).unwrap()
}

/// `n = 10`, `f = 3`, two keys per chunk, stored blocks of two coefficients, every share sent, and
/// fixed roles in a session of all ten: member `i` is a collector (rows `619 i ..`) and a king of
/// the storage step; members 0, 1, 2 are the kings of the three compression levels; member 3 opens.
pub(crate) fn fixed() -> Params {
    Params { rotation: Some(0), ..pk(10, 2, 2).with_seeded_dealing(false) }
}

/// Run a generation of `keys` keys against corrupt parties acting by `act`; blame must be sound and
/// every key valid.
pub(crate) fn run(p: Params, keys: usize, corrupt: &[Pid], act: impl FnMut(&AdvCtx<'_>, Pid, Outgoing) -> Outgoing) -> (KeyGenOutput, BTreeSet<Pid>) {
    let set: BTreeSet<Pid> = corrupt.iter().copied().collect();
    let mut adv = adversary(corrupt, act);
    let rhos: Vec<[u8; 32]> = (0..keys).map(|_| random32()).collect();
    let out = p.generate_keys(&rhos, &mut adv).unwrap();
    assert_blame_sound(&out.report, &set);
    for k in &out.keys {
        assert_key_ok(p, k, &set);
    }
    (out, set)
}

/// The first attempt aborted at `check` and the replay blamed exactly `blamed`.
pub(crate) fn assert_caught(out: &KeyGenOutput, check: PackedCheck, blamed: &[Pid]) {
    assert_eq!(out.report.attempts[0].reason, Some(AbortReason::Check(CheckFailure::Packed(check))));
    assert_eq!(out.report.attempts[0].dispute.blamed, blamed.iter().copied().collect());
    assert_eq!(out.report.attempts.len(), 2);
}

/// Is this the first attempt (all ten members, nothing relayed)?
pub(crate) fn first(ctx: &AdvCtx<'_>) -> bool {
    ctx.plan.committees[0].members.len() == 10 && ctx.plan.relay.is_empty()
}

/// What a public function of the session would give as coin `i`: the adversary's best guess.
pub(crate) fn guess(ctx: &AdvCtx<'_>, i: u8) -> pqtr_core::Hash {
    sha3_256(&[b"guess", &ctx.plan.session, &[i]])
}

/// Rerun a corrupt party's honest program up to and including `upto`.
pub(crate) fn rerun<'a>(ctx: &'a AdvCtx<'_>, me: Pid, upto: Round) -> Party<'a> {
    let mut party = Party::new(ctx.plan, me, ctx.corrupt_seeds[&me]);
    for round in ctx.plan.schedule() {
        party.step(round, &|r| ctx.inbox(me, r), ctx.chain);
        if round == upto {
            break;
        }
    }
    party
}

/// Slot `u` of a polynomial of degree `< ell` from its evaluations at the members (in order).
pub(crate) fn slot_of(pk: &Packed, evals: &[F], u: usize) -> F {
    dot(&interpolate(&pk.alpha[..pk.ell], &[pk.beta[u]]), &evals[..pk.ell])
}

/// In messages to all members (in member order), add `delta` to slot `u` of the polynomial whose
/// evaluations sit at position `pos` (it stays a polynomial of degree `< ell`).
pub(crate) fn add_to_slot(pk: &Packed, p2p: &mut [(Pid, Vec<F>)], pos: usize, u: usize, delta: F) {
    for (j, (_, body)) in p2p.iter_mut().enumerate() {
        body[pos] = body[pos] + delta * pk.e[j * pk.ell + u];
    }
}

/// A collector's main row (by position) whose two slots are live, and the slot values of its `U` and `C`.
pub(crate) fn live_row(pk: &Packed, p2p: &[(Pid, Vec<F>)], from: usize) -> (usize, Vec<F>, Vec<F>) {
    for mi in from.. {
        let evals = |pos: usize| -> Vec<F> { p2p.iter().map(|(_, b)| b[pos]).collect() };
        let (ue, ce) = (evals(2 * mi), evals(2 * mi + 1));
        let u: Vec<F> = (0..pk.ell).map(|s| slot_of(pk, &ue, s)).collect();
        let c: Vec<F> = (0..pk.ell).map(|s| slot_of(pk, &ce, s)).collect();
        if u.iter().all(|&v| v != F(0)) {
            return (mi, u, c);
        }
    }
    unreachable!()
}

// ============================================================================
// Honest runs, parameters
// ============================================================================

#[test]
fn packed_honest_keygen_gives_valid_keys() {
    for (n, ell, ell_s, keys) in [(10, 2, 1, 2), (10, 2, 2, 3), (16, 3, 2, 3)] {
        for seeded in [false, true] {
            let p = pk(n, ell, ell_s).with_seeded_dealing(seeded);
            let rhos: Vec<[u8; 32]> = (0..keys).map(|_| random32()).collect();
            let out = p.generate_keys(&rhos, &mut Honest).unwrap();
            assert_eq!(out.report.attempts.len(), 1, "n = {n}, ell = {ell}: {:?}", out.report.attempts[0].reason);
            assert!(out.report.slashed.is_empty());
            assert_eq!(out.keys.len(), keys);
            let mut zs = BTreeSet::new();
            for (key, rho) in out.keys.iter().zip(&rhos) {
                assert_eq!(&key.ek[1152..], rho);
                assert!(key.shares.iter().all(|s| s.fields().len() == 768 / ell_s + crate::release::Z_ELEMS));
                let dk = assert_key_ok(p, key, &BTreeSet::new());
                assert_z_is_from_shared_randomness(p, &key.ek, &key.shares, &dk);
                assert!(zs.insert(dk[2368..].to_vec()), "two keys of a session have the same z");
                // Any degree + 1 valid shares release; fewer do not.
                let k = p.threshold();
                assert_eq!(&p.release(&key.ek, &key.anchor, &key.shares[key.shares.len() - k..]).unwrap()[..], &dk[..]);
                assert_eq!(p.release(&key.ek, &key.anchor, &key.shares[..k - 1]).err(), Some(ReleaseError::Insufficient));
            }
        }
    }
}

/// Widths: the defaults of the design, and every way a width can be wrong. A width that does not
/// divide 768 would leave padding slots in the last stored block; there is no such configuration.
#[test]
fn widths_admit_no_padding_and_keep_every_posted_degree_at_most_2f() {
    let w = |n: usize| Params::packed(n).map(|p| (p.width(), p.stored_width()));
    assert_eq!([w(100), w(2000), w(31), w(16), w(10), w(7)], [Some((12, 8)), Some((192, 128)), Some((4, 2)), Some((2, 1)), Some((2, 1)), Some((1, 1))]);
    // 144 and 9 bytes of blocks, and 51 bytes for the 34 elements behind z.
    assert_eq!(Params::packed(100).unwrap().release_bytes(), 144 + 51);
    assert_eq!(Params::packed(2000).unwrap().release_bytes(), 9 + 51);
    assert_eq!(Params::new(100).unwrap().release_bytes(), 1152 + 51);
    for (n, ell, ell_s) in [(100, 12, 8), (100, 16, 8), (2000, 256, 128), (10, 2, 2)] {
        let p = pk(n, ell, ell_s);
        let f = p.f();
        assert!(f + 2 * ell - 2 <= 2 * f && 2 * (f + ell - 1) + 1 <= n && p.degree() <= 2 * f);
    }
    for (n, ell, ell_s, why) in [
        (100, 5, 5, "5 does not divide 768"),
        (100, 12, 5, "5 does not divide 768"),
        (100, 24, 8, "f + 2 ell - 2 > 2f"),
        (100, 8, 12, "stored blocks wider than generation"),
        (100, 16, 16, "f wrong votes not list-decodable: 67^2 <= 100 * 48"),
        (2000, 256, 256, "an odd number of blocks per vote, and not list-decodable"),
        (3200, 192, 128, "slot points would meet member points"),
    ] {
        assert!(Params::with_widths(n, ell, ell_s).is_none(), "{n}, {ell}, {ell_s}: {why}");
    }
}

/// Dead slots (a square that is 0) are refilled from spare rows, slot by slot, and a session has
/// them: at two keys per chunk the expected number is 3.7 per chunk.
#[test]
fn dead_slots_are_refilled_from_spare_rows() {
    let p = fixed();
    let mut refilled = 0;
    for _ in 0..3 {
        run(p, 2, &[9], |ctx, _me, out| {
            if ctx.round == Round::Check {
                let ann = ctx.plan.packed().announced(ctx.chain);
                assert!(!ann.missing && !ann.insufficient);
                let dead: usize = ann.dead.values().map(Vec::len).sum();
                assert_eq!(dead, ann.patches.values().map(Vec::len).sum::<usize>(), "every dead slot has its spare");
                refilled += dead;
            }
            out
        });
    }
    assert!(refilled > 0, "no dead slot in three sessions (probability 2^-16)");
}

/// A refilled slot carries the bit of its spare row, and every other position its own bit: for
/// every coefficient that has a dead slot among its four bit rows, the coefficient the parties'
/// shares of the NTT rows encode is recomputed from the slot values of the bit candidates, the
/// roots, and the spare row. (A dead slot left at 0 would still give a valid key, with a publicly
/// known bit.)
#[test]
fn a_dead_slot_takes_the_bit_of_its_spare_row() {
    let mut checked = 0;
    while checked < 8 {
        let plan = fixed().keygen_plan_packed(random32(), &[random32(), random32()], (0..10).collect(), 3, BTreeSet::new());
        let pk = plan.packed();
        let (parties, chain) = drive(&plan, Round::TSend);
        let st: Vec<&packed::PkState> = parties.iter().map(|p| p.pk.as_deref().unwrap()).collect();
        let ann = pk.announced(&chain);
        let at_slot = |degree: usize, share: &dyn Fn(usize) -> F, u: usize| -> F { dot(&interpolate(&pk.alpha[..degree + 1], &[pk.beta[u]]), &(0..degree + 1).map(share).collect::<Vec<_>>()) };
        let half = F(2).inv();
        for (&row, patches) in &ann.patches {
            for &(u, spare, root_inv) in patches {
                // The bit of position (r, u): from the spare row if (r, u) is dead, else from row r.
                let bit = |r: usize| -> F {
                    let sign = match ann.patches.get(&r).and_then(|ps| ps.iter().find(|p| p.0 == u)) {
                        Some(&(_, s, inv)) => inv * at_slot(pk.d, &|j| st[j].ext[FX][0][s], u),
                        None => at_slot(pk.ell - 1, &|j| st[j].u[r], u) * at_slot(pk.d, &|j| st[j].ext[FX][0][r], u),
                    };
                    assert!(sign == F(1) || sign == F(Q - 1), "position ({r}, {u}) does not carry a sign");
                    (sign + F(1)) * half
                };
                assert_eq!(root_inv * at_slot(pk.d, &|j| st[j].ext[FX][0][spare], u) * root_inv * at_slot(pk.d, &|j| st[j].ext[FX][0][spare], u), F(1));
                let coef = row / 4;
                let expected = bit(4 * coef) + bit(4 * coef + 1) - bit(4 * coef + 2) - bit(4 * coef + 3);
                // What the shares encode: the slot values of the 1536 NTT rows of key u, transformed back.
                let mut se: Vec<F> = (0..768).map(|i| at_slot(pk.dc, &|j| st[j].s_hat[i], u)).collect();
                se.extend((0..768).map(|i| at_slot(pk.dc, &|j| st[j].e_hat[i], u)));
                crate::ring::inverse(&mut se);
                assert_eq!(se[coef], expected, "coefficient {coef} of key {u}");
                checked += 1;
            }
        }
    }
}

/// Seeded dealing (D1'): the same protocol, most dealt shares replaced by one seed per dealer and
/// recipient. It is chosen when it is cheaper, and it is: here by more than a third of the dealing.
#[test]
fn seeded_dealing_sends_fewer_bytes_and_is_the_default_when_cheaper() {
    let deal = |p: Params| -> (usize, usize) {
        let out = p.generate_keys(&[random32(), random32()], &mut Honest).unwrap();
        let rt = out.report.traffic.by_round[&Round::Deal];
        (rt.payload, out.report.traffic.p2p_bytes.values().sum())
    };
    let plain = deal(pk(10, 2, 2).with_seeded_dealing(false));
    let seeded = deal(pk(10, 2, 2).with_seeded_dealing(true));
    let auto = deal(pk(10, 2, 2));
    assert!(seeded.0 * 3 < plain.0 * 2, "seeded {} against plain {}", seeded.0, plain.0);
    // The same up to the rounding of each message to whole bytes (which members get which shares
    // moves with the session).
    assert!(auto.0.abs_diff(seeded.0) < 200, "default {} against seeded {}", auto.0, seeded.0);
    assert!(pk(10, 2, 2).packed_layout(2).unwrap().prf && !pk(10, 2, 2).with_seeded_dealing(false).packed_layout(2).unwrap().prf);
    assert!(seeded.1 < plain.1);
}

// ============================================================================
// Bits: dealt candidates, squares, roots
// ============================================================================

/// A corrupt dealer sends an honest party a share of a bit candidate that is off its polynomial
/// (with seeded dealing: a seed that is not the one its program derives). The families have no
/// check of their own; the square check's openings are then not of degree `D`.
#[test]
fn off_polynomial_bit_candidate_is_caught_and_the_dealer_blamed() {
    for seeded in [false, true] {
        let p = Params { rotation: Some(0), ..pk(10, 2, 2).with_seeded_dealing(seeded) };
        let (out, _) = run(p, 2, &[2], |ctx, me, mut out| {
            if ctx.round == Round::Deal && first(ctx) {
                let pk = ctx.plan.packed();
                let (_, body) = out.p2p.iter_mut().find(|(to, _)| *to == 5).unwrap();
                // Plain dealing: the first share of the first bit candidate. Seeded: the seed.
                let at = if seeded { 0 } else { pk.deal_offset(me, 5, FX, 0, 0).unwrap() };
                body[at] = body[at] + F(1);
            }
            out
        });
        if seeded {
            assert!(matches!(out.report.attempts[0].reason, Some(AbortReason::Check(CheckFailure::Packed(_)))));
            assert_eq!(out.report.attempts[0].dispute.blamed, BTreeSet::from([2]));
        } else {
            assert_caught(&out, PackedCheck::Squares, &[2]);
        }
        assert!(!out.report.slashed.contains(&5));
    }
}

/// A corrupt basis member shifts one of its masked square shares (an additive attack on a
/// degree-`2D` opening, which nobody can check directly).
#[test]
fn shifted_square_share_is_caught() {
    let (out, _) = run(fixed(), 2, &[4], |ctx, _me, mut out| {
        if ctx.round == Round::Square && first(ctx) {
            out.p2p[0].1[5] = out.p2p[0].1[5] + F(1);
        }
        out
    });
    assert_caught(&out, PackedCheck::Squares, &[4]);
}

/// A corrupt collector and the public data it hands out.
/// 0. A wrong inverse root `U` in one slot: `U C` is not 1 there.
/// 1. A consistent wrong pair (`2 c`, `u / 2`): `U C = 1` holds, the square relation does not.
/// 2. An evaluation of `U` off its polynomial, to one party.
/// 3. A live slot announced as dead, with `U = 0` there and the true `C`: the bit would silently
///    move to a spare row; `C` must be 0 on a dead slot.
#[test]
fn collector_deviations_are_caught() {
    for (variant, check) in [(0, PackedCheck::RootProduct), (1, PackedCheck::Squares), (2, PackedCheck::RootDegree), (3, PackedCheck::RootProduct)] {
        let mut target = None;
        let (out, _) = run(fixed(), 2, &[0], |ctx, _me, mut out| {
            let pk = ctx.plan.packed();
            if !first(ctx) {
                return out;
            }
            if ctx.round == Round::Announce && variant == 3 {
                // Mark slot 0 of the collector's first main row whose slot 0 is live.
                let Some(PostBody::Fields(v)) = out.post.as_mut() else { panic!() };
                let count = v[0].0 as usize * Q as usize + v[1].0 as usize;
                let marked: Vec<(usize, usize)> = v[2..2 + 3 * count].chunks(3).map(|t| (t[0].0 as usize * Q as usize + t[1].0 as usize, t[2].0 as usize)).collect();
                let mi = (0..).find(|mi| !marked.iter().any(|m| m.0 == *mi)).unwrap();
                let at = 2 + 3 * marked.iter().filter(|m| m.0 < mi).count();
                v.splice(at..at, [F(0), F(mi as u16), F(0)]);
                v[1] = F(count as u16 + 1);
                target = Some(mi);
            }
            if ctx.round == Round::Roots {
                let (mi, u, c) = match target {
                    Some(mi) => live_row(pk, &out.p2p, mi),
                    None => live_row(pk, &out.p2p, 3),
                };
                match variant {
                    0 => add_to_slot(pk, &mut out.p2p, 2 * mi, 0, u[0]),
                    1 => {
                        add_to_slot(pk, &mut out.p2p, 2 * mi + 1, 0, c[0]);
                        add_to_slot(pk, &mut out.p2p, 2 * mi, 0, F(0) - u[0] * F(2).inv());
                    }
                    2 => out.p2p[7].1[2 * mi] = out.p2p[7].1[2 * mi] + F(1),
                    _ => {
                        assert_eq!(Some(mi), target);
                        add_to_slot(pk, &mut out.p2p, 2 * mi, 0, F(0) - u[0]);
                    }
                }
            }
            out
        });
        assert_caught(&out, check, &[0]);
    }
}

/// A collector that flips the signs of roots does no harm and is not caught: it knows only `x^2`,
/// and everything public is symmetric in the sign.
#[test]
fn collector_flipping_root_signs_changes_nothing() {
    let mut flipped = 0;
    let (out, _) = run(fixed(), 2, &[0], |ctx, _me, mut out| {
        if ctx.round == Round::Roots {
            let pk = ctx.plan.packed();
            for mi in (1..60).step_by(2) {
                let (row, u, c) = live_row(pk, &out.p2p, mi);
                if row == mi {
                    add_to_slot(pk, &mut out.p2p, 2 * mi, 1, F(0) - u[1] - u[1]);
                    add_to_slot(pk, &mut out.p2p, 2 * mi + 1, 1, F(0) - c[1] - c[1]);
                    flipped += 1;
                }
            }
        }
        out
    });
    assert!(flipped > 20);
    assert_eq!(out.report.attempts.len(), 1);
    assert!(out.report.slashed.is_empty());
}

/// Square masks are `Z r` for a dealt `r`, so they vanish on the slots whatever the dealer does.
/// A dealer that wants a mask with a nonzero slot has to send shares of `r` that are not a
/// polynomial (`Q / Z` for an interpolant `Q` of the slot error); the squares come out wrong.
#[test]
fn mask_with_a_nonzero_slot_is_caught_without_a_mask_check() {
    let (out, _) = run(fixed(), 2, &[1], |ctx, me, mut out| {
        if ctx.round == Round::Deal && first(ctx) {
            let pk = ctx.plan.packed();
            for (j, (_, body)) in out.p2p.iter_mut().enumerate() {
                if let Some(at) = pk.deal_offset(me, j, FMASK, 0, 0) {
                    body[at] = body[at] + F(11) * pk.e[j * pk.ell + 1] * pk.z[j].inv();
                }
            }
        }
        out
    });
    assert_caught(&out, PackedCheck::Squares, &[1]);
}

/// Honest squares, and an additive error inside the square check's own multiplication: the check
/// aborts, it never accepts.
#[test]
fn error_inside_the_square_checks_own_products_is_caught() {
    let (out, _) = run(fixed(), 2, &[5], |ctx, _me, mut out| {
        if ctx.round == Round::MulSend(1) && first(ctx) {
            out.p2p[0].1[0] = out.p2p[0].1[0] + F(1);
        }
        out
    });
    assert_caught(&out, PackedCheck::Squares, &[5]);
}

/// A wrong square, and its error hidden inside the compression. Member 0 is the collector of row 3
/// and the king of the first level. It hands out a consistent wrong pair (so the claim entering the
/// compression is off by `gamma * 3y` in slot 0), and as king it adds to one returned product
/// exactly what makes the folded claim true again at the challenge it expects. The challenge comes
/// from a coin revealed after the products are fixed, so the expectation is wrong. (With level
/// coins that are a function of public data the error stays hidden and an invalid key is accepted.)
#[test]
fn wrong_square_hidden_in_the_compression_needs_the_coin_in_advance() {
    let mut wrong: Option<(usize, F)> = None;
    let (out, _) = run(fixed(), 2, &[0], |ctx, _me, mut out| {
        let pk = ctx.plan.packed();
        if !first(ctx) {
            return out;
        }
        if ctx.round == Round::Roots {
            let (mi, u, c) = live_row(pk, &out.p2p, 3);
            add_to_slot(pk, &mut out.p2p, 2 * mi + 1, 0, c[0]);
            add_to_slot(pk, &mut out.p2p, 2 * mi, 0, F(0) - u[0] * F(2).inv());
            wrong = Some((mi, c[0] * c[0]));
        }
        if ctx.round == Round::MulReturn(0) {
            let (row, y) = wrong.unwrap();
            let coin0 = packed::public_coin(ctx.plan, ctx.chain, 0).unwrap();
            let eps = pk.pub0(&coin0).gamma[row].scale(F(3) * y);
            let lv = &pk.levels[0];
            let lam = packed::lagrange_at(2 * lv.total - 1, packed::fold_challenge(&guess(ctx, 1)));
            // The derived product (point `groups`) is off by eps; shift the last product to cancel it at r.
            let d = Ext::ZERO - eps * lam[lv.groups - 1] * lam[2 * lv.total - 2].inv();
            let at = (lv.products() - 1) * EXT_DEG;
            for (j, (_, body)) in out.p2p.iter_mut().enumerate() {
                for (limb, x) in d.scale(pk.e[j * pk.ell]).0.iter().enumerate() {
                    body[at + limb] = body[at + limb] + *x;
                }
            }
        }
        out
    });
    assert!(wrong.is_some());
    assert_caught(&out, PackedCheck::Squares, &[0]);
}

// ============================================================================
// Why nothing of degree above 2f is evidence, and why products are re-randomised
// ============================================================================

/// The check that looks natural and is wrong: open a degree-`2D` polynomial and test that it
/// vanishes on the slots. The honest parties hold `n - f` points of it; `2D + 1` minus the slots
/// is more. Corrupt parties that post last put all `n` points on a polynomial of degree `2D` that
/// vanishes on the slots, whatever the true one does. `opened` refuses such a degree.
#[test]
fn a_degree_2d_opening_is_forgeable_and_is_refused_as_evidence() {
    let plan = fixed().keygen_plan_packed([7; 32], &[[1; 32], [2; 32]], (0..10).collect(), 3, BTreeSet::new());
    let pk = plan.packed();
    let two_d = 2 * pk.d;
    assert!(two_d > 10 - 3 - 1);
    let coeffs = Ext::sample_shake(b"test", &[], two_d + 1);
    let eval = |x: F| coeffs.iter().rev().fold(Ext::ZERO, |acc, &c| acc.scale(x) + c);
    assert!(pk.beta.iter().any(|&b| !eval(b).is_zero()), "the true polynomial does not vanish on the slots");
    // Honest members 3..10 post true values. Members 0, 1, 2 post the values of the polynomial
    // through the honest posts and zeros on the two slots (7 + 2 = 2D + 1 points).
    let mut posts: Vec<Ext> = pk.alpha.iter().map(|&a| eval(a)).collect();
    let mut xs: Vec<F> = pk.beta.clone();
    xs.extend_from_slice(&pk.alpha[3..]);
    let mut ys = vec![Ext::ZERO; pk.ell];
    ys.extend_from_slice(&posts[3..]);
    for (j, row) in interpolate(&xs, &pk.alpha[..3]).chunks(xs.len()).enumerate() {
        posts[j] = crate::sharing::dot_base_ext(row, &ys);
    }
    // A verifier without the rule accepts: one polynomial of degree 2D, zero on the slots.
    let naive = interpolate(&pk.alpha[..two_d + 1], &[&pk.beta[..], &pk.alpha[two_d + 1..]].concat());
    let got: Vec<Ext> = naive.chunks(two_d + 1).map(|row| crate::sharing::dot_base_ext(row, &posts[..two_d + 1])).collect();
    assert!(got[..pk.ell].iter().all(Ext::is_zero) && got[pk.ell..] == posts[two_d + 1..]);
    // The engine's reader does not look at it.
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| packed::opened(&pk.alpha, &posts, two_d, 10 - 3 - 1, &pk.beta)));
    assert!(refused.is_err(), "a degree-2D polynomial was read as evidence");
    // At a degree the honest shares fix, the same forgery is impossible: the corrupt posts cannot
    // move the polynomial, and it is not zero on the slots.
    let low: Vec<Ext> = pk.alpha.iter().map(|&a| coeffs[..pk.dc + 1].iter().rev().fold(Ext::ZERO, |acc, &c| acc.scale(a) + c)).collect();
    assert!(packed::opened(&pk.alpha, &low, pk.dc, 6, &pk.beta).unwrap().iter().any(|v| !v.is_zero()));
}

/// Drive honest parties through a session up to and including `upto`, delivering by hand.
pub(crate) fn drive(plan: &Plan, upto: Round) -> (Vec<Party<'_>>, Chain) {
    let mut parties: Vec<Party<'_>> = plan.participants().into_iter().map(|p| Party::new(plan, p, random32())).collect();
    let mut chain = Chain::default();
    let mut boxes: BTreeMap<(Round, Pid), BTreeMap<Pid, Vec<F>>> = BTreeMap::new();
    for round in plan.sequence() {
        // Nobody complains in an honest session: the complaint and answer rounds close empty.
        if matches!(round, Round::Complain(_) | Round::Answer(_)) {
            chain.finalize(round);
            continue;
        }
        let mut outs = Vec::new();
        for party in parties.iter_mut() {
            let me = party.me;
            outs.push((me, party.step(round, &|r| boxes.get(&(r, me)).cloned().unwrap_or_default(), &chain)));
        }
        for (from, out) in outs {
            for (to, body) in out.p2p {
                boxes.entry((round, to)).or_default().insert(from, body);
            }
            if let Some(body) = out.post {
                chain.push(Post { round, from, body });
            }
        }
        chain.finalize(round);
        if round == upto {
            break;
        }
    }
    (parties, chain)
}

/// A sharing multiplied by a public interpolant is not fresh. (1) Given the `t` corrupt shares of a
/// bit candidate `x` and the public roots, one single share of `U x` beyond them leaves exactly one
/// sign pattern: all bits of the row. So no share of such a product may ever be opened as it is.
/// (2) What is opened, the rows of `t̂`, is re-randomised: each party's share differs from the
/// product it computed by `Z r` for a dealt `r` of full degree.
#[test]
fn products_with_public_interpolants_leak_and_t_hat_is_re_randomised() {
    let plan = fixed().keygen_plan_packed(random32(), &[random32(), random32()], (0..10).collect(), 3, BTreeSet::new());
    let pk = plan.packed();
    let (parties, _chain) = drive(&plan, Round::Commit);
    let st: Vec<&packed::PkState> = parties.iter().map(|p| p.pk.as_deref().unwrap()).collect();
    let (ell, t) = (pk.ell, pk.t);

    // (1) Eight rows with two live slots each.
    let live = |r: &usize| (0..ell).all(|u| slot_of(pk, &st.iter().map(|s| s.u[*r]).collect::<Vec<_>>(), u) != F(0));
    let extra = 7;
    let mut xs: Vec<F> = pk.beta.clone();
    xs.extend_from_slice(&pk.alpha[..t]);
    let at_extra = interpolate(&xs, &[pk.alpha[extra]]);
    let mut fixed_rows = 0;
    for row in (0..).filter(live).take(8) {
        let c: Vec<F> = (0..ell).map(|u| slot_of(pk, &st.iter().map(|s| s.c[row]).collect::<Vec<_>>(), u)).collect();
        let x = |j: usize| st[j].ext[FX][0][row];
        let product_share = st[extra].u[row] * x(extra);
        let mut consistent = Vec::new();
        for pattern in 0..1u32 << ell {
            let mut ys: Vec<F> = (0..ell).map(|u| if pattern >> u & 1 == 1 { c[u] } else { F(0) - c[u] }).collect();
            ys.extend((0..t).map(x));
            if st[extra].u[row] * dot(&at_extra, &ys) == product_share {
                consistent.push(pattern);
            }
        }
        let x_slots: Vec<F> = (0..ell).map(|u| dot(&interpolate(&pk.alpha[..pk.d + 1], &[pk.beta[u]]), &(0..pk.d + 1).map(x).collect::<Vec<_>>())).collect();
        let truth = (0..ell).fold(0u32, |acc, u| acc | u32::from(x_slots[u] == c[u]) << u);
        assert!(consistent.contains(&truth));
        fixed_rows += usize::from(consistent.len() == 1);
    }
    assert!(fixed_rows >= 7, "one share of U x beyond the corrupt ones must fix all signs of a row ({fixed_rows} of 8)");

    // (2) Row 0 of t̂ of chunk 0 (first polynomial, coefficient 0), recomputed without the mask.
    let mats: Vec<crate::ring::Matrix> = pk.rhos[..ell].iter().map(|r| crate::ring::Matrix::expand(*r)).collect();
    let gamma = crate::ring::base_gamma(0);
    let mut masks = Vec::new();
    for (j, s) in st.iter().enumerate() {
        let pa = |entry: usize, coef: usize| (0..ell).fold(F(0), |acc, u| acc + pk.e[j * ell + u] * mats[u].0[entry][coef]);
        let unmasked = (0..3).fold(s.e_hat[0], |acc, poly| acc + pa(poly, 0) * s.s_red[256 * poly] + gamma * pa(poly, 1) * s.s_red[256 * poly + 1]);
        masks.push((s.t_hat[0] - unmasked) * pk.z[j].inv());
    }
    // The mask is Z times a polynomial of degree exactly Dc - ell (all higher coefficients zero, the top one not).
    let deg = pk.dc - ell;
    let rest = interpolate(&pk.alpha[..deg + 1], &pk.alpha[deg + 1..]);
    assert!(rest.chunks(deg + 1).zip(&masks[deg + 1..]).all(|(row, &v)| dot(row, &masks[..deg + 1]) == v), "t̂ differs from the product by more than Z r");
    assert!(masks.iter().filter(|m| **m != F(0)).count() >= 9, "t̂ is opened as the bare product");
}

/// A corrupt dealer's re-randomiser of `t̂` is off its polynomial at an honest party: caught by the
/// fingerprint, before anything of `t̂` is visible.
#[test]
fn off_polynomial_re_randomiser_is_caught_before_t_hat_is_visible() {
    let (out, _) = run(fixed(), 2, &[2], |ctx, me, mut out| {
        if ctx.round == Round::Deal && first(ctx) {
            let at = ctx.plan.packed().deal_offset(me, 7, FTM, 0, 0).unwrap();
            out.p2p[7].1[at] = out.p2p[7].1[at] + F(1);
        }
        assert!(!ctx.chain.posts.iter().any(|p| matches!(p.round, Round::KingPost | Round::ChainOpen)) || !first(ctx));
        out
    });
    assert_caught(&out, PackedCheck::Fingerprint, &[2]);
}

/// The randomness behind `z`. Its sharings are not packed and keep degree `f` in a session that
/// runs at a lower privacy after exclusions (they are stored, and stored shares have privacy `f`).
/// A corrupt dealer's sharing that is off its polynomial at an honest party is caught by the
/// degree check of that family and the dealer is blamed: in a row of `r`, and in the blind of
/// the check. The keys of the next attempt have a `z` that is the integer of their shared `r`.
#[test]
fn randomness_of_z_keeps_degree_f_and_an_off_polynomial_sharing_blames_its_dealer() {
    use crate::release::Z_ELEMS;
    let p = fixed();
    for (members, t) in [(10usize, 3usize), (9, 2), (8, 1)] {
        let plan = p.keygen_plan_packed([7; 32], &[[1; 32]; 3], (0..members).collect(), t, BTreeSet::new());
        let pk = plan.packed();
        let fam = &pk.fams[FZ];
        assert_eq!((fam.comps.len(), fam.comps[0].class.degree, fam.comps[0].class.fixed), (1, 3, 0), "{members} members");
        assert_eq!(fam.comps[0].class.free.len(), 4, "f + 1 values define a sharing: any f shares are free");
        assert_eq!(fam.count, pk.chunks * pk.ell * Z_ELEMS + EXT_DEG);
        assert_eq!(fam.k, fam.dealers.len() - t, "as many sharings extracted as there are honest dealers");
    }
    for object in [5, 2 * Z_ELEMS] {
        let (out, corrupt) = run(p, 2, &[2], |ctx, me, mut out| {
            if ctx.round == Round::Deal && first(ctx) {
                let pk = ctx.plan.packed();
                // Dealer 2's own object number `object / k` feeds extracted sharing `object`.
                let at = pk.deal_offset(me, 7, FZ, object / pk.fams[FZ].k, 0).unwrap();
                out.p2p[7].1[at] = out.p2p[7].1[at] + F(1);
            }
            out
        });
        assert_caught(&out, PackedCheck::Randomness, &[2]);
        for key in &out.keys {
            let dk = p.release(&key.ek, &key.anchor, &key.shares).unwrap();
            assert_z_is_from_shared_randomness(p, &key.ek, &key.shares.iter().filter(|s| !corrupt.contains(&s.index())).cloned().collect::<Vec<_>>(), &dk);
            // Two voters wrong in one element of r and right in every block: not valid, named,
            // and the 7 other votes (the excluded dealer holds no share) release the key.
            let mut votes = key.shares.clone();
            for v in votes.iter_mut().take(2) {
                let mut data = v.fields().to_vec();
                data[p.blocks() + 9] = data[p.blocks() + 9] + F(1);
                *v = v.with_fields(data);
            }
            let rep = p.release_attributed(&key.ek, &key.anchor, &votes).unwrap();
            assert_eq!((&rep.dk[..], rep.valid, rep.bad_validators), (&dk[..], 7, vec![0, 1]));
        }
    }
}

// ============================================================================
// The storage step
// ============================================================================

/// The storage step under attack. Its triples are never checked on their own; one check compares
/// what is stored, and the reduced rows, with the checked rows.
/// 0. A dealt triple whose column sharing does not carry the rows' values.
/// 1. The king returns a wrong column (a different value in one stored slot).
/// 2. The king returns a wrong reduced row.
/// 3. The king returns one party an evaluation off the column's polynomial.
/// 4. A party shifts a masked row share it sends to the king.
/// 5. As 1, and the corrupt parties post their check values last, fitted to the honest posts.
#[test]
fn storage_step_deviations_are_caught() {
    for variant in 0..6 {
        let corrupt: &[Pid] = match variant {
            0 => &[1],
            4 => &[4],
            5 => &[0, 8],
            _ => &[0],
        };
        let (out, _) = run(fixed(), 2, corrupt, |ctx, me, mut out| {
            let pk = ctx.plan.packed();
            if !first(ctx) {
                return out;
            }
            let ell_s = pk.ell_s;
            match (ctx.round, variant) {
                (Round::Deal, 0) => {
                    for (j, (_, body)) in out.p2p.iter_mut().enumerate() {
                        let at = pk.deal_offset(me, j, FTILE, 0, 2 * ell_s).unwrap();
                        body[at] = body[at] + F(19) * pk.e_s[j * ell_s + 1];
                    }
                }
                (Round::TReturn, 1 | 5) if me == 0 => {
                    for (j, (_, body)) in out.p2p.iter_mut().enumerate() {
                        body[ell_s] = body[ell_s] + F(5) * pk.e_s[j * ell_s];
                    }
                }
                (Round::TReturn, 2) => add_to_slot(pk, &mut out.p2p, 0, 0, F(5)),
                (Round::TReturn, 3) => out.p2p[6].1[ell_s] = out.p2p[6].1[ell_s] + F(1),
                (Round::TSend, 4) => out.p2p[0].1[0] = out.p2p[0].1[0] + F(1),
                (Round::Check, 5) => {
                    // The honest posts of the column opening lie on one polynomial of degree Ds;
                    // put the corrupt posts on it too.
                    let honest: Vec<usize> = (0..10).filter(|j| ![0, 8].contains(j)).collect();
                    let value = |j: usize| match ctx.chain.get(Round::Check, j) {
                        Some(PostBody::Check { values, .. }) => values[4],
                        _ => panic!("honest posts come first"),
                    };
                    let xs: Vec<F> = honest[..pk.ds + 1].iter().map(|&j| pk.alpha[j]).collect();
                    let ys: Vec<Ext> = honest[..pk.ds + 1].iter().map(|&j| value(j)).collect();
                    let Some(PostBody::Check { values, .. }) = out.post.as_mut() else { panic!() };
                    values[4] = crate::sharing::dot_base_ext(&interpolate(&xs, &[pk.alpha[me]]), &ys);
                }
                _ => {}
            }
            out
        });
        assert_eq!(out.report.attempts[0].reason, Some(AbortReason::Check(CheckFailure::Packed(PackedCheck::Storage))), "variant {variant}");
        let blamed: BTreeSet<Pid> = if variant == 5 { BTreeSet::from([0]) } else { corrupt.iter().copied().collect() };
        assert!(blamed.is_subset(&out.report.attempts[0].dispute.blamed), "variant {variant}: {:?}", out.report.attempts[0].dispute.blamed);
    }
}

/// The attack that broke the first packed code (audit P0-1 with P0-2): a dealer shifts stored
/// columns by a vector in the kernel of the check's weights. Stored key shares then differ from the
/// key that `t̂` belongs to: a public key without a secret key. The weights are drawn from a coin
/// revealed after the columns are fixed, so the dealer can only guess them; here it guesses that
/// they are a public function of the session. (With such weights the shift passes.)
#[test]
fn kernel_shift_of_the_stored_columns_needs_the_coin_in_advance() {
    let mut shifted = false;
    let (out, _) = run(fixed(), 2, &[1], |ctx, me, mut out| {
        if ctx.round == Round::Deal && first(ctx) {
            let pk = ctx.plan.packed();
            let fam = &pk.fams[FTILE];
            let p0 = pk.pub0(&guess(ctx, 0));
            let di = fam.dealer_pos[me].unwrap();
            let nd = fam.dealers.len();
            // The dealer's object of batch b enters extracted tile k b + o with weight vmat[o][di];
            // a shift of slot 0 of column 0 by s_b is weighted by tau of the tile, theta_0, psi_0.
            let weight: Vec<Ext> = (0..EXT_DEG + 1)
                .map(|b| (0..fam.k).fold(Ext::ZERO, |acc, o| acc + p0.tau[fam.k * b + o].scale(fam.vmat[o * nd + di])) * p0.theta[0] * p0.psi[0])
                .collect();
            for (b, s) in kernel_shift(&weight).into_iter().enumerate() {
                for (j, (_, body)) in out.p2p.iter_mut().enumerate() {
                    let at = pk.deal_offset(me, j, FTILE, b, 2 * pk.ell_s).unwrap();
                    body[at] = body[at] + s * pk.e_s[j * pk.ell_s];
                }
            }
            shifted = true;
        }
        out
    });
    assert!(shifted);
    assert_caught(&out, PackedCheck::Storage, &[1]);
}

// ============================================================================
// Opening t̂: commitments, the king, the claim
// ============================================================================

/// The opening king posts a `t̂` shifted by a vector in the kernel of the claim check's weights as it
/// expects them. They come from a coin revealed after its post. The claim is not confirmed, the
/// committed openings go on the chain, the king is listed, and the key is the one it tried to
/// replace: one attempt, nothing re-run. (With weights it can compute in advance the shift passes.)
#[test]
fn lying_king_is_replaced_by_the_chain_and_the_key_does_not_change() {
    let mut lied = false;
    let (out, corrupt) = run(fixed(), 2, &[3], |ctx, _me, mut out| {
        if ctx.round == Round::KingPost {
            let pk = ctx.plan.packed();
            let eta = pk.eta2(&guess(ctx, pk.claim_coin()));
            let Some(PostBody::Fields(t)) = out.post.as_mut() else { panic!("the king posts") };
            for (row, d) in kernel_shift(&eta).into_iter().enumerate() {
                t[row * pk.ell] = t[row * pk.ell] + d;
            }
            lied = true;
        }
        out
    });
    assert!(lied);
    assert_eq!(out.report.attempts.len(), 1);
    assert_eq!(out.report.slashed, corrupt);
    assert!(out.report.absent.is_empty());
}

/// A party commits to shares of `t̂` that are not its own.
/// 0. It also posts the fingerprint that matches its wrong commitment: that value is off the
///    polynomial of the honest fingerprints, and the session aborts before `t̂` is visible.
/// 1. It posts its true fingerprint and later opens what it committed to: the opening does not
///    match the fingerprint, the king drops it, and `t̂` opens from the others.
#[test]
fn wrong_commitment_is_caught_before_t_hat_or_dropped_at_the_opening() {
    for variant in 0..2 {
        let mut wrong_opening: Option<Vec<F>> = None;
        let (out, _) = run(fixed(), 2, &[0], |ctx, me, mut out| {
            let pk = ctx.plan.packed();
            if !first(ctx) {
                return out;
            }
            match ctx.round {
                Round::Commit => {
                    let party = rerun(ctx, me, Round::Commit);
                    let st = party.pk.as_deref().unwrap();
                    let mut body = st.salt.clone();
                    body.extend_from_slice(&st.fp_blind.0);
                    body.extend_from_slice(&st.t_hat);
                    let Some(PostBody::Commits(c)) = out.post.as_mut() else { panic!() };
                    assert_eq!(c[0], packed::opening_commitment(&ctx.plan.session, me, &body), "the rerun reproduces the party");
                    body[SEED_LEN + EXT_DEG] = body[SEED_LEN + EXT_DEG] + F(1);
                    c[0] = packed::opening_commitment(&ctx.plan.session, me, &body);
                    wrong_opening = Some(body);
                }
                Round::Check if variant == 0 => {
                    let eta0 = pk.pub0(&packed::public_coin(ctx.plan, ctx.chain, 0).unwrap()).eta[0];
                    let Some(PostBody::Check { values, .. }) = out.post.as_mut() else { panic!() };
                    values[5] = values[5] + eta0;
                }
                Round::OSend => {
                    assert_eq!(variant, 1, "nothing is opened after a failed check");
                    out.p2p[0].1 = wrong_opening.clone().unwrap();
                }
                _ => {}
            }
            out
        });
        if variant == 0 {
            assert_caught(&out, PackedCheck::Fingerprint, &[0]);
        } else {
            assert_eq!(out.report.attempts.len(), 1);
            assert!(out.report.slashed.is_empty());
        }
    }
}

/// After the checks nothing aborts. All `f` corrupt parties
/// 0. withhold their openings;
/// 1. open shares that are not the committed ones, shifted in the kernel of the fingerprint's
///    weights (which are public by now), so that only the hash commitment tells them apart.
/// The king opens `t̂` from the others; one attempt, valid keys.
#[test]
fn withheld_or_wrong_openings_do_not_stop_or_change_the_key() {
    for variant in 0..2 {
        let (out, _) = run(fixed(), 2, &[0, 1, 2], |ctx, _me, mut out| {
            if ctx.round == Round::OSend {
                if variant == 0 {
                    out.p2p.clear();
                } else {
                    let pk = ctx.plan.packed();
                    let p0 = pk.pub0(&packed::public_coin(ctx.plan, ctx.chain, 0).unwrap());
                    for (row, d) in kernel_shift(&p0.eta).into_iter().enumerate() {
                        let at = SEED_LEN + EXT_DEG + row;
                        out.p2p[0].1[at] = out.p2p[0].1[at] + d;
                    }
                }
            }
            out
        });
        assert_eq!(out.report.attempts.len(), 1, "variant {variant}");
    }
}

/// Deviations in the claim check itself, with an honest king. The claim is then not confirmed by
/// all who take part, the openings go on the chain, and the key does not change. Who posted
/// something wrong is slashed; who posted nothing is listed as absent (silence is what a party
/// that finality reached late shows too, so it is no evidence).
/// 0. Two corrupt parties post wrong claim-check values: slashed.
/// 1. A party does not reveal its coin for the claim check: absent.
/// 2. The king posts nothing: absent.
/// 3. A party reveals a coin that does not open its commitment: slashed.
/// 4. A party takes no part in the opening at all (as if finality had reached it late): absent,
///    and this one does not send the openings to the chain.
#[test]
fn claim_check_deviations_fall_back_to_the_chain_and_name_the_deviators() {
    for (variant, corrupt) in [(0, vec![0usize, 5]), (1, vec![6]), (2, vec![3]), (3, vec![6]), (4, vec![6])] {
        let (out, set) = run(fixed(), 2, &corrupt, |ctx, _me, mut out| {
            let claim_coin = Round::Coin(ctx.plan.packed().claim_coin());
            match (variant, ctx.round) {
                (0, Round::Claim) => {
                    let Some(PostBody::Check { values, .. }) = out.post.as_mut() else { panic!() };
                    values[0] = values[0] + Ext::ONE;
                }
                (1, r) if r == claim_coin => out.post = None,
                (2, Round::KingPost) => out.post = None,
                (3, r) if r == claim_coin => {
                    let Some(PostBody::Reveal(coin)) = out.post.as_mut() else { panic!() };
                    coin[0] ^= 1;
                }
                (4, Round::OSend) => {
                    out.p2p.clear();
                    out.root = crate::protocol::RootPost::Omit;
                }
                (4, Round::Claim) => out.post = None,
                (4, r) if r == claim_coin => out.post = None,
                _ => {}
            }
            out
        });
        assert_eq!(out.report.attempts.len(), 1, "variant {variant}");
        let (slashed, absent) = if matches!(variant, 0 | 3) { (set.clone(), BTreeSet::new()) } else { (BTreeSet::new(), set.clone()) };
        assert_eq!((&out.report.slashed, &out.report.absent), (&slashed, &absent), "variant {variant}");
        assert_eq!(out.report.traffic.by_round.contains_key(&Round::ChainOpen), variant != 4, "variant {variant}");
    }
}

// ============================================================================
// Privacy of what is sent and posted
// ============================================================================

/// What a corrupt collector receives is uniform: honest square shares are masked by `Z r`.
/// Unmasked, every value it receives would be a square.
#[test]
fn square_shares_to_a_corrupt_collector_are_masked() {
    let mut seen: Vec<F> = Vec::new();
    run(fixed(), 2, &[0], |ctx, me, out| {
        if ctx.round == Round::Announce {
            for m in &ctx.inboxes[&me] {
                if m.round == Round::Square && m.from != me {
                    seen.extend_from_slice(&m.body);
                }
            }
        }
        out
    });
    assert!(seen.len() > 4000);
    let non_squares = seen.iter().filter(|&&v| v != F(0) && canonical_root_inv(v).is_none()).count() as f64 / seen.len() as f64;
    assert!((0.45..0.55).contains(&non_squares), "square shares are not uniform: {non_squares:.3} non-residues");
}

/// The values posted in the check round that depend on secrets are blinded: the fingerprint by a
/// dealt sharing of full degree, the three openings of the storage step by a tile nothing else
/// uses, the degree check of the randomness behind `z` by sharings of that family that no key uses.
#[test]
fn check_openings_are_blinded() {
    let plan = fixed().keygen_plan_packed(random32(), &[random32(), random32()], (0..10).collect(), 3, BTreeSet::new());
    let pk = plan.packed();
    let (parties, chain) = drive(&plan, Round::Check);
    let p0 = pk.pub0(&packed::public_coin(&plan, &chain, 0).unwrap());
    let posted = |j: usize, i: usize| match chain.get(Round::Check, j) {
        Some(PostBody::Check { values, complaint: false, .. }) => values[i],
        _ => panic!(),
    };
    assert!(packed::check_values(&plan, pk, &chain).is_ok());
    let row_at = |tile: usize, r: usize| tile / pk.tpc * 768 + tile % pk.tpc * pk.ell_s + r;
    let mut blinds: Vec<Vec<Ext>> = vec![Vec::new(); 4];
    let z = crate::release::Z_ELEMS;
    for (j, party) in parties.iter().enumerate() {
        let st = party.pk.as_deref().unwrap();
        let kept = st.kept.as_ref().unwrap();
        let t_hat = &kept.opening[SEED_LEN + EXT_DEG..];
        blinds[0].push(posted(j, 5) - t_hat.iter().zip(&p0.eta).fold(Ext::ZERO, |a, (&t, e)| a + e.scale(t)));
        let weighted = |value: &dyn Fn(usize, usize) -> F, weights: &[Ext]| {
            p0.tau.iter().enumerate().fold(Ext::ZERO, |acc, (tile, &tau)| acc + weights.iter().enumerate().fold(Ext::ZERO, |a, (i, w)| a + w.scale(value(tile, i))) * tau)
        };
        blinds[1].push(posted(j, 2) - weighted(&|tile, r| st.s_hat[row_at(tile, r)], &p0.theta));
        blinds[2].push(posted(j, 4) - weighted(&|tile, key| st.stored[(tile / pk.tpc * pk.ell + key) * pk.tpc + tile % pk.tpc], &p0.psi));
        // What the party stores of r: after the blocks of each of the two keys.
        let r = (0..2 * z).map(|o| kept.stored[(o / z) * (pk.tpc + z) + pk.tpc + o % z]);
        blinds[3].push(posted(j, 9) - r.zip(&p0.zeta).fold(Ext::ZERO, |a, (r, zeta)| a + zeta.scale(r)));
    }
    assert_eq!(p0.zeta.len(), 2 * z);
    for (which, degree) in [(0, pk.dc), (1, pk.dc), (2, pk.ds), (3, pk.f)] {
        let b = &blinds[which];
        assert!(b.iter().all(|v| !v.is_zero()), "opening {which} is not blinded");
        assert!(packed::opened(&pk.alpha, b, degree, 6, &[]).is_some(), "blind {which} above its degree");
        assert!(packed::opened(&pk.alpha, b, degree - 1, 6, &[]).is_none(), "blind {which} is not of full degree");
    }
}

// ============================================================================
// Erasure, and arbitrary deviations
// ============================================================================

/// The erasure step in the packed protocol. Through the check round every party holds its seed,
/// rows and messages. From the first round of the opening on, whatever the adversary may corrupt
/// holds no seed, no rows and no messages: only stored blocks and the committed opening.
#[test]
fn packed_parties_erase_before_anything_of_t_hat_leaves_them() {
    let corrupt = BTreeSet::from([2usize, 7]);
    let (mut before, mut after) = (0, 0);
    let (out, _) = run(fixed(), 2, &[2, 7], |ctx, _me, out| {
        let opening = matches!(ctx.round, Round::OSend | Round::KingPost | Round::Claim | Round::ChainOpen) || ctx.round == Round::Coin(ctx.plan.packed().claim_coin());
        for (q, fp) in ctx.footprints {
            if corrupt.contains(q) {
                continue;
            }
            if opening {
                // The only messages a party still has are openings (its own, and the king those it received).
                assert!(!fp.seed && fp.rows == 0, "party {q} still holds {fp:?} in {:?}", ctx.round);
                assert!(fp.inbox == 0 && fp.outbox == 0, "party {q} kept messages of the abortable phase: {fp:?}");
                after += 1;
            } else if ctx.round != Round::Erase {
                assert!(fp.seed, "party {q} has no seed in {:?}", ctx.round);
                if ctx.round == Round::Check {
                    assert!(fp.rows > 6000 && fp.inbox > 0 && fp.outbox > 0);
                    before += 1;
                }
            }
        }
        if !opening {
            assert!(ctx.footprints.values().all(|fp| fp.opening_in == 0 && fp.opening_out == 0), "an opening left a party before the erasure step");
        }
        out
    });
    assert_eq!(before, 16);
    assert!(after >= 8 * 2 * 4);
    assert_eq!(out.report.attempts.len(), 1);
}

/// An adversary that also delays finality of the check round to some honest parties beyond Δ.
pub(crate) struct Delaying<A> {
    pub(crate) inner: A,
    pub(crate) late: BTreeSet<Pid>,
}

impl<A: Adversary> Adversary for Delaying<A> {
    fn corrupt(&self) -> BTreeSet<Pid> {
        self.inner.corrupt()
    }
    fn delayed(&self) -> BTreeSet<Pid> {
        self.late.clone()
    }
    fn act(&mut self, ctx: &AdvCtx<'_>, party: Pid, honest: Outgoing) -> Outgoing {
        self.inner.act(ctx, party, honest)
    }
}

/// The timing rule of the erasure step, in both protocols. A party opens or posts its share of `t̂`
/// only after it has erased, and the opening starts Δ after the check round is final. Here finality
/// reaches two honest parties later than Δ (the synchrony assumption fails for them): when the
/// opening starts they still hold their seeds. They are not relied on: nothing of `t̂` comes from
/// them, the opening does not wait for them, and the keys are fixed without them. Everybody else
/// had erased before the first share of `t̂` was visible. (Late parties and corrupt parties
/// together must stay within `f`.)
///
/// Being late is no evidence of anything: the late parties are listed as absent and nobody is
/// slashed. In the packed protocol the claim is decided by the members that take part in the
/// opening, and one late member of ten does not cost the others the fallback: nine take part,
/// which is what a claim needs (`Packed::opening_quorum`). The openings go on the chain when the
/// opening king itself is late (the third case), or when two are late (the fourth): eight
/// members could be three corrupt ones and five honest, and five confirmations do not fix the
/// polynomial of the claim check. Only then is a late member benched.
#[test]
fn a_party_that_has_not_erased_by_delta_is_not_relied_on() {
    for (packed, late) in [(false, vec![3usize, 8]), (true, vec![6]), (true, vec![3]), (true, vec![6, 8])] {
        let p = if packed { fixed() } else { Params::new(10).unwrap() };
        let late: BTreeSet<Pid> = late.into_iter().collect();
        let corrupt = BTreeSet::from([5usize]);
        let (mut seen_opening, mut from_late) = (0, 0);
        let inner = adversary(&[5], |ctx, _me, out| {
            let opening = matches!(ctx.round, Round::Open | Round::OSend | Round::KingPost | Round::Claim | Round::ChainOpen);
            if opening {
                seen_opening += 1;
                for (q, fp) in ctx.footprints {
                    if late.contains(q) {
                        assert!(fp.seed && fp.rows > 0, "late party {q} erased in time after all");
                        from_late += fp.opening_out;
                    } else if *q != 5 {
                        assert!(!fp.seed && fp.rows == 0, "party {q} had not erased when the opening started");
                    }
                }
                let claim_coin = ctx.plan.packed.as_deref().map(|pk| Round::Coin(pk.claim_coin()));
                from_late += ctx.chain.posts.iter().filter(|post| late.contains(&post.from) && (matches!(post.round, Round::Open | Round::OSend | Round::KingPost | Round::Claim | Round::ChainOpen) || Some(post.round) == claim_coin)).count();
            }
            out
        });
        let mut adv = Delaying { inner, late: late.clone() };
        let out = p.generate_keys(&[random32(), random32()], &mut adv).unwrap();
        assert!(seen_opening > 0);
        assert_eq!(from_late, 0, "a party that had not erased took part in the opening");
        assert_eq!(out.report.attempts.len(), 1);
        assert_eq!(out.report.absent, late, "the late parties are listed as absent");
        assert!(out.report.slashed.is_empty(), "nobody deviated, nobody is slashed: {:?}", out.report.slashed);
        let (king_is_late, too_few) = (packed && late.contains(&3), packed && late.len() > 1);
        assert_eq!(out.report.traffic.by_round.contains_key(&Round::ChainOpen), king_is_late || too_few, "the openings go on the chain only if the king is late or fewer than nine take part");
        // A member that stayed out of an opening is benched only if that is what sent it to the chain.
        assert_eq!(out.report.benched, if too_few { late.clone() } else { BTreeSet::new() }, "{late:?}");
        for k in &out.keys {
            // The late parties do hold their shares in the end (they erase when finality reaches them).
            assert_eq!(k.shares.len(), 10);
            assert_key_ok(p, k, &corrupt);
        }
    }
}

/// Once every corrupt validator is excluded the corrupt bound is 0, but sharings keep privacy
/// `ell - 1`: below that the public squares `C^2` would not be polynomials of degree `D` and a
/// session of honest parties would fail its own square check.
#[test]
fn session_of_the_honest_rest_after_exclusions_passes_its_checks() {
    let plan = fixed().keygen_plan_packed(random32(), &[random32(), random32()], vec![0, 2, 4, 5, 6, 7, 8], 0, BTreeSet::new());
    let pk = plan.packed();
    assert_eq!((pk.t, pk.tau, pk.d, pk.dc, pk.ds), (0, 1, 2, 3, 4));
    let (_, chain) = drive(&plan, Round::Check);
    assert_eq!(packed::check_values(&plan, pk, &chain), Ok(()));
}

/// Arbitrary deviations by `f` parties in every round of the packed protocol, the dispute
/// included. Blame never names an honest party, generation finishes, one attempt reaches the
/// output phase, and every key is valid.
#[test]
fn packed_fuzz_arbitrary_deviations_never_blame_honest() {
    let mut rng = Rng::new();
    let (mut aborted, mut excluded, mut slashed_at_output) = (0usize, 0usize, 0usize);
    for trial in 0..10 {
        let (n, p) = if trial % 2 == 0 { (10, pk(10, 2, 2)) } else { (13, pk(13, 2, 1).with_seeded_dealing(false)) };
        let mut corrupt = BTreeSet::new();
        while corrupt.len() < p.f() {
            corrupt.insert(rng.below(n));
        }
        let corrupt_v: Vec<Pid> = corrupt.iter().copied().collect();
        let mut arng = Rng::new();
        let aggressiveness = 1 + trial as u64 % 3;
        let (out, _) = run(p, 2, &corrupt_v, |ctx, party, out| fuzz_tamper(&mut arng, aggressiveness, n, ctx, party, out));
        aborted += out.report.attempts.len() - 1;
        excluded += out.report.excluded.len();
        slashed_at_output += out.report.slashed.difference(&out.report.excluded).count();
    }
    eprintln!("packed fuzz: aborted attempts {aborted}, excluded {excluded}, slashed only at output {slashed_at_output}");
    assert!(aborted > 0 && excluded > 0, "the fuzzer must actually trigger disputes");
}

// ============================================================================
// Release of packed shares
// ============================================================================

/// Evidence against packed shares, by the anchors: a vote is judged by itself, so the padding
/// attack (corrupt witnesses fitting a wrong polynomial through honest votes) has nothing to
/// work on. Corrupt validators shift a block by a polynomial that keeps both slots and passes
/// through two honest validators, or by a constant: each such vote is convicted alone, and no
/// honest vote is, whatever the others signed.
#[test]
fn packed_evidence_cannot_frame_an_honest_validator() {
    use crate::bft::{Harness, InvalidShareEvidence};
    use crate::tests::release_ratify;
    use pqtr_core::Slot;
    let p = pk(10, 2, 2);
    let n = 10usize;
    let h = Harness::new(5, 1, p, BeaconValue([1; 32]), &[1], 1, &mut Honest).unwrap();
    let cfg = h.sim.cfg.clone();
    let slot = Slot { chain_id: 5, epoch: 1, round: 1, outcome: 0 };
    let (entry, path, count) = h.pool.inclusion_proof(slot).unwrap();
    let anchor = h.pool.anchor(slot).unwrap().clone();
    let (anchor_path, _) = h.pool.anchor_proof(slot).unwrap();
    let shares: Vec<Share> = (0..n).map(|v| h.pool.validator_share(slot, v).unwrap()).collect();
    let digest = [9u8; 32];
    let alpha = |v: usize| F((v + 1) as u16);
    let corrupt = [0usize, 1, 2];
    let mut rng = Rng::new();
    for trial in 0..4 {
        let c = rng.nonzero();
        // Zero on both slots and on honest 3 and 4: degree 4 = f + ell_s - 1.
        let delta = |x: F| c * x * (x + F(1)) * (x - alpha(3)) * (x - alpha(4));
        let common = rng.below(p.blocks());
        let vote = |v: usize| {
            let mut data = shares[v].fields().to_vec();
            if corrupt.contains(&v) {
                let block = if trial % 2 == 0 { common } else { rng.below(p.blocks()) };
                data[block] = data[block] + if trial % 2 == 0 { delta(alpha(v)) } else { F(1) };
            }
            release_ratify(&h, v, 1, digest, slot, &shares[v].with_fields(data))
        };
        let votes: Vec<pqtr_bft::msg::Ratify> = (0..n).map(vote).collect();
        let evidence = |accused: usize| InvalidShareEvidence { pool_entry: entry.clone(), entry_path: path.clone(), pool_count: count, anchor: anchor.entry(accused).unwrap(), anchor_path: anchor_path.clone(), accused: votes[accused].clone() };
        for v in 0..n {
            let want = corrupt.contains(&v).then_some(v);
            assert_eq!(evidence(v).verify(p, &h.pool.root(), &h.pool.anchor_root(), &cfg), want, "validator {v}, trial {trial}");
        }
        // The release from all ten names exactly the three and gives the key.
        let all: Vec<Share> = votes.iter().map(|r| crate::bft::released_share(p, &cfg, r, slot).unwrap()).collect();
        let rep = p.release_attributed(&entry.ek, &anchor, &all).unwrap();
        assert_eq!(rep.bad_validators, corrupt.to_vec());
        assert_eq!(&rep.dk[..], &p.release(&entry.ek, &anchor, &shares).unwrap()[..]);
    }
}

// ============================================================================
// Pools of packed keys
// ============================================================================

/// Proactive refresh of packed shares adds a sharing that is zero on every slot of a block. The
/// key and its public entry stay, every share changes, and a dealer whose mask is not zero is
/// blamed: with a constant added (nonzero on both slots), and with a multiple of `X` added, which is
/// zero at slot 0 and not at slot 1 (a check of the first slot alone would pass it and the refresh
/// would destroy the key). Cross-committee resharing of packed shares is refused.
#[test]
fn packed_refresh_keeps_keys_and_needs_zero_on_every_slot() {
    use crate::pool::KeyPool;
    use pqtr_core::Slot;
    let p = pk(10, 2, 2);
    let slot = Slot { chain_id: 2, epoch: 1, round: 1, outcome: 0 };
    for variant in 0..2 {
        let mut pool = KeyPool::generate(p, BeaconValue([4; 32]), &[slot], &mut Honest).unwrap();
        let entry = pool.public_entry(slot).unwrap();
        let before: Vec<Share> = (0..10).map(|v| pool.validator_share(slot, v).unwrap()).collect();
        let dk = p.release(&entry.ek, pool.anchor(slot).unwrap(), &before).unwrap();
        let corrupt = BTreeSet::from([1usize]);
        let mut adv = adversary(&[1], |ctx, _p, mut out| {
            if ctx.round == Round::Deal {
                for (to, body) in out.p2p.iter_mut() {
                    body[0] = body[0] + if variant == 0 { F(5) } else { F(5) * F((*to + 1) as u16) };
                }
            }
            out
        });
        let report = pool.proactive_refresh(&mut adv).unwrap();
        assert_blame_sound(&report, &corrupt);
        assert_eq!(report.attempts[0].reason, Some(AbortReason::Check(CheckFailure::NonZero { family: 0, target: 0 })), "variant {variant}");
        assert_eq!(report.attempts[0].dispute.blamed, corrupt);
        let after: Vec<Share> = (0..10).filter_map(|v| pool.validator_share(slot, v)).collect();
        assert_eq!(after.len(), 9);
        assert!(after.iter().all(|s| s.fields() != before[s.index()].fields()));
        assert_eq!(&p.release(&entry.ek, pool.anchor(slot).unwrap(), &after).unwrap()[..], &dk[..]);
        assert!(matches!(pool.reshare_to(pk(10, 2, 2), &mut Honest), Err(GenError::PackedReshare)));
    }
}

/// Unconditional packed late-corruption soundness (`docs/horizon/04-precoin-commitment.md`
/// Theorem 3, §4.2) and exact byte overhead per validator per key.
///
/// Setup: all 10 members commit honestly in `Round::Commit` (after dealer 0 dealt off-polynomial
/// errors onto members `S_late = {1, 2}` across degrees `D`, `Ds`, and `Dc`, so on the remaining
/// 7 members `{3..10}` the shares lie on one polynomial of degree `<= Dc`, while on `H_c = {1..10}`
/// they do not). After `Coin(0)..Coin(2)` are revealed, the adversary corrupts `S_late = {1, 2}`
/// late and replaces the check values of `{0, 1, 2}` with the exact evaluations of the degree-`D`,
/// degree-`Ds`, and degree-`Dc` polynomials interpolated through `{3..10}` — passing every
/// polynomial check `open(0..10 + keys)` that an unbound protocol runs!
///
/// With pre-coin check binding, honest committers `{1, 2}` cannot open any altered check vector
/// against their `Round::Commit` roots, so `packed::check_values` rejects with
/// `CheckFailure::Packed(PackedCheck::PrecoinBinding)`.
#[test]
fn late_corruption_cannot_forge_bound_packed_checks_and_overhead_measured() {
    use crate::sharing::dot_base_ext;
    let plan = fixed().keygen_plan_packed(
        random32(),
        &[random32(), random32()],
        (0..10).collect(),
        3,
        BTreeSet::new(),
    );
    let pk_lay = plan.packed();

    // Inject off-polynomial errors onto honest committers {1, 2} in Round::Deal before Commit,
    // while {1, 2} execute Round::Commit honestly.
    let mut parties: Vec<Party<'_>> = plan
        .participants()
        .into_iter()
        .map(|p| Party::new(&plan, p, random32()))
        .collect();
    let mut chain = Chain::default();
    let mut boxes: BTreeMap<(Round, Pid), BTreeMap<Pid, Vec<F>>> = BTreeMap::new();
    for round in plan.sequence() {
        if matches!(round, Round::Complain(_) | Round::Answer(_)) {
            chain.finalize(round);
            continue;
        }
        let mut outs = Vec::new();
        for party in parties.iter_mut() {
            let me = party.me;
            outs.push((
                me,
                party.step(
                    round,
                    &|r| boxes.get(&(r, me)).cloned().unwrap_or_default(),
                    &chain,
                ),
            ));
        }
        for (from, mut out) in outs {
            if round == Round::Deal && from == 0 {
                // Corrupt dealer 0 perturbs shares sent ONLY to {1, 2} across degree D
                // (`FTILE` reduced blind), degree Ds (`FTILE` stored blind), and degree Dc
                // (`FTILE` input blind + `FTM` t_hat), leaving {3..10} on clean polynomials.
                for &late_j in &[1usize, 2usize] {
                    if let Some((_, body)) = out.p2p.iter_mut().find(|(to, _)| *to == late_j) {
                        for (fam, comp, obj) in [
                            (FTILE, pk_lay.ell_s, pk_lay.tiles),
                            (FTILE, 2 * pk_lay.ell_s, pk_lay.tiles),
                            (FTILE, 0, pk_lay.tiles),
                            (FTM, 0, 0),
                        ] {
                            if let Some(at) = pk_lay.deal_offset(0, late_j, fam, comp, obj) {
                                body[at] = body[at] + F(17);
                            }
                        }
                    }
                }
            }
            for (to, body) in out.p2p {
                boxes.entry((round, to)).or_default().insert(from, body);
            }
            if let Some(body) = out.post {
                chain.push(Post { round, from, body });
            }
        }
        chain.finalize(round);
    }

    // Without late corruption, the off-polynomial errors on {1, 2} fail the checks directly.
    assert!(packed::check_values(&plan, pk_lay, &chain).is_err());

    // Now the adversary corrupts {1, 2} AFTER all coins are revealed and fits {0, 1, 2}'s check
    // vectors onto the unique polynomials of degrees [ell-1, 2*ell-2, Dc, D, Ds, Dc, D, D, D, f, Ds, Ds]
    // defined by the remaining 7 honest parties {3..10}.
    let clean: Vec<usize> = (3..10).collect();
    let degrees = [
        pk_lay.ell - 1,
        2 * pk_lay.ell - 2,
        pk_lay.dc,
        pk_lay.d,
        pk_lay.ds,
        pk_lay.dc,
        pk_lay.d,
        pk_lay.d,
        pk_lay.d,
        pk_lay.f,
        pk_lay.ds,
        pk_lay.ds,
    ];
    let clean_vals: Vec<Vec<Ext>> = clean
        .iter()
        .map(|&j| match chain.get(Round::Check, j) {
            Some(PostBody::Check { values, .. }) => values.clone(),
            _ => panic!(),
        })
        .collect();
    let mut forged_chain = Chain::default();
    for post in &chain.posts {
        if post.round != Round::Check {
            forged_chain.push(post.clone());
        }
    }
    for j in 0..10usize {
        let orig = match chain.get(Round::Check, j) {
            Some(PostBody::Check { values, proof, .. }) => (values.clone(), proof.clone()),
            _ => panic!(),
        };
        let body = if j <= 2 {
            let mut fitted = orig.0;
            for (vi, &deg) in degrees.iter().enumerate() {
                let xs: Vec<F> = clean[..deg + 1].iter().map(|&h| pk_lay.alpha[h]).collect();
                let ys: Vec<Ext> = (0..deg + 1).map(|i| clean_vals[i][vi]).collect();
                fitted[vi] = dot_base_ext(&interpolate(&xs, &[pk_lay.alpha[j]]), &ys);
            }
            // Verify that `fitted` really passes every polynomial check on {0..10}!
            // Even if late-corrupted {1, 2} recompute `q` for `fitted`, their committed columns at
            // `Round::Commit` bind their original witness, so `PrecoinBinding` rejects!
            let mut bad_proof = orig.1.unwrap();
            let coins = pk_lay.all_check_coins(&plan, &forged_chain).unwrap();
            let transcript = pk_lay.precoin_transcript(&plan.session, &coins);
            let root = pk_lay.precoin_root(&forged_chain, j).unwrap();
            let bound = pk_lay.bound_check_slice(&fitted, bad_proof.extra[0]);
            let rho = crate::ligero::binding_weights(&plan.session, j, &root, &transcript, &bound);
            let target = bound.iter().zip(&rho).fold(Ext::ZERO, |a, (&v, &r)| a + v * r);
            let cur_sum = (bad_proof.q[0] + bad_proof.q[128] + bad_proof.q[256])
                .scale(F(crate::ligero::L_SLOTS as u16));
            let diff = (target - cur_sum).scale(F(crate::ligero::L_SLOTS as u16).inv());
            bad_proof.q[0] = bad_proof.q[0] + diff;
            PostBody::Check {
                values: fitted,
                complaint: false,
                proof: Some(bad_proof),
            }
        } else {
            PostBody::Check {
                values: orig.0,
                complaint: false,
                proof: orig.1,
            }
        };
        forged_chain.push(Post {
            round: Round::Check,
            from: j,
            body,
        });
    }
    forged_chain.finalize(Round::Check);
    assert_eq!(
        packed::check_values(&plan, pk_lay, &forged_chain),
        Err(CheckFailure::Packed(PackedCheck::PrecoinBinding)),
        "late-corrupted check vector across D, Ds, Dc must be rejected by pre-coin binding"
    );

    // Exact byte overhead per validator per key at n = 100 (ell = 12, ell_s = 8) for 64 and 96 keys.
    let p100 = Params::packed(100).unwrap();
    for keys in [64usize, 96usize] {
        let lay = p100.packed_layout(keys).unwrap();
        let w = lay.precoin_witness_len();
        let (_, pc) = crate::ligero::PrecoinState::commit(&[9; 32], 0, &[5; 32], &vec![F(1); w]);
        let bound = vec![Ext::ONE; 8 + keys];
        let coeffs = vec![Ext::ONE; w];
        let mut op = pc.open(&[9; 32], 0, &[7; 32], &bound, &coeffs);
        op.extra = vec![Ext::ONE, Ext::ONE];
        let total_bytes = 32 + op.wire_bytes();
        let generated_keys = lay.chunks * lay.ell;
        eprintln!(
            "packed pre-coin binding (n=100, ell=12, ell_s=8, requested={keys}, generated={generated_keys}): W={w}, total={total_bytes} B ({:.1} B/requested key, {:.1} B/generated key)",
            total_bytes as f64 / keys as f64,
            total_bytes as f64 / generated_keys as f64,
        );
        // Must stay compact (< 700 B/requested key at 64 keys, ~460 B/key at 96 keys).
        assert!(total_bytes / generated_keys < 620);
    }
}
