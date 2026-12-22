//! Tests that came out of the cold audit of the packed mode (2026-12-22): the release cases it
//! found, one test for each check the earlier suite could not tell from a broken one, and the
//! rules that changed because of it (complaints answered inside a session, absent against slashed).
use super::tests::*;
use super::tests_packed::*;
use super::*;
use crate::{
    field::{F, Q},
    packed::{self, FMASK, PackedCheck, SEED_LEN},
    ext::EXT_DEG,
    protocol::{AbortReason, CheckFailure, Outgoing, PostBody, Round},
    release::validate_short_s_and_e,
    sharing::{dot, interpolate, parties, random, slot_points},
};
use libcrux_ml_kem::mlkem768 as kem;
use std::collections::BTreeSet;

/// A stock ML-KEM-768 key, its `ŝ` shared in packed blocks for `p` by a trusted dealer.
fn synthetic_packed_key(p: Params) -> ([u8; 1184], Vec<Share>, Vec<F>) {
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).unwrap();
    let kp = kem::generate_key_pair(seed);
    let ek: [u8; 1184] = *kp.pk();
    let mut s_hat = vec![F(0); 768];
    assert!(crate::ring::decode_canonical(&kp.sk()[..1152], &mut s_hat));
    let (n, f, w) = (p.n(), p.f(), p.stored_width());
    let mut def = slot_points(w);
    def.extend_from_slice(&parties(n)[..f]);
    let m = interpolate(&def, &parties(n));
    let mut data = vec![Vec::with_capacity(p.blocks()); n];
    for b in 0..p.blocks() {
        let mut vals = s_hat[b * w..(b + 1) * w].to_vec();
        vals.extend_from_slice(&random(f));
        for (j, row) in m.chunks_exact(def.len()).enumerate() {
            data[j].push(dot(row, &vals));
        }
    }
    let shares = data.into_iter().enumerate().map(|(j, d)| Share::from_raw(j, d)).collect();
    (ek, shares, s_hat)
}

/// Votes for release: validators `silent` are absent, validators `wrong` vote a share that is off
/// in every block, the others vote their share.
fn votes_with(shares: &[Share], silent: &[usize], wrong: &[usize]) -> Vec<Share> {
    shares
        .iter()
        .filter(|s| !silent.contains(&s.index()))
        .map(|s| {
            let v = s.index();
            let mut d = s.fields().to_vec();
            if wrong.contains(&v) {
                d.iter_mut().enumerate().for_each(|(r, x)| *x = *x + F(((r * 7 + v) % 3328 + 1) as u16));
            }
            Share::from_raw(v, d)
        })
        .collect()
}

/// Audit P0-1. Default widths at `n = 100` (`f = 33`, stored degree 40). All 67 honest validators
/// vote; of the corrupt ones 6 are silent (or were excluded at generation and hold no share) and 27
/// vote wrong. Unique decoding covers 26 errors among 94 votes, and an agreement of `94 - 33 = 61`
/// is below every list radius (`61^2 < 94 * 40`), although 67 votes agree. The release used to ask
/// for 61 and fail. Then the sweep: every way to divide the `f` corrupt validators into silent
/// and wrong, and some with fewer than `f` faults. The key is always released and exactly the
/// wrong voters are named.
#[test]
fn release_with_every_honest_vote_succeeds_however_the_corrupt_divide() {
    let p = Params::packed(100).unwrap();
    assert_eq!((p.f(), p.width(), p.stored_width(), p.degree()), (33, 12, 8, 40));
    let (ek, shares, _) = synthetic_packed_key(p);
    let true_dk = p.release(&ek, &shares).expect("all shares release");
    let check = |silent: usize, wrong: usize| {
        // Corrupt 0..silent are silent, the next `wrong` vote wrong, the rest of the 100 vote right.
        let votes = votes_with(&shares, &(0..silent).collect::<Vec<_>>(), &(silent..silent + wrong).collect::<Vec<_>>());
        let rep = p.release_attributed(&ek, &votes).unwrap_or_else(|e| panic!("{silent} silent, {wrong} wrong: {e:?}"));
        assert_eq!(&rep.dk[..], &true_dk[..]);
        assert_eq!(rep.bad_validators, (silent..silent + wrong).collect::<Vec<_>>(), "{silent} silent, {wrong} wrong");
    };
    check(6, 27);
    check(5, 28);
    for silent in 0..=33 {
        check(silent, 33 - silent);
    }
    for (silent, wrong) in [(0, 0), (0, 13), (3, 20), (10, 10), (20, 5)] {
        check(silent, wrong);
    }
    // The wrong votes on one other polynomial per block (a codeword of their own), 6 silent.
    let other: Vec<Vec<F>> = (0..p.blocks()).map(|_| random(p.degree() + 1).to_vec()).collect();
    let mut votes = votes_with(&shares, &(0..6).collect::<Vec<_>>(), &[]);
    for v in votes.iter_mut().filter(|v| v.index() < 33) {
        let x = F((v.index() + 1) as u16);
        *v = Share::from_raw(v.index(), other.iter().map(|c| c.iter().rev().fold(F(0), |acc, &c| acc * x + c)).collect());
    }
    let rep = p.release_attributed(&ek, &votes).unwrap();
    assert_eq!(&rep.dk[..], &true_dk[..]);
    assert_eq!(rep.bad_validators, (6..33).collect::<Vec<_>>());
}

/// Audit P2-1. A wrong column that agrees with the true codeword in the one combination that is
/// list decoded (probability `1/3329`) sits in the candidate's agreeing set. The rows are decoded
/// from that set within its unique radius, so the column is corrected and named like any other
/// wrong one; the candidate used to be thrown away. Here the agreeing set is handed over with
/// such columns in it: two among thirteen at degree 6 (radius 3), then four (beyond the radius).
#[test]
fn a_wrong_column_hidden_in_the_decoded_combination_is_corrected() {
    let p = pk(16, 3, 2);
    let d = p.degree();
    assert_eq!(d, 6);
    let out = p.generate_keys(&[random32()], &mut Honest).unwrap();
    let key = &out.keys[0];
    let wrong = [0usize, 1, 2, 3];
    let votes = votes_with(&key.shares, &[], &wrong);
    let xs: Vec<F> = votes.iter().map(|v| F((v.index() + 1) as u16)).collect();
    let cols: Vec<&[F]> = votes.iter().map(|v| v.fields()).collect();
    let truth = crate::release::decode_agreeing(&xs, d, &slot_points(2), &cols, &(4..16).collect::<Vec<_>>(), &key.ek).unwrap();
    assert_eq!(truth.1, (4..16).collect::<BTreeSet<_>>());
    assert!(validate_short_s_and_e(&key.ek, &mut truth.0.clone()).is_ok());
    // Columns 0 and 1 hide among the eleven right ones 5..16.
    let agree: Vec<usize> = [0usize, 1].into_iter().chain(5..16).collect();
    let (rows, good) = crate::release::decode_agreeing(&xs, d, &slot_points(2), &cols, &agree, &key.ek).expect("two hidden columns are within the radius of thirteen");
    assert_eq!(rows, truth.0);
    assert_eq!(good, (5..16).collect::<BTreeSet<_>>());
    // Four hidden among thirteen are beyond it: no rows, and the caller draws new weights.
    let agree: Vec<usize> = (0..4).chain(7..16).collect();
    assert!(crate::release::decode_agreeing(&xs, d, &slot_points(2), &cols, &agree, &key.ek).is_none_or(|(rows, _)| rows != truth.0));
}

/// Audit P2-2. The limits of release as the decoder is built (multiplicity at most 24): with `f`
/// wrong votes it needs 96 of 100 and 1,904 of 2,000 votes; `with_widths` refuses stored widths at
/// which `f` wrong votes among all `n` would need a larger multiplicity; and every `n` has default
/// widths, with a multiplicity of 4 at most.
#[test]
fn stated_release_limits_and_admitted_widths_are_the_decoders() {
    use crate::{gs::gs_params, release::MAX_MULTIPLICITY};
    let fewest_votes = |n: usize| {
        let p = Params::packed(n).unwrap();
        let (f, d) = (p.f(), p.degree());
        // m votes, f of them wrong: unique decoding, or list decoding at agreement m - f.
        (d + 1..=n).find(|&m| 2 * f + d + 1 <= m || gs_params(m, d, m - f, MAX_MULTIPLICITY).is_some()).unwrap()
    };
    assert_eq!([fewest_votes(100), fewest_votes(2000)], [96, 1904]);
    // The inequality (n - f)^2 > n (f + ell_s - 1) holds for both, at multiplicities 30 and 26.
    for (n, ell, ell_s) in [(200, 24, 24), (200, 32, 24)] {
        let f = (n - 1) / 3;
        assert!((n - f) * (n - f) > n * (f + ell_s - 1) && gs_params(n, f + ell_s - 1, n - f, MAX_MULTIPLICITY).is_none());
        assert!(Params::with_widths(n, ell, ell_s).is_none(), "({n}, {ell}, {ell_s}) is not decodable by the release as built");
    }
    assert!(Params::with_widths(200, 24, 16).is_some());
    let mut worst = 0;
    for n in 4..=3328usize {
        let p = Params::packed(n).unwrap_or_else(|| panic!("no default widths at n = {n}"));
        let f = (n - 1) / 3;
        let first_choice = (1..=f / 3 + 1).rev().find(|w| 768 % w == 0).unwrap();
        assert!(p.width() == first_choice || (n >= 3074 && p.width() < first_choice && n + p.width() <= 3329), "n = {n}: width {}", p.width());
        if p.stored_width() > 1 {
            worst = worst.max(gs_params(n, p.degree(), n - f, MAX_MULTIPLICITY).unwrap().0);
        }
    }
    assert_eq!(worst, 4);
    assert_eq!([3073, 3074, 3137, 3138, 3328].map(|n| Params::packed(n).unwrap().width()), [256, 192, 192, 128, 1]);
}

/// Release at `n = 2000` with the default widths (`f = 666`, stored degree 793, six blocks per
/// vote): all 666 corrupt validators vote wrong; then 110 are silent and 556 vote wrong, which is
/// inside the window in which the release used to fail (97 to 125 silent).
#[test]
fn release_at_n_2000_against_f_wrong_votes_and_against_silent_plus_wrong() {
    let p = Params::packed(2000).unwrap();
    assert_eq!((p.f(), p.stored_width(), p.degree(), p.blocks()), (666, 128, 793, 6));
    let (ek, shares, _) = synthetic_packed_key(p);
    let all: Vec<Share> = shares.to_vec();
    let true_dk = p.release(&ek, &all).unwrap();
    for (silent, wrong) in [(0usize, 666usize), (110, 556)] {
        let votes = votes_with(&shares, &(0..silent).collect::<Vec<_>>(), &(silent..silent + wrong).collect::<Vec<_>>());
        let t0 = std::time::Instant::now();
        let rep = p.release_attributed(&ek, &votes).unwrap_or_else(|e| panic!("{silent} silent, {wrong} wrong: {e:?}"));
        eprintln!("release at n = 2000, {silent} silent and {wrong} wrong: {:.1} s", t0.elapsed().as_secs_f64());
        assert_eq!(&rep.dk[..], &true_dk[..]);
        assert_eq!(rep.bad_validators, (silent..silent + wrong).collect::<Vec<_>>());
    }
}

/// Free aborts. Each attempt, one corrupt party withholds its deal from one honest party it has
/// no dispute with yet. The replay finds a disputed pair and blames nobody.
#[test]
fn audit_free_aborts_by_disputed_pairs() {
    let p = fixed();
    let corrupt = [0usize, 1, 2];
    let plan: Vec<(Pid, Pid)> = corrupt.iter().flat_map(|&c| [3usize, 4, 5].map(|h| (c, h))).collect();
    let mut sessions: Vec<pqtr_core::Hash> = Vec::new();
    let mut adv = adversary(&corrupt, |ctx, me, mut out: Outgoing| {
        if !sessions.contains(&ctx.plan.session) {
            sessions.push(ctx.plan.session);
        }
        let attempt = sessions.iter().position(|s| *s == ctx.plan.session).unwrap();
        if ctx.round == Round::Deal
            && let Some(&(c, h)) = plan.get(attempt)
            && c == me
        {
            let at = out.p2p.iter().position(|(to, _)| *to == h).unwrap();
            let m = out.p2p.remove(at);
            out.withheld.push(m);
        }
        out
    });
    let out = p.generate_keys(&[random32(), random32()], &mut adv).unwrap();
    let set: BTreeSet<Pid> = corrupt.iter().copied().collect();
    assert_blame_sound(&out.report, &set);
    eprintln!("AUDIT free aborts at n=10, f=3: attempts {}, excluded {:?}, slashed {:?}, pairs {}", out.report.attempts.len(), out.report.excluded, out.report.slashed, out.report.pairs.len());
    assert_eq!(out.report.attempts.len(), 10, "f^2 = 9 aborted sessions, then one that completes");
    assert!(out.report.excluded.is_empty() && out.report.slashed.is_empty(), "nobody pays for nine aborted sessions");
}

/// Storage king 0 shifts slot 0 of the first reduced row of two of its tiles by +5 and -5 (each a
/// polynomial of degree < ell, so every degree holds). Only weights that differ per tile see it.
#[test]
fn audit_cross_tile_cancellation_is_caught() {
    let (out, _) = run(fixed(), 2, &[0], |ctx, me, mut out| {
        let pk = ctx.plan.packed();
        if first(ctx) && ctx.round == Round::TReturn && me == 0 {
            let per = pk.ell_s + pk.ell;
            add_to_slot(pk, &mut out.p2p, 0, 0, F(5));
            add_to_slot(pk, &mut out.p2p, per, 0, F(0) - F(5));
        }
        out
    });
    assert_caught(&out, PackedCheck::Storage, &[0]);
}

/// The same within one tile: rows 0 and 1 of tile 0, slot 0, by +5 and -5.
#[test]
fn audit_cross_row_cancellation_in_a_tile_is_caught() {
    let (out, _) = run(fixed(), 2, &[0], |ctx, me, mut out| {
        let pk = ctx.plan.packed();
        if first(ctx) && ctx.round == Round::TReturn && me == 0 {
            add_to_slot(pk, &mut out.p2p, 0, 0, F(5));
            add_to_slot(pk, &mut out.p2p, 1, 0, F(0) - F(5));
        }
        out
    });
    assert_caught(&out, PackedCheck::Storage, &[0]);
}

/// A party commits to shares of t̂ shifted by +1 on row 0 and -1 on row 1, posts its true
/// fingerprint, and opens what it committed to. Only fingerprint weights that differ per row
/// tell the opening from the true one; then the king drops it and the key is right.
#[test]
fn audit_cancelling_shift_of_committed_t_hat_is_dropped() {
    let mut wrong: Option<Vec<F>> = None;
    let (out, _) = run(fixed(), 2, &[0], |ctx, me, mut out| {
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
                body[SEED_LEN + EXT_DEG] = body[SEED_LEN + EXT_DEG] + F(1);
                body[SEED_LEN + EXT_DEG + 1] = body[SEED_LEN + EXT_DEG + 1] - F(1);
                let Some(PostBody::Commits(c)) = out.post.as_mut() else { panic!() };
                c[0] = packed::opening_commitment(&ctx.plan.session, me, &body);
                wrong = Some(body);
            }
            Round::OSend => out.p2p[0].1 = wrong.clone().unwrap(),
            Round::ChainOpen => out.post = Some(PostBody::Fields(wrong.clone().unwrap())),
            _ => {}
        }
        out
    });
    assert_eq!(out.report.attempts.len(), 1);
}

/// Collector 0 lies about the roots of slot 0 of two live rows so that the errors of `C^2 - x^2`
/// are +d and -d, with `U = 1 / C` on both (so the public-data check holds). Only square weights
/// that differ per row see it.
#[test]
fn audit_cancelling_square_errors_are_caught() {
    let (out, _) = run(fixed(), 2, &[0], |ctx, _me, mut out| {
        let pk = ctx.plan.packed();
        if first(ctx) && ctx.round == Round::Roots {
            let (ma, ua, ca) = live_row(pk, &out.p2p, 3);
            let (mb, ub, cb) = live_row(pk, &out.p2p, ma + 1);
            let root = |y: F| canonical_root_inv(y).map(F::inv);
            let (d, ra, rb) = (1..Q).find_map(|d| Some((d, root(ca[0] * ca[0] + F(d))?, root(cb[0] * cb[0] - F(d))?))).unwrap();
            assert!(d != 0);
            add_to_slot(pk, &mut out.p2p, 2 * ma + 1, 0, ra - ca[0]);
            add_to_slot(pk, &mut out.p2p, 2 * ma, 0, ra.inv() - ua[0]);
            add_to_slot(pk, &mut out.p2p, 2 * mb + 1, 0, rb - cb[0]);
            add_to_slot(pk, &mut out.p2p, 2 * mb, 0, rb.inv() - ub[0]);
        }
        out
    });
    assert_caught(&out, PackedCheck::Squares, &[0]);
}

/// The collector of the spare rows (member 9 here) posts a wrong square for one spare slot.
#[test]
fn audit_wrong_spare_square_is_caught() {
    let (out, _) = run(fixed(), 2, &[9], |ctx, me, mut out| {
        let pk = ctx.plan.packed();
        if first(ctx) && ctx.round == Round::Announce {
            assert!(pk.collectors.iter().any(|c| pk.mem[c.king] == me && !c.spare.is_empty()));
            let Some(PostBody::Fields(v)) = out.post.as_mut() else { panic!() };
            let last = v.len() - 1;
            // Another nonzero square.
            let y = v[last];
            v[last] = (1..Q).map(|c| F(c) * F(c)).find(|&s| s != y).unwrap();
        }
        out
    });
    assert_caught(&out, PackedCheck::Squares, &[9]);
}

/// The square masks are of full degree `2D - ell`: with fewer free coefficients a collector that
/// knows `Z` solves for the mask and reads `x^2` as a polynomial, which gives every sign of a row
/// up to one common sign.
#[test]
fn audit_square_masks_are_of_full_degree() {
    let plan = fixed().keygen_plan_packed(random32(), &[random32(), random32()], (0..10).collect(), 3, BTreeSet::new());
    let pk = plan.packed();
    let (parties, _chain) = drive(&plan, Round::Square);
    let c = &pk.collectors[0];
    let deg = 2 * pk.d - pk.ell;
    let xs: Vec<F> = c.basis.iter().map(|&j| pk.alpha[j]).collect();
    let r: Vec<F> = c.basis.iter().map(|&j| parties[j].pk.as_deref().unwrap().ext[FMASK][0][0]).collect();
    let on = |d: usize| {
        let rest = interpolate(&xs[..d + 1], &xs[d + 1..]);
        rest.chunks(d + 1).zip(&r[d + 1..]).all(|(row, &v)| dot(row, &r[..d + 1]) == v)
    };
    assert!(on(deg), "the mask is above its degree");
    assert!(!on(deg - 1), "the mask is not of full degree {deg}");
}

/// A check abort that only a complaint flag reports: a level king withholds its return from one
/// honest party. (What the complaint flag is for.)
#[test]
fn audit_withheld_king_return_aborts() {
    let (out, set) = run(fixed(), 2, &[0], |ctx, me, mut out| {
        if first(ctx) && ctx.round == Round::MulReturn(0) && me == 0 {
            let at = out.p2p.iter().position(|(to, _)| *to == 7).unwrap();
            let m = out.p2p.remove(at);
            out.withheld.push(m);
        }
        out
    });
    assert!(out.report.attempts.len() >= 2, "a withheld return must abort the attempt");
    assert!(matches!(out.report.attempts[0].reason, Some(AbortReason::Check(CheckFailure::Complaint(_) | CheckFailure::Packed(_)))));
    assert!(out.report.pairs.iter().all(|(a, b)| set.contains(a) || set.contains(b)));
}

/// Collector 0 scales `U` on slot 0 of two live rows by `1 + e` and `1 - e` (degree < ell, `C`
/// untouched, so the squares hold). `U C - 1` is then `+e` and `-e` on that slot: only weights
/// that differ per row see it.
#[test]
fn audit_cancelling_root_product_errors_are_caught() {
    let (out, _) = run(fixed(), 2, &[0], |ctx, _me, mut out| {
        let pk = ctx.plan.packed();
        if first(ctx) && ctx.round == Round::Roots {
            let (ma, ua, _) = live_row(pk, &out.p2p, 3);
            let (mb, ub, _) = live_row(pk, &out.p2p, ma + 1);
            add_to_slot(pk, &mut out.p2p, 2 * ma, 0, F(7) * ua[0]);
            add_to_slot(pk, &mut out.p2p, 2 * mb, 0, F(0) - F(7) * ub[0]);
        }
        out
    });
    assert_caught(&out, PackedCheck::RootProduct, &[0]);
}

/// Storage king 0 shifts stored slot 0 of the columns of keys 0 and 1 of one tile by +5 and -5.
#[test]
fn audit_cross_column_cancellation_is_caught() {
    let (out, _) = run(fixed(), 2, &[0], |ctx, me, mut out| {
        let pk = ctx.plan.packed();
        if first(ctx) && ctx.round == Round::TReturn && me == 0 {
            let ell_s = pk.ell_s;
            for (j, (_, body)) in out.p2p.iter_mut().enumerate() {
                body[ell_s] = body[ell_s] + F(5) * pk.e_s[j * ell_s];
                body[ell_s + 1] = body[ell_s + 1] - F(5) * pk.e_s[j * ell_s];
            }
        }
        out
    });
    assert_caught(&out, PackedCheck::Storage, &[0]);
}

/// Storage king 0 adds to one stored column a polynomial that is zero on the stored slots and of
/// degree `Ds + 2` (still fixed by the honest shares). The stored block is then not of degree `Ds`.
#[test]
fn audit_stored_column_above_its_degree_is_caught() {
    let (out, _) = run(fixed(), 2, &[0], |ctx, me, mut out| {
        let pk = ctx.plan.packed();
        if first(ctx) && ctx.round == Round::TReturn && me == 0 {
            assert_eq!((pk.ds, pk.m() - pk.t - 1, pk.ell_s), (4, 6, 2));
            for (j, (_, body)) in out.p2p.iter_mut().enumerate() {
                let a = pk.alpha[j];
                body[pk.ell_s] = body[pk.ell_s] + a * (a + F(1)) * a.pow(4);
            }
        }
        out
    });
    assert_caught(&out, PackedCheck::Storage, &[0]);
}

/// The re-randomisers of t̂ are of full degree `Dc - ell`.
#[test]
fn audit_re_randomisers_are_of_full_degree() {
    let plan = fixed().keygen_plan_packed(random32(), &[random32(), random32()], (0..10).collect(), 3, BTreeSet::new());
    let pk = plan.packed();
    let (parties, _chain) = drive(&plan, Round::Square);
    let deg = pk.dc - pk.ell;
    let r: Vec<F> = parties.iter().map(|p| p.pk.as_deref().unwrap().ext[packed::FTM][0][0]).collect();
    let on = |d: usize| {
        let rest = interpolate(&pk.alpha[..d + 1], &pk.alpha[d + 1..]);
        rest.chunks(d + 1).zip(&r[d + 1..]).all(|(row, &v)| dot(row, &r[..d + 1]) == v)
    };
    assert!(on(deg) && !on(deg - 1), "the re-randomiser is not of degree exactly {deg}");
}

/// The fallback reads only authentic openings: a party forces it (no coin reveal) and posts an
/// opening that is not the committed one.
#[test]
fn audit_fallback_ignores_an_opening_that_is_not_the_committed_one() {
    let (out, set) = run(fixed(), 2, &[0], |ctx, _me, mut out| {
        let claim_coin = Round::Coin(ctx.plan.packed().claim_coin());
        if ctx.round == claim_coin {
            out.post = None;
        }
        if ctx.round == Round::ChainOpen {
            let Some(PostBody::Fields(v)) = out.post.as_mut() else { panic!("the fallback runs") };
            v[SEED_LEN + EXT_DEG] = v[SEED_LEN + EXT_DEG] + F(1);
        }
        out
    });
    assert_eq!(out.report.attempts.len(), 1);
    assert_eq!(out.report.slashed, set);
}

/// A longer fuzz than the suite's: `f` faulty parties in all, of which up to one is an honest
/// party that finality reaches late; the rest deviate at random in every round and in the dispute.
#[test]
fn audit_fuzz_with_late_parties() {
    let mut rng = Rng::new();
    let (mut aborted, mut fallback_slashed) = (0usize, 0usize);
    for trial in 0..24 {
        let (n, p) = match trial % 3 {
            0 => (10, pk(10, 2, 2)),
            1 => (13, pk(13, 2, 1).with_seeded_dealing(false)),
            _ => (16, pk(16, 3, 2)),
        };
        let n_late = trial % 2;
        let mut corrupt = BTreeSet::new();
        while corrupt.len() < p.f() - n_late {
            corrupt.insert(rng.below(n));
        }
        let mut late = BTreeSet::new();
        while late.len() < n_late {
            let q = rng.below(n);
            if !corrupt.contains(&q) {
                late.insert(q);
            }
        }
        let corrupt_v: Vec<Pid> = corrupt.iter().copied().collect();
        let mut arng = Rng::new();
        let aggressiveness = 1 + trial as u64 % 3;
        let inner = adversary(&corrupt_v, |ctx, party, out| fuzz_tamper(&mut arng, aggressiveness, n, ctx, party, out));
        let mut adv = Delaying { inner, late: late.clone() };
        let out = p.generate_keys(&[random32()], &mut adv).unwrap_or_else(|e| panic!("trial {trial}: {e:?}"));
        let r = &out.report;
        assert!(r.excluded.is_subset(&corrupt), "trial {trial}: excluded {:?}, corrupt {corrupt:?}", r.excluded);
        let faulty: BTreeSet<Pid> = corrupt.union(&late).copied().collect();
        assert!(r.slashed.is_subset(&faulty), "trial {trial}: slashed {:?}, corrupt {corrupt:?}, late {late:?}", r.slashed);
        assert!(r.pairs.iter().all(|(a, b)| corrupt.contains(a) || corrupt.contains(b)), "trial {trial}");
        for k in &out.keys {
            assert_key_ok(p, &k.ek, &k.shares, &corrupt);
        }
        aborted += r.attempts.len() - 1;
        fallback_slashed += r.slashed.intersection(&late).count();
    }
    eprintln!("fuzz with late parties: 24 sessions, aborted attempts {aborted}, honest late parties listed as slashed {fallback_slashed}");
}
