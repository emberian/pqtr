//! Tests that came out of the cold audit of the packed mode (2026-12-22): the release cases it
//! found, one test for each check the earlier suite could not tell from a broken one, and the
//! rules that changed because of it (complaints answered inside a session, absent against slashed).
use super::tests::*;
use super::tests_packed::*;
use super::*;
use crate::{
    field::{F, Q},
    packed::{self, FMASK, PackedCheck, SEED_LEN},
    ext::{EXT_DEG, Ext},
    protocol::{AbortReason, Plan, PostBody, Round},
    release::{validate_short_s_and_e, z_from_shared as z_of},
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
    // The rows of the randomness behind z: degree f, secret at 0.
    for _ in 0..crate::release::Z_ELEMS {
        let row = crate::sharing::shamir_shares(random(1)[0], &random(f), &parties(n));
        data.iter_mut().zip(row).for_each(|(d, v)| d.push(v));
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
        // (Their shares of the randomness behind z stay as they are.)
        let blocks = other.iter().map(|c| c.iter().rev().fold(F(0), |acc, &c| acc * x + c));
        *v = Share::from_raw(v.index(), blocks.chain(v.fields()[p.blocks()..].iter().copied()).collect());
    }
    let rep = p.release_attributed(&ek, &votes).unwrap();
    assert_eq!(&rep.dk[..], &true_dk[..]);
    assert_eq!(rep.bad_validators, (6..33).collect::<Vec<_>>());
}

/// What `f` corrupt voters can post once they have seen `f` right votes: votes of `voters` that are
/// right in every block of `ŝ` and lie, in every row of `r`, on the polynomial of degree `f`
/// through the shares of `through` (`f` validators) with `value` at 0.
fn forged_r_votes(p: Params, shares: &[Share], voters: &[usize], through: &[usize], value: F) -> Vec<Share> {
    assert_eq!(through.len(), p.f());
    let mut xs: Vec<F> = through.iter().map(|&j| F((j + 1) as u16)).collect();
    xs.push(F(0));
    voters
        .iter()
        .map(|&c| {
            let at = interpolate(&xs, &[F((c + 1) as u16)]);
            let mut data = shares[c].fields().to_vec();
            for i in p.blocks()..p.share_len() {
                let mut ys: Vec<F> = through.iter().map(|&j| shares[j].fields()[i]).collect();
                ys.push(value);
                data[i] = dot(&at, &ys);
            }
            Share::from_raw(c, data)
        })
        .collect()
}

/// The release condition, on both kinds of shares and at `n = 3f + 1`, `3f + 2` and `3f + 3`:
/// a key is released exactly when `2f + 1` of the votes present are right, whatever the other
/// votes are and however many validators are missing. With `e` wrong votes and `c` validators
/// missing that is `c + e <= n - 2f - 1` (`f` at `n = 3f + 1`): crashed, late and corrupt
/// validators together may number what a commit certificate tolerates, and no more. Below the
/// quorum nothing is released, and what is released is always the key fixed at generation.
///
/// The wrong votes here are the strongest there are against the shared randomness: right in
/// `ŝ`, and in `r` on polynomials through `f` right votes with a value of the voters' choice.
/// A second pass makes them wrong in every block as well.
#[test]
fn the_release_boundary_is_2f_plus_1_right_votes_in_both_modes() {
    for n in 4..=3328usize {
        let f = (n - 1) / 3;
        let (quorum, commit) = (2 * f + 1, pqtr_bft::roster::Powers::equal(n).unwrap().quorum() as usize);
        assert!(quorum <= commit && (quorum == commit) == (n == 3 * f + 1), "a commit certificate has at least a release quorum of signers (n = {n})");
    }
    let unpacked = |n: usize| Params::new(n).unwrap();
    for (p, is_packed) in [(unpacked(7), false), (unpacked(8), false), (unpacked(9), false), (Params::packed(31).unwrap(), true), (Params::packed(32).unwrap(), true)] {
        let (n, f) = (p.n(), p.f());
        assert_eq!(is_packed, p.stored_width() > 1);
        assert_eq!(p.release_quorum(), 2 * f + 1);
        let (ek, shares, _) = synthetic_packed_key(p);
        let true_dk = p.release(&ek, &shares).expect("all shares release");
        for wrong_blocks in [false, true] {
            // (List decoding of a board it cannot decode is slow: fewer cases of that kind.)
            let wrong_counts: Vec<usize> = if is_packed && wrong_blocks { vec![1, f] } else { (0..=f).collect() };
            for e in wrong_counts {
                for a in 0..=n - e {
                    // Validators 0..e vote wrong, the last `a` vote right, the rest are missing.
                    let wrong: Vec<usize> = (0..e).collect();
                    let right: Vec<usize> = (n - a..n).collect();
                    let mut votes: Vec<Share> = if a >= f {
                        forged_r_votes(p, &shares, &wrong, &right[..f], F(1234))
                    } else {
                        votes_with(&shares, &(e..n).collect::<Vec<_>>(), &wrong)
                    };
                    if wrong_blocks {
                        votes = votes_with(&votes, &[], &wrong);
                    }
                    votes.extend(right.iter().map(|&j| shares[j].clone()));
                    let case = format!("n = {n}, packed {is_packed}, {a} right, {e} wrong, wrong in the blocks {wrong_blocks}");
                    match p.release_attributed(&ek, &votes) {
                        Ok(rep) => {
                            assert!(a >= 2 * f + 1, "released below the quorum: {case}");
                            assert_eq!(&rep.dk[..], &true_dk[..], "{case}");
                            assert_eq!((rep.agreeing, rep.bad_validators), (a, wrong.clone()), "{case}");
                        }
                        Err(err) => {
                            // Packed shares that are wrong in the blocks also need the list decoder
                            // to reach the right votes; it does when every honest validator votes.
                            let decoder_may_fail = is_packed && wrong_blocks && a < n - f;
                            assert!(a < 2 * f + 1 || decoder_may_fail, "not released at the quorum ({err:?}): {case}");
                            let want = if votes.len() < 2 * f + 1 { ReleaseError::Insufficient } else { ReleaseError::Uncorrectable };
                            assert_eq!(err, want, "{case}");
                        }
                    }
                }
            }
        }
    }
}

/// Why the randomness behind `z` has to be fixed at generation, and a release may not take
/// whatever `r` the votes on the board happen to interpolate to.
///
/// `ek` binds `ŝ`, so a substituted `r` changes nothing for a valid ciphertext. It changes what
/// stock decapsulation returns for an invalid one, `J(z || c)`. A validator that knows in advance
/// which `z` the release will produce can post an invalid ciphertext with a body sealed under
/// that value. Under the key fixed at generation the transaction does not open. Under the key
/// with the substituted `z` it does, and that key passes every public check. The substitution
/// needs `f` corrupt votes placed after `f` honest ones, when the corrupt validators have read
/// every transaction of the slot: they would decide then whether their own transaction exists.
/// The code releases neither key from such a board.
#[test]
fn a_chosen_z_would_let_its_author_decide_at_release_whether_a_transaction_opens() {
    use crate::bft::SealedSlotTx;
    let p = Params::new(7).unwrap();
    let f = p.f();
    let (ek, shares, _) = synthetic_packed_key(p);
    let dk = p.release(&ek, &shares).unwrap();
    let slot = pqtr_core::Slot { chain_id: 1, epoch: 0, round: 5, outcome: 0 };
    // Before the release: the z to come, an invalid ciphertext, and a body under J(z' || c).
    let chosen = z_of(&[F(1234); crate::release::Z_ELEMS]);
    let mut c = [0u8; 1088];
    getrandom::fill(&mut c).unwrap();
    let mut rejection_key = [0u8; 32];
    pqtr_core::shake256(&[&chosen, &c], &mut rejection_key);
    let mut aead_key = [0u8; 32];
    pqtr_core::shake256(&[b"pqtr/mpc/v1/slot-body-key", &slot.encode(), &rejection_key], &mut aead_key);
    let tx = SealedSlotTx { slot, kem_ciphertext: c, sealed_body: pqtr_core::body::seal(&aead_key, &slot.encode(), b"buy").unwrap() };
    // Under the key fixed at generation it is not a transaction.
    assert!(tx.decapsulate_and_open(&dk).is_err());
    // The board of the substitution: f honest votes, then f corrupt ones fitted to them.
    let honest: Vec<usize> = (f..2 * f).collect();
    let mut board = forged_r_votes(p, &shares, &(0..f).collect::<Vec<_>>(), &honest, F(1234));
    board.extend(honest.iter().map(|&j| shares[j].clone()));
    assert_eq!(shared_r(p, &board), vec![F(1234); crate::release::Z_ELEMS], "every vote on the board lies on the substituted polynomials");
    // What a release without the quorum would give out from it: the same ŝ with the chosen z.
    let mut substituted = *dk;
    substituted[2368..].copy_from_slice(&chosen);
    assert!(crate::release::validate_dk_against_ek(&ek, &substituted).is_ok(), "nothing public tells the two keys apart");
    assert_eq!(tx.decapsulate_and_open(&substituted).unwrap(), b"buy");
    // A valid ciphertext does not depend on z.
    let (ct, ss) = kem::encapsulate(&kem::MlKem768PublicKey::from(ek), random32());
    for key in [*dk, substituted] {
        assert_eq!(kem::decapsulate(&kem::MlKem768PrivateKey::from(key), &ct), ss);
    }
    // The code releases nothing from that board, nor from it with one more honest vote; with
    // every honest vote it releases the key fixed at generation.
    assert_eq!(p.release(&ek, &board).err(), Some(ReleaseError::Insufficient));
    board.push(shares[2 * f].clone());
    assert_eq!(p.release(&ek, &board).err(), Some(ReleaseError::Uncorrectable));
    board.extend_from_slice(&shares[2 * f + 1..]);
    assert_eq!(&p.release(&ek, &board).unwrap()[..], &dk[..]);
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
    let cols: Vec<&[F]> = votes.iter().map(|v| &v.fields()[..p.blocks()]).collect();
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

/// Audit P1-1. A corrupt party that withholds a message used to end the session with a disputed
/// pair and no blame: `f^2` sessions for nothing (9 at `n = 10`). Now the recipient complains on
/// the chain and the sender has to post the message there.
/// 0. The audit's adversary, all at once: each corrupt party withholds its deal from three honest
///    parties and answers the complaints. No session is lost: one attempt, nine messages on the
///    chain, nine pairs, nobody excluded.
/// 1. The most sessions the adversary can end: one corrupt party per session leaves a complaint
///    unanswered. It is excluded from the chain alone (as silent: an unanswered complaint is an
///    omission, and nobody is slashed for it). `f = 3` aborted sessions, each paid for with a
///    member, and the fourth completes among the honest.
#[test]
fn a_withheld_message_costs_a_chain_post_or_a_validator_and_never_a_free_session() {
    let p = fixed();
    let corrupt = [0usize, 1, 2];
    let set: BTreeSet<Pid> = corrupt.iter().copied().collect();
    for variant in 0..2 {
        let mut adv = adversary(&corrupt, |ctx, me, mut out| {
            // Variant 1: in each session the corrupt member with the lowest index is the one that acts.
            let acts = variant == 0 || ctx.plan.committees[0].members.iter().find(|m| corrupt.contains(m)) == Some(&me);
            match ctx.round {
                Round::Deal if acts => {
                    for h in [3usize, 4, 5] {
                        let at = out.p2p.iter().position(|(to, _)| *to == h).unwrap();
                        let m = out.p2p.remove(at);
                        out.withheld.push(m);
                    }
                }
                Round::Answer(0) if acts => {
                    assert_eq!(out.relays.iter().map(|m| m.to).collect::<Vec<_>>(), vec![3, 4, 5], "the honest program answers every complaint");
                    if variant == 1 {
                        out.relays.remove(1);
                    }
                }
                _ => {}
            }
            out
        });
        let out = p.generate_keys(&[random32(), random32()], &mut adv).unwrap();
        assert_blame_sound(&out.report, &set);
        let r = &out.report;
        if variant == 0 {
            assert_eq!(r.attempts.len(), 1, "no session is lost");
            assert_eq!(r.pairs.len(), 9);
            assert!(r.excluded.is_empty() && r.slashed.is_empty());
            assert_eq!(r.traffic.by_round[&Round::Complain(0)].posts, 3 * 2 * 3, "three honest parties name three senders each");
            assert!(r.traffic.by_round[&Round::Answer(0)].posts > 0);
            assert_eq!(out.keys[0].shares.len(), 10);
        } else {
            assert_eq!(r.attempts.len(), 4, "f aborted sessions, then one that completes");
            for (i, a) in r.attempts[..3].iter().enumerate() {
                assert_eq!((a.reason.clone(), a.dispute.silent.clone(), a.dispute.blamed.len()), (Some(AbortReason::Unanswered), BTreeSet::from([i]), 0));
            }
            // Silence is no evidence: nobody is slashed. It still costs a seat each time, and
            // there are f seats to spend.
            assert_eq!((&r.excluded, &r.absent, r.slashed.len()), (&set, &set, 0), "every aborted session cost the adversary a member");
            assert_eq!(out.keys[0].shares.len(), 7);
        }
    }
}

/// The rule that keeps complaints from being free for ever: a party with complaints between it
/// and more parties than could be corrupt is excluded from the next session. Corrupt 0 complains
/// about every other member's deal (nine messages go on the chain), corrupt 1 ends the session by
/// withholding its coin. 0 is in nine pairs, every honest party in one: 0 is excluded with 1.
#[test]
fn a_party_that_complains_about_more_than_could_be_corrupt_is_excluded() {
    let (out, _) = run(fixed(), 2, &[0, 1], |ctx, me, mut out| {
        match ctx.round {
            Round::Complain(0) if me == 0 && first(ctx) => out.post = Some(PostBody::Complain((1..10).collect())),
            // Members 7, 8 and 9 send collector 0 no square shares. A complaint about a message
            // nobody is to send counts for nothing (they could not answer it).
            Round::Complain(1) if me == 0 && first(ctx) => out.post = Some(PostBody::Complain(vec![7, 8, 9])),
            Round::Coin(0) if me == 1 => out.post = None,
            _ => {}
        }
        out
    });
    let r = &out.report;
    assert_eq!(r.attempts.len(), 2);
    assert_eq!((r.attempts[0].reason.clone(), r.attempts[0].dispute.silent.clone()), (Some(AbortReason::Coin), BTreeSet::from([1])));
    assert_eq!(r.attempts[0].dispute.pairs, (2..10).map(|h| (0, h)).collect(), "the pair with the excluded party is moot");
    assert_eq!(r.excluded, BTreeSet::from([0, 1]));
    assert_eq!((&r.absent, r.slashed.len()), (&BTreeSet::from([1]), 0), "a withheld coin is an omission, and 0 is excluded by counting: neither is evidence");
}

/// What a party expects to receive is what honest parties send: in honest sessions of every kind,
/// each point-to-point message is expected by its recipient, and every expected message is sent.
/// (A party complains about an expected message that does not arrive, and a sender that cannot
/// answer is blamed; so neither set may be larger than the other.)
#[test]
fn expected_messages_are_exactly_those_of_the_honest_programs() {
    use crate::protocol::Honest as NoCorruption;
    let exact = |plan: &Plan| {
        let (parties, lengths) = drive_recording(plan);
        let sent: BTreeSet<(Round, Pid, Pid)> = parties;
        // The plan gives every message its length, and no length to a message nobody sends.
        for (&(round, from, to), &len) in &lengths {
            assert_eq!(plan.body_len(round, from, to), Some(len), "{round:?} from {from} to {to}");
        }
        for (from, to) in [(0, 1), (1, 0), (3, 3)] {
            assert_eq!(plan.body_len(Round::Check, from, to), None);
            assert_eq!(plan.body_len(Round::Deal, from, 99), None);
        }
        let mut expected = BTreeSet::new();
        for round in plan.schedule().into_iter().filter(|r| r.is_p2p()) {
            for from in plan.participants() {
                for to in plan.participants() {
                    if plan.expects(round, from, to) {
                        expected.insert((round, from, to));
                    }
                }
            }
        }
        assert!(!sent.is_empty());
        assert_eq!(sent.difference(&expected).next(), None, "sent and not expected");
        assert_eq!(expected.difference(&sent).next(), None, "expected and not sent");
    };
    for p in [pk(10, 2, 2), pk(10, 2, 1).with_seeded_dealing(false), pk(16, 3, 2), Params::new(7).unwrap()] {
        let rhos = [random32(), random32(), random32()];
        let members: Vec<Pid> = (0..p.n()).collect();
        if p.width() > 1 {
            exact(&p.keygen_plan_packed(random32(), &rhos, members.clone(), p.f(), BTreeSet::new()));
            // After two exclusions, with fewer members and a lower bound.
            exact(&p.keygen_plan_packed(random32(), &rhos, members[2..].to_vec(), p.f() - 2, BTreeSet::new()));
        } else {
            exact(&p.keygen_plan(random32(), &rhos[..1], members, p.f(), BTreeSet::new()));
        }
    }
    // Refresh and resharing: an honest run has no complaint and no answer round.
    let p = Params::new(7).unwrap();
    let slot = pqtr_core::Slot { chain_id: 2, epoch: 1, round: 1, outcome: 0 };
    let mut pool = crate::pool::KeyPool::generate(p, BeaconValue([4; 32]), &[slot], &mut NoCorruption).unwrap();
    let refresh = pool.proactive_refresh(&mut NoCorruption).unwrap();
    let (_, reshare) = pool.reshare_to(Params::new(10).unwrap(), &mut NoCorruption).unwrap();
    for report in [pool.generation_report(), &refresh, &reshare] {
        assert_eq!(report.attempts.len(), 1);
        assert!(report.traffic.by_round.iter().all(|(round, t)| !matches!(round, Round::Complain(_) | Round::Answer(_)) || t.posts == 0));
        assert!(report.pairs.is_empty());
    }
}

/// Drive honest parties through the abortable phase by hand and record who sent whom a message
/// in which round.
fn drive_recording(plan: &Plan) -> (BTreeSet<(Round, Pid, Pid)>, std::collections::BTreeMap<(Round, Pid, Pid), usize>) {
    use crate::protocol::{Chain, Party, Post};
    use std::collections::BTreeMap;
    let mut parties: Vec<Party<'_>> = plan.participants().into_iter().map(|p| Party::new(plan, p, random32())).collect();
    let mut chain = Chain::default();
    let mut boxes: BTreeMap<(Round, Pid), BTreeMap<Pid, Vec<F>>> = BTreeMap::new();
    let mut sent = BTreeSet::new();
    let mut lengths = BTreeMap::new();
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
                sent.insert((round, from, to));
                lengths.insert((round, from, to), body.len());
                boxes.entry((round, to)).or_default().insert(from, body);
            }
            if let Some(body) = out.post {
                chain.push(Post { round, from, body });
            }
        }
        chain.finalize(round);
    }
    (sent, lengths)
}

/// Audit P2-5. (1) Refresh and resharing sessions erase like key generation: once their checks
/// have passed, an honest party holds no seed, no rows and no messages, only its rows of the
/// checked masks; in a resharing that is so before any `W = X + M` is posted. What a party holds
/// is read from the party itself, which owns its stored messages. (2) Session identifiers are
/// functions of public data: two pools generated from the same beacon value and slots run the
/// same session, the identifier is the one `keygen_session` gives, and every refresh of a pool has
/// its own.
#[test]
fn refresh_and_resharing_erase_and_session_identifiers_are_public() {
    use crate::{beacon::derive_rho, pool::KeyPool};
    use pqtr_core::{Slot, sha3_256};
    let p = Params::new(7).unwrap();
    let slot = Slot { chain_id: 2, epoch: 1, round: 1, outcome: 0 };
    let beacon = BeaconValue([4; 32]);
    let mut sessions: Vec<pqtr_core::Hash> = Vec::new();
    let (mut held, mut erased) = (0, 0);
    let mut adv = adversary(&[6], |ctx, _me, out| {
        if ctx.round == Round::Deal {
            sessions.push(ctx.plan.session);
        }
        if sessions.len() >= 3 {
            // The refresh sessions and the resharing.
            for (q, fp) in ctx.footprints.iter().filter(|(q, _)| **q != 6) {
                match ctx.round {
                    Round::Check => {
                        assert!(fp.seed && fp.inbox > 0, "party {q} erased before the checks were final: {fp:?}");
                        held += 1;
                    }
                    Round::Erase | Round::Open => {
                        assert!(!fp.seed && fp.rows == 0 && fp.inbox == 0 && fp.outbox == 0, "party {q} still holds {fp:?} in {:?}", ctx.round);
                        erased += 1;
                    }
                    _ => {}
                }
            }
        }
        out
    });
    let mut pool = KeyPool::generate(p, beacon, &[slot], &mut adv).unwrap();
    let twin = KeyPool::generate(p, beacon, &[slot], &mut adv).unwrap();
    assert_eq!(pool.root() == twin.root(), false, "two runs of one session draw different keys");
    let entry = pool.public_entry(slot).unwrap();
    let dk = p.release(&entry.ek, &(0..7).map(|v| pool.validator_share(slot, v).unwrap()).collect::<Vec<_>>()).unwrap();
    pool.proactive_refresh(&mut adv).unwrap();
    pool.proactive_refresh(&mut adv).unwrap();
    let (pool2, _) = pool.reshare_to(Params::new(10).unwrap(), &mut adv).unwrap();
    drop(adv);
    assert_eq!(sessions.len(), 5);
    let context = sha3_256(&[b"pqtr/mpc/v2/pool", &beacon.0, &slot.encode()]);
    assert_eq!(sessions[0], p.keygen_session(&context, &[derive_rho(beacon, slot)], 0));
    assert_eq!(sessions[0], sessions[1], "the same public context gives the same session");
    let id = |context: u8, rho: u8, attempt: usize| p.keygen_session(&[context; 32], &[[rho; 32]], attempt);
    assert!(id(1, 1, 0) != id(2, 1, 0) && id(1, 1, 0) != id(1, 2, 0) && id(1, 1, 0) != id(1, 1, 1) && id(1, 1, 0) != Params::new(10).unwrap().keygen_session(&[1; 32], &[[1; 32]], 0));
    assert!(sessions[2] != sessions[3] && sessions[3] != sessions[4] && sessions[2] != sessions[0]);
    // Two refreshes of 6 honest parties, a resharing of 6 + 10: each seen at the check, at the
    // erasure, and (resharing) at the opening.
    assert_eq!((held, erased), (6 + 6 + 16, 6 + 6 + 16 + 16));
    let after: Vec<Share> = (0..10).filter_map(|v| pool2.validator_share(slot, v)).collect();
    assert_eq!(&Params::new(10).unwrap().release(&entry.ek, &after).unwrap()[..], &dk[..]);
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

/// A level king withholds its return from one honest party. The party complains and the king
/// answers on the chain (the session goes on), or does not answer (it is excluded from the chain).
#[test]
fn a_king_that_withholds_a_return_answers_on_the_chain_or_is_excluded() {
    for variant in 0..2 {
        let (out, set) = run(fixed(), 2, &[0], |ctx, me, mut out| {
            let i = ctx.plan.schedule().iter().filter(|r| r.is_p2p()).position(|r| *r == Round::MulReturn(0)).unwrap() as u8;
            if first(ctx) && ctx.round == Round::MulReturn(0) && me == 0 {
                let at = out.p2p.iter().position(|(to, _)| *to == 7).unwrap();
                let m = out.p2p.remove(at);
                out.withheld.push(m);
            }
            if first(ctx) && ctx.round == Round::Answer(i) && variant == 1 {
                out.relays.clear();
            }
            out
        });
        if variant == 0 {
            assert_eq!(out.report.attempts.len(), 1);
            assert_eq!(out.report.pairs, BTreeSet::from([(0, 7)]));
            assert!(out.report.slashed.is_empty());
        } else {
            assert_eq!(out.report.attempts.len(), 2);
            assert_eq!((out.report.attempts[0].reason.clone(), out.report.attempts[0].dispute.silent.clone()), (Some(AbortReason::Unanswered), set.clone()));
            assert_eq!((&out.report.excluded, out.report.slashed.len()), (&set, 0));
        }
    }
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
    assert_eq!(out.report.slashed, set, "it posted an opening that is not the one it committed to");
}

/// `f` faulty parties in all, of which every second session one is an honest party that finality
/// reaches late; the rest deviate at random in every round, in complaints and answers, and in the
/// dispute. Only corrupt parties are ever excluded or slashed, the late party is listed as absent,
/// and no run has more than `f` aborted sessions.
#[test]
fn audit_fuzz_with_late_parties() {
    let mut rng = Rng::new();
    let mut aborted = 0usize;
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
        assert!(r.slashed.is_subset(&corrupt), "trial {trial}: slashed {:?}, corrupt {corrupt:?}, late {late:?}", r.slashed);
        assert!(r.absent.is_subset(&faulty) && late.iter().all(|q| r.absent.contains(q) || r.excluded.contains(q)), "trial {trial}: absent {:?}, late {late:?}", r.absent);
        assert!(r.attempts.len() <= p.f() + 1, "trial {trial}: {} attempts", r.attempts.len());
        assert!(r.pairs.iter().all(|(a, b)| corrupt.contains(a) || corrupt.contains(b)), "trial {trial}");
        for k in &out.keys {
            assert_key_ok(p, &k.ek, &k.shares, &corrupt);
        }
        aborted += r.attempts.len() - 1;
    }
    eprintln!("fuzz with late parties: 24 sessions, aborted attempts {aborted}");
    assert!(aborted > 0);
}

// ============================================================================
// Fault records that outlive a session; the opening and its silent members
// ============================================================================

/// The guard on the claim: it is taken only from an opening that `t + Dc + 1` members take part
/// in (nine of ten here; 89 of 100 at the default widths). Then `Dc + 1` of the confirmations
/// are honest whoever is late, and they fix the polynomial the claim is checked against. The
/// rule before this one (at most `t` members missing) was safe only while corrupt and late
/// members together were at most `t`: the corrupt members could fit their confirmations to a
/// public key the king made up whenever the honest members in the opening were `Dc` or fewer.
///
/// - Three honest members are late and the three corrupt ones include the opening king, which
///   would post a made-up public key; its accomplices would fit their confirmations to it
///   (the polynomial has degree 5 and would have to pass through four honest confirmations
///   and two slot values). Seven of ten take part. Under the rule before, that claim stood: a
///   public key of the king's making, which no shared key belongs to. Now the claim is not
///   asked for: the openings go on the chain and the keys are the right ones.
/// - Four honest members late: the same.
/// - One honest member late: nine take part and the claim is asked for. The king's made-up key
///   does not pass, whatever the two others confirm (six honest confirmations fix the
///   polynomial); the openings go on the chain, the keys are right and the king is slashed.
///
/// A member that stayed out of an opening that went to the chain for want of members is
/// benched; nobody is slashed for being late.
#[test]
fn a_claim_is_taken_only_from_an_opening_that_enough_members_take_part_in() {
    use crate::sharing::dot_base_ext;
    let p = fixed();
    let corrupt = BTreeSet::from([3usize, 4, 5]);
    let layout = p.packed_layout(2).unwrap();
    assert_eq!((layout.t, layout.dc, layout.m(), layout.opening_quorum()), (3, 5, 10, 9));
    let big = Params::packed(100).unwrap().packed_layout(12).unwrap();
    assert_eq!((big.t, big.dc, big.opening_quorum()), (33, 55, 89));
    for late in [BTreeSet::from([7usize, 8, 9]), BTreeSet::from([6usize, 7, 8, 9]), BTreeSet::from([9usize])] {
        let honest_ready: Vec<usize> = (0..10).filter(|j| !corrupt.contains(j) && !late.contains(j)).collect();
        let (mut fitted, mut claimed) = (0, 0);
        let inner = adversary(&[3, 4, 5], |ctx, me, mut out| {
            let pk = ctx.plan.packed();
            assert_eq!((pk.t, pk.dc, pk.open_king), (3, 5, 3));
            match ctx.round {
                Round::KingPost if me == 3 => {
                    let Some(PostBody::Fields(claim)) = out.post.as_mut() else { panic!("the king has the openings it needs") };
                    claim[0] = claim[0] + F(1);
                    claimed += 1;
                }
                Round::Claim => {
                    // The polynomial through honest confirmations and through the values that
                    // the king's claim needs on the two slots (as many of the first as a
                    // polynomial of degree Dc leaves room for).
                    let Some(PostBody::Fields(claim)) = ctx.chain.get(Round::KingPost, 3) else { panic!() };
                    let eta = pk.eta2(&pk.claim_coin_value(ctx.plan, ctx.chain).unwrap());
                    let through = &honest_ready[..honest_ready.len().min(pk.dc + 1 - pk.ell)];
                    let mut points: Vec<F> = through.iter().map(|&j| pk.alpha[j]).collect();
                    points.extend_from_slice(&pk.beta);
                    let mut values: Vec<Ext> = through
                        .iter()
                        .map(|&j| match ctx.chain.get(Round::Claim, j) {
                            Some(PostBody::Check { values, .. }) => values[0],
                            _ => panic!("honest member {j} confirms"),
                        })
                        .collect();
                    values.extend((0..pk.ell).map(|u| claim.chunks_exact(pk.ell).zip(&eta).fold(Ext::ZERO, |a, (row, e)| a + e.scale(row[u]))));
                    let at = interpolate(&points, &[pk.alpha[me]]);
                    out.post = Some(PostBody::Check { values: vec![dot_base_ext(&at, &values)], complaint: false });
                    fitted += 1;
                }
                _ => {}
            }
            out
        });
        let mut adv = Delaying { inner, late: late.clone() };
        let out = p.generate_keys(&[random32(), random32()], &mut adv).unwrap();
        let r = &out.report;
        assert_eq!(r.attempts.len(), 1);
        assert!(r.traffic.by_round.contains_key(&Round::ChainOpen), "the claim was taken from {} of ten members", 10 - late.len());
        for k in &out.keys {
            assert_eq!(k.shares.len(), 10);
            assert_key_ok(p, &k.ek, &k.shares, &corrupt);
        }
        assert_eq!(r.absent, late);
        if late.len() > 1 {
            // Too few take part: the king is not asked for a claim, and nobody confirms one.
            assert_eq!((claimed, fitted), (0, 0), "the rounds of the claim were run with {} of ten members", 10 - late.len());
            assert!(!r.traffic.by_round.contains_key(&Round::KingPost) && !r.traffic.by_round.contains_key(&Round::Claim));
            assert!(r.slashed.is_empty());
            assert_eq!(r.benched, late, "whoever stayed out of the opening sent it to the chain");
        } else {
            assert_eq!((claimed, fitted), (1, 3));
            assert_eq!(r.slashed, corrupt, "the king's post is not the public key, and the confirmations are not what the openings give");
            assert_eq!(r.benched, corrupt, "one late member of ten does not send an opening to the chain");
        }
    }
}

/// What sending an opening to the chain costs the member that does it, with a fault record
/// that outlives the session.
///
/// **A member that takes part and then goes silent does it once.** It withholds its coin of
/// the claim check, every member's opening goes on the chain, and silence is no evidence, so
/// nothing happens to it but this: the record benches it. A benched member's coin and
/// confirmation are not asked for, and it is not the king. It takes part by posting its own
/// opening on the chain, which counts like a confirmation. Three corrupt members take turns,
/// the opening king first: three sessions go to the chain and no more; nobody is slashed or
/// excluded, and every key is valid. The record goes through its byte form between sessions.
///
/// **A benched member that posts nothing is missing, and holds nobody up by itself**: with one
/// of ten silent the claim is taken (nine take part).
///
/// **What no rule bounds.** A claim is safe to take only from `t + Dc + 1` members, so more
/// than `m - t - Dc - 1` members that stay out (two of ten here, twelve of a hundred at the
/// default widths) send every opening to the chain, benched or not, for as long as they stay
/// out. To the others they look like honest members that are late while `t` corrupt ones
/// confirm, and there a claim must not be taken.
#[test]
fn a_member_sends_an_opening_to_the_chain_by_its_silence_once() {
    let p = fixed();
    let corrupt = [3usize, 5, 6];
    let set: BTreeSet<Pid> = corrupt.iter().copied().collect();
    let mut store = MemoryFaults::default();
    let kings: std::cell::RefCell<Vec<usize>> = Default::default();
    for session in 0..5 {
        let mut adv = adversary(&corrupt, |ctx, me, mut out| {
            let pk = ctx.plan.packed();
            let benched = pk.benched.contains(&me);
            if ctx.round == Round::KingPost && me == 3 {
                kings.borrow_mut().push(pk.open_king);
            }
            // The corrupt member with the lowest index that the opening still relies on.
            let turn = corrupt.iter().copied().find(|c| !pk.benched.contains(c));
            if ctx.round == Round::OSend {
                // A benched member sends the king nothing and posts its opening on the chain.
                assert_eq!((out.p2p.is_empty(), matches!(out.post, Some(PostBody::Fields(_)))), (benched, benched));
            }
            if ctx.round == Round::Coin(pk.claim_coin()) {
                // (The benched ones would withhold too, but nothing is asked of them.)
                assert_eq!(out.post.is_some(), !benched);
                if turn == Some(me) {
                    out.post = None;
                }
            }
            if ctx.round == Round::Claim || ctx.round == Round::ChainOpen {
                assert!(!(benched && out.post.is_some()), "a benched member is asked for a confirmation or for its opening twice");
            }
            out
        });
        let out = p.generate_keys_with(&random32(), &[random32(), random32()], &mut adv, &mut store).unwrap();
        let r = &out.report;
        assert_blame_sound(r, &set);
        let turn: BTreeSet<Pid> = corrupt.iter().copied().skip(session).take(1).collect();
        assert_eq!(r.traffic.by_round.contains_key(&Round::ChainOpen), session < 3, "session {session}");
        assert_eq!((&r.benched, &r.absent), (&turn, &turn), "session {session}");
        assert!(r.slashed.is_empty() && r.excluded.is_empty() && r.attempts.len() == 1);
        for k in &out.keys {
            assert_eq!(k.shares.len(), 10);
            assert_key_ok(p, &k.ek, &k.shares, &set);
        }
        // A restart: the record as a deployment would have stored it.
        let stored = store.load().encode();
        store = MemoryFaults(FaultRecord::decode(&stored).unwrap());
        assert_eq!(store.load().benched, corrupt.iter().copied().take(session + 1).collect());
    }
    assert_eq!(*kings.borrow(), vec![3, 4, 4, 4, 4], "a benched king is replaced by the next member that is not benched");

    // Benched members that post nothing. `silent` of the three benched ones stay out. Member 3
    // does not stay out quietly: it posts an opening that is not the one it committed to, or
    // sends the king something and so posts a round root, as a member that is not benched
    // would. Neither makes it count.
    for (silent, a_root, to_the_chain) in [(1usize, false, false), (2, true, true), (3, true, true), (3, false, true)] {
        let mut adv = adversary(&corrupt, |ctx, me, mut out| {
            let pk = ctx.plan.packed();
            assert!(pk.benched.contains(&me));
            if ctx.round == Round::OSend && corrupt[..silent].contains(&me) {
                let opening = out.post.take();
                match (me, opening) {
                    (3, _) if a_root => out.p2p.push((pk.mem[pk.open_king], vec![F(0); 4])),
                    (3, Some(PostBody::Fields(mut body))) => {
                        let last = body.len() - 1;
                        body[last] = body[last] + F(1);
                        out.post = Some(PostBody::Fields(body));
                    }
                    _ => {}
                }
            }
            out
        });
        let out = p.generate_keys_with(&random32(), &[random32(), random32()], &mut adv, &mut store).unwrap();
        let r = &out.report;
        assert_eq!(r.traffic.by_round.contains_key(&Round::ChainOpen), to_the_chain, "{silent} benched members stay out");
        assert_eq!(r.traffic.by_round.contains_key(&Round::KingPost), !to_the_chain, "the king is asked for a claim exactly when nine take part");
        // A root, or an opening that is not the committed one, where its program posts its
        // opening: a post that the chain shows to be wrong.
        assert_eq!(r.slashed, BTreeSet::from([3]));
        assert_eq!(r.absent, corrupt[1..silent].iter().copied().collect());
        assert!(r.benched.is_empty() && r.attempts.len() == 1);
        for k in &out.keys {
            assert_key_ok(p, &k.ek, &k.shares, &set);
        }
        // (A wrong post in an output phase excludes its author from later sessions; here the
        // record is put back, so that the next case has the same ten members.)
        store = MemoryFaults(FaultRecord { excluded: BTreeSet::new(), slashed: BTreeSet::new(), ..store.load() });
    }
}

/// A member that stays out of an opening which then goes to the chain for want of members is
/// benched, like one that goes silent in it: a late honest member is not told from a corrupt
/// one that stays away, and neither is slashed.
/// - Session 1: finality reaches honest members 6 and 8 late. Eight of ten take part, one
///   fewer than a claim needs; the openings go on the chain and both are benched.
/// - Session 2: both are in time. They post their openings on the chain in the round of the
///   opening, the other eight confirm, and the claim is taken: ten points for a quorum of
///   nine. The chain carries two openings and not ten.
/// - Session 3: member 8 posts and member 6 (corrupt from here on) does not: nine points, the
///   claim is taken. A benched member cannot send an opening to the chain a second time by
///   anything but staying out in company (`a_member_sends_an_opening_to_the_chain_by_its_silence_once`).
/// - A record with seven benched members: all of them post their openings, but only three
///   members are left to make the coin of the claim check, and all three could be corrupt.
///   The claim is not asked for.
#[test]
fn a_member_that_stays_out_of_an_opening_is_benched_and_then_takes_part_on_the_chain() {
    let p = fixed();
    let late = BTreeSet::from([6usize, 8]);
    let nobody = BTreeSet::new();
    let mut store = MemoryFaults::default();
    let mut chain_bytes = Vec::new();
    for session in 1..=3 {
        let inner = adversary(&[6], |ctx, me, mut out| {
            if session == 3 && ctx.round == Round::OSend {
                assert!(ctx.plan.packed().benched.contains(&ctx.plan.packed().index_of(me).unwrap()));
                out.post = None;
            }
            out
        });
        let mut adv = Delaying { inner, late: if session == 1 { late.clone() } else { nobody.clone() } };
        let out = p.generate_keys_with(&random32(), &[random32(), random32()], &mut adv, &mut store).unwrap();
        let r = &out.report;
        assert_eq!(r.traffic.by_round.contains_key(&Round::ChainOpen), session == 1, "session {session}");
        assert_eq!(r.traffic.by_round.contains_key(&Round::Claim), session != 1, "session {session}");
        assert_eq!(&r.benched, if session == 1 { &late } else { &nobody }, "session {session}");
        assert_eq!(r.absent, match session { 1 => late.clone(), 2 => nobody.clone(), _ => BTreeSet::from([6]) }, "session {session}");
        assert!(r.slashed.is_empty() && r.excluded.is_empty() && r.attempts.len() == 1);
        assert_eq!(store.load().benched, late);
        for k in &out.keys {
            assert_eq!(k.shares.len(), 10);
            assert_key_ok(p, &k.ek, &k.shares, &BTreeSet::from([6]));
        }
        chain_bytes.push(r.traffic.by_round.get(&Round::OSend).map_or(0, |t| t.posts) + r.traffic.by_round.get(&Round::ChainOpen).map_or(0, |t| t.posts));
    }
    // An opening is the same bytes wherever it is posted: eight in the fallback (the two late
    // members had not erased, and post nothing), then two, then one.
    assert_eq!((chain_bytes[1] * 4, chain_bytes[2] * 8), (chain_bytes[0], chain_bytes[0]), "{chain_bytes:?}");

    let mut store = MemoryFaults(FaultRecord { benched: (3..10).collect(), ..FaultRecord::default() });
    let out = p.generate_keys_with(&random32(), &[random32(), random32()], &mut Honest, &mut store).unwrap();
    let r = &out.report;
    assert!(r.traffic.by_round.contains_key(&Round::ChainOpen) && !r.traffic.by_round.contains_key(&Round::Claim), "a claim was checked with a coin of three members");
    assert!(r.slashed.is_empty() && r.absent.is_empty() && r.benched.is_empty());
    // Their openings are on the chain once, from the round of the opening.
    let posted = |round: Round| r.traffic.by_round.get(&round).map_or(0, |t| t.posts);
    assert_eq!(posted(Round::OSend) * 3, posted(Round::ChainOpen) * 7);
    for k in &out.keys {
        assert_key_ok(p, &k.ek, &k.shares, &BTreeSet::new());
    }
}

/// A step closes the point-to-point rounds it reads. A driver that steps a party for the next
/// round without having asked it for its complaints first (`Party::complaints`) still gets a
/// party whose inbox is the inbox it acted on: a message of a round it has read that arrives
/// afterwards is not stored. And on a chain in which a round is not final the party neither
/// lists what is missing of it nor answers complaints about it.
#[test]
fn a_step_closes_the_rounds_it_reads_and_nothing_is_decided_on_a_round_that_is_not_final() {
    use crate::protocol::Post;
    use std::collections::BTreeMap;
    let p = Params::new(4).unwrap();
    let plan = p.keygen_plan(random32(), &[random32()], (0..4).collect(), 1, BTreeSet::new());
    let mut table = Table::new(&plan, b"close");
    let none = BTreeMap::new();
    let (complain, answer) = plan.complaint_rounds(Round::Deal).unwrap();
    // Party 0 commits to its deal for party 1 and does not deliver it.
    table.act(Round::Deal, &[0, 1, 2, 3], &none, &BTreeSet::from([(0, 1)]));
    let deals_held = |table: &Table<'_>| table.parties[1].dispute_reveal().inbox.iter().filter(|m| m.round == Round::Deal).count();
    let held = deals_held(&table);
    assert_eq!(held, 3, "its own deal and those of parties 2 and 3");
    // The deal round is not final: nothing is missing yet, and nothing is closed.
    assert!(table.parties[1].complaints(Round::Deal, &table.pki, &table.chain).is_none());
    table.chain.finalize(Round::Deal);
    // Party 1 is not asked for its complaints. The complaint round has party 2's complaint about
    // party 3 in it (made up: party 3 delivered); while that round is not final party 3 answers nothing.
    table.chain.push(Post { round: complain, from: 2, body: PostBody::Complain(vec![3]) });
    assert!(table.parties[3].answers(Round::Deal, &table.chain).is_empty(), "an answer before the complaints are all there");
    table.chain.finalize(complain);
    let answers = table.parties[3].answers(Round::Deal, &table.chain);
    assert_eq!(answers.iter().map(|m| (m.from, m.to)).collect::<Vec<_>>(), vec![(3, 2)]);
    for m in answers {
        table.chain.push(Post { round: answer, from: 3, body: PostBody::Relay(m) });
    }
    table.chain.finalize(answer);
    // Party 1 is stepped for the next round. That reads the deal round, which is closed by it.
    let did = table.act(Round::Square, &[1], &none, &BTreeSet::new());
    assert!(did[&1].0 > 0 && did[&1].2);
    // Now party 0's deal arrives: readable, under the root of the deal round. It is not stored.
    let late = std::mem::take(&mut table.kept_back);
    assert!(late.len() == 1 && crate::protocol::readable(&plan, &table.pki, &table.chain, &late[0]));
    for m in late {
        table.parties[1].receive(m, &table.pki, &table.chain);
    }
    assert_eq!(deals_held(&table), held, "a message of a round the party has read was stored");
}

/// What a committee knows about its members has to outlive the run that found it, and the
/// process. Run 1: corrupt 3 withholds a deal and answers the complaint (a pair), and corrupt 4
/// ends a session by withholding its coin (excluded). After a restart, with the record read back
/// from its byte form, the next run starts without 4, with the corrupt bound one lower and with
/// the link between 0 and 3 on the chain: nothing 4 does can end a session again. Without the
/// record the same run loses a session to 4 once more. Then a wrong post in an output phase:
/// its author keeps its shares of that run's keys, and the run after that starts without it.
#[test]
fn fault_records_outlive_a_run_and_a_restart() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize, 4]);
    // What the adversary saw of the first session of a run: members, corrupt bound, is 0-3 relayed.
    let seen: std::cell::RefCell<Vec<(Vec<Pid>, usize, bool)>> = Default::default();
    let mut wrong_output = false;
    let run = |store: &mut MemoryFaults, wrong_output: bool| {
        seen.borrow_mut().clear();
        let mut adv = adversary(&[3, 4], |ctx, me, mut out| {
            let com = &ctx.plan.committees[0];
            if ctx.round == Round::Deal {
                seen.borrow_mut().push((com.members.clone(), com.corrupt_bound, ctx.plan.relayed(0, 3)));
            }
            match ctx.round {
                Round::Deal if me == 3 && !ctx.plan.relayed(0, 3) => {
                    let at = out.p2p.iter().position(|(to, _)| *to == 0).unwrap();
                    let m = out.p2p.remove(at);
                    out.withheld.push(m);
                }
                Round::Reveal if me == 4 => out.post = None,
                Round::Open if me == 3 && wrong_output => {
                    let Some(PostBody::Fields(v)) = out.post.as_mut() else { panic!() };
                    v[0] = v[0] + F(1);
                }
                _ => {}
            }
            out
        });
        let out = p.generate_keys_with(&random32(), &[random32()], &mut adv, store).unwrap();
        assert_blame_sound(&out.report, &corrupt);
        assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
        (out.report, out.keys[0].shares.iter().map(|s| s.index()).collect::<Vec<_>>(), seen.borrow().first().cloned())
    };
    let mut store = MemoryFaults::default();
    let (r, holders, first) = run(&mut store, wrong_output);
    assert_eq!(first, Some(((0..7).collect(), 2, false)));
    assert_eq!((r.attempts.len(), &r.excluded, &r.absent, &r.pairs, holders.len()), (2, &BTreeSet::from([4]), &BTreeSet::from([4]), &BTreeSet::from([(0, 3)]), 6));
    // A session of six that still allowed for two corrupt members would have four honest ones,
    // and the square check needs five: such a plan is refused.
    assert!(std::panic::catch_unwind(|| p.keygen_plan([0; 32], &[[0; 32]], vec![0, 1, 2, 3, 5, 6], 2, BTreeSet::new())).is_err());
    let record = store.load();
    assert_eq!(record, FaultRecord { excluded: BTreeSet::from([4]), slashed: BTreeSet::new(), pairs: BTreeSet::from([(0, 3)]), benched: BTreeSet::new() });

    // The restart.
    let bytes = record.encode();
    assert_eq!(FaultRecord::decode(&bytes).as_ref(), Some(&record));
    assert!(FaultRecord::decode(&bytes[..bytes.len() - 1]).is_none() && FaultRecord::decode(&[&bytes[..], &[0]].concat()).is_none());
    let mut restarted = MemoryFaults(FaultRecord::decode(&bytes).unwrap());
    let (r, holders, first) = run(&mut restarted, wrong_output);
    assert_eq!(first, Some((vec![0, 1, 2, 3, 5, 6], 1, true)), "the run starts where the record stands");
    assert_eq!((r.attempts.len(), &r.excluded, holders), (1, &BTreeSet::from([4]), vec![0, 1, 2, 3, 5, 6]), "no session is lost");
    assert!(r.traffic.by_round[&Round::Deal].posts > 0, "the pair's link is on the chain");
    assert_eq!(restarted.load(), record);
    // The same run by a validator that kept nothing.
    let (r, _, first) = run(&mut MemoryFaults::default(), wrong_output);
    assert_eq!((first.unwrap().0.len(), r.attempts.len()), (7, 2), "without the record the session is lost again");

    // A wrong share of the public key in the output phase: corrected, slashed, and remembered.
    wrong_output = true;
    let (r, holders, _) = run(&mut restarted, wrong_output);
    assert_eq!((r.attempts.len(), &r.slashed, &r.excluded, holders.len()), (1, &BTreeSet::from([3]), &BTreeSet::from([4]), 6));
    assert_eq!((restarted.load().excluded, restarted.load().slashed), (corrupt.clone(), BTreeSet::from([3])));
    let (r, holders, first) = run(&mut restarted, wrong_output);
    assert_eq!(first, None, "no corrupt member is left in the session");
    assert_eq!((r.attempts.len(), &r.excluded, holders), (1, &corrupt, vec![0, 1, 2, 5, 6]));
}

// ============================================================================
// Salted leaves; the inbox a party presents is the inbox it used
// ============================================================================

/// The Merkle leaf of a point-to-point message is salted, and the salt travels with the message.
/// - Two commitments to the same messages have different roots.
/// - A message opens under its sender's signed root with its own salt and with no other.
/// - A leaf does not confirm a guess of its message: for a body of one field element, none of
///   the 3,329 candidates opens under the root with a salt the guesser can choose, and exactly
///   one does with the salt that came with the message.
/// - A message whose sender is not a participant of the session is not read, even under a root
///   that carries that validator's signature.
#[test]
fn merkle_leaves_of_messages_are_salted() {
    use crate::protocol::{Chain, Pki, Post, commit_round, readable};
    let p = Params::new(7).unwrap();
    let session = random32();
    let plan = p.keygen_plan(session, &[random32()], (0..6).collect(), 1, BTreeSet::new());
    let pki = Pki::new(b"salt", 7);
    let entries = vec![(1usize, vec![F(1234)]), (2, vec![F(7), F(8)]), (4, vec![F(9); 5])];
    let (root, count, msgs) = commit_round(&session, Round::Deal, 0, &entries).unwrap();
    let (other_root, _, other) = commit_round(&session, Round::Deal, 0, &entries).unwrap();
    assert_ne!(root, other_root, "the same messages, committed twice");
    assert!(msgs.iter().zip(&other).all(|(a, b)| a.body == b.body && a.salt != b.salt));
    assert_eq!(msgs.iter().map(|m| m.salt).collect::<BTreeSet<_>>().len(), 3, "one salt per message");
    let mut chain = Chain::default();
    chain.push(Post { round: Round::Deal, from: 0, body: PostBody::Root { root, count, sig: pki.sign_root(&session, Round::Deal, 0, count, &root) } });
    for (m, twin) in msgs.iter().zip(&other) {
        assert!(readable(&plan, &pki, &chain, m));
        assert!(!readable(&plan, &pki, &chain, twin), "the same message under another salt");
        let mut flipped = m.clone();
        flipped.salt[31] ^= 1;
        assert!(!readable(&plan, &pki, &chain, &flipped));
    }
    // The guess: every one-element body, with the salt of the message and without it.
    let target = &msgs[0];
    let opens = |body: u16, salt: [u8; 32]| readable(&plan, &pki, &chain, &crate::protocol::Msg { body: vec![F(body)], salt, ..target.clone() });
    assert_eq!((0..Q).filter(|&b| opens(b, target.salt)).collect::<Vec<_>>(), vec![1234]);
    assert_eq!((0..Q).filter(|&b| opens(b, [0; 32]) || opens(b, other[0].salt)).count(), 0, "a leaf confirms a guess of the message");
    // Validator 6 is not in this session (the plan has members 0 to 5).
    let (root6, count6, from6) = commit_round(&session, Round::Deal, 6, &entries).unwrap();
    chain.push(Post { round: Round::Deal, from: 6, body: PostBody::Root { root: root6, count: count6, sig: pki.sign_root(&session, Round::Deal, 6, count6, &root6) } });
    assert!(chain.signed_root(&plan, &pki, Round::Deal, 6).is_some());
    assert!(!readable(&plan, &pki, &chain, &from6[0]), "a message of a validator that is not in the session");
}

/// The inbox a party presents in a dispute is the inbox it acted on (found by the proof lane on
/// the dispute rules). Party 4 runs the honest program, but its complaint about a deal that
/// corrupt 3 withheld does not make it to the chain in time; it goes on without that deal, as its
/// program says. Then 3 delivers the deal, readable, under its root of the deal round. If 4
/// stored it, the dispute would find a message 4 never complained about, replay 4 on it, and
/// find that everything 4 sent afterwards contradicts the replay: slashed, for being late. A
/// party closes a round when it posts what is missing of it, and stores nothing of that round
/// afterwards. The dispute then finds no complaint and no copy: 4 is excluded as silent.
#[test]
fn a_message_that_arrives_after_its_round_was_closed_is_not_stored() {
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize, 4]);
    let mut late_delivery = 0;
    let mut adv = adversary(&[3, 4], |ctx, me, mut out| {
        if !ctx.plan.committees[0].members.contains(&4) {
            return out;
        }
        match (me, ctx.round) {
            (3, Round::Deal) => {
                let at = out.p2p.iter().position(|(to, _)| *to == 4).unwrap();
                let m = out.p2p.remove(at);
                out.withheld.push(m);
            }
            (4, Round::Complain(0)) => {
                assert!(matches!(&out.post, Some(PostBody::Complain(list)) if list == &vec![3]), "4's program complains about 3");
                out.post = None;
            }
            (3, Round::Square) => {
                out.inject.push(ctx.sent[&3].iter().find(|m| m.round == Round::Deal && m.to == 4).cloned().unwrap());
                late_delivery += 1;
            }
            _ => {}
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_eq!(late_delivery, 1);
    let r = &out.report;
    assert_blame_sound(r, &corrupt);
    assert_eq!(r.attempts.len(), 2);
    assert_eq!(r.attempts[0].reason, Some(AbortReason::Check(crate::protocol::CheckFailure::Complaint(4))), "4 ran without the deal and says so");
    assert_eq!((&r.attempts[0].dispute.silent, r.attempts[0].dispute.blamed.len()), (&BTreeSet::from([4]), 0), "no complaint on the chain and no copy presented: an omission");
    assert_eq!((&r.excluded, &r.absent, r.slashed.len()), (&BTreeSet::from([4]), &BTreeSet::from([4]), 0));
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

// ============================================================================
// What a party stores and computes is bounded by the plan, not by what it is sent
// ============================================================================

/// A party stores at most two messages for each message its plan expects, whatever arrives.
/// Corrupt 3 sends party 0 its deal in five versions (all under its signed root), sends it
/// twenty messages made to look like honest party 1's (they open under no root of 1's), and
/// sends party 4 a square message that 4's plan has no slot for. Party 0 holds its seven deals
/// and one second version from 3, which is what shows that 3 signed two; party 4 holds what
/// its honest neighbour holds. Party 0 reads the version that came first. To party 6 it sends
/// a deal that is one element too long: 6 does not store it and complains, and the bytes of the
/// oversized message go on the chain under the name of 3, who has to answer.
#[test]
fn an_inbox_holds_two_messages_for_a_slot_of_the_plan_and_nothing_else() {
    use crate::protocol::commit_round;
    let p = Params::new(7).unwrap();
    let corrupt = BTreeSet::from([3usize]);
    let mut seen = 0;
    let mut adv = adversary(&[3], |ctx, _me, mut out| {
        match ctx.round {
            Round::Deal => {
                let genuine = out.p2p.iter().find(|(to, _)| *to == 0).unwrap().1.clone();
                for k in 1..5u16 {
                    let mut version = genuine.clone();
                    version[0] = version[0] + F(k);
                    out.p2p.push((0, version));
                }
                for k in 0..20u16 {
                    let mut body = genuine.clone();
                    body[1] = body[1] + F(k);
                    out.inject.push(commit_round(&ctx.plan.session, Round::Deal, 1, &[(0, body)]).unwrap().2.remove(0));
                }
                // To party 6, its deal with one element too many, and nothing else: under the
                // root, and not of the length the plan gives the slot.
                let at = out.p2p.iter().position(|(to, _)| *to == 6).unwrap();
                out.p2p[at].1.push(F(0));
            }
            Round::Square => {
                assert_eq!(ctx.footprints[&0].inbox, 7 + 1, "seven deals, and a second version of one");
                assert_eq!(ctx.footprints[&6].inbox, 6, "a message of another length is stored");
                assert_eq!(ctx.plan.complained_about(ctx.chain, Round::Deal, 6), vec![3], "6 asks for the deal it does not hold");
                assert!(!ctx.plan.expects(Round::Square, 3, 4) && ctx.plan.expects(Round::Square, 3, 0));
                out.p2p.push((4, vec![F(1); 3]));
                seen += 1;
            }
            Round::Announce => {
                assert_eq!(ctx.footprints[&4].inbox, ctx.footprints[&5].inbox, "a message outside the plan is stored");
                seen += 1;
            }
            _ => {}
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    // 3 answers 6's complaint with what it committed to, which is not what its program sends:
    // the session is lost and 3 is slashed, on a message that 3 put on the chain itself.
    assert_eq!((seen, out.report.attempts.len(), &out.report.slashed), (2, 2, &corrupt));
    assert_blame_sound(&out.report, &corrupt);
    assert_key_ok(p, &out.keys[0].ek, &out.keys[0].shares, &corrupt);
}

/// A signed root is asked about once for every message under it. Whatever the answer, the
/// signature is verified once: a sender whose root carries a bad signature does not buy a
/// verification per message, and a signature of the wrong length buys none.
#[test]
fn a_root_is_verified_once_whether_it_is_accepted_or_rejected() {
    use crate::protocol::{Chain, Pki, Post, commit_round, readable};
    let p = Params::new(7).unwrap();
    let session = random32();
    let plan = p.keygen_plan(session, &[random32()], (0..7).collect(), 2, BTreeSet::new());
    let pki = Pki::new(b"verdicts", 7);
    let entries: Vec<(Pid, Vec<F>)> = (0..7).map(|to| (to, vec![F(to as u16); 4])).collect();
    let mut chain = Chain::default();
    let mut all = Vec::new();
    for (sender, damage) in [(0usize, 0u8), (1, 1), (2, 2)] {
        let (root, count, msgs) = commit_round(&session, Round::Deal, sender, &entries).unwrap();
        let mut sig = pki.sign_root(&session, Round::Deal, sender, count, &root);
        match damage {
            1 => sig[100] ^= 1,
            2 => sig.truncate(3000),
            _ => {}
        }
        chain.push(Post { round: Round::Deal, from: sender, body: PostBody::Root { root, count, sig } });
        all.push(msgs);
    }
    for (sender, verifications) in [(0usize, 1usize), (1, 1), (2, 0)] {
        let before = pki.verifications();
        for _ in 0..20 {
            assert!(all[sender].iter().all(|m| readable(&plan, &pki, &chain, m) == (sender == 0)));
        }
        assert_eq!(pki.verifications() - before, verifications, "sender {sender}: 140 questions about one root");
    }
}

/// A list of complaints is strictly increasing or it is no post, and that is decided once, when
/// the post is put on the chain. A reader then finds a sender by bisection, and the work of
/// listing whom a party complained about is bounded by the participants, not by the list: a list
/// of 200,000 entries costs its author the bytes and the readers nothing more.
#[test]
fn a_list_of_complaints_is_well_formed_or_no_post_and_is_never_scanned() {
    use crate::protocol::{Chain, Post};
    let p = Params::new(7).unwrap();
    let plan = p.keygen_plan(random32(), &[random32()], (0..7).collect(), 2, BTreeSet::new());
    let c = Round::Complain(0);
    let posts = vec![
        Post { round: c, from: 0, body: PostBody::Complain(vec![3, 1]) },
        Post { round: c, from: 1, body: PostBody::Complain(vec![2, 2]) },
        Post { round: c, from: 2, body: PostBody::Complain(vec![1, 3]) },
        Post { round: c, from: 4, body: PostBody::Complain((0..200_000).collect()) },
        Post { round: c, from: 5, body: PostBody::Fields(vec![F(4000)]) },
    ];
    let mut indexed = Chain::default();
    posts.iter().cloned().for_each(|post| assert!(indexed.push(post)));
    // The same posts on a chain that was not built through `push`.
    let mut raw = Chain::default();
    raw.posts = posts;
    for chain in [&indexed, &raw] {
        for author in [0, 1, 5] {
            assert!(chain.get(c, author).is_none() && chain.posted(c, author), "a malformed post of {author} counts as no post");
        }
        assert!(plan.complained_about(chain, Round::Deal, 0).is_empty() && !plan.complained(chain, Round::Deal, 1, 0));
        assert_eq!(plan.complained_about(chain, Round::Deal, 2), vec![1, 3]);
        assert!(plan.complained(chain, Round::Deal, 3, 2) && !plan.complained(chain, Round::Deal, 4, 2) && !plan.complained(chain, Round::Deal, 2, 2));
        assert_eq!(plan.complained_about(chain, Round::Deal, 4), vec![0, 1, 2, 3, 5, 6]);
        assert_eq!(plan.complaints(chain, Round::Deal).len(), 2 + 6);
        // Nobody complains about a round that has no messages.
        assert!(plan.complained_about(chain, Round::Check, 2).is_empty());
    }
}

// ============================================================================
// Finality: a party acts only on a chain in which the earlier rounds are final
// ============================================================================

/// A session driven by hand, in which a party can be stepped on a copy of the chain that is
/// behind the chain itself. `run_session` never does that; a deployment's driver could.
struct Table<'p> {
    plan: &'p Plan,
    pki: crate::protocol::Pki,
    parties: Vec<crate::protocol::Party<'p>>,
    chain: crate::protocol::Chain,
    /// Messages that were committed to and not delivered.
    kept_back: Vec<crate::protocol::Msg>,
}

impl<'p> Table<'p> {
    fn new(plan: &'p Plan, tag: &[u8]) -> Self {
        let members = plan.participants();
        assert!(members.iter().enumerate().all(|(i, &p)| i == p));
        Self { plan, pki: crate::protocol::Pki::new(tag, members.len()), parties: members.iter().map(|&p| crate::protocol::Party::new(plan, p, random32())).collect(), chain: Default::default(), kept_back: Vec::new() }
    }

    /// The parties `who` act for `round`, each on the copy of the chain in `views` if it has one
    /// and on the chain otherwise. A party commits to its messages, posts its signed root and
    /// its post, and its messages are delivered, but for those in `withheld`. Returns, per
    /// party, how many messages it sent and whether it posted, and whether the chain took its
    /// root.
    fn act(&mut self, round: Round, who: &[Pid], views: &std::collections::BTreeMap<Pid, crate::protocol::Chain>, withheld: &BTreeSet<(Pid, Pid)>) -> std::collections::BTreeMap<Pid, (usize, bool, bool)> {
        use crate::protocol::{Post, commit_round};
        let Self { plan, pki, parties, chain, kept_back } = self;
        let outs: Vec<(Pid, crate::protocol::Outgoing)> = who.iter().map(|&p| (p, parties[p].step_stored(round, pki, views.get(&p).unwrap_or(chain)))).collect();
        let mut did = std::collections::BTreeMap::new();
        for (p, out) in outs {
            let (sent, posted) = (out.p2p.len(), out.post.is_some());
            let mut admitted = false;
            if let Some((root, count, msgs)) = commit_round(&plan.session, round, p, &out.p2p) {
                admitted = chain.push(Post { round, from: p, body: PostBody::Root { root, count, sig: pki.sign_root(&plan.session, round, p, count, &root) } });
                for m in msgs {
                    parties[p].committed(m.clone());
                    if !withheld.contains(&(p, m.to)) {
                        let to = m.to;
                        parties[to].receive(m, pki, chain);
                    } else {
                        kept_back.push(m);
                    }
                }
            }
            if let Some(body) = out.post {
                chain.push(Post { round, from: p, body });
            }
            did.insert(p, (sent, posted, admitted));
        }
        did
    }

    /// The complaint round and the answer round after the point-to-point round `round`, each
    /// closed when it is over. Returns the complaints as `(from, to)`.
    fn settle(&mut self, round: Round, views: &std::collections::BTreeMap<Pid, crate::protocol::Chain>) -> BTreeSet<(Pid, Pid)> {
        use crate::protocol::Post;
        let Self { plan, pki, parties, chain, .. } = self;
        let (complain, answer) = plan.complaint_rounds(round).unwrap();
        for p in 0..parties.len() {
            if let Some(missing) = parties[p].complaints(round, pki, views.get(&p).unwrap_or(chain)).filter(|m| !m.is_empty()) {
                chain.push(Post { round: complain, from: p, body: PostBody::Complain(missing) });
            }
        }
        chain.finalize(complain);
        for p in 0..parties.len() {
            for m in parties[p].answers(round, views.get(&p).unwrap_or(chain)) {
                chain.push(Post { round: answer, from: p, body: PostBody::Relay(m) });
            }
        }
        chain.finalize(answer);
        plan.complaints(chain, round)
    }
}

/// Found by the proof lane on the dispute rules (`stale_view_blames_honest`). Party 0 withholds
/// its deal to honest party 1. Party 1 complains in time and party 0 answers on the chain. Then
/// party 1 is stepped for the next round on a copy of the chain that does not hold the answer
/// round yet. If it acted on that copy it would read nothing for the slot and go on without the
/// deal; its messages and posts would reach the chain; the resolver, reading the whole chain,
/// would replay party 1 on the answer and find that everything it sent contradicts the replay:
/// an honest party slashed for a stale view.
///
/// A party does nothing for a round on a chain in which an earlier round is not final. Party 1
/// acts when its copy has caught up. By then the round is closed, the chain does not take its
/// root, and the session ends with party 1 excluded as silent: an unanswered complaint about
/// its messages of that round, which is what lateness looks like.
#[test]
fn a_party_that_is_handed_a_stale_chain_does_nothing_and_is_not_blamed() {
    use crate::protocol::{Post, resolve_dispute};
    use std::collections::BTreeMap;
    let p = Params::new(4).unwrap();
    let plan = p.keygen_plan(random32(), &[random32()], (0..4).collect(), 1, BTreeSet::new());
    let all = [0usize, 1, 2, 3];
    let mut table = Table::new(&plan, b"stale");
    let none = BTreeMap::new();
    // The deal: party 0 withholds its message to party 1.
    table.act(Round::Deal, &all, &none, &BTreeSet::from([(0, 1)]));
    table.chain.finalize(Round::Deal);
    // The copy of the chain that party 1 will be handed: the complaint round is final in it and
    // the answer round is not.
    let (complain, answer) = plan.complaint_rounds(Round::Deal).unwrap();
    let mut probe = table.chain.clone();
    assert_eq!(table.settle(Round::Deal, &none), BTreeSet::from([(0, 1)]));
    assert!(table.chain.answer(&plan, &table.pki, Round::Deal, 0, 1).is_some(), "party 0 answered");
    probe.push(Post { round: complain, from: 1, body: PostBody::Complain(vec![0]) });
    probe.finalize(complain);
    assert!(probe.is_final(complain) && !probe.is_final(answer) && !plan.final_before(&probe, Round::Square) && plan.final_before(&table.chain, Round::Square));
    let stale = BTreeMap::from([(1usize, probe)]);
    // The next round. Party 1 is handed the stale copy.
    let did = table.act(Round::Square, &all, &stale, &BTreeSet::new());
    assert_eq!(did[&1], (0, false, false), "party 1 acted on a chain in which the answer round is not final");
    assert!(did[&0].0 > 0 && did[&0].2);
    table.chain.finalize(Round::Square);
    // Its copy catches up: it acts now, on the answer. The round is over, so its root is not
    // admitted and its messages are not readable.
    let late = table.act(Round::Square, &[1], &none, &BTreeSet::new());
    assert!(late[&1].0 > 0 && !late[&1].2, "a root posted after its round was closed is not admitted");
    assert!(table.chain.get(Round::Square, 1).is_none());
    // The others complain about what they did not get from party 1; its answers do not open
    // under a root, because it has none: the complaints stay unanswered, and that is an omission.
    let complaints = table.settle(Round::Square, &none);
    assert!(!complaints.is_empty() && complaints.iter().all(|(from, _)| *from == 1));
    for &(from, to) in &complaints {
        let (_, answer) = plan.complaint_rounds(Round::Square).unwrap();
        assert!(table.chain.answer(&plan, &table.pki, Round::Square, from, to).is_none());
        assert!(!table.chain.carried_wrongly(&plan, &table.pki, answer, Round::Square, from, to), "a late party is silent, not wrong");
    }
    // Had the session gone on to its check and failed it, the replay would not blame party 1
    // either: run the rest and the dispute.
    for round in [Round::Announce, Round::Commit, Round::Reveal, Round::Check] {
        table.act(round, &all, &none, &BTreeSet::new());
        table.chain.finalize(round);
    }
    assert!(resolve_dispute(&plan, &table.pki, &table.chain).is_none(), "a chain whose dispute round is not final is not judged");
    for q in 0..4 {
        let reveal = table.parties[q].dispute_reveal();
        table.chain.push(Post { round: Round::Dispute, from: q, body: PostBody::Dispute(Box::new(reveal)) });
    }
    table.chain.finalize(Round::Dispute);
    let dispute = resolve_dispute(&plan, &table.pki, &table.chain).unwrap();
    assert!(!dispute.blamed.contains(&1), "an honest party with a stale view is slashed: {dispute:?}");
    assert!(dispute.silent.contains(&1), "{dispute:?}");
    assert!(dispute.blamed.is_subset(&BTreeSet::from([0])), "{dispute:?}");
}

// ============================================================================
// Release: a decoded polynomial is taken only on 2f + 1 votes; the tolerance at n = 100 and 2000
// ============================================================================

/// The acceptance rule of the list decoder, by itself: a candidate whose values the selector
/// admits is passed over unless `quorum` columns lie on its rows, and it is the columns on the
/// decoded rows that are counted. Twelve columns lie on one set of rows and nine on another;
/// the selector admits only the second.
#[test]
fn a_candidate_on_fewer_columns_than_the_quorum_is_passed_over() {
    use crate::release::list_decode_columns;
    let (d, rows) = (3usize, 4usize);
    let xs = parties(21);
    let targets = slot_points(2);
    let poly = |coeffs: &[F], x: F| coeffs.iter().rev().fold(F(0), |acc, &c| acc * x + c);
    let (truth, decoy): (Vec<Vec<F>>, Vec<Vec<F>>) = ((0..rows).map(|_| random(d + 1).to_vec()).collect(), (0..rows).map(|_| random(d + 1).to_vec()).collect());
    let columns: Vec<Vec<F>> = xs.iter().enumerate().map(|(i, &x)| (if i < 12 { &truth } else { &decoy }).iter().map(|c| poly(c, x)).collect()).collect();
    let cols: Vec<&[F]> = columns.iter().map(|c| &c[..]).collect();
    let values = |rows: &[Vec<F>]| -> Vec<F> { rows.iter().flat_map(|c| targets.iter().map(|&t| poly(c, t)).collect::<Vec<_>>()).collect() };
    let (true_values, decoy_values) = (values(&truth), values(&decoy));
    let only_decoy = |out: &[F]| out == &decoy_values[..];
    let any = |out: &[F]| out == &decoy_values[..] || out == &true_values[..];
    // Nine columns lie on the decoy: it is taken at a quorum of nine, and at ten it is not.
    let (out, bad) = list_decode_columns(&xs, d, &targets, &cols, d + 1, 9, &only_decoy, b"rule").expect("nine columns are a quorum of nine");
    assert_eq!((&out[..], bad), (&decoy_values[..], (0..12).collect()));
    assert!(list_decode_columns(&xs, d, &targets, &cols, d + 1, 10, &only_decoy, b"rule").is_none(), "a candidate on nine columns was taken at a quorum of ten");
    // With both admitted the one on more columns comes first, and it is the only one at ten.
    for quorum in [9, 10, 12] {
        let (out, bad) = list_decode_columns(&xs, d, &targets, &cols, d + 1, quorum, &any, b"rule").unwrap();
        assert_eq!((&out[..], bad), (&true_values[..], (12..21).collect()));
    }
    assert!(list_decode_columns(&xs, d, &targets, &cols, d + 1, 13, &any, b"rule").is_none());
}

/// The schedule the proof lane found by reading (`report-isa-mpc-sync.md`, gap 3, finding 1):
/// every honest validator votes, and the `f` corrupt ones, who have seen the honest votes, put
/// theirs on polynomials with the right slot values that pass through `f - 1` honest votes, so
/// that `2f - 1` votes lie on a valid key's blocks that are not the blocks fixed at generation.
/// If such a candidate came first in a list and were taken, the release would count `2f - 1`
/// agreeing votes and end `Uncorrectable` with every honest vote present.
///
/// It does not come first, and now it could not be taken if it did. The other polynomial
/// differs from the true one by `Z * Z_S * c` in each block (`Z` vanishing on the slots, `Z_S`
/// on the `f - 1` honest points, a constant `c` per block: the degree is used up). In the one
/// combination that is list decoded, the two therefore differ at every other honest point or
/// at none, so the candidate has `2f - 1 < 2f + 1` agreeing votes and is not in the list, or
/// (one draw in 3,329) is the true candidate. A second kind of vote does get a candidate into
/// the list beside the true one, on `2f + 1` votes: polynomials through `f + 1` honest votes.
/// Its slot values are wrong, so the selector refuses it. Both are run here, 300 releases each
/// at `n = 31` with fresh votes, and once at `n = 100`: every one releases the key and names
/// exactly the corrupt voters.
#[test]
fn packed_release_with_every_honest_vote_is_not_stopped_by_votes_on_other_polynomials() {
    for (n, trials) in [(31usize, 300usize), (100, 4)] {
        let p = Params::packed(n).unwrap();
        let f = p.f();
        assert!(p.stored_width() >= 2);
        let (ek, shares, _) = synthetic_packed_key(p);
        let true_dk = p.release(&ek, &shares).expect("all shares release");
        let slots = slot_points(p.stored_width());
        let alpha = |v: usize| F((v + 1) as u16);
        let corrupt: Vec<usize> = (0..f).collect();
        let vanishing = |points: &[F], x: F| points.iter().fold(F(1), |a, &b| a * (x - b));
        for trial in 0..trials {
            // Kind 0: right slots, through f - 1 honest votes. Kind 1: through f + 1 honest votes.
            for kind in 0..2 {
                let through: Vec<F> = (0..if kind == 0 { f - 1 } else { f + 1 }).map(|i| alpha(f + (i + trial) % (n - f))).collect();
                let scale = random(p.blocks());
                let votes: Vec<Share> = shares
                    .iter()
                    .map(|s| {
                        let v = s.index();
                        let mut data = s.fields().to_vec();
                        if corrupt.contains(&v) {
                            let x = alpha(v);
                            let shift = vanishing(&through, x) * if kind == 0 { vanishing(&slots, x) } else { F(1) };
                            data[..p.blocks()].iter_mut().zip(scale.iter()).for_each(|(d, &c)| *d = *d + (c + F(1)) * shift);
                        }
                        Share::from_raw(v, data)
                    })
                    .collect();
                let rep = p.release_attributed(&ek, &votes).unwrap_or_else(|e| panic!("n = {n}, trial {trial}, kind {kind}: {e:?} with every honest vote present"));
                assert_eq!(&rep.dk[..], &true_dk[..]);
                assert_eq!((rep.bad_validators, rep.agreeing), (corrupt.clone(), n - f), "n = {n}, trial {trial}, kind {kind}");
            }
        }
    }
}

/// What a release tolerates, exactly, in both modes at `n = 100` and `n = 2000`: with `c`
/// validators missing and `e` voting wrong (`e <= f`), the key is released if and only if
/// `c + e <= n - 2f - 1`, which is 33 at `n = 100` and 667 at `n = 2000`. So `f` wrong votes
/// need every validator at `n = 100` and all but one at `n = 2000`; with nobody wrong, 67 of
/// 100 and 1,333 of 2,000 votes release. The cases are the two sides of that boundary at its
/// two ends and in the middle. What is released is the key, and the wrong voters are named.
#[test]
fn release_tolerates_exactly_n_minus_2f_minus_1_missing_or_wrong_voters() {
    for (n, quick) in [(100usize, false), (2000, true)] {
        let f = (n - 1) / 3;
        let slack = n - 2 * f - 1;
        assert_eq!((f, slack), if n == 100 { (33, 33) } else { (666, 667) });
        for p in [Params::new(n).unwrap(), Params::packed(n).unwrap()] {
            let packed = p.stored_width() > 1;
            assert_eq!(p.release_quorum(), n - slack);
            let (ek, shares, _) = synthetic_packed_key(p);
            let true_dk = p.release(&ek, &shares[..n - slack]).expect("a quorum of right votes releases");
            // (missing, wrong): on the boundary, then one more missing.
            let mut cases = vec![(slack - f, f), (slack, 0), (slack - f / 2, f / 2)];
            if !quick {
                cases.extend([(slack - 1, 1), (slack - f + 1, f - 1), (0, 0), (0, f)]);
            }
            for (c, e) in cases {
                // The first `e` validators vote wrong, the next `c` are missing.
                let wrong: Vec<usize> = (0..e).collect();
                let votes = |missing: usize| votes_with(&shares, &(e..e + missing).collect::<Vec<_>>(), &wrong);
                let rep = p.release_attributed(&ek, &votes(c)).unwrap_or_else(|err| panic!("n = {n}, packed {packed}, {c} missing, {e} wrong: {err:?}"));
                assert_eq!(&rep.dk[..], &true_dk[..]);
                assert_eq!((rep.bad_validators, rep.agreeing), (wrong.clone(), n - c - e), "n = {n}, packed {packed}, {c} missing, {e} wrong");
                if c + e == slack {
                    let want = if n - c - 1 < p.release_quorum() { ReleaseError::Insufficient } else { ReleaseError::Uncorrectable };
                    assert_eq!(p.release_attributed(&ek, &votes(c + 1)).err(), Some(want), "n = {n}, packed {packed}, {} missing, {e} wrong", c + 1);
                }
            }
        }
    }
}

/// Wrong votes that hide together. A wrong column is hidden in a draw if the weights are
/// orthogonal to its error. If the corrupt voters choose their errors as multiples of one
/// vector, one such draw (probability `1/3329`) hides all of them at once: the true
/// candidate's agreeing set is then every vote, the `f` wrong ones are beyond its unique
/// radius, and the candidate does not decode. Found by the proof lane; the bound of the packed
/// report (a product over the hidden columns) does not hold against chosen votes.
///
/// What saves the release is a fresh draw, and each multiplicity has its own eight
/// (`DRAWS_PER_STAGE`): with seven such draws handed to the decoder at every multiplicity it
/// still returns the key and names the wrong voters, and with eight it fails.
#[test]
fn wrong_votes_that_hide_together_cost_a_draw_and_each_multiplicity_has_eight() {
    use crate::release::{DRAWS_PER_STAGE, MAX_MULTIPLICITY, list_decode_columns_drawing};
    let p = Params::packed(31).unwrap();
    let (n, f, d) = (p.n(), p.f(), p.degree());
    let (ek, shares, s_hat) = synthetic_packed_key(p);
    let rows = p.blocks();
    // One error vector over the block rows, scaled per voter.
    let delta = random(rows).to_vec();
    let cols_owned: Vec<Vec<F>> = shares.iter().map(|s| s.fields()[..rows].iter().zip(&delta).map(|(&v, &e)| if s.index() < f { v + F(s.index() as u16 + 1) * e } else { v }).collect()).collect();
    let cols: Vec<&[F]> = cols_owned.iter().map(|c| &c[..]).collect();
    let xs = parties(n);
    let slots = slot_points(p.stored_width());
    let valid = |out: &[F]| validate_short_s_and_e(&ek, &mut out.to_vec()).is_ok();
    // Weights orthogonal to the error vector: random but for one coordinate.
    let pivot = delta.iter().position(|e| e.0 != 0).unwrap();
    let hiding = || {
        let mut w = random(rows).to_vec();
        w[pivot] = F(0);
        w[pivot] = F(0) - dot(&w, &delta) * delta[pivot].inv();
        assert_eq!(dot(&w, &delta), F(0));
        w
    };
    for (bad_draws, released) in [(DRAWS_PER_STAGE - 1, true), (DRAWS_PER_STAGE, false)] {
        // At every multiplicity the first `bad_draws` draws hide the wrong votes.
        let mut seen = 0;
        let mut draw = || {
            seen += 1;
            if (seen - 1) % DRAWS_PER_STAGE < bad_draws { hiding() } else { random(rows).to_vec() }
        };
        let got = list_decode_columns_drawing(&xs, d, &slots, &cols, 2 * f + 1, 2 * f + 1, &valid, &ek, &mut draw);
        assert!(seen <= DRAWS_PER_STAGE * MAX_MULTIPLICITY);
        match got {
            Some((out, bad)) => {
                assert!(released, "decoded although every draw of a multiplicity hid the wrong votes");
                assert_eq!((&out[..], bad), (&s_hat[..], (0..f).collect()));
            }
            None => assert!(!released, "seven hiding draws at a multiplicity left no draw to decode with"),
        }
    }
}

/// The challenge of the last fold of the square check must not be a point of the real pairs:
/// there, and only there, the random pair that blinds the three openings has weight zero.
#[test]
fn the_random_pair_of_the_square_check_has_weight_zero_exactly_at_the_points_of_the_real_pairs() {
    use crate::packed::{exposing_challenge, lagrange_at};
    let total = 7;
    for v in 0..40u16 {
        let r = Ext::from_base(F(v));
        // (At the pair's own point the weight is one, and r = 0 is no node.)
        assert_eq!(exposing_challenge(total, r), (1..total as u16).contains(&v), "{v}");
        assert_eq!(lagrange_at(total, r)[total - 1].is_zero(), (1..total as u16).contains(&v), "{v}");
    }
    let mut limbs = [F(0); EXT_DEG];
    (limbs[0], limbs[1]) = (F(3), F(1));
    assert!(!exposing_challenge(total, Ext(limbs)) && !lagrange_at(total, Ext(limbs))[total - 1].is_zero());
    // An honest session does not meet such a challenge, and has the abort reason if it did.
    let _ = AbortReason::ExposingChallenge;
}

/// Hidden wrong votes that decode to rows of their own (found by the proof lane on the
/// decoder's loop). The corrupt voters add `delta_q * g(x)` to block row `q`, with `g` of the
/// stored degree vanishing at as many honest points: their votes lie, row by row, on `T + delta g`,
/// which also passes through those honest votes. In a draw whose weights are orthogonal to
/// `delta` (one in 3,329) all of them hide: the true candidate's agreeing set is every vote, and
/// its nearest codeword is not the key but `T + delta g`, 27 votes away at `n = 100` against a
/// radius of 29. That decodes, 73 votes lie on it, and its key is not valid. A decoder that
/// draws again only when a candidate did not decode ends there with every honest vote present.
///
/// Here every draw hides the wrong votes but one: the second draw at the multiplicity that
/// reaches the 67 right votes. Each hiding pass takes nothing and is repeated, eight times at
/// the multiplicities before; the one clear draw has both candidates in its list, the other
/// polynomial first (73 votes against 67), which is passed over. The key comes back and the 33
/// are named. With clear draws throughout, the other polynomial is in every list and is
/// refused without a new draw (all 73 votes of its agreeing set lie on it, so nothing is
/// hidden there): one draw at each multiplicity.
#[test]
fn hidden_wrong_votes_that_decode_to_another_polynomial_are_drawn_again() {
    use crate::release::{DRAWS_PER_STAGE, list_decode_columns_drawing};
    let p = Params::packed(100).unwrap();
    let (n, f, d, rows) = (p.n(), p.f(), p.degree(), p.blocks());
    assert_eq!((f, d, p.stored_width()), (33, 40, 8));
    let (ek, shares, s_hat) = synthetic_packed_key(p);
    let xs = parties(n);
    // g vanishes at the d honest points after the corrupt ones; delta is any nonzero vector.
    let g = |x: F| xs[f..f + d].iter().fold(F(1), |a, &root| a * (x - root));
    let delta = random(rows).to_vec();
    let votes: Vec<Share> = shares
        .iter()
        .map(|s| {
            let mut data = s.fields().to_vec();
            if s.index() < f {
                let shift = g(xs[s.index()]);
                data[..rows].iter_mut().zip(&delta).for_each(|(v, &e)| *v = *v + e * shift);
            }
            Share::from_raw(s.index(), data)
        })
        .collect();
    let cols: Vec<&[F]> = votes.iter().map(|v| &v.fields()[..rows]).collect();
    let slots = slot_points(p.stored_width());
    let valid = |out: &[F]| validate_short_s_and_e(&ek, &mut out.to_vec()).is_ok();
    // The unique decoding of all votes is the other polynomial, on 73 of them, and not a key.
    let (other, off) = crate::release::decode_columns(&xs, d + 1, &slots, &cols, &ek).unwrap();
    assert!(off.len() == n - f - d && off.iter().all(|&i| i >= f + d) && !valid(&other));
    // The multiplicities the decoder goes through until one reaches the right votes.
    let (mut reached, mut stages) = (n + 1, 0);
    for s in 1..=crate::release::MAX_MULTIPLICITY {
        if let Some(a) = crate::gs::smallest_agreement(n, d, 2 * f + 1, s).filter(|a| *a < reached) {
            (reached, stages) = (a, stages + 1);
            if a <= n - f {
                break;
            }
        }
    }
    assert!(reached == n - f && stages >= 2, "{stages} multiplicities down to an agreement of {reached}");
    let pivot = delta.iter().position(|e| e.0 != 0).unwrap();
    let clear_draw = DRAWS_PER_STAGE * (stages - 1) + 2;
    for hiding in [true, false] {
        let mut seen = 0;
        let mut draw = || {
            seen += 1;
            let mut w = random(rows).to_vec();
            if hiding && seen != clear_draw {
                w[pivot] = F(0);
                w[pivot] = F(0) - dot(&w, &delta) * delta[pivot].inv();
            }
            w
        };
        let (out, bad) = list_decode_columns_drawing(&xs, d, &slots, &cols, 2 * f + 1, 2 * f + 1, &valid, &ek, &mut draw).expect("a pass that lost the true candidate was not repeated");
        assert_eq!((&out[..], bad), (&s_hat[..], (0..f).collect()));
        assert_eq!(seen, if hiding { clear_draw } else { stages }, "hiding draws: {hiding}");
    }
    // And the release itself, with its own draws.
    let rep = p.release_attributed(&ek, &votes).unwrap();
    assert_eq!((rep.bad_validators, rep.agreeing), ((0..f).collect(), n - f));
}
