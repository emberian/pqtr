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
        let (quorum, commit) = (2 * f + 1, crate::bft::CommitCertificate::quorum_size(n));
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
    for round in plan.schedule() {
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

/// The guard on the claim: it is accepted only if at most `t` members are missing from the
/// opening. Inside the model (corrupt and late members together at most `t`) that always holds,
/// and at least `m - t > Dc` honest members confirm, which fixes the polynomial of the claim
/// check. Outside it the corrupt members can fit their confirmations to a public key the king
/// made up, whenever the honest members in the opening are `Dc` or fewer: the polynomial has
/// degree 5 here, and it has to pass through their confirmations and through two slot values.
///
/// - Finality reaches four honest members late, and the three corrupt ones include the opening
///   king. Six of ten take part: the guard refuses the claim, the openings go on the chain, the
///   key is the right one, the king and the two that confirmed its claim are slashed, and the
///   late members are only absent. Without the guard the made-up key would stand.
/// - **What the guard does not cover.** With three honest members late, seven take part, which
///   is `m - t`: the guard lets the claim through, four honest confirmations do not fix a
///   polynomial of degree 5, and the made-up key stands. That is three corrupt and three late of
///   ten, twice what the model allows. The condition that would hold for any number of late
///   members is `t + Dc + 1` members in the opening (nine of ten here; 89 of 100 at the default
///   widths), at the price of a chain fallback whenever more are missing.
#[test]
fn a_claim_is_not_taken_from_an_opening_that_too_many_members_are_missing_from() {
    use crate::sharing::dot_base_ext;
    let p = fixed();
    let corrupt = BTreeSet::from([3usize, 4, 5]);
    for late in [BTreeSet::from([6usize, 7, 8, 9]), BTreeSet::from([7usize, 8, 9])] {
        let honest_ready: Vec<usize> = (0..10).filter(|j| !corrupt.contains(j) && !late.contains(j)).collect();
        let mut fitted = 0;
        let inner = adversary(&[3, 4, 5], |ctx, me, mut out| {
            let pk = ctx.plan.packed();
            assert_eq!((pk.t, pk.dc, pk.open_king), (3, 5, 3));
            match ctx.round {
                Round::KingPost if me == 3 => {
                    let Some(PostBody::Fields(claim)) = out.post.as_mut() else { panic!("the king has the openings it needs") };
                    claim[0] = claim[0] + F(1);
                }
                Round::Claim => {
                    // The polynomial through the honest confirmations and through the values that
                    // the king's claim needs on the two slots.
                    let Some(PostBody::Fields(claim)) = ctx.chain.get(Round::KingPost, 3) else { panic!() };
                    let eta = pk.eta2(&pk.claim_coin_value(ctx.plan, ctx.chain).unwrap());
                    let mut points: Vec<F> = honest_ready.iter().map(|&j| pk.alpha[j]).collect();
                    points.extend_from_slice(&pk.beta);
                    assert!(points.len() <= pk.dc + 1);
                    let mut values: Vec<Ext> = honest_ready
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
        assert_eq!(fitted, 3);
        let r = &out.report;
        assert_eq!(r.attempts.len(), 1);
        let honest_shares = |k: &GeneratedKey| -> Vec<Share> { k.shares.iter().filter(|s| !corrupt.contains(&s.index())).cloned().collect() };
        if late.len() > 3 {
            assert!(r.traffic.by_round.contains_key(&Round::ChainOpen), "the claim was taken from six of ten members");
            assert_eq!((&r.slashed, &r.absent), (&corrupt, &late));
            for k in &out.keys {
                assert_eq!(k.shares.len(), 10);
                assert_key_ok(p, &k.ek, &k.shares, &corrupt);
            }
        } else {
            assert!(!r.traffic.by_round.contains_key(&Round::ChainOpen) && r.slashed.is_empty(), "outside the model the guard lets this claim through");
            assert!(p.release(&out.keys[0].ek, &honest_shares(&out.keys[0])).is_err(), "the first public key is the king's, and no shared key belongs to it");
            assert!(p.release(&out.keys[1].ek, &honest_shares(&out.keys[1])).is_ok());
        }
    }
}

/// A member that takes part in the opening and then withholds its coin of the claim check sends
/// every member's opening to the chain, and silence is no evidence, so it costs the member
/// nothing. With a fault record that outlives the session it can do that once: the record
/// benches it, and later openings do not ask for its coin or its confirmation.
///
/// Three corrupt members take turns, the opening king first. Three sessions go to the chain and
/// no more, however often they try; nobody is slashed or excluded, and every key is valid. The
/// record goes through its byte form between sessions, as it would across a restart.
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
            if ctx.round == Round::KingPost && me == 3 {
                kings.borrow_mut().push(pk.open_king);
            }
            // The corrupt member with the lowest index that the opening still relies on.
            let turn = corrupt.iter().copied().find(|c| !pk.benched.contains(c));
            // A benched member that sends the king something all the same, and so posts a root
            // in the round of the opening, still does not count as taking part.
            if ctx.round == Round::OSend && pk.benched.contains(&me) {
                assert!(out.p2p.is_empty(), "its program sends no opening");
                out.p2p.push((pk.mem[pk.open_king], vec![F(0); 4]));
            }
            if ctx.round == Round::Coin(pk.claim_coin()) {
                // (The benched ones would withhold too, but nothing is asked of them.)
                assert_eq!(out.post.is_some(), !pk.benched.contains(&me));
                if turn == Some(me) || pk.benched.contains(&me) {
                    out.post = None;
                }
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
    posts.iter().cloned().for_each(|post| indexed.push(post));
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
