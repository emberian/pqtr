//! Release by anchors (`crate::anchor`, `crate::release`): every vote is judged by itself, and any
//! `degree + 1` valid votes are the key.
use super::*;
use crate::{
    anchor::{Opening, leaf, rho},
    ext::Ext,
    field::F,
    protocol::{CheckFailure, PostBody, Round},
    tests::{adversary, assert_blame_sound, random32},
    tests_audit::synthetic_packed_key,
};
use pqtr_core::{Slot, merkle::Path};
use std::collections::BTreeSet;

/// How a corrupt validator can make its vote wrong, by kind: a block or an element of `r`
/// shifted, another mask share, another salt, another validator's share presented as its own.
fn wrong_vote(shares: &[Share], v: usize, kind: usize) -> Share {
    let s = &shares[v];
    match kind % 5 {
        0 => {
            let mut d = s.fields().to_vec();
            d[0] = d[0] + F(1);
            s.with_fields(d)
        }
        1 => {
            let mut d = s.fields().to_vec();
            let last = d.len() - 1;
            d[last] = d[last] + F(1);
            s.with_fields(d)
        }
        2 => {
            let mut w = s.clone();
            w.opening.mask = w.opening.mask + Ext::ONE;
            w
        }
        3 => {
            let mut w = s.clone();
            w.opening.salt[5] ^= 0x80;
            w
        }
        _ => {
            let other = &shares[(v + 1) % shares.len()];
            Share { index: v, data: other.data.clone(), opening: other.opening.clone() }
        }
    }
}

/// The release condition, `c + e <= n - degree - 1` with `c` validators missing and `e` voting
/// wrong, on both sides of its boundary: at `n = 100` and `n = 2000`, unpacked and packed at the
/// default widths, on dealt keys with dealt anchors (generation at these sizes is measured, not
/// tested, see the report). On the boundary the key is released and exactly the wrong voters are
/// named; with one more validator missing nothing is released (`Insufficient`) and nobody is
/// named. Inside the fault model (`c + e <= f`) every split releases. The wrong votes cycle
/// through every kind of wrong vote.
#[test]
fn anchored_release_on_both_sides_of_its_boundary() {
    for n in [100usize, 2000] {
        let f = (n - 1) / 3;
        for p in [Params::new(n).unwrap(), Params::packed(n).unwrap()] {
            let slack = n - p.threshold();
            assert_eq!(slack, n - p.degree() - 1);
            let (ek, anchor, shares, _) = synthetic_packed_key(p);
            let true_dk = p.release(&ek, &anchor, &shares).expect("all votes release");
            // (missing, wrong): inside the fault model, then on the boundary.
            let mut cases = vec![(0, f), (f, 0), (f / 2, f - f / 2), (0, 0)];
            cases.extend([(slack - f, f), (slack, 0), (0, slack), (slack / 2, slack - slack / 2)]);
            for (c, e) in cases {
                // The first `e` validators vote wrong, the next `c` are missing.
                let votes = |missing: usize| -> Vec<Share> { (0..n).filter(|v| !(e..e + missing).contains(v)).map(|v| if v < e { wrong_vote(&shares, v, v) } else { shares[v].clone() }).collect() };
                let rep = p.release_attributed(&ek, &anchor, &votes(c)).unwrap_or_else(|err| panic!("n = {n}, width {}, {c} missing, {e} wrong: {err:?}", p.stored_width()));
                assert_eq!(&rep.dk[..], &true_dk[..]);
                assert_eq!((rep.bad_validators, rep.valid), ((0..e).collect::<Vec<_>>(), n - c - e), "n = {n}, {c} missing, {e} wrong");
                if c + e == slack {
                    assert_eq!(p.release_attributed(&ek, &anchor, &votes(c + 1)).err(), Some(ReleaseError::Insufficient), "n = {n}, {} missing, {e} wrong", c + 1);
                }
            }
        }
    }
}

/// The same boundary on keys that the protocol generated and anchored, in both modes at `n = 10`
/// (unpacked: degree 3, 4 votes; packed with stored width 2: degree 4, 5 votes), with every
/// kind of wrong vote: any `degree + 1` valid votes release the generated key, `degree` valid
/// votes do not, and every wrong vote is named.
#[test]
fn generated_keys_release_from_any_degree_plus_one_valid_votes() {
    for p in [Params::new(10).unwrap(), crate::tests_packed::pk(10, 2, 2)] {
        let out = p.generate_keys(&[random32(), random32(), random32()], &mut Honest).unwrap();
        for key in &out.keys {
            let n = key.shares.len();
            let dk = p.release(&key.ek, &key.anchor, &key.shares).unwrap();
            let k = p.threshold();
            for e in 0..=n - k {
                let votes: Vec<Share> = (0..n).map(|v| if v < e { wrong_vote(&key.shares, v, v + e) } else { key.shares[v].clone() }).collect();
                let rep = p.release_attributed(&key.ek, &key.anchor, &votes).unwrap();
                assert_eq!((&rep.dk[..], rep.bad_validators), (&dk[..], (0..e).collect::<Vec<_>>()));
            }
            let wrong_ones = n - k + 1;
            let votes: Vec<Share> = (0..n).map(|v| if v < wrong_ones { wrong_vote(&key.shares, v, v) } else { key.shares[v].clone() }).collect();
            assert_eq!(p.release_attributed(&key.ek, &key.anchor, &votes).err(), Some(ReleaseError::Insufficient));
        }
    }
}

/// After the coin, a corrupt validator knows `ρ`, its fingerprint and its mask share, so it can
/// make another share with the same fingerprint (one linear equation). The leaf refuses it. And
/// its true share with a mask share that fits a wrong share's fingerprint: the leaf refuses that
/// too. (Without the leaf the first vote would release a key with another `r`.)
#[test]
fn a_share_made_to_fit_the_fingerprint_after_the_coin_does_not_open_the_leaf() {
    let p = Params::new(7).unwrap();
    let key = p.generate_keys(&[random32()], &mut Honest).unwrap().keys.remove(0);
    let dk = p.release(&key.ek, &key.anchor, &key.shares).unwrap();
    let len = p.share_len();
    let weights = rho(&key.anchor.header.coin, 0, len);
    let s = &key.shares[0];
    // Shift the last element of r by d and take d * rho_last off the mask share.
    let d = F(77);
    let mut data = s.fields().to_vec();
    data[len - 1] = data[len - 1] + d;
    let mut fitted = s.with_fields(data);
    fitted.opening.mask = fitted.opening.mask - weights[len - 1].scale(d);
    assert_eq!(crate::anchor::fingerprint(&weights, fitted.fields(), fitted.opening.mask), crate::anchor::fingerprint(&weights, s.fields(), s.opening.mask), "the fingerprint fits");
    assert!(!key.anchor.admits(0, fitted.fields(), &fitted.opening));
    let mut votes = key.shares.clone();
    votes[0] = fitted;
    let rep = p.release_attributed(&key.ek, &key.anchor, &votes).unwrap();
    assert_eq!((&rep.dk[..], rep.bad_validators), (&dk[..], vec![0]));
}

/// A validator corrupt when it commits can commit to anything; the commitment is not opened at
/// generation, and the session goes through. Validator 3 commits to a leaf of a share and a mask
/// share of its choosing and posts the honest fingerprint. Its vote that opens that leaf has
/// not the fingerprint, and its true share does not open the leaf: it cannot vote validly, and
/// both votes name it. The key releases from the others.
#[test]
fn a_validator_that_committed_to_a_wrong_share_cannot_vote_validly() {
    let p = Params::new(7).unwrap();
    let (chosen, salt, mask) = (vec![F(5); p.share_len()], [7u8; 32], Ext::ONE);
    let mut adv = adversary(&[3], |ctx, me, mut out| {
        if ctx.round == Round::Commit
            && let Some(PostBody::Commits(v)) = out.post.as_mut()
        {
            v[1] = leaf(&ctx.plan.session, me, 0, &salt, mask, &chosen);
        }
        out
    });
    let out = p.generate_keys(&[random32()], &mut adv).unwrap();
    assert_eq!(out.report.attempts.len(), 1, "nothing at generation looks at the leaf");
    let key = &out.keys[0];
    let dk = p.release(&key.ek, &key.anchor, &key.shares.iter().filter(|s| s.index() != 3).cloned().collect::<Vec<_>>()).unwrap();
    let own = Share { index: 3, data: zeroize::Zeroizing::new(chosen.clone()), opening: Opening { mask, salt, path: Path { index: 0, siblings: vec![] } } };
    assert!(!key.anchor.admits(3, own.fields(), own.opening()));
    for vote in [own, key.shares[3].clone()] {
        let mut votes: Vec<Share> = key.shares.iter().filter(|s| s.index() != 3).cloned().collect();
        votes.push(vote);
        let rep = p.release_attributed(&key.ek, &key.anchor, &votes).unwrap();
        assert_eq!((&rep.dk[..], rep.bad_validators), (&dk[..], vec![3]));
    }
}

/// A validator honest when it committed and corrupted after the coin can post any fingerprint.
/// One that fits a share of its liking is off the fingerprint polynomial (the honest ones fix it),
/// so the session's check refuses it, the replay names its author, and the session is run again
/// without it. Both modes.
#[test]
fn a_fingerprint_posted_after_a_late_corruption_is_refused_and_its_author_named() {
    for p in [Params::new(7).unwrap(), crate::tests_packed::pk(10, 2, 2)] {
        let corrupt = BTreeSet::from([2usize]);
        let mut adv = adversary(&[2], |ctx, _me, mut out| {
            if ctx.round == Round::Check
                && ctx.plan.committees[0].members.len() == p.n()
                && let Some(PostBody::Check { values, .. }) = out.post.as_mut()
            {
                let last = values.len() - 1;
                values[last] = values[last] + Ext::ONE;
            }
            out
        });
        let out = p.generate_keys(&[random32()], &mut adv).unwrap();
        assert_blame_sound(&out.report, &corrupt);
        assert_eq!(out.report.attempts[0].reason, Some(AbortReason::Check(CheckFailure::Anchor { key: 0 })), "width {}", p.stored_width());
        assert_eq!(out.report.attempts[0].dispute.blamed, corrupt);
        let key = &out.keys[0];
        assert!(key.shares.iter().all(|s| s.index() != 2));
        p.release(&key.ek, &key.anchor, &key.shares).unwrap();
    }
}

/// A refresh anchors the refreshed shares anew, and its fingerprints are of the members' old
/// shares, which no replay has. Unpacked (stored degree `f`) a wrong fingerprint is found by
/// decoding: its author is slashed, keeps no share, and the others release the key. Packed
/// (stored degree above `f`) decoding could put honest members off a polynomial of the corrupt
/// ones' making, so nobody is named: the attempt ends, the run ends without a refresh, and the
/// old shares and anchors still release the key.
#[test]
fn a_wrong_fingerprint_in_a_refresh_is_decoded_unpacked_and_stops_the_refresh_packed() {
    for p in [Params::new(7).unwrap(), crate::tests_packed::pk(10, 2, 2)] {
        let slot = Slot { chain_id: 2, epoch: 1, round: 1, outcome: 0 };
        let mut pool = KeyPool::generate(p, BeaconValue([4; 32]), &[slot], &mut Honest).unwrap();
        let entry = pool.public_entry(slot).unwrap();
        let before = pool.anchor(slot).unwrap().clone();
        let shares: Vec<Share> = (0..p.n()).map(|v| pool.validator_share(slot, v).unwrap()).collect();
        let dk = p.release(&entry.ek, &before, &shares).unwrap();
        let mut adv = adversary(&[1], |ctx, _me, mut out| {
            if ctx.round == Round::Check
                && let Some(PostBody::Check { values, .. }) = out.post.as_mut()
            {
                let last = values.len() - 1;
                values[last] = values[last] + Ext::ONE;
            }
            out
        });
        let refreshed = pool.proactive_refresh(&mut adv);
        if p.stored_width() == 1 {
            let report = refreshed.unwrap();
            assert_eq!(report.slashed, BTreeSet::from([1]));
            assert!(pool.anchor(slot).unwrap().records[1].is_none());
            assert!(pool.validator_share(slot, 1).is_none());
            let after: Vec<Share> = (0..p.n()).filter_map(|v| pool.validator_share(slot, v)).collect();
            assert_eq!(&p.release(&entry.ek, pool.anchor(slot).unwrap(), &after).unwrap()[..], &dk[..]);
        } else {
            assert_eq!(refreshed.err(), Some(GenError::TooManyFaults));
            assert_eq!(pool.anchor(slot).unwrap(), &before);
            assert_eq!(&p.release(&entry.ek, pool.anchor(slot).unwrap(), &shares).unwrap()[..], &dk[..]);
        }
    }
}

/// A vote is checked against its own key's leaf: a validator's share of key 1 with the opening
/// of its share of key 0 (both from one session) is not valid for either key.
#[test]
fn a_vote_opens_only_the_leaf_of_its_own_key() {
    let p = Params::new(7).unwrap();
    let out = p.generate_keys(&[random32(), random32()], &mut Honest).unwrap();
    let (k0, k1) = (&out.keys[0], &out.keys[1]);
    let mixed = Share { index: 4, data: k1.shares[4].data.clone(), opening: k0.shares[4].opening.clone() };
    assert!(!k0.anchor.admits(4, mixed.fields(), mixed.opening()));
    assert!(!k1.anchor.admits(4, mixed.fields(), mixed.opening()));
    assert!(k0.anchor.admits(4, k0.shares[4].fields(), k0.shares[4].opening()));
    assert!(k1.anchor.admits(4, k1.shares[4].fields(), k1.shares[4].opening()));
}
