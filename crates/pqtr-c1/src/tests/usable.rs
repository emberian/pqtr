//! `docs/c1/v2/usable.md` §4, the implementer's list, in its order. Test names are the list's.

use crate::dem::{self, DemError};

// ------------------------------------------------------------------ item 1: the DEM

/// Seal and open, at the lengths of a key, a pad share and an envelope; the empty message.
#[test]
fn c1u_dem_roundtrip() {
    let key = [7u8; 32];
    for len in [0usize, 1, 32, 135, 136, 137, 4096 * 8, 100_000] {
        let m: Vec<u8> = (0..len).map(|i| (i * 31 % 256) as u8).collect();
        let body = dem::seal(&key, b"ctx", &m);
        assert_eq!(body.len(), len + dem::OVERHEAD);
        assert_eq!(dem::open(&key, b"ctx", &body).unwrap(), m);
        if len > 0 {
            // The pad hides the message.
            assert_ne!(&body[32..32 + len], &m[..]);
        }
    }
}

/// One byte flipped in κ, in c or in τ, another key, or another context: refused, at the check
/// that sees it first.
#[test]
fn c1u_dem_rejects_tag_and_key_commitment() {
    let key = [9u8; 32];
    let m = b"a pad share of one attempt".to_vec();
    let body = dem::seal(&key, b"ctx", &m);
    for at in 0..body.len() {
        let mut bad = body.clone();
        bad[at] ^= 0x01;
        let want = if at < 32 {
            DemError::KeyCommitment
        } else {
            DemError::Tag
        };
        assert_eq!(dem::open(&key, b"ctx", &bad), Err(want), "byte {at}");
    }
    let mut other = key;
    other[0] ^= 1;
    assert_eq!(
        dem::open(&other, b"ctx", &body),
        Err(DemError::KeyCommitment)
    );
    assert_eq!(dem::open(&key, b"ctX", &body), Err(DemError::Tag));
    assert_eq!(dem::open(&key, b"ctx", &body[..63]), Err(DemError::Short));
    assert_eq!(dem::key_commitment(&key).as_slice(), &body[..32]);
}

/// Fixed vectors computed by `scripts/dem_vectors.py` with Python's SHAKE256 from the
/// description, not from this code.
#[test]
fn c1u_dem_vectors() {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let cases: [([u8; 32], &[u8], Vec<u8>, &str); 3] = [
        (
            [0; 32],
            b"",
            Vec::new(),
            "5f4a13c7624f8c7deb6bb7f9010c2ba57ee0283c17767febc64efa2fdfdbcd8c1c397bc241282379b70f4b0c13349f1b2dba95d7be85825df5c55e19f721ba47",
        ),
        (
            core::array::from_fn(|i| i as u8),
            b"ctx",
            b"hello".to_vec(),
            "d89402bfb351396ba372ef6dfc61986a4703139b824f179fa6433ae7f312f7bc96db0b21c662c7077a588b0b280f7fa2161d3d84daf19d294f41e409585a577400a29dfc9f",
        ),
        (
            [0xa5; 32],
            b"c1a/envelope",
            (0..300).map(|i| (i % 251) as u8).collect(),
            "56cb35b86e96d01931dd0025f307a24490dab7392cacea9c3ff96ee7ba2e2a71e53029b646f45ef3e1223a0e2fe35dbd738895b93d9798ccd30da49880ff263661a34996f9fafd65ce2293c5e4acc87422336fe33b61fd8035250fd9fb56ace034665e2785d46d3ec4e4698efa5fbbce30da142697ddec9d3c870b16200d9e0bd54fb409fbaa03893f9bc95191b40cee2fc261263c13e493c4c8b8a85a1772d79f7a2d69692ce796a8ea6c5ed93ffde126398d6253a8dc5d147ce5b5f47423c05e59249560775555c9d93a4d8aacc75f59bd9340c8b0c96cd3010d7221174b01b49d2aeb13b7987a718450d3d2f3c2d9d1a56749e6de53e268c71e31344906e907132f1650b59d18595772d46de1ec3b9e627fdc2ddb646f09f8fa17ee46272c72df6ec50cd27ab88790e98233572c5d1ac6060cb9f54c2f050a9cc369ce08417e415dda33b06de63ddc4ff8ecc95a3b6ac18002a615478c5da2a2905a01112e6fd6e72901159dd284aea8b9",
        ),
    ];
    for (key, ctx, m, want) in cases {
        let body = dem::seal(&key, ctx, &m);
        assert_eq!(body, hex(want));
        assert_eq!(dem::open(&key, ctx, &body).unwrap(), m);
    }
}

// ------------------------------------------------------------------ item 2: E1

use super::support::*;
use crate::dealing::{self, DealingSpec};
use crate::gauss::ShakeRng;
use crate::sim::{DealingDelays, Sim};
use crate::store::{Key, Store};
use crate::validator::NetMsg;
use pqtr_core::keccak;
use std::sync::Arc;

/// After round 1 a dealer holds its signed header and the n committed envelopes and nothing
/// from which the dealing follows: no secret, no plaintext opening, no randomness. Checked by
/// trying: every long-lived value in what a corruption hands over (`corruption_view`), used as
/// the seed of the dealing the way the code before E1 used its long-term seed, gives another
/// dealing (another root), and the secrets of the kept dealing are not in the view.
///
/// Until the answer round of the session is over the dealer holds the session's envelope keys
/// (it may have to publish one, E5); item 3's test shows they are erased afterwards.
#[test]
fn c1a_dealer_state_after_round1_has_no_dealing() {
    let mut sim = boot(toy(4, 1), &[], &[], b"e1-view");
    let spec = DealingSpec::prep(&sim.setup, 1);
    let j = spec.dealers[0];
    let dealt = sim.validators[j].deal_round1(&spec).unwrap();
    let root = dealt.header.body.proof.root;
    drop(dealt);
    let view = sim.validators[j].corruption_view();
    let copy = view.dealt.get(&1).expect("the dealer keeps its dealing");
    assert_eq!(copy.header.body.proof.root, root);
    assert_eq!(copy.envelopes.len(), sim.setup.n);
    // A second round 1 for the session gives the kept header, not a second dealing.
    let again = sim.validators[j].deal_round1(&spec).unwrap();
    assert_eq!(again.header.body.proof.root, root);
    assert!(again.openings.is_empty());
    // Every value of the view, as a seed in the derivation before E1.
    let mut candidates: Vec<[u8; 32]> = vec![view.decode_salt];
    candidates.extend(view.out.iter().map(|r| r.state));
    candidates.extend(view.inn.iter().map(|r| r.state));
    for seed in candidates {
        let dseed = keccak(&[b"c1v2/deal-seed", &seed, &spec.session.bytes()]);
        let mut rng = ShakeRng::from_parts(&[b"c1v2/dealing", &dseed]);
        let secrets = dealing::sample_secrets(&spec, &sim.shamir, &mut rng);
        let keys = crate::msg::trusted_setup(sim.setup.n, &[0; 32]).1;
        let d = dealing::deal(&spec, &sim.shamir, &keys[j], &secrets, None, &mut rng);
        assert_ne!(
            d.header.body.proof.root, root,
            "a seed in the view gives the dealing"
        );
    }
    // While the window of the session is open the dealer still holds its envelope keys (it
    // may have to publish one, E5); item 3's `c1a_dealer_after_window_cannot_open_its_envelopes`
    // shows they are gone once the answer round is over.
    let i = (j + 1) % sim.setup.n;
    let k = dealing::session_key(
        &view.out[i]
            .at(dealing::ratchet_index(&spec.session))
            .unwrap(),
        &spec.session,
        j,
        i,
    );
    assert_eq!(dealing::key_commit(&k), copy.header.body.key_commits[i]);
}

/// A dealer asked for an envelope again (Rule 7) sends the committed one, byte for byte, from
/// the copy it kept since round 1: it cannot make the dealing again.
#[test]
fn c1a_resend_is_the_committed_ciphertext() {
    let mut sim = Sim::new(toy(7, 2), &[5, 6], b"e1-resend");
    sim.record_events = true;
    sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
        NetMsg::Pre(_) | NetMsg::Echo(_) | NetMsg::Rel(_) => vec![],
        other => vec![other],
    }));
    sim.run_dkg();
    sim.dealing_delays = DealingDelays {
        envelopes: [(4, 2)].into(),
        complaints: [(2, 4)].into(),
        ..Default::default()
    };
    sim.run_prep(4);
    sim.dealing_delays = DealingDelays::default();
    assert!(sim.validators[2].pool_state(4).is_none());
    let kept = sim.validators[4].corruption_view().dealt[&4].envelopes[2].clone();
    let ctx = crate::codec::Ctx::new(&sim.setup, &sim.roster);
    let kept_bytes = crate::codec::encode(&ctx, &kept);
    sim.start_consensus(4, 4);
    sim.run(10_000_000);
    let resent: Vec<_> = sim
        .events
        .iter()
        .filter_map(|e| match e {
            crate::sim::Event::Deliver {
                from: 4,
                to: 2,
                msg: NetMsg::Envelope(env),
            } => Some(env.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(resent.len(), 1, "one envelope sent again");
    assert_eq!(crate::codec::encode(&ctx, &*resent[0]), kept_bytes);
    assert!(
        sim.validators[2]
            .trace
            .contains(&crate::validator::Trace::PoolCompleted { pool: 4 })
    );
    assert_released(&sim, 4);
    // The pool is consumed: the dealer no longer keeps the dealing, nor its record.
    assert!(!sim.validators[4].corruption_view().dealt.contains_key(&4));
    assert!(
        !crate::store::Store::keys(&sim.stores[4])
            .unwrap()
            .contains(&crate::store::Key::Dealt(4))
    );
}

// ------------------------------------------------------------------ item 3: E2, E4, E5

use crate::dealing::{Complaint, ComplaintKind};
use crate::msg::Signed;
use crate::sim::DealingHooks;

/// An honest session with the ratchet keys, the commitments and the DEM: every dealer
/// qualified, no complaint, every validator holds the pool.
#[test]
fn c1a_honest_session_unchanged() {
    for (n, f) in [(4, 1), (7, 2)] {
        let mut sim = boot(toy(n, f), &[], &[], b"e2-honest");
        let report = sim.run_prep(1);
        assert!(report.complaints.is_empty() && report.answers.is_empty());
        assert_eq!(report.verdicts.len(), 2 * f + 1);
        assert!(
            report
                .verdicts
                .values()
                .all(|v| v.qualified && v.evidence.is_empty())
        );
        for v in &sim.validators {
            assert!(v.pool_state(1).is_some());
        }
        for h in report.headers.values() {
            assert_eq!(h.body.key_commits.len(), n);
        }
    }
}

/// What a corruption hands over once a Prep session has closed with a pool: the long-term share,
/// the seat's share of the new pool, and nothing of the session that made it (no partial pool,
/// no buffered envelope, no aggregate of received shares). The kept copy of its own dealing is
/// `c1a_dealer_after_window_cannot_open_its_envelopes`'s subject.
#[test]
fn c1a_view_after_a_session_holds_its_pool_share_only() {
    let mut sim = boot(toy(4, 1), &[], &[], b"e1-view-after");
    let spec = DealingSpec::prep(&sim.setup, 1);
    sim.run_prep(1);
    for v in &sim.validators {
        let view = v.corruption_view();
        assert!(view.sk.is_some(), "the long-term share stays");
        assert_eq!(
            view.pools.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            vec![1]
        );
        assert!(view.partial.iter().all(|(p, _)| *p != 1));
        assert!(view.envelopes.is_empty());
        assert!(view.sessions.iter().all(|(id, ..)| *id != spec.session));
    }
}

/// A corrupt dealer commits, for honest receiver 0, to a key that is not the pair's: receiver
/// 0's key misses the commitment, it files `KeyMismatch`, the dealer stays silent in round 3,
/// and every validator disqualifies it. With the dealer answering with a key that matches the
/// commitment (here impossible: it would need a preimage) it would stay.
#[test]
fn c1a_key_mismatch_disqualifies_a_silent_dealer() {
    let mut sim = boot(toy(4, 1), &[3], &[], b"e5-mismatch");
    let spec = DealingSpec::prep(&sim.setup, 1);
    assert!(spec.is_dealer(3));
    let mut hooks = DealingHooks {
        round1: Some(Box::new(|ctx, d, _| {
            let mut body = d.header.body.clone();
            body.key_commits[0] = [0x5a; 32];
            d.header = Signed::sign(body, ctx.me, &ctx.keys.sig_sk);
        })),
        round3: Some(Box::new(|_, answers| answers.clear())),
        ..Default::default()
    };
    let report = sim.run_prep_with(1, &mut hooks);
    assert!(
        report.complaints.iter().any(|c| c.signer == 0
            && c.body.dealer == 3
            && c.body.kind == ComplaintKind::KeyMismatch)
    );
    let v = &report.verdicts[&3];
    assert!(!v.qualified);
    assert_eq!(v.excluded_without_evidence, Some("unanswered key mismatch"));
    // The honest dealers are unaffected and the pool exists without 3.
    for (j, v) in &report.verdicts {
        assert_eq!(v.qualified, *j != 3, "dealer {j}");
    }
    assert!(
        sim.validators[0]
            .pool_record(1)
            .is_some_and(|r| !r.qualified.contains(&3))
    );
}

/// A corrupt receiver files a false `KeyMismatch` against an honest dealer. The dealer answers
/// with the key of that receiver's envelope and stays qualified; the published key opens that
/// envelope, whose share the corrupt receiver had anyway, and no other.
#[test]
fn c1a_false_key_mismatch_reveals_only_the_complainer_share() {
    let mut sim = boot(toy(4, 1), &[3], &[], b"e5-false");
    let spec = DealingSpec::prep(&sim.setup, 1);
    let dealer = spec.dealers[0];
    assert_ne!(dealer, 3);
    let mut hooks = DealingHooks {
        round2: Some(Box::new(move |ctx, cs| {
            if ctx.me == 3 {
                cs.push(Signed::sign(
                    Complaint {
                        session: ctx.spec.session,
                        complainer: 3,
                        dealer,
                        kind: ComplaintKind::KeyMismatch,
                    },
                    3,
                    &ctx.keys.sig_sk,
                ));
            }
        })),
        ..Default::default()
    };
    let report = sim.run_prep_with(1, &mut hooks);
    assert!(report.verdicts[&dealer].qualified);
    assert!(report.verdicts[&dealer].evidence.is_empty());
    let answer = report
        .answers
        .iter()
        .find(|a| a.signer == dealer && a.body.envelope.recipient == 3)
        .expect("the dealer answers");
    let key = answer.body.key.expect("with the key");
    let copy = &sim.validators[dealer].corruption_view().dealt[&1];
    let aad = |i: usize| {
        let mut a = b"c1v2/env".to_vec();
        a.extend_from_slice(&spec.session.bytes());
        a.extend_from_slice(&(dealer as u32).to_le_bytes());
        a.extend_from_slice(&(i as u32).to_le_bytes());
        a
    };
    for (i, env) in copy.envelopes.iter().enumerate() {
        let opens = crate::dem::open(&key, &aad(i), &env.ct).is_ok();
        assert_eq!(
            opens,
            i == 3,
            "the published key opens envelope {i}: {opens}"
        );
    }
    assert!(sim.validators.iter().all(|v| v.pool_state(1).is_some()));
}

/// The judge of an `Open` complaint checks the key against the header's commitment. A
/// complainer that names another key (under which the good envelope does not open) is at fault;
/// the committed key on a good envelope also puts it at fault; the committed key on a bad
/// envelope convicts the dealer.
#[test]
fn c1a_open_checks_the_key_commitment() {
    let setup = toy(4, 1);
    let (roster, keys) = crate::msg::trusted_setup(4, &[4; 32]);
    let shamir = crate::shamir::ShamirCtx::new(setup.params.q, 4);
    let spec = DealingSpec::prep(&setup, 1);
    let dealer = spec.dealers[0];
    let i = (dealer + 1) % 4;
    let mut rng = ShakeRng::from_parts(&[b"e5-open"]);
    let secrets = dealing::sample_secrets(&spec, &shamir, &mut rng);
    let good = dealing::deal(&spec, &shamir, &keys[dealer], &secrets, None, &mut rng);
    let committed = dealing::receive_key(&keys[i], &spec.session, dealer).unwrap();
    let judge = |d: &dealing::Dealt, key: [u8; 32]| {
        let env = &d.envelopes[i];
        let c = Signed::sign(
            Complaint {
                session: spec.session,
                complainer: i,
                dealer,
                kind: ComplaintKind::Open {
                    ct: env.ct.clone(),
                    env_path: env.env_path.clone(),
                    key,
                },
            },
            i,
            &keys[i].sig_sk,
        );
        let header = Arc::new(d.header.clone());
        dealing::judge_dealer(&spec, &shamir, &roster, &header, &[Arc::new(c)], &[])
    };
    let wrong = judge(&good, [0x77; 32]);
    assert!(
        wrong.qualified,
        "a key the header does not commit to shows nothing"
    );
    assert!(matches!(
        wrong.evidence[..],
        [dealing::DealingEvidence::FalseComplaint { .. }]
    ));
    let right_good = judge(&good, committed);
    assert!(right_good.qualified);
    // A dealer that seals receiver i's opening with a share off by one, under the committed
    // key, and commits to it.
    let mut bad = dealing::deal(&spec, &shamir, &keys[dealer], &secrets, None, &mut rng);
    let mut opening = bad.openings[i].clone();
    opening.x_shares[0][0] = (opening.x_shares[0][0] + 1) % setup.params.q;
    let k = dealing::send_key(&keys[dealer], &spec.session, i).unwrap();
    bad.envelopes[i].ct = Arc::new(dealing::seal_opening(&spec, &k, dealer, i, &opening));
    bad.recommit(&shamir, &keys[dealer]);
    let convicted = judge(&bad, committed);
    assert!(!convicted.qualified);
    assert!(matches!(
        convicted.evidence[..],
        [dealing::DealingEvidence::BadDealing { .. }]
    ));
}

/// After the answer round of a session is over, nothing a corruption of the dealer hands over
/// opens its envelopes of that session: its outgoing ratchet states are past the session, and
/// the envelope keys cannot be computed from them. Before then (control) they open.
#[test]
fn c1a_dealer_after_window_cannot_open_its_envelopes() {
    let mut sim = boot(toy(4, 1), &[], &[], b"e2-window");
    let spec = DealingSpec::prep(&sim.setup, 1);
    let sigma = dealing::ratchet_index(&spec.session);
    let j = spec.dealers[0];
    let aad = |i: usize| {
        let mut a = b"c1v2/env".to_vec();
        a.extend_from_slice(&spec.session.bytes());
        a.extend_from_slice(&(j as u32).to_le_bytes());
        a.extend_from_slice(&(i as u32).to_le_bytes());
        a
    };
    let opens_with_view = |sim: &Sim| -> usize {
        let view = sim.validators[j].corruption_view();
        let copy = &view.dealt[&1];
        let mut opened = 0;
        for (i, env) in copy.envelopes.iter().enumerate() {
            // The dealer's envelope to itself holds its own point, which a corruption hands
            // over as the receiver's share in any case (the pair (j, j) has one root both ways).
            if i == j {
                continue;
            }
            // Every state of the view, at every index it can still reach up to the session.
            for r in view.out.iter().chain(&view.inn) {
                if let Some(state) = r.at(sigma) {
                    for (a, b) in [(j, i), (i, j)] {
                        let k = dealing::session_key(&state, &spec.session, a, b);
                        if crate::dem::open(&k, &aad(i), &env.ct).is_ok() {
                            opened += 1;
                        }
                    }
                }
            }
        }
        opened
    };
    // Round 1 only: the window is open, the dealer can still publish any of its keys.
    sim.validators[j].deal_round1(&spec).unwrap();
    assert_eq!(opens_with_view(&sim), sim.setup.n - 1);
    // The whole session; then the window is over.
    sim.run_prep(1);
    assert!(sim.validators[j].pool_state(1).is_some());
    assert_eq!(opens_with_view(&sim), 0);
    let view = sim.validators[j].corruption_view();
    assert!(view.out.iter().all(|r| r.index > sigma));
}

/// How many of dealer `j`'s envelopes of Prep session 1 (to the others, kept in its dealing's
/// copy) the keys `j` holds now open, at every index its ratchet states still reach.
fn envelopes_opened_by(sim: &Sim, j: usize) -> usize {
    let spec = DealingSpec::prep(&sim.setup, 1);
    let sigma = dealing::ratchet_index(&spec.session);
    let aad = |i: usize| {
        let mut a = b"c1v2/env".to_vec();
        a.extend_from_slice(&spec.session.bytes());
        a.extend_from_slice(&(j as u32).to_le_bytes());
        a.extend_from_slice(&(i as u32).to_le_bytes());
        a
    };
    let view = sim.validators[j].corruption_view();
    let Some(copy) = view.dealt.get(&1) else {
        return 0;
    };
    let mut opened = 0;
    for (i, env) in copy.envelopes.iter().enumerate().filter(|(i, _)| *i != j) {
        for r in view.out.iter().chain(&view.inn) {
            if let Some(state) = r.at(sigma) {
                for (a, b) in [(j, i), (i, j)] {
                    let k = dealing::session_key(&state, &spec.session, a, b);
                    if crate::dem::open(&k, &aad(i), &env.ct).is_ok() {
                        opened += 1;
                    }
                }
            }
        }
    }
    opened
}

/// Audit C1-1. The ratchet states lived in memory only: a dealer restarted after its window
/// closed was built again from the setup's roots, at index 0, and a corruption then opened
/// every envelope of every session it had dealt. Now the states are a record
/// (`Key::Ratchets`), written at the first start and whenever they move, before anything after
/// that leaves; a restart resumes from it. The dealer is killed and restarted after the
/// session, and at every write it makes during the session: after a restart its states are
/// those of its record, never below what it had reached on storage, and once the window's
/// closing is on storage nothing it holds opens the window's envelopes.
#[test]
fn c1a_a_dealer_restarted_after_its_window_resumes_from_its_ratchet_record() {
    let spec = DealingSpec::prep(&toy(4, 1), 1);
    let sigma = dealing::ratchet_index(&spec.session);
    let j = spec.dealers[0];
    let indices = |sim: &Sim| -> Vec<u64> {
        let view = sim.validators[j].corruption_view();
        view.out.iter().chain(&view.inn).map(|r| r.index).collect()
    };
    let recorded = |sim: &Sim| -> Option<Vec<u64>> {
        let bytes = sim.stores[j].get(Key::Ratchets).unwrap()?;
        let mut out = vec![];
        let mut rest = &bytes[..];
        for _ in 0..2 {
            let n = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            rest = &rest[4..];
            for _ in 0..n {
                out.push(u64::from_le_bytes(rest[..8].try_into().unwrap()));
                rest = &rest[40..];
            }
        }
        Some(out)
    };
    // The first start writes the record, at the roots' index, before anything happens.
    let fresh = Sim::new(toy(4, 1), &[], b"c1-1-fresh");
    assert_eq!(recorded(&fresh), Some(vec![0; 8]));
    // The whole session, then a restart.
    let mut sim = boot(toy(4, 1), &[], &[], b"c1-1-restart");
    sim.run_prep(1);
    assert!(sim.validators[j].pool_state(1).is_some());
    assert_eq!(envelopes_opened_by(&sim, j), 0);
    let reached = indices(&sim);
    assert_eq!(recorded(&sim).as_ref(), Some(&reached));
    sim.kill(j);
    sim.restart(j, 0);
    assert_eq!(indices(&sim), reached);
    assert_eq!(envelopes_opened_by(&sim, j), 0);
    // Killed at every write of the session.
    let probe = |crash: Option<u64>| -> u64 {
        let mut sim = boot(toy(4, 1), &[], &[], b"c1-1-every");
        let before = sim.stores[j].puts();
        if let Some(k) = crash {
            sim.stores[j].crash_after_writes(k);
        }
        sim.run_prep(1);
        let writes = sim.stores[j].puts() - before;
        let on_record = recorded(&sim);
        sim.kill(j);
        sim.restart(j, 0);
        let now = indices(&sim);
        match on_record {
            Some(r) => assert_eq!(now, r, "crash after {crash:?} writes"),
            None => assert!(now.iter().all(|&i| i == 0)),
        }
        let closed = now[..4]
            .iter()
            .enumerate()
            .all(|(p, &i)| p == j || i > sigma);
        if closed {
            assert_eq!(
                envelopes_opened_by(&sim, j),
                0,
                "crash after {crash:?} writes"
            );
        }
        writes
    };
    let points = pqtr_core::durable::every_crash_point(probe);
    assert!(points >= 3, "{points}");
}

/// Closing a session's window keeps the keys of the sessions after it that are not dealt yet,/// Closing a session's window keeps the keys of the sessions after it that are not dealt yet,
/// even while a later session's window is open: dealer 1 deals session 5, then sessions 1 and
/// 3 close and open in turn; it can still deal session 3 after session 1 has closed.
#[test]
fn c1a_closing_a_window_keeps_the_later_sessions_keys() {
    let mut sim = boot(toy(4, 1), &[], &[], b"e2-later");
    let j = 1;
    let s5 = DealingSpec::prep(&sim.setup, 5);
    let s3 = DealingSpec::prep(&sim.setup, 3);
    assert!(s5.is_dealer(j) && s3.is_dealer(j));
    sim.validators[j].deal_round1(&s5).unwrap();
    sim.run_prep(1);
    assert!(
        sim.validators[j].deal_round1(&s3).is_some(),
        "session 3's keys are still there"
    );
    // A session below a closed window cannot be dealt any more.
    sim.run_prep(3);
    let s2 = DealingSpec::prep(&sim.setup, 2);
    if s2.is_dealer(j) {
        assert!(sim.validators[j].deal_round1(&s2).is_none());
    }
}
