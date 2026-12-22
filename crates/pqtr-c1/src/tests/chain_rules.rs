//! The chain rules (`docs/c1/v2/consistency-liveness.md` §2.7, Rules 1 to 7): the state function
//! on its own, then the validators under it: a height with no pool, a pool whose echoes split,
//! a validator without a master key, and a run that starts badly and then stabilises.

use super::algebra::central_keygen;
use super::support::*;
use crate::chain::{ChainCtx, ChainEvent, ChainParams, ChainState, Genesis, Pool, Tx};
use crate::consensus::Block;
use crate::dealing::{Complaint, ComplaintKind, DealHeader, DealingSpec};
use crate::gauss::ShakeRng;
use crate::ibe;
use crate::msg::{Signed, trusted_setup};
use crate::params::{C1Params, Mechanism, Setup};
use crate::release::{self, PoolRecord, PoolState, PostedKey};
use crate::ring::RingCtx;
use crate::shamir::ShamirCtx;
use crate::sim::{DealingDelays, Event, Sim};
use crate::validator::{NetMsg, Trace};
use std::collections::BTreeMap;
use std::sync::Arc;

fn block(height: u64, txs: Vec<Tx>) -> Block {
    Block::with_txs(height, format!("block {height}").into_bytes(), txs)
}

fn stock_pool(pool: u64) -> Pool {
    Pool {
        record: PoolRecord {
            pool,
            qualified: vec![0, 1],
        },
        headers: BTreeMap::new(),
    }
}

/// Rules 3 to 5 on the state function alone: pools go to demands first come first served, each
/// once; a height that is not done `T` blocks after its assignment demands another pool, and
/// one that is done does not; assignments are numbered and stop at the release budget; sessions
/// are opened while the stock is short and never beyond the budget.
#[test]
fn c1v2_chain_assigns_pools_once_in_order_and_within_the_budget() {
    let params = C1Params {
        log2_releases: 3,
        ..C1Params::TOY_D256
    };
    let mut setup = Setup::new(params, 4, 1);
    setup.chain = ChainParams {
        round: 2,
        stock: 0,
        open_per_block: 2,
        retry: 3,
    };
    assert_eq!(setup.release_budget(), 8);
    let ring = RingCtx::new(params);
    let shamir = ShamirCtx::new(params.q, setup.n);
    let (roster, _keys) = trusted_setup(setup.n, &[7; 32]);
    let (mpk, _s_prime, s) = central_keygen(&ring, b"chain-rules");
    let ctx = ChainCtx {
        ring: &ring,
        shamir: &shamir,
        roster: &roster,
        mpk: &mpk,
    };
    let genesis = Genesis {
        base: 10,
        first_session: 100,
        stock: (0..5).map(stock_pool).collect(),
        slot_identities: false,
    };
    let mut chain = ChainState::new(setup, &genesis);
    let done_tx = |chain: &ChainState, height: u64| {
        let id = chain
            .identity(height)
            .expect("decided and not done")
            .to_vec();
        let key = ibe::extract_with_trapdoor(
            &ring,
            &mpk,
            &s,
            &id,
            &mut ShakeRng::from_parts(&[b"chain-rules/key", &id]),
        );
        Tx::Done(Arc::new(PostedKey {
            height,
            id,
            bytes: key.to_posted_bytes(&ring),
        }))
    };
    let asg = |chain: &ChainState, h: u64| -> Vec<(u32, u64, u64, u64)> {
        chain
            .attempts(h)
            .map(|(k, a)| (k, a.pool, a.at, a.number))
            .collect()
    };

    // Blocks 10 and 11: pools 0 and 1, numbers 0 and 1.
    chain.apply(&ctx, &block(10, vec![]));
    chain.apply(&ctx, &block(11, vec![]));
    assert_eq!(asg(&chain, 10), vec![(1, 0, 10, 0)]);
    assert_eq!(asg(&chain, 11), vec![(1, 1, 11, 1)]);
    assert_eq!(
        chain.open_sessions().count(),
        0,
        "the stock covers the demand"
    );
    // A key for a height that is not decided yet, or under another identity, is not Done.
    let early = Tx::Done(Arc::new(PostedKey {
        height: 12,
        id: chain.identity(11).unwrap().to_vec(),
        bytes: vec![],
    }));
    assert!(!chain.admits(&early));
    // Block 12 carries Done(10): height 10 never retries.
    let done10 = done_tx(&chain, 10);
    assert!(chain.admits(&done10));
    let events = chain.apply(&ctx, &block(12, vec![done10.clone()]));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ChainEvent::Done { height: 10 }))
    );
    assert!(chain.is_done(10) && chain.done_key(10).is_some() && !chain.admits(&done10));
    // A second Done for the height changes nothing: the first valid key stays.
    let first = chain.done_key(10).unwrap().clone();
    let other = {
        let id = release::identity(&setup, 10, &block(10, vec![]).outcome());
        let key = ibe::extract_with_trapdoor(
            &ring,
            &mpk,
            &s,
            &id,
            &mut ShakeRng::from_parts(&[b"another key"]),
        );
        assert_ne!(key, first);
        Tx::Done(Arc::new(PostedKey {
            height: 10,
            id,
            bytes: key.to_posted_bytes(&ring),
        }))
    };
    // A valid key for another identity is not Done for height 11.
    let misfiled = match &other {
        Tx::Done(k) => Tx::Done(Arc::new(PostedKey {
            height: 11,
            ..(**k).clone()
        })),
        _ => unreachable!(),
    };
    chain.apply(&ctx, &block(13, vec![other, misfiled]));
    assert_eq!(chain.done_key(10), Some(&first));
    assert!(!chain.is_done(11));
    // Block 14 = 11 + T: height 11 is not done and gets the next pool after block 14's own.
    chain.apply(&ctx, &block(14, vec![]));
    assert_eq!(asg(&chain, 14), vec![(1, 4, 14, 4)]);
    assert_eq!(
        asg(&chain, 10),
        vec![(1, 0, 10, 0)],
        "a done height is given no second pool"
    );
    // The stock is empty: the demand (11, 2) waits and the chain opens a session for it.
    assert_eq!(asg(&chain, 11), vec![(1, 1, 11, 1)]);
    assert_eq!(chain.demand().collect::<Vec<_>>(), vec![(11, 2)]);
    assert_eq!(
        chain
            .open_sessions()
            .map(|s| (s.number, s.opened))
            .collect::<Vec<_>>(),
        vec![(100, 14)]
    );
    assert_eq!(chain.used(), 5);
    // Garbage that is not a key is not Done.
    let junk = Tx::Done(Arc::new(PostedKey {
        height: 11,
        id: chain.identity(11).unwrap().to_vec(),
        bytes: vec![1, 2, 3],
    }));
    chain.apply(&ctx, &block(15, vec![junk]));
    assert!(!chain.is_done(11));
    // Blocks 15 to 22. No header ever arrives, so every session closes without a pool
    // (Rule 2) and nothing is assigned. Sessions are opened at most m = 2 per block and only
    // while used + open + ready is below the budget of 8: three at a time.
    for h in 16..=22 {
        chain.apply(&ctx, &block(h, vec![]));
        assert!(
            chain.used() + chain.open_sessions().count() as u64 <= 8,
            "block {h}"
        );
    }
    assert_eq!(chain.used(), 5);
    assert_eq!(chain.open_sessions().count(), 3);
    assert_eq!(chain.ready().count(), 0);
    assert!(
        chain.session(100).is_none(),
        "session 100 closed at 14 + 4R = 22"
    );
    assert!(chain.pool(100).is_none(), "and left nothing");
    assert!(chain.next_session() > 103, "a number is never used twice");
    // The same blocks give the same state: the function is deterministic.
    let mut again = ChainState::new(setup, &genesis);
    for h in 10..=11 {
        again.apply(&ctx, &block(h, vec![]));
    }
    assert_eq!(asg(&again, 11), vec![(1, 1, 11, 1)]);
}

/// Rules 1 and 2 on the state function, with real dealings: a transcript message counts only
/// inside its round, the first header of a dealer counts and a second is evidence, the record
/// is computed at the close and nothing changes it afterwards.
fn c1v2_chain_session_rounds_and_final_record_at(base: fn(usize, usize) -> Setup) {
    let setup = base(7, 2);
    let r = setup.chain.round;
    let mut sim = Sim::new(setup, &[], b"chain-session");
    sim.run_dkg();
    let mpk = sim.validators[0].mpk.clone().unwrap();
    let (ring, shamir, roster) = (sim.ring.clone(), sim.shamir.clone(), sim.roster.clone());
    let ctx = ChainCtx {
        ring: &ring,
        shamir: &shamir,
        roster: &roster,
        mpk: &mpk,
    };
    let o = 20u64;
    let genesis = Genesis {
        base: o,
        first_session: 0,
        stock: vec![],
        slot_identities: false,
    };
    let mut chain = ChainState::new(setup, &genesis);
    // Block o: height o has no pool, the chain opens session 0.
    let events = chain.apply(&ctx, &block(o, vec![]));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ChainEvent::Opened { session: 0 }))
    );
    let spec = DealingSpec::prep(&setup, 0);
    assert_eq!(spec.dealers, vec![0, 1, 2, 3, 4]);
    let dealt: Vec<_> = (0..5)
        .map(|j| sim.validators[j].deal_round1(&spec).unwrap())
        .collect();
    let header = |j: usize| Tx::Header(Arc::new(dealt[j].header.clone()));
    let session = spec.session;
    let missing = |sim: &Sim, by: usize, dealer: usize| {
        let body = Complaint {
            session,
            complainer: by,
            dealer,
            kind: ComplaintKind::Missing,
        };
        Arc::new(Signed::sign(body, by, &sim.validators[by].keys().sig_sk))
    };
    // A header of a validator outside the committee, and one signed by another validator.
    let outsider = {
        let body = DealHeader {
            dealer: 5,
            ..dealt[0].header.body.clone()
        };
        Tx::Header(Arc::new(Signed::sign(
            body,
            5,
            &sim.validators[5].keys().sig_sk,
        )))
    };
    let misattributed = {
        let body = dealt[4].header.body.clone();
        Tx::Header(Arc::new(Signed::sign(
            body,
            3,
            &sim.validators[3].keys().sig_sk,
        )))
    };
    // A copy of dealer 0's header with a signature that is not dealer 0's, ahead of the real one.
    let unsigned = Tx::Header(Arc::new(Signed::from_parts(
        dealt[0].header.body.clone(),
        0,
        vec![0x5a; pqtr_core::sig::SIG_LEN],
    )));
    // Round 1, up to block o + R: the headers of dealers 0 to 3. Dealer 4's comes one block late.
    // Block o + 1 also opens session 1 (height o + 1 has no pool either): two of its five
    // dealers publish a header in time.
    let events = chain.apply(
        &ctx,
        &block(
            o + 1,
            vec![unsigned, header(0), header(1), outsider, misattributed],
        ),
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ChainEvent::Opened { session: 1 }))
    );
    let spec1 = DealingSpec::prep(&setup, 1);
    let second_session: Vec<Tx> = [1usize, 2]
        .iter()
        .map(|&j| {
            Tx::Header(Arc::new(
                sim.validators[j].deal_round1(&spec1).unwrap().header,
            ))
        })
        .collect();
    chain.apply(
        &ctx,
        &block(o + r, [vec![header(2), header(3)], second_session].concat()),
    );
    assert!(
        chain.admits(&header(4)) == false,
        "after block o + R no header can count"
    );
    // A second, different header of dealer 3: evidence, and the first one stays.
    let second = {
        let mut body = dealt[3].header.body.clone();
        body.env_root[0] ^= 1;
        Arc::new(Signed::sign(body, 3, &sim.validators[3].keys().sig_sk))
    };
    let events = chain.apply(
        &ctx,
        &block(
            o + r + 1,
            vec![header(4), Tx::Header(second.clone()), header(3)],
        ),
    );
    let two: Vec<_> = events
        .iter()
        .filter(|e| matches!(e, ChainEvent::TwoHeaders(..)))
        .collect();
    assert_eq!(two.len(), 1);
    let s = chain.session(0).unwrap();
    assert_eq!(
        s.headers.keys().copied().collect::<Vec<_>>(),
        vec![0, 1, 2, 3]
    );
    assert_eq!(s.headers[&3].digest(), dealt[3].header.digest());
    // Round 2, up to block o + 2R: `Missing` complaints of validator 6 against 0 and 2. The one
    // against 1 comes one block late and does not count.
    let (c0, c1, c2) = (
        missing(&sim, 6, 0),
        missing(&sim, 6, 1),
        missing(&sim, 6, 2),
    );
    chain.apply(
        &ctx,
        &block(
            o + 2 * r,
            vec![
                Tx::Complaint(c0.clone()),
                Tx::Complaint(c2.clone()),
                Tx::Complaint(c0.clone()),
            ],
        ),
    );
    assert_eq!(
        chain.session(0).unwrap().complaints.len(),
        2,
        "one copy of a complaint"
    );
    chain.apply(&ctx, &block(o + 2 * r + 1, vec![Tx::Complaint(c1.clone())]));
    assert_eq!(chain.session(0).unwrap().complaints.len(), 2);
    // Round 3, up to block o + 3R: dealer 0 answers in time, dealer 2 one block late.
    let complaints = vec![c0, c1, c2];
    let answer = |sim: &mut Sim, j: usize| -> Vec<Tx> {
        sim.validators[j]
            .deal_round3(&spec, &complaints)
            .into_iter()
            .map(|a| Tx::Answer(Arc::new(a)))
            .collect()
    };
    let (a0, a2) = (answer(&mut sim, 0), answer(&mut sim, 2));
    assert_eq!((a0.len(), a2.len()), (1, 1));
    chain.apply(&ctx, &block(o + 3 * r, a0));
    assert!(!chain.admits(&a2[0]));
    chain.apply(&ctx, &block(o + 3 * r + 1, a2));
    assert_eq!(chain.session(0).unwrap().answers.len(), 1);
    assert!(chain.pool(0).is_none(), "no record before the close");
    // The close, block o + 4R: dealer 2's complaint is unanswered, dealer 4 has no header.
    let events = chain.apply(&ctx, &block(o + 4 * r, vec![]));
    let record = events.iter().find_map(|e| match e {
        ChainEvent::Closed {
            session: 0, record, ..
        } => record.clone(),
        _ => None,
    });
    assert_eq!(
        record,
        Some(PoolRecord {
            pool: 0,
            qualified: vec![0, 1, 3]
        })
    );
    assert_eq!(
        chain
            .pool(0)
            .unwrap()
            .headers
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![0, 1, 3]
    );
    // The pool goes to the oldest demand at the same block.
    assert_eq!(
        chain
            .attempts(o)
            .map(|(k, a)| (k, a.pool, a.at))
            .collect::<Vec<_>>(),
        vec![(1, 0, o + 4 * r)]
    );
    // Nothing changes the record after the close: a late answer, a late complaint.
    let late = missing(&sim, 5, 0);
    assert!(!chain.admits(&Tx::Complaint(late.clone())));
    chain.apply(
        &ctx,
        &block(o + 4 * r + 1, vec![Tx::Complaint(late), header(4)]),
    );
    assert_eq!(chain.pool(0).unwrap().record.qualified, vec![0, 1, 3]);
    // Session 1 closed at this block with f = 2 qualified dealers: one short, so no pool.
    assert!(chain.session(1).is_none() && chain.pool(1).is_none());
    assert_eq!(chain.attempts(o + 1).count(), 0);
    // The evidence of the two headers verifies, and only as what it is.
    let ChainEvent::TwoHeaders(a, b) = two[0] else {
        unreachable!()
    };
    let ev = crate::validator::Evidence::Headers(a.clone(), b.clone());
    assert_eq!(ev.culprit(), 3);
    assert!(ev.verify(&setup, &shamir, &roster));
    assert!(
        !crate::validator::Evidence::Headers(a.clone(), a.clone()).verify(&setup, &shamir, &roster)
    );
}

#[test]
fn c1v2_chain_session_rounds_and_final_record() {
    c1v2_chain_session_rounds_and_final_record_at(toy);
}

/// [`c1v2_chain_session_rounds_and_final_record_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_chain_session_rounds_and_final_record_d4096() {
    c1v2_chain_session_rounds_and_final_record_at(real);
}

/// Corrupt validators send no ω, echo or ζ, no envelope (in a session or on request), and no
/// header or answer to the others. (A header of theirs can still reach the chain in a block
/// they propose; without envelopes and answers it does not qualify them.)
fn silent_adversary(sim: &mut Sim) {
    sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
        NetMsg::Pre(_) | NetMsg::Echo(_) | NetMsg::Rel(_) | NetMsg::Envelope(_) => vec![],
        NetMsg::Tx(Tx::Header(_) | Tx::Answer(_)) => vec![],
        other => vec![other],
    }));
}

/// Corrupt validators that speak, and say wrong things: every ω and every ζ of theirs is off the
/// polynomial, validly signed, and each sends two different echoes per pool. As dealers in the
/// chain's sessions they behave as [`silent_adversary`] does. (The keys are the ones
/// [`Sim::new`] derives from `seed`; the adversary holds the corrupt validators' only.)
fn garbling_adversary(sim: &mut Sim, seed: &[u8]) {
    let (_, keys) = trusted_setup(sim.setup.n, &pqtr_core::keccak(&[b"c1v2/sim-seed", seed]));
    let corrupt = sim.corrupt.clone();
    let m = sim.ring.m;
    sim.corrupt_filter = Some(Box::new(move |z, msg: NetMsg| {
        assert!(corrupt.contains(&z));
        let sk = &keys[z].sig_sk;
        match msg {
            NetMsg::Pre(p) => {
                let mut body = p.body.clone();
                body.omega.0[0] = m.add(body.omega.0[0], 1);
                vec![NetMsg::Pre(Arc::new(Signed::sign(body, z, sk)))]
            }
            NetMsg::Rel(r) => {
                let mut body = r.body.clone();
                body.z1.0[0] = m.add(body.z1.0[0], 1);
                vec![NetMsg::Rel(Arc::new(Signed::sign(body, z, sk)))]
            }
            NetMsg::Echo(e) => {
                let mut body = e.body.clone();
                body.w_digest[0] ^= 1;
                vec![
                    NetMsg::Echo(e),
                    NetMsg::Echo(Arc::new(Signed::sign(body, z, sk))),
                ]
            }
            NetMsg::Envelope(_) | NetMsg::Tx(Tx::Header(_) | Tx::Answer(_)) => vec![],
            other => vec![other],
        }
    }));
}

/// The pool-machine properties, read off the wire (`C1_Pool.thy`: `honest_only_decided`,
/// `one_identity_per_pool`, `one_release_per_pool`, with the pool map read as the chain's
/// assignment): every ω and ζ an honest validator sent is for the identity of a height it had
/// decided, on a pool the chain assigned to that height with a number below the budget; all
/// honest ω on one pool are for one identity; all honest ζ on one pool are for that identity
/// and under one `w`; and a validator sends one ζ per pool.
pub(crate) fn assert_pool_machine(sim: &Sim) {
    assert!(sim.record_events);
    let mut pre_id: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut rel_w: BTreeMap<u64, (Vec<u8>, pqtr_core::Hash)> = BTreeMap::new();
    let mut rel_of: BTreeMap<(usize, u64), pqtr_core::Hash> = BTreeMap::new();
    assert!(
        releases_before_decision(sim).is_empty(),
        "ω or ζ before the decision"
    );
    for ev in &sim.events {
        let Event::Emit { from, msg } = ev else {
            continue;
        };
        if !sim.is_honest(*from) {
            continue;
        }
        let (height, pool, id) = match msg {
            NetMsg::Pre(m) if m.signer == *from => (m.body.height, m.body.pool, &m.body.id),
            NetMsg::Rel(m) if m.signer == *from => (m.body.height, m.body.pool, &m.body.id),
            _ => continue,
        };
        let v = &sim.validators[*from];
        assert_eq!(
            &v.heights[&height].id, id,
            "the identity of the decided block"
        );
        assert!(v.heights[&height].dc.is_some());
        let a = v
            .chain
            .as_ref()
            .unwrap()
            .assignment(height, pool)
            .expect("the chain assigned the pool to the height");
        assert!(a.number < sim.setup.release_budget());
        assert_eq!(
            pre_id.entry(pool).or_insert_with(|| id.clone()),
            id,
            "one identity per pool"
        );
        if let NetMsg::Rel(m) = msg {
            let first = rel_w
                .entry(pool)
                .or_insert_with(|| (id.clone(), m.body.wc_digest));
            assert_eq!(
                *first,
                (id.clone(), m.body.wc_digest),
                "one release per pool, under one w"
            );
            assert_eq!(
                *rel_of.entry((*from, pool)).or_insert_with(|| m.digest()),
                m.digest(),
                "one ζ per validator and pool"
            );
        }
    }
}

/// The A8 schedule of `consistency-liveness.md` §2.5. The headers of the honest dealers of
/// pool 4 reach the transcript after the session has closed: no pool. Height 4 is decided with
/// no pool to take.
///
/// Before the chain rules that was the end. With them the chain opens a session at block 4
/// (Rule 4), the corrupt committee members do not deal in it, it closes at block 4 + 4R with the
/// f + 1 honest dealers qualified (Rule 2), the pool goes to height 4 at that block (Rule 3) and
/// the height is released by the honest validators alone; its key goes on chain (Rule 5).
fn c1v2_a_height_without_a_pool_is_given_one_by_the_chain_at(base: fn(usize, usize) -> Setup) {
    let setup = base(7, 2);
    let r = setup.chain.round;
    let mut sim = Sim::new(setup, &[5, 6], b"a8");
    sim.record_events = true;
    silent_adversary(&mut sim);
    sim.run_dkg();
    sim.dealing_delays = DealingDelays {
        headers: [4, 0, 1].into(),
        ..Default::default()
    };
    sim.run_prep(4);
    sim.dealing_delays = DealingDelays::default();
    for v in &sim.validators {
        assert!(v.pool_state(4).is_none() && v.pool_record(4).is_none());
    }
    sim.start_consensus(4, 4 + 4 * r + 4);
    // The adversary knows the header honest dealer 0 will publish in session 5 (here: the test
    // computes it). It hands every validator a copy with a signature that is not dealer 0's,
    // ahead of the real one. A copy that does not verify must not take the header's place among
    // the transactions waiting for a block.
    let spec5 = DealingSpec::prep(&setup, 5);
    assert_eq!(spec5.dealers, vec![5, 6, 0, 1, 2]);
    let real = sim.validators[0].deal_round1(&spec5).unwrap().header;
    let forged = NetMsg::Tx(Tx::Header(Arc::new(Signed::from_parts(
        real.body.clone(),
        0,
        vec![0x5a; pqtr_core::sig::SIG_LEN],
    ))));
    for to in 0..setup.n {
        sim.deliver_direct(5, to, &forged);
    }
    // Up to the block before the close: decided, and nothing to release it with.
    sim.deliver_where(|m| height_of(&m.msg).is_none_or(|h| h < 4 + 4 * r));
    for &i in &sim.honest() {
        let v = &sim.validators[i];
        assert!(v.has_decided(4 + 4 * r - 1));
        assert_eq!(sent_pre(v, 4) + sent_rel(v, 4), 0);
        let chain = v.chain.as_ref().unwrap();
        assert_eq!(chain.attempts(4).count(), 0);
        assert_eq!(
            chain.session(5).map(|s| s.opened),
            Some(4),
            "session 5, opened at block 4"
        );
        assert!(
            [0usize, 1, 2]
                .iter()
                .all(|j| chain.session(5).unwrap().headers.contains_key(j)),
            "the honest headers counted"
        );
    }
    sim.run(10_000_000);
    let id = sim.validators[0].heights[&4].id.clone();
    for &i in &sim.honest() {
        let v = &sim.validators[i];
        let chain = v.chain.as_ref().unwrap();
        assert_eq!(
            chain.pool(5).unwrap().record.qualified,
            vec![0, 1, 2],
            "the honest committee members"
        );
        assert_eq!(
            chain
                .attempts(4)
                .map(|(k, a)| (k, a.pool, a.at))
                .collect::<Vec<_>>(),
            vec![(1, 5, 4 + 4 * r)]
        );
        assert!(matches!(v.pool_state(5), Some(PoolState::Consumed { id: bound }) if *bound == id));
        assert_eq!(v.agreed_key(4), sim.validators[0].agreed_key(4));
        assert_eq!(key_of(v, 4), v.agreed_key(4));
    }
    assert_released(&sim, 4);
    let key = sim.validators[0]
        .agreed_key(4)
        .expect("Done(4) is on chain")
        .clone();
    let ct = encrypt_to(&sim, &id, b"sealed until height 4 is decided");
    assert_eq!(
        decrypt_with(&sim, &id, &key, &ct).unwrap(),
        b"sealed until height 4 is decided"
    );
    assert_pool_machine(&sim);
    assert_no_honest_blamed(&sim);
}

#[test]
fn c1v2_a_height_without_a_pool_is_given_one_by_the_chain() {
    c1v2_a_height_without_a_pool_is_given_one_by_the_chain_at(toy);
}

/// [`c1v2_a_height_without_a_pool_is_given_one_by_the_chain_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_a_height_without_a_pool_is_given_one_by_the_chain_d4096() {
    c1v2_a_height_without_a_pool_is_given_one_by_the_chain_at(real);
}

/// The retry for a pool whose echoes split. Pool 4 holds shares on two polynomials
/// (`unique_w.rs`; a dealing the dealing proof refuses, built with the proof weakened). The
/// honest validators certify two values and echo them, three one and two the other; the
/// adversary completes the quorum of one. At most `f + 1` honest ζ exist on that pool, under
/// one `w`: no key, and before the chain rules the height was never released.
///
/// With Rule 3 the height is given pool 8 three blocks later, the honest validators release on
/// it, and the key is on chain. Pool 4 has still released under one `w` only, and what the
/// validators that sent no ζ held of it is erased when the height is done.
#[test]
fn c1v2_a_pool_whose_echoes_split_is_followed_by_another() {
    let mut setup = toy(7, 2);
    setup.chain.retry = 3;
    let (sim, s) = super::unique_w::two_certificates_then(true, &[5, 6, 7, 8], 11, setup);
    assert!(s.is_none(), "two honest ζ under two w");
    let chain = sim.validators[0].chain.as_ref().unwrap();
    assert_eq!(
        chain
            .attempts(4)
            .map(|(k, a)| (k, a.pool, a.at))
            .collect::<Vec<_>>(),
        vec![(1, 4, 4), (2, 8, 7)]
    );
    let key = sim.validators[0]
        .agreed_key(4)
        .expect("Done(4) is on chain")
        .clone();
    let id = sim.validators[0].heights[&4].id.clone();
    for i in sim.honest() {
        let v = &sim.validators[i];
        assert_eq!(v.agreed_key(4), Some(&key));
        assert_eq!(key_of(v, 4), Some(&key));
        // Pool 4: ζ from validators 0, 1, 2 under one w, none from 3 and 4, whose shares of it
        // are gone. Pool 8: one ζ each.
        let on = |pool: u64| {
            v.trace
                .iter()
                .filter(|t| matches!(t, Trace::SentRel { pool: p, .. } if *p == pool))
                .count()
        };
        assert_eq!(on(4), usize::from(i < 3), "validator {i}");
        assert_eq!(on(8), 1, "validator {i}");
        for pool in [4u64, 8] {
            assert!(
                matches!(v.pool_state(pool), Some(PoolState::Consumed { id: bound }) if *bound == id),
                "pool {pool} at {i}"
            );
        }
    }
    let ct = encrypt_to(&sim, &id, b"sealed");
    assert_eq!(decrypt_with(&sim, &id, &key, &ct).unwrap(), b"sealed");
    assert_pool_machine(&sim);
}

/// The chain's state needs the master key: it judges `Done`. A validator without one applies no
/// block and so sends nothing that depends on the state: no ω, no echo, no ζ, no transaction.
/// (If it guessed, two validators with different `done` sets would assign one pool to two
/// heights.) The others release without it.
fn c1v2_a_validator_without_the_master_key_applies_no_block_at(base: fn(usize, usize) -> Setup) {
    let mut sim = boot(base(7, 2), &[], &[1, 2], b"no-mpk");
    sim.record_events = true;
    sim.validators[3].mpk = None;
    sim.start_consensus(1, 2);
    sim.run(1_000_000);
    let v = &sim.validators[3];
    assert!(v.has_decided(2));
    assert_eq!(
        v.chain.as_ref().unwrap().next_height(),
        1,
        "no block applied"
    );
    assert!(v.heights[&1].attempts.is_empty() && key_of(v, 1).is_none());
    assert!(matches!(v.pool_state(1), Some(PoolState::Unused(_))));
    let sent = sim.events.iter().any(|e| {
        matches!(e, Event::Emit { from: 3, msg } if is_pre(msg) || is_echo(msg) || is_rel(msg) || matches!(msg, NetMsg::Tx(_)))
    });
    assert!(
        !sent,
        "validator 3 sent something that depends on the chain's state"
    );
    for i in [0usize, 1, 2, 4, 5, 6] {
        assert!(key_of(&sim.validators[i], 1).is_some() && key_of(&sim.validators[i], 2).is_some());
    }
}

#[test]
fn c1v2_a_validator_without_the_master_key_applies_no_block() {
    c1v2_a_validator_without_the_master_key_applies_no_block_at(toy);
}

/// [`c1v2_a_validator_without_the_master_key_applies_no_block_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_a_validator_without_the_master_key_applies_no_block_d4096() {
    c1v2_a_validator_without_the_master_key_applies_no_block_at(real);
}

/// Release under partial synchrony (`consistency-liveness.md` Theorem R), as one run.
///
/// Before stabilisation: of the three pools dealt ahead, pool 1 is the A7 pool (validator 2
/// lacks corrupt dealer 5's share), pool 2 does not exist (the honest headers were late: A8),
/// and in pool 3 honest dealer 3's envelope for validator 1 was late and its complaint too. The
/// first heights are then decided under a random schedule of deliveries and timeouts. The
/// corrupt validators sign an ω and a ζ off the polynomial for every pool and two echoes, and
/// give no envelope and no answer.
///
/// After stabilisation (deliveries in order, a tick every so often) every height decided at
/// least `2 (4R + T)` blocks before the last one is done on chain, every honest validator
/// holds the chain's key for it, and the pool-machine properties hold on everything that was
/// sent. The honest validators hold evidence of all three kinds; every piece of it names a
/// corrupt validator and verifies from public data. No honest validator is blamed, although
/// honest validators lacked shares, completed pools late and released on second pools: every
/// dealing in the run is one the dealing proof accepts.
fn c1v2_decided_heights_are_released_after_stabilisation_at(base: fn(usize, usize) -> Setup) {
    let mut setup = base(7, 2);
    setup.chain.retry = 6;
    let (r, t) = (setup.chain.round, setup.chain.retry);
    let mut sim = Sim::new(setup, &[5, 6], b"partial-synchrony");
    sim.record_events = true;
    garbling_adversary(&mut sim, b"partial-synchrony");
    sim.run_dkg();
    sim.dealing_delays = DealingDelays {
        envelopes: [(5, 2)].into(),
        complaints: [(2, 5)].into(),
        ..Default::default()
    };
    sim.run_prep(1);
    sim.dealing_delays = DealingDelays {
        headers: [2, 3, 4].into(),
        ..Default::default()
    };
    sim.run_prep(2);
    sim.dealing_delays = DealingDelays {
        envelopes: [(3, 1)].into(),
        complaints: [(1, 3)].into(),
        ..Default::default()
    };
    sim.run_prep(3);
    sim.dealing_delays = DealingDelays::default();
    assert!(sim.validators[2].pool_state(1).is_none());
    assert!(sim.validators[0].pool_record(2).is_none());
    assert!(sim.validators[1].pool_state(3).is_none());
    let last = 1 + 2 * (4 * r + t) + 6;
    sim.start_consensus(1, last);
    let mut rng = ShakeRng::from_parts(&[b"partial-synchrony/schedule"]);
    sim.run_random(&mut rng, 6_000, 30);
    let decided_before = (1..=last)
        .filter(|h| sim.validators[0].has_decided(*h))
        .count();
    assert!(decided_before >= 1, "the random phase decides something");
    sim.run_ticking(50_000_000, 1000);
    for &i in &sim.honest() {
        assert!(sim.validators[i].has_decided(last), "validator {i}");
    }
    let chain = sim.validators[0].chain.as_ref().unwrap();
    let horizon = last - 2 * (4 * r + t);
    for h in 1..=horizon {
        let key = chain
            .done_key(h)
            .unwrap_or_else(|| panic!("height {h} is not done at block {last}"));
        for &i in &sim.honest() {
            let v = &sim.validators[i];
            assert_eq!(v.agreed_key(h), Some(key), "validator {i}, height {h}");
            assert_eq!(key_of(v, h), Some(key));
            ibe::key_valid(
                &sim.ring,
                v.mpk.as_ref().unwrap(),
                &sim.setup.key_bounds(),
                &v.heights[&h].id,
                key,
            )
            .unwrap();
        }
    }
    // Height 1 drew the A7 pool and then another; pool 3 was completed by a late envelope.
    assert!(chain.attempts(1).count() >= 2);
    assert!(
        sim.validators[1]
            .trace
            .contains(&Trace::PoolCompleted { pool: 3 })
    );
    assert_pool_machine(&sim);
    assert_no_honest_blamed(&sim);
    use crate::validator::Evidence;
    for &i in &sim.honest() {
        let ev = &sim.validators[i].evidence;
        assert!(
            ev.iter().any(|e| matches!(e, Evidence::Omega(_))),
            "validator {i} holds an ω off the polynomial"
        );
        assert!(
            ev.iter().any(|e| matches!(e, Evidence::Zeta(_))),
            "validator {i} holds a ζ off the polynomial"
        );
        assert!(
            ev.iter().any(|e| matches!(e, Evidence::Echo(..))),
            "validator {i} holds two echoes of one signer"
        );
    }

    // Without the retry the same start leaves height 1 unreleased for good.

    let mut broken = setup;
    broken.mech = broken.mech.without(Mechanism::RetryPool);
    let mut sim = Sim::new(broken, &[5, 6], b"partial-synchrony");
    silent_adversary(&mut sim);
    sim.run_dkg();
    sim.dealing_delays = DealingDelays {
        envelopes: [(5, 2)].into(),
        complaints: [(2, 5)].into(),
        ..Default::default()
    };
    sim.run_prep(1);
    sim.dealing_delays = DealingDelays::default();
    sim.start_consensus(1, 1 + t + 2);
    sim.run_ticking(50_000_000, 1000);
    assert!(sim.validators[0].has_decided(1 + t + 2));
    assert!(
        !sim.honest()
            .iter()
            .any(|&i| key_of(&sim.validators[i], 1).is_some()),
        "mutation: height 1 is never released"
    );
}

#[test]
fn c1v2_decided_heights_are_released_after_stabilisation() {
    c1v2_decided_heights_are_released_after_stabilisation_at(toy);
}

/// [`c1v2_decided_heights_are_released_after_stabilisation_at`] at ring degree 4096 with the small-committee profile.
#[test]
fn c1v2_decided_heights_are_released_after_stabilisation_d4096() {
    c1v2_decided_heights_are_released_after_stabilisation_at(real);
}
