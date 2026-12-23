//! Durable state: the byte encodings, the stores, and a validator killed and started again at
//! each point of a release (`crate::store`, `Validator::recover`).

use super::support::*;
use crate::chain::Tx;
use crate::codec::{self, Ctx, DecodeError, Wire};
use crate::params::Setup;
use crate::release::PoolState;
use crate::sim::{Event, Sim};
use crate::store::{FileStore, Key, Store};
use crate::validator::{Halt, NetMsg, Trace};
use std::sync::Arc;

fn ctx(sim: &Sim) -> Ctx {
    Ctx::new(&sim.setup, &sim.roster)
}

/// Encode, decode, encode again: the same bytes. A value that does not survive this is not
/// what the other end reads.
fn round_trip<T: Wire>(ctx: &Ctx, v: &T) -> T {
    let bytes = codec::encode(ctx, v);
    let back: T = codec::decode(ctx, &bytes).expect("decodes");
    assert_eq!(
        codec::encode(ctx, &back),
        bytes,
        "re-encodes to the same bytes"
    );
    back
}

/// Every message a run of four validators puts on the wire, with a Prep session opened by the
/// chain (headers, complaints, answers, envelopes) and released heights (ω, echo, ζ, `Done`),
/// decodes to a message that re-encodes to the same bytes and whose signatures still verify.
#[test]
fn c1v2_codec_round_trips_every_message_of_a_run() {
    use crate::sim::DealingDelays;
    let setup = toy(4, 1);
    let mut sim = Sim::new(setup, &[], b"codec-run");
    sim.record_events = true;
    sim.run_dkg();
    // Session 1 before the first block, with one envelope late: a `Missing` complaint and its
    // answer.
    sim.dealing_delays = DealingDelays {
        envelopes: [(0, 2)].into(),
        ..Default::default()
    };
    sim.run_prep(1);
    sim.dealing_delays = DealingDelays::default();
    // No stock beyond pool 1: the chain opens sessions for the later heights.
    sim.start_consensus(2, 2 + 6 * setup.chain.round + 4);
    for _ in 0..8 {
        sim.run(10_000_000);
        sim.tick();
    }
    let c = ctx(&sim);
    let mut kinds = std::collections::BTreeMap::new();
    for e in &sim.events {
        // Broadcasts are recorded when sent; messages to one validator when delivered.
        let msg = match e {
            Event::Emit { msg, .. } => msg,
            Event::Deliver { msg, .. }
                if matches!(
                    msg,
                    NetMsg::Envelope(_)
                        | NetMsg::Resend { .. }
                        | NetMsg::SyncReply(_)
                        | NetMsg::Sync { .. }
                        | NetMsg::Key(_)
                        | NetMsg::WCert(_)
                ) =>
            {
                msg
            }
            _ => continue,
        };
        let back = round_trip(&c, msg);
        *kinds.entry(msg.kind()).or_insert(0usize) += 1;
        let ok = match &back {
            NetMsg::Proposal(p) => p.verify(&sim.roster),
            NetMsg::Vote(v) => v.vote.verify(&sim.roster),
            NetMsg::Decision(dc) => dc.verify(&sim.setup, &sim.roster),
            NetMsg::Pre(m) => m.verify(&sim.roster),
            NetMsg::Echo(m) => m.verify(&sim.roster),
            NetMsg::Rel(m) => m.verify(&sim.roster),
            NetMsg::Tx(Tx::Header(m)) => m.verify(&sim.roster),
            NetMsg::Tx(Tx::Complaint(m)) => m.verify(&sim.roster),
            NetMsg::Tx(Tx::Answer(m)) => m.verify(&sim.roster),
            _ => true,
        };
        assert!(ok, "{} verifies after decoding", msg.kind());
        // Blocks keep their identifiers, so decisions keep their meaning.
        if let (NetMsg::Proposal(a), NetMsg::Proposal(b)) = (msg, &back) {
            assert_eq!(a.body.block.id(), b.body.block.id());
        }
    }
    for kind in [
        "proposal",
        "prevote",
        "precommit",
        "pre",
        "echo",
        "rel",
        "tx-header",
        "tx-done",
        "envelope",
    ] {
        assert!(kinds.contains_key(kind), "a {kind} was sent: {kinds:?}");
    }
    // Decisions with their transactions (the blocks carry headers, complaints, answers, keys).
    let v = &sim.validators[0];
    let mut txs = std::collections::BTreeSet::new();
    for dc in v.tm.decisions.values() {
        let back = round_trip(&c, &**dc);
        assert!(back.verify(&sim.setup, &sim.roster));
        assert_eq!(back.block.id(), dc.block.id());
        for tx in &dc.block.txs {
            txs.insert(match tx {
                Tx::Header(_) => "header",
                Tx::Complaint(_) => "complaint",
                Tx::Answer(_) => "answer",
                Tx::Done(_) => "done",
            });
        }
    }
    assert!(
        ["header", "done"].iter().all(|k| txs.contains(k)),
        "{txs:?}"
    );
    // The records a validator keeps.
    for i in 0..setup.n {
        let store = &sim.stores[i];
        for key in store.keys().unwrap() {
            let bytes = store.get(key).unwrap().unwrap();
            let again = match key {
                Key::KeyShare => codec::encode(
                    &c,
                    &codec::decode::<crate::validator::KeyRecord>(&c, &bytes).unwrap(),
                ),
                Key::Genesis => codec::encode(
                    &c,
                    &codec::decode::<crate::chain::Genesis>(&c, &bytes).unwrap(),
                ),
                Key::Block(_) => codec::encode(
                    &c,
                    &codec::decode::<crate::consensus::DecisionCert>(&c, &bytes).unwrap(),
                ),
                Key::Consensus => codec::encode(
                    &c,
                    &codec::decode::<crate::consensus::ConsensusRecord>(&c, &bytes).unwrap(),
                ),
                Key::Pool(_) => codec::encode(&c, &codec::decode::<PoolState>(&c, &bytes).unwrap()),
                Key::Partial(_) => codec::encode(
                    &c,
                    &codec::decode::<crate::validator::PartialRecord>(&c, &bytes).unwrap(),
                ),
                Key::Echo(_) => codec::encode(
                    &c,
                    &codec::decode::<Arc<crate::msg::Signed<crate::release::EchoMsg>>>(&c, &bytes)
                        .unwrap(),
                ),
                Key::Pre(..) => codec::encode(
                    &c,
                    &codec::decode::<Arc<crate::msg::Signed<crate::release::PreMsg>>>(&c, &bytes)
                        .unwrap(),
                ),
                Key::Rel(..) => codec::encode(
                    &c,
                    &codec::decode::<Arc<crate::msg::Signed<crate::release::RelMsg>>>(&c, &bytes)
                        .unwrap(),
                ),
                Key::Evidence(_) => codec::encode(
                    &c,
                    &codec::decode::<crate::validator::Evidence>(&c, &bytes).unwrap(),
                ),
                Key::Dealt(_) => codec::encode(
                    &c,
                    &codec::decode::<crate::validator::DealtCopy>(&c, &bytes).unwrap(),
                ),
            };
            assert_eq!(again, bytes, "record {key:?} of validator {i}");
        }
    }
}

/// The reader refuses what is not an encoding: every truncation of a message, a byte too
/// many, a coefficient at or above q, padding bits that are not zero, an unknown tag, an index
/// at or above n, and a count larger than the bytes that follow.
#[test]
fn c1v2_codec_rejects_what_is_not_an_encoding() {
    let mut sim = boot(toy(4, 1), &[], &[1], b"codec-reject");
    sim.start_consensus(1, 1);
    sim.run(1_000_000);
    let c = ctx(&sim);
    let at = sim.validators[0].heights[&1].first();
    let pre = at.my_pre.clone().unwrap();
    let echo = NetMsg::Echo(at.my_echo.clone().unwrap());
    let rel = NetMsg::Rel(at.my_rel.clone().unwrap());
    let msg = NetMsg::Pre(pre.clone());
    let bytes = codec::encode(&c, &msg);
    for cut in 0..bytes.len() {
        assert_eq!(
            codec::decode::<NetMsg>(&c, &bytes[..cut]).err(),
            Some(DecodeError::Truncated),
            "cut at {cut}"
        );
    }
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        codec::decode::<NetMsg>(&c, &long).err(),
        Some(DecodeError::Trailing)
    );
    // ω starts after tag 1, height 8, pool 8, id 2 + 64, two digests 64: coefficient 0 is the
    // low q_bits bits from there. All ones is at or above q.
    let at = 1 + 8 + 8 + 2 + pre.body.id.len() + 64;
    let mut big = bytes.clone();
    for b in &mut big[at..at + 8] {
        *b = 0xff;
    }
    assert_eq!(
        codec::decode::<NetMsg>(&c, &big).err(),
        Some(DecodeError::Range)
    );
    // The last byte of the packed ω holds padding bits when d q_bits is not a multiple of 8;
    // TOY-D256 has 256 * 61 bits, a multiple of 8, so the padding is checked on an echo-sized
    // run instead: three coefficients take 183 bits.
    let mut w = Vec::new();
    crate::pack::pack_bits(&[1, 2, 3], 61, &mut w);
    let mut odd = vec![3, 0, 0, 0];
    odd.extend_from_slice(&w);
    *odd.last_mut().unwrap() |= 0x80;
    let mut r = codec::Reader::new(&c, &odd);
    assert_eq!(r.elems().err(), Some(DecodeError::Range));
    let mut tag = bytes.clone();
    tag[0] = 99;
    assert_eq!(
        codec::decode::<NetMsg>(&c, &tag).err(),
        Some(DecodeError::Tag)
    );
    // The signer index of ω sits right after the packed body.
    let signer_at = bytes.len() - pqtr_core::sig::SIG_LEN - 4;
    let mut idx = bytes.clone();
    idx[signer_at..signer_at + 4].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(
        codec::decode::<NetMsg>(&c, &idx).err(),
        Some(DecodeError::Range)
    );
    // A W-certificate that claims more messages than bytes follow.
    let mut wc = vec![4u8];
    wc.extend_from_slice(&1u64.to_le_bytes());
    wc.extend_from_slice(&0u16.to_le_bytes());
    wc.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        codec::decode::<NetMsg>(&c, &wc).err(),
        Some(DecodeError::Truncated)
    );
    // The sizes of the release messages: the simulator's count plus one tag byte (and one byte
    // for a vote's empty extension), so the measured traffic of a node and the simulator's
    // agree.
    let q_bits = sim.setup.params.q_bits;
    for m in [&msg, &echo, &rel] {
        assert_eq!(
            codec::encode(&c, m).len(),
            m.wire_bytes(q_bits) + 1,
            "{}",
            m.kind()
        );
    }
    let vote = sim.validators[0].tm.decisions[&1].precommits[0].clone();
    let vm = NetMsg::Vote(crate::validator::VoteMsg { vote, ext: None });
    assert_eq!(codec::encode(&c, &vm).len(), vm.wire_bytes(q_bits) + 2);
}

/// A file store: records survive reopening, a damaged or shortened file is an error (never a
/// missing record), a file renamed to another record's name is refused, temporary files a crash
/// left are removed, and deletion removes.
#[test]
fn c1v2_file_store_keeps_records_and_refuses_damaged_ones() {
    let dir = std::env::temp_dir().join(format!("c1v2-file-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = FileStore::open(&dir).unwrap();
    s.put(Key::Echo(7), b"seven").unwrap();
    s.put(Key::Pool(7), b"share").unwrap();
    s.put(Key::Pool(7), b"consumed").unwrap();
    s.put(Key::Pre(3, 7), b"omega").unwrap();
    std::fs::write(dir.join("echo-00000000000000000009.tmp"), b"half a record").unwrap();
    let s = FileStore::open(&dir).unwrap();
    assert!(!dir.join("echo-00000000000000000009.tmp").exists());
    assert_eq!(
        s.keys().unwrap(),
        vec![Key::Pool(7), Key::Echo(7), Key::Pre(3, 7)]
    );
    assert_eq!(s.get(Key::Pool(7)).unwrap().unwrap(), b"consumed");
    assert_eq!(s.get(Key::Echo(8)).unwrap(), None);
    // Shortened by a crash of the file system, or flipped by the medium.
    let path = dir.join(Key::Echo(7).name());
    let full = std::fs::read(&path).unwrap();
    std::fs::write(&path, &full[..full.len() - 1]).unwrap();
    assert!(s.get(Key::Echo(7)).is_err());
    let mut flipped = full.clone();
    let last_value_byte = full.len() - 33;
    flipped[last_value_byte] ^= 1;
    std::fs::write(&path, &flipped).unwrap();
    assert!(s.get(Key::Echo(7)).is_err());
    // A record copied over another's name.
    std::fs::copy(dir.join(Key::Pool(7).name()), &path).unwrap();
    assert!(s.get(Key::Echo(7)).is_err());
    let mut s = s;
    s.delete(Key::Echo(7)).unwrap();
    assert_eq!(s.get(Key::Echo(7)).unwrap(), None);
    for k in [
        Key::KeyShare,
        Key::Genesis,
        Key::Consensus,
        Key::Block(5),
        Key::Partial(1),
        Key::Rel(4, 2),
        Key::Evidence(0),
    ] {
        assert_eq!(Key::parse(&k.name()), Some(k));
    }
    assert_eq!(Key::parse("block-12"), None);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The echoes validator `i` put on the wire for `pool`: distinct bodies, and copies.
fn echoes_of(sim: &Sim, i: usize, pool: u64) -> (usize, usize) {
    let mut bodies = Vec::new();
    let mut copies = 0;
    for e in &sim.events {
        if let Event::Emit {
            from,
            msg: NetMsg::Echo(m),
        } = e
            && *from == i
            && m.body.pool == pool
        {
            copies += 1;
            if !bodies.contains(&m.body) {
                bodies.push(m.body.clone());
            }
        }
    }
    (bodies.len(), copies)
}

/// Deliver and fire timers one step at a time until `stop` holds. Panics if the run goes
/// quiet first.
fn run_until(sim: &mut Sim, stop: impl Fn(&Sim) -> bool) {
    for _ in 0..1_000_000 {
        if stop(sim) {
            return;
        }
        if sim.run(1) == 0 && !stop(sim) {
            panic!("the run went quiet before the point was reached");
        }
    }
    panic!("the point was not reached");
}

/// Run to the end with ticks: deliver until quiet, one tick, again.
fn run_out(sim: &mut Sim, rounds: usize) {
    for _ in 0..rounds {
        sim.run(10_000_000);
        sim.tick();
    }
    sim.run(10_000_000);
}

#[derive(Clone, Copy, Debug)]
enum Point {
    /// Killed between two deliveries: ω sent, no echo.
    AfterOmega,
    /// Echo sent, no ζ.
    AfterEcho,
    /// ζ sent.
    AfterZeta,
    /// Died right after the record was written, inside the call: the message never left.
    RightAfterRecord(&'static str, fn(u64) -> Key),
    /// Armed once the echo is out: dies right after the next pool record, the consumed one,
    /// which comes after the ζ record and before ζ leaves.
    RightAfterConsumed,
}

/// Validator 0 of four is killed at `point` of the release of height 1 and started again from
/// its store after the others went on to height 3. It must never echo two different values for
/// the pool, must end with the key of height 1 that the others hold, and must take part in the
/// later heights.
fn restart_at(base: fn(usize, usize) -> Setup, point: Point, seed: &[u8]) {
    let setup = base(4, 1);
    let mut sim = boot(setup, &[], &[1, 2, 3, 4, 5], seed);
    sim.record_events = true;
    let last = 5;
    sim.start_consensus(1, last);
    let pool = 1u64;
    fn at(sim: &Sim) -> Option<&crate::validator::Attempt> {
        sim.validators[0].heights.get(&1).map(|hr| hr.first())
    }
    let echoed = |sim: &Sim| sim.validators[0].echo_record().contains_key(&pool);
    match point {
        Point::AfterOmega => run_until(&mut sim, |s| {
            at(s).is_some_and(|a| a.my_pre.is_some()) && !echoed(s)
        }),
        Point::AfterEcho => run_until(&mut sim, |s| {
            echoed(s) && at(s).is_some_and(|a| a.my_rel.is_none())
        }),
        Point::AfterZeta => run_until(&mut sim, |s| at(s).is_some_and(|a| a.my_rel.is_some())),
        Point::RightAfterRecord(name, key) => {
            eprintln!("validator 0 dies right after its {name} record is written");
            let k = key(pool);
            sim.stores[0].crash_after(move |x| x == k);
            run_until(&mut sim, |s| s.down.contains(&0));
        }
        Point::RightAfterConsumed => {
            run_until(&mut sim, |s| {
                echoed(s) && at(s).is_some_and(|a| a.my_rel.is_none())
            });
            sim.stores[0].crash_after(move |x| x == Key::Pool(pool));
            run_until(&mut sim, |s| s.down.contains(&0));
        }
    }
    sim.kill(0);
    let before = echoes_of(&sim, 0, pool);
    // The others go on without it: n - f = 3 echoes, 2f + 1 = 3 shares.
    run_out(&mut sim, 6);
    for i in 1..4 {
        assert!(sim.validators[i].has_decided(3), "{point:?}: validator {i}");
    }
    sim.restart(0, last);
    // Rebuilt from its own records alone, before any answer: the chain state up to the last
    // block on record, its ω, echo and ζ of height 1 as on record, and the share erased if ζ
    // is on record (a crash between the two records is completed here).
    {
        let store = &sim.stores[0];
        let keys = store.keys().unwrap();
        let v = &sim.validators[0];
        assert!(v.in_quarantine(), "{point:?}");
        let last_block = keys
            .iter()
            .filter_map(|k| match k {
                Key::Block(h) => Some(*h),
                _ => None,
            })
            .max();
        assert_eq!(
            v.chain.as_ref().unwrap().next_height(),
            last_block.map_or(1, |h| h + 1),
            "{point:?}"
        );
        if let Some(at) = v.heights.get(&1).and_then(|hr| hr.attempts.get(&pool)) {
            assert_eq!(
                at.my_pre.is_some(),
                keys.contains(&Key::Pre(1, pool)),
                "{point:?}"
            );
            assert_eq!(
                at.my_echo.is_some(),
                keys.contains(&Key::Echo(pool)),
                "{point:?}"
            );
            assert_eq!(
                at.my_rel.is_some(),
                keys.contains(&Key::Rel(1, pool)),
                "{point:?}"
            );
        } else {
            assert!(!keys.contains(&Key::Pre(1, pool)), "{point:?}");
        }
        if keys.contains(&Key::Rel(1, pool)) {
            let state: PoolState =
                codec::decode(&ctx(&sim), &store.get(Key::Pool(pool)).unwrap().unwrap()).unwrap();
            assert!(matches!(state, PoolState::Consumed { .. }), "{point:?}");
        }
        assert_eq!(
            v.echo_record().contains_key(&pool),
            keys.contains(&Key::Echo(pool))
        );
    }
    run_out(&mut sim, 12);
    let v = &sim.validators[0];
    assert_eq!(v.halted(), None, "{point:?}");
    assert!(!v.in_quarantine(), "{point:?}: resumed");
    assert!(
        v.trace.iter().any(|t| matches!(t, Trace::Resumed { .. })),
        "{point:?}"
    );
    let (bodies, copies) = echoes_of(&sim, 0, pool);
    assert!(bodies <= 1, "{point:?}: two different echoes for one pool");
    assert!(copies >= before.1, "{point:?}");
    // It holds the key of height 1, the one the others hold and the chain recorded.
    let agreed = sim.validators[1]
        .agreed_key(1)
        .expect("height 1 is done")
        .clone();
    assert_eq!(v.agreed_key(1), Some(&agreed), "{point:?}");
    assert_eq!(key_of(v, 1), Some(&agreed), "{point:?}");
    // And it went on with the others: every height decided, the same blocks.
    for h in 1..=last {
        assert!(v.has_decided(h), "{point:?}: height {h}");
        assert_eq!(
            v.tm.decisions[&h].block.id(),
            sim.validators[1].tm.decisions[&h].block.id()
        );
    }
    for h in 1..=3 {
        assert_released(&sim, h);
    }
    // Its pool of height 1 is erased (on record too), whatever point it died at.
    let state: Option<PoolState> = sim.stores[0]
        .get(Key::Pool(pool))
        .unwrap()
        .map(|b| codec::decode(&ctx(&sim), &b).unwrap());
    assert!(
        matches!(state, Some(PoolState::Consumed { .. })),
        "{point:?}: {state:?}"
    );
    assert_no_honest_blamed(&sim);
    // No vote or proposal of validator 0 conflicts with another of its own in the same round.
    let mut votes = std::collections::BTreeMap::new();
    let mut proposals = std::collections::BTreeMap::new();
    for e in &sim.events {
        if let Event::Emit {
            from: 0,
            msg: NetMsg::Proposal(p),
        } = e
        {
            let prev = proposals.insert((p.body.height, p.body.round), p.body.block.id());
            assert!(
                prev.is_none_or(|b| b == p.body.block.id()),
                "{point:?}: validator 0 proposed twice in {:?}",
                (p.body.height, p.body.round)
            );
        }
        if let Event::Emit {
            from: 0,
            msg: NetMsg::Vote(vm),
        } = e
        {
            let b = &vm.vote.body;
            let prev = votes.insert((b.height, b.round, b.kind), b.block_id);
            assert!(
                prev.is_none_or(|p| p == b.block_id),
                "{point:?}: validator 0 voted twice in {:?}",
                (b.height, b.round, b.kind)
            );
        }
    }
}

/// tests.md, durable state: a validator killed before its echo, after its echo and after its
/// ζ, and one that dies right after the record of its ω, its echo, its ζ, its pool's erasure,
/// its consensus state or a decided block is written (so the message never left), restarts
/// from its store, echoes one value per pool, ends with the height's key and goes on.
fn c1v2_a_seat_killed_at_each_point_of_a_release_resumes_at(base: fn(usize, usize) -> Setup) {
    restart_at(base, Point::AfterOmega, b"restart-omega");
    restart_at(base, Point::AfterEcho, b"restart-echo");
    restart_at(base, Point::AfterZeta, b"restart-zeta");
    restart_at(
        base,
        Point::RightAfterRecord("pre", |p| Key::Pre(1, p)),
        b"crash-pre",
    );
    restart_at(
        base,
        Point::RightAfterRecord("echo", Key::Echo),
        b"crash-echo",
    );
    restart_at(
        base,
        Point::RightAfterRecord("rel", |p| Key::Rel(1, p)),
        b"crash-rel",
    );
    restart_at(base, Point::RightAfterConsumed, b"crash-consumed");
    restart_at(
        base,
        Point::RightAfterRecord("consensus", |_| Key::Consensus),
        b"crash-consensus",
    );
    restart_at(
        base,
        Point::RightAfterRecord("block", |_| Key::Block(1)),
        b"crash-block",
    );
}

#[test]
fn c1v2_a_seat_killed_at_each_point_of_a_release_resumes() {
    c1v2_a_seat_killed_at_each_point_of_a_release_resumes_at(toy);
}

/// The same at ring degree 4096 with P-R4096-N4.
#[test]
fn c1v2_a_seat_killed_at_each_point_of_a_release_resumes_d4096() {
    c1v2_a_seat_killed_at_each_point_of_a_release_resumes_at(real);
}

/// A validator started from an older copy of its store (a backup taken after its ω and before
/// its echo, restored after it had echoed) is detected: an answer to its sync request holds the
/// echo it signed, which its records do not have, and it stops for good. Until then it signed
/// nothing. With the copy taken before it voted at later heights, the precommits in the
/// decisions it is sent show the same.
#[test]
fn c1v2_a_seat_restarted_from_an_older_copy_stops() {
    // (a) Detected by its echo: after the backup only height 1's release messages move, so its
    // later votes are not what gives it away.
    let mut sim = boot(toy(4, 1), &[], &[1, 2, 3], b"rollback-echo");
    sim.record_events = true;
    sim.start_consensus(1, 3);
    run_until(&mut sim, |s| {
        s.validators[0]
            .heights
            .get(&1)
            .is_some_and(|hr| hr.first().my_pre.is_some())
            && !s.validators[0].echo_record().contains_key(&1)
    });
    let backup = sim.stores[0].snapshot();
    sim.deliver_where(|m| height_of(&m.msg) == Some(1));
    assert!(sim.validators[0].echo_record().contains_key(&1));
    sim.kill(0);
    let mark = sim.events.len();
    sim.restart_from(0, backup, 3);
    run_out(&mut sim, 4);
    assert_eq!(sim.validators[0].halted(), Some(Halt::RolledBack));
    for e in &sim.events[mark..] {
        if let Event::Emit { from: 0, msg } = e {
            assert!(
                matches!(msg, NetMsg::Sync { .. } | NetMsg::SyncReply(_)),
                "a stale validator sent {}",
                msg.kind()
            );
        }
    }
    // The other three release every height.
    for h in 1..=3 {
        for i in 1..4 {
            assert!(
                key_of(&sim.validators[i], h).is_some(),
                "validator {i} height {h}"
            );
        }
    }
    // (b) Detected by its precommits: the backup is from height 1; the restore comes after
    // heights 2 to 4 are done, so no echo of it is in any answer (answers carry echoes of
    // heights that are not done) and the precommits in the decisions are what shows it.
    let mut sim = boot(toy(4, 1), &[], &[1, 2, 3, 4, 5, 6], b"rollback-votes");
    sim.start_consensus(1, 6);
    run_until(&mut sim, |s| s.validators[0].has_decided(1));
    let backup = sim.stores[0].snapshot();
    // Its echoes after the backup never reach anyone: no answer can hold one.
    for _ in 0..200_000 {
        sim.drop_where(|m| m.from == 0 && is_echo(&m.msg));
        if sim.run(1) == 0 {
            sim.tick();
            sim.drop_where(|m| m.from == 0 && is_echo(&m.msg));
            if sim.run(1) == 0 {
                break;
            }
        }
    }
    assert!(sim.validators[0].has_decided(4));
    sim.kill(0);
    sim.restart_from(0, backup, 6);
    run_out(&mut sim, 4);
    assert_eq!(sim.validators[0].halted(), Some(Halt::RolledBack));
    // (c) Within one round: the backup holds its prevote of round 0 of height 1, and it went
    // on to precommit in that round. With validator 3 down that precommit is needed for the
    // decision, so it is in the decision certificates; the record of round 0 does not hold it.
    let mut sim = boot(toy(4, 1), &[], &[1, 2], b"rollback-round");
    sim.record_events = true;
    sim.kill(3);
    sim.start_consensus(1, 2);
    let voted = |s: &Sim, kind: crate::consensus::VoteKind| {
        s.events.iter().any(|e| {
            matches!(e, Event::Emit { from: 0, msg: NetMsg::Vote(v) } if v.vote.body.kind == kind && v.vote.body.height == 1)
        })
    };
    run_until(&mut sim, |s| voted(s, crate::consensus::VoteKind::Prevote));
    let backup = sim.stores[0].snapshot();
    // Killed as soon as its precommit is out: it has not decided, holds no echo, and has
    // signed nothing at height 2, so the precommit of round 0 is the only message its record
    // lacks.
    run_until(&mut sim, |s| {
        voted(s, crate::consensus::VoteKind::Precommit)
    });
    sim.kill(0);
    sim.run(100_000);
    assert!(
        sim.validators[1].has_decided(1),
        "its precommit completed the decision"
    );
    assert!(!sim.validators[0].has_decided(1));
    assert!(sim.validators[0].echo_record().is_empty());
    sim.restart_from(0, backup, 2);
    run_out(&mut sim, 4);
    assert_eq!(sim.validators[0].halted(), Some(Halt::RolledBack));
    // (d) One answer is not enough: a corrupt validator answers first, with nothing. A
    // validator that resumed on one answer would sign before the honest answers arrive.
    let mut sim = boot(toy(4, 1), &[3], &[1, 2, 3], b"rollback-echo");
    sim.record_events = true;
    sim.start_consensus(1, 3);
    run_until(&mut sim, |s| {
        s.validators[0]
            .heights
            .get(&1)
            .is_some_and(|hr| hr.first().my_pre.is_some())
            && !s.validators[0].echo_record().contains_key(&1)
    });
    let backup = sim.stores[0].snapshot();
    sim.deliver_where(|m| height_of(&m.msg) == Some(1));
    assert!(sim.validators[0].echo_record().contains_key(&1));
    sim.kill(0);
    sim.corrupt_filter = Some(Box::new(|_, msg| match msg {
        NetMsg::SyncReply(_) => vec![NetMsg::SyncReply(Arc::new(Default::default()))],
        m => vec![m],
    }));
    let mark = sim.events.len();
    sim.restart_from(0, backup, 3);
    // The Sync reaches 3 first, and its empty answer reaches 0 first.
    sim.deliver_where(|m| m.to == 3 && matches!(m.msg, NetMsg::Sync { .. }));
    sim.deliver_where(|m| m.from == 3 && matches!(m.msg, NetMsg::SyncReply(_)));
    assert!(
        sim.validators[0].in_quarantine(),
        "one answer, and it is waiting"
    );
    run_out(&mut sim, 4);
    assert_eq!(sim.validators[0].halted(), Some(Halt::RolledBack));
    for e in &sim.events[mark..] {
        if let Event::Emit { from: 0, msg } = e {
            assert!(
                matches!(msg, NetMsg::Sync { .. } | NetMsg::SyncReply(_)),
                "a stale validator sent {}",
                msg.kind()
            );
        }
    }
    // Control: the same restart from its current store resumes.
    let mut sim = boot(toy(4, 1), &[], &[1, 2, 3, 4], b"rollback-votes");
    sim.start_consensus(1, 4);
    run_until(&mut sim, |s| s.validators[0].has_decided(3));
    sim.kill(0);
    sim.restart(0, 4);
    run_out(&mut sim, 6);
    assert_eq!(sim.validators[0].halted(), None);
    assert!(sim.validators[0].has_decided(4));
}

/// A write that fails stops the validator before the message it protects leaves: with its
/// store failing from the moment its ω is out, validator 0 sends no echo and nothing else, and
/// the other three release.
#[test]
fn c1v2_a_failed_write_stops_the_seat() {
    let mut sim = boot(toy(4, 1), &[], &[1, 2], b"write-fails");
    sim.record_events = true;
    sim.start_consensus(1, 2);
    run_until(&mut sim, |s| {
        s.validators[0]
            .heights
            .get(&1)
            .is_some_and(|hr| hr.first().my_pre.is_some())
    });
    sim.stores[0].fail_writes();
    let mark = sim.events.len();
    run_out(&mut sim, 4);
    assert_eq!(sim.validators[0].halted(), Some(Halt::Storage));
    assert!(
        !sim.events[mark..]
            .iter()
            .any(|e| matches!(e, Event::Emit { from: 0, .. })),
        "a validator whose store fails sends nothing"
    );
    assert_eq!(echoes_of(&sim, 0, 1).1, 0);
    for i in 1..4 {
        assert!(key_of(&sim.validators[i], 1).is_some());
    }
}

/// The same restart on files: validator 0 keeps its records in a [`FileStore`] from the DKG on,
/// is killed after its echo, and starts again from the directory.
#[test]
fn c1v2_a_seat_restarts_from_its_files() {
    let dir = std::env::temp_dir().join(format!("c1v2-restart-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut sim = Sim::new(toy(4, 1), &[], b"restart-files");
    sim.set_store(0, Box::new(FileStore::open(&dir).unwrap()));
    sim.record_events = true;
    sim.run_dkg();
    for p in [1, 2, 3] {
        sim.run_prep(p);
    }
    sim.start_consensus(1, 3);
    run_until(&mut sim, |s| s.validators[0].echo_record().contains_key(&1));
    sim.kill(0);
    run_out(&mut sim, 4);
    sim.restart_with(0, Box::new(FileStore::open(&dir).unwrap()), 3);
    run_out(&mut sim, 8);
    let v = &sim.validators[0];
    assert_eq!(v.halted(), None);
    assert_eq!(echoes_of(&sim, 0, 1).0, 1);
    for h in 1..=3 {
        assert!(v.has_decided(h));
    }
    assert_eq!(v.agreed_key(1), sim.validators[1].agreed_key(1));
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|n| n == "key-share"));
    assert!(names.iter().any(|n| n.starts_with("block-")));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The stores the simulator gives its validators are written in every run: after a release the
/// key share, the genesis, each decided block, the consensus state, the pools, the echoes, ω
/// and ζ are on record.
#[test]
fn c1v2_every_validator_keeps_its_records() {
    let mut sim = boot(toy(4, 1), &[], &[1, 2], b"records");
    sim.start_consensus(1, 2);
    run_out(&mut sim, 4);
    for i in 0..4 {
        let keys = sim.stores[i].keys().unwrap();
        for k in [
            Key::KeyShare,
            Key::Genesis,
            Key::Block(1),
            Key::Block(2),
            Key::Consensus,
            Key::Pool(1),
            Key::Echo(1),
            Key::Pre(1, 1),
            Key::Rel(1, 1),
        ] {
            assert!(keys.contains(&k), "validator {i} has no {k:?}");
        }
        // ζ erased the share on record, not only in memory.
        let state: PoolState = codec::decode(
            &ctx(&sim),
            &sim.stores[i].get(Key::Pool(1)).unwrap().unwrap(),
        )
        .unwrap();
        assert!(matches!(state, PoolState::Consumed { .. }), "validator {i}");
    }
}

/// A validator restarted while the others are still at its height: validators 0 and 3 are down
/// after 0 has voted in round 0 of height 1, so 1 and 2 wait in round 0 for a third precommit
/// (no timeout starts before 2f + 1 precommits). Validator 0 restarts, hears its vote of round 0
/// in the answers (its record holds it), resumes in round 0 with that vote, sent again, and
/// never signs a second vote in a round it has voted in. Height 1 is then decided by 0, 1 and
/// 2.
#[test]
fn c1v2_a_restarted_seat_votes_once_per_round() {
    let mut sim = boot(toy(4, 1), &[], &[1, 2], b"restart-same-height");
    sim.record_events = true;
    sim.kill(3);
    sim.start_consensus(1, 2);
    run_until(&mut sim, |s| {
        s.events.iter().any(|e| {
            matches!(
                e,
                Event::Emit {
                    from: 0,
                    msg: NetMsg::Vote(_)
                }
            )
        })
    });
    sim.kill(0);
    sim.run(2_000);
    assert!(!sim.validators[1].has_decided(1));
    sim.restart(0, 2);
    for _ in 0..20 {
        sim.run(2_000);
        sim.tick();
        if sim.validators[0].has_decided(1) {
            break;
        }
    }
    let v = &sim.validators[0];
    assert_eq!(v.halted(), None);
    assert!(v.has_decided(1) && sim.validators[1].has_decided(1));
    let mut votes = std::collections::BTreeMap::new();
    for e in &sim.events {
        if let Event::Emit {
            from: 0,
            msg: NetMsg::Vote(vm),
        } = e
        {
            let b = &vm.vote.body;
            let prev = votes.insert((b.height, b.round, b.kind), b.block_id);
            assert!(
                prev.is_none_or(|p| p == b.block_id),
                "validator 0 voted twice in {:?}",
                (b.height, b.round, b.kind)
            );
        }
    }
    // It signed a precommit after the restart: before it, only its round-0 prevote existed.
    assert!(
        votes
            .keys()
            .any(|k| k.2 == crate::consensus::VoteKind::Precommit),
        "it went on to precommit after the restart"
    );
}

/// A store that lost its decided blocks (every block file is gone, 71 of them) but kept its
/// consensus record, of a later height. One answer carries at most `MAX_SYNC_DECISIONS` = 64
/// decisions, so when the restarted validator resumes it holds decisions up to height 64 only;
/// it must not run consensus from there, at heights it signed at before. It waits, asks again
/// on its ticks for the rest, adopts them, and resumes at the height of its record.
#[test]
fn c1v2_a_seat_whose_blocks_are_lost_waits_for_the_decisions() {
    use crate::validator::MAX_SYNC_DECISIONS;
    let last = 75;
    let pools: Vec<u64> = (1..=last).collect();
    let mut sim = boot(toy(4, 1), &[], &pools, b"lost-blocks");
    sim.record_events = true;
    sim.start_consensus(1, last);
    run_until(&mut sim, |s| s.validators[0].has_decided(71));
    sim.kill(0);
    // Every block record is lost (blocks are replayed from the first one, so a store that lost
    // the first 70 cannot use the later ones either); the consensus record, at height 72, stays.
    let keys = sim.stores[0].keys().unwrap();
    let blocks = keys.iter().filter(|k| matches!(k, Key::Block(_))).count();
    assert!(blocks > MAX_SYNC_DECISIONS);
    for k in keys {
        if let Key::Block(_) = k {
            sim.stores[0].remove(k);
        }
    }
    let mark = sim.events.len();
    sim.restart(0, last);
    run_out(&mut sim, 20);
    let v = &sim.validators[0];
    assert_eq!(v.halted(), None);
    for h in 1..=last {
        assert!(v.has_decided(h), "height {h}");
    }
    for e in &sim.events[mark..] {
        if let Event::Emit { from: 0, msg } = e {
            let h = match msg {
                NetMsg::Vote(vm) => Some(vm.vote.body.height),
                NetMsg::Proposal(p) => Some(p.body.height),
                _ => None,
            };
            assert!(
                h.is_none_or(|h| h > 71),
                "it signed a consensus message at height {h:?}, which was decided"
            );
        }
    }
}

/// A seat's key file (`msg::SeatSecrets`) holds exactly what `trusted_setup` gives that seat:
/// the same signing key (same signatures) and pairwise roots, and the same roster.
#[test]
fn c1v2_seat_secrets_are_the_trusted_setup() {
    use crate::msg::{SeatSecrets, trusted_setup};
    let seed = [3u8; 32];
    let n = 5;
    let (roster, keys) = trusted_setup(n, &seed);
    assert_eq!(SeatSecrets::roster(n, &seed).id, roster.id);
    for (i, k) in keys.iter().enumerate() {
        let s = SeatSecrets::derive(n, &seed, i).keys();
        assert_eq!(s.index, i);
        assert_eq!(s.out, k.out);
        assert_eq!(s.inn, k.inn);
        let d = [i as u8; 32];
        assert_eq!(s.sig_sk.sign(b"t", &d), k.sig_sk.sign(b"t", &d));
    }
}

/// A process killed inside a `FileStore` write loses nothing: killed after the old record was
/// linked to `.old` and before the rename, the record is the old one when the store opens again
/// (the link is dropped without scrubbing what is still the record); killed after the rename
/// and before the old one was scrubbed, the record is the new one and the old copy is scrubbed
/// and removed. (An earlier version scrubbed the record in place before the rename, and the
/// node's restart run lost a record that way.)
#[test]
fn c1v2_file_store_survives_a_crash_inside_a_write() {
    let dir = std::env::temp_dir().join(format!("c1v2-file-store-crash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = FileStore::open(&dir).unwrap();
    s.put(Key::Pool(1), b"old record").unwrap();
    let path = dir.join(Key::Pool(1).name());
    let old = dir.join(format!("{}.old", Key::Pool(1).name()));
    let tmp = dir.join(format!("{}.tmp", Key::Pool(1).name()));
    // (a) Killed after the link, before the rename: the new file is still the temporary one.
    std::fs::hard_link(&path, &old).unwrap();
    std::fs::write(&tmp, b"half written").unwrap();
    let s = FileStore::open(&dir).unwrap();
    assert_eq!(s.get(Key::Pool(1)).unwrap().unwrap(), b"old record");
    assert!(!old.exists() && !tmp.exists());
    // (b) Killed after the rename, before the old copy was scrubbed: the new record is in
    // place and the old one is still under its second name.
    let old_bytes = std::fs::read(&path).unwrap();
    let mut s = s;
    s.put(Key::Pool(1), b"new record").unwrap();
    std::fs::write(&old, &old_bytes).unwrap();
    let s = FileStore::open(&dir).unwrap();
    assert_eq!(s.get(Key::Pool(1)).unwrap().unwrap(), b"new record");
    assert!(!old.exists());
    // A write leaves no second name behind.
    let mut s = s;
    s.put(Key::Pool(1), b"newer").unwrap();
    s.delete(Key::Pool(1)).unwrap();
    assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}
