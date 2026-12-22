use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::keccak;
use pqtr_sched::*;

const CHAIN: u64 = 42;
const EPOCH: u64 = 7;

fn tag(kind: Kind, lane: u64, outcome: u32) -> Tag {
    Tag::new(
        kind,
        Slot {
            chain_id: CHAIN,
            epoch: EPOCH,
            round: lane,
            outcome,
        },
    )
}

struct Operator {
    master: Master,
    epoch: Epoch,
}

fn operators(n: u32, tags: &[Tag]) -> Vec<Operator> {
    (0..n)
        .map(|id| {
            let master = Master::generate().unwrap();
            let epoch = master.commit(id, tags).unwrap();
            Operator { master, epoch }
        })
        .collect()
}

fn access(ops: &[Operator], t: usize, at: Tag) -> Access {
    let members: Vec<_> = ops
        .iter()
        .map(|o| (o.epoch.commitment(), o.epoch.publish(at).unwrap()))
        .collect();
    Access::threshold(at, t, &members).unwrap()
}

/// A stand-in for a signed-packet verifier: the "signature" is a Keccak
/// MAC under the founding parameters. Real deployments plug in a signer
/// threshold check here.
struct Packets;
impl Evidence for Packets {
    fn kind(&self) -> Kind {
        Kind::Packets
    }
    fn outcome(&self, params: &[u8], lane: Tag, evidence: &[u8]) -> Option<u32> {
        let (o, mac) = evidence.split_first_chunk::<4>()?;
        let o = u32::from_le_bytes(*o);
        let want = keccak(&[
            b"packet",
            params,
            &lane.lane().to_le_bytes(),
            &o.to_le_bytes(),
        ]);
        (mac == want).then_some(o)
    }
}
struct FakeLightClient;
impl Evidence for FakeLightClient {
    fn kind(&self) -> Kind {
        Kind::LightClient
    }
    fn outcome(&self, _: &[u8], _: Tag, evidence: &[u8]) -> Option<u32> {
        evidence.first().map(|&b| u32::from(b))
    }
}

/// Evidence that names its outcome in its first byte, for any kind.
struct Named(Kind);
impl Evidence for Named {
    fn kind(&self) -> Kind {
        self.0
    }
    fn outcome(&self, _: &[u8], _: Tag, evidence: &[u8]) -> Option<u32> {
        evidence.first().map(|&b| u32::from(b))
    }
}

/// A one-lane chain that admits `t`'s outcome at height 1 and commits it:
/// the decision every operator releases against.
fn decided(t: Tag) -> Decision {
    let mut chain = Resolver::new(t.slot.chain_id, t.slot.epoch);
    let res = Resolution {
        kind: t.kind,
        outcomes: t.outcome() + 2,
        deadline: 10,
        verifier: vec![],
    };
    chain.found(t.lane(), res).unwrap();
    let outcome = [t.outcome() as u8];
    chain
        .submit(t.kind, t.lane(), 1, &outcome, &Named(t.kind))
        .unwrap();
    assert_eq!(chain.decision(t.kind, t.lane()), Err(Error::NotDecided));
    chain.commit(1).unwrap();
    chain.decision(t.kind, t.lane()).unwrap()
}

fn packet(params: &[u8], lane: u64, outcome: u32) -> Vec<u8> {
    let mut e = outcome.to_le_bytes().to_vec();
    e.extend(keccak(&[
        b"packet",
        params,
        &lane.to_le_bytes(),
        &outcome.to_le_bytes(),
    ]));
    e
}

/// Lanes of different kinds share an index without conflict; each admits
/// at most one outcome, only from its own kind of evidence, and failure at
/// the deadline. The release names exactly the admitted tag.
#[test]
fn resolution_lanes() {
    let key = b"signer-set-commitment".to_vec();
    let mut chain = Resolver::new(CHAIN, EPOCH);
    let res = Resolution {
        kind: Kind::Packets,
        outcomes: 3,
        deadline: 100,
        verifier: key.clone(),
    };
    let digest = chain.found(3, res.clone()).unwrap();
    assert_eq!(chain.resolution(Kind::Packets, 3).unwrap().1, digest);
    assert_eq!(chain.found(3, res), Err(Error::WrongLane));
    chain
        .found(
            3,
            Resolution {
                kind: Kind::LightClient,
                outcomes: 2,
                deadline: 100,
                verifier: vec![],
            },
        )
        .unwrap();
    chain
        .found(
            9,
            Resolution {
                kind: Kind::Clock,
                outcomes: 1,
                deadline: 50,
                verifier: vec![],
            },
        )
        .unwrap();
    for bad in [
        Resolution {
            kind: Kind::Clock,
            outcomes: 2,
            deadline: 1,
            verifier: vec![],
        },
        Resolution {
            kind: Kind::Packets,
            outcomes: 1,
            deadline: 1,
            verifier: vec![],
        },
        Resolution {
            kind: Kind::Aggregate,
            outcomes: 2,
            deadline: 1,
            verifier: vec![],
        },
    ] {
        assert_eq!(chain.found(20, bad), Err(Error::InvalidAccess));
    }

    // Wrong kind of verifier, forged evidence, evidence for failure.
    assert_eq!(
        chain.submit(Kind::Packets, 3, 10, &[1], &FakeLightClient),
        Err(Error::RejectedEvidence)
    );
    let mut forged = packet(&key, 3, 1);
    forged[10] ^= 1;
    assert_eq!(
        chain.submit(Kind::Packets, 3, 10, &forged, &Packets),
        Err(Error::RejectedEvidence)
    );
    assert_eq!(
        chain.submit(Kind::Packets, 3, 10, &packet(&key, 3, 2), &Packets),
        Err(Error::RejectedEvidence)
    );
    let admitted = chain
        .submit(Kind::Packets, 3, 10, &packet(&key, 3, 1), &Packets)
        .unwrap();
    assert_eq!(admitted, tag(Kind::Packets, 3, 1));
    // Admitted in a block that is still being voted on: nothing to release.
    assert_eq!(chain.decision(Kind::Packets, 3), Err(Error::NotDecided));
    // At most once.
    assert_eq!(
        chain.submit(Kind::Packets, 3, 11, &packet(&key, 3, 0), &Packets),
        Err(Error::WrongLane)
    );
    assert_eq!(chain.tick(49), Ok(vec![]));
    assert_eq!(chain.tick(50), Ok(vec![tag(Kind::Clock, 9, 0)]));
    assert_eq!(
        chain.submit(Kind::LightClient, 3, 100, &[0], &FakeLightClient),
        Err(Error::WrongLane)
    );
    // Height 10 committed: the packet lane is decided, the clock (50) and
    // the light-client failure (100) are not.
    chain.commit(10).unwrap();
    let decision = chain.decision(Kind::Packets, 3).unwrap();
    assert_eq!((decision.tag(), decision.height()), (admitted, 10));
    assert_eq!(chain.decision(Kind::Clock, 9), Err(Error::NotDecided));
    assert_eq!(chain.decision(Kind::Packets, 4), Err(Error::WrongLane));
    // A committed height takes no more blocks; commits only move forward.
    assert_eq!(chain.tick(10), Err(Error::WrongLane));
    assert_eq!(
        chain.submit(Kind::LightClient, 3, 10, &[0], &FakeLightClient),
        Err(Error::WrongLane)
    );
    assert_eq!(chain.commit(9), Err(Error::WrongLane));
    assert_eq!(chain.tick(100), Ok(vec![tag(Kind::LightClient, 3, 1)]));
    assert_eq!(chain.decision(Kind::LightClient, 3), Err(Error::NotDecided));
    chain.commit(100).unwrap();
    assert_eq!(
        chain.decision(Kind::LightClient, 3).unwrap().tag(),
        tag(Kind::LightClient, 3, 1)
    );
    assert_eq!(chain.admitted(Kind::Packets, 3), Some(admitted));

    // Operators hold keys for every outcome of both lanes with index 3.
    let tags: Vec<Tag> = (0..3)
        .map(|o| tag(Kind::Packets, 3, o))
        .chain((0..2).map(|o| tag(Kind::LightClient, 3, o)))
        .chain([tag(Kind::Clock, 9, 0)])
        .collect();
    let mut ops = operators(4, &tags);
    let a = access(&ops, 3, admitted);
    let ct = a.encrypt(b"", b"fill").unwrap();
    let releases: Vec<Release> = ops
        .iter_mut()
        .map(|o| o.master.resolve(&o.epoch, &decision).unwrap())
        .collect();
    assert!(releases.iter().all(|r| r.tag == admitted));
    assert_eq!(a.decrypt(b"", &ct, &releases).unwrap(), b"fill");
    // A release of the other kind's lane 3 never counts for this one.
    let other = ops[0]
        .master
        .release(&ops[0].epoch, tag(Kind::LightClient, 3, 1))
        .unwrap();
    let c = ops[0].epoch.commitment();
    assert_eq!(other.verify(&c, admitted), Err(Error::WrongSlot));
    assert_eq!(
        Equivocation(releases[0].clone(), other).verify(&c),
        Err(Error::NotEquivocation)
    );
}

/// The policy layer stays publicly checkable; only the recipient opens
/// the body, even when every authority is corrupt.
#[test]
fn release_to_recipient() {
    let s = tag(Kind::OwnChain, 100, 0);
    let mut ops = operators(4, &[s]);
    let a = access(&ops, 3, s);
    let seed = [0x5au8; 64];
    let pk = *kem::generate_key_pair(seed).pk();
    let ct = a.encrypt_to(b"claim", &pk, b"fill: 40 lots").unwrap();
    assert_eq!(
        ct.len(),
        a.encrypt(b"claim", b"fill: 40 lots").unwrap().len() + 1088
    );
    // The recipient's key and its hash do not appear in the ciphertext.
    let h = keccak(&[&pk]);
    assert!(!ct.windows(32).any(|w| w == h || w == &pk[..32]));
    let rs: Vec<Release> = ops
        .iter_mut()
        .map(|o| o.master.resolve(&o.epoch, &decided(s)).unwrap())
        .collect();
    assert_eq!(a.check(b"claim", &ct, &rs), Ok(()));
    // Every release in hand, so K is known to everyone: still no body.
    assert_eq!(a.decrypt(b"claim", &ct, &rs), Err(Error::RecipientOnly));
    assert_eq!(
        a.decrypt_as(b"claim", &ct, &rs[..3], &seed).unwrap(),
        b"fill: 40 lots"
    );
    assert_eq!(
        a.decrypt_as(b"claim", &ct, &rs[..2], &seed),
        Err(Error::InsufficientReleases)
    );
    assert_eq!(
        a.decrypt_as(b"claim", &ct, &rs, &[0x5b; 64]),
        Err(Error::KeyCommitment)
    );
    // The public check cannot see which key the body was sealed to: a
    // sender who seals to someone else passes it, and the named recipient
    // learns of the failure only by trying.
    let other = *kem::generate_key_pair([1; 64]).pk();
    let misdirected = a.encrypt_to(b"claim", &other, b"x").unwrap();
    assert_eq!(a.check(b"claim", &misdirected, &rs), Ok(()));
    assert!(a.decrypt_as(b"claim", &misdirected, &rs, &seed).is_err());
    // Tampering with the recipient ciphertext breaks the policy layer.
    let mut t = ct.clone();
    t[13 + 1 + 41 + 32 + 1 + 32 + 5] ^= 1;
    assert_eq!(a.check(b"claim", &t, &rs), Err(Error::Inconsistent));
    assert!(a.encrypt_to(b"", &[0xff; 1184], b"x").is_err());
}

/// A recipient ciphertext with one changed bit in any wrap, in its KEM
/// ciphertext or in its padded share. The recipient's answer is the public
/// check's answer, which needs no recipient key, so it tells the party
/// that made the change nothing. Nobody computes on a share before the
/// seeds are public, and the envelope's pad is XOR on GF(2^16) shares,
/// which is that field's addition.
#[test]
fn recipient_answers_an_altered_wrap_as_the_public_check_does() {
    let s = tag(Kind::OwnChain, 101, 0);
    let mut ops = operators(4, &[s]);
    let a = access(&ops, 3, s);
    let seed = [0x5au8; 64];
    let pk = *kem::generate_key_pair(seed).pk();
    let ct = a.encrypt_to(b"claim", &pk, b"fill: 40 lots").unwrap();
    let rs: Vec<Release> = ops
        .iter_mut()
        .map(|o| o.master.resolve(&o.epoch, &decided(s)).unwrap())
        .collect();
    assert_eq!(
        a.decrypt_as(b"claim", &ct, &rs, &seed).unwrap(),
        b"fill: 40 lots"
    );
    let wraps = 13 + 1 + 41 + 32 + 1 + 32 + 1088;
    for l in 0..4 {
        for at in [0, 1087, 1088, 1088 + 31] {
            let mut t = ct.clone();
            t[wraps + l * (1088 + 32) + at] ^= 0x80;
            for held in [&rs[..], &rs[..3], &rs[1..]] {
                assert_eq!(a.check(b"claim", &t, held), Err(Error::Inconsistent));
                assert_eq!(
                    a.decrypt_as(b"claim", &t, held, &seed),
                    Err(Error::Inconsistent),
                    "wrap {l}, byte {at}"
                );
            }
        }
    }
}

/// Three outcomes of one lane, three equal-length ciphertexts. After the
/// lane resolves and every operator punctures it, a full corruption of
/// every operator yields no seed for an unrealized outcome. Operators that
/// skipped the puncture are a different matter: t of them open a branch.
#[test]
fn branch_sealing_and_forward_secrecy() {
    let lane = 500;
    let tags: Vec<Tag> = (0..3)
        .map(|o| tag(Kind::OwnChain, lane, o))
        .chain([tag(Kind::OwnChain, lane + 1, 0)])
        .collect();
    let mut ops = operators(4, &tags);
    let branches: Vec<Access> = (0..3).map(|o| access(&ops, 3, tags[o])).collect();
    let refs: Vec<&Access> = branches.iter().collect();
    let cts = seal_branches(
        &refs,
        b"plan",
        &[
            Some(b"sell 10".as_slice()),
            None,
            Some(b"buy everything at the bid".as_slice()),
        ],
        None,
    )
    .unwrap();
    assert!(cts.iter().all(|c| c.len() == cts[0].len()));
    // A copy of every master before resolution: what a Byzantine operator
    // that never punctures would keep.
    let kept: Vec<Master> = ops
        .iter()
        .map(|o| Master::import(&o.master.export()).unwrap())
        .collect();

    // The lane resolves to outcome 0.
    let realized = tags[0];
    let rs: Vec<Release> = ops
        .iter_mut()
        .map(|o| o.master.resolve(&o.epoch, &decided(realized)).unwrap())
        .collect();
    assert_eq!(
        open_branch(&branches[0], b"plan", &cts[0], &rs, None).unwrap(),
        Some(b"sell 10".to_vec())
    );

    // Corrupt every operator after resolution.
    for o in &ops {
        let stolen = Master::import(&o.master.export()).unwrap();
        for &t in &tags[..3] {
            assert!(!stolen.covers(t));
            assert_eq!(stolen.release(&o.epoch, t), Err(Error::Punctured));
        }
        // Lanes not yet resolved remain exposed to a corruption.
        assert!(stolen.covers(tags[3]));
        stolen.release(&o.epoch, tags[3]).unwrap();
    }

    // Unpunctured copies: t of them open the unrealized branch; t-1 do not.
    let leaked: Vec<Release> = kept
        .iter()
        .zip(&ops)
        .map(|(m, o)| m.release(&o.epoch, tags[2]).unwrap())
        .collect();
    assert_eq!(
        open_branch(&branches[2], b"plan", &cts[2], &leaked[..3], None).unwrap(),
        Some(b"buy everything at the bid".to_vec())
    );
    assert_eq!(
        open_branch(&branches[2], b"plan", &cts[2], &leaked[..2], None),
        Err(Error::InsufficientReleases)
    );
    let absent: Vec<Release> = kept
        .iter()
        .zip(&ops)
        .map(|(m, o)| m.release(&o.epoch, tags[1]).unwrap())
        .collect();
    assert_eq!(
        open_branch(&branches[1], b"plan", &cts[1], &absent, None).unwrap(),
        None
    );

    // Branches must be distinct outcomes of the same lane.
    let same = [&branches[0], &branches[0]];
    assert_eq!(
        seal_branches(&same, b"", &[None, None], None).err(),
        Some(Error::InvalidAccess)
    );
    let other_lane = access(&ops, 3, tags[3]);
    assert_eq!(
        seal_branches(&[&branches[0], &other_lane], b"", &[None, None], None).err(),
        Some(Error::InvalidAccess)
    );

    // Branches to a recipient.
    let seed = [9u8; 64];
    let pk = *kem::generate_key_pair(seed).pk();
    let cts = seal_branches(
        &refs,
        b"r",
        &[Some(b"a".as_slice()), Some(b"bb"), None],
        Some(&pk),
    )
    .unwrap();
    assert_eq!(
        open_branch(&branches[0], b"r", &cts[0], &rs, Some(&seed)).unwrap(),
        Some(b"a".to_vec())
    );
    assert_eq!(
        open_branch(&branches[0], b"r", &cts[0], &rs, None),
        Err(Error::RecipientOnly)
    );
}

fn linear_setup(n: u32, t: usize, ticks: usize) -> (Vec<Operator>, LinearPolicy) {
    let agg = tag(Kind::Aggregate, 7, 0);
    let ops = operators(n, &[agg]);
    let members: Vec<_> = ops
        .iter()
        .map(|o| (o.epoch.commitment(), o.epoch.publish(agg).unwrap()))
        .collect();
    (ops, LinearPolicy::new(agg, t, ticks, &members).unwrap())
}

/// A one-lane chain for the policy's tag, deadline at height 10.
fn aggregate_chain(policy: &LinearPolicy) -> Resolver {
    let mut chain = Resolver::new(CHAIN, EPOCH);
    chain
        .found_aggregate(policy.tag().lane(), 10, policy)
        .unwrap();
    chain
}

/// The chain lists the batch in the block at height 1 and commits it: the
/// decision every operator sums against. A batch the rule refuses is never
/// fixed.
fn fixed(policy: &LinearPolicy, ctx: &[u8], batch: &[&[u8]]) -> Result<Decision, Error> {
    let mut chain = aggregate_chain(policy);
    chain.submit_batch(1, policy, ctx, batch)?;
    let lane = policy.tag().lane();
    assert_eq!(chain.decision(Kind::Aggregate, lane), Err(Error::NotDecided));
    chain.commit(1).unwrap();
    chain.decision(Kind::Aggregate, lane)
}

fn vector(seed: u32, ticks: usize) -> Vec<u32> {
    (0..ticks as u32)
        .map(|i| (seed * 7919 + i * 104729) % 1000)
        .collect()
}

/// A batch of five sealed vectors opens to their sum and nothing else;
/// releases are one-shot and the order left out of the batch never opens.
#[test]
fn linear_release() {
    let (n, t, ticks) = (7, 3, 8);
    let (mut ops, policy) = linear_setup(n, t, ticks);
    let xs: Vec<Vec<u32>> = (0..6).map(|i| vector(i, ticks)).collect();
    let orders: Vec<Vec<u8>> = xs
        .iter()
        .map(|x| policy.seal(b"grid", x).unwrap())
        .collect();
    assert!(orders.iter().all(|o| o.len() == policy.order_len()));
    // The published vector is masked in every tick.
    let h = 14 + 41 + 32 + 32;
    for (x, o) in xs.iter().zip(&orders) {
        for (i, &v) in x.iter().enumerate() {
            assert_ne!(&o[h + 4 * i..h + 4 * i + 4], &v.to_le_bytes(), "tick {i}");
        }
    }
    let batch: Vec<&[u8]> = orders[..5].iter().map(|o| o.as_slice()).collect();
    let want: Vec<u32> = (0..ticks)
        .map(|i| xs[..5].iter().map(|x| x[i]).sum())
        .collect();
    let decision = fixed(&policy, b"grid", &batch).unwrap();
    let sums: Vec<SumRelease> = ops
        .iter_mut()
        .map(|o| {
            o.master
                .release_sum(&o.epoch, &policy, b"grid", &batch, &decision)
                .unwrap()
        })
        .collect();
    assert_eq!(sums[0].sum.len(), ticks);
    assert!(sums.iter().all(|s| policy.verify_sum(s).is_ok()));
    assert_eq!(policy.combine(b"grid", &batch, &sums).unwrap(), want);
    assert_eq!(policy.combine(b"grid", &batch, &sums[2..5]).unwrap(), want);
    assert_eq!(
        policy.combine(b"grid", &batch, &sums[..2]),
        Err(Error::InsufficientReleases)
    );
    // A sum is its member's signed statement: nobody else can change it,
    // move it to another batch or put another member's name on it.
    let mut bad = sums.clone();
    bad[1].sum[0] ^= 1;
    assert_eq!(policy.verify_sum(&bad[1]), Err(Error::BadSignature));
    assert_eq!(
        policy.combine(b"grid", &batch, &bad),
        Err(Error::BadSignature)
    );
    let mut bad = sums.clone();
    bad[1].batch[0] ^= 1;
    assert_eq!(policy.verify_sum(&bad[1]), Err(Error::BadSignature));
    let mut bad = sums.clone();
    bad[1].member = sums[2].member;
    assert_eq!(policy.verify_sum(&bad[1]), Err(Error::BadSignature));
    let mut bad = sums.clone();
    bad[1].signature = sums[2].signature.clone();
    assert_eq!(policy.verify_sum(&bad[1]), Err(Error::BadSignature));
    // One shot: a punctured operator cannot release again, for any batch.
    let one: Vec<&[u8]> = vec![&orders[0]];
    let other_decision = fixed(&policy, b"grid", &one).unwrap();
    let Operator { master, epoch } = &mut ops[0];
    assert_eq!(
        master.release_sum(epoch, &policy, b"grid", &one, &other_decision),
        Err(Error::Punctured)
    );
    // Releases bind the batch.
    let other: Vec<&[u8]> = orders[1..6].iter().map(|o| o.as_slice()).collect();
    assert_eq!(
        policy.combine(b"grid", &other, &sums),
        Err(Error::WrongPolicy)
    );
    let dup: Vec<&[u8]> = vec![&orders[0], &orders[0]];
    assert_eq!(policy.batch(b"grid", &dup), Err(Error::RepeatedCiphertext));
    assert_eq!(
        policy.seal(b"grid", &[u32::MAX; 8]),
        Err(Error::InvalidEncoding)
    );
}

/// What the one-shot rule protects: operators that kept their slot key
/// (no puncture) can release a second sum over a batch of one order, and t
/// of them recover that order. After puncturing, a corrupted operator has
/// nothing to decapsulate with.
#[test]
fn linear_release_needs_one_shot_and_erasure() {
    let (n, t, ticks) = (5, 3, 4);
    let (mut ops, policy) = linear_setup(n, t, ticks);
    let x = vector(11, ticks);
    let order = policy.seal(b"g", &x).unwrap();
    let filler = policy.seal(b"g", &vector(12, ticks)).unwrap();
    let batch: Vec<&[u8]> = vec![&order, &filler];
    let kept: Vec<Master> = ops
        .iter()
        .map(|o| Master::import(&o.master.export()).unwrap())
        .collect();
    let decision = fixed(&policy, b"g", &batch).unwrap();
    let honest: Vec<SumRelease> = ops
        .iter_mut()
        .map(|o| {
            o.master
                .release_sum(&o.epoch, &policy, b"g", &batch, &decision)
                .unwrap()
        })
        .collect();
    // A second batch for the tag needs a second decision, which the chain
    // that fixed the first never issues; this one is from another chain.
    let single: Vec<&[u8]> = vec![&order];
    let forked = fixed(&policy, b"g", &single).unwrap();
    for o in &ops {
        let stolen = Master::import(&o.master.export()).unwrap();
        let mut stolen = stolen;
        assert_eq!(
            stolen.release_sum(&o.epoch, &policy, b"g", &single, &forked),
            Err(Error::Punctured)
        );
    }
    let leaked: Vec<SumRelease> = kept
        .into_iter()
        .zip(&ops)
        .take(t)
        .map(|(mut m, o)| {
            m.release_sum(&o.epoch, &policy, b"g", &single, &forked)
                .unwrap()
        })
        .collect();
    assert_eq!(policy.combine(b"g", &single, &leaked).unwrap(), x);
    // Each of those second releases convicts its member twice over: beside
    // the first it is an equivocation, and alone it is a signed sum for a
    // batch that the chain did not fix.
    let mut chain = aggregate_chain(&policy);
    chain.submit_batch(1, &policy, b"g", &batch).unwrap();
    assert_eq!(
        chain.verify_wrong_batch(&policy, &leaked[0]),
        Err(Error::NotDecided)
    );
    chain.commit(1).unwrap();
    for (second, first) in leaked.iter().zip(&honest) {
        assert_eq!(chain.verify_wrong_batch(&policy, second), Ok(second.member));
        assert_eq!(
            chain.verify_wrong_batch(&policy, first),
            Err(Error::NotEquivocation)
        );
        let pair = SumEquivocation(first.clone(), second.clone());
        assert_eq!(policy.verify_equivocation(&pair), Ok(first.member));
        let same = SumEquivocation(first.clone(), first.clone());
        assert_eq!(
            policy.verify_equivocation(&same),
            Err(Error::NotEquivocation)
        );
        let mut forged = second.clone();
        forged.sum[0] ^= 1;
        assert_eq!(
            chain.verify_wrong_batch(&policy, &forged),
            Err(Error::BadSignature)
        );
        let pair = SumEquivocation(first.clone(), forged.clone());
        assert_eq!(policy.verify_equivocation(&pair), Err(Error::BadSignature));
        let pair = SumEquivocation(forged, first.clone());
        assert_eq!(policy.verify_equivocation(&pair), Err(Error::BadSignature));
    }
    let mixed = SumEquivocation(honest[0].clone(), leaked[1].clone());
    assert_eq!(
        policy.verify_equivocation(&mixed),
        Err(Error::NotEquivocation)
    );
}

/// The lane's rule: one batch per tag, fixed by a block, sums only after
/// that block is committed locally, and only for that batch.
#[test]
fn linear_lane_fixes_one_batch() {
    let (n, t, ticks) = (5, 3, 4);
    let (mut ops, policy) = linear_setup(n, t, ticks);
    let xs: Vec<Vec<u32>> = (0..3).map(|i| vector(i, ticks)).collect();
    let orders: Vec<Vec<u8>> = xs.iter().map(|x| policy.seal(b"g", x).unwrap()).collect();
    let all: Vec<&[u8]> = orders.iter().map(|o| o.as_slice()).collect();
    let fewer: Vec<&[u8]> = all[..2].to_vec();
    let lane = policy.tag().lane();
    // A lane is founded for one policy, at the policy's own tag.
    let (_, elsewhere) = linear_setup(n, t, ticks);
    let mut chain = Resolver::new(CHAIN, EPOCH);
    assert_eq!(
        chain.submit_batch(1, &policy, b"g", &all),
        Err(Error::WrongLane)
    );
    chain.found_aggregate(lane, 10, &policy).unwrap();
    assert_eq!(
        chain.found_aggregate(lane, 10, &policy),
        Err(Error::WrongLane)
    );
    // It has one outcome, and no evidence can name another.
    let two = Resolution {
        kind: Kind::Aggregate,
        outcomes: 2,
        deadline: 10,
        verifier: policy.id().to_vec(),
    };
    assert_eq!(chain.found(lane + 1, two), Err(Error::InvalidAccess));
    assert_eq!(
        chain.submit_batch(1, &elsewhere, b"g", &all),
        Err(Error::WrongPolicy)
    );
    // Evidence never resolves an aggregate lane, and nothing is decided
    // before a batch is fixed.
    assert_eq!(
        chain.submit(Kind::Aggregate, lane, 1, &[0], &Named(Kind::Aggregate)),
        Err(Error::RejectedEvidence)
    );
    assert_eq!(chain.decision(Kind::Aggregate, lane), Err(Error::NotDecided));
    // The batch rule holds at the chain: a refused batch is not fixed.
    let dup: Vec<&[u8]> = vec![all[0], all[0]];
    assert_eq!(
        chain.submit_batch(1, &policy, b"g", &dup),
        Err(Error::RepeatedCiphertext)
    );
    let digest = chain.submit_batch(1, &policy, b"g", &all).unwrap();
    assert_eq!(digest, policy.batch(b"g", &all).unwrap());
    // At most once: no second batch, the same one included.
    for again in [&fewer, &all] {
        assert_eq!(
            chain.submit_batch(1, &policy, b"g", again),
            Err(Error::WrongLane)
        );
        assert_eq!(
            chain.submit_batch(2, &policy, b"g", again),
            Err(Error::WrongLane)
        );
    }
    // Applied is not committed: no member has a decision yet.
    assert_eq!(chain.decision(Kind::Aggregate, lane), Err(Error::NotDecided));
    chain.commit(1).unwrap();
    let decision = chain.decision(Kind::Aggregate, lane).unwrap();
    assert_eq!(decision.batch(), Some(digest));
    assert_eq!(decision.tag(), policy.tag());
    // A member sums the decided batch and no other, and a refusal costs it
    // nothing: it still releases for the decided batch afterwards.
    let other_ctx = fixed(&policy, b"h", &all);
    assert_eq!(other_ctx.err(), Some(Error::InvalidEncoding));
    let mut sums = Vec::new();
    for o in ops.iter_mut() {
        assert_eq!(
            o.master
                .release_sum(&o.epoch, &policy, b"g", &fewer, &decision),
            Err(Error::WrongBatch)
        );
        let reordered: Vec<&[u8]> = vec![all[1], all[0], all[2]];
        assert_eq!(
            o.master
                .release_sum(&o.epoch, &policy, b"g", &reordered, &decision),
            Err(Error::WrongBatch)
        );
        sums.push(
            o.master
                .release_sum(&o.epoch, &policy, b"g", &all, &decision)
                .unwrap(),
        );
    }
    let want: Vec<u32> = (0..ticks).map(|i| xs.iter().map(|x| x[i]).sum()).collect();
    assert_eq!(policy.combine(b"g", &all, &sums).unwrap(), want);
    assert!(sums.iter().all(|s| s.batch == digest));
    // A decision of an exclusive lane is no decision for this tag.
    let (mut late, policy2) = linear_setup(n, t, ticks);
    let o2 = policy2.seal(b"g", &xs[0]).unwrap();
    let b2: Vec<&[u8]> = vec![&o2];
    let foreign = decided(tag(Kind::OwnChain, 7, 0));
    let Operator { master, epoch } = &mut late[0];
    assert_eq!(
        master.release_sum(epoch, &policy2, b"g", &b2, &foreign),
        Err(Error::WrongSlot)
    );
    // The deadline without a batch closes the lane: nothing is ever summed.
    let mut chain = aggregate_chain(&policy2);
    assert_eq!(chain.tick(10).unwrap(), vec![policy2.tag()]);
    assert_eq!(
        chain.submit_batch(10, &policy2, b"g", &b2),
        Err(Error::WrongLane)
    );
    chain.commit(10).unwrap();
    let closed = chain.decision(Kind::Aggregate, lane).unwrap();
    assert_eq!(closed.batch(), None);
    assert_eq!(
        master.release_sum(epoch, &policy2, b"g", &b2, &closed),
        Err(Error::WrongBatch)
    );
    // At the deadline or after a commit of the height, no batch is fixed.
    let mut chain = aggregate_chain(&policy2);
    assert_eq!(
        chain.submit_batch(10, &policy2, b"g", &b2),
        Err(Error::WrongLane)
    );
    chain.commit(3).unwrap();
    assert_eq!(
        chain.submit_batch(3, &policy2, b"g", &b2),
        Err(Error::WrongLane)
    );
    chain.submit_batch(4, &policy2, b"g", &b2).unwrap();
}

/// A builder that alters padded shares of an honest order moves those
/// members' sums by the public difference. The members sign what they
/// summed; decoding drops up to (7 − 3) / 2 = 2 such sums and fails on 3.
#[test]
fn linear_altered_padded_shares_are_corrected() {
    let (n, t, ticks) = (7usize, 3, 4);
    for (altered, corrected) in [(vec![1, 5], true), (vec![1, 3, 5], false)] {
        let (mut ops, policy) = linear_setup(n as u32, t, ticks);
        let xs: Vec<Vec<u32>> = (0..3).map(|i| vector(i, ticks)).collect();
        let mut orders: Vec<Vec<u8>> = xs.iter().map(|x| policy.seal(b"g", x).unwrap()).collect();
        let (_, wraps_at) = layout(&policy, n, ticks);
        for &j in &altered {
            let at = wraps_at + j * (KEM + 4 * ticks) + KEM;
            let u = words(&orders[0][at..at + 4])[0];
            orders[0][at..at + 4].copy_from_slice(&(((u + 9) % P) as u32).to_le_bytes());
        }
        let batch: Vec<&[u8]> = orders.iter().map(|o| o.as_slice()).collect();
        let decision = fixed(&policy, b"g", &batch).unwrap();
        let sums: Vec<SumRelease> = ops
            .iter_mut()
            .map(|o| {
                o.master
                    .release_sum(&o.epoch, &policy, b"g", &batch, &decision)
                    .unwrap()
            })
            .collect();
        assert!(sums.iter().all(|s| policy.verify_sum(s).is_ok()));
        let want: Vec<u32> = (0..ticks).map(|i| xs.iter().map(|x| x[i]).sum()).collect();
        let got = policy.combine(b"g", &batch, &sums);
        assert_eq!(got == Ok(want), corrected, "{altered:?}: {got:?}");
        assert_eq!(got.is_err(), !corrected);
    }
}

const P: u64 = (1 << 32) - 5;
const KEM: usize = 1088;

/// Where an order's masked vector and its first wrap start, from public
/// lengths alone.
fn layout(policy: &LinearPolicy, n: usize, ticks: usize) -> (usize, usize) {
    let wraps = policy.order_len() - n * (KEM + 4 * ticks);
    (wraps - 4 * ticks, wraps)
}

fn words(bytes: &[u8]) -> Vec<u64> {
    bytes
        .chunks(4)
        .map(|c| u64::from(u32::from_le_bytes(c.try_into().unwrap())))
        .collect()
}

/// Have the chain fix the batch, ask every operator for its sum over it
/// and combine what comes back. The chain's refusal if it fixes nothing;
/// if no operator releases, the first refusal.
fn settle(
    ops: &mut [Operator],
    policy: &LinearPolicy,
    ctx: &[u8],
    batch: &[&[u8]],
) -> Result<Vec<u32>, Error> {
    let decision = fixed(policy, ctx, batch)?;
    let mut refusal = None;
    let mut sums = Vec::new();
    for o in ops.iter_mut() {
        match o.master.release_sum(&o.epoch, policy, ctx, batch, &decision) {
            Ok(s) => sums.push(s),
            Err(e) => {
                refusal.get_or_insert(e);
            }
        }
    }
    match refusal {
        Some(e) if sums.is_empty() => Err(e),
        _ => policy.combine(ctx, batch, &sums),
    }
}

/// The copy attack. An outsider who sees one honest order copies all of
/// its wraps under a masked vector of its own (here zero). If the members
/// added the same mask share twice, the batch result would be
/// y − 2r = 2x − y and the outsider would solve for x, whatever x is. The
/// members refuse the batch instead, and keep their one release for a
/// batch without the copy.
#[test]
fn linear_copy_under_another_masked_vector() {
    let (n, t, ticks) = (5, 3, 4);
    let (mut ops, policy) = linear_setup(n as u32, t, ticks);
    let x = vec![0, 1, 0xdead_beef, (P - 1) as u32];
    let order = policy.seal(b"g", &x).unwrap();
    let (y_at, wraps_at) = layout(&policy, n, ticks);
    let y = words(&order[y_at..wraps_at]);
    let mut copy = order.clone();
    copy[y_at..wraps_at].fill(0);
    let batch: Vec<&[u8]> = vec![&order, &copy];
    let recovered = settle(&mut ops, &policy, b"g", &batch).map(|r| {
        r.iter()
            .zip(&y)
            .map(|(&r, &y)| ((u64::from(r) + y) % P * P.div_ceil(2) % P) as u32)
            .collect::<Vec<u32>>()
    });
    assert_ne!(recovered, Ok(x.clone()), "the copy isolated the order");
    assert_eq!(recovered, Err(Error::RepeatedCiphertext));
    let other = vector(3, ticks);
    let second = policy.seal(b"g", &other).unwrap();
    let batch: Vec<&[u8]> = vec![&order, &second];
    let want: Vec<u32> = x
        .iter()
        .zip(&other)
        .map(|(&a, &b)| ((u64::from(a) + u64::from(b)) % P) as u32)
        .collect();
    assert_eq!(settle(&mut ops, &policy, b"g", &batch), Ok(want));
}

/// The same attack inside a batch of honest orders, censoring nobody. Lots
/// are at most 9, so three other orders add at most 27 per tick; with 27
/// copies the result would hold 28·x + (the others' sum) and both would
/// come apart by division.
#[test]
fn linear_copies_among_honest_orders() {
    let (n, t, ticks) = (5, 3, 4);
    let (mut ops, policy) = linear_setup(n as u32, t, ticks);
    let lots =
        |seed: u32| -> Vec<u32> { (0..ticks as u32).map(|i| (seed * 7 + i * 3) % 10).collect() };
    let x = vec![9, 0, 4, 7];
    let others: Vec<Vec<u32>> = (1..4).map(lots).collect();
    let order = policy.seal(b"g", &x).unwrap();
    let honest: Vec<Vec<u8>> = others
        .iter()
        .map(|o| policy.seal(b"g", o).unwrap())
        .collect();
    let (y_at, wraps_at) = layout(&policy, n, ticks);
    let y = words(&order[y_at..wraps_at]);
    let k = 27u64;
    let copies: Vec<Vec<u8>> = (1..=k as u32)
        .map(|c| {
            let mut copy = order.clone();
            copy[y_at..wraps_at].fill(0);
            copy[y_at..y_at + 4].copy_from_slice(&c.to_le_bytes());
            copy
        })
        .collect();
    let mut batch: Vec<&[u8]> = vec![&honest[0], &order, &honest[1], &honest[2]];
    batch.extend(copies.iter().map(|c| c.as_slice()));
    // Σ of the copies' masked vectors: 1 + … + k in tick 0, zero elsewhere.
    let known = |i: usize| if i == 0 { k * (k + 1) / 2 } else { 0 };
    let recovered = settle(&mut ops, &policy, b"g", &batch).map(|r| {
        r.iter()
            .enumerate()
            .map(|(i, &r)| {
                let s = (u64::from(r) + P - known(i) + k * y[i] % P) % P;
                ((s / (k + 1)) as u32, (s % (k + 1)) as u32)
            })
            .collect::<Vec<(u32, u32)>>()
    });
    let want: Vec<(u32, u32)> = (0..ticks)
        .map(|i| (x[i], others.iter().map(|o| o[i]).sum()))
        .collect();
    assert_ne!(recovered, Ok(want), "the copies isolated the order");
    assert_eq!(recovered, Err(Error::RepeatedCiphertext));
}

/// A copy that keeps the masked vector and every KEM ciphertext and
/// changes one bit of one member's padded share, so every pad still fits.
/// That member's sum would be wrong and Berlekamp–Welch would drop it; the
/// others would add the mask share twice, for a result of 2y − 2r = 2x.
/// Only the batch rule stops this one.
#[test]
fn linear_copy_with_one_spoiled_wrap() {
    let (n, t, ticks) = (5, 3, 4);
    let (mut ops, policy) = linear_setup(n as u32, t, ticks);
    let x = vec![0, 1, 0xdead_beef, (P - 1) as u32];
    let order = policy.seal(b"g", &x).unwrap();
    let (_, wraps_at) = layout(&policy, n, ticks);
    let mut copy = order.clone();
    copy[wraps_at + (n - 1) * (KEM + 4 * ticks) + KEM] ^= 1;
    let batch: Vec<&[u8]> = vec![&order, &copy];
    let recovered = settle(&mut ops, &policy, b"g", &batch).map(|r| {
        r.iter()
            .map(|&r| (u64::from(r) * P.div_ceil(2) % P) as u32)
            .collect::<Vec<u32>>()
    });
    assert_ne!(recovered, Ok(x), "the copy isolated the order");
    assert_eq!(recovered, Err(Error::RepeatedCiphertext));
}

/// The batch rule itself: no member is handed the same KEM ciphertext in
/// two orders. One shared ciphertext is enough, for any member, in any
/// position of the batch, and both the members and the combiner refuse. A
/// second sealing of the same vector shares nothing and is admitted.
#[test]
fn linear_batch_refuses_a_repeated_ciphertext() {
    let (n, t, ticks) = (5, 3, 4);
    let (mut ops, policy) = linear_setup(n as u32, t, ticks);
    let x = vector(1, ticks);
    let first = policy.seal(b"g", &x).unwrap();
    let again = policy.seal(b"g", &x).unwrap();
    let between = policy.seal(b"g", &vector(2, ticks)).unwrap();
    let (_, wraps_at) = layout(&policy, n, ticks);
    for j in 0..n {
        let at = wraps_at + j * (KEM + 4 * ticks);
        let mut spliced = again.clone();
        spliced[at..at + KEM].copy_from_slice(&first[at..at + KEM]);
        for batch in [
            vec![&first[..], &spliced[..]],
            vec![&spliced[..], &between[..], &first[..]],
        ] {
            assert_eq!(
                policy.batch(b"g", &batch),
                Err(Error::RepeatedCiphertext),
                "member {j}"
            );
            assert_eq!(
                policy.combine(b"g", &batch, &[]),
                Err(Error::RepeatedCiphertext)
            );
            assert_eq!(
                fixed(&policy, b"g", &batch).err(),
                Some(Error::RepeatedCiphertext)
            );
            // A member checks the rule itself, whatever decision it is shown.
            let shown = fixed(&policy, b"g", &[&first[..], &between[..]]).unwrap();
            for o in ops.iter_mut() {
                assert_eq!(
                    o.master
                        .release_sum(&o.epoch, &policy, b"g", &batch, &shown),
                    Err(Error::RepeatedCiphertext)
                );
            }
        }
    }
    let batch: Vec<&[u8]> = vec![&first, &between, &again];
    let want: Vec<u32> = (0..ticks).map(|i| 2 * x[i] + vector(2, ticks)[i]).collect();
    assert_eq!(settle(&mut ops, &policy, b"g", &batch), Ok(want));
}
