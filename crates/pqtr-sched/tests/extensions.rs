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
    // At most once.
    assert_eq!(
        chain.submit(Kind::Packets, 3, 11, &packet(&key, 3, 0), &Packets),
        Err(Error::WrongLane)
    );
    assert_eq!(chain.tick(49), vec![]);
    assert_eq!(chain.tick(50), vec![tag(Kind::Clock, 9, 0)]);
    assert_eq!(
        chain.submit(Kind::LightClient, 3, 100, &[0], &FakeLightClient),
        Err(Error::WrongLane)
    );
    assert_eq!(chain.tick(100), vec![tag(Kind::LightClient, 3, 1)]);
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
        .map(|o| o.master.resolve(&o.epoch, admitted).unwrap())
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
        .map(|o| o.master.resolve(&o.epoch, s).unwrap())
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
        .map(|o| o.master.resolve(&o.epoch, realized).unwrap())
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
    let sums: Vec<SumRelease> = ops
        .iter_mut()
        .map(|o| {
            o.master
                .release_sum(&o.epoch, &policy, b"grid", &batch)
                .unwrap()
        })
        .collect();
    assert_eq!(sums[0].sum.len(), ticks);
    assert_eq!(policy.combine(b"grid", &batch, &sums).unwrap(), want);
    assert_eq!(policy.combine(b"grid", &batch, &sums[2..5]).unwrap(), want);
    assert_eq!(
        policy.combine(b"grid", &batch, &sums[..2]),
        Err(Error::InsufficientReleases)
    );
    // Up to (7 - 3) / 2 = 2 wrong sums are corrected; 3 are not.
    let mut bad = sums.clone();
    bad[1].sum[0] ^= 1;
    bad[5].sum[7] = bad[5].sum[7].wrapping_add(9);
    assert_eq!(policy.combine(b"grid", &batch, &bad).unwrap(), want);
    bad[3].sum[4] ^= 0x100;
    assert!(policy.combine(b"grid", &batch, &bad).is_err());
    // One shot: a punctured operator cannot release again, for any batch.
    let one: Vec<&[u8]> = vec![&orders[0]];
    let Operator { master, epoch } = &mut ops[0];
    assert_eq!(
        master.release_sum(epoch, &policy, b"grid", &one),
        Err(Error::Punctured)
    );
    // Releases bind the batch.
    let other: Vec<&[u8]> = orders[1..6].iter().map(|o| o.as_slice()).collect();
    assert_eq!(
        policy.combine(b"grid", &other, &sums),
        Err(Error::WrongPolicy)
    );
    let dup: Vec<&[u8]> = vec![&orders[0], &orders[0]];
    assert_eq!(policy.batch(b"grid", &dup), Err(Error::DuplicateRelease));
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
    for o in ops.iter_mut() {
        o.master
            .release_sum(&o.epoch, &policy, b"g", &batch)
            .unwrap();
    }
    let single: Vec<&[u8]> = vec![&order];
    for o in &ops {
        let stolen = Master::import(&o.master.export()).unwrap();
        let mut stolen = stolen;
        assert_eq!(
            stolen.release_sum(&o.epoch, &policy, b"g", &single),
            Err(Error::Punctured)
        );
    }
    let leaked: Vec<SumRelease> = kept
        .into_iter()
        .zip(&ops)
        .take(t)
        .map(|(mut m, o)| m.release_sum(&o.epoch, &policy, b"g", &single).unwrap())
        .collect();
    assert_eq!(policy.combine(b"g", &single, &leaked).unwrap(), x);
}
