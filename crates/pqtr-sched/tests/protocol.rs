use pqtr_core::keccak;
use pqtr_sched::*;
use proptest::prelude::*;
use zeroize::Zeroizing;

const S0: Slot = Slot {
    chain_id: 42,
    epoch: 7,
    round: 100,
    outcome: 0,
};
const S: Tag = Tag::round(S0);
const B: Tag = Tag::round(Slot { outcome: 1, ..S0 });
const NEXT: Tag = Tag::round(Slot {
    round: 101,
    outcome: 1,
    ..S0
});
const SLOTS: [Tag; 3] = [NEXT, B, S];
/// Name, roster count, one tag, policy digest, mode, context digest.
const HEADER: usize = 13 + 1 + 41 + 32 + 1 + 32;
const WRAP: usize = 1088 + 32;

fn setup_at(
    ids: &[u32],
    slots: &[Tag],
    at: Tag,
) -> (Vec<(Commitment, PublishedKey)>, Vec<Release>) {
    ids.iter()
        .map(|&id| {
            let m = Master::generate().unwrap();
            let e = m.commit(id, slots).unwrap();
            (
                (e.commitment(), e.publish(at).unwrap()),
                m.release(&e, at).unwrap(),
            )
        })
        .unzip()
}

fn setup(ids: &[u32]) -> (Vec<(Commitment, PublishedKey)>, Vec<Release>) {
    setup_at(ids, &SLOTS, S)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn chosen_subsets(ids in prop::collection::btree_set(any::<u32>(), 1..10), seed in any::<u16>(), msg in prop::collection::vec(any::<u8>(), 0..200)) {
        let n = ids.len();
        let t = 1 + seed as usize % n;
        let (mut members, mut rs) = setup(&ids.into_iter().collect::<Vec<_>>());
        members.rotate_left((seed as usize / 16) % n);
        rs.sort_by_key(|r| r.seed);
        let a = Access::threshold(S, t, &members).unwrap();
        let ct = a.encrypt(b"auction", &msg).unwrap();
        prop_assert_eq!(ct.len(), HEADER + 48 + WRAP * n + msg.len());
        prop_assert_eq!(a.decrypt(b"auction", &ct, &rs[..t - 1]), Err(Error::InsufficientReleases));
        prop_assert_eq!(a.decrypt(b"auction", &ct, &rs[..t]).unwrap(), msg.clone());
        prop_assert_eq!(a.decrypt(b"auction", &ct, &rs[n - t..]).unwrap(), msg);
    }
}

#[test]
fn invalid_rosters_and_epochs() {
    let m = Master::generate().unwrap();
    for slots in [
        &[][..],
        &[S, S],
        &[S, Tag::round(Slot { epoch: 9, ..S0 })],
        &[S, Tag::round(Slot { chain_id: 0, ..S0 })],
    ] {
        assert!(matches!(m.commit(1, slots), Err(Error::InvalidEpoch)));
    }
    let e = m.commit(1, &SLOTS).unwrap();
    assert_eq!(
        Master::generate().unwrap().release(&e, S),
        Err(Error::WrongRoot)
    );
    // Aggregate tags are committed but never released.
    let agg = Tag::new(Kind::Aggregate, S0);
    let e2 = m.commit(1, &[agg]).unwrap();
    assert_eq!(m.release(&e2, agg), Err(Error::NotReleasable));
    let (mut members, _) = setup(&[1, 2]);
    for t in [0, 3] {
        assert!(matches!(
            Access::threshold(S, t, &members),
            Err(Error::InvalidAccess)
        ))
    }
    members[1] = members[0].clone();
    assert!(matches!(
        Access::threshold(S, 2, &members),
        Err(Error::InvalidAccess)
    ));
    // The same key under two rosters is refused too.
    let one = Roster::new(S, &members[..1]).unwrap();
    let again = Roster::new(S, &members[..1]).unwrap();
    assert!(matches!(
        Access::new(
            vec![one, again],
            &Formula::all(vec![Formula::member(0, 0), Formula::member(1, 0)])
        ),
        Err(Error::InvalidAccess)
    ));
    let mut c = e.commitment();
    let mut p = e.publish(S).unwrap();
    p.key[0] ^= 1;
    assert_eq!(p.verify(&c, S), Err(Error::WrongRoot));
    p.key = [255; 1184];
    p.path.siblings.clear();
    c.count = 1;
    c.root = slot_leaf(1, S, &p.seed_hash, &keccak(&[&p.key]));
    assert_eq!(p.verify(&c, S), Err(Error::InvalidKey));
}

#[test]
fn release_filtering() {
    let (members, r) = setup(&[50, 60, 70]);
    let a = Access::threshold(S, 2, &members).unwrap();
    let ct = a.encrypt(b"", b"plain").unwrap();
    let open = |rs: &[Release]| a.decrypt(b"", &ct, rs);
    let mut bad = r[0].clone();
    bad.member = 99;
    assert_eq!(open(&[bad.clone(), r[1].clone()]), Err(Error::WrongMember));
    bad = r[0].clone();
    bad.tag = B;
    assert_eq!(open(&[bad.clone(), r[1].clone()]), Err(Error::WrongSlot));
    bad = r[0].clone();
    bad.seed[63] ^= 1;
    assert_eq!(open(&[bad.clone(), r[1].clone()]), Err(Error::WrongRoot));
    bad = r[0].clone();
    bad.key_hash[0] ^= 1;
    assert_eq!(open(&[bad.clone(), r[1].clone()]), Err(Error::WrongRoot));
    assert_eq!(
        open(&[r[0].clone(), r[0].clone()]),
        Err(Error::DuplicateRelease)
    );
    assert_eq!(
        open(&[bad, r[0].clone(), r[0].clone(), r[2].clone()]).unwrap(),
        b"plain"
    );
}

#[test]
fn wire_tamper() {
    let (mut members, r) = setup(&[11, 42, 74]);
    let a = Access::threshold(S, 2, &members).unwrap();
    let ct = a.encrypt(b"ctx", b"message").unwrap();
    assert_ne!(ct, a.encrypt(b"ctx", b"message").unwrap());
    assert_eq!(a.decrypt(b"other", &ct, &r), Err(Error::WrongContext));
    members.swap(0, 1);
    assert_eq!(
        Access::threshold(S, 2, &members)
            .unwrap()
            .decrypt(b"ctx", &ct, &r),
        Err(Error::WrongPolicy)
    );
    let body = HEADER + WRAP * 3;
    for (pos, err) in [
        (0, Error::InvalidEncoding),
        (13, Error::WrongSlot),
        (14, Error::WrongSlot),
        (54, Error::WrongSlot),
        (55, Error::WrongPolicy),
        (86, Error::WrongPolicy),
        (HEADER - 1, Error::WrongContext),
        // A flipped bit in a used wrap, an unused wrap's KEM ciphertext, or
        // an unused wrap's share: all fail the re-encryption check.
        (HEADER, Error::Inconsistent),
        (HEADER + 1088, Error::Inconsistent),
        (HEADER + 2 * WRAP + 5, Error::Inconsistent),
        (HEADER + 3 * WRAP - 1, Error::Inconsistent),
        (body, Error::KeyCommitment),
        (body + 32, Error::BodyAuthentication),
        (ct.len() - 1, Error::BodyAuthentication),
    ] {
        let mut changed = ct.clone();
        changed[pos] ^= 1;
        assert_eq!(
            a.decrypt(b"ctx", &changed, &r[..2]),
            Err(err),
            "offset {pos}"
        );
        assert_eq!(
            a.decrypt(b"ctx", &changed, &r[1..]),
            Err(err),
            "offset {pos}"
        );
    }
    for len in [0, HEADER, body, body + 47, ct.len() - 1] {
        assert!(a.decrypt(b"ctx", &ct[..len], &r).is_err());
    }
}

/// Wraps moved between ciphertexts. Two ciphertexts of one policy and
/// context share the header digest, so their pads differ only through the
/// encapsulated secrets. Nothing built from another ciphertext's wraps
/// opens: its key fails the body's commitment, a mixed set fails the
/// re-encryption check, and so does a whole set moved under another
/// context, whose pads no longer fit.
#[test]
fn wraps_of_another_ciphertext_never_open() {
    let (members, r) = setup(&[11, 42, 74]);
    let a = Access::threshold(S, 2, &members).unwrap();
    let first = a.encrypt(b"ctx", b"bid: 40").unwrap();
    let second = a.encrypt(b"ctx", b"bid: 41").unwrap();
    let body = HEADER + WRAP * 3;
    let both = |ct: &[u8], err: Error| {
        assert_eq!(a.decrypt(b"ctx", ct, &r[..2]), Err(err));
        assert_eq!(a.decrypt(b"ctx", ct, &r[1..]), Err(err));
    };
    let mut all = second.clone();
    all[HEADER..body].copy_from_slice(&first[HEADER..body]);
    both(&all, Error::KeyCommitment);
    for l in 0..3 {
        let at = HEADER + WRAP * l;
        let mut one = second.clone();
        one[at..at + WRAP].copy_from_slice(&first[at..at + WRAP]);
        both(&one, Error::Inconsistent);
    }
    let elsewhere = a.encrypt(b"other", b"bid: 40").unwrap();
    let mut moved = elsewhere.clone();
    moved[..HEADER].copy_from_slice(&first[..HEADER]);
    both(&moved, Error::Inconsistent);
}

/// 2 of 3 personal guardians, on their own chain and slot, AND 3 of 4
/// validators. Every one of the 128 release sets opens exactly when the
/// formula holds, and every qualified set gives the same plaintext.
#[test]
fn guardians_and_validators() {
    let g_slot = Tag::round(Slot {
        chain_id: 9,
        epoch: 1,
        round: 5,
        outcome: 0,
    });
    let (guardians, g_rel) = setup_at(&[1, 2, 3], &[g_slot], g_slot);
    // Validator IDs overlap the guardian IDs on purpose.
    let (validators, v_rel) = setup(&[1, 2, 3, 4]);
    let formula = Formula::all(vec![Formula::roster(0, 2, 3), Formula::roster(1, 3, 4)]);
    let access = Access::new(
        vec![
            Roster::new(g_slot, &guardians).unwrap(),
            Roster::new(S, &validators).unwrap(),
        ],
        &formula,
    )
    .unwrap();
    assert_eq!(access.wraps(), 7);
    let ct = access.encrypt(b"will", b"open after both").unwrap();
    assert_eq!(ct.len(), 13 + 1 + 82 + 32 + 1 + 32 + 7 * WRAP + 48 + 15);
    let all: Vec<Release> = g_rel.iter().chain(&v_rel).cloned().collect();
    for mask in 0u32..128 {
        let rs: Vec<Release> = (0..7)
            .filter(|i| mask >> i & 1 == 1)
            .map(|i| all[i].clone())
            .collect();
        let g = (mask & 0b111).count_ones();
        let v = (mask >> 3).count_ones();
        let got = access.decrypt(b"will", &ct, &rs);
        if g >= 2 && v >= 3 {
            assert_eq!(got.unwrap(), b"open after both", "mask {mask:b}");
        } else {
            assert_eq!(got, Err(Error::InsufficientReleases), "mask {mask:b}");
        }
    }
    // A validator release is not a guardian release, despite equal IDs.
    let mut wrong = v_rel[0].clone();
    wrong.tag = g_slot;
    assert_eq!(
        access.decrypt(
            b"will",
            &ct,
            &[
                wrong,
                g_rel[1].clone(),
                v_rel[1].clone(),
                v_rel[2].clone(),
                v_rel[3].clone()
            ]
        ),
        Err(Error::WrongRoot)
    );
}

#[test]
fn equivocation_bytes() {
    let m = Master::from_secret(Zeroizing::new([0x31; 32]));
    let e = m.commit(10, &SLOTS).unwrap();
    let c = e.commitment();
    let a = m.release(&e, S).unwrap();
    let b = m.release(&e, B).unwrap();
    let proof = Equivocation(a.clone(), b.clone());
    let wire = proof.encode().unwrap();
    // Two openings of 4 + 41 + 64 + 32 + 4 + 1 + 2 * 32 bytes.
    assert_eq!(wire.len(), 420);
    // Independent vector from research/vectors.py (hashlib SHAKE256,
    // PyCryptodome Keccak-256, kyber-py ML-KEM key derivation).
    let hex = |h: [u8; 32]| h.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        hex(c.root),
        "296c089abac2f5bb32872d727f4eb6f21469345c9b35f737c09b3e03d387c403"
    );
    assert_eq!(
        hex(keccak(&[&wire])),
        "3b98980b2960a040af754a9cf4c7bd5967e18bb485e38d551cfb04ff42f18d50"
    );
    assert_eq!(Release::decode(&wire[..210]).unwrap(), a);
    assert_eq!(Equivocation::decode(&wire).unwrap().verify(&c), Ok(()));
    for i in 0..wire.len() {
        let mut forged = wire.clone();
        forged[i] ^= 1;
        assert!(
            Equivocation::decode(&forged)
                .and_then(|p| p.verify(&c))
                .is_err(),
            "offset {i}"
        );
        assert!(Equivocation::decode(&wire[..i]).is_err());
    }
    assert!(Equivocation::decode(&[wire, vec![0]].concat()).is_err());
    assert_eq!(
        Equivocation(a.clone(), a.clone()).verify(&c),
        Err(Error::NotEquivocation)
    );
    assert_eq!(
        Equivocation(a, m.release(&e, NEXT).unwrap()).verify(&c),
        Err(Error::NotEquivocation)
    );
    let mut wrong = c;
    wrong.root[0] ^= 1;
    assert_eq!(proof.verify(&wrong), Err(Error::WrongRoot));
    wrong = c;
    wrong.member += 1;
    assert_eq!(proof.verify(&wrong), Err(Error::WrongMember));
}

/// Leaves name their member: a registry record that copies another
/// member's root accepts none of that member's openings.
#[test]
fn roots_are_member_bound() {
    let m = Master::generate().unwrap();
    let e = m.commit(1, &SLOTS).unwrap();
    let copier = Commitment {
        member: 2,
        ..e.commitment()
    };
    let mut r = m.release(&e, S).unwrap();
    r.member = 2;
    assert_eq!(r.verify(&copier, S), Err(Error::WrongRoot));
    let mut p = e.publish(S).unwrap();
    p.member = 2;
    assert_eq!(p.verify(&copier, S), Err(Error::WrongRoot));
}

#[test]
fn other_epochs_and_outcomes_never_count() {
    let m = Master::generate().unwrap();
    let e7 = m.commit(3, &[S, B]).unwrap();
    let s8 = Tag::round(Slot { epoch: 8, ..S0 });
    let e8 = m
        .commit(
            3,
            &[
                s8,
                Tag::round(Slot {
                    epoch: 8,
                    outcome: 1,
                    ..S0
                }),
            ],
        )
        .unwrap();
    let r8 = m.release(&e8, s8).unwrap();
    assert_eq!(r8.verify(&e7.commitment(), S), Err(Error::WrongSlot));
    let mut forged = r8.clone();
    forged.tag = S;
    assert_eq!(forged.verify(&e7.commitment(), S), Err(Error::WrongRoot));
    // A genuine release for the other outcome of the same round.
    let other = m.release(&e7, B).unwrap();
    other.verify(&e7.commitment(), B).unwrap();
    let access = Access::threshold(S, 1, &[(e7.commitment(), e7.publish(S).unwrap())]).unwrap();
    let ct = access.encrypt(b"", b"bid").unwrap();
    assert_eq!(
        access.decrypt(b"", &ct, std::slice::from_ref(&other)),
        Err(Error::WrongSlot)
    );
    let mut relabelled = other;
    relabelled.tag = S;
    assert_eq!(
        access.decrypt(b"", &ct, &[relabelled]),
        Err(Error::WrongRoot)
    );
}

/// One release per slot opens every ciphertext for it; a member whose
/// published key is not its own is skipped while a quorum remains.
#[test]
fn one_release_per_slot_survives_a_bad_member() {
    let (mut members, releases) = setup(&[3, 19, 28, 75]);
    let other = Master::generate().unwrap().commit(3, &SLOTS).unwrap();
    members[0] = (other.commitment(), other.publish(S).unwrap());
    let access = Access::threshold(S, 3, &members).unwrap();
    let first = access.encrypt(b"a", b"one").unwrap();
    let second = access.encrypt(b"b", b"two").unwrap();
    assert_eq!(
        access.decrypt(b"a", &first, &releases[..3]),
        Err(Error::WrongRoot)
    );
    assert_eq!(access.decrypt(b"a", &first, &releases).unwrap(), b"one");
    assert_eq!(access.decrypt(b"b", &second, &releases).unwrap(), b"two");
}

/// Evidence cannot frame an honest member: altering the key hash in a
/// genuine release, or pairing it with another of the member's openings,
/// never yields a verifying FraudProof or DuplicateSlot.
#[test]
fn honest_member_cannot_be_framed() {
    let m = Master::generate().unwrap();
    let e = m.commit(5, &SLOTS).unwrap();
    let c = e.commitment();
    let r = m.release(&e, S).unwrap();
    assert_eq!(FraudProof(r.clone()).verify(&c), Err(Error::NotFraud));
    let mut forged = r.clone();
    forged.key_hash = keccak(&[b"anything else"]);
    assert_eq!(FraudProof(forged).verify(&c), Err(Error::WrongRoot));
    for s in SLOTS {
        let p = e.publish(s).unwrap();
        let pair = DuplicateSlot((&r).into(), (&p).into());
        assert!(pair.verify(&c).is_err());
    }
    let mut moved = LeafOpening::from(&e.publish(B).unwrap());
    moved.tag = S;
    assert_eq!(
        DuplicateSlot((&r).into(), moved).verify(&c),
        Err(Error::WrongRoot)
    );
}
