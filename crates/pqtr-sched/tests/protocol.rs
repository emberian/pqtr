use pqtr_core::keccak;
use pqtr_sched::*;
use proptest::prelude::*;
use zeroize::Zeroizing;

const S: Slot = Slot {
    chain_id: 42,
    epoch: 7,
    round: 100,
    outcome: 0,
};
const B: Slot = Slot { outcome: 1, ..S };
const NEXT: Slot = Slot {
    round: 101,
    outcome: 1,
    ..S
};
const SLOTS: [Slot; 3] = [NEXT, B, S];
fn setup(ids: &[u32]) -> (Vec<(Commitment, PublishedKey)>, Vec<Release>) {
    ids.iter()
        .map(|&id| {
            let m = Master::generate().unwrap();
            let e = m.commit(id, &SLOTS).unwrap();
            (
                (e.commitment(), e.publish(S).unwrap()),
                m.release(&e, S).unwrap(),
            )
        })
        .unzip()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]
    #[test]
    fn chosen_subsets(ids in prop::collection::btree_set(any::<u32>(),1..13), seed in any::<u16>(), msg in prop::collection::vec(any::<u8>(),0..200)){
        let n=ids.len();
        let t=1+seed as usize%n;
        let (mut members,mut rs)=setup(&ids.into_iter().collect::<Vec<_>>());
        members.rotate_left((seed as usize/16)%n);
        rs.sort_by_key(|r|r.seed);
        let a=Access::new(S,t,&members).unwrap();
        let ct=a.encrypt(b"auction",&msg).unwrap();
        prop_assert_eq!(ct.len(),169+1140*n+msg.len());
        prop_assert_eq!(a.decrypt(b"auction",&ct,&rs[..t-1]),Err(Error::InsufficientReleases));
        prop_assert_eq!(a.decrypt(b"auction",&ct,&rs[..t]).unwrap(),msg.clone());
        prop_assert_eq!(a.decrypt(b"auction",&ct,&rs[n-t..]).unwrap(),msg);
    }
}

#[test]
fn invalid_rosters_and_epochs() {
    let m = Master::generate().unwrap();
    for slots in [
        &[][..],
        &[S, S],
        &[S, Slot { epoch: 9, ..S }],
        &[S, Slot { chain_id: 0, ..S }],
    ] {
        assert!(matches!(m.commit(1, slots), Err(Error::InvalidEpoch)));
    }
    let e = m.commit(1, &SLOTS).unwrap();
    assert_eq!(
        e.commitment().seed_root,
        m.seed_tree(&[S, B, NEXT]).unwrap().root()
    );
    assert_eq!(
        Master::generate().unwrap().release(&e, S),
        Err(Error::WrongSeedRoot)
    );
    let (mut members, _) = setup(&[1, 2]);
    for t in [0, 3] {
        assert!(matches!(
            Access::new(S, t, &members),
            Err(Error::InvalidAccess)
        ))
    }
    members[1] = members[0].clone();
    assert!(matches!(
        Access::new(S, 2, &members),
        Err(Error::InvalidAccess)
    ));
    members[1].0.member = 2;
    members[1].1.member = 2;
    assert!(matches!(
        Access::new(S, 2, &members),
        Err(Error::InvalidAccess)
    ));
    let mut c = e.commitment();
    let mut p = e.publish(S).unwrap();
    p.key[0] ^= 1;
    assert_eq!(p.verify(&c, S), Err(Error::WrongKeyRoot));
    p.key = [255; 1184];
    p.path.siblings.clear();
    c.count = 1;
    c.key_root = keccak(&[b"pqtr/v1/key-leaf", &S.encode(), &keccak(&[&p.key])]);
    assert_eq!(p.verify(&c, S), Err(Error::InvalidKey));
}

#[test]
fn release_filtering() {
    let (members, r) = setup(&[50, 60, 70]);
    let a = Access::new(S, 2, &members).unwrap();
    let ct = a.encrypt(b"", b"plain").unwrap();
    let open = |rs: &[Release]| a.decrypt(b"", &ct, rs);
    let mut bad = r[0].clone();
    bad.member = 99;
    assert_eq!(open(&[bad.clone(), r[1].clone()]), Err(Error::WrongMember));
    bad = r[0].clone();
    bad.slot = B;
    assert_eq!(open(&[bad.clone(), r[1].clone()]), Err(Error::WrongSlot));
    bad = r[0].clone();
    bad.seed[63] ^= 1;
    assert_eq!(
        open(&[bad.clone(), r[1].clone()]),
        Err(Error::WrongSeedRoot)
    );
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
    let a = Access::new(S, 2, &members).unwrap();
    let ct = a.encrypt(b"ctx", b"message").unwrap();
    assert_ne!(ct, a.encrypt(b"ctx", b"message").unwrap());
    assert_eq!(a.decrypt(b"other", &ct, &r), Err(Error::WrongContext));
    members.swap(0, 1);
    assert_eq!(
        Access::new(S, 2, &members)
            .unwrap()
            .decrypt(b"ctx", &ct, &r),
        Err(Error::InvalidAccess)
    );
    let header = 121 + 4 * 3;
    let body = header + 1136 * 3;
    for (pos, err) in [
        (0, Error::InvalidEncoding),
        (52, Error::WrongSlot),
        (53, Error::InvalidAccess),
        (57, Error::InvalidAccess),
        (header - 1, Error::WrongContext),
        (header, Error::ShareAuthentication),
        (header + 1088, Error::ShareAuthentication),
        (header + 1135, Error::ShareAuthentication),
        (body - 1, Error::BodyAuthentication),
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
        assert!(a.decrypt(b"ctx", &changed, &r).is_err());
    }
    for len in [0, header, body, body + 47, ct.len() - 1] {
        assert!(a.decrypt(b"ctx", &ct[..len], &r).is_err());
    }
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
    assert_eq!(wire.len(), 354);
    // Independent hashlib SHAKE256 and PyCryptodome Keccak vector.
    let hex = |h: [u8; 32]| h.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        hex(c.seed_root),
        "4ebf3e4bbcea984cd32df0971e01c0a6e41d52de0705955115a09337bb844940"
    );
    assert_eq!(
        hex(keccak(&[&wire])),
        "89a65ee045c3047f34bc80f62392f2346cc98dbc7de7a2a6fa46c1e8e8157bcd"
    );
    assert_eq!(Release::decode(&wire[..177]).unwrap(), a);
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
    wrong.seed_root[0] ^= 1;
    assert_eq!(proof.verify(&wrong), Err(Error::WrongSeedRoot));
    wrong = c;
    wrong.member += 1;
    assert_eq!(proof.verify(&wrong), Err(Error::WrongMember));
}

#[test]
fn inconsistent_commitments() {
    let m = Master::generate().unwrap();
    let e = m.commit(7, &SLOTS).unwrap();
    let r = m.release(&e, S).unwrap();
    let other = Master::generate().unwrap().commit(7, &SLOTS).unwrap();
    let p = other.publish(S).unwrap();
    let fraud = FraudProof(r.clone(), p.clone());
    assert_eq!(fraud.verify(&e.commitment()), Err(Error::WrongKeyRoot));
    assert_eq!(fraud.verify(&other.commitment()), Err(Error::WrongSeedRoot));
    assert_eq!(
        FraudProof(r.clone(), e.publish(S).unwrap()).verify(&e.commitment()),
        Err(Error::NotFraud)
    );
    let mixed = Commitment {
        key_root: other.commitment().key_root,
        ..e.commitment()
    };
    let mut wire = fraud.encode().unwrap();
    FraudProof::decode(&wire).unwrap().verify(&mixed).unwrap();
    wire[177 + 44] ^= 1;
    assert_eq!(
        FraudProof::decode(&wire).unwrap().verify(&mixed),
        Err(Error::WrongKeyRoot)
    );
    wire.push(0);
    assert!(FraudProof::decode(&wire).is_err());
    let access = Access::new(S, 1, &[(mixed, p)]).unwrap();
    let ct = access.encrypt(b"", b"x").unwrap();
    assert_eq!(access.decrypt(b"", &ct, &[r]), Err(Error::KeyMismatch));
}

#[test]
fn one_release_per_slot_survives_a_bad_schedule() {
    let (mut members, mut releases) = setup(&[3, 19, 28, 75]);
    let other = Master::generate().unwrap().commit(3, &SLOTS).unwrap();
    members[0].0.key_root = other.commitment().key_root;
    members[0].1 = other.publish(S).unwrap();
    let access = Access::new(S, 3, &members).unwrap();
    let first = access.encrypt(b"a", b"one").unwrap();
    let second = access.encrypt(b"b", b"two").unwrap();
    // Even a valid seed path with the wrong associated key is skipped.
    assert_eq!(
        access.decrypt(b"a", &first, &releases[..3]),
        Err(Error::KeyMismatch)
    );
    assert_eq!(access.decrypt(b"a", &first, &releases).unwrap(), b"one");
    assert_eq!(access.decrypt(b"b", &second, &releases).unwrap(), b"two");
    // A genuine seed for another outcome of the same round cannot count.
    let master = Master::generate().unwrap();
    let epoch = master.commit(75, &SLOTS).unwrap();
    members[3] = (epoch.commitment(), epoch.publish(S).unwrap());
    releases[3] = master.release(&epoch, B).unwrap();
    releases[3].verify(&members[3].0, B).unwrap();
    let access = Access::new(S, 3, &members[1..]).unwrap();
    let ct = access.encrypt(b"", b"bid").unwrap();
    assert_eq!(
        access.decrypt(b"", &ct, &releases[1..]),
        Err(Error::WrongSlot)
    );
    releases[3].slot = S;
    assert_eq!(
        access.decrypt(b"", &ct, &releases[1..]),
        Err(Error::WrongSeedRoot)
    );
}
