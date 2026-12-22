use super::*;

/// One slot, number 42.
const ONE: Epoch = Epoch {
    number: 3,
    first_slot: 42,
    slots: 1,
};

/// A setup whose proofs open four columns: the committees below are large
/// and their tests are about encryption. Proofs at full strength are in
/// `a_full_epoch_at_full_strength` and `malformed_registrations_name_their_member`.
pub(crate) fn quick(seed: Hash, n: usize, k: usize) -> Setup {
    Setup::with_rank(seed, n, k)
        .unwrap()
        .with_shape(proof::tests::TOY)
}

/// Every member registers for `ONE` and is admitted.
pub(crate) fn roster(s: &Setup) -> (Vec<Admitted>, Vec<Secret>) {
    (0..s.n)
        .map(|i| {
            let (posted, mut secrets) = s.register(&ONE, i).unwrap();
            (s.admit(&ONE, i, &posted).unwrap(), secrets.remove(0))
        })
        .unzip()
}

#[test]
fn release_mutations() {
    let s = quick([2; 32], 16, RANK);
    let (bytes, secrets) = roster(&s);
    let id = [3; 32];
    let c = s.committee(42, &bytes, 16, Mode::Ramp).unwrap();
    let mut rs: Vec<_> = secrets.into_iter().map(|sk| sk.release(&id)).collect();
    c.combine(&id, &rs).unwrap();
    assert_eq!(c.combine(&id, &rs[..15]).err(), Some(Error::TooFew));
    assert_eq!(c.check(&[4; 32], &rs[5]), Err(Error::InvalidRelease(5)));
    rs.push(rs[3].clone());
    assert_eq!(c.combine(&id, &rs).err(), Some(Error::Duplicate(3)));
    rs.pop();
    let orig = rs[5].bytes[0];
    for v in [(orig & 7).wrapping_add(1) % 5, 7] {
        rs[5].bytes[0] = (orig & !7) | v;
        assert_eq!(c.combine(&id, &rs).err(), Some(Error::InvalidRelease(5)));
    }
    rs[5].bytes.pop();
    assert_eq!(c.check(&id, &rs[5]), Err(Error::InvalidRelease(5)));
    rs[5].member = usize::MAX;
    assert_eq!(c.check(&id, &rs[5]), Err(Error::InvalidRelease(usize::MAX)));
}

fn round_trip(n: usize) {
    let id = [42; 32];
    for k in [4, 5] {
        let s = quick([9; 32], n, k);
        let (bytes, secrets) = roster(&s);
        let releases: Vec<_> = secrets.into_iter().map(|sk| sk.release(&id)).collect();
        for mode in [Mode::Ramp, Mode::Exact128] {
            let t = (2 * n).div_ceil(3).max(16 / mode.width());
            let c = s.committee(42, &bytes, t, mode).unwrap();
            let ct = c.encrypt(&id, b"transaction").unwrap();
            assert_eq!(ct.len(), k * 32 * s.du + 4 * mode.width() * n + 16 + 11);
            let sibling = c.encrypt(&[41; 32], b"transaction").unwrap();
            for (offset, stride) in [(0, 1), (n - 1, n - 1), (7, 13)] {
                let rs: Vec<_> = (0..t)
                    .map(|j| releases[(offset + j * stride) % n].clone())
                    .collect();
                let key = c.combine(&id, &rs).unwrap();
                assert_eq!(key.decrypt(&ct).unwrap(), b"transaction");
                assert_eq!(key.decrypt(&sibling), Err(Error::Ciphertext));
                assert_eq!(c.combine(&id, &rs[..t - 1]).err(), Some(Error::TooFew));
            }
        }
    }
}

#[test]
fn round_trip_16() {
    round_trip(16)
}
#[test]
fn round_trip_128() {
    round_trip(128)
}
#[test]
fn round_trip_512() {
    round_trip(512)
}

#[test]
fn ciphertext_mutations() {
    let s = quick([1; 32], 32, RANK);
    let (bytes, secrets) = roster(&s);
    let c = s.committee(42, &bytes, 22, Mode::Ramp).unwrap();
    let id = [7; 32];
    let rs: Vec<_> = secrets
        .into_iter()
        .take(22)
        .map(|sk| sk.release(&id))
        .collect();
    let key = c.combine(&id, &rs).unwrap();
    let mut ct = c.encrypt(&id, b"X").unwrap();
    let end = ct.len();
    for index in [0, s.k * 32 * s.du, end - 18, end - 17, end - 1] {
        ct[index] ^= 1;
        assert_eq!(key.decrypt(&ct), Err(Error::Ciphertext));
        ct[index] ^= 1;
    }
    for len in [0, 1, end - 2, end - 1] {
        assert_eq!(key.decrypt(&ct[..len]), Err(Error::Ciphertext));
    }
    assert_eq!(key.decrypt(&c.encrypt(&id, b"").unwrap()).unwrap(), b"");
    assert_eq!(key.decrypt(&ct).unwrap(), b"X");
}

#[test]
#[ignore = "requires python3 and numpy"]
fn python_reference() {
    let out = std::process::Command::new("python3")
        .args(["-B", "reference.py"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut expected = out.stdout.as_slice();
    let (n, t) = (256, 171);
    let tape = expected.split_off(..t * 2).unwrap();
    // The Python models are at rank 4.
    let setup = quick([2; 32], n, 4);
    let epoch = Epoch {
        number: 0,
        first_slot: 4242,
        slots: 1,
    };
    let (posted, keys): (Vec<_>, Vec<_>) = (0..n)
        .map(|i| setup.register_seeded(&epoch, i, [3; 32]))
        .unzip();
    let id = [7; 32];
    let releases: Vec<_> = keys
        .into_iter()
        .flatten()
        .map(|sk| sk.release(&id))
        .collect();
    for post in &posted {
        let pair = &post.pairs[0];
        assert_eq!(expected.split_off(..pair.len()).unwrap(), pair);
    }
    let pairs: Vec<_> = (0..n)
        .map(|i| setup.admit(&epoch, i, &posted[i]).unwrap())
        .collect();
    for r in &releases {
        assert_eq!(expected.split_off(..r.bytes.len()).unwrap(), r.bytes);
    }
    let c = setup.committee(4242, &pairs, t, Mode::Ramp).unwrap();
    let ct = c.seal(&id, b"oracle", tape).unwrap();
    assert_eq!(expected, &ct[..ct.len() - 16 - 6]);
    assert_eq!(
        c.combine(&id, &releases[n - t..])
            .unwrap()
            .decrypt(&ct)
            .unwrap(),
        b"oracle"
    );
}

#[test]
fn committee_limits() {
    assert_eq!(Setup::new([0; 32], 2049).err(), Some(Error::Parameters));
    assert_eq!(Setup::new([0; 32], 16).unwrap().k, 5);
    assert_eq!(Setup::comparison_rank_4([0; 32], 16).unwrap().k, 4);
    let setup = quick([0; 32], 16, RANK);
    let (mut pairs, _) = roster(&setup);
    for (mode, t) in [(Mode::Ramp, 15), (Mode::Exact128, 1), (Mode::Ramp, 17)] {
        assert_eq!(
            setup.committee(42, &pairs, t, mode).err(),
            Some(Error::Parameters)
        );
    }
    // A slot outside the epoch the members registered for.
    for slot in [41, 43] {
        assert_eq!(
            setup.committee(slot, &pairs, 16, Mode::Ramp).err(),
            Some(Error::Parameters)
        );
    }
    assert_eq!(
        setup.committee(42, &pairs[..15], 16, Mode::Ramp).err(),
        Some(Error::Parameters)
    );
    assert_eq!(
        setup.committee(42, &[], 16, Mode::Ramp).err(),
        Some(Error::Parameters)
    );
    // A member admitted for another epoch, in its own seat.
    let other = Epoch { number: 4, ..ONE };
    let (posted, _) = setup.register(&other, 9).unwrap();
    let mine = std::mem::replace(&mut pairs[9], setup.admit(&other, 9, &posted).unwrap());
    assert_eq!(
        setup.committee(42, &pairs, 16, Mode::Ramp).err(),
        Some(Error::Registration(9))
    );
    pairs[9] = mine;
    // An admitted registration in another member's seat.
    pairs.swap(4, 11);
    assert_eq!(
        setup.committee(42, &pairs, 16, Mode::Ramp).err(),
        Some(Error::Registration(4))
    );
    pairs.swap(4, 11);
    assert!(setup.committee(42, &pairs, 16, Mode::Ramp).is_ok());
}

/// Standard deviations between a wrap coefficient and its decoding
/// threshold, in the Gaussian model of the design's parameter script,
/// for a key whose coefficients have variance `key`: 4/3 for an honest
/// key, 4 for the worst the proof admits (x = c0 * y with entries +-1,
/// on a block whose challenge is c0).
fn margin(s: &Setup, key: f64) -> f64 {
    let (q, k, d) = (s.ring.q as f64, s.k as f64, D as f64);
    let sender = 15.9 / std::f64::consts::TAU.sqrt();
    let flood = sender * (s.n as f64 * 2.0 * k).sqrt() * 2.0 * d;
    let rounding = q / (1u64 << s.du) as f64 / 12f64.sqrt() * (k * d * key).sqrt();
    let cross = (2.0 * k * d * key).sqrt() * sender;
    (q / 8.0) / (flood * flood + rounding * rounding + cross * cross).sqrt()
}

/// 13.1 standard deviations is the design's 2^-128 two-sided tail. The
/// specified set meets it for the worst admitted key on both sides of
/// every change of modulus. The rank 4 comparison misses it at the
/// largest committee of each modulus.
#[test]
fn the_worst_admitted_key_meets_the_failure_target() {
    for n in [16, 128, 129, 256, 257, 512, 513, 1024, 1025, 2048] {
        let s = Setup::new([0; 32], n).unwrap();
        assert!(margin(&s, 4.0) >= 14.5, "{n}: {}", margin(&s, 4.0));
        assert!(margin(&s, 4.0 / 3.0) >= 16.6);
    }
    for n in [128, 512, 2048] {
        let four = Setup::comparison_rank_4([0; 32], n).unwrap();
        assert!(
            margin(&four, 4.0) < 11.5 && margin(&four, 4.0 / 3.0) >= 13.1,
            "{n}"
        );
    }
}

/// The reference size: 256 slots under one proof per member, checked with
/// the standard shape, then used at both ends of the epoch.
#[test]
fn a_full_epoch_at_full_strength() {
    let epoch = Epoch {
        number: 11,
        first_slot: 5120,
        slots: EPOCH_SLOTS,
    };
    let s = Setup::new([6; 32], 16).unwrap();
    assert_eq!((s.shape, s.k), (proof::Shape::standard(), RANK));
    let id = [1; 32];
    let (roster, mut secrets): (Vec<_>, Vec<_>) = (0..16)
        .map(|i| {
            let (posted, secrets) = s.register(&epoch, i).unwrap();
            assert_eq!(posted.pairs.len(), 256);
            (s.admit(&epoch, i, &posted).unwrap(), secrets)
        })
        .unzip();
    for last in [true, false] {
        let slot = if last { 5120 + 255 } else { 5120 };
        let c = s.committee(slot, &roster, 16, Mode::Ramp).unwrap();
        let ct = c.encrypt(&id, b"sealed").unwrap();
        let mut take = |own: bool| -> Vec<Release> {
            let pick = |sk: &mut Vec<Secret>| match (own, last) {
                (true, true) => sk.pop().unwrap(),
                (true, false) => sk.remove(0),
                (false, _) => sk.remove(1),
            };
            secrets.iter_mut().map(|sk| pick(sk).release(&id)).collect()
        };
        assert_eq!(
            c.combine(&id, &take(true)).unwrap().decrypt(&ct).unwrap(),
            b"sealed"
        );
        // The secret of another slot of the epoch is not a key here.
        assert_eq!(
            c.combine(&id, &take(false)).err(),
            Some(Error::InvalidRelease(0))
        );
    }
    // The two other moduli, and the rank 4 comparison, one member each.
    for (n, k) in [(300, 5), (2048, 5), (16, 4)] {
        let s = Setup::with_rank([6; 32], n, k).unwrap();
        let (posted, _) = s.register(&epoch, n - 1).unwrap();
        assert!(s.admit(&epoch, n - 1, &posted).is_ok());
    }
}

/// What a member can post in place of well-formed keys, each at the
/// reference size and the standard shape, each refused with its name.
#[test]
fn malformed_registrations_name_their_member() {
    let epoch = Epoch {
        number: 11,
        first_slot: 5120,
        slots: EPOCH_SLOTS,
    };
    let s = Setup::new([6; 32], 16).unwrap();
    let (me, them) = (3, 5);
    let refused = |epoch: &Epoch, member: usize, posted: &Registration| {
        assert_eq!(
            s.admit(epoch, member, posted).err(),
            Some(Error::Registration(member))
        );
    };
    let samples = s.samples(&epoch, me, [7; 32]);
    let (pairs, _, witness) = s.build(&epoch, me, samples.clone());
    // The same algorithm on the honest samples is admitted.
    let honest = s.register_with(&epoch, me, pairs.clone(), &witness);
    assert!(s.admit(&epoch, me, &honest).is_ok());

    // A secret coefficient of 2 in x of slot 200; the key is consistent.
    // An error coefficient of 2, then of -40, in y' of the last slot.
    for (slot, which, value) in [(200, 0, 2), (255, 3, 2), (255, 3, -40)] {
        let mut bad = samples.clone();
        bad[slot][which][1][77] = value;
        let (pairs, _, witness) = s.build(&epoch, me, bad);
        refused(&epoch, me, &s.register_with(&epoch, me, pairs, &witness));
    }
    // A pair that is not under the matrix at all, with the honest witness.
    let mut random = pairs.clone();
    random[100] = pack(
        (0..2 * RANK as i32 * D as i32).map(|i| i * 6001 % s.ring.q),
        s.bits,
    );
    refused(&epoch, me, &s.register_with(&epoch, me, random, &witness));
    // The honest pairs with one coefficient written as itself plus q.
    let mut twice = pairs.clone();
    let spare = (1 << s.bits) - s.ring.q;
    let slot = (0..256)
        .find(|&i| unpack(&twice[i], s.bits).any(|v| v < spare))
        .unwrap();
    let mut values: Vec<i32> = unpack(&twice[slot], s.bits).collect();
    let small = values.iter().position(|&v| v < spare).unwrap();
    values[small] += s.ring.q;
    twice[slot] = pack(values, s.bits);
    refused(&epoch, me, &s.register_with(&epoch, me, twice, &witness));

    // Another member's keys: with that member's proof, and with a proof
    // of one's own from the witness one has.
    let (posted, _) = s.register(&epoch, them).unwrap();
    assert!(s.admit(&epoch, them, &posted).is_ok());
    refused(&epoch, me, &posted);
    refused(
        &epoch,
        me,
        &s.register_with(&epoch, me, posted.pairs.clone(), &witness),
    );
    // One's own registration under another epoch number, another first
    // slot, another length, another identity.
    refused(
        &Epoch {
            number: 12,
            ..epoch
        },
        me,
        &honest,
    );
    refused(
        &Epoch {
            first_slot: 5121,
            ..epoch
        },
        me,
        &honest,
    );
    refused(
        &Epoch {
            slots: 255,
            ..epoch
        },
        me,
        &honest,
    );
    refused(&epoch, me + 1, &honest);
    refused(&epoch, 16, &honest);
    // Pairs or proof cut short or changed.
    let mut short = honest.clone();
    short.pairs.pop();
    refused(&epoch, me, &short);
    let mut cut = honest.clone();
    cut.pairs[9].pop();
    refused(&epoch, me, &cut);
    let mut flipped = honest.clone();
    flipped.pairs[255][0] ^= 1;
    refused(&epoch, me, &flipped);
    let mut flipped = honest.clone();
    *flipped.proof.last_mut().unwrap() ^= 1;
    refused(&epoch, me, &flipped);
    assert_eq!(
        s.register(
            &Epoch {
                slots: 257,
                ..epoch
            },
            me
        )
        .err(),
        Some(Error::Registration(me))
    );
    assert_eq!(
        s.register(&Epoch { slots: 0, ..epoch }, me).err(),
        Some(Error::Registration(me))
    );
}
