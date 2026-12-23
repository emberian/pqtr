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
    for v in [(orig & 15).wrapping_add(1) % 9, 15] {
        rs[5].bytes[0] = (orig & !15) | v;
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
        for mode in [Mode::Ramp, Mode::RomCompact, Mode::Exact128, Mode::Rom48] {
            let t = (2 * n).div_ceil(3).max(16 / mode.width());
            let c = s.committee(42, &bytes, t, mode).unwrap();
            let ct = c.encrypt(&id, b"transaction").unwrap();
            assert_eq!(ct.len(), c.header_len() + 16 + 11);
            if k == 5 && n == 128 && mode == Mode::RomCompact {
                // 2,240 B (14-bit c1) + 128 * 10 B (8 B hint + 2 B share) + 16 B tag = 3,536 B overhead!
                assert_eq!(ct.len() - 11, 3_536);
                assert_eq!(c.tape_len(), 32);
            }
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
/// for a key whose coefficients have variance `key`: 8/3 for an honest
/// 3-ternary-mask key, 16 for the worst the proof admits (x_1 = x_2 = x_3 = c0 * y
/// with entries +-1, on a block whose challenge is c0, giving ||z||_inf = 4).
fn margin(s: &Setup, key: f64) -> f64 {
    let (q, k, d) = (s.ring.q as f64, s.k as f64, D as f64);
    let sender = 15.9 / std::f64::consts::TAU.sqrt();
    let flood = sender * (s.n as f64 * 2.0 * k).sqrt() * 4.0 * d;
    let rounding = q / (1u64 << s.du) as f64 / 12f64.sqrt() * (k * d * key).sqrt();
    let cross = (2.0 * k * d * key).sqrt() * sender;
    (q / 8.0) / (flood * flood + rounding * rounding + cross * cross).sqrt()
}

/// 13.1 standard deviations is the design's 2^-128 two-sided tail; 14.5 is
/// < 2^-157 (< 2^-150). The specified set meets 14.5+ for the worst admitted
/// key on both sides of every change of modulus. The rank 4 comparison misses
/// it at the largest committee of each modulus.
#[test]
fn the_worst_admitted_key_meets_the_failure_target() {
    for n in [16, 128, 129, 256, 257, 512, 513, 1024, 1025, 2048] {
        let s = Setup::new([0; 32], n).unwrap();
        assert!(margin(&s, 16.0) >= 14.5, "{n}: {}", margin(&s, 16.0));
        assert!(margin(&s, 8.0 / 3.0) >= 17.2);
    }
    for n in [128, 512, 2048] {
        let four = Setup::comparison_rank_4([0; 32], n).unwrap();
        assert!(
            margin(&four, 16.0) < 11.5 && margin(&four, 8.0 / 3.0) >= 13.1,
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
    let (pairs, _, witness) = s.build(me, samples.clone());
    // The same algorithm on the honest samples is admitted.
    let honest = s.register_with(&epoch, me, pairs.clone(), &witness);
    assert!(s.admit(&epoch, me, &honest).is_ok());

    // Non-ternary summands across x_1, committed x'_2, derived x'_3, y, and derived y'.
    for (slot, which, value) in [
        (200, 0, 2),
        (120, 4, 2),
        (255, 5, 2),
        (255, 5, -40),
        (50, 6, 2),
        (255, 7, 2),
        (255, 7, -40),
    ] {
        let mut bad = samples.clone();
        bad[slot][which][1][77] = value;
        let (pairs, _, witness) = s.build(me, bad);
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

/// The sibling-block attack at n = 128, f = 42, t = 86 (ramp: t − 16 = 70
/// shares say nothing). A proposer prepares Q block hashes and takes the
/// pair whose challenge vectors agree at the most members, shows one to the
/// victim and makes the other win. It corrupts 42 members outside the
/// agreement, after seeing the vectors; every honest member releases its
/// key for the winner. The keys the adversary holds for the victim's block
/// are the corrupt members' and the honest ones whose challenges agree:
/// at most 42 + 28 = 70.
#[test]
fn sibling_blocks_from_a_pair_search_stay_closed() {
    const Q: u32 = 1024;
    let (n, f, t) = (128, 42, 86);
    let code = ChallengeCode::for_committee(n).unwrap();
    let block = |q: u32| -> Hash { read(&mut xof(&[b"candidate block", &q.to_le_bytes()])) };
    let vectors: Vec<Vec<(usize, i32)>> = (0..Q)
        .map(|q| (0..n).map(|i| code.challenge(&block(q), i)).collect())
        .collect();
    let mut best = (0, 1, 0);
    for a in 0..Q as usize {
        for b in a + 1..Q as usize {
            let agree = (0..n).filter(|&i| vectors[a][i] == vectors[b][i]).count();
            if agree > best.2 {
                best = (a, b, agree);
            }
        }
    }
    println!(
        "best challenge agreement among {Q} block hashes: {} of {n}",
        best.2
    );
    assert!(best.2 <= code.max_agreement());
    let (victim, winner) = (block(best.0 as u32), block(best.1 as u32));
    let s = quick([4; 32], n, RANK);
    let (pairs, secrets) = roster(&s);
    let c = s.committee(42, &pairs, t, Mode::Ramp).unwrap();
    let ct = c.encrypt(&victim, b"victim").unwrap();
    let held = held_for_victim(&c, &code, &victim, &winner, secrets, f);
    assert!(held.len() <= f + code.max_agreement());
    assert!(held.len() <= t - 16);
    assert_eq!(c.combine(&victim, &held).err(), Some(Error::TooFew));
    assert!(c.encrypt(&winner, b"w").is_ok());
    let _ = ct;
}

/// What an adversary holds for `victim` after corrupting `f` members at
/// which the two blocks' challenges differ, when every other member
/// releases for `winner`: the corrupt members' keys for the victim's block
/// and every honest release that is also valid for it.
fn held_for_victim(
    c: &Committee,
    code: &ChallengeCode,
    victim: &Hash,
    winner: &Hash,
    secrets: Vec<Secret>,
    f: usize,
) -> Vec<Release> {
    let n = secrets.len();
    let differ: Vec<usize> = (0..n)
        .filter(|&i| code.challenge(victim, i) != code.challenge(winner, i))
        .take(f)
        .collect();
    assert_eq!(differ.len(), f);
    let mut held = Vec::new();
    for (i, sk) in secrets.into_iter().enumerate() {
        let r = if differ.contains(&i) {
            sk.release(victim)
        } else {
            sk.release(winner)
        };
        if c.check(victim, &r).is_ok() {
            held.push(r);
        }
    }
    held
}

/// The boundary, with the strongest adversary: one that picks both block
/// hashes, so that their challenges agree at exactly 28 members of its
/// choice. With t = f + 28 the victim's ciphertext opens from what it
/// holds; with t = f + 29 it does not. Exact mode, so that t is the
/// threshold of the sharing.
#[test]
fn sibling_blocks_open_exactly_below_f_plus_k() {
    let (n, f) = (128, 42);
    let code = ChallengeCode::for_committee(n).unwrap();
    let at: Vec<u16> = (0..28u16).map(|j| 4 * j + 1).collect();
    let victim = [0x31u8; 32];
    let winner = code.twin(&victim, &at);
    let s = quick([5; 32], n, RANK);
    for (t, opens) in [(f + 28, true), (f + 29, false)] {
        let (pairs, secrets) = roster(&s);
        let c = s.committee(42, &pairs, t, Mode::Exact128).unwrap();
        let ct = c.encrypt(&victim, b"victim").unwrap();
        let held = held_for_victim(&c, &code, &victim, &winner, secrets, f);
        assert_eq!(held.len(), f + 28);
        match c.combine(&victim, &held) {
            Ok(key) => {
                assert!(opens, "t = {t}");
                assert_eq!(key.decrypt(&ct).unwrap(), b"victim");
            }
            Err(e) => {
                assert!(!opens, "t = {t}");
                assert_eq!(e, Error::TooFew);
            }
        }
    }
}

/// Ciphertexts of one block for the void tests: honest ones, and the kinds
/// of malformed one a spoiler can send.
fn block_ciphertexts(c: &Committee, id: &Hash, spoiled: &[bool]) -> Vec<Vec<u8>> {
    spoiled
        .iter()
        .enumerate()
        .map(|(j, &bad)| {
            let ct = c.encrypt(id, format!("tx {j}").as_bytes()).unwrap();
            if !bad {
                return ct;
            }
            match j % 4 {
                // Bytes of the right length.
                0 => read::<64>(&mut xof(&[b"junk", &[j as u8]])).repeat(ct.len() / 64 + 1)
                    [..ct.len()]
                    .to_vec(),
                // A consistent header with a body that does not open.
                1 => {
                    let mut ct = ct;
                    *ct.last_mut().unwrap() ^= 1;
                    ct
                }
                // A ciphertext for another block.
                2 => c.encrypt(&[0xee; 32], b"elsewhere").unwrap(),
                // Too short to hold a header.
                _ => ct[..ct.len() / 2].to_vec(),
            }
        })
        .collect()
}

fn listed(cts: &[Vec<u8>]) -> Vec<(u32, &[u8])> {
    (0u32..).zip(cts.iter().map(Vec::as_slice)).collect()
}

#[test]
fn opened_tickets_carry_tapes_and_no_key_set() {
    let s = quick([6; 32], 24, RANK);
    let (pairs, secrets) = roster(&s);
    let id = [8; 32];
    let c = s.committee(42, &pairs, 20, Mode::Ramp).unwrap();
    let releases: Vec<_> = secrets.into_iter().map(|sk| sk.release(&id)).collect();
    let cts = block_ciphertexts(&c, &id, &[false; 3]);
    let part = c.key_part(&id, &listed(&cts), &releases).unwrap();
    assert_eq!(part.keys, None);
    assert!(
        part.entries
            .iter()
            .all(|e| matches!(e, Entry::Opened { tape, .. } if tape.len() == c.tape_len()))
    );
    let txs = c.check_key_part(&id, &listed(&cts), &part).unwrap();
    assert_eq!(txs[2], (2, Some(b"tx 2".to_vec())));
    assert_eq!(part.encode().len(), 4 + 3 * (4 + 1 + 2 * 20) + 2);
    // A key set where nothing is void is refused: its bytes would be no
    // one's.
    let mut padded = part.clone();
    padded.keys = Some(releases[..20].to_vec());
    assert_eq!(
        c.check_key_part(&id, &listed(&cts), &padded),
        Err(Invalid::KeysWithoutVoid)
    );
    // A tape that does not rebuild its ciphertext: another body key, or
    // the same body key and another mask word, so that only the rebuilt
    // header tells.
    for at in [0, 35] {
        let mut bent = part.clone();
        if let Entry::Opened { tape, .. } = &mut bent.entries[1] {
            tape[at] ^= 1;
        }
        assert_eq!(
            c.check_key_part(&id, &listed(&cts), &bent),
            Err(Invalid::Opened(1))
        );
    }
    // Entries for other tickets, or out of order.
    let mut swapped = part.clone();
    swapped.entries.swap(0, 1);
    assert_eq!(
        c.check_key_part(&id, &listed(&cts), &swapped),
        Err(Invalid::Tickets)
    );
    assert_eq!(
        c.check_key_part(&id, &listed(&cts[..2]), &part),
        Err(Invalid::Tickets)
    );
}

#[test]
fn a_void_is_confirmed_by_one_key_set() {
    let s = quick([7; 32], 24, RANK);
    let (pairs, secrets) = roster(&s);
    let id = [9; 32];
    let c = s.committee(42, &pairs, 16, Mode::Ramp).unwrap();
    let releases: Vec<_> = secrets.into_iter().map(|sk| sk.release(&id)).collect();
    let spoiled = [false, true, false, true, true, true];
    let cts = block_ciphertexts(&c, &id, &spoiled);
    let part = c.key_part(&id, &listed(&cts), &releases).unwrap();
    for (e, &bad) in part.entries.iter().zip(&spoiled) {
        assert_eq!(matches!(e, Entry::Void { .. }), bad);
    }
    assert_eq!(part.keys.as_ref().unwrap().len(), 16);
    assert_eq!(part.key_set_len(), 16 * release_len(&c));
    let txs = c.check_key_part(&id, &listed(&cts), &part).unwrap();
    assert_eq!(txs.iter().filter(|(_, tx)| tx.is_none()).count(), 4);
    // The verdicts do not depend on the key set: another builder with the
    // other members' releases makes the same entries.
    let other = c.key_part(&id, &listed(&cts), &releases[8..]).unwrap();
    assert_eq!(other.entries, part.entries);
    assert_ne!(other.keys, part.keys);
    // A good ciphertext passed off as void.
    let mut framed = part.clone();
    framed.entries[0] = Entry::Void { ticket: 0 };
    assert_eq!(
        c.check_key_part(&id, &listed(&cts), &framed),
        Err(Invalid::NotVoid(0))
    );
    // No key set, too few keys, or a key that is not valid for the block.
    let mut bare = part.clone();
    bare.keys = None;
    assert_eq!(
        c.check_key_part(&id, &listed(&cts), &bare),
        Err(Invalid::VoidWithoutKeys)
    );
    let mut short = part.clone();
    short.keys.as_mut().unwrap().pop();
    assert_eq!(
        c.check_key_part(&id, &listed(&cts), &short),
        Err(Invalid::KeyCount)
    );
    // More than t keys is refused too: the bytes of a key set are bounded.
    let mut long = part.clone();
    let extra = releases
        .iter()
        .find(|r| {
            part.keys
                .as_ref()
                .unwrap()
                .iter()
                .all(|k| k.member != r.member)
        })
        .unwrap();
    long.keys.as_mut().unwrap().push(extra.clone());
    assert_eq!(
        c.check_key_part(&id, &listed(&cts), &long),
        Err(Invalid::KeyCount)
    );
    let mut wrong = part.clone();
    wrong.keys.as_mut().unwrap()[3].bytes[0] ^= 1;
    assert!(matches!(
        c.check_key_part(&id, &listed(&cts), &wrong),
        Err(Invalid::Keys(Error::InvalidRelease(_)))
    ));
    let mut twice = part.clone();
    let first = twice.keys.as_ref().unwrap()[0].clone();
    twice.keys.as_mut().unwrap()[1] = first;
    assert!(matches!(
        c.check_key_part(&id, &listed(&cts), &twice),
        Err(Invalid::Keys(Error::Duplicate(_)))
    ));
}

/// A spoiler that buys every ticket of every slot and fills each with a
/// malformed ciphertext forces one key set per slot, the same bytes as a
/// spoiler of one ticket, and pays for all of it; an honest ticket in a
/// slot with spoilers pays nothing.
#[test]
fn a_spoiler_in_every_slot_pays_for_its_key_set() {
    const SLOTS: usize = 4;
    const TICKETS: usize = 8;
    const GAS_PER_BYTE: u64 = 40;
    let s = quick([8; 32], 24, RANK);
    let epoch = Epoch {
        number: 3,
        first_slot: 42,
        slots: SLOTS,
    };
    let (posted, mut secrets): (Vec<_>, Vec<_>) = (0..24)
        .map(|i| {
            let (p, sk) = s.register(&epoch, i).unwrap();
            (s.admit(&epoch, i, &p).unwrap(), sk)
        })
        .unzip();
    let mut key_set_bytes = Vec::new();
    for slot in 0..SLOTS {
        let id = read::<32>(&mut xof(&[b"block", &[slot as u8]]));
        let c = s
            .committee(42 + slot as u64, &posted, 16, Mode::Ramp)
            .unwrap();
        let releases: Vec<_> = secrets
            .iter_mut()
            .map(|sks| sks.remove(0).release(&id))
            .collect();
        let reserved = c.key_set_reservation(GAS_PER_BYTE);
        // Every ticket spoiled; then one; then three among honest ones.
        for spoiled in [
            [true; TICKETS],
            [false, false, false, true, false, false, false, false],
            [true, false, true, false, false, false, true, false],
        ] {
            let cts = block_ciphertexts(&c, &id, &spoiled);
            let part = c.key_part(&id, &listed(&cts), &releases).unwrap();
            c.check_key_part(&id, &listed(&cts), &part).unwrap();
            key_set_bytes.push(part.key_set_len());
            let cost = (2 + part.key_set_len()) as u64 * GAS_PER_BYTE;
            assert_eq!(cost, reserved);
            let settled = settle(&part, reserved, cost);
            let charged: u64 = settled.values().map(|s| s.charged).sum();
            assert_eq!(
                charged, cost,
                "the spoilers together pay the key set, and no more"
            );
            for (j, &bad) in spoiled.iter().enumerate() {
                let st = settled[&(j as u32)];
                assert_eq!(st.charged + st.refunded, reserved);
                if !bad {
                    assert_eq!(st.charged, 0, "an honest ticket pays nothing");
                } else {
                    let v = spoiled.iter().filter(|&&b| b).count() as u64;
                    assert!(st.charged == cost / v || st.charged == cost / v + 1);
                }
            }
        }
    }
    // One key set per slot, of one size, however many tickets were spoiled.
    assert!(
        key_set_bytes
            .iter()
            .all(|&b| b == 16 * release_len(&s.committee(42, &posted, 16, Mode::Ramp).unwrap()))
    );
    // A slot with nothing spoiled settles to full refunds.
    let none = KeyPart {
        entries: vec![Entry::Opened {
            ticket: 0,
            tape: vec![],
        }],
        keys: None,
    };
    assert_eq!(
        settle(&none, 100, 0)[&0],
        Settled {
            charged: 0,
            refunded: 100
        }
    );
}

/// The worst case per slot, measured: the key part of a block whose every
/// ticket is spoiled, against one whose every ticket opens, at N = 128,
/// 512 and 2048 with t = ⌈2N/3⌉, 64 tickets, and the gas of the key set at
/// 40 gas per byte (EIP-7623's floor price for calldata, an assumption of
/// this table). Run: cargo test --release void_bytes_per_slot -- --ignored --nocapture
#[test]
#[ignore = "measurement"]
fn void_bytes_per_slot() {
    const TICKETS: usize = 64;
    println!(
        "| N | t | tape | release | key set | key part, all open | key part, all void | key-set gas at 40/byte | of a 60 M block |"
    );
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for n in [128usize, 512, 2048] {
        let t = (2 * n).div_ceil(3);
        let s = quick([9; 32], n, RANK);
        let (pairs, secrets) = roster(&s);
        let id = [10; 32];
        let c = s.committee(42, &pairs, t, Mode::Ramp).unwrap();
        let releases: Vec<_> = secrets.into_iter().map(|sk| sk.release(&id)).collect();
        let good = block_ciphertexts(&c, &id, &[false; TICKETS]);
        let bad = block_ciphertexts(&c, &id, &[true; TICKETS]);
        let open = c.key_part(&id, &listed(&good), &releases).unwrap();
        let void = c.key_part(&id, &listed(&bad), &releases).unwrap();
        c.check_key_part(&id, &listed(&bad), &void).unwrap();
        let gas = c.key_set_reservation(40);
        println!(
            "| {n} | {t} | {} | {} | {} | {} | {} | {gas} | {:.1} % |",
            c.tape_len(),
            release_len(&c),
            void.key_set_len(),
            open.encode().len(),
            void.encode().len(),
            gas as f64 / 60e6 * 100.0
        );
    }
}

/// Explicit 64-ticket griefing test at N = 128, t = 86: an attacker buys 63 of
/// 64 tickets in a slot and stuffs all 63 with malformed ciphertexts while one
/// honest user submits one valid encrypted transaction.
#[test]
fn buy_every_ticket_and_spoil_all_ciphertexts() {
    const N: usize = 128;
    const T: usize = 86;
    const TICKETS: usize = 64;
    const HONEST_TICKET: usize = 32;
    const GAS_PER_BYTE: u64 = 40;

    let s = quick([0x42; 32], N, RANK);
    let (pairs, secrets) = roster(&s);
    let id = [0x99; 32];
    let releases: Vec<_> = secrets.into_iter().map(|sk| sk.release(&id)).collect();

    for mode in [Mode::Ramp, Mode::Rom48, Mode::RomCompact] {
        let c = s.committee(42, &pairs, T, mode).unwrap();
        let mut spoiled = [true; TICKETS];
        spoiled[HONEST_TICKET] = false;
        let mut cts = block_ciphertexts(&c, &id, &spoiled);
        cts[HONEST_TICKET] = c.encrypt(&id, b"honest swap tx").unwrap();

        let part = c.key_part(&id, &listed(&cts), &releases).unwrap();

        // 1. Exactly ONE slot key-set (86 keys * 642 B = 55,212 B), NOT 63 key-sets!
        assert_eq!(part.keys.as_ref().unwrap().len(), T);
        assert_eq!(part.key_set_len(), T * release_len(&c));
        assert_eq!(part.key_set_len(), 86 * 642);

        // Honest entry carries compact tape (172 B in Ramp, 32 B seed in Rom48 / RomCompact).
        match &part.entries[HONEST_TICKET] {
            Entry::Opened { ticket, tape } => {
                assert_eq!(*ticket, HONEST_TICKET as u32);
                assert_eq!(
                    tape.len(),
                    if matches!(mode, Mode::Rom48 | Mode::RomCompact) {
                        32
                    } else {
                        2 * T
                    }
                );
            }
            Entry::Void { .. } => panic!("honest tx must not be voided"),
        }

        // 2. Honest tx executes; all 63 spoiled tickets resolve to None.
        let opened = c.check_key_part(&id, &listed(&cts), &part).unwrap();
        assert_eq!(
            opened[HONEST_TICKET],
            (HONEST_TICKET as u32, Some(b"honest swap tx".to_vec()))
        );
        assert_eq!(opened.iter().filter(|(_, tx)| tx.is_none()).count(), 63);

        // 3. A malicious builder attempting to falsely Void the honest tx is rejected!
        let mut framed = part.clone();
        framed.entries[HONEST_TICKET] = Entry::Void {
            ticket: HONEST_TICKET as u32,
        };
        assert_eq!(
            c.check_key_part(&id, &listed(&cts), &framed),
            Err(Invalid::NotVoid(HONEST_TICKET as u32))
        );

        // 4. Honest user pays 0 dispute gas and gets 100% refund; attacker pays 100% of key-set gas!
        let reserved = c.key_set_reservation(GAS_PER_BYTE);
        let cost = (2 + part.key_set_len()) as u64 * GAS_PER_BYTE;
        assert_eq!(cost, reserved);
        let settled = settle(&part, reserved, cost);

        let honest_bill = settled[&(HONEST_TICKET as u32)];
        assert_eq!(honest_bill.charged, 0);
        assert_eq!(honest_bill.refunded, reserved);

        let attacker_charged: u64 = (0..TICKETS as u32)
            .filter(|&tk| tk != HONEST_TICKET as u32)
            .map(|tk| settled[&tk].charged)
            .sum();
        assert_eq!(attacker_charged, cost);
    }
}

/// Row (ii) directory-free validator verification and non-empty batch indexing:
/// validators hold only 32-byte per-validator epoch roots (0 directory bytes),
/// empty slots consume 0 pairs and carry 0 bytes, releasing validators supply
/// (z_i, z'_i) so u_i = A^T z_i + z'_i is recomputed without the directory,
/// and Merkle column openings are required only for the <= N - t silent members.
#[test]
fn row_ii_directory_free_validator_and_nonempty_batch_indexing() {
    let n = 24;
    let t = 16;
    let epoch = Epoch {
        number: 5,
        first_slot: 100,
        slots: 4,
    };
    let s = quick([0x55; 32], n, RANK);
    let (admitted, mut secrets): (Vec<_>, Vec<_>) = (0..n)
        .map(|i| {
            let (posted, sks) = s.register(&epoch, i).unwrap();
            (s.admit(&epoch, i, &posted).unwrap(), sks)
        })
        .unzip();
    let trees: Vec<_> = admitted.iter().map(|a| EpochTree::new(&s, a)).collect();
    let roots: Vec<Hash> = trees.iter().map(EpochTree::root).collect();

    let mut tracker = BatchTracker::new(roots, epoch.slots).unwrap();
    assert_eq!(tracker.state_bytes(), 32 * n);
    assert_eq!(tracker.consumed_batches(), 0);

    // Slot 100: empty (0 encrypted transactions) -> 0 bytes, 0 consumed pairs!
    let spec_100 = SlotSpec {
        slot: 100,
        t,
        mode: Mode::Ramp,
        id: [0xa0; 32],
    };
    let w_empty = build_directory_free_witness(
        &s,
        &trees,
        &admitted,
        tracker.consumed_batches(),
        &spec_100,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(w_empty, DirectoryFreeWitness::Empty);
    assert_eq!(w_empty.directory_witness_bytes(), 0);
    assert_eq!(
        tracker.verify_slot(&s, &spec_100, &[], &w_empty).unwrap(),
        vec![]
    );
    assert_eq!(tracker.consumed_batches(), 0);

    // Slot 101: active (consumes batch 0, even though slot is 101!). Only t = 16
    // validators release (z_i, z'_i); the N - t = 8 silent validators need Merkle
    // column openings.
    let id_101 = [0xa1; 32];
    let spec_101 = SlotSpec {
        slot: 101,
        t,
        mode: Mode::Ramp,
        id: id_101,
    };
    let c_b0 = s
        .committee_for_batch(101, 0, &admitted, t, Mode::Ramp)
        .unwrap();
    let tx_a = c_b0.encrypt(&id_101, b"batch0 tx0").unwrap();
    let tx_b = c_b0.encrypt(&id_101, b"batch0 tx1").unwrap();
    let cts_101 = vec![(0, tx_a.as_slice()), (1, tx_b.as_slice())];
    // Only the first t validators release; the last n - t are silent!
    let full_rels_b0: Vec<FullRelease> = secrets[..t]
        .iter_mut()
        .map(|sks| sks.remove(0).release_with_error(&id_101))
        .collect();
    // Unused batch-0 secrets of silent validators are dropped locally by them.
    for sks in &mut secrets[t..] {
        let _ = sks.remove(0);
    }
    let w_101 =
        build_directory_free_witness(&s, &trees, &admitted, 0, &spec_101, &cts_101, &full_rels_b0)
            .unwrap();
    if let DirectoryFreeWitness::Active {
        releases, silent, ..
    } = &w_101
    {
        assert_eq!(releases.len(), t);
        assert_eq!(silent.len(), n - t);
    } else {
        panic!("expected active witness");
    }

    // Tampering with a releaser's z'_i or a silent member's column fails against the 32B root!
    let mut bad_rel = w_101.clone();
    if let DirectoryFreeWitness::Active { releases, .. } = &mut bad_rel {
        let b0 = releases[0].release.z_err_bytes[0];
        releases[0].release.z_err_bytes[0] = (b0 & !15) | (((b0 & 15) + 1) % 9);
    }
    assert_eq!(
        tracker.verify_slot(&s, &spec_101, &cts_101, &bad_rel),
        Err(DirFreeError::BadMerkleProof(0))
    );

    let mut bad_silent = w_101.clone();
    if let DirectoryFreeWitness::Active { silent, .. } = &mut bad_silent {
        silent[0].u_bytes[0] ^= 1;
    }
    assert!(matches!(
        tracker.verify_slot(&s, &spec_101, &cts_101, &bad_silent),
        Err(DirFreeError::BadMerkleProof(_) | DirFreeError::InvalidSilentColumn(_))
    ));

    let opened_101 = tracker
        .verify_slot(&s, &spec_101, &cts_101, &w_101)
        .unwrap();
    assert_eq!(
        opened_101,
        vec![
            (0, Some(b"batch0 tx0".to_vec())),
            (1, Some(b"batch0 tx1".to_vec())),
        ]
    );
    assert_eq!(tracker.consumed_batches(), 1);

    // Slots 102 and 103: empty -> still consumed_batches() == 1!
    for empty_slot in [102, 103] {
        let espec = SlotSpec {
            slot: empty_slot,
            t,
            mode: Mode::Ramp,
            id: [empty_slot as u8; 32],
        };
        assert_eq!(
            tracker
                .verify_slot(&s, &espec, &[], &DirectoryFreeWitness::Empty)
                .unwrap(),
            vec![]
        );
    }
    assert_eq!(tracker.consumed_batches(), 1);

    // Slot 104: active with 1 valid tx and 1 spoiled tx (consumes batch 1), in Rom48 mode!
    let id_104 = [0xa4; 32];
    let spec_104 = SlotSpec {
        slot: 104,
        t,
        mode: Mode::Rom48,
        id: id_104,
    };
    let c_b1 = s
        .committee_for_batch(104, 1, &admitted, t, Mode::Rom48)
        .unwrap();
    let good_tx = c_b1.encrypt(&id_104, b"rom48 valid").unwrap();
    let mut bad_tx = c_b1.encrypt(&id_104, b"spoiled").unwrap();
    *bad_tx.last_mut().unwrap() ^= 1;
    let cts_104 = vec![(0, good_tx.as_slice()), (1, bad_tx.as_slice())];
    let full_rels_b1: Vec<FullRelease> = secrets
        .iter_mut()
        .skip(n - t)
        .map(|sks| sks.remove(0).release_with_error(&id_104))
        .collect();
    // Unused batch-1 secrets of silent validators are dropped locally by them.
    for sks in &mut secrets[..n - t] {
        let _ = sks.remove(0);
    }
    let w_104 =
        build_directory_free_witness(&s, &trees, &admitted, 1, &spec_104, &cts_104, &full_rels_b1)
            .unwrap();
    let opened_104 = tracker
        .verify_slot(&s, &spec_104, &cts_104, &w_104)
        .unwrap();
    assert_eq!(
        opened_104,
        vec![(0, Some(b"rom48 valid".to_vec())), (1, None)]
    );
    assert_eq!(tracker.consumed_batches(), 2);

    // Slot 105: active in Mode::RomCompact (consumes batch 2, 32B compact seed tape)!
    let id_105 = [0xa5; 32];
    let spec_105 = SlotSpec {
        slot: 105,
        t,
        mode: Mode::RomCompact,
        id: id_105,
    };
    let c_b2 = s
        .committee_for_batch(105, 2, &admitted, t, Mode::RomCompact)
        .unwrap();
    let compact_good = c_b2.encrypt(&id_105, b"rom-compact valid").unwrap();
    let mut compact_bad = c_b2.encrypt(&id_105, b"rom-compact bad").unwrap();
    compact_bad[c_b2.header_len() - 1] ^= 0x80;
    let cts_105 = vec![(0, compact_good.as_slice()), (1, compact_bad.as_slice())];
    let full_rels_b2: Vec<FullRelease> = secrets
        .iter_mut()
        .take(t)
        .map(|sks| sks.remove(0).release_with_error(&id_105))
        .collect();
    let w_105 =
        build_directory_free_witness(&s, &trees, &admitted, 2, &spec_105, &cts_105, &full_rels_b2)
            .unwrap();
    let opened_105 = tracker
        .verify_slot(&s, &spec_105, &cts_105, &w_105)
        .unwrap();
    assert_eq!(
        opened_105,
        vec![(0, Some(b"rom-compact valid".to_vec())), (1, None)]
    );
    assert_eq!(tracker.consumed_batches(), 3);
}

#[test]
fn rom_compact_wire_sizes_and_adaptive_twin_opening_budget() {
    // 1. Exact ciphertext overhead across all three specified committee tiers (K = 5):
    //    2,240 B (14-bit c1) + 10 * N B wraps + 16 B tag = 3,536 / 7,376 / 22,736 B.
    for (n, t, want_overhead) in [(128, 86, 3_536), (512, 342, 7_376), (2048, 1366, 22_736)] {
        let s = Setup::new([0x31; 32], n).unwrap();
        assert_eq!(
            cipher::header_len_for(&s, Mode::RomCompact) + 16,
            want_overhead
        );
        assert_eq!(cipher::tape_len_for(t, Mode::RomCompact), 32);
    }

    // 2. Adaptive post-ciphertext worst-case RS twin block at N = 128, t = 86, f = 42:
    //    attacker corrupts 42 members and adaptively crafts `twin_id` agreeing on 28 honest
    //    members (total 42 + 28 = 70 <= t - 16 = 70 shares for `id`). Sibling releases +
    //    corrupt keys yield at most 70 < 86 valid releases for `id`, keeping `ct` sealed,
    //    whereas 86 valid releases for `id` open `ct` and verify deterministically via `reopen`.
    let (n, t, f) = (128, 86, 42);
    let s = quick([0x77; 32], n, RANK);
    let (pairs, secrets) = roster(&s);
    let c = s.committee(42, &pairs, t, Mode::RomCompact).unwrap();
    let id = [0x5a; 32];
    let ct = c.encrypt(&id, b"adaptive compact payload").unwrap();
    assert_eq!(ct.len() - b"adaptive compact payload".len(), 3_536);

    // Choose 28 honest members outside corrupt set 0..42 for maximal RS challenge agreement.
    let agree_honest: Vec<u16> = (0..28u16).map(|j| (f as u16) + j).collect();
    let twin_id = s.code.twin(&id, &agree_honest);

    let mut usable_for_target = Vec::new();
    let mut target_releases = Vec::new();
    for (i, sk) in secrets.into_iter().enumerate() {
        if i < f {
            let rel = sk.release(&id);
            usable_for_target.push(rel.clone());
            target_releases.push(rel);
        } else {
            // Honest member releases for `twin_id` in the twin scenario:
            let twin_rel = sk.release(&twin_id);
            if c.check(&id, &twin_rel).is_ok() {
                usable_for_target.push(twin_rel);
            }
        }
    }
    assert_eq!(usable_for_target.len(), f + 28);
    assert!(usable_for_target.len() <= t - 16);
    assert_eq!(
        c.combine(&id, &usable_for_target).err(),
        Some(Error::TooFew)
    );

    // Fresh honest slot where honest quorum releases for `id`: opens cleanly with 32 B tape.
    let (pairs2, secrets2) = roster(&s);
    let c2 = s.committee(42, &pairs2, t, Mode::RomCompact).unwrap();
    let ct2 = c2.encrypt(&id, b"adaptive compact payload").unwrap();
    let rels2: Vec<_> = secrets2
        .into_iter()
        .take(t)
        .map(|sk| sk.release(&id))
        .collect();
    let combined = c2.combine(&id, &rels2).unwrap();
    let (tape, pt) = combined.open(&ct2).unwrap();
    assert_eq!(tape.len(), 32);
    assert_eq!(pt, b"adaptive compact payload");
    assert_eq!(
        c2.reopen(&id, &ct2, &tape).unwrap(),
        b"adaptive compact payload"
    );
    let _ = target_releases;
}

#[test]
#[ignore = "requires python3"]
fn python_rom_compact_crosscheck() {
    // Pure-Python stdlib cross-check of Z_{8q} (B=2, C=1) seal / Z_{16q} open reconciliation
    // and RomCompact SHAKE256 wrap/key masks against Rust across all three primes.
    let py = r#"
import hashlib, struct, sys
PRIMES = [33550337, 67104769, 134176769]
domain = bytes([0x11]) * 32
ident = bytes([0x22]) * 32
tape = bytes(range(32))
out = bytearray()
for q in PRIMES:
    dot = [((h * 1999993 + 1234567) % q) - q // 2 for h in range(64)]
    flood = [((h * 7919) % 40001) - 20000 for h in range(64)]
    dither = bytes(((h * 73 + 19) & 0xff) for h in range(24))
    buf = int.from_bytes(dither, "little")
    betas = [(buf >> (3 * h)) & 7 for h in range(64)]
    hint = bytearray(8)
    r_seed = bytearray(16)
    for h in range(64):
        x = (dot[h] + flood[h]) % q
        idx = (8 * x + betas[h]) // q
        h1 = idx & 1
        s2 = (idx >> 1) & 3
        hint[h // 8] |= h1 << (h % 8)
        r_seed[h // 4] |= s2 << (2 * (h % 4))
        # Receiver side with noisy perturbation within (q - 7) // 16:
        emax = (q - 7) // 16
        err = emax if (h & 1) == 0 else -emax
        y = (x + err) % q
        w = (16 * y + 8 - 2 * h1 * q + q) % (16 * q)
        assert ((w // (4 * q)) & 3) == s2
    mask = hashlib.shake_256(
        b"srpw/1/rom-compact/wrap" + domain + ident + struct.pack("<I", 7) + bytes(r_seed)
    ).digest(2)
    out.extend(hint)
    out.extend(r_seed)
    out.extend(mask)
aead_key = hashlib.shake_256(b"srpw/1/rom-compact/key" + domain + ident + tape).digest(32)
out.extend(aead_key)
sys.stdout.buffer.write(bytes(out))
"#;
    let out = std::process::Command::new("python3")
        .args(["-c", py])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut expected = out.stdout.as_slice();
    let domain = [0x11u8; 32];
    let ident = [0x22u8; 32];
    let tape: [u8; 32] = std::array::from_fn(|i| i as u8);
    for q in [33_550_337i32, 67_104_769, 134_176_769] {
        let q64 = q as i64;
        let dot: [i64; 64] =
            std::array::from_fn(|h| ((h as i64 * 1_999_993 + 1_234_567) % q64) - q64 / 2);
        let flood: [i32; 64] =
            std::array::from_fn(|h| (((h as i64 * 7_919) % 40_001) - 20_000) as i32);
        let dither: [u8; 24] = std::array::from_fn(|h| ((h * 73 + 19) & 0xff) as u8);
        let (hint, r_seed) = adaptive::reconcile_seal_64(&dot, &flood, &dither, q);
        let emax = (q64 - 7) / 16;
        let noisy_dot: [i64; 64] = std::array::from_fn(|h| {
            let err = if h & 1 == 0 { emax } else { -emax };
            dot[h] + flood[h] as i64 + err
        });
        assert_eq!(adaptive::reconcile_open_64(&noisy_dot, &hint, q), r_seed);
        let mask = adaptive::rom_compact_wrap_mask(&domain, &ident, 7, &r_seed).to_le_bytes();
        assert_eq!(expected.split_off(..8).unwrap(), hint);
        assert_eq!(expected.split_off(..16).unwrap(), r_seed);
        assert_eq!(expected.split_off(..2).unwrap(), mask);
    }
    assert_eq!(
        expected,
        adaptive::rom_compact_aead_key(&domain, &ident, &tape)
    );
}
