use super::*;

fn roster(s: &Setup) -> (Vec<Vec<u8>>, Vec<Secret>) {
    (0..s.n).map(|i| s.register(42, i).unwrap()).unzip()
}

#[test]
fn release_mutations() {
    let s = Setup::new([2; 32], 16, 4).unwrap();
    let (mut bytes, secrets) = roster(&s);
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
    bytes[3][..4].fill(255);
    assert_eq!(
        s.committee(42, &bytes, 16, Mode::Ramp).err(),
        Some(Error::Registration(3))
    );
}

fn round_trip(n: usize) {
    let id = [42; 32];
    for k in [4, 5] {
        let s = Setup::new([9; 32], n, k).unwrap();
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
    let s = Setup::new([1; 32], 32, 4).unwrap();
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
    let setup = Setup::new([2; 32], n, 4).unwrap();
    let (pairs, keys): (Vec<_>, Vec<_>) = (0..n)
        .map(|i| setup.register_seeded(4242, i, [3; 32]))
        .unzip();
    let id = [7; 32];
    let releases: Vec<_> = keys.into_iter().map(|sk| sk.release(&id)).collect();
    for pair in &pairs {
        assert_eq!(expected.split_off(..pair.len()).unwrap(), pair);
    }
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
    assert_eq!(Setup::new([0; 32], 2049, 4).err(), Some(Error::Parameters));
    let setup = Setup::new([0; 32], 16, 4).unwrap();
    let (pairs, _) = roster(&setup);
    for (mode, t) in [(Mode::Ramp, 15), (Mode::Exact128, 1), (Mode::Ramp, 17)] {
        assert_eq!(
            setup.committee(42, &pairs, t, mode).err(),
            Some(Error::Parameters)
        );
    }
}
