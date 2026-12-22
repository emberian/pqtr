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
