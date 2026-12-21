use super::*;
use libcrux_ml_kem::mlkem768 as kem;

fn random32() -> [u8; 32] {
    let mut v = [0; 32];
    getrandom::fill(&mut v).unwrap();
    v
}
fn check(p: Params) -> [usize; 5] {
    let mut key = p.generate(random32());
    let pk = kem::MlKem768PublicKey::from(key.ek);
    assert!(kem::validate_public_key(&pk));
    let (ct, ss) = kem::encapsulate(&pk, random32());
    let k = p.threshold();
    key.shares.reverse();
    key.shares.rotate_left(3);
    let votes: Vec<_> = key
        .shares
        .iter()
        .take(k)
        .map(|v| {
            let b = v.payload();
            assert_eq!(b.len(), p.release_bytes());
            p.parse_share(v.index(), &b).unwrap()
        })
        .collect();
    let dk = p.release(&key.ek, &votes).unwrap();
    let sk = kem::MlKem768PrivateKey::from(*dk);
    assert!(kem::validate_private_key(&sk, &ct));
    assert_eq!(kem::decapsulate(&sk, &ct), ss);
    let mut s = zeros(768);
    let mut e = zeros(768);
    for (v, x) in s
        .iter_mut()
        .zip(dk[..1152].chunks_exact(3).flat_map(ring::unpack))
    {
        *v = F(x)
    }
    for (v, x) in e
        .iter_mut()
        .zip(key.ek[..1152].chunks_exact(3).flat_map(ring::unpack))
    {
        *v = F(0) - F(x)
    }
    Matrix::expand(key.ek[1152..].try_into().unwrap()).add_product(&s, &mut e);
    ring::inverse(&mut s);
    ring::inverse(&mut e);
    let mut bins = [0; 5];
    for &v in s.iter() {
        bins[(v + F(2)).0 as usize] += 1
    }
    for &v in e.iter() {
        bins[(F(2) - v).0 as usize] += 1
    }
    bins
}
#[test]
fn unpacked() {
    check(Params::new(16, 1).unwrap());
}
#[test]
fn packed() {
    for (n, w) in [(16, 3), (100, 12), (23, 5)] {
        check(Params::new(n, w).unwrap());
    }
}

#[test]
fn robust_release() {
    for w in [1, 3] {
        let p = Params::new(16, w).unwrap();
        let Generated { ek, mut shares, .. } = p.generate(random32());
        let k = p.threshold();
        assert_eq!(
            p.release(&ek, &shares[..k - 1]),
            Err(ReleaseError::Insufficient)
        );
        let good = p.release(&ek, &shares[..k]).unwrap();
        let mut invalid = shares[0].payload();
        invalid[0] = 255;
        invalid[1] = 255;
        assert!(p.parse_share(0, &invalid).is_err());
        shares.rotate_left(7);
        let orig = shares[0].index;
        shares[0].index = shares[1].index;
        assert_eq!(p.release(&ek, &shares), Err(ReleaseError::Duplicate));
        shares[0].index = orig;
        let radius = (shares.len() - k) / 2;
        for (i, v) in shares.iter_mut().take(radius).enumerate() {
            v.data[0] = v.data[0] + F(1);
            v.data[i + 1] = v.data[i + 1] - F(3);
        }
        assert_eq!(good, p.release(&ek, &shares).unwrap());
        shares[radius].data[7] = shares[radius].data[7] + F(1);
        assert_eq!(p.release(&ek, &shares), Err(ReleaseError::Uncorrectable));
    }
}
#[test]
fn cbd_histograms() {
    for w in [1, 3] {
        let mut counts = [0usize; 5];
        for _ in 0..128 {
            for (a, b) in counts.iter_mut().zip(check(Params::new(16, w).unwrap())) {
                *a += b;
            }
        }
        let chi: f64 = counts
            .iter()
            .zip([1, 4, 6, 4, 1])
            .map(|(&x, b)| {
                let expected = (128 * 1536 * b / 16) as f64;
                (x as f64 - expected).powi(2) / expected
            })
            .sum();
        println!("width {w}: {counts:?}, chi2={chi:.5}");
        assert!(chi < 50.0);
    }
}

#[test]
fn multiply_reduce() {
    for w in [1, 3] {
        let p = Params::new(16, w).unwrap();
        let mut net = Network::new(p.n);
        let step = Reduction::schedule(p, 2 * p.d, 1, 1, &mut net);
        let code = Code::new(p.n, w, p.d);
        let x = sharing::random(w);
        let y = sharing::random(w);
        let mut product = code.share(&x);
        let other = code.share(&y);
        net.deal(2, 1);
        net.finish_deal();
        for (v, &t) in product.iter_mut().zip(other.iter()) {
            *v = *v * t;
        }
        let reduced = step.apply(&code, &product, &mut net, |v, u| u.copy_from_slice(v));
        let expected: Vec<_> = x.iter().zip(y.iter()).map(|(&a, &b)| a * b).collect();
        assert_eq!(code.reveal(&reduced), expected);
        assert_eq!(net.stats.rounds, 3);
        // A disjoint reconstruction set must agree.
        let k = p.threshold();
        let coeff = interpolate(&parties(p.n)[p.n - k..], &slots(w));
        for (row, &want) in coeff.chunks(k).zip(&expected) {
            assert_eq!(dot(row, &reduced[p.n - k..]), want);
        }
    }
}

#[test]
fn thresholds() {
    assert!(Params::new(3328, 1).is_some());
    for (n, w) in [(3329, 1), (3328, 2), (16, 4), (16, 0), (0, 1)] {
        assert!(Params::new(n, w).is_none())
    }
    for (n, w, k, silent, bytes) in [
        (16, 3, 8, 1, 401),
        (100, 12, 45, 11, 101),
        (2000, 223, 889, 223, 8),
    ] {
        let p = Params::new(n, w).unwrap();
        assert_eq!(
            (p.threshold(), p.silent_bound(), p.release_bytes()),
            (k, silent, bytes)
        );
    }
}
