use crate::field::*;
use crate::params::*;
use crate::ring::*;
use crate::shamir::*;

fn rng(tag: &str) -> Xof {
    Xof::new(&[b"test", tag.as_bytes()])
}

#[test]
fn field_and_roots() {
    assert_eq!((Q - 1) % (1 << 14), 0);
    let psi = root_of_unity(512);
    assert_eq!(pow(psi, 256), Q - 1);
    assert_eq!(mul(inv(12345), 12345), 1);
    assert_eq!(center(Q - 1), -1);
    assert_eq!(from_i64(-1), Q - 1);
}

#[test]
fn ntt_is_negacyclic_multiplication() {
    let mut x = rng("ntt");
    let a: Poly = std::array::from_fn(|_| x.fq());
    let b: Poly = std::array::from_fn(|_| x.fq());
    let mut want = [0u32; N];
    for i in 0..N {
        for j in 0..N {
            let p = mul(a[i], b[j]);
            if i + j < N {
                want[i + j] = add(want[i + j], p);
            } else {
                want[i + j - N] = sub(want[i + j - N], p);
            }
        }
    }
    let (mut ah, mut bh) = (a, b);
    ntt(&mut ah);
    ntt(&mut bh);
    let mut got = poly_mul_hat(&ah, &bh);
    intt(&mut got);
    assert_eq!(got, want);
    let mut back = ah;
    intt(&mut back);
    assert_eq!(back, a);
}

#[test]
fn ntt_transpose_is_the_adjoint() {
    let mut x = rng("adjoint");
    let u: Poly = std::array::from_fn(|_| x.fq());
    let v: Poly = std::array::from_fn(|_| x.fq());
    let mut vh = v;
    ntt(&mut vh);
    let mut ut = u;
    ntt_transpose(&mut ut);
    let dot = |a: &Poly, b: &Poly| (0..N).fold(0, |acc, i| add(acc, mul(a[i], b[i])));
    assert_eq!(dot(&u, &vh), dot(&ut, &v));
}

#[test]
fn domain_evaluation_and_interpolation() {
    let mut x = rng("domain");
    for n in [4usize, 7, 16, 100] {
        let dom = Domain::new(n);
        let d = 2 * ((n - 1) / 3);
        let coeffs = x.fq_vec(d + 1);
        let mut buf = vec![0; dom.size];
        dom.eval_all(&coeffs, &mut buf);
        for j in 0..n {
            assert_eq!(buf[j], poly_eval(&coeffs, dom.points[j]));
        }
        let seats: Vec<Seat> = (0..n as Seat).rev().take(d + 1).collect();
        let lam = dom.lagrange_at_zero(&seats);
        let at0 = seats.iter().zip(&lam).fold(0, |acc, (&s, &l)| add(acc, mul(l, buf[s as usize])));
        assert_eq!(at0, coeffs[0]);
        let fc: Vec<Fp> = (0..d + 1).map(|_| x.fp()).collect();
        let xs: Vec<u32> = seats.iter().map(|&s| dom.points[s as usize]).collect();
        let ys: Vec<Fp> = xs.iter().map(|&p| fp_poly_eval(&fc, p)).collect();
        assert_eq!(fp_interpolate(&xs, &ys), fc);
    }
}

#[test]
fn samplers_have_the_stated_widths() {
    let mut x = rng("widths");
    let m = 20_000;
    let var = |eta: usize, x: &mut Xof| (0..m).map(|_| (x.cbd(eta) as f64).powi(2)).sum::<f64>() / m as f64;
    let v2 = var(ETA, &mut x);
    assert!((v2 - 1.0).abs() < 0.05, "{v2}");
    let vy = var(ETA_Y, &mut x);
    assert!((vy - 1024.0).abs() < 40.0, "{vy}");
    let mean = (0..m).map(|_| x.fq() as f64).sum::<f64>() / m as f64;
    assert!((mean / Q as f64 - 0.5).abs() < 0.01);
}
