//! The kernels of `pqtr-arith` against the code they replaced. That code is
//! kept in `old` below, as it was, and nowhere else: each test runs both on
//! random and extreme inputs and asks for equal values.
use crate::dkg::Projection;
use crate::field::{self, Fp, Xof};
use crate::params::*;
use crate::ring::{self, Matrix, Poly, PolyVec};
use crate::shamir::Domain;
use crate::sim::{Silent, run_dkg};
use crate::tests::*;
use crate::validator::Dealing;
use pqtr_core::keccak;

mod old {
    use crate::field::{Fp, Xof, pow, root_of_unity};
    use crate::params::*;
    use crate::ring::{Matrix, Poly, PolyVec, ZERO};

    pub fn add(a: u32, b: u32) -> u32 {
        let s = a + b;
        if s >= Q { s - Q } else { s }
    }

    pub fn sub(a: u32, b: u32) -> u32 {
        if a >= b { a - b } else { a + Q - b }
    }

    pub fn neg(a: u32) -> u32 {
        if a == 0 { 0 } else { Q - a }
    }

    pub fn mul(a: u32, b: u32) -> u32 {
        ((a as u64 * b as u64) % Q as u64) as u32
    }

    pub fn center(a: u32) -> i32 {
        if a > Q / 2 {
            a as i32 - Q as i32
        } else {
            a as i32
        }
    }

    pub fn from_i64(x: i64) -> u32 {
        x.rem_euclid(Q as i64) as u32
    }

    pub fn fp_dot(weights: &[u32], values: &[u32]) -> Fp {
        let m = values.len();
        std::array::from_fn(|a| {
            let row = &weights[a * m..(a + 1) * m];
            let mut acc = 0u64;
            for (chunk_w, chunk_v) in row.chunks(1 << 20).zip(values.chunks(1 << 20)) {
                let mut part = 0u64;
                for (w, v) in chunk_w.iter().zip(chunk_v) {
                    part += *w as u64 * *v as u64;
                }
                acc = (acc + part % Q as u64) % Q as u64;
            }
            acc as u32
        })
    }

    fn zetas() -> [u32; N] {
        let psi = root_of_unity(2 * N as u64);
        std::array::from_fn(|k| pow(psi, (k as u8).reverse_bits() as u64))
    }

    pub fn ntt(a: &mut Poly) {
        let z = zetas();
        let (mut k, mut len) = (1, N / 2);
        while len >= 1 {
            for start in (0..N).step_by(2 * len) {
                let zeta = z[k];
                k += 1;
                for j in start..start + len {
                    let t = mul(zeta, a[j + len]);
                    a[j + len] = sub(a[j], t);
                    a[j] = add(a[j], t);
                }
            }
            len /= 2;
        }
    }

    pub fn intt(a: &mut Poly) {
        let z = zetas();
        let (mut k, mut len) = (N, 1);
        while len < N {
            for start in (0..N).step_by(2 * len) {
                k -= 1;
                let zeta = neg(z[k]);
                for j in start..start + len {
                    let t = a[j];
                    a[j] = add(t, a[j + len]);
                    a[j + len] = mul(zeta, sub(t, a[j + len]));
                }
            }
            len *= 2;
        }
        let ninv = pow(N as u32, Q as u64 - 2);
        for x in a.iter_mut() {
            *x = mul(*x, ninv);
        }
    }

    fn poly_add(a: &Poly, b: &Poly) -> Poly {
        std::array::from_fn(|i| add(a[i], b[i]))
    }

    pub fn poly_mul_hat(a: &Poly, b: &Poly) -> Poly {
        std::array::from_fn(|i| mul(a[i], b[i]))
    }

    pub fn mat_vec(a: &Matrix, s: &PolyVec) -> PolyVec {
        (0..K)
            .map(|r| {
                let mut acc = ZERO;
                for c in 0..K {
                    acc = poly_add(&acc, &poly_mul_hat(&a[r][c], &s[c]));
                }
                acc
            })
            .collect()
    }

    pub fn mat_t_vec(a: &Matrix, r: &PolyVec) -> PolyVec {
        (0..K)
            .map(|c| {
                let mut acc = ZERO;
                for row in 0..K {
                    acc = poly_add(&acc, &poly_mul_hat(&a[row][c], &r[row]));
                }
                acc
            })
            .collect()
    }

    pub fn inner_hat(a: &PolyVec, b: &PolyVec) -> Poly {
        let mut acc = ZERO;
        for i in 0..K {
            acc = poly_add(&acc, &poly_mul_hat(&a[i], &b[i]));
        }
        acc
    }

    /// `Domain::eval_all` for a domain of `m` points.
    pub fn eval_all(m: usize, coeffs: &[u32], buf: &mut [u32]) {
        let omega = root_of_unity(m as u64);
        let mut twiddles = Vec::with_capacity(m / 2);
        let mut w = 1;
        for _ in 0..m / 2 {
            twiddles.push(w);
            w = mul(w, omega);
        }
        buf[..coeffs.len()].copy_from_slice(coeffs);
        buf[coeffs.len()..].fill(0);
        let bits = m.trailing_zeros();
        for i in 0..m {
            let j = i.reverse_bits() >> (usize::BITS - bits);
            if i < j {
                buf.swap(i, j);
            }
        }
        let mut len = 2;
        while len <= m {
            let step = m / len;
            for start in (0..m).step_by(len) {
                for j in 0..len / 2 {
                    let u = buf[start + j];
                    let v = mul(buf[start + j + len / 2], twiddles[j * step]);
                    buf[start + j] = add(u, v);
                    buf[start + j + len / 2] = sub(u, v);
                }
            }
            len <<= 1;
        }
    }

    pub struct Projection {
        pub nonzero: Vec<u64>,
        pub sign: Vec<u64>,
    }

    pub const WORDS: usize = 2 * KN / 64;

    impl Projection {
        pub fn derive(setup: &Setup, seed: &pqtr_core::Hash, slot: usize, pass: usize) -> Self {
            let mut x = Xof::new(&[
                b"pqtr/tske/v1/projection",
                &setup.id,
                seed,
                &(slot as u32).to_le_bytes(),
                &(pass as u32).to_le_bytes(),
            ]);
            let words = |x: &mut Xof| {
                (0..ROWS * WORDS)
                    .map(|_| u64::from_le_bytes(x.bytes()))
                    .collect()
            };
            let nonzero = words(&mut x);
            let sign = words(&mut x);
            Self { nonzero, sign }
        }

        fn row(&self, r: usize, mut f: impl FnMut(usize, bool)) {
            for w in 0..WORDS {
                let mut nz = self.nonzero[r * WORDS + w];
                let sg = self.sign[r * WORDS + w];
                while nz != 0 {
                    let bit = nz.trailing_zeros() as usize;
                    f(64 * w + bit, sg >> bit & 1 == 1);
                    nz &= nz - 1;
                }
            }
        }

        pub fn apply(&self, x: &[u32]) -> [u32; ROWS] {
            let sum = |mut cols: u64, xs: &[u32]| {
                let mut acc = 0u64;
                while cols != 0 {
                    acc += xs[cols.trailing_zeros() as usize] as u64;
                    cols &= cols - 1;
                }
                acc
            };
            std::array::from_fn(|r| {
                let (mut plus, mut minus) = (0u64, 0u64);
                for w in 0..WORDS {
                    let nz = self.nonzero[r * WORDS + w];
                    let sg = self.sign[r * WORDS + w];
                    let xs = &x[64 * w..64 * w + 64];
                    plus += sum(nz & !sg, xs);
                    minus += sum(nz & sg, xs);
                }
                from_i64(plus as i64 - minus as i64)
            })
        }

        pub fn add_transpose(
            &self,
            c: &[u32],
            weights: &mut [u32],
            at: impl Fn(usize, usize) -> usize,
        ) {
            for a in 0..FP {
                for r in 0..ROWS {
                    let cr = c[a * ROWS + r];
                    self.row(r, |col, negative| {
                        let w = &mut weights[at(a, col)];
                        *w = if negative { sub(*w, cr) } else { add(*w, cr) };
                    });
                }
            }
        }
    }

    /// `Dealing::combine` on `coords` rows of `w` coefficients.
    pub fn combine(coef: &[u32], w: usize, coords: usize, weights: &[u32]) -> Vec<Fp> {
        let mut acc = vec![[0u64; FP]; w];
        for a in 0..FP {
            for c in 0..coords {
                let wt = weights[a * coords + c] as u64;
                if wt == 0 {
                    continue;
                }
                for (l, &x) in coef[c * w..(c + 1) * w].iter().enumerate() {
                    acc[l][a] += wt * x as u64 % Q as u64;
                }
            }
        }
        acc.iter()
            .map(|f| std::array::from_fn(|a| (f[a] % Q as u64) as u32))
            .collect()
    }

    /// `Dealing::fingerprints` for the slot whose coordinates start at `base`.
    pub fn fingerprint(coef: &[u32], w: usize, base: usize, rho: &[u32]) -> Vec<Fp> {
        let mut acc = vec![[0u64; FP]; w];
        for a in 0..FP {
            for i in 0..KN {
                let wt = rho[a * KN + i] as u64;
                for (l, &x) in coef[(base + OFF_S + i) * w..][..w].iter().enumerate() {
                    acc[l][a] += wt * x as u64 % Q as u64;
                }
            }
            for (l, &x) in coef[(base + OFF_MU + a) * w..][..w].iter().enumerate() {
                acc[l][a] += x as u64;
            }
        }
        acc.iter()
            .map(|f| std::array::from_fn(|a| (f[a] % Q as u64) as u32))
            .collect()
    }
}

fn stream(tag: &str) -> Xof {
    Xof::new(&[b"kernels", tag.as_bytes()])
}

/// Vectors of `len` reduced values: the extremes, then random ones.
fn vectors(x: &mut Xof, len: usize, random: usize) -> Vec<Vec<u32>> {
    let mut out = vec![
        vec![0; len],
        vec![Q - 1; len],
        vec![Q / 2; len],
        vec![Q / 2 + 1; len],
    ];
    out.extend((0..random).map(|_| x.fq_vec(len)));
    out
}

fn poly(v: &[u32]) -> Poly {
    std::array::from_fn(|i| v[i])
}

#[test]
fn field_operations_are_the_old_ones() {
    let mut x = stream("field");
    let mut vals = vec![0, 1, 2, Q / 2 - 1, Q / 2, Q / 2 + 1, Q - 2, Q - 1];
    vals.extend(x.fq_vec(300));
    for &a in &vals {
        assert_eq!(field::neg(a), old::neg(a));
        assert_eq!(field::center(a), old::center(a));
        for &b in &vals {
            assert_eq!(field::add(a, b), old::add(a, b));
            assert_eq!(field::sub(a, b), old::sub(a, b));
            assert_eq!(field::mul(a, b), old::mul(a, b));
        }
    }
    let mut wide = vec![
        0u64,
        1,
        Q as u64 - 1,
        Q as u64,
        Q as u64 + 1,
        u64::MAX,
        u64::MAX - 1,
        1 << 63,
    ];
    wide.extend((0..64).flat_map(|s| [(1u64 << s) - 1, 1u64 << s, (Q as u64) << s.min(44)]));
    wide.extend((0..2000).map(|_| u64::from_le_bytes(x.bytes())));
    for &v in &wide {
        assert_eq!(field::reduce(v) as u64, v % Q as u64, "{v}");
        for s in [
            v as i64,
            (v as i64).wrapping_neg(),
            (v >> 20) as i64,
            -((v >> 20) as i64),
        ] {
            assert_eq!(field::from_i64(s), old::from_i64(s), "{s}");
        }
    }
    assert_eq!(field::from_i64(i64::MIN), old::from_i64(i64::MIN));
    for len in [1usize, 7, 256, 2832] {
        for v in vectors(&mut x, len, 4) {
            let weights: Vec<u32> = if v[0] == Q - 1 {
                vec![Q - 1; FP * len]
            } else {
                x.fq_vec(FP * len)
            };
            assert_eq!(field::fp_dot(&weights, &v), old::fp_dot(&weights, &v));
        }
    }
}

#[test]
fn ring_transforms_and_products_are_the_old_ones() {
    let mut x = stream("ring");
    let polys: Vec<Poly> = vectors(&mut x, N, 40).iter().map(|v| poly(v)).collect();
    for (a, b) in polys.iter().zip(polys.iter().rev()) {
        let (mut got, mut want) = (*a, *a);
        ring::ntt(&mut got);
        old::ntt(&mut want);
        assert_eq!(got, want);
        assert_eq!(ring::poly_mul_hat(&got, b), old::poly_mul_hat(&want, b));
        ring::intt(&mut got);
        old::intt(&mut want);
        assert_eq!(got, want);
        assert_eq!(got, *a);
        // The inverse on values that are no transform of anything in particular.
        let (mut got, mut want) = (*b, *b);
        ring::intt(&mut got);
        old::intt(&mut want);
        assert_eq!(got, want);
    }
    for round in 0..12 {
        let pick = |x: &mut Xof| -> PolyVec {
            (0..K)
                .map(|_| match round {
                    0 => [Q - 1; N],
                    1 => [0; N],
                    _ => poly(&x.fq_vec(N)),
                })
                .collect()
        };
        let m: Matrix = (0..K).map(|_| pick(&mut x)).collect();
        let (s, r) = (pick(&mut x), pick(&mut x));
        assert_eq!(ring::mat_vec(&m, &s), old::mat_vec(&m, &s));
        assert_eq!(ring::mat_t_vec(&m, &r), old::mat_t_vec(&m, &r));
        assert_eq!(ring::inner_hat(&s, &r), old::inner_hat(&s, &r));
    }
}

#[test]
fn share_domain_evaluation_is_the_old_one() {
    let mut x = stream("domain");
    for n in [4usize, 5, 7, 16, 100, 1000, 2000, 2016] {
        let domain = Domain::new(n);
        let d = 2 * ((n - 1) / 3);
        for len in [1, 2, d + 1, domain.size] {
            for coeffs in vectors(&mut x, len, 2) {
                let (mut got, mut want) = (vec![7u32; domain.size], vec![9u32; domain.size]);
                domain.eval_all(&coeffs, &mut got);
                old::eval_all(domain.size, &coeffs, &mut want);
                assert_eq!(got, want, "n {n}, {len} coefficients");
            }
        }
    }
}

#[test]
fn the_projection_is_the_old_one() {
    let world = World::new("kernels-proj", 7, None, slots(1..3, &[0]));
    let setup = &world.setup;
    let mut x = stream("projection");
    for (slot, pass) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
        let seed = keccak(&[b"kernels-seed", &[slot as u8, pass as u8]]);
        let new = Projection::derive(setup, &seed, slot, pass);
        let old = old::Projection::derive(setup, &seed, slot, pass);
        // Entry by entry.
        for r in 0..ROWS {
            for (c, &entry) in new.row(r).iter().enumerate() {
                let (w, bit) = (r * old::WORDS + c / 64, c % 64);
                let want = match (old.nonzero[w] >> bit & 1, old.sign[w] >> bit & 1) {
                    (0, _) => 0,
                    (_, 0) => 1,
                    _ => -1,
                };
                assert_eq!(entry, want);
            }
        }
        for v in vectors(&mut x, 2 * KN, 6) {
            assert_eq!(new.apply(&v), old.apply(&v));
        }
        for c in vectors(&mut x, FP * ROWS, 3) {
            // Onto weights that are not zero, through a map that is not the identity.
            let start = x.fq_vec(FP * (2 * KN + 5));
            let at = |a: usize, col: usize| a * (2 * KN + 5) + 3 + col;
            let (mut got, mut want) = (start.clone(), start);
            new.add_transpose(&c, &mut got, at);
            old.add_transpose(&c, &mut want, at);
            assert_eq!(got, want);
        }
    }
}

#[test]
fn a_dealers_polynomials_are_the_old_ones() {
    let world = World::new("kernels-deal", 7, None, slots(1..3, &[0]));
    let setup = &world.setup;
    let (w, coords) = (setup.d + 1, setup.coords());
    let mut x = stream("dealer");
    let dealing = Dealing::generate(setup, 3, &mut stream("dealer-rng"));
    for weights in vectors(&mut x, FP * coords, 3) {
        assert_eq!(
            dealing.combine(setup, &weights),
            old::combine(&dealing.coef, w, coords, &weights)
        );
    }
    let rho2: Vec<Vec<u32>> = vec![x.fq_vec(FP * KN), vec![Q - 1; FP * KN]];
    let want: Vec<Vec<Fp>> = (0..2)
        .map(|b| old::fingerprint(&dealing.coef, w, b * setup.slot_coords(), &rho2[b]))
        .collect();
    assert_eq!(dealing.fingerprints(setup, &rho2), want);
}

/// Every byte an honest generation posts, every public key and every key
/// share, as one digest.
fn generation_digest(tag: &str) -> String {
    let world = World::new(tag, 7, None, slots(1..3, &[0, 1]));
    let out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except(tag, &[]),
        &mut Silent,
        beacons(tag),
    )
    .unwrap();
    let mut enc = out.board.digest(crate::dkg::Phase::HintReveal2).to_vec();
    for t in &out.pool.t {
        ring::pack_bits(ring::flat(t), 32, &mut enc);
    }
    for book in &out.books {
        for share in book.shares.values() {
            ring::pack_bits(share.s.iter().copied(), 32, &mut enc);
            enc.extend(share.salt);
        }
    }
    keccak(&[&enc]).iter().map(|b| format!("{b:02x}")).collect()
}

/// A whole generation gives known bytes. With the kernels alone (d863c4d)
/// this digest was efd4a505f31f3426d90be0b87d92ac433cc0c648f2ddf8cc672e90c3afc72a23,
/// which is what this function gives on the code before them (c9b46be).
/// The posts of phases 5 and 6 have changed since (the ties' functionals
/// are common and the dealers commit to t and v), and the digest with them.
#[test]
fn a_generation_posts_the_bytes_it_posted_before() {
    let got = generation_digest("kernels-kat");
    println!("generation digest {got}");
    assert_eq!(got, GENERATION_DIGEST);
}

const GENERATION_DIGEST: &str = "47d7a402c6d753112291745d4350d5a0930fc10448e133f1f950ae2fa47f4743";
