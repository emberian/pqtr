//! The shared kernels of `pqtr-arith` against the crate-local code they
//! replace: equal outputs, value for value, on random and extreme inputs.
//!
//! pqtr-mpc and pqtr-tske still have their own code, and the kernels are
//! compared with it directly. pqtr-c1 calls the kernels; what its own code
//! gave before is kept as digests (`PINNED`), and the kernels are compared
//! with definitions written out here.
use pqtr_arith::ternary::{self, Accumulator};
use pqtr_arith::zq62::{Factor, Fft62, Ntt62, Zq62};
use pqtr_bench::Rng;
use pqtr_c1::field::ModCtx;
use pqtr_c1::gauss::ShakeRng;
use pqtr_c1::params::C1Params;
use pqtr_c1::ring::{NttPoly, Poly, RingCtx, primitive_root_of_unity};
use pqtr_c1::shamir::ShamirCtx;
use pqtr_c1::v3s::{Challenge, ChallengeInput, SessionId, SessionKind, V3sOpening, V3sProof};
use pqtr_core::keccak;

const PROFILES: [C1Params; 3] = [
    C1Params::TOY_D256,
    C1Params::P_R4096,
    C1Params::P_R4096_N2000,
];

/// Random reduced values with the extremes mixed in.
fn elements(rng: &mut Rng, q: u64, len: usize) -> Vec<u64> {
    (0..len)
        .map(|i| match i % 11 {
            0 => q - 1,
            1 => 0,
            2 => 1,
            _ => rng.below(q),
        })
        .collect()
}

#[test]
fn field_operations_match_c1() {
    let mut rng = Rng(1);
    for p in PROFILES {
        let (m, zq) = (ModCtx::new(p.q), Zq62::new(p.q));
        let a = elements(&mut rng, p.q, 5000);
        let b = elements(&mut rng, p.q, 5000);
        for (&x, &y) in a.iter().zip(b.iter().rev()) {
            assert_eq!(zq.mul(x, y), m.mul(x, y));
            assert_eq!(zq.mul_fixed(zq.factor(x), y), m.mul(x, y));
            assert_eq!(zq.add(x, y), m.add(x, y));
            assert_eq!(zq.sub(x, y), m.sub(x, y));
            let wide = x as u128 * y as u128;
            assert_eq!(zq.reduce_wide(wide), m.reduce_u128(wide));
        }
    }
}

#[test]
fn negacyclic_transform_matches_c1() {
    let mut rng = Rng(2);
    for p in PROFILES {
        let ring = RingCtx::new(p);
        let psi = primitive_root_of_unity(ring.m, 2 * p.d as u64);
        let ntt = Ntt62::new(p.q, p.d, psi);
        let mut inputs = vec![vec![0u64; p.d], vec![p.q - 1; p.d]];
        for _ in 0..6 {
            inputs.push(elements(&mut rng, p.q, p.d));
        }
        for input in inputs {
            let mut fwd = input.clone();
            ntt.forward(&mut fwd);
            assert_eq!(fwd, ring.ntt(&Poly(input.clone())).0, "{} forward", p.name);
            let mut inv = input.clone();
            ntt.inverse(&mut inv);
            assert_eq!(inv, ring.inv_ntt(&NttPoly(input)).0, "{} inverse", p.name);
        }
    }
}

#[test]
fn shares_are_the_values_of_the_returned_polynomials() {
    let mut rng = Rng(3);
    for (p, n, degree) in [
        (C1Params::TOY_D256, 4usize, 1usize),
        (C1Params::P_R4096, 10, 3),
        (C1Params::P_R4096, 100, 33),
        (C1Params::P_R4096, 100, 66),
        (C1Params::P_R4096_N2000, 2000, 666),
    ] {
        let sh = ShamirCtx::new(p.q, n);
        let n_fft = (n + 1).next_power_of_two().max(4);
        // Party i holds the value at omega^(i + 1).
        let fft = Fft62::new(p.q, n_fft, sh.alphas[0]);
        let secrets = elements(&mut rng, p.q, 5);
        let mut stream = ShakeRng::from_parts(&[b"equivalence/share", &(n as u32).to_le_bytes()]);
        let (shares, coeffs) = sh.share_with_coeffs(&secrets, degree, &mut stream);
        for (c, &secret) in secrets.iter().enumerate() {
            let mut buf = vec![0u64; n_fft];
            buf[..=degree].copy_from_slice(&coeffs[c * (degree + 1)..(c + 1) * (degree + 1)]);
            assert_eq!(buf[0], secret);
            fft.evaluate(&mut buf);
            for party in 0..n {
                assert_eq!(buf[party + 1], shares[party][c], "n = {n}, party {party}");
            }
        }
    }
}

/// The digest `Challenge::derive` expands, rebuilt from its public inputs.
fn challenge_key(input: &ChallengeInput) -> [u8; 32] {
    keccak(&[
        b"c1v2/H_R",
        input.session.domain(),
        &input.session.bytes(),
        &[input.block],
        &(input.dealer as u32).to_le_bytes(),
        &(input.rows as u32).to_le_bytes(),
        &(input.dim as u32).to_le_bytes(),
        input.root,
    ])
}

/// `R x mod q` from the definition, in wide integers.
fn project(ch: &Challenge, x: &[u64], q: u64) -> Vec<u64> {
    (0..ch.rows)
        .map(|j| {
            let total: i128 = ch
                .row(j)
                .iter()
                .zip(x)
                .map(|(&r, &v)| r as i128 * v as i128)
                .sum();
            total.rem_euclid(q as i128) as u64
        })
        .collect()
}

fn expand(input: &ChallengeInput) -> Vec<i8> {
    let mut stream = ShakeRng::from_parts(&[b"c1v2/H_R/expand", &challenge_key(input)]);
    let mut mat = vec![0i8; input.rows * input.dim];
    let mut packed = vec![0u8; input.dim.div_ceil(4)];
    for row in mat.chunks_exact_mut(input.dim) {
        stream.fill_bytes(&mut packed);
        ternary::unpack_row(&packed, row);
    }
    mat
}

#[test]
fn challenge_expansion_and_projection_match_c1() {
    let mut rng = Rng(4);
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 3,
        epoch: 5,
        pool: 7,
    };
    for (p, rows, dim) in [
        (C1Params::TOY_D256, 384usize, 512usize),
        (C1Params::P_R4096, 384, 4096),
        (C1Params::P_R4096_N2000, 384, 8192),
        (C1Params::P_R4096, 5, 1001),
    ] {
        let zq = Zq62::new(p.q);
        let root: [u8; 32] = rng.bytes();
        let input = ChallengeInput {
            session: &session,
            block: 1,
            dealer: 77,
            root: &root,
            rows,
            dim,
        };
        let theirs = Challenge::derive(&input);
        let ours = expand(&input);
        for j in 0..rows {
            assert_eq!(theirs.row(j), &ours[j * dim..(j + 1) * dim], "row {j}");
        }
        for x in [
            vec![0u64; dim],
            vec![p.q - 1; dim],
            elements(&mut rng, p.q, dim),
            elements(&mut rng, p.q, dim),
        ] {
            assert_eq!(
                ternary::apply(zq, &ours, dim, &x),
                project(&theirs, &x, p.q),
                "{} {rows}x{dim}",
                p.name
            );
        }
        // Many vectors at once: one column of the matrix at a time.
        let width = 9;
        let coeffs: Vec<Vec<u64>> = (0..dim).map(|_| elements(&mut rng, p.q, width)).collect();
        let mut acc = Accumulator::new(zq, rows, width);
        for (c, vals) in coeffs.iter().enumerate() {
            acc.feed((0..rows).map(|j| ours[j * dim + c]), vals);
        }
        for k in 0..width {
            let x: Vec<u64> = coeffs.iter().map(|v| v[k]).collect();
            let want = project(&theirs, &x, p.q);
            for j in 0..rows {
                assert_eq!(acc.row(j)[k], want[j]);
            }
        }
    }
}

#[test]
fn evaluation_by_power_table_matches_horner() {
    let mut rng = Rng(5);
    for (p, n) in [
        (C1Params::P_R4096, 100usize),
        (C1Params::P_R4096_N2000, 2000),
    ] {
        let sh = ShamirCtx::new(p.q, n);
        let zq = Zq62::new(p.q);
        for len in [1usize, 2, 34, 667] {
            let coeffs = elements(&mut rng, p.q, len);
            for party in [0, n / 2, n - 1] {
                let alpha = sh.alphas[party];
                let mut powers: Vec<Factor> = Vec::with_capacity(len);
                let mut cur = 1u64;
                for _ in 0..len {
                    powers.push(zq.factor(cur));
                    cur = zq.mul(cur, alpha);
                }
                assert_eq!(zq.dot_fixed(&powers, &coeffs), sh.eval_poly(&coeffs, alpha));
            }
        }
    }
}

/// `Zq32` at GF(3329): ML-KEM's seven-layer transform, sharing by Horner at
/// many points, and dot products, against pqtr-mpc.
#[test]
fn small_field_kernels_match_mpc() {
    use pqtr_arith::zq32::{Ntt32, Zq32};
    use pqtr_mpc::field::F;
    let mut rng = Rng(7);
    let q = 3329u32;
    let zq = Zq32::new(q);
    let ntt = Ntt32::new(q, 256, 7, 17);
    let mut inputs = vec![vec![0u32; 256], vec![q - 1; 256]];
    for _ in 0..50 {
        inputs.push(
            elements(&mut rng, q as u64, 256)
                .into_iter()
                .map(|v| v as u32)
                .collect(),
        );
    }
    let to_f = |v: &[u32]| v.iter().map(|&x| F(x as u16)).collect::<Vec<F>>();
    for a in &inputs {
        let mut want = to_f(a);
        pqtr_mpc::ring::ntt(&mut want);
        let mut got = a.clone();
        ntt.forward(&mut got);
        assert_eq!(to_f(&got), want);
        pqtr_mpc::ring::inverse(&mut want);
        ntt.inverse(&mut got);
        assert_eq!(to_f(&got), want);
        assert_eq!(&got, a);
    }
    for n in [4usize, 16, 100, 2000] {
        let points: Vec<F> = (1..=n as u16).map(F).collect();
        let factors: Vec<_> = points.iter().map(|x| zq.factor(x.0 as u32)).collect();
        for degree in [1usize, 5, 33, 666] {
            let coeffs: Vec<u32> = elements(&mut rng, q as u64, degree + 1)
                .into_iter()
                .map(|v| v as u32)
                .collect();
            let want =
                pqtr_mpc::sharing::shamir_shares(F(coeffs[0] as u16), &to_f(&coeffs[1..]), &points);
            // Highest coefficient first; the secret last.
            let mut acc = vec![0u32; n];
            for &c in coeffs.iter().rev() {
                zq.horner_step(&mut acc, &factors, c);
            }
            assert_eq!(to_f(&acc), want, "n {n} degree {degree}");
            let weights: Vec<_> = acc.iter().map(|&w| zq.factor(w)).collect();
            let values: Vec<u32> = points.iter().map(|x| x.0 as u32).collect();
            assert_eq!(
                F(zq.dot_fixed(&weights, &values) as u16),
                pqtr_mpc::sharing::dot(&acc_f(&acc), &points)
            );
        }
    }
    fn acc_f(v: &[u32]) -> Vec<F> {
        v.iter().map(|&x| F(x as u16)).collect()
    }
}

/// `Zq32` at q = 737281: the ring transform, products in the transform
/// domain, and evaluation on the share domain, against pqtr-tske.
#[cfg(feature = "tske")]
#[test]
fn small_field_kernels_match_tske() {
    use pqtr_arith::zq32::{Fft32, Ntt32, Zq32};
    use pqtr_tske::field::{mul, root_of_unity};
    use pqtr_tske::params::{N, Q};
    use pqtr_tske::shamir::Domain;
    let mut rng = Rng(8);
    let zq = Zq32::new(Q);
    let ntt = Ntt32::new(Q, N, N.trailing_zeros(), root_of_unity(2 * N as u64));
    let mut inputs = vec![vec![0u32; N], vec![Q - 1; N]];
    for _ in 0..50 {
        inputs.push(
            elements(&mut rng, Q as u64, N)
                .into_iter()
                .map(|v| v as u32)
                .collect(),
        );
    }
    for (a, b) in inputs.iter().zip(inputs.iter().rev()) {
        let mut want: [u32; N] = a.as_slice().try_into().unwrap();
        pqtr_tske::ring::ntt(&mut want);
        let mut got = a.clone();
        ntt.forward(&mut got);
        assert_eq!(got, want);
        let mut prod = got.clone();
        zq.mul_lanes(&mut prod, b);
        let want_prod: Vec<u32> = got.iter().zip(b).map(|(&x, &y)| mul(x, y)).collect();
        assert_eq!(prod, want_prod);
        pqtr_tske::ring::intt(&mut want);
        ntt.inverse(&mut got);
        assert_eq!(got, want);
        assert_eq!(&got, a);
    }
    for n in [3usize, 16, 100, 2000] {
        let domain = Domain::new(n);
        let fft = Fft32::new(Q, domain.size, root_of_unity(domain.size as u64));
        for degree in [0usize, 1, 33, 666].map(|d| d.min(domain.size - 1)) {
            let coeffs: Vec<u32> = elements(&mut rng, Q as u64, degree + 1)
                .into_iter()
                .map(|v| v as u32)
                .collect();
            let mut want = vec![0u32; domain.size];
            domain.eval_all(&coeffs, &mut want);
            let mut got = vec![0u32; domain.size];
            got[..coeffs.len()].copy_from_slice(&coeffs);
            fft.evaluate(&mut got);
            assert_eq!(got, want, "n {n} degree {degree}");
        }
    }
}

/// Four, or any number of, challenges expanded side by side with batched SHAKE256 give the
/// matrices `Challenge::derive` gives one at a time.
#[test]
fn challenges_expanded_side_by_side_match_c1() {
    use pqtr_core::shake_lanes::{ShakeLanes, framed};
    let mut rng = Rng(9);
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 8,
        epoch: 1,
        pool: 2,
    };
    for (rows, dim) in [(384usize, 512usize), (384, 4096), (384, 8192), (7, 1001)] {
        for count in [1usize, 2, 3, 4, 5, 9] {
            let roots: Vec<[u8; 32]> = (0..count).map(|_| rng.bytes()).collect();
            let inputs: Vec<ChallengeInput> = roots
                .iter()
                .enumerate()
                .map(|(i, root)| ChallengeInput {
                    session: &session,
                    block: (i % 2) as u8,
                    dealer: 100 + i,
                    root,
                    rows,
                    dim,
                })
                .collect();
            let streams: Vec<Vec<u8>> = inputs
                .iter()
                .map(|input| framed(&[b"c1v2/H_R/expand", &challenge_key(input)]))
                .collect();
            let refs: Vec<&[u8]> = streams.iter().map(|s| s.as_slice()).collect();
            let mut lanes = ShakeLanes::new(&refs);
            let theirs: Vec<_> = inputs.iter().map(Challenge::derive).collect();
            let mut packed = vec![vec![0u8; dim.div_ceil(4)]; count];
            let mut row = vec![0i8; dim];
            for j in 0..rows {
                let mut outs: Vec<&mut [u8]> = packed.iter_mut().map(|b| b.as_mut_slice()).collect();
                lanes.fill(&mut outs);
                for (l, bytes) in packed.iter().enumerate() {
                    ternary::unpack_row(bytes, &mut row);
                    assert_eq!(theirs[l].row(j), &row[..], "{rows}x{dim}, lane {l} of {count}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Outputs of pqtr-c1 fixed by digest.
//
// The digests in `PINNED` were produced by pqtr-c1 while it had its own transform, challenge
// expansion, sharing and projection code (the commit that added them ran these tests on that
// code, beside direct comparisons of it with the kernels). The crate calls the kernels now: an
// equal digest is an equal sequence of bytes.

/// A running Keccak-256 over length-prefixed parts.
struct Pin([u8; 32]);

impl Pin {
    fn new(tag: &str) -> Self {
        Self(keccak(&[b"pqtr-bench/pin", tag.as_bytes()]))
    }
    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0 = keccak(&[&self.0, &(b.len() as u64).to_le_bytes(), b]);
        self
    }
    fn u64s(&mut self, v: &[u64]) -> &mut Self {
        let bytes: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
        self.bytes(&bytes)
    }
    fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Compare with `PINNED`; print every entry that is missing or different, then fail.
fn check_pins(got: &[(String, String)]) {
    let mut wrong = 0;
    for (name, hex) in got {
        if !PINNED.iter().any(|(n, h)| n == name && h == hex) {
            println!("    (\"{name}\", \"{hex}\"),");
            wrong += 1;
        }
    }
    assert_eq!(wrong, 0, "outputs differ from the pinned digests (printed above)");
}

#[rustfmt::skip]
const PINNED: &[(&str, &str)] = &[
    ("challenge/384x512", "0f36147e6c73267e960fb9c8474a4b545416966c68b20e02fdff36f2da332a9f"),
    ("challenge/384x4096", "73b07f1264c37f4dcd3dd5efdcaba499767d7f595e708382ba4a93d58daf31b0"),
    ("challenge/384x8192", "88c09b66cf2f25d46c509621b096e030b4b8526437725fc9396f28a3a44a752b"),
    ("challenge/5x1001", "762299062702221804de2dce826c48d26e7164d9124c55b094b1c51e9010b0ff"),
    ("dealing/TOY-D256/n7/dkg/honest", "c98915fe152eaa068474d9d7c4feda25dfdfa6d79805aa7ea60ffc6bc2021fee"),
    ("dealing/TOY-D256/n7/dkg/one-wrong-share", "8bf2247235da9ecca99899a51b4ed3e84682d634446ae17a52bae87ff6b0d092"),
    ("dealing/TOY-D256/n7/prep/honest", "b8c2d09c924ef07513c4c6962199e6994ec919975ef1edf5a038327b059522f9"),
    ("dealing/TOY-D256/n7/prep/one-wrong-share", "ff7f98eacd6256bfa80f6ddd89e925fe2befb2e01fff790a070683edf6781b65"),
    ("dealing/P-R4096/n10/dkg/honest", "6dc0d3465e9e8ff52c850dc324078ade7d0f20b7f5c3f0618ea7e6f8d9fb4c1f"),
    ("dealing/P-R4096/n10/dkg/one-wrong-share", "72b09fd86e5684e78bc9e5e67b5256a296d24b76a0eef8a7d72902a273cca395"),
    ("dealing/P-R4096/n10/prep/honest", "3ad29b57604c7143ed7d7cf8a7b8f0f28c000f97aa4c285b8fa200d6299a02cc"),
    ("dealing/P-R4096/n10/prep/one-wrong-share", "d0a62d73b91c578aad6007be13c8042536f71dc638e37bb0742b81ba10202102"),
    ("dealing/P-R4096-N2000/n13/dkg/honest", "be2587c6fb3795650de36fcddabb45cb2e1ffec38c6460df2b5883732559860b"),
    ("dealing/P-R4096-N2000/n13/dkg/one-wrong-share", "e12e9f388dfedea212f1997f6a155b499ab0822f0cba52110a075a70c6a14cdf"),
    ("dealing/P-R4096-N2000/n13/prep/honest", "5e78beea2630b69c17d7a30436803ded5ff0960f80858414d404511be1f379cb"),
    ("dealing/P-R4096-N2000/n13/prep/one-wrong-share", "89d747a8f8acfce86fcaa12cdecb21fc5789ffca0d31953c25a4cbfc1b728375"),
    ("share/TOY-D256/n4/deg1", "31a56b235028a1b1f667a0eb1b3fae0e1a9e89891eea11b3ea7338275297760f"),
    ("share/P-R4096/n10/deg3", "f4baf5bfbec0ca1a0f9bd7f8fe910770b573edd19fb8e205ef0db27e36bfcc94"),
    ("share/P-R4096/n100/deg33", "073eac4675b88698ae5c0f3f1ee541cbc3e3832c3ebf3da4d6d89f78824b41dd"),
    ("share/P-R4096/n100/deg66", "82f364066c7c1ea1dafccd8dd41dd8efa1a7d9b79110ed79d1e38aa2126d8e7f"),
    ("share/P-R4096-N2000/n2000/deg666", "e4865847f46de4e88437c32f9258c2bea3ef77bfb03d4af7e7d097b8d0968e44"),
    ("transform/TOY-D256", "db2bea6b3f772188a51f51cdc66d3b3504409395e69e89e0fc9f5f5e0113fa83"),
    ("transform/P-R4096", "46675f9e4bb3ccd6ca172e67071ad9bd6fd20ca98c21ee5486911aed92bf34b5"),
    ("transform/P-R4096-N2000", "92213f3ed36884bbeaa2a3f3d7bf8cf8c3328916e033bf38afb7bb62ab83dc06"),
    ("v3s/TOY-D256/n7/deg2/dim512/honest", "442af1a4a1cc112d8019cd98910bce23803c8d4c4bcd89e0709fd02d50debbfe"),
    ("v3s/TOY-D256/n7/deg2/dim512/one-wrong-share", "950b9e2450959bc36ad95ffbb1b5d103c2059e99083d8b0d6e9ff7dfeeedb415"),
    ("v3s/P-R4096/n40/deg13/dim300/honest", "9c5d54dc5a1523bef225a9a49464e1d88c6512642d3cecfd0380ec9f5bc3adfc"),
    ("v3s/P-R4096/n40/deg13/dim300/one-wrong-share", "05557680ccf346e2cd412e9f2470acc7d84178b4acdbec841607def7bc4ac402"),
    ("v3s/P-R4096/n100/deg33/dim4096/honest", "d62cc805712ff1189b5198db8b2e9a5d38ece01564516376af10de67e54239f3"),
    ("v3s/P-R4096/n100/deg33/dim4096/one-wrong-share", "e6d8ff34379a38d35692a3c794dfe2ddf2474558648444fc6b32d465a6397971"),
    ("v3s/P-R4096-N2000/n130/deg43/dim8192/honest", "803b140e82007a6b864f48d97a51908db795b6264a3af3b47e029591c2c40b8c"),
    ("v3s/P-R4096-N2000/n130/deg43/dim8192/one-wrong-share", "fd6565a9c86ddac3cae51f1c356ddb226421e06bfdf11b556fc0e7ea99aed8dd"),
    ("v3s/P-R4096-N2000/n2000/deg666/dim8192/honest", "782afa725794c5065597c66c3ad28764d1adf28bacbb39a7105dc8c0efead2fc"),
    ("v3s/P-R4096-N2000/n2000/deg666/dim8192/one-wrong-share", "9f4d0049325d4ddf7f719824c0def8e5a95fc152e1c4fad9a82ddb8498b4a2d8"),
];

#[test]
fn c1_transforms_are_pinned() {
    let mut rng = Rng(21);
    let mut got = Vec::new();
    for p in PROFILES {
        let ring = RingCtx::new(p);
        let mut pin = Pin::new("transform");
        for _ in 0..3 {
            let input = elements(&mut rng, p.q, p.d);
            pin.u64s(&ring.ntt(&Poly(input.clone())).0);
            pin.u64s(&ring.inv_ntt(&NttPoly(input)).0);
        }
        got.push((format!("transform/{}", p.name), pin.hex()));
    }
    check_pins(&got);
}

#[test]
fn c1_challenges_are_pinned() {
    let mut rng = Rng(22);
    let session = SessionId {
        kind: SessionKind::Dkg,
        chain: 6,
        epoch: 2,
        pool: 0,
    };
    let mut got = Vec::new();
    for (rows, dim) in [(384usize, 512usize), (384, 4096), (384, 8192), (5, 1001)] {
        let root: [u8; 32] = rng.bytes();
        let ch = Challenge::derive(&ChallengeInput {
            session: &session,
            block: 0,
            dealer: 1999,
            root: &root,
            rows,
            dim,
        });
        let mut pin = Pin::new("challenge");
        for j in 0..rows {
            let row: Vec<u8> = ch.row(j).iter().map(|&s| s as u8).collect();
            pin.bytes(&row);
        }
        got.push((format!("challenge/{rows}x{dim}"), pin.hex()));
    }
    check_pins(&got);
}

#[test]
fn c1_sharing_is_pinned() {
    let mut rng = Rng(23);
    let mut got = Vec::new();
    for (p, n, degree) in [
        (C1Params::TOY_D256, 4usize, 1usize),
        (C1Params::P_R4096, 10, 3),
        (C1Params::P_R4096, 100, 33),
        (C1Params::P_R4096, 100, 66),
        (C1Params::P_R4096_N2000, 2000, 666),
    ] {
        let sh = ShamirCtx::new(p.q, n);
        // More coordinates than one batch of the kernel-based sharing, and not a multiple.
        let secrets = elements(&mut rng, p.q, 70);
        let mut stream = ShakeRng::from_parts(&[b"pin/share", &(n as u32).to_le_bytes()]);
        let shares = sh.share(&secrets, degree, &mut stream);
        let mut pin = Pin::new("share");
        for row in &shares {
            pin.u64s(row);
        }
        pin.u64s(&[stream.next_u64()]);
        got.push((format!("share/{}/n{n}/deg{degree}", p.name), pin.hex()));
    }
    check_pins(&got);
}

fn pin_opening(pin: &mut Pin, o: &V3sOpening) {
    pin.u64s(&o.x_share)
        .u64s(&o.y_share)
        .bytes(&o.salt)
        .bytes(&o.path.index.to_le_bytes());
    for s in &o.path.siblings {
        pin.bytes(s);
    }
}

/// Proof, every opening, the position the dealer leaves its random stream at, and the verdict
/// on good and bad openings, for an honest dealer and for one that commits to a wrong share.
#[test]
fn c1_v3s_outputs_are_pinned() {
    use pqtr_c1::gauss::GaussianSampler;
    use pqtr_c1::v3s::{self, V3sError, V3sSpec};
    let mut rng = Rng(24);
    let mut got = Vec::new();
    for (p, n, degree, dim) in [
        (C1Params::TOY_D256, 7usize, 2usize, 512usize),
        (C1Params::P_R4096, 40, 13, 300),
        (C1Params::P_R4096, 100, 33, 4096),
        (C1Params::P_R4096_N2000, 130, 43, 2 * 4096),
        (C1Params::P_R4096_N2000, 2000, 666, 2 * 4096),
    ] {
        let sh = ShamirCtx::new(p.q, n);
        let spec = V3sSpec {
            rows: 384,
            dim,
            sigma_deal: 1000.0,
            degree,
        };
        let session = SessionId {
            kind: SessionKind::Prep,
            chain: 9,
            epoch: 4,
            pool: 11,
        };
        let (block, dealer, victim) = (1u8, n / 2, n / 3);
        let secret = GaussianSampler::new(spec.sigma_deal).sample_vec_mod_q(
            sh.m,
            dim,
            &mut ShakeRng::from_parts(&[b"pin/secret"]),
        );
        let y = elements(&mut rng, p.q, spec.rows);
        let seed: [u8; 32] = rng.bytes();
        let tamper = |shares: &mut [Vec<u64>]| {
            shares[victim][dim - 1] = (shares[victim][dim - 1] + 1) % p.q;
        };
        let dealers: [(&str, Option<&dyn Fn(&mut [Vec<u64>])>); 2] =
            [("honest", None), ("one-wrong-share", Some(&tamper))];
        for (label, tamper) in dealers {
            let mut stream = ShakeRng::from_parts(&[b"pin/deal", &seed]);
            let (proof, openings) = v3s::deal_cheating(
                &spec,
                &sh,
                &session,
                block,
                dealer,
                &secret,
                &y,
                tamper,
                &mut stream,
            );
            let mut pin = Pin::new("v3s");
            pin.bytes(&proof.root).u64s(&proof.v_coeffs);
            for o in &openings {
                pin_opening(&mut pin, o);
            }
            pin.u64s(&[stream.next_u64()]);
            let mut verdicts = Vec::new();
            for party in [0, victim, n - 1] {
                let good = &openings[party];
                let mut check = |proof: &V3sProof, o: &V3sOpening| {
                    let v = v3s::verify_share(&spec, &sh, &session, block, dealer, party, proof, o);
                    verdicts.push(match v {
                        Ok(()) => 0u8,
                        Err(V3sError::Malformed) => 1,
                        Err(V3sError::NormBoundExceeded) => 2,
                        Err(V3sError::InvalidMerkleOpening) => 3,
                        Err(V3sError::ProjectionMismatch) => 4,
                    });
                    v
                };
                let honest_share = label == "honest" || party != victim;
                assert_eq!(check(&proof, good).is_ok(), honest_share);
                let mut bad = good.clone();
                bad.x_share[dim / 3] = (bad.x_share[dim / 3] + 1) % p.q;
                assert!(check(&proof, &bad).is_err());
                let mut bad = good.clone();
                bad.y_share[5] = (bad.y_share[5] + p.q - 1) % p.q;
                assert!(check(&proof, &bad).is_err());
                let mut bad = good.clone();
                bad.salt[0] ^= 1;
                assert!(check(&proof, &bad).is_err());
                let mut bad = good.clone();
                bad.x_share[0] = p.q;
                assert!(check(&proof, &bad).is_err());
                let mut bad = good.clone();
                bad.y_share.pop();
                assert!(check(&proof, &bad).is_err());
                assert!(check(&proof, &openings[(party + 1) % n]).is_err());
                let mut bad_proof = proof.clone();
                let last = bad_proof.v_coeffs.len() - 1;
                bad_proof.v_coeffs[last] = (bad_proof.v_coeffs[last] + 1) % p.q;
                assert!(check(&bad_proof, good).is_err());
                let mut bad_proof = proof.clone();
                bad_proof.v_coeffs[7] = (bad_proof.v_coeffs[7] + 1) % p.q;
                assert!(check(&bad_proof, good).is_err());
                let mut bad_proof = proof.clone();
                bad_proof.root[3] ^= 4;
                assert!(check(&bad_proof, good).is_err());
            }
            pin.bytes(&verdicts);
            got.push((
                format!("v3s/{}/n{n}/deg{degree}/dim{dim}/{label}", p.name),
                pin.hex(),
            ));
        }
    }
    check_pins(&got);
}

/// A whole dealing (signed header, every envelope) and what every recipient makes of it, for
/// the DKG and for Prep, from an honest dealer and from one that commits to a wrong share.
#[test]
fn c1_dealings_are_pinned() {
    use pqtr_c1::dealing::{self, Cheat, ComplaintKind, DealingSpec, Received};
    use pqtr_c1::msg::trusted_setup;
    use pqtr_c1::params::Setup;
    let mut got = Vec::new();
    for (p, n, f) in [
        (C1Params::TOY_D256, 7usize, 2usize),
        (C1Params::P_R4096, 10, 3),
        (C1Params::P_R4096_N2000, 13, 4),
    ] {
        let setup = Setup::try_new(p, n, f).unwrap_or_else(|_| Setup::outside_profile(p, n, f));
        let (roster, keys) = trusted_setup(n, &[5; 32]);
        let sh = ShamirCtx::new(p.q, n);
        for (kind, spec) in [
            ("dkg", DealingSpec::dkg(&setup)),
            ("prep", DealingSpec::prep(&setup, 3)),
        ] {
            let dealer = spec.dealers[1];
            let victim = (dealer + 2) % n;
            let last = spec.blocks.len() - 1;
            let tamper = |b: usize, shares: &mut [Vec<u64>]| {
                if b == last {
                    shares[victim][0] = (shares[victim][0] + 1) % p.q;
                }
            };
            for label in ["honest", "one-wrong-share"] {
                let mut stream = ShakeRng::from_parts(&[b"pin/dealing", kind.as_bytes()]);
                let secrets = dealing::sample_secrets(&spec, &sh, &mut stream);
                let dealt = if label == "honest" {
                    dealing::deal(&spec, &sh, &keys[dealer], &secrets, None, [3; 32], &mut stream)
                } else {
                    let cheat = Cheat {
                        blindings: None,
                        tamper: Some(&tamper),
                    };
                    dealing::deal_cheating(&spec, &sh, &keys[dealer], &secrets, &cheat, [3; 32], &mut stream)
                };
                let mut pin = Pin::new("dealing");
                pin.bytes(&dealt.header.digest())
                    .bytes(&dealt.header.sig)
                    .u64s(&[stream.next_u64()]);
                for e in &dealt.envelopes {
                    pin.bytes(&e.ct).bytes(&e.env_path.index.to_le_bytes());
                    for s in &e.env_path.siblings {
                        pin.bytes(s);
                    }
                }
                let mut complaints = Vec::new();
                let mut receive = |pin: &mut Pin, i: usize, env: Option<&dealing::Envelope>| {
                    match dealing::receive(&spec, &sh, &roster, &keys[i], &dealt.header, env) {
                        Received::Accepted(shares) => {
                            pin.bytes(b"accepted");
                            for s in &shares {
                                pin.u64s(s);
                            }
                        }
                        Received::Complain(ComplaintKind::Missing) => {
                            pin.bytes(b"missing");
                        }
                        Received::Complain(ComplaintKind::Open { ct, pair_key, .. }) => {
                            pin.bytes(b"open").bytes(&ct).bytes(&pair_key);
                            complaints.push(i);
                        }
                        Received::HeaderInvalid => {
                            pin.bytes(b"header-invalid");
                        }
                    }
                };
                for i in 0..n {
                    receive(&mut pin, i, Some(&dealt.envelopes[i]));
                }
                // Someone else's envelope, and none.
                receive(&mut pin, 0, Some(&dealt.envelopes[1]));
                receive(&mut pin, 0, None);
                let want = if label == "honest" { vec![] } else { vec![victim] };
                assert_eq!(complaints, want, "{} {kind} {label}", p.name);
                got.push((format!("dealing/{}/n{n}/{kind}/{label}", p.name), pin.hex()));
            }
        }
    }
    check_pins(&got);
}

fn pin_received(pin: &mut Pin, r: &pqtr_c1::dealing::Received) {
    use pqtr_c1::dealing::{ComplaintKind, Received};
    match r {
        Received::Accepted(shares) => {
            pin.bytes(b"accepted");
            for s in shares {
                pin.u64s(s);
            }
        }
        Received::Complain(ComplaintKind::Missing) => {
            pin.bytes(b"missing");
        }
        Received::Complain(ComplaintKind::Open {
            ct,
            env_path,
            pair_key,
            pair_sig,
        }) => {
            pin.bytes(b"open")
                .bytes(ct)
                .bytes(&env_path.index.to_le_bytes())
                .bytes(pair_key)
                .bytes(pair_sig);
        }
        Received::HeaderInvalid => {
            pin.bytes(b"header-invalid");
        }
    }
}

/// A validator that checks the dealings of a session together, on any number of threads,
/// reaches for each dealing the result it reaches for that dealing alone: the same shares, the
/// same complaints with the same signatures, the same aggregate. The session mixes honest
/// dealers with every way a dealing can fail.
#[test]
fn dealings_checked_together_match_one_at_a_time() {
    use pqtr_c1::dealing::{self, Cheat, DealingSpec, DealingState, Envelope, Incoming};
    use pqtr_c1::msg::{Signed, trusted_setup};
    use pqtr_c1::params::Setup;
    for (p, n, f) in [
        (C1Params::TOY_D256, 13usize, 4usize),
        (C1Params::P_R4096, 13, 4),
        (C1Params::P_R4096_N2000, 16, 5),
    ] {
        let setup = Setup::try_new(p, n, f).unwrap_or_else(|_| Setup::outside_profile(p, n, f));
        let (roster, keys) = trusted_setup(n, &[6; 32]);
        let sh = ShamirCtx::new(p.q, n);
        for (kind, spec) in [
            ("dkg", DealingSpec::dkg(&setup)),
            ("prep", DealingSpec::prep(&setup, 1)),
        ] {
            let me = spec.dealers[0];
            let blocks = spec.blocks.len();
            // What each dealer does to the share or the envelope of `me`.
            let faults = [
                "none", "share-first-block", "none", "share-last-block", "no-envelope", "none",
                "other-envelope", "forged-header", "none", "garbled-envelope", "blinding-share",
            ];
            let mut dealt = Vec::new();
            for (k, &dealer) in spec.dealers.iter().enumerate() {
                let fault = faults[k % faults.len()];
                let tamper = |b: usize, shares: &mut [Vec<u64>]| {
                    let hit = match fault {
                        "share-first-block" => b == 0,
                        "share-last-block" => b == blocks - 1,
                        _ => false,
                    };
                    if hit {
                        let last = shares[me].len() - 1;
                        shares[me][last] = (shares[me][last] + 1) % p.q;
                    }
                };
                let mut stream =
                    ShakeRng::from_parts(&[b"together", kind.as_bytes(), &[dealer as u8]]);
                let secrets = dealing::sample_secrets(&spec, &sh, &mut stream);
                let cheat = Cheat {
                    blindings: None,
                    tamper: Some(&tamper),
                };
                let mut d = if fault.starts_with("share-") {
                    dealing::deal_cheating(&spec, &sh, &keys[dealer], &secrets, &cheat, [1; 32], &mut stream)
                } else {
                    dealing::deal(&spec, &sh, &keys[dealer], &secrets, None, [1; 32], &mut stream)
                };
                match fault {
                    "forged-header" => {
                        let mut sig = d.header.sig.clone();
                        sig[10] ^= 1;
                        d.header = Signed::from_parts(d.header.body.clone(), dealer, sig);
                    }
                    "garbled-envelope" => {
                        let mut ct = (*d.envelopes[me].ct).clone();
                        ct[40] ^= 2;
                        d.envelopes[me].ct = std::sync::Arc::new(ct);
                        d.recommit(&sh, &keys[dealer]);
                    }
                    "blinding-share" => {
                        // A committed envelope whose blinding share is off by one: sealed
                        // again under the pairwise key, as only the dealer can.
                        let mut mine: Vec<_> = d.openings.iter().map(|blk| blk[me].clone()).collect();
                        mine[0].y_share[3] = (mine[0].y_share[3] + 1) % p.q;
                        let refs: Vec<_> = mine.iter().collect();
                        let ct = dealing::seal_openings(&spec, &keys[dealer].pair_out[me], dealer, me, &refs);
                        d.envelopes[me].ct = std::sync::Arc::new(ct);
                        d.recommit(&sh, &keys[dealer]);
                    }
                    _ => {}
                }
                dealt.push((fault, d));
            }
            let envelope = |k: usize| -> Option<&Envelope> {
                match dealt[k].0 {
                    "no-envelope" => None,
                    "other-envelope" => Some(&dealt[k].1.envelopes[(me + 1) % n]),
                    _ => Some(&dealt[k].1.envelopes[me]),
                }
            };
            let incoming: Vec<Incoming> = (0..dealt.len())
                .map(|k| (&dealt[k].1.header, envelope(k)))
                .collect();
            // One at a time.
            let mut alone = Pin::new("received");
            let mut kinds = Vec::new();
            for &(header, env) in &incoming {
                let r = dealing::receive(&spec, &sh, &roster, &keys[me], header, env);
                kinds.push(match &r {
                    dealing::Received::Accepted(_) => "accepted",
                    dealing::Received::Complain(dealing::ComplaintKind::Missing) => "missing",
                    dealing::Received::Complain(_) => "open",
                    dealing::Received::HeaderInvalid => "header-invalid",
                });
                pin_received(&mut alone, &r);
            }
            let want_kinds: Vec<&str> = (0..dealt.len())
                .map(|k| match dealt[k].0 {
                    "none" => "accepted",
                    "no-envelope" | "other-envelope" => "missing",
                    "forged-header" => "header-invalid",
                    _ => "open",
                })
                .collect();
            assert_eq!(kinds, want_kinds, "{} {kind}", p.name);
            let mut state_alone = DealingState::new(spec.clone());
            let complaints_alone: Vec<_> = incoming
                .iter()
                .map(|&(header, env)| state_alone.on_dealing(&sh, &roster, &keys[me], header, env))
                .collect();
            // Together, on several thread counts, and in another order.
            for threads in [1usize, 2, 3, 16] {
                let mut together = Pin::new("received");
                for r in dealing::receive_many(&spec, &sh, &roster, &keys[me], &incoming, threads) {
                    pin_received(&mut together, &r);
                }
                assert_eq!(together.hex(), alone.hex(), "{} {kind}, {threads} threads", p.name);
                let mut state = DealingState::new(spec.clone());
                let complaints = state.on_dealings(&sh, &roster, &keys[me], &incoming, threads);
                assert_eq!(complaints.len(), complaints_alone.len());
                for (a, b) in complaints.iter().zip(&complaints_alone) {
                    match (a, b) {
                        (None, None) => {}
                        (Some(a), Some(b)) => {
                            assert!(a.body == b.body && a.signer == b.signer && a.sig == b.sig);
                        }
                        _ => panic!("a complaint in one run only"),
                    }
                }
                // Settle every dealer the same way in both and compare what is left.
                let mut reference = DealingState::new(spec.clone());
                for &(header, env) in &incoming {
                    reference.on_dealing(&sh, &roster, &keys[me], header, env);
                }
                for (k, (_, d)) in dealt.iter().enumerate() {
                    let verdict = dealing::DealerVerdict {
                        qualified: want_kinds[k] != "header-invalid",
                        ..Default::default()
                    };
                    state.settle(&sh, d.header.signer, &verdict);
                    reference.settle(&sh, d.header.signer, &verdict);
                }
                assert_eq!(state.aggregate(), reference.aggregate());
                assert_eq!(state.qualified, reference.qualified);
                assert_eq!(state.without_share, reference.without_share);
            }
            let reversed: Vec<Incoming> = incoming.iter().rev().copied().collect();
            let mut backwards: Vec<_> =
                dealing::receive_many(&spec, &sh, &roster, &keys[me], &reversed, 4);
            backwards.reverse();
            let mut together = Pin::new("received");
            for r in &backwards {
                pin_received(&mut together, r);
            }
            assert_eq!(together.hex(), alone.hex(), "{} {kind}, reversed", p.name);
        }
    }
}
