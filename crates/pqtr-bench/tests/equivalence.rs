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
use pqtr_c1::v3s::{Challenge, SessionId, SessionKind, V3sOpening, V3sProof};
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

/// The matrix `Challenge::derive` expands from a seed, by one scalar SHAKE256 stream.
fn expand(seed: &[u8; 32], rows: usize, dim: usize) -> Vec<i8> {
    let mut stream = ShakeRng::from_parts(&[b"c1v3/H_R/expand", seed]);
    let mut mat = vec![0i8; rows * dim];
    let mut packed = vec![0u8; dim.div_ceil(4)];
    for row in mat.chunks_exact_mut(dim) {
        stream.fill_bytes(&mut packed);
        ternary::unpack_row(&packed, row);
    }
    mat
}

#[test]
fn challenge_expansion_and_projection_match_c1() {
    let mut rng = Rng(4);
    for (p, rows, dim) in [
        (C1Params::TOY_D256, 384usize, 512usize),
        (C1Params::P_R4096, 384, 4096),
        (C1Params::P_R4096_N2000, 384, 8192),
        (C1Params::P_R4096, 5, 1001),
    ] {
        let zq = Zq62::new(p.q);
        let seed: [u8; 32] = rng.bytes();
        let theirs = Challenge::derive(&seed, rows, dim);
        let ours = expand(&seed, rows, dim);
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

// `Zq32` at q = 737281 (the ring transform, products in the transform domain,
// evaluation on the share domain) and the ternary kernels at 20 bits are what
// pqtr-tske itself calls since 2026-12-22. They are compared with the code they
// replaced in `crates/pqtr-tske/src/tests_kernels.rs`, which keeps that code.

/// Four, or any number of, challenges expanded side by side with batched SHAKE256 give the
/// matrices `Challenge::derive` gives one at a time.
#[test]
fn challenges_expanded_side_by_side_match_c1() {
    use pqtr_core::shake_lanes::{ShakeLanes, framed};
    let mut rng = Rng(9);
    for (rows, dim) in [(384usize, 512usize), (384, 4096), (384, 8192), (7, 1001)] {
        for count in [1usize, 2, 3, 4, 5, 9] {
            let seeds: Vec<[u8; 32]> = (0..count).map(|_| rng.bytes()).collect();
            let streams: Vec<Vec<u8>> = seeds
                .iter()
                .map(|seed| framed(&[b"c1v3/H_R/expand", seed]))
                .collect();
            let refs: Vec<&[u8]> = streams.iter().map(|s| s.as_slice()).collect();
            let mut lanes = ShakeLanes::new(&refs);
            let theirs: Vec<_> = seeds
                .iter()
                .map(|seed| Challenge::derive(seed, rows, dim))
                .collect();
            let mut packed = vec![vec![0u8; dim.div_ceil(4)]; count];
            let mut row = vec![0i8; dim];
            for j in 0..rows {
                let mut outs: Vec<&mut [u8]> =
                    packed.iter_mut().map(|b| b.as_mut_slice()).collect();
                lanes.fill(&mut outs);
                for (l, bytes) in packed.iter().enumerate() {
                    ternary::unpack_row(bytes, &mut row);
                    assert_eq!(
                        theirs[l].row(j),
                        &row[..],
                        "{rows}x{dim}, lane {l} of {count}"
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Outputs of pqtr-c1 fixed by digest.
//
// The `transform/` and `share/` digests in `PINNED` were produced by pqtr-c1 while it had its
// own transform and sharing code (the commit that added them ran these tests on that code,
// beside direct comparisons of it with the kernels). The crate calls the kernels now: an equal
// digest is an equal sequence of bytes.
//
// The `challenge/`, `v3s/` and `dealing/` digests were recorded again with the small dealing
// proof (docs/c1/v2/small-dealing-proof.md section 10): the proof, the openings, the header
// digest and every challenge derivation changed, so no earlier value could carry over. They
// fix the bytes of that proof from then on. What ties them to the earlier code is the
// unchanged table of expected verdicts in `dealings_checked_together_match_one_at_a_time`.
// The `dealing/` digests were recorded again with `usable.md` E2 to E5 (2026-12-22): envelope
// keys from the per-pair ratchet, the key commitments in the header, the hash-based DEM as the
// envelope cipher, `Open` with the committed key. The `challenge/` and `v3s/` digests did not
// move (the proof is unchanged); the table of verdicts is unchanged and passes.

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
    assert_eq!(
        wrong, 0,
        "outputs differ from the pinned digests (printed above)"
    );
}

#[rustfmt::skip]
const PINNED: &[(&str, &str)] = &[
    ("challenge/384x512", "2149866cdf6e0307f96bc0b9a07065108eece6132c8aa9d01ae355046b0937f5"),
    ("challenge/384x4096", "715dfbadb9cd29408e9ecd78933cd0af6c606f93e9caa2970fd257009e4a2c1d"),
    ("challenge/384x8192", "12e11c1e8f5f8c0aecd5f91792d95ce5b740aad4a77d9123e95811fabaf47a5f"),
    ("challenge/5x1001", "92c63145da5c5dd0ac39a7230de78a8ecb76da1914e6acba20da32d590c41091"),
    ("dealing/TOY-D256/n7/dkg/honest", "384b26ed16cb11e69d34a5eb1ac9990cdb6f01978e50380ba0f3ed07ae1b5022"),
    ("dealing/TOY-D256/n7/dkg/one-wrong-share", "2c1ad7f78e8f09ec5ca9d32787e5d5cbcebc45444fc1c86af0f01f90e2a0bce5"),
    ("dealing/TOY-D256/n7/prep/honest", "d75620d7b55e7d4ef203f18abec0ea9eb5777dd422ef7c97dae43070c84f645c"),
    ("dealing/TOY-D256/n7/prep/one-wrong-share", "b05215b7fa4d2311a1720be62c9a799a54abbc51873961db402345f6ee5df69c"),
    ("dealing/P-R4096/n10/dkg/honest", "1f3f95bd9b6f10a5ef71adcf7a7dff43a06470918231b36abeba7f728d95e487"),
    ("dealing/P-R4096/n10/dkg/one-wrong-share", "9e0710e320d1e90a866f083c9f4862671639bcd603b93a8748caf496e2d45c7a"),
    ("dealing/P-R4096/n10/prep/honest", "0693a08750e8283da91b7289d755696a7b95e4d59002f0843a1f1befc73d4a14"),
    ("dealing/P-R4096/n10/prep/one-wrong-share", "e9cfbe71c550f7cf5472956d5c1f88d28e5b6d35637d1eaf2ae276590a279171"),
    ("dealing/P-R4096-N2000/n13/dkg/honest", "5edee6dce3836d04b25a6d4e68238dceb5d47ea4c7077e1a25117043fd3c60d8"),
    ("dealing/P-R4096-N2000/n13/dkg/one-wrong-share", "1d13bb6a6c0e76070f41261cdefa879466cc5137c2fb1ddab48e159ffda67263"),
    ("dealing/P-R4096-N2000/n13/prep/honest", "e276fe4d1478d49fcff27eab7d6a96c24c08e34f68aca36c9f69f43ec2a949d2"),
    ("dealing/P-R4096-N2000/n13/prep/one-wrong-share", "486a50c69d813d668e0222ab1368ceec0a5ff54d2b5d299392a4f7f409a23ad1"),
    ("share/TOY-D256/n4/deg1", "31a56b235028a1b1f667a0eb1b3fae0e1a9e89891eea11b3ea7338275297760f"),
    ("share/P-R4096/n10/deg3", "f4baf5bfbec0ca1a0f9bd7f8fe910770b573edd19fb8e205ef0db27e36bfcc94"),
    ("share/P-R4096/n100/deg33", "073eac4675b88698ae5c0f3f1ee541cbc3e3832c3ebf3da4d6d89f78824b41dd"),
    ("share/P-R4096/n100/deg66", "82f364066c7c1ea1dafccd8dd41dd8efa1a7d9b79110ed79d1e38aa2126d8e7f"),
    ("share/P-R4096-N2000/n2000/deg666", "e4865847f46de4e88437c32f9258c2bea3ef77bfb03d4af7e7d097b8d0968e44"),
    ("transform/TOY-D256", "db2bea6b3f772188a51f51cdc66d3b3504409395e69e89e0fc9f5f5e0113fa83"),
    ("transform/P-R4096", "46675f9e4bb3ccd6ca172e67071ad9bd6fd20ca98c21ee5486911aed92bf34b5"),
    ("transform/P-R4096-N2000", "92213f3ed36884bbeaa2a3f3d7bf8cf8c3328916e033bf38afb7bb62ab83dc06"),
    ("v3s/TOY-D256/n7/deg2/dim512/honest", "ffee29503109973d8b97e15d452644e358555b812f7919c36f7a853acc078c7b"),
    ("v3s/TOY-D256/n7/deg2/dim512/one-wrong-share", "7cf01838f353a1291960963bbc4b1b088e500f978b79d34f2399486e75d7e4be"),
    ("v3s/P-R4096/n40/deg13/dim300/honest", "3891597ed6e0c082a75d44d20c1388b0d2e6707498032db9a5047715d9cec50f"),
    ("v3s/P-R4096/n40/deg13/dim300/one-wrong-share", "5dc20db845d5dbc9edf4d8387447f17cfc11eab2c1af0c273a78f714d524bfe6"),
    ("v3s/P-R4096/n100/deg33/dim4096/honest", "987afeb830ed7d74f3c3353b46d9331fce5c0526d808d8f9f0c37a5f39d86afe"),
    ("v3s/P-R4096/n100/deg33/dim4096/one-wrong-share", "7deb07a13294640551a264fcf3778a5b89dcb043c0b3b4950886eda0efb05643"),
    ("v3s/P-R4096-N2000/n130/deg43/dim8192/honest", "3762d67289aeeaf0e52526702205e5589ce78f4f7257f8b0a26bc8102e18e63b"),
    ("v3s/P-R4096-N2000/n130/deg43/dim8192/one-wrong-share", "ae51f161c91af97cc137eb903121264e5e0e3ca28e30163826ea364e8ad05feb"),
    ("v3s/P-R4096-N2000/n2000/deg666/dim8192/honest", "80749f185860715356fa7b35947e2b8b7ae581dffb4be44dc867d35809954711"),
    ("v3s/P-R4096-N2000/n2000/deg666/dim8192/one-wrong-share", "257d99ce2a1a4e7edf622ba8b472da66ed288c46913a91dcea741f2f5d0dc62a"),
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
        // The matrix of block 0 of a dealing, from the statement a receiver computes.
        let root: [u8; 32] = rng.bytes();
        let blocks = [pqtr_c1::v3s::V3sSpec {
            rows,
            dim,
            sigma_deal: 1.0,
            degree: 3,
        }];
        let shape = pqtr_c1::v3s::Shape {
            session: &session,
            blocks: &blocks,
            masked: 5,
            projected: pqtr_c1::v3s::PROJECTED,
        };
        let sh = ShamirCtx::new(C1Params::P_R4096.q, 10);
        let statement = shape.statement(&sh, 7, &root);
        let g_digest = pqtr_c1::v3s::g_digest(&[1, 2, 3]);
        let seed = pqtr_c1::v3s::matrix_seed(&statement, &g_digest, 0);
        let ch = Challenge::derive(&seed, rows, dim);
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
    for (x, y) in o.x_shares.iter().zip(&o.y_shares) {
        pin.u64s(x).u64s(y);
    }
    pin.u64s(&o.m_share)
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
    use pqtr_c1::v3s::{self, Cheat, Shape, V3sError, V3sSpec};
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
        let (dealer, victim) = (n / 2, n / 3);
        let secrets = vec![GaussianSampler::new(spec.sigma_deal).sample_vec_mod_q(
            sh.m,
            dim,
            &mut ShakeRng::from_parts(&[b"pin/secret"]),
        )];
        let ys = vec![elements(&mut rng, p.q, spec.rows)];
        let seed: [u8; 32] = rng.bytes();
        let blocks = [spec];
        let shape = Shape {
            session: &session,
            blocks: &blocks,
            masked: v3s::masked_combinations(
                n,
                degree,
                p.q,
                dim + spec.rows,
                v3s::COMBINATION_TAIL_BITS,
            ),
            projected: v3s::PROJECTED,
        };
        let tamper = |_block: usize, shares: &mut [Vec<u64>]| {
            shares[victim][dim - 1] = (shares[victim][dim - 1] + 1) % p.q;
        };
        type Tamper<'a> = &'a dyn Fn(usize, &mut [Vec<u64>]);
        let dealers: [(&str, Option<Tamper>); 2] =
            [("honest", None), ("one-wrong-share", Some(&tamper))];
        for (label, tamper) in dealers {
            let mut stream = ShakeRng::from_parts(&[b"pin/deal", &seed]);
            let cheat = Cheat {
                blindings: Some(&ys),
                tamper,
                ..Cheat::default()
            };
            let (proof, openings) =
                v3s::deal_cheating(&shape, &sh, dealer, &secrets, &cheat, &mut stream);
            let mut pin = Pin::new("v3s");
            pin.bytes(&proof.root).u64s(&proof.g);
            for part in &proof.blocks {
                pin.u64s(&part.v0).u64s(&part.u);
            }
            for o in &openings {
                pin_opening(&mut pin, o);
            }
            pin.u64s(&[stream.next_u64()]);
            let mut verdicts = Vec::new();
            for party in [0, victim, n - 1] {
                let good = &openings[party];
                let mut check = |proof: &V3sProof, o: &V3sOpening| {
                    let v = v3s::verify_share(&shape, &sh, dealer, party, proof, o);
                    verdicts.push(match v {
                        Ok(()) => 0u8,
                        Err(V3sError::Malformed) => 1,
                        Err(V3sError::NormBoundExceeded) => 2,
                        Err(V3sError::InvalidMerkleOpening) => 3,
                        Err(V3sError::ProjectionMismatch) => 4,
                        Err(V3sError::CombinationMismatch) => 5,
                    });
                    v
                };
                let honest_share = label == "honest" || party != victim;
                assert_eq!(check(&proof, good).is_ok(), honest_share);
                let mut bad = good.clone();
                bad.x_shares[0][dim / 3] = (bad.x_shares[0][dim / 3] + 1) % p.q;
                assert!(check(&proof, &bad).is_err());
                let mut bad = good.clone();
                bad.y_shares[0][5] = (bad.y_shares[0][5] + p.q - 1) % p.q;
                assert!(check(&proof, &bad).is_err());
                let mut bad = good.clone();
                bad.salt[0] ^= 1;
                assert!(check(&proof, &bad).is_err());
                let mut bad = good.clone();
                bad.x_shares[0][0] = p.q;
                assert!(check(&proof, &bad).is_err());
                let mut bad = good.clone();
                bad.y_shares[0].pop();
                assert!(check(&proof, &bad).is_err());
                assert!(check(&proof, &openings[(party + 1) % n]).is_err());
                let mut bad_proof = proof.clone();
                let last = bad_proof.blocks[0].u.len() - 1;
                bad_proof.blocks[0].u[last] = (bad_proof.blocks[0].u[last] + 1) % p.q;
                assert!(check(&bad_proof, good).is_err());
                let mut bad_proof = proof.clone();
                bad_proof.g[7] = (bad_proof.g[7] + 1) % p.q;
                assert!(check(&bad_proof, good).is_err());
                let mut bad_proof = proof.clone();
                bad_proof.blocks[0].v0[7] = (bad_proof.blocks[0].v0[7] + 1) % p.q;
                assert!(check(&bad_proof, good).is_err());
                let mut bad = good.clone();
                bad.m_share[0] = (bad.m_share[0] + 1) % p.q;
                assert!(check(&proof, &bad).is_err());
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
                    dealing::deal(&spec, &sh, &keys[dealer], &secrets, None, &mut stream)
                } else {
                    let cheat = Cheat {
                        tamper: Some(&tamper),
                        ..Cheat::default()
                    };
                    dealing::deal_cheating(&spec, &sh, &keys[dealer], &secrets, &cheat, &mut stream)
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
                        Received::Complain(ComplaintKind::Open { ct, key, .. }) => {
                            pin.bytes(b"open").bytes(&ct).bytes(&key);
                            complaints.push(i);
                        }
                        Received::Complain(ComplaintKind::KeyMismatch) => {
                            pin.bytes(b"key-mismatch");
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
                let want = if label == "honest" {
                    vec![]
                } else {
                    vec![victim]
                };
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
        Received::Complain(ComplaintKind::Open { ct, env_path, key }) => {
            pin.bytes(b"open")
                .bytes(ct)
                .bytes(&env_path.index.to_le_bytes())
                .bytes(key);
        }
        Received::Complain(ComplaintKind::KeyMismatch) => {
            pin.bytes(b"key-mismatch");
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
                "none",
                "share-first-block",
                "none",
                "share-last-block",
                "no-envelope",
                "none",
                "other-envelope",
                "forged-header",
                "none",
                "garbled-envelope",
                "blinding-share",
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
                    tamper: Some(&tamper),
                    ..Cheat::default()
                };
                let mut d = if fault.starts_with("share-") {
                    dealing::deal_cheating(&spec, &sh, &keys[dealer], &secrets, &cheat, &mut stream)
                } else {
                    dealing::deal(&spec, &sh, &keys[dealer], &secrets, None, &mut stream)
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
                        // again under the envelope key, as only the dealer can.
                        let mut mine = d.openings[me].clone();
                        mine.y_shares[0][3] = (mine.y_shares[0][3] + 1) % p.q;
                        let ct = dealing::seal_opening(
                            &spec,
                            &dealing::send_key(&keys[dealer], &spec.session, me).unwrap(),
                            dealer,
                            me,
                            &mine,
                        );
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
                assert_eq!(
                    together.hex(),
                    alone.hex(),
                    "{} {kind}, {threads} threads",
                    p.name
                );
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
