//! `pqtr-arith` kernels beside the crate-local code they replace, on the
//! shapes the C1 dealing uses: `old` is the code in pqtr-c1, `new` the shared
//! kernel. `tests/equivalence.rs` checks that the two give equal outputs.
use criterion::{BatchSize, criterion_group, criterion_main};
use pqtr_arith::ternary::{self, Accumulator};
use pqtr_arith::zq62::{Factor, Fft62, Ntt62, Zq62};
use pqtr_bench::{CpuTime, Rng};
use pqtr_c1::field::ModCtx;
use pqtr_c1::gauss::ShakeRng;
use pqtr_c1::params::C1Params;
use pqtr_c1::ring::{NttPoly, Poly, RingCtx, primitive_root_of_unity};
use pqtr_c1::shamir::ShamirCtx;
use pqtr_c1::v3s::{Challenge, ChallengeInput, SessionId, SessionKind};
use std::hint::black_box;

type C = criterion::Criterion<CpuTime>;

fn fq(rng: &mut Rng, q: u64, len: usize) -> Vec<u64> {
    (0..len).map(|_| rng.below(q)).collect()
}

fn transforms(c: &mut C) {
    let mut rng = Rng(41);
    let p = C1Params::P_R4096_N2000;
    let (m, zq) = (ModCtx::new(p.q), Zq62::new(p.q));
    let ring = RingCtx::new(p);
    let ntt = Ntt62::new(p.q, p.d, primitive_root_of_unity(m, 2 * p.d as u64));
    let a = fq(&mut rng, p.q, p.d);
    let b2 = fq(&mut rng, p.q, p.d);

    let mut g = c.benchmark_group("arith/mul-4096");
    let factors: Vec<Factor> = a.iter().map(|&w| zq.factor(w)).collect();
    g.bench_function("old-barrett", |b| {
        b.iter(|| {
            a.iter()
                .zip(&b2)
                .fold(0u64, |acc, (&x, &y)| m.add(acc, m.mul(x, y)))
        })
    });
    g.bench_function("new-barrett", |b| {
        b.iter(|| {
            a.iter()
                .zip(&b2)
                .fold(0u64, |acc, (&x, &y)| zq.add(acc, zq.mul(x, y)))
        })
    });
    g.bench_function("new-fixed-factor", |b| {
        b.iter(|| {
            factors
                .iter()
                .zip(&b2)
                .fold(0u64, |acc, (&f, &y)| zq.add(acc, zq.mul_fixed(f, y)))
        })
    });
    g.finish();

    let mut g = c.benchmark_group("arith/ntt-4096");
    let (poly, poly_hat) = (Poly(a.clone()), NttPoly(a.clone()));
    g.bench_function("forward/old", |b| b.iter(|| ring.ntt(black_box(&poly))));
    g.bench_function("forward/new", |b| {
        b.iter_batched_ref(|| a.clone(), |v| ntt.forward(v), BatchSize::SmallInput)
    });
    g.bench_function("inverse/old", |b| {
        b.iter(|| ring.inv_ntt(black_box(&poly_hat)))
    });
    g.bench_function("inverse/new", |b| {
        b.iter_batched_ref(|| a.clone(), |v| ntt.inverse(v), BatchSize::SmallInput)
    });
    g.finish();

    // One coordinate shared among n parties: sample the coefficients, evaluate everywhere.
    let mut g = c.benchmark_group("arith/share-coordinate");
    for (p, n, degree) in [
        (C1Params::P_R4096, 100usize, 33usize),
        (C1Params::P_R4096_N2000, 2000, 666),
    ] {
        let sh = ShamirCtx::new(p.q, n);
        let n_fft = (n + 1).next_power_of_two().max(4);
        let fft = Fft62::new(p.q, n_fft, sh.alphas[0]);
        let coeffs = fq(&mut rng, p.q, degree + 1);
        g.bench_function(format!("n{n}/old-sample-and-evaluate"), |b| {
            b.iter_batched_ref(
                || ShakeRng::from_parts(&[b"bench"]),
                |r| sh.share_with_coeffs(black_box(&coeffs[..1]), degree, r),
                BatchSize::SmallInput,
            )
        });
        g.bench_function(format!("n{n}/sample-only"), |b| {
            b.iter_batched_ref(
                || ShakeRng::from_parts(&[b"bench"]),
                |r| (0..degree).fold(0u64, |acc, _| acc ^ r.next_mod_q(p.q, p.q_bits)),
                BatchSize::SmallInput,
            )
        });
        let mut buf = vec![0u64; n_fft];
        g.bench_function(format!("n{n}/new-evaluate"), |b| {
            b.iter(|| {
                buf[..=degree].copy_from_slice(&coeffs);
                buf[degree + 1..].fill(0);
                fft.evaluate(&mut buf);
                buf[1]
            })
        });
    }
    g.finish();

    // A projection polynomial evaluated at a party's point: 384 rows of degree + 1 coefficients.
    let mut g = c.benchmark_group("arith/evaluate-384-rows");
    for (n, degree) in [(100usize, 33usize), (2000, 666)] {
        let sh = ShamirCtx::new(p.q, n);
        let alpha = sh.alphas[n / 2];
        let v = fq(&mut rng, p.q, 384 * (degree + 1));
        g.bench_function(format!("deg{degree}/old-horner"), |b| {
            b.iter(|| {
                let mut acc = vec![0u64; 384];
                for coeff in v.chunks_exact(384).rev() {
                    for (a, &c) in acc.iter_mut().zip(coeff) {
                        *a = m.add(m.mul(*a, alpha), c);
                    }
                }
                acc
            })
        });
        // The powers of a party's point are the same for every dealing it checks.
        let mut powers = Vec::with_capacity(degree + 1);
        let mut cur = 1u64;
        for _ in 0..=degree {
            powers.push(zq.factor(cur));
            cur = zq.mul(cur, alpha);
        }
        // Row-major copy of the same coefficients: v_rows[j][k].
        let v_rows: Vec<u64> = (0..384)
            .flat_map(|j| (0..=degree).map(move |k| (j, k)))
            .map(|(j, k)| v[k * 384 + j])
            .collect();
        g.bench_function(format!("deg{degree}/new-power-table"), |b| {
            b.iter(|| {
                v_rows
                    .chunks_exact(degree + 1)
                    .map(|row| zq.dot_fixed(&powers, row))
                    .collect::<Vec<u64>>()
            })
        });
    }
    g.finish();
}

fn projections(c: &mut C) {
    let mut rng = Rng(42);
    let p = C1Params::P_R4096_N2000;
    let (m, zq) = (ModCtx::new(p.q), Zq62::new(p.q));
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 1,
        epoch: 1,
        pool: 0,
    };
    let (rows, dim) = (384usize, 2 * p.d);

    let mut g = c.benchmark_group("arith/challenge-384x8192");
    g.sample_size(10);
    let mut ctr = 0u64;
    g.bench_function("expand/old", |b| {
        b.iter(|| {
            ctr += 1;
            let mut root = [0u8; 32];
            root[..8].copy_from_slice(&ctr.to_le_bytes());
            Challenge::derive(&ChallengeInput {
                session: &session,
                block: 0,
                dealer: 1,
                root: &root,
                rows,
                dim,
            })
        })
    });
    let new_expand = |seed: u64| {
        let mut stream = ShakeRng::from_parts(&[b"c1v2/H_R/expand", &seed.to_le_bytes()]);
        let mut mat = vec![0i8; rows * dim];
        let mut packed = vec![0u8; dim.div_ceil(4)];
        for row in mat.chunks_exact_mut(dim) {
            stream.fill_bytes(&mut packed);
            ternary::unpack_row(&packed, row);
        }
        mat
    };
    g.bench_function("expand/new", |b| {
        b.iter(|| {
            ctr += 1;
            new_expand(ctr)
        })
    });
    // Four matrices at once, as a validator can expand the challenges of four
    // dealings: the same rows, from four streams squeezed side by side.
    // The figure is for all four.
    g.bench_function("expand/new-four-lanes", |b| {
        use pqtr_core::shake_lanes::{ShakeLanes, framed};
        b.iter(|| {
            let inputs: Vec<Vec<u8>> = (0..4u64)
                .map(|l| {
                    ctr += 1;
                    framed(&[b"c1v2/H_R/expand", &(ctr + l).to_le_bytes()])
                })
                .collect();
            let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
            let mut lanes = ShakeLanes::new(&refs);
            let mut mats = vec![vec![0i8; rows * dim]; 4];
            let mut packed = vec![vec![0u8; dim.div_ceil(4)]; 4];
            for r in 0..rows {
                let mut outs: Vec<&mut [u8]> =
                    packed.iter_mut().map(|v| v.as_mut_slice()).collect();
                lanes.fill(&mut outs);
                for (m, p) in mats.iter_mut().zip(&packed) {
                    ternary::unpack_row(p, &mut m[r * dim..(r + 1) * dim]);
                }
            }
            mats
        })
    });
    g.bench_function("expand/stream-only", |b| {
        b.iter(|| {
            let mut stream = ShakeRng::from_parts(&[b"c1v2/H_R/expand", &[0u8; 32]]);
            let mut packed = vec![0u8; dim.div_ceil(4)];
            (0..rows).fold(0u8, |acc, _| {
                stream.fill_bytes(&mut packed);
                acc ^ packed[0]
            })
        })
    });
    let root = [9u8; 32];
    let ch = Challenge::derive(&ChallengeInput {
        session: &session,
        block: 0,
        dealer: 1,
        root: &root,
        rows,
        dim,
    });
    let mat: Vec<i8> = (0..rows).flat_map(|j| ch.row(j).to_vec()).collect();
    let x = fq(&mut rng, p.q, dim);
    assert_eq!(ternary::apply(zq, &mat, dim, &x), ch.apply_mod_q(m, &x));
    g.bench_function("apply/old", |b| b.iter(|| ch.apply_mod_q(m, black_box(&x))));
    g.bench_function("apply/new", |b| {
        b.iter(|| ternary::apply(zq, &mat, dim, black_box(&x)))
    });
    g.finish();

    // The dealer's projections of every coefficient vector, on a slice of the real shape:
    // 384 rows, 256 of the 8192 columns, and the full number of coefficient vectors.
    let mut g = c.benchmark_group("arith/project-coefficients");
    g.sample_size(10);
    let cols = 256usize;
    let sub: Vec<i8> = (0..rows).flat_map(|j| ch.row(j)[..cols].to_vec()).collect();
    let sub_ch = SubMatrix { mat: &sub, cols };
    for width in [34usize, 667] {
        // coeffs[c][k]: coefficient k of coordinate c.
        let coeffs: Vec<Vec<u64>> = (0..cols).map(|_| fq(&mut rng, p.q, width)).collect();
        // The layout the dealer has today: high[k][c].
        let by_degree: Vec<Vec<u64>> = (0..width)
            .map(|k| coeffs.iter().map(|v| v[k]).collect())
            .collect();
        g.bench_function(format!("{width}-vectors-x-{cols}-cols/old"), |b| {
            b.iter(|| {
                by_degree
                    .iter()
                    .map(|x| sub_ch.apply_old(m, x))
                    .collect::<Vec<_>>()
            })
        });
        g.bench_function(
            format!("{width}-vectors-x-{cols}-cols/new-per-vector"),
            |b| {
                b.iter(|| {
                    by_degree
                        .iter()
                        .map(|x| ternary::apply(zq, &sub, cols, x))
                        .collect::<Vec<_>>()
                })
            },
        );
        g.bench_function(
            format!("{width}-vectors-x-{cols}-cols/new-accumulator"),
            |b| {
                b.iter(|| {
                    let mut acc = Accumulator::new(zq, rows, width);
                    for (c, vals) in coeffs.iter().enumerate() {
                        acc.feed((0..rows).map(|j| sub[j * cols + c]), vals);
                    }
                    acc.into_rows()
                })
            },
        );
    }
    g.finish();
}

/// `Challenge::apply_mod_q` of pqtr-c1, word for word, on a matrix with fewer columns than a
/// real challenge has (a `Challenge` cannot be built from parts).
struct SubMatrix<'a> {
    mat: &'a [i8],
    cols: usize,
}

impl SubMatrix<'_> {
    fn apply_old(&self, m: ModCtx, x: &[u64]) -> Vec<u64> {
        let dim = self.cols;
        let mut limbs = [
            vec![0i32; dim],
            vec![0i32; dim],
            vec![0i32; dim],
            vec![0i32; dim],
        ];
        for (c, &v) in x.iter().enumerate() {
            limbs[0][c] = (v & 0xffff) as i32;
            limbs[1][c] = ((v >> 16) & 0xffff) as i32;
            limbs[2][c] = ((v >> 32) & 0xffff) as i32;
            limbs[3][c] = ((v >> 48) & 0xffff) as i32;
        }
        let mut out = Vec::with_capacity(self.mat.len() / dim);
        for row in self.mat.chunks_exact(dim) {
            let mut total = 0i128;
            for (k, limb) in limbs.iter().enumerate() {
                let mut acc = 0i32;
                for (&r, &l) in row.iter().zip(limb.iter()) {
                    acc += (r as i32) * l;
                }
                total += (acc as i128) << (16 * k);
            }
            out.push(if total >= 0 {
                m.reduce_u128(total as u128)
            } else {
                m.neg(m.reduce_u128((-total) as u128))
            });
        }
        out
    }
}

/// One V3S block of a Prep dealing end to end: the pqtr-c1 prover and check, and the same
/// functions on the shared kernels (equal outputs, `tests/equivalence.rs`).
fn v3s_block(c: &mut C) {
    use pqtr_bench::fast_v3s;
    use pqtr_c1::gauss::GaussianSampler;
    use pqtr_c1::v3s::{self, V3sSpec};
    let mut g = c.benchmark_group("arith/v3s-block");
    g.sample_size(10);
    let p = C1Params::P_R4096;
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 1,
        epoch: 1,
        pool: 0,
    };
    for (n, degree) in [(100usize, 33usize)] {
        let sh = ShamirCtx::new(p.q, n);
        let domain = fast_v3s::share_domain(&sh);
        let spec = V3sSpec {
            rows: 384,
            dim: 2 * p.d,
            sigma_deal: p.sigma_p_deal,
            degree,
        };
        let mut r = ShakeRng::from_parts(&[b"bench-v3s-block"]);
        let secret = GaussianSampler::new(spec.sigma_deal).sample_vec_mod_q(sh.m, spec.dim, &mut r);
        let y = GaussianSampler::new(v3s::sigma_y(spec.rows, spec.dim, spec.sigma_deal))
            .sample_vec_mod_q(sh.m, spec.rows, &mut r);
        g.bench_function(format!("deal/n{n}/old"), |b| {
            b.iter_batched_ref(
                || ShakeRng::from_parts(&[b"bench-v3s-rng"]),
                |r| v3s::deal_with_blinding(&spec, &sh, &session, 0, 1, black_box(&secret), &y, r),
                BatchSize::SmallInput,
            )
        });
        g.bench_function(format!("deal/n{n}/new"), |b| {
            b.iter_batched_ref(
                || ShakeRng::from_parts(&[b"bench-v3s-rng"]),
                |r| {
                    fast_v3s::deal_with_blinding(
                        &spec,
                        &sh,
                        &domain,
                        &session,
                        0,
                        1,
                        black_box(&secret),
                        &y,
                        r,
                    )
                },
                BatchSize::SmallInput,
            )
        });
        let (proof, openings) =
            v3s::deal_with_blinding(&spec, &sh, &session, 0, 1, &secret, &y, &mut r);
        let party = n / 2;
        g.bench_function(format!("verify-share/n{n}/old"), |b| {
            b.iter(|| {
                v3s::verify_share(
                    &spec,
                    &sh,
                    &session,
                    0,
                    1,
                    party,
                    black_box(&proof),
                    &openings[party],
                )
                .unwrap()
            })
        });
        g.bench_function(format!("verify-share/n{n}/new"), |b| {
            b.iter(|| {
                fast_v3s::verify_share(
                    &spec,
                    &sh,
                    &session,
                    0,
                    1,
                    party,
                    black_box(&proof),
                    &openings[party],
                )
                .unwrap()
            })
        });
    }
    g.finish();
}

/// `Zq32` beside the pqtr-mpc (GF(3329)) and pqtr-tske (q = 737281) code it
/// can replace: `old` is the crate's code, `new` the kernel.
fn small_fields(c: &mut C) {
    use pqtr_arith::zq32::{Fft32, Ntt32, Zq32};
    use pqtr_mpc::field::F;
    let mut rng = Rng(43);
    let mut g = c.benchmark_group("arith/gf3329");
    let ntt = Ntt32::new(3329, 256, 7, 17);
    let a: Vec<u32> = (0..256).map(|_| rng.below(3329) as u32).collect();
    let a_f: Vec<F> = a.iter().map(|&x| F(x as u16)).collect();
    g.bench_function("ntt-256/old", |b| {
        b.iter_batched_ref(
            || a_f.clone(),
            |v| pqtr_mpc::ring::ntt(v),
            BatchSize::SmallInput,
        )
    });
    g.bench_function("ntt-256/new", |b| {
        b.iter_batched_ref(|| a.clone(), |v| ntt.forward(v), BatchSize::SmallInput)
    });
    g.bench_function("inverse-256/old", |b| {
        b.iter_batched_ref(
            || a_f.clone(),
            |v| pqtr_mpc::ring::inverse(v),
            BatchSize::SmallInput,
        )
    });
    g.bench_function("inverse-256/new", |b| {
        b.iter_batched_ref(|| a.clone(), |v| ntt.inverse(v), BatchSize::SmallInput)
    });
    let zq = Zq32::new(3329);
    for (n, degree) in [(100usize, 33usize), (2000, 666)] {
        let points: Vec<F> = (1..=n as u16).map(F).collect();
        let factors: Vec<_> = points.iter().map(|x| zq.factor(x.0 as u32)).collect();
        let coeffs: Vec<u32> = (0..=degree).map(|_| rng.below(3329) as u32).collect();
        let coeffs_f: Vec<F> = coeffs.iter().map(|&x| F(x as u16)).collect();
        g.bench_function(format!("share-n{n}-deg{degree}/old"), |b| {
            b.iter(|| {
                pqtr_mpc::sharing::shamir_shares(coeffs_f[0], black_box(&coeffs_f[1..]), &points)
            })
        });
        g.bench_function(format!("share-n{n}-deg{degree}/new"), |b| {
            b.iter(|| {
                let mut acc = vec![0u32; n];
                for &c in black_box(&coeffs).iter().rev() {
                    zq.horner_step(&mut acc, &factors, c);
                }
                acc
            })
        });
    }
    g.finish();

    #[cfg(feature = "tske")]
    {
        use pqtr_tske::field::root_of_unity;
        use pqtr_tske::params::{N, Q};
        use pqtr_tske::shamir::Domain;
        let mut g = c.benchmark_group("arith/zq737281");
        let ntt = Ntt32::new(Q, N, N.trailing_zeros(), root_of_unity(2 * N as u64));
        let a: Vec<u32> = (0..N).map(|_| rng.below(Q as u64) as u32).collect();
        let a_arr: [u32; N] = a.as_slice().try_into().unwrap();
        g.bench_function("ntt-256/old", |b| {
            b.iter_batched_ref(|| a_arr, |v| pqtr_tske::ring::ntt(v), BatchSize::SmallInput)
        });
        g.bench_function("ntt-256/new", |b| {
            b.iter_batched_ref(|| a.clone(), |v| ntt.forward(v), BatchSize::SmallInput)
        });
        g.bench_function("intt-256/old", |b| {
            b.iter_batched_ref(
                || a_arr,
                |v| pqtr_tske::ring::intt(v),
                BatchSize::SmallInput,
            )
        });
        g.bench_function("intt-256/new", |b| {
            b.iter_batched_ref(|| a.clone(), |v| ntt.inverse(v), BatchSize::SmallInput)
        });
        let zq = Zq32::new(Q);
        g.bench_function("mul-256/old", |b| {
            b.iter(|| pqtr_tske::ring::poly_mul_hat(black_box(&a_arr), &a_arr))
        });
        g.bench_function("mul-256/new", |b| {
            b.iter_batched_ref(|| a.clone(), |v| zq.mul_lanes(v, &a), BatchSize::SmallInput)
        });
        for n in [100usize, 2000] {
            let domain = Domain::new(n);
            let fft = Fft32::new(Q, domain.size, root_of_unity(domain.size as u64));
            let coeffs: Vec<u32> = (0..=n / 3).map(|_| rng.below(Q as u64) as u32).collect();
            let mut buf = vec![0u32; domain.size];
            g.bench_function(format!("eval-all-n{n}/old"), |b| {
                b.iter(|| domain.eval_all(black_box(&coeffs), &mut buf))
            });
            g.bench_function(format!("eval-all-n{n}/new"), |b| {
                b.iter(|| {
                    buf[..coeffs.len()].copy_from_slice(black_box(&coeffs));
                    buf[coeffs.len()..].fill(0);
                    fft.evaluate(&mut buf)
                })
            });
        }
        g.finish();
    }
}

criterion_group! {
    name = benches;
    config = pqtr_bench::criterion();
    targets = transforms, projections, v3s_block, small_fields
}
criterion_main!(benches);
