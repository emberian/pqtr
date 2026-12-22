//! The dealing proof on its own (`docs/c1/v2/small-dealing-proof.md` §6, `model.py`): what an
//! honest dealing satisfies, which party rejects each kind of malformed dealing and with which
//! verdict, what the challenges are bound to, and what the masked combinations exclude.

use crate::dealproof::{
    self as dp, COMBINATION_TAIL_BITS, Cheat, DealtShare, MatrixRows, Opening, PROJECTED,
    PartyPoint, Proof, ProofError, Shape, masked_combinations,
};
use crate::field::ModCtx;
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::params::C1Params;
use crate::shamir::ShamirCtx;
use crate::v3s::{SessionId, SessionKind, V3sSpec};
use pqtr_core::Hash;

const SESSION: SessionId = SessionId {
    kind: SessionKind::Prep,
    chain: 1,
    epoch: 4,
    pool: 7,
};
const DEALER: usize = 3;
const Q61: u64 = C1Params::P_R4096.q;
const Q62: u64 = C1Params::P_R4096_N2000.q;

/// A dealing shape with its sharing context.
struct Fixture {
    shamir: ShamirCtx,
    blocks: Vec<V3sSpec>,
    masked: usize,
    projected: usize,
}

impl Fixture {
    /// `t1` by the protocol's rule.
    fn new(q: u64, n: usize, f: usize, dims: &[usize], rows: usize, sigma: f64) -> Self {
        Self::over(ShamirCtx::new(q, n), f, dims, rows, sigma)
    }

    fn over(shamir: ShamirCtx, f: usize, dims: &[usize], rows: usize, sigma: f64) -> Self {
        let (q, n) = (shamir.m.q, shamir.n);
        let blocks: Vec<V3sSpec> = dims
            .iter()
            .map(|&dim| V3sSpec {
                rows,
                dim,
                sigma_deal: sigma,
                degree: f,
            })
            .collect();
        let coords = dims.iter().map(|d| d + rows).sum();
        Self {
            shamir,
            blocks,
            masked: masked_combinations(n, f, q, coords, COMBINATION_TAIL_BITS),
            projected: PROJECTED,
        }
    }

    fn shape(&self) -> Shape<'_> {
        Shape {
            session: &SESSION,
            blocks: &self.blocks,
            masked: self.masked,
            projected: self.projected,
        }
    }

    fn m(&self) -> ModCtx {
        self.shamir.m
    }

    fn n(&self) -> usize {
        self.shamir.n
    }

    fn secrets(&self, rng: &mut ShakeRng) -> Vec<Vec<u64>> {
        self.blocks
            .iter()
            .map(|b| GaussianSampler::new(b.sigma_deal).sample_vec_mod_q(self.m(), b.dim, rng))
            .collect()
    }

    /// Every party's verdict on its own opening, public check included.
    fn verdicts(&self, proof: &Proof, openings: &[Opening]) -> Vec<Result<(), ProofError>> {
        (0..self.n())
            .map(|p| {
                dp::verify_opening(&self.shape(), &self.shamir, DEALER, p, proof, &openings[p])
            })
            .collect()
    }

    /// The challenges of a proof, derived as a receiver derives them.
    fn challenges(&self, proof: &Proof) -> Challenges {
        let shape = self.shape();
        let statement = shape.statement(&self.shamir, DEALER, &proof.root);
        let gammas = dp::combination_points(self.m(), &statement, self.masked);
        let dg = dp::g_digest(&proof.g);
        let mut matrices = Vec::new();
        let mut ds = Vec::new();
        for (b, block) in self.blocks.iter().enumerate() {
            let mut rows = MatrixRows::new(&[dp::matrix_seed(&statement, &dg, b)], block.dim);
            matrices.push((0..block.rows).map(|_| rows.next_rows().to_vec()).collect());
            ds.push(dp::projection_challenge(
                self.m(),
                &statement,
                &dg,
                b,
                &proof.blocks[b].v0,
                self.projected,
            ));
        }
        Challenges {
            gammas,
            matrices,
            ds,
        }
    }
}

struct Challenges {
    gammas: Vec<u64>,
    /// `matrices[block][row][column]`.
    matrices: Vec<Vec<Vec<i8>>>,
    /// `ds[block][c * rows + r]`.
    ds: Vec<Vec<u64>>,
}

fn statement_of(shape: &Shape, shamir: &ShamirCtx, dealer: usize, root: &Hash) -> Hash {
    shape.statement(shamir, dealer, root)
}

/// `m_c + sum_{j=1..M} gamma^j z_j`, term by term.
fn naive_combination(m: ModCtx, gamma: u64, o: &Opening, c: usize) -> u64 {
    let mut power = 1u64;
    let mut acc = o.m_share.get(c).copied().unwrap_or(0);
    for (x, y) in o.x_shares.iter().zip(&o.y_shares) {
        for &z in x.iter().chain(y) {
            power = m.mul(power, gamma);
            acc = m.add(acc, m.mul(power, z));
        }
    }
    acc
}

/// `R x + y`, term by term.
fn naive_projection(m: ModCtx, matrix: &[Vec<i8>], x: &[u64], y: &[u64]) -> Vec<u64> {
    matrix
        .iter()
        .zip(y)
        .map(|(row, &yy)| {
            let mut acc = yy;
            for (&r, &v) in row.iter().zip(x) {
                acc = match r {
                    1 => m.add(acc, v),
                    -1 => m.sub(acc, v),
                    _ => acc,
                };
            }
            acc
        })
        .collect()
}

fn dot(m: ModCtx, a: &[u64], b: &[u64]) -> u64 {
    a.iter()
        .zip(b)
        .fold(0, |acc, (&x, &y)| m.add(acc, m.mul(x, y)))
}

/// Whether the values of `parties` lie on one polynomial of degree `<= degree`.
fn on_one_polynomial(shamir: &ShamirCtx, parties: &[usize], values: &[u64], degree: usize) -> bool {
    if parties.len() <= degree + 1 {
        return true;
    }
    let xs: Vec<u64> = parties.iter().map(|&p| shamir.alphas[p]).collect();
    let poly = shamir
        .interpolate_poly(&xs[..degree + 1], &values[..degree + 1])
        .unwrap();
    xs[degree + 1..]
        .iter()
        .zip(&values[degree + 1..])
        .all(|(&x, &v)| shamir.eval_poly(&poly, x) == v)
}

/// Whether the committed shares of `parties` lie on one polynomial in every coordinate.
fn shares_consistent(fx: &Fixture, openings: &[Opening], parties: &[usize]) -> bool {
    let degree = fx.blocks[0].degree;
    (0..fx.blocks.len()).all(|b| {
        let coords = |pick: &dyn Fn(&Opening) -> &Vec<u64>, len: usize| {
            (0..len).all(|j| {
                let values: Vec<u64> = parties.iter().map(|&p| pick(&openings[p])[j]).collect();
                on_one_polynomial(&fx.shamir, parties, &values, degree)
            })
        };
        coords(&|o| &o.x_shares[b], fx.blocks[b].dim)
            && coords(&|o| &o.y_shares[b], fx.blocks[b].rows)
    })
}

/// The shapes the completeness and malformed tests run at.
fn fixtures() -> Vec<(&'static str, Fixture)> {
    let p = C1Params::TOY_D256;
    let n2000 = C1Params::P_R4096_N2000;
    let mut without_masks = Fixture::new(Q61, 7, 2, &[512, 256], 384, p.sigma_p_deal);
    without_masks.masked = 0;
    vec![
        (
            "TOY-D256 Prep, n = 7",
            Fixture::new(Q61, 7, 2, &[512, 256], 384, p.sigma_p_deal),
        ),
        (
            "TOY-D256 DKG, n = 7",
            Fixture::new(Q61, 7, 2, &[512], 384, p.sigma_s_deal),
        ),
        ("TOY-D256 Prep without masked combinations", without_masks),
        (
            "P-R4096-N2000 Prep blocks, n = 13",
            Fixture::new(Q62, 13, 4, &[8192, 4096], 384, n2000.sigma_p_prime_deal),
        ),
    ]
}

/// §6 (a). An honest dealing passes every check, and the published polynomials are the stated
/// linear functions of the sharing polynomials: `g_c(alpha_i)` is the masked combination of
/// party `i`'s values, `v0 = R x + y`, and `D_c (R x_i + y_i)` is `D_c v0 + u_c` at `alpha_i`,
/// with `D_c v0` the value at 0 of the polynomial through any `f + 1` of them.
#[test]
fn c1v2_dealproof_honest_dealing_is_accepted_by_everyone() {
    for (name, fx) in fixtures() {
        let m = fx.m();
        let degree = fx.blocks[0].degree;
        let mut rng = ShakeRng::from_parts(&[b"dealproof-completeness", name.as_bytes()]);
        for _ in 0..2 {
            let secrets = fx.secrets(&mut rng);
            let ys = dp::sample_blindings(&fx.shape(), m, &mut rng);
            let cheat = Cheat {
                blindings: Some(&ys),
                ..Cheat::default()
            };
            let (proof, openings) =
                dp::deal_cheating(&fx.shape(), &fx.shamir, DEALER, &secrets, &cheat, &mut rng);
            assert_eq!(dp::verify_public(m, &fx.shape(), &proof), Ok(()), "{name}");
            assert!(
                fx.verdicts(&proof, &openings).iter().all(|v| v.is_ok()),
                "{name}"
            );
            assert_eq!(proof.g.len(), fx.masked * (degree + 1));
            let ch = fx.challenges(&proof);
            for (c, &gamma) in ch.gammas.iter().enumerate() {
                let g_c = &proof.g[c * (degree + 1)..(c + 1) * (degree + 1)];
                for (i, o) in openings.iter().enumerate() {
                    assert_eq!(
                        fx.shamir.eval_poly(g_c, fx.shamir.alphas[i]),
                        naive_combination(m, gamma, o, c),
                        "{name}: g_{c} at party {i}"
                    );
                }
            }
            for (b, part) in proof.blocks.iter().enumerate() {
                assert_eq!(
                    part.v0,
                    naive_projection(m, &ch.matrices[b], &secrets[b], &ys[b]),
                    "{name}: v0"
                );
                assert_eq!(part.u.len(), fx.projected * degree);
                let rows = fx.blocks[b].rows;
                for c in 0..fx.projected {
                    let d_c = &ch.ds[b][c * rows..(c + 1) * rows];
                    let at_zero = dot(m, d_c, &part.v0);
                    let mut poly = vec![at_zero];
                    poly.extend_from_slice(&part.u[c * degree..(c + 1) * degree]);
                    let projected: Vec<u64> = openings
                        .iter()
                        .map(|o| {
                            dot(
                                m,
                                d_c,
                                &naive_projection(
                                    m,
                                    &ch.matrices[b],
                                    &o.x_shares[b],
                                    &o.y_shares[b],
                                ),
                            )
                        })
                        .collect();
                    for (i, &value) in projected.iter().enumerate() {
                        assert_eq!(
                            fx.shamir.eval_poly(&poly, fx.shamir.alphas[i]),
                            value,
                            "{name}: u_{c} at party {i}"
                        );
                    }
                    // The constant term nobody sends: the last f + 1 parties' values give it.
                    let parties: Vec<usize> = (fx.n() - degree - 1..fx.n()).collect();
                    let rows_at: Vec<[u64; 1]> = parties.iter().map(|&p| [projected[p]]).collect();
                    let refs: Vec<&[u64]> = rows_at.iter().map(|r| r.as_slice()).collect();
                    assert_eq!(
                        fx.shamir.interpolate_at_zero(&parties, &refs).unwrap(),
                        vec![at_zero]
                    );
                }
            }
        }
        // The honest dealer's own loop ends with a proof that passes.
        let secrets = fx.secrets(&mut rng);
        let (proof, openings) = dp::deal(&fx.shape(), &fx.shamir, DEALER, &secrets, &mut rng);
        assert!(
            fx.verdicts(&proof, &openings).iter().all(|v| v.is_ok()),
            "{name}"
        );
    }
}

type Verdicts = [Result<(), ProofError>];
type Expect = Box<dyn Fn(&Verdicts) -> bool>;

fn only(party: usize, verdict: ProofError) -> Expect {
    Box::new(move |got: &Verdicts| {
        got.iter()
            .enumerate()
            .all(|(i, v)| *v == if i == party { Err(verdict) } else { Ok(()) })
    })
}

fn everyone(verdict: ProofError) -> Expect {
    Box::new(move |got: &Verdicts| got.iter().all(|v| *v == Err(verdict)))
}

/// One kind of malformed dealing: what the dealer does before committing, what it changes in
/// the proof and in the openings afterwards, and who must reject with which verdict.
#[derive(Default)]
struct Kind<'a> {
    cheat: Cheat<'a>,
    /// A secret 1000 times too wide.
    large_secret: bool,
    #[allow(clippy::type_complexity)]
    after_proof: Option<&'a dyn Fn(&mut Proof)>,
    #[allow(clippy::type_complexity)]
    after_openings: Option<&'a dyn Fn(&mut Vec<Opening>)>,
}

/// §6 (b), and the cases the per-dealing form adds. Every kind of malformed dealing is
/// rejected by the expected parties with the expected verdict; a party whose own values are
/// good and consistent with the published polynomials accepts.
#[test]
fn c1v2_dealproof_malformed_dealings_are_rejected() {
    use ProofError::*;
    for (name, fx) in fixtures() {
        if fx.masked == 0 {
            continue;
        }
        let m = fx.m();
        let q = m.q;
        let n = fx.n();
        let degree = fx.blocks[0].degree;
        let last = fx.blocks.len() - 1;
        let rows = fx.blocks[0].rows;
        let mut rng = ShakeRng::from_parts(&[b"dealproof-malformed", name.as_bytes()]);
        let mut seen = 0;
        let mut run = |what: &str, kind: Kind, expect: Expect| {
            let mut secrets = fx.secrets(&mut rng);
            if kind.large_secret {
                for s in secrets.iter_mut().flatten() {
                    *s = m.from_centered(m.to_centered(*s) * 1000);
                }
            }
            let (mut proof, mut openings) = dp::deal_cheating(
                &fx.shape(),
                &fx.shamir,
                DEALER,
                &secrets,
                &kind.cheat,
                &mut rng,
            );
            if let Some(edit) = kind.after_proof {
                edit(&mut proof);
            }
            if let Some(edit) = kind.after_openings {
                edit(&mut openings);
            }
            let got = fx.verdicts(&proof, &openings);
            assert!(expect(&got), "{name}: {what}: {got:?}");
            seen += 1;
        };
        let bump = |party: usize, coord: usize| {
            move |shares: &mut [Vec<u64>]| shares[party][coord] = m.add(shares[party][coord], 1)
        };

        // A committed value off the dealer's polynomials: caught by the masked combinations.
        let t = |b: usize, shares: &mut [Vec<u64>]| {
            if b == 0 {
                bump(4, 5)(shares)
            }
        };
        run(
            "one party's x-share off the polynomial",
            Kind {
                cheat: Cheat {
                    tamper: Some(&t),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            only(4, CombinationMismatch),
        );
        let t = |b: usize, shares: &mut [Vec<u64>]| {
            if b == 0 {
                bump(1, 0)(shares)
            }
        };
        run(
            "one party's y-share off the polynomial",
            Kind {
                cheat: Cheat {
                    tamper_blinding: Some(&t),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            only(1, CombinationMismatch),
        );
        let t = bump(6, 2);
        run(
            "one party's mask share off the polynomial",
            Kind {
                cheat: Cheat {
                    tamper_masks: Some(&t),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            only(6, CombinationMismatch),
        );
        let last_dim = fx.blocks[last].dim;
        let t = |b: usize, shares: &mut [Vec<u64>]| {
            if b == last {
                bump(5, last_dim - 1)(shares)
            }
        };
        run(
            "the last x-coordinate of the last block off the polynomial",
            Kind {
                cheat: Cheat {
                    tamper: Some(&t),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            only(5, CombinationMismatch),
        );
        let t = |b: usize, shares: &mut [Vec<u64>]| {
            if b == last {
                bump(0, rows - 1)(shares)
            }
        };
        run(
            "the last y-coordinate of the last block off the polynomial",
            Kind {
                cheat: Cheat {
                    tamper_blinding: Some(&t),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            only(0, CombinationMismatch),
        );

        // The mask enters with coefficient 1 and the coordinates with gamma^j, j >= 1: an error
        // in the first coordinate is not cancelled by the opposite error in every mask share.
        let tx = |b: usize, shares: &mut [Vec<u64>]| {
            if b == 0 {
                shares[2][0] = m.add(shares[2][0], 9)
            }
        };
        let tm = |shares: &mut [Vec<u64>]| {
            for v in shares[2].iter_mut() {
                *v = m.sub(*v, 9);
            }
        };
        run(
            "an error in the first coordinate with the opposite error in the masks",
            Kind {
                cheat: Cheat {
                    tamper: Some(&tx),
                    tamper_masks: Some(&tm),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            only(2, CombinationMismatch),
        );

        // A sharing of degree f + 1: nobody's values are on the published polynomials.
        let alphas = fx.shamir.alphas.clone();
        let t = |b: usize, shares: &mut [Vec<u64>]| {
            if b == 0 {
                for (i, s) in shares.iter_mut().enumerate() {
                    let top = (0..=degree).fold(7u64, |acc, _| m.mul(acc, alphas[i]));
                    s[0] = m.add(s[0], top);
                }
            }
        };
        run(
            "x shared at degree f + 1",
            Kind {
                cheat: Cheat {
                    tamper: Some(&t),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            everyone(CombinationMismatch),
        );

        // Two sharings: the masked combinations were made from the first, so its parties accept.
        let other: Vec<Vec<u64>> = fx.shamir.share(
            &vec![5u64; fx.blocks[0].dim],
            degree,
            &mut ShakeRng::from_parts(&[b"other"]),
        );
        let t = |b: usize, shares: &mut [Vec<u64>]| {
            if b == 0 {
                shares[4..n].clone_from_slice(&other[4..n]);
            }
        };
        run(
            "two sharings, one for parties 0-3 and one for the rest",
            Kind {
                cheat: Cheat {
                    tamper: Some(&t),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            Box::new(|got: &Verdicts| {
                got[..4].iter().all(|v| v.is_ok())
                    && got[4..].iter().all(|v| *v == Err(CombinationMismatch))
            }),
        );

        // The published polynomials.
        let g_edit = |g: &mut [u64]| g[degree + 1 + 2] = m.add(g[degree + 1 + 2], 1);
        run(
            "a coefficient of g changed before the matrices were derived",
            Kind {
                cheat: Cheat {
                    forge_g: Some(&g_edit),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            everyone(CombinationMismatch),
        );
        let e = |p: &mut Proof| g_edit(&mut p.g);
        run(
            "a coefficient of g changed after the matrices were derived",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(CombinationMismatch),
        );
        let e = |p: &mut Proof| p.blocks[0].u[1] = m.add(p.blocks[0].u[1], 1);
        run(
            "a coefficient of u changed",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(ProjectionMismatch),
        );
        let e = |p: &mut Proof| {
            p.blocks[last].u[fx.projected * degree - 1] =
                m.add(p.blocks[last].u[fx.projected * degree - 1], 1)
        };
        run(
            "the last coefficient of the last block's u changed",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(ProjectionMismatch),
        );
        let e = |p: &mut Proof| p.blocks[0].v0[3] = m.add(p.blocks[0].v0[3], 1);
        run(
            "v0 changed after D was derived",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(ProjectionMismatch),
        );
        let claim = |b: usize, v0: &mut [u64]| {
            if b == last {
                v0[0] = m.add(v0[0], 1)
            }
        };
        run(
            "a norm vector that is not the projection, fixed before D",
            Kind {
                cheat: Cheat {
                    claim_v0: Some(&claim),
                    ..Cheat::default()
                },
                ..Kind::default()
            },
            everyone(ProjectionMismatch),
        );

        // The norm.
        let short: Vec<Vec<u64>> =
            dp::sample_blindings(&fx.shape(), m, &mut ShakeRng::from_parts(&[b"short"]));
        let claim = |b: usize, v0: &mut [u64]| v0.copy_from_slice(&short[b]);
        run(
            "a large secret with a short norm vector claimed before D",
            Kind {
                cheat: Cheat {
                    claim_v0: Some(&claim),
                    ..Cheat::default()
                },
                large_secret: true,
                ..Kind::default()
            },
            everyone(ProjectionMismatch),
        );
        run(
            "a large secret with its true norm vector",
            Kind {
                large_secret: true,
                ..Kind::default()
            },
            everyone(NormBoundExceeded),
        );
        let zero_y: Vec<Vec<u64>> = fx.blocks.iter().map(|b| vec![0u64; b.rows]).collect();
        run(
            "a large secret without blinding",
            Kind {
                cheat: Cheat {
                    blindings: Some(&zero_y),
                    ..Cheat::default()
                },
                large_secret: true,
                ..Kind::default()
            },
            everyone(NormBoundExceeded),
        );

        // Shape and range.
        let e = |p: &mut Proof| p.blocks[0].v0[0] = q;
        run(
            "a norm vector with an entry >= q",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(Malformed),
        );
        let e = |p: &mut Proof| p.g[0] = q;
        run(
            "g with an entry >= q",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(Malformed),
        );
        let e = |p: &mut Proof| p.blocks[last].u[0] = q;
        run(
            "u with an entry >= q",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(Malformed),
        );
        let e = |p: &mut Proof| {
            p.g.pop();
        };
        run(
            "g with a missing coefficient",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(Malformed),
        );
        let e = |p: &mut Proof| p.blocks[0].u.push(0);
        run(
            "u with one more coefficient (a constant term)",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(Malformed),
        );
        let e = |p: &mut Proof| {
            p.blocks[0].v0.pop();
        };
        run(
            "a norm vector with a missing entry",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(Malformed),
        );
        let e = |p: &mut Proof| {
            p.blocks.pop();
        };
        run(
            "a proof with a block missing",
            Kind {
                after_proof: Some(&e),
                ..Kind::default()
            },
            everyone(Malformed),
        );

        // The openings.
        let e = |o: &mut Vec<Opening>| o[2].x_shares[0][0] = m.add(o[2].x_shares[0][0], 1);
        run(
            "an x-share that is not the committed one",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(2, InvalidMerkleOpening),
        );
        let e = |o: &mut Vec<Opening>| o[3].y_shares[last][0] = m.add(o[3].y_shares[last][0], 1);
        run(
            "a y-share that is not the committed one",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(3, InvalidMerkleOpening),
        );
        let e = |o: &mut Vec<Opening>| o[5].m_share[0] = m.add(o[5].m_share[0], 1);
        run(
            "a mask share that is not the committed one",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(5, InvalidMerkleOpening),
        );
        let e = |o: &mut Vec<Opening>| o[1].salt[0] ^= 1;
        run(
            "a salt that is not the committed one",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(1, InvalidMerkleOpening),
        );
        let e = |o: &mut Vec<Opening>| o.swap(0, 1);
        run(
            "two parties' openings swapped",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            Box::new(|got: &Verdicts| {
                got[0] == Err(InvalidMerkleOpening)
                    && got[1] == Err(InvalidMerkleOpening)
                    && got[2..].iter().all(|v| v.is_ok())
            }),
        );
        let e = |o: &mut Vec<Opening>| o[4].x_shares[0][0] = q;
        run(
            "an x-share with an entry >= q",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(4, Malformed),
        );
        let e = |o: &mut Vec<Opening>| o[4].m_share[0] = q;
        run(
            "a mask share with an entry >= q",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(4, Malformed),
        );
        let e = |o: &mut Vec<Opening>| {
            o[6].y_shares[0].pop();
        };
        run(
            "a y-share with a missing entry",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(6, Malformed),
        );
        let e = |o: &mut Vec<Opening>| o[6].m_share.push(0);
        run(
            "a mask share with one more entry",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(6, Malformed),
        );
        let e = |o: &mut Vec<Opening>| {
            o[0].x_shares.pop();
        };
        run(
            "an opening with a block missing",
            Kind {
                after_openings: Some(&e),
                ..Kind::default()
            },
            only(0, Malformed),
        );
        assert_eq!(seen, 34, "{name}");
    }
}

/// §6 (c). A proof and its openings are bound to the session, the dealer, the party and the
/// shape; every challenge is bound to everything the dealer fixed before it.
#[test]
fn c1v2_dealproof_challenges_are_bound_to_what_precedes_them() {
    let fx = Fixture::new(Q61, 7, 2, &[512, 256], 384, C1Params::TOY_D256.sigma_p_deal);
    let m = fx.m();
    let mut rng = ShakeRng::from_parts(&[b"dealproof-binding"]);
    let secrets = fx.secrets(&mut rng);
    let (proof, openings) = dp::deal(&fx.shape(), &fx.shamir, DEALER, &secrets, &mut rng);
    let shape = fx.shape();
    assert_eq!(
        dp::verify_opening(&shape, &fx.shamir, DEALER, 5, &proof, &openings[5]),
        Ok(())
    );
    // Another session, dealer or party: the leaf is not the committed one.
    for other in [
        SessionId { pool: 8, ..SESSION },
        SessionId {
            epoch: 5,
            ..SESSION
        },
        SessionId {
            chain: 2,
            ..SESSION
        },
        SessionId {
            kind: SessionKind::Dkg,
            ..SESSION
        },
    ] {
        let moved = Shape {
            session: &other,
            ..shape
        };
        assert_eq!(
            dp::verify_opening(&moved, &fx.shamir, DEALER, 5, &proof, &openings[5]),
            Err(ProofError::InvalidMerkleOpening)
        );
    }
    assert_eq!(
        dp::verify_opening(&shape, &fx.shamir, DEALER + 1, 5, &proof, &openings[5]),
        Err(ProofError::InvalidMerkleOpening)
    );
    assert_eq!(
        dp::verify_opening(&shape, &fx.shamir, DEALER, 4, &proof, &openings[5]),
        Err(ProofError::InvalidMerkleOpening)
    );
    // Another number of combinations: another shape of proof.
    for (masked, projected) in [(fx.masked - 1, fx.projected), (fx.masked, fx.projected - 1)] {
        let other = Shape {
            masked,
            projected,
            ..shape
        };
        assert_eq!(
            dp::verify_opening(&other, &fx.shamir, DEALER, 5, &proof, &openings[5]),
            Err(ProofError::Malformed)
        );
    }

    // The statement: every field changes it. gamma is a function of the statement alone.
    let root = [3u8; 32];
    let base = statement_of(&shape, &fx.shamir, DEALER, &root);
    assert_eq!(base, statement_of(&shape, &fx.shamir, DEALER, &root));
    let wider: Vec<V3sSpec> = fx
        .blocks
        .iter()
        .map(|b| V3sSpec {
            dim: b.dim + 1,
            ..*b
        })
        .collect();
    let more_rows: Vec<V3sSpec> = fx
        .blocks
        .iter()
        .map(|b| V3sSpec {
            rows: b.rows + 1,
            ..*b
        })
        .collect();
    let higher: Vec<V3sSpec> = fx
        .blocks
        .iter()
        .map(|b| V3sSpec {
            degree: b.degree + 1,
            ..*b
        })
        .collect();
    let other_field = ShamirCtx::new(Q62, fx.n());
    let more_parties = ShamirCtx::new(Q61, fx.n() + 1);
    let variants = [
        statement_of(
            &Shape {
                session: &SessionId { pool: 8, ..SESSION },
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(
            &Shape {
                session: &SessionId {
                    epoch: 5,
                    ..SESSION
                },
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(
            &Shape {
                session: &SessionId {
                    chain: 2,
                    ..SESSION
                },
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(
            &Shape {
                session: &SessionId {
                    kind: SessionKind::Dkg,
                    ..SESSION
                },
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(&shape, &fx.shamir, DEALER + 1, &root),
        statement_of(&shape, &fx.shamir, DEALER, &[4u8; 32]),
        statement_of(
            &Shape {
                masked: fx.masked + 1,
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(
            &Shape {
                projected: fx.projected + 1,
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(
            &Shape {
                blocks: &wider,
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(
            &Shape {
                blocks: &fx.blocks[..1],
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(
            &Shape {
                blocks: &more_rows,
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(
            &Shape {
                blocks: &higher,
                ..shape
            },
            &fx.shamir,
            DEALER,
            &root,
        ),
        statement_of(&shape, &other_field, DEALER, &root),
        statement_of(&shape, &more_parties, DEALER, &root),
    ];
    for (k, v) in variants.iter().enumerate() {
        assert_ne!(*v, base, "statement variant {k}");
        assert_ne!(
            dp::combination_points(m, v, fx.masked),
            dp::combination_points(m, &base, fx.masked),
            "gamma variant {k}"
        );
    }
    let gammas = dp::combination_points(m, &base, fx.masked);
    assert!(gammas.iter().all(|&g| g < m.q));
    assert_eq!(gammas[..3], dp::combination_points(m, &base, 3)[..]);

    // The matrix: the statement, the digest of g, the block.
    let dg = dp::g_digest(&proof.g);
    let mut other_g = proof.g.clone();
    let last = other_g.len() - 1;
    other_g[last] = m.add(other_g[last], 1);
    assert_ne!(dp::g_digest(&other_g), dg);
    let seed = dp::matrix_seed(&base, &dg, 0);
    assert_ne!(
        dp::matrix_seed(&variants[5], &dg, 0),
        seed,
        "the matrix depends on the root"
    );
    assert_ne!(
        dp::matrix_seed(&base, &dp::g_digest(&other_g), 0),
        seed,
        "the matrix depends on g"
    );
    assert_ne!(
        dp::matrix_seed(&base, &dg, 1),
        seed,
        "the matrix depends on the block"
    );
    let first_rows = |seed: &Hash| MatrixRows::new(&[*seed], 512).next_rows().to_vec();
    assert_ne!(
        first_rows(&seed),
        first_rows(&dp::matrix_seed(&base, &dg, 1))
    );
    // Entries are ternary with the stated bias.
    let mut rows = MatrixRows::new(&[seed], 512);
    let entries: Vec<i8> = (0..384).flat_map(|_| rows.next_rows().to_vec()).collect();
    assert!(entries.iter().all(|e| (-1..=1).contains(e)));
    let zeros = entries.iter().filter(|&&e| e == 0).count() as f64 / entries.len() as f64;
    assert!((zeros - 0.5).abs() < 0.01);

    // D: the statement, the digest of g, the block, the norm vector.
    let v0 = &proof.blocks[0].v0;
    let d = dp::projection_challenge(m, &base, &dg, 0, v0, fx.projected);
    assert_eq!(d.len(), fx.projected * 384);
    assert!(d.iter().all(|&x| x < m.q));
    let mut other_v0 = v0.clone();
    other_v0[383] = m.add(other_v0[383], 1);
    assert_ne!(
        dp::projection_challenge(m, &base, &dg, 0, &other_v0, fx.projected),
        d,
        "D depends on v0"
    );
    assert_ne!(
        dp::projection_challenge(m, &variants[5], &dg, 0, v0, fx.projected),
        d,
        "D depends on the root"
    );
    assert_ne!(
        dp::projection_challenge(m, &base, &dp::g_digest(&other_g), 0, v0, fx.projected),
        d,
        "D depends on g"
    );
    assert_ne!(
        dp::projection_challenge(m, &base, &dg, 1, v0, fx.projected),
        d,
        "D depends on the block"
    );
}

/// The verdict on a share is the same alone and among the shares of other dealers, in any
/// order; a shape or a point that no dealing has is refused without a panic.
#[test]
fn c1v2_dealproof_shares_checked_together_get_the_verdicts_they_get_alone() {
    let fx = Fixture::new(Q61, 7, 2, &[512, 256], 384, C1Params::TOY_D256.sigma_p_deal);
    let m = fx.m();
    let shape = fx.shape();
    let me = 4;
    let mut rng = ShakeRng::from_parts(&[b"dealproof-together"]);
    let mut dealt: Vec<(usize, Proof, Opening)> = Vec::new();
    for dealer in 0..7usize {
        let secrets = fx.secrets(&mut rng);
        let bump_x = |b: usize, shares: &mut [Vec<u64>]| {
            if b == 1 {
                shares[me][7] = m.add(shares[me][7], 1)
            }
        };
        let claim = |_: usize, v0: &mut [u64]| v0[1] = m.add(v0[1], 1);
        let cheat = match dealer {
            1 => Cheat {
                tamper: Some(&bump_x),
                ..Cheat::default()
            },
            3 => Cheat {
                claim_v0: Some(&claim),
                ..Cheat::default()
            },
            _ => Cheat::default(),
        };
        let (proof, mut openings) = loop {
            let out = dp::deal_cheating(&shape, &fx.shamir, dealer, &secrets, &cheat, &mut rng);
            if dp::verify_public(m, &shape, &out.0).is_ok() {
                break out;
            }
        };
        let mut mine = openings.swap_remove(me);
        match dealer {
            5 => mine.salt[3] ^= 1,
            6 => mine.y_shares[0][0] = m.q,
            _ => {}
        }
        dealt.push((dealer, proof, mine));
    }
    let point = PartyPoint::new(&fx.shamir, me, 2);
    let shares: Vec<DealtShare> = dealt
        .iter()
        .map(|(dealer, proof, opening)| DealtShare {
            dealer: *dealer,
            proof,
            opening,
        })
        .collect();
    let alone: Vec<Result<(), ProofError>> = shares
        .iter()
        .map(|s| dp::verify_share(&shape, &fx.shamir, s.dealer, me, s.proof, s.opening))
        .collect();
    use ProofError::*;
    assert_eq!(
        alone,
        vec![
            Ok(()),
            Err(CombinationMismatch),
            Ok(()),
            Err(ProjectionMismatch),
            Ok(()),
            Err(InvalidMerkleOpening),
            Err(Malformed)
        ]
    );
    assert_eq!(
        dp::verify_shares(&shape, &fx.shamir, &point, &shares),
        alone
    );
    let reversed: Vec<DealtShare> = shares.iter().rev().copied().collect();
    let mut got = dp::verify_shares(&shape, &fx.shamir, &point, &reversed);
    got.reverse();
    assert_eq!(got, alone);
    for take in 1..shares.len() {
        assert_eq!(
            dp::verify_shares(&shape, &fx.shamir, &point, &shares[..take]),
            alone[..take]
        );
    }

    // Shapes and points no dealing has.
    let all_malformed = |shape: &Shape, point: &PartyPoint| {
        dp::verify_shares(shape, &fx.shamir, point, &shares)
            .iter()
            .all(|v| *v == Err(Malformed))
    };
    let mut huge = fx.blocks.clone();
    for b in &mut huge {
        b.degree = 1 << 63;
    }
    assert!(all_malformed(
        &Shape {
            blocks: &huge,
            ..shape
        },
        &PartyPoint::new(&fx.shamir, me, 1 << 63)
    ));
    let mut uneven = fx.blocks.clone();
    uneven[1].rows = 2;
    assert!(all_malformed(
        &Shape {
            blocks: &uneven,
            ..shape
        },
        &point
    ));
    assert!(all_malformed(
        &Shape {
            blocks: &[],
            ..shape
        },
        &point
    ));
    assert!(all_malformed(
        &Shape {
            projected: 0,
            ..shape
        },
        &point
    ));
    assert!(all_malformed(&shape, &PartyPoint::new(&fx.shamir, me, 3)));
    assert!(all_malformed(&shape, &PartyPoint::new(&fx.shamir, 7, 2)));
    assert_eq!(
        dp::verify_public(
            m,
            &Shape {
                blocks: &huge,
                masked: usize::MAX,
                ..shape
            },
            &dealt[0].1
        ),
        Err(Malformed)
    );
}

/// The number of masked combinations is the least `t` with `C(n-1, f+2) M^t 2^192 <= q^t`,
/// checked here against big-integer arithmetic of another library, and equal to the values of
/// `docs/c1/v2/small-dealing-proof/bounds.py` (sections 1 and 7) for both moduli.
#[test]
fn c1v2_dealproof_masked_combination_count_is_the_integer_rule() {
    use num_bigint::BigUint;
    let binomial = |n: u64, k: u64| -> BigUint {
        let mut out = BigUint::from(1u32);
        for i in 0..k {
            out = out * BigUint::from(n - i) / BigUint::from(i + 1);
        }
        out
    };
    let holds = |n: usize, f: usize, q: u64, coords: usize, tail: u32, t: usize| {
        binomial(n as u64 - 1, f as u64 + 2)
            * BigUint::from(coords).pow(t as u32)
            * (BigUint::from(1u32) << tail)
            <= BigUint::from(q).pow(t as u32)
    };
    let (prep, dkg) = (2 * 4096 + 384 + 4096 + 384, 2 * 4096 + 384);
    // (q, n, f, coordinates, t1): bounds.py section 1 (one block of 8576) and section 7.
    let table = [
        (Q61, 100, 33, dkg, 6),
        (Q61, 1000, 333, dkg, 24),
        (Q61, 2000, 666, dkg, 43),
        (Q62, 100, 33, dkg, 6),
        (Q62, 1000, 333, dkg, 23),
        (Q62, 2000, 666, dkg, 42),
        (Q61, 100, 33, prep, 6),
        (Q61, 1000, 333, prep, 24),
        (Q61, 2000, 666, prep, 43),
        (Q62, 100, 33, prep, 6),
        (Q62, 1000, 333, prep, 23),
        (Q62, 2000, 666, prep, 42),
    ];
    for (q, n, f, coords, want) in table {
        let t = masked_combinations(n, f, q, coords, COMBINATION_TAIL_BITS);
        assert_eq!(t, want, "q = {q}, n = {n}, M = {coords}");
        assert!(holds(n, f, q, coords, 192, t) && !holds(n, f, q, coords, 192, t - 1));
    }
    // Other shapes, tails and a small field.
    for (q, n, f, coords, tail) in [
        (Q61, 4, 1, 896, 192),
        (Q61, 7, 2, 1536, 192),
        (Q61, 13, 4, 12288, 128),
        (Q62, 2047, 682, 13056, 256),
        (97, 10, 3, 7, 192),
        (97, 10, 3, 7, 10),
        (17, 10, 3, 7, 0),
    ] {
        let t = masked_combinations(n, f, q, coords, tail);
        assert!(
            holds(n, f, q, coords, tail, t),
            "{q} {n} {f} {coords} {tail}"
        );
        assert!(
            t == 0 || !holds(n, f, q, coords, tail, t - 1),
            "{q} {n} {f} {coords} {tail}"
        );
    }
    // Fewer than f + 2 parties besides the dealer: no set to exclude.
    assert_eq!(masked_combinations(3, 1, Q61, 896, 192), 0);
    assert_eq!(masked_combinations(1, 0, Q61, 896, 192), 0);
}

/// The sizes of a proof and of an opening are those of `bounds.py` section 7, byte for byte,
/// at n = 100, 1000 and 2000 for both moduli, for Prep (two blocks) and the DKG (one block).
#[test]
fn c1v2_dealproof_sizes_match_bounds_py() {
    // sim::header_wire_bytes without the proof: session, dealer, envelope root and commitment,
    // signature.
    let header_fixed = 25 + 8 + 64 + pqtr_core::sig::SIG_LEN;
    // (q, q_bits, n, f, block dimensions, header bytes, envelope bytes)
    #[allow(clippy::type_complexity)]
    let table: [(u64, u32, usize, usize, &[usize], usize, usize); 12] = [
        (Q61, 61, 100, 33, &[8192, 4096], 12_863, 100_168),
        (Q61, 61, 100, 33, &[8192], 8_928, 66_008),
        (Q61, 61, 1000, 333, &[8192, 4096], 90_729, 100_497),
        (Q61, 61, 1000, 333, &[8192], 77_645, 66_337),
        (Q61, 61, 2000, 666, &[8192, 4096], 268_613, 100_706),
        (Q61, 61, 2000, 666, &[8192], 245_372, 66_546),
        (Q62, 62, 100, 33, &[8192, 4096], 13_017, 101_801),
        (Q62, 62, 100, 33, &[8192], 9_018, 67_081),
        (Q62, 62, 1000, 333, &[8192, 4096], 89_572, 102_125),
        (Q62, 62, 1000, 333, &[8192], 76_273, 67_405),
        (Q62, 62, 2000, 666, &[8192, 4096], 267_791, 102_336),
        (Q62, 62, 2000, 666, &[8192], 244_169, 67_616),
    ];
    for (q, q_bits, n, f, dims, header, envelope) in table {
        let blocks: Vec<V3sSpec> = dims
            .iter()
            .map(|&dim| V3sSpec {
                rows: 384,
                dim,
                sigma_deal: 1.0,
                degree: f,
            })
            .collect();
        let coords = dims.iter().map(|d| d + 384).sum();
        let shape = Shape {
            session: &SESSION,
            blocks: &blocks,
            masked: masked_combinations(n, f, q, coords, COMBINATION_TAIL_BITS),
            projected: PROJECTED,
        };
        assert_eq!(
            header_fixed + dp::proof_wire_bytes(&shape, q_bits),
            header,
            "header, q of {q_bits} bits, n = {n}, {dims:?}"
        );
        // dealing::Envelope::wire_bytes: session, dealer and recipient, the sealed openings
        // (48 bytes of nonce and tag), and the path in the envelope tree.
        let depth = n.next_power_of_two().trailing_zeros() as usize;
        let sealed = dp::opening_wire_bytes(&shape, q_bits, n) + 48;
        assert_eq!(
            25 + 8 + sealed + 4 + 32 * depth,
            envelope,
            "envelope, q of {q_bits} bits, n = {n}, {dims:?}"
        );
    }
}

/// The parties whose masked combinations agree with a published `g`, by the real check.
fn agreement_set(fx: &Fixture, proof: &Proof, openings: &[Opening]) -> Vec<usize> {
    (0..fx.n())
        .filter(|&p| {
            dp::verify_share(&fx.shape(), &fx.shamir, DEALER, p, proof, &openings[p])
                != Err(ProofError::CombinationMismatch)
        })
        .collect()
}

/// `g` through the masked combinations of the parties of `through` (`f + 1` of them).
fn g_through(fx: &Fixture, gammas: &[u64], openings: &[Opening], through: &[usize]) -> Vec<u64> {
    let xs: Vec<u64> = through.iter().map(|&p| fx.shamir.alphas[p]).collect();
    let mut g = Vec::new();
    for (c, &gamma) in gammas.iter().enumerate() {
        let ys: Vec<u64> = through
            .iter()
            .map(|&p| naive_combination(fx.m(), gamma, &openings[p], c))
            .collect();
        g.extend(fx.shamir.interpolate_poly(&xs, &ys).unwrap());
    }
    g
}

fn subsets(items: &[usize], size: usize) -> Vec<Vec<usize>> {
    if size == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for (at, &first) in items.iter().enumerate() {
        for mut rest in subsets(&items[at + 1..], size - 1) {
            rest.insert(0, first);
            out.push(rest);
        }
    }
    out
}

/// §6 (e), Theorem A step 3. The dealer commits shares mixed from three polynomials and, after
/// `gamma`, may publish any `g`. Whatever `g` it publishes (here: through the combinations of
/// every set of `f + 1` parties), the parties that pass check (b) hold shares of one
/// polynomial. So a dealer chooses which consistent group accepts and nothing more; at n = 7
/// and n = 13.
#[test]
fn c1v2_dealproof_whoever_accepts_holds_shares_of_one_polynomial() {
    for (n, f, dealings) in [(7usize, 2usize, 12usize), (13, 4, 2)] {
        let fx = Fixture::new(Q61, n, f, &[6, 3], 4, 8.0);
        assert!(fx.masked >= 4);
        let m = fx.m();
        let mut rng = ShakeRng::from_parts(&[b"dealproof-agreement", &[n as u8]]);
        let mut published = 0;
        let mut sizes = std::collections::BTreeMap::new();
        for _ in 0..dealings {
            // Three sharings of each block; party p is given the shares of sharing owner[p].
            let owner: Vec<usize> = (0..n).map(|_| rng.next_below(3) as usize).collect();
            let sharings: Vec<Vec<Vec<Vec<u64>>>> = (0..2)
                .map(|b| {
                    (0..2)
                        .map(|_| {
                            let secret: Vec<u64> = (0..fx.blocks[b].dim)
                                .map(|_| rng.next_mod_q(m.q, m.q_bits))
                                .collect();
                            fx.shamir.share(&secret, f, &mut rng)
                        })
                        .collect()
                })
                .collect();
            let mix = |b: usize, shares: &mut [Vec<u64>]| {
                for p in 0..n {
                    if owner[p] > 0 {
                        shares[p] = sharings[b][owner[p] - 1][p].clone();
                    }
                }
            };
            let cheat = Cheat {
                tamper: Some(&mix),
                ..Cheat::default()
            };
            let secrets = fx.secrets(&mut rng);
            let (mut proof, openings) =
                dp::deal_cheating(&fx.shape(), &fx.shamir, DEALER, &secrets, &cheat, &mut rng);
            let gammas = fx.challenges(&proof).gammas;
            let everyone: Vec<usize> = (0..n).collect();
            for through in subsets(&everyone, f + 1) {
                proof.g = g_through(&fx, &gammas, &openings, &through);
                let agree = agreement_set(&fx, &proof, &openings);
                assert!(
                    through.iter().all(|p| agree.contains(p)),
                    "g passes through its own points"
                );
                assert!(
                    shares_consistent(&fx, &openings, &agree),
                    "n = {n}: parties {agree:?} accept shares of several polynomials"
                );
                // The group is exactly one owner's parties when f + 1 of them were used.
                if through.iter().all(|&p| owner[p] == owner[through[0]]) {
                    let group: Vec<usize> =
                        (0..n).filter(|&p| owner[p] == owner[through[0]]).collect();
                    assert_eq!(agree, group);
                }
                *sizes.entry(agree.len()).or_insert(0usize) += 1;
                published += 1;
            }
        }
        println!(
            "n = {n}, f = {f}: {published} published g over {dealings} dealings of mixed shares; sizes of the agreement sets: {sizes:?}"
        );
    }
}

/// §2.5 and §6 (d) at toy size (a field of 97 elements, n = 13, f = 4, one block of 4 + 3
/// coordinates, one projected combination; the dealer is the one corrupt party).
///
/// Without the masked combinations (`masked = 0`, a shape the protocol never uses): a dealer
/// that commits arbitrary shares, publishes `v0 = 0` and reads `D` before deciding who receives
/// an envelope finds `f + 2` honest parties that accept shares of no single polynomial, at
/// about the predicted rate `C(12, 6) / q^2` per dealing.
///
/// With the masked combinations of the protocol's rule the same dealer, free to publish any
/// `g` after `gamma`, never finds such a set.
#[test]
fn c1v2_dealproof_inconsistent_accepting_set_needs_the_masked_combinations_off() {
    let (q, n, f, dim, rows) = (97u64, 13usize, 4usize, 4usize, 3usize);
    let honest: Vec<usize> = (0..n).filter(|&p| p != DEALER).collect();
    let candidates = subsets(&honest, f + 2);
    assert_eq!(candidates.len(), 924);
    let trials = 3000;
    let verdict = |fx: &Fixture, p: usize, proof: &Proof, openings: &[Opening]| {
        dp::verify_opening(&fx.shape(), &fx.shamir, DEALER, p, proof, &openings[p])
    };
    let garbage = |fx: &Fixture, rng: &mut ShakeRng| {
        let m = fx.m();
        let mut draw = |len: usize| -> Vec<Vec<u64>> {
            (0..n)
                .map(|_| (0..len).map(|_| rng.next_mod_q(m.q, m.q_bits)).collect())
                .collect()
        };
        (draw(dim), draw(rows))
    };
    let zero = |_: usize, v0: &mut [u64]| v0.fill(0);

    // (i) Projected combinations only.
    let mut fx = Fixture::over(ShamirCtx::toy(q, n), f, &[dim], rows, 1e6);
    fx.projected = 1;
    let protocol_masked = fx.masked;
    fx.masked = 0;
    let m = fx.m();
    let mut rng = ShakeRng::from_parts(&[b"dealproof-adversarial-set"]);
    let mut found = 0;
    for _ in 0..trials {
        let (xs, ys) = garbage(&fx, &mut rng);
        let tx = |_: usize, shares: &mut [Vec<u64>]| shares.clone_from_slice(&xs);
        let ty = |_: usize, shares: &mut [Vec<u64>]| shares.clone_from_slice(&ys);
        let cheat = Cheat {
            tamper: Some(&tx),
            tamper_blinding: Some(&ty),
            claim_v0: Some(&zero),
            ..Cheat::default()
        };
        let secrets = vec![vec![0u64; dim]];
        let (mut proof, openings) =
            dp::deal_cheating(&fx.shape(), &fx.shamir, DEALER, &secrets, &cheat, &mut rng);
        // The dealer reads D and computes the value each party will compare with u.
        let ch = fx.challenges(&proof);
        let word: Vec<u64> = openings
            .iter()
            .map(|o| {
                dot(
                    m,
                    &ch.ds[0],
                    &naive_projection(m, &ch.matrices[0], &o.x_shares[0], &o.y_shares[0]),
                )
            })
            .collect();
        // A set on which those values, with the value 0 at the point 0, have degree <= f.
        let fits = |set: &[usize]| {
            let mut xs = vec![0u64];
            xs.extend(set.iter().map(|&p| fx.shamir.alphas[p]));
            let mut values = vec![0u64];
            values.extend(set.iter().map(|&p| word[p]));
            let poly = fx
                .shamir
                .interpolate_poly(&xs[..f + 1], &values[..f + 1])
                .unwrap();
            let on = xs[f + 1..]
                .iter()
                .zip(&values[f + 1..])
                .all(|(&x, &v)| fx.shamir.eval_poly(&poly, x) == v);
            on.then_some(poly)
        };
        let Some((set, poly)) = candidates
            .iter()
            .find_map(|set| fits(set).map(|poly| (set, poly)))
        else {
            continue;
        };
        // It publishes that polynomial and delivers envelopes to the set only.
        proof.blocks[0].u = poly[1..].to_vec();
        assert!(
            set.iter()
                .all(|&p| verdict(&fx, p, &proof, &openings) == Ok(())),
            "the fitted set accepts"
        );
        if !shares_consistent(&fx, &openings, set) {
            found += 1;
        }
    }
    let predicted = candidates.len() as f64 / (q * q) as f64;
    println!(
        "projected combinations only (q = {q}, n = {n}, f = {f}, t2 = 1): {found} of {trials} dealings of arbitrary shares \
         have {} honest parties that accept shares of no one polynomial (rate {:.4}; subsets / q^2 = {predicted:.4})",
        f + 2,
        found as f64 / trials as f64
    );
    assert!(found as f64 > 0.5 * predicted * trials as f64, "{found}");
    assert!((found as f64) < 1.5 * predicted * trials as f64, "{found}");

    // (ii) The same dealer against the masked combinations.
    fx.masked = protocol_masked;
    assert_eq!(
        protocol_masked,
        masked_combinations(n, f, q, dim + rows, COMBINATION_TAIL_BITS)
    );
    let mut cross_checked = 0;
    for _ in 0..trials {
        let (xs, ys) = garbage(&fx, &mut rng);
        let tx = |_: usize, shares: &mut [Vec<u64>]| shares.clone_from_slice(&xs);
        let ty = |_: usize, shares: &mut [Vec<u64>]| shares.clone_from_slice(&ys);
        let cheat = Cheat {
            tamper: Some(&tx),
            tamper_blinding: Some(&ty),
            claim_v0: Some(&zero),
            ..Cheat::default()
        };
        let secrets = vec![vec![0u64; dim]];
        let (mut proof, openings) =
            dp::deal_cheating(&fx.shape(), &fx.shamir, DEALER, &secrets, &cheat, &mut rng);
        let gammas = fx.challenges(&proof).gammas;
        let tau: Vec<Vec<u64>> = gammas
            .iter()
            .enumerate()
            .map(|(c, &gamma)| {
                openings
                    .iter()
                    .map(|o| naive_combination(m, gamma, o, c))
                    .collect()
            })
            .collect();
        // g has no prescribed value at 0, so the dealer needs the combinations of a set to
        // have degree <= f on the set alone; then it publishes the polynomials through them.
        for (at, set) in candidates.iter().enumerate() {
            let consistent = tau.iter().all(|t| {
                let values: Vec<u64> = set.iter().map(|&p| t[p]).collect();
                on_one_polynomial(&fx.shamir, set, &values, f)
            });
            // The real check agrees with this arithmetic (on a few sets of every dealing).
            if consistent || at < 2 {
                proof.g = g_through(&fx, &gammas, &openings, &set[..f + 1]);
                let agree = agreement_set(&fx, &proof, &openings);
                assert_eq!(set.iter().all(|p| agree.contains(p)), consistent);
                cross_checked += 1;
            }
            assert!(
                !consistent || shares_consistent(&fx, &openings, set),
                "an inconsistent set passes {protocol_masked} masked combinations"
            );
        }
    }
    println!(
        "masked combinations (t1 = {protocol_masked}): 0 of {trials} dealings of arbitrary shares, {} sets each; \
         {cross_checked} sets also put to the receivers' check",
        candidates.len()
    );
}
