use crate::{
    code::Code,
    dealing::{
        DealerFault, DealerPlan, Outcome, RecipientFault, RecipientPlan, Stopped, Unavailability,
        Vid, accepted, extractor, reps_for, run,
    },
    field::{F2, Fe, eval, rank, sample},
    sim::World,
    stats::{t_d_private, t_d_public},
};
use pqtr_mpc::field::F;
use std::collections::{BTreeMap, BTreeSet};

/// Every extracted sharing is a polynomial of degree at most `f` on the remaining recipients.
fn assert_rows_consistent<E: Fe>(w: &World<E>, out: &Outcome<E>) {
    let vids: Vec<Vid> = out.rows.keys().copied().collect();
    let code = Code::new(vids.iter().map(|&v| w.setup.points[v]).collect(), w.setup.f).unwrap();
    let count = w.setup.chunks * out.per_chunk;
    assert!(out.rows.values().all(|r| r.len() == count));
    // All rows at small sizes; a spread of rows at large ones.
    let step = (count / 24).max(1);
    for m in (0..count).step_by(step) {
        let y: Vec<E> = vids.iter().map(|v| out.rows[v][m]).collect();
        assert!(
            code.is_codeword(&y),
            "extracted row {m} is not a degree-{} sharing",
            w.setup.f
        );
    }
}

/// A small world in which every validator holds a winning ticket, so tests choose the dealers.
fn small<E: Fe>(tag: &[u8]) -> World<E> {
    World::new(tag, 13, 3, 2, 13, 2, 1)
}

const DEALERS: [Vid; 9] = [0, 1, 3, 4, 6, 7, 9, 11, 12];
const T_D: usize = 3;

fn go<E: Fe>(
    w: &World<E>,
    dealers: &[(Vid, DealerPlan)],
    recipients: &[(Vid, RecipientPlan)],
    unavailability: Unavailability,
) -> Outcome<E> {
    let plans: BTreeMap<Vid, DealerPlan> = dealers.iter().cloned().collect();
    let (dealings, post_bytes) = w.deal(&DEALERS, &plans);
    assert_eq!(dealings.len(), DEALERS.len());
    let out = run(
        &w.setup,
        &dealings,
        post_bytes,
        &recipients.iter().cloned().collect(),
        &w.coin(&dealings),
        T_D,
        unavailability,
    )
    .unwrap();
    assert_rows_consistent(w, &out);
    out
}

fn honest_run<E: Fe>() {
    let w = small::<E>(b"honest");
    let out = go(&w, &[], &[], Unavailability::CountsAsCorrupt);
    assert!(out.dropped.is_empty() && out.named.is_empty() && !out.escalated);
    assert_eq!(out.dealers, DEALERS);
    assert_eq!((out.per_chunk, out.rows.len()), (DEALERS.len() - T_D, 13));
    assert_eq!(out.traffic.chain_disputes, 0);
    // The extracted secrets are not all equal and not zero: the rows are real sharings.
    let code = Code::new(w.setup.points.clone(), w.setup.f).unwrap();
    let secrets: BTreeSet<Vec<u16>> = (0..w.setup.chunks * out.per_chunk)
        .map(|m| {
            let mut limbs = Vec::new();
            code.at_zero(&(0..13).map(|v| out.rows[&v][m]).collect::<Vec<E>>())
                .limbs(&mut limbs);
            limbs.iter().map(|x| x.0).collect()
        })
        .collect();
    assert_eq!(secrets.len(), w.setup.chunks * out.per_chunk);
}

#[test]
fn honest_run_extracts_degree_f_sharings() {
    honest_run::<F>();
    honest_run::<F2>();
}

fn wrong_degree<E: Fe>() {
    let w = small::<E>(b"wrong-degree");
    let out = go(
        &w,
        &[(4, DealerPlan::WrongDegree { chunk: 1 })],
        &[],
        Unavailability::CostsYieldOnly,
    );
    assert!(out.escalated && out.named.is_empty());
    assert_eq!(out.dropped, BTreeMap::from([(4, DealerFault::Undecodable)]));
    assert!(!out.dealers.contains(&4));
    // A proven-corrupt dealer leaves the bound with the dealer set: the yield is unchanged.
    assert_eq!((out.t_d, out.per_chunk), (T_D - 1, DEALERS.len() - T_D));
    // The blinds are checked like everything else.
    let w = small::<E>(b"wrong-degree-blind");
    let blind = w.setup.chunks + 1;
    let out = go(
        &w,
        &[(11, DealerPlan::WrongDegree { chunk: blind })],
        &[],
        Unavailability::CostsYieldOnly,
    );
    assert_eq!(
        out.dropped,
        BTreeMap::from([(11, DealerFault::Undecodable)])
    );
}

#[test]
fn cancelling_errors_are_caught_by_the_random_coefficients() {
    // Two sharings whose errors cancel in a plain sum. The check weighs each sharing with its own
    // coefficient, fixed after the root, so the combination is still off.
    let w = small::<F2>(b"cancelling");
    let out = go(
        &w,
        &[(6, DealerPlan::Cancelling { a: 0, b: 2 })],
        &[],
        Unavailability::CostsYieldOnly,
    );
    assert_eq!(out.dropped, BTreeMap::from([(6, DealerFault::Undecodable)]));
}

#[test]
fn wrong_degree_dealer_is_named_from_public_data() {
    wrong_degree::<F>();
    wrong_degree::<F2>();
}

fn bad_share<E: Fe>() {
    // A committed share that is off its polynomial: found by decoding, settled by a key reveal.
    let w = small::<E>(b"off-share");
    let out = go(
        &w,
        &[(7, DealerPlan::OffShare { to: 5, chunk: 0 })],
        &[],
        Unavailability::CostsYieldOnly,
    );
    assert!(out.escalated && out.named.is_empty());
    assert_eq!(
        out.dropped,
        BTreeMap::from([(7, DealerFault::OffPolynomial { to: 5 })])
    );
    assert_eq!(out.rows.len(), 13);
    // A committed body that is not a payload under the pair key: three ways.
    for plan in [
        DealerPlan::GarbageBody { to: 2 },
        DealerPlan::WrongKey { to: 2 },
        DealerPlan::Malformed { to: 2 },
    ] {
        let w = small::<E>(b"bad-body");
        let out = go(&w, &[(9, plan)], &[], Unavailability::CostsYieldOnly);
        assert!(!out.escalated && out.named.is_empty());
        assert_eq!(
            out.dropped,
            BTreeMap::from([(9, DealerFault::BadBody { to: 2 })])
        );
        assert_eq!(out.per_chunk, DEALERS.len() - T_D);
    }
    // A body that does not open under the root and never appears on the chain.
    let w = small::<E>(b"withheld");
    let out = go(
        &w,
        &[(
            0,
            DealerPlan::Withhold {
                to: 8,
                answer: false,
            },
        )],
        &[],
        Unavailability::CostsYieldOnly,
    );
    assert_eq!(
        out.dropped,
        BTreeMap::from([(0, DealerFault::Unavailable { to: 8 })])
    );
    assert_eq!((out.t_d, out.per_chunk), (T_D, DEALERS.len() - 1 - T_D));
    let out = go(
        &w,
        &[(
            0,
            DealerPlan::Withhold {
                to: 8,
                answer: false,
            },
        )],
        &[],
        Unavailability::CountsAsCorrupt,
    );
    assert_eq!((out.t_d, out.per_chunk), (T_D - 1, DEALERS.len() - T_D));
    // The same, but the committed body is posted when the recipient complains: nothing is dropped
    // and the recipient has its share.
    let out = go(
        &w,
        &[(
            0,
            DealerPlan::Withhold {
                to: 8,
                answer: true,
            },
        )],
        &[],
        Unavailability::CostsYieldOnly,
    );
    assert!(out.dropped.is_empty() && out.named.is_empty() && out.rows.contains_key(&8));
    assert!(out.traffic.chain_disputes > 0);
}

#[test]
fn bad_share_dealer_is_named_from_public_data() {
    bad_share::<F>();
    bad_share::<F2>();
}

fn lying_recipients<E: Fe>() {
    let w = small::<E>(b"liars");
    // f = 4 recipients deviate, each in its own way, plus one false "missing" complaint.
    let liars = [
        (2, RecipientPlan::LieInCheck { about: 6 }),
        (5, RecipientPlan::LieInSum),
        (8, RecipientPlan::FalseBadBody { dealer: 1 }),
        (10, RecipientPlan::Silent),
    ];
    let out = go(&w, &[], &liars, Unavailability::CostsYieldOnly);
    assert!(
        out.dropped.is_empty(),
        "an honest dealer was dropped: {:?}",
        out.dropped
    );
    assert_eq!(
        out.named,
        BTreeMap::from([
            (2, RecipientFault::LiedInCheck { dealer: 6 }),
            (5, RecipientFault::InconsistentSum),
            (8, RecipientFault::FalseComplaint { dealer: 1 }),
            (10, RecipientFault::Silent),
        ])
    );
    assert_eq!((out.per_chunk, out.rows.len()), (DEALERS.len() - T_D, 9));
    // A false "missing" complaint is answered from the dealer's leftovers and changes nothing.
    let out = go(
        &w,
        &[],
        &[(3, RecipientPlan::FalseMissing { dealer: 12 })],
        Unavailability::CostsYieldOnly,
    );
    assert!(out.dropped.is_empty() && out.named.is_empty() && !out.escalated);
    assert!(out.traffic.chain_disputes > 0);
}

#[test]
fn lying_recipients_are_named_and_cannot_drop_an_honest_dealer() {
    lying_recipients::<F>();
    lying_recipients::<F2>();
}

#[test]
fn mixed_deviations_blame_only_the_deviators() {
    // Deterministic sweep: up to T_D deviating dealers and up to f deviating recipients at once.
    for trial in 0u32..40 {
        let w = small::<F2>(&[b"mixed".as_slice(), &trial.to_le_bytes()].concat());
        let coins: Vec<F> = sample(&[b"mixed-coins", &trial.to_le_bytes()], 64);
        let pick = |k: usize, m: usize| coins[k].0 as usize % m;
        let bad_recipients: BTreeSet<Vid> = (0..pick(0, w.setup.f + 1))
            .map(|k| pick(1 + k, 13))
            .collect();
        let bad_dealers: BTreeSet<Vid> = (0..pick(8, T_D + 1))
            .map(|k| DEALERS[pick(9 + k, DEALERS.len())])
            .collect();
        let dealer_plans: Vec<(Vid, DealerPlan)> = bad_dealers
            .iter()
            .enumerate()
            .map(|(k, &d)| {
                let to = pick(16 + k, 13);
                let plan = match pick(24 + k, 6) {
                    0 => DealerPlan::WrongDegree {
                        chunk: pick(32 + k, 5),
                    },
                    1 => DealerPlan::OffShare {
                        to,
                        chunk: pick(32 + k, 5),
                    },
                    2 => DealerPlan::GarbageBody { to },
                    3 => DealerPlan::WrongKey { to },
                    4 => DealerPlan::Malformed { to },
                    _ => DealerPlan::Withhold { to, answer: false },
                };
                (d, plan)
            })
            .collect();
        let recipient_plans: Vec<(Vid, RecipientPlan)> = bad_recipients
            .iter()
            .enumerate()
            .map(|(k, &v)| {
                let d = DEALERS[pick(40 + k, DEALERS.len())];
                let plan = match pick(48 + k, 5) {
                    0 => RecipientPlan::LieInCheck { about: d },
                    1 => RecipientPlan::LieInSum,
                    2 => RecipientPlan::FalseBadBody { dealer: d },
                    3 => RecipientPlan::FalseMissing { dealer: d },
                    _ => RecipientPlan::Silent,
                };
                (v, plan)
            })
            .collect();
        let out = go(
            &w,
            &dealer_plans,
            &recipient_plans,
            Unavailability::CostsYieldOnly,
        );
        assert!(
            out.dropped.keys().all(|d| bad_dealers.contains(d)),
            "trial {trial}: honest dealer dropped: {:?}",
            out.dropped
        );
        assert!(
            out.named.keys().all(|v| bad_recipients.contains(v)),
            "trial {trial}: honest recipient named: {:?}",
            out.named
        );
        // A deviating dealer stays only if its deviation touched nobody who remains: its one bad
        // share went to a recipient that was named.
        for (d, plan) in &dealer_plans {
            let touched = match plan {
                DealerPlan::WrongDegree { .. } | DealerPlan::Cancelling { .. } => None,
                DealerPlan::OffShare { to, .. }
                | DealerPlan::GarbageBody { to }
                | DealerPlan::WrongKey { to }
                | DealerPlan::Malformed { to }
                | DealerPlan::Withhold { to, .. } => Some(*to),
                DealerPlan::Honest => unreachable!(),
            };
            assert!(
                out.dropped.contains_key(d)
                    || touched.is_some_and(|to| out.named.contains_key(&to)),
                "trial {trial}: {plan:?} of dealer {d} went unnoticed"
            );
        }
        // Every honest recipient holds its rows.
        assert!(
            (0..13)
                .filter(|v| !bad_recipients.contains(v))
                .all(|v| out.rows.contains_key(&v))
        );
    }
}

#[test]
fn only_first_signed_winning_posts_count() {
    // 13 validators, each wins with probability 6/13.
    let w: World<F> = World::new(b"accept", 13, 2, 2, 6, 4, 2);
    let winners = w.winners();
    assert!(!winners.is_empty() && winners.len() < 13, "{winners:?}");
    let loser = (0..13).find(|v| !winners.contains(v)).unwrap();
    let (dealings, _) = w.deal(&(0..13).collect::<Vec<_>>(), &BTreeMap::new());
    // Losers' posts are not accepted, whatever they deal.
    assert_eq!(
        dealings.iter().map(|d| d.dealer).collect::<Vec<_>>(),
        winners
    );
    let root = dealings[0].root;
    let (a, b) = (winners[0], *winners.last().unwrap());
    let good = w.post(a, root);
    let ids = |posts: &[crate::dealing::DealPost]| {
        accepted(&w.setup.session, &w.registry, &w.lottery, posts)
            .into_iter()
            .map(|(d, _)| d)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(std::slice::from_ref(&good)), vec![a]);
    assert_eq!(ids(&[w.post(loser, root)]), Vec::<Vid>::new());
    // A root the one-time key did not sign.
    let mut forged = good.clone();
    forged.root[0] ^= 1;
    assert_eq!(ids(&[forged.clone()]), Vec::<Vid>::new());
    // A winner's ticket and signature under another validator's name.
    let mut stolen = good.clone();
    stolen.dealer = loser;
    assert_eq!(ids(&[stolen]), Vec::<Vid>::new());
    // The first post of a validator is the one that counts, valid or not.
    let second = w.post(a, dealings[1].root);
    let got = accepted(
        &w.setup.session,
        &w.registry,
        &w.lottery,
        &[good.clone(), second.clone(), w.post(b, root)],
    );
    assert_eq!(got, vec![(a, 0), (b, 2)]);
    assert_eq!(ids(&[forged, good]), Vec::<Vid>::new());
    // A ticket for another batch index does not win this batch.
    let other: World<F> = World::new(b"accept", 13, 2, 2, 6, 4, 3);
    assert_eq!(ids(&[other.post(a, root)]), Vec::<Vid>::new());
}

/// Rank over GF(3329) of the columns `cols` of the extraction matrix.
fn column_rank(matrix: &[Vec<F>], cols: &[usize]) -> usize {
    rank(
        matrix
            .iter()
            .map(|row| cols.iter().map(|&j| row[j]).collect())
            .collect(),
    )
}

#[test]
fn extraction_hides_outputs_from_t_d_dealers_exact_rank() {
    // The size the cost model uses: 400 dealers, at most 202 corrupt, 198 extracted sharings.
    let (g, t_d) = (400usize, 202usize);
    let k = g - t_d;
    let m = extractor(k, g);
    let coins: Vec<F> = sample(&[b"rank-coins"], 4 * g);
    let mut corrupt_sets: Vec<BTreeSet<usize>> = vec![
        (0..t_d).collect(),
        (g - t_d..g).collect(),
        (0..g).filter(|j| j % 2 == 0).chain([1, 3]).collect(),
    ];
    for s in 0..3 {
        // A pseudorandom set of t_d dealers.
        let mut order: Vec<usize> = (0..g).collect();
        order.sort_by_key(|&j| coins[s * g + j].0);
        corrupt_sets.push(order[..t_d].iter().copied().collect());
    }
    for corrupt in &corrupt_sets {
        assert_eq!(corrupt.len(), t_d);
        let honest: Vec<usize> = (0..g).filter(|j| !corrupt.contains(j)).collect();
        // The outputs are M_H s_H + M_C s_C with s_H uniform and unknown. M_H has full row rank
        // k, so the outputs are uniform whatever the corrupt dealers chose.
        assert_eq!(column_rank(&m, &honest), k);
        // One more corrupt dealer and some combination of the outputs is known.
        assert_eq!(column_rank(&m, &honest[1..]), k - 1);
    }
    // Small case, every corrupt set.
    let (g, t_d) = (8usize, 3usize);
    let m = extractor(g - t_d, g);
    for mask in 0u32..1 << g {
        let honest: Vec<usize> = (0..g).filter(|j| mask >> j & 1 == 0).collect();
        let want = honest.len().min(g - t_d);
        assert_eq!(column_rank(&m, &honest), want);
    }
}

#[test]
fn extraction_with_recipient_shares_joint_rank_exhaustive() {
    // n = 7 recipients, f = 2, five dealers, t_d = 2, three outputs. Unknowns: each honest
    // dealer's polynomial (secret and f randomizers). The adversary sees its f shares of every
    // honest dealing. Claim: the k output secrets are independent of that view, for every choice
    // of t_d corrupt dealers and f corrupt recipients; with t_d + 1 corrupt dealers they are not.
    let (n, f, g, t_d) = (7usize, 2usize, 5usize, 2usize);
    let k = g - t_d;
    let m = extractor(k, g);
    let subsets = |size: usize, of: usize| -> Vec<Vec<usize>> {
        (0u32..1 << of)
            .filter(|x| x.count_ones() as usize == size)
            .map(|x| (0..of).filter(|j| x >> j & 1 == 1).collect())
            .collect()
    };
    for corrupt_dealers in subsets(t_d, g).into_iter().chain(subsets(t_d + 1, g)) {
        let honest: Vec<usize> = (0..g).filter(|j| !corrupt_dealers.contains(j)).collect();
        let vars = honest.len() * (f + 1);
        for corrupt_recipients in subsets(f, n) {
            let mut view: Vec<Vec<F>> = Vec::new();
            for (h, _) in honest.iter().enumerate() {
                for &i in &corrupt_recipients {
                    let x = F::point(i + 1);
                    let mut row = vec![F(0); vars];
                    let mut p = F(1);
                    for c in 0..=f {
                        row[h * (f + 1) + c] = p;
                        p = p * x;
                    }
                    view.push(row);
                }
            }
            let outputs: Vec<Vec<F>> = (0..k)
                .map(|r| {
                    let mut row = vec![F(0); vars];
                    for (h, &j) in honest.iter().enumerate() {
                        row[h * (f + 1)] = m[r][j];
                    }
                    row
                })
                .collect();
            let base = rank(view.clone());
            assert_eq!(base, honest.len() * f);
            let joint = rank(view.into_iter().chain(outputs).collect());
            if corrupt_dealers.len() <= t_d {
                assert_eq!(joint, base + k, "outputs depend on the view");
            } else {
                assert_eq!(
                    joint,
                    base + k - 1,
                    "one output combination should be known"
                );
            }
        }
    }
}

#[test]
fn check_values_reveal_nothing_about_dealt_secrets_exact_rank() {
    // One honest dealer, n = 7, f = 2, three dealt sharings and one blind. The adversary holds f
    // recipients' shares of all four polynomials and sees the posted check value of every
    // recipient, blind + sum_c gamma_c * share_c. Claim: the three dealt secrets are independent
    // of that view. Without the blind, the check values fix one combination of them.
    let (n, f, chunks) = (7usize, 2usize, 3usize);
    let xs: Vec<F> = (1..=n).map(F::point).collect();
    let gammas: Vec<F> = sample(&[b"rank-gamma"], chunks);
    let powers = |x: F| -> Vec<F> {
        (0..=f)
            .scan(F(1), |p, _| Some(std::mem::replace(p, *p * x)))
            .collect()
    };
    for with_blind in [true, false] {
        let polys = chunks + usize::from(with_blind);
        let vars = polys * (f + 1);
        for corrupt in [[0usize, 1], [2, 6], [3, 4]] {
            let mut view = Vec::new();
            for p in 0..polys {
                for &c in &corrupt {
                    let mut row = vec![F(0); vars];
                    row[p * (f + 1)..(p + 1) * (f + 1)].copy_from_slice(&powers(xs[c]));
                    view.push(row);
                }
            }
            for &x in &xs {
                let mut row = vec![F(0); vars];
                for c in 0..chunks {
                    for (t, &pw) in powers(x).iter().enumerate() {
                        row[c * (f + 1) + t] = gammas[c] * pw;
                    }
                }
                if with_blind {
                    row[chunks * (f + 1)..].copy_from_slice(&powers(x));
                }
                view.push(row);
            }
            let secrets: Vec<Vec<F>> = (0..chunks)
                .map(|c| {
                    let mut row = vec![F(0); vars];
                    row[c * (f + 1)] = F(1);
                    row
                })
                .collect();
            let base = rank(view.clone());
            let joint = rank(view.into_iter().chain(secrets).collect());
            assert_eq!(joint - base, if with_blind { chunks } else { chunks - 1 });
        }
    }
}

#[test]
fn degree_2f_zero_blind_from_degree_f_rows_exact_rank() {
    // The square check of pqtr-mpc is blinded by a random polynomial of degree 2f that vanishes at
    // 0. Sparse dealing produces only degree-f sharings, so the blind is built locally from f of
    // them: o(X) = sum_{j=1..f} X^j a_j(X). Given the f corrupt recipients' shares of every a_j,
    // the honest recipients' values of o must still have f degrees of freedom: everything a
    // polynomial of degree 2f with o(0) = 0 and f known values can have.
    let (n, f) = (10usize, 3usize);
    let xs: Vec<F> = (1..=n).map(F::point).collect();
    let gain = |sharings: &[usize], corrupt: &[usize]| -> usize {
        // `sharings[j]` is the power of X that multiplies the j-th degree-f sharing.
        let vars = sharings.len() * (f + 1);
        let powers = |x: F, e: usize| (0..e).fold(F(1), |p, _| p * x);
        let mut view = Vec::new();
        for (j, _) in sharings.iter().enumerate() {
            for &c in corrupt {
                let mut row = vec![F(0); vars];
                for t in 0..=f {
                    row[j * (f + 1) + t] = powers(xs[c], t);
                }
                view.push(row);
            }
        }
        let target: Vec<Vec<F>> = (0..n)
            .filter(|i| !corrupt.contains(i))
            .map(|i| {
                let mut row = vec![F(0); vars];
                for (j, &e) in sharings.iter().enumerate() {
                    for t in 0..=f {
                        row[j * (f + 1) + t] = powers(xs[i], e + t);
                    }
                }
                row
            })
            .collect();
        let base = rank(view.clone());
        rank(view.into_iter().chain(target).collect()) - base
    };
    for corrupt in [[0usize, 1, 2], [0, 4, 9], [7, 8, 9], [2, 5, 6]] {
        assert_eq!(gain(&[1, 2, 3], &corrupt), f);
        // Two sharings (X a + X^f b) reach every polynomial of degree 2f vanishing at 0, but leave
        // only two degrees of freedom once the corrupt shares are fixed: not a blind.
        assert_eq!(gain(&[1, f], &corrupt), 2);
    }
    // And o has degree at most 2f with o(0) = 0.
    let polys: Vec<Vec<F>> = sample::<F>(&[b"zero-blind"], f * (f + 1))
        .chunks(f + 1)
        .map(|c| c.to_vec())
        .collect();
    let o: Vec<F> = xs
        .iter()
        .map(|&x| {
            (0..f).fold(F(0), |acc, j| {
                acc + (0..=j).fold(F(1), |p, _| p * x) * eval(&polys[j], x)
            })
        })
        .collect();
    let code = Code::new(xs.clone(), 2 * f).unwrap();
    assert!(code.is_codeword(&o));
    assert_eq!(code.at_zero(&o), F(0));
}

#[test]
fn sample_bounds_match_the_model() {
    // Public sortition of exactly 400 seats (hypergeometric) and the private lottery (binomial
    // winners among the corrupt third), 2^-40. The same figures are printed by model/cost.py.
    assert_eq!(t_d_public(2000, 666, 400, 40.0), 194);
    assert_eq!(t_d_public(4000, 1333, 400, 40.0), 198);
    assert_eq!(t_d_private(666, 400.0 / 2000.0, 40.0), 210);
    assert_eq!(t_d_private(1333, 400.0 / 4000.0, 40.0), 217);
}

/// Bytes per validator per extracted sharing in an honest run with exactly 400 dealers.
fn control<E: Fe>(n: usize, chunks: usize) -> (f64, f64, usize) {
    let w: World<E> = World::new(b"control", n, chunks, reps_for::<E>(), n as u64, 1, 0);
    let dealers: Vec<Vid> = (0..400).map(|k| k * n / 400).collect();
    let (dealings, post_bytes) = w.deal(&dealers, &BTreeMap::new());
    assert_eq!(dealings.len(), 400);
    let out = run(
        &w.setup,
        &dealings,
        post_bytes,
        &BTreeMap::new(),
        &w.coin(&dealings),
        202,
        Unavailability::CostsYieldOnly,
    )
    .unwrap();
    assert!(out.dropped.is_empty() && out.named.is_empty() && !out.escalated);
    assert_eq!(out.per_chunk, 198);
    assert_rows_consistent(&w, &out);
    let sharings = (chunks * out.per_chunk) as f64;
    let per = |bytes: usize| bytes as f64 / n as f64 / sharings;
    println!(
        "control n={n} {} chunks={chunks} reps={}: per validator per extracted sharing: total {:.3} B (sealed shares {:.3}, Merkle paths {:.3}, dealer posts {:.3}, check posts {:.3})",
        E::NAME,
        w.setup.reps,
        per(out.traffic.honest_total()),
        per(out.traffic.p2p_payload),
        per(out.traffic.p2p - out.traffic.p2p_payload),
        per(out.traffic.chain_dealers),
        per(out.traffic.chain_checks),
    );
    (
        per(out.traffic.honest_total()),
        per(out.traffic.p2p_payload),
        out.traffic.p2p - out.traffic.p2p_payload,
    )
}

#[test]
#[ignore = "real size: run in release with --ignored"]
fn real_size_bytes_per_validator_do_not_rise_with_n() {
    let chunks = 8;
    let (total_2k_f, payload_2k_f, _) = control::<F>(2000, chunks);
    let (total_2k, payload_2k, paths_2k) = control::<F2>(2000, chunks);
    let (total_4k, payload_4k, paths_4k) = control::<F2>(4000, chunks);
    // In one field, the sealed shares cost each validator the same at n = 4,000 as at n = 2,000.
    assert_eq!(payload_4k, payload_2k);
    // What rises is one Merkle level: 32 bytes per dealer per validator per batch.
    assert_eq!(paths_4k / 4000 - paths_2k / 2000, 400 * 32);
    let level = 400.0 * 32.0 / (chunks as f64 * 198.0);
    assert!(total_4k <= total_2k + level + 1e-9 && total_4k >= total_2k);
    // Crossing 3,328 validators costs the step from GF(3329) to GF(3329^2): at most twice.
    assert!(payload_2k > payload_2k_f && payload_2k < 2.0 * payload_2k_f);
    println!(
        "n=2000: GF(3329) {total_2k_f:.3} B, GF(3329^2) {total_2k:.3} B; n=4000: GF(3329^2) {total_4k:.3} B; one Merkle level = {level:.3} B at {chunks} chunks"
    );
}

fn real_size_faults<E: Fe>(n: usize) {
    let w: World<E> = World::new(b"real", n, 8, reps_for::<E>(), 400, 2, 1);
    let winners = w.winners();
    let f = w.setup.f as u64;
    let t_d = t_d_private(f, 400.0 / n as f64, 40.0);
    println!(
        "n={n} {}: {} winners of an expected 400; t_D = {t_d}",
        E::NAME,
        winners.len()
    );
    assert!(winners.len() > t_d + 8);
    let honest_recipient = |k: usize| (0..n).filter(|v| !winners.contains(v)).nth(k).unwrap();
    let (r1, r2, r3) = (
        honest_recipient(10),
        honest_recipient(500),
        honest_recipient(900),
    );
    let dealer_plans = BTreeMap::from([
        (winners[3], DealerPlan::WrongDegree { chunk: 5 }),
        (winners[40], DealerPlan::OffShare { to: r1, chunk: 2 }),
        (winners[77], DealerPlan::GarbageBody { to: r2 }),
        (
            winners[150],
            DealerPlan::Withhold {
                to: r3,
                answer: false,
            },
        ),
    ]);
    let liar = honest_recipient(1200);
    let recipient_plans = BTreeMap::from([
        (liar, RecipientPlan::LieInCheck { about: winners[9] }),
        (
            honest_recipient(1201),
            RecipientPlan::FalseBadBody {
                dealer: winners[10],
            },
        ),
    ]);
    let (dealings, post_bytes) = w.deal(&winners, &dealer_plans);
    assert_eq!(dealings.len(), winners.len());
    let start = std::time::Instant::now();
    let out = run(
        &w.setup,
        &dealings,
        post_bytes,
        &recipient_plans,
        &w.coin(&dealings),
        t_d,
        Unavailability::CostsYieldOnly,
    )
    .unwrap();
    println!(
        "  checks and extraction: {:.1} s; escalated: {}; dropped: {:?}; named: {:?}",
        start.elapsed().as_secs_f64(),
        out.escalated,
        out.dropped,
        out.named
    );
    assert_eq!(
        out.dropped,
        BTreeMap::from([
            (winners[3], DealerFault::Undecodable),
            (winners[40], DealerFault::OffPolynomial { to: r1 }),
            (winners[77], DealerFault::BadBody { to: r2 }),
            (winners[150], DealerFault::Unavailable { to: r3 }),
        ])
    );
    assert_eq!(
        out.named,
        BTreeMap::from([
            (liar, RecipientFault::LiedInCheck { dealer: winners[9] }),
            (
                honest_recipient(1201),
                RecipientFault::FalseComplaint {
                    dealer: winners[10]
                }
            )
        ])
    );
    // Three proven faults leave the bound; the unavailable dealing costs one output per chunk.
    assert_eq!((out.t_d, out.per_chunk), (t_d - 3, winners.len() - t_d - 1));
    assert_eq!(out.rows.len(), n - 2);
    assert_rows_consistent(&w, &out);
    let sharings = (w.setup.chunks * out.per_chunk) as f64;
    println!(
        "  {} extracted sharings; per validator per extracted sharing: honest-path {:.3} B, dispute path {:.3} B more",
        sharings,
        out.traffic.honest_total() as f64 / n as f64 / sharings,
        out.traffic.chain_disputes as f64 / n as f64 / sharings
    );
}

#[test]
#[ignore = "real size: run in release with --ignored"]
fn real_size_n2000_lottery_faults_named() {
    real_size_faults::<F>(2000);
}

#[test]
#[ignore = "real size: run in release with --ignored"]
fn real_size_n4000_lottery_faults_named() {
    real_size_faults::<F2>(4000);
}

/// With more silent recipients than the fault bound allows, the values that are posted cannot
/// test a degree. The batch stops and says who was silent; it used to panic.
#[test]
fn too_few_check_values_stop_the_batch_and_name_the_silent() {
    let w = small::<F>(b"few checks");
    assert_eq!((w.setup.n, w.setup.f), (13, 4));
    let silent: Vec<(Vid, RecipientPlan)> = (0..8).map(|v| (v, RecipientPlan::Silent)).collect();
    let (dealings, post_bytes) = w.deal(&DEALERS, &BTreeMap::new());
    let plans: BTreeMap<Vid, RecipientPlan> = silent.iter().cloned().collect();
    let stopped = run(
        &w.setup,
        &dealings,
        post_bytes,
        &plans,
        &w.coin(&dealings),
        T_D,
        Unavailability::CountsAsCorrupt,
    )
    .err();
    assert_eq!(
        stopped,
        Some(Stopped::TooFewChecks {
            named: (0..8).map(|v| (v, RecipientFault::Silent)).collect()
        })
    );
    // One silent recipient fewer leaves f + 2 values: one more than a polynomial is free to meet.
    let out = go(&w, &[], &silent[..7], Unavailability::CountsAsCorrupt);
    assert_eq!(out.named.len(), 7);
    assert!(Code::<F>::new(w.setup.points[..5].to_vec(), 4).is_none());
}

/// A dealer whose signed root does not open the body it left for a recipient: when that
/// recipient reveals its pair key, there is no body under the root to open, and the dealer is
/// dropped. The check used to be an assertion.
#[test]
fn a_body_that_is_not_under_the_dealers_root_is_the_dealers_fault_at_a_reveal() {
    let w = small::<F>(b"wrong root");
    let (mut dealings, post_bytes) = w.deal(&DEALERS, &BTreeMap::new());
    let dealer = dealings[1].dealer;
    dealings[1].root[0] ^= 1;
    let plans = BTreeMap::from([(8, RecipientPlan::FalseBadBody { dealer })]);
    let out = run(
        &w.setup,
        &dealings,
        post_bytes,
        &plans,
        &w.coin(&dealings),
        T_D,
        Unavailability::CountsAsCorrupt,
    )
    .unwrap();
    assert_eq!(
        out.dropped,
        BTreeMap::from([(dealer, DealerFault::BadBody { to: 8 })])
    );
    assert!(out.named.is_empty());
    assert_rows_consistent(&w, &out);
}
