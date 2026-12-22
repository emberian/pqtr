use crate::{
    corr::{Correlations, IdealCorr},
    field::Fp,
    mlkem::{MlKem768, Toy, decapsulation_key, encapsulation_key},
    pcg::{DealtPcg, QaParams, Set, Tamper},
    protocol::{
        Abort, Adversary, Blame, Commitments, FnAdversary, Honest, Msg, MuTree, Outcome, PrfCoins,
        ProductOpen, Public, Session, Setup, Shape, SharedCoins, Stage, check_products, hash_share,
        lagrange_rows, run,
    },
    rng::{Hash, Rng, Tape, h256},
    setup::{Fault, Message},
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_mpc::{ext::Ext, field::F, release::validate_dk_against_ek, ring};
use std::collections::{BTreeMap, BTreeSet};

/// Blind slots per key: the limbs of two MAC-field elements.
const BLIND: usize = 2 * pqtr_mpc::ext::EXT_DEG;

fn slots_for(keys: usize) -> usize {
    // 6,144 sign slots and two blinds per key, and room for the slots whose square is zero.
    (keys * (6144 + BLIND) + 64).next_power_of_two()
}

fn ideal(members: usize, keys: usize, d: usize, seed: &[u8]) -> IdealCorr<F, Ext> {
    IdealCorr::sample(
        members,
        slots_for(keys),
        d,
        keys * BLIND,
        &mut Rng::new(&[b"ideal", seed]),
    )
}

fn setup<'a>(
    n: usize,
    members: usize,
    keys: usize,
    shape: &'a MlKem768,
    corr: &'a dyn Correlations<F, Ext>,
) -> Setup<'a, F, Ext, MlKem768> {
    Setup {
        n,
        committee: (0..members).collect(),
        keys,
        shape,
        corr,
        session: h256(&[b"test session"]),
        commitments: Commitments::Hash,
    }
}

/// The released key is a valid FIPS 203 key pair for stock libcrux, `KeyValid` of `pqtr-mpc`
/// holds, and `s`, `e` are exactly the centred binomial of the shared signs. `None` when a release
/// finds fewer than `2f + 1` valid shares.
fn keys_ok(s: &mut Session<F, Ext>, adv: &mut dyn Adversary<F, Ext>) -> Option<Vec<[u8; 1184]>> {
    let Outcome::Keys(keys) = s.outcome.clone() else {
        panic!("no keys: {:?}", s.outcome)
    };
    let mut eks = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        let ek = encapsulation_key(&key.seed, &key.public);
        let (s_hat, _) = s.release(index, adv)?;
        let dk = decapsulation_key(&ek, &s_hat);
        validate_dk_against_ek(&ek, &dk).expect("KeyValid");
        let pk = kem::MlKem768PublicKey::from(ek);
        assert!(kem::validate_public_key(&pk));
        let (ct, ss) = kem::encapsulate(&pk, [7u8; 32]);
        let sk = kem::MlKem768PrivateKey::from(dk);
        assert!(kem::validate_private_key(&sk, &ct));
        assert_eq!(kem::decapsulate(&sk, &ct), ss);
        // Exact CBD: the secret is the FIPS 203 combination of the signs the protocol shared.
        let signs = &s.debug_signs[index];
        assert!(signs.iter().all(|&v| v == F(1) || v == F(3328)));
        let bit = |v: F| (v == F(1)) as i32;
        let mut plain = s_hat.clone();
        ring::inverse(&mut plain);
        for (j, &c) in plain.iter().enumerate() {
            let b = &signs[4 * j..4 * j + 4];
            let want = bit(b[0]) + bit(b[1]) - bit(b[2]) - bit(b[3]);
            assert_eq!(c, F(((want + 3329) % 3329) as u16), "coefficient {j}");
        }
        eks.push(ek);
    }
    Some(eks)
}

#[track_caller]
fn assert_keys_ok(s: &mut Session<F, Ext>, adv: &mut dyn Adversary<F, Ext>) -> Vec<[u8; 1184]> {
    keys_ok(s, adv).expect("release")
}

#[test]
fn honest_run_ideal_correlations_gives_valid_keys() {
    let shape = MlKem768::new();
    for (n, members, keys) in [(4, 3, 1), (7, 5, 2), (10, 10, 1)] {
        let corr = ideal(members, keys, 4, b"a");
        let mut s = run(
            &setup(n, members, keys, &shape, &corr),
            &mut PrfCoins(h256(&[b"k"])),
            &mut Honest::new(),
        );
        let eks = assert_keys_ok(&mut s, &mut Honest::new());
        assert_eq!(eks.len(), keys);
        assert!(s.bad_output_shares.is_empty());
    }
}

#[test]
fn honest_run_with_expanded_seeds_gives_a_valid_key() {
    // The correlation generator end to end at the parameters of the report: c = 4, t = 16.
    let shape = MlKem768::new();
    let params = QaParams {
        log_n: 13,
        c: 4,
        log_t: 4,
    };
    let corr = DealtPcg::deal(params, 4, b"public", b"simulation", None, 4);
    assert!(crate::corr::consistent(
        &(0..4).map(|i| corr.member(i)).collect::<Vec<_>>(),
        params.n(),
        params.n(),
        4
    ));
    let mut s = run(
        &setup(7, 4, 1, &shape, &corr),
        &mut PrfCoins(h256(&[b"k"])),
        &mut Honest::new(),
    );
    assert_keys_ok(&mut s, &mut Honest::new());
}

#[test]
fn coefficients_follow_the_centred_binomial() {
    // 4 keys, 6,144 coefficients of s and e: chi-square against (1, 4, 6, 4, 1) / 16.
    let shape = MlKem768::new();
    let corr = ideal(3, 4, 4, b"cbd");
    let s = run(
        &setup(4, 3, 4, &shape, &corr),
        &mut PrfCoins(h256(&[b"k"])),
        &mut Honest::new(),
    );
    let mut counts = [0f64; 5];
    for signs in &s.debug_signs {
        for v in shape.vals_from_signs(signs) {
            counts[((v.0 as i32 + 2) % 3329) as usize] += 1.0;
        }
    }
    let total: f64 = counts.iter().sum();
    assert_eq!(total as usize, 4 * 1536);
    let chi: f64 = counts
        .iter()
        .zip([1.0, 4.0, 6.0, 4.0, 1.0])
        .map(|(&c, w)| (c - total * w / 16.0).powi(2) / (total * w / 16.0))
        .sum();
    // 4 degrees of freedom: 18.47 is the 0.1 % point.
    assert!(chi < 18.47, "chi-square {chi} counts {counts:?}");
}

type Act<'a> = Box<dyn FnMut(usize, Msg<'_, F, Ext>, &Public<F, Ext>) + 'a>;
fn adversary<'a>(corrupt: &[usize], act: Act<'a>) -> FnAdversary<Act<'a>> {
    FnAdversary {
        corrupt: corrupt.iter().copied().collect(),
        act,
    }
}
#[track_caller]
fn blamed(s: &Session<F, Ext>) -> (Stage, BTreeSet<Blame>) {
    match &s.outcome {
        Outcome::Abort(Abort {
            stage,
            blamed,
            public_key_visible,
        }) => {
            assert!(!public_key_visible);
            assert!(
                s.public.t_opens.is_empty(),
                "a share of the public key was posted before the abort"
            );
            (*stage, blamed.clone())
        }
        other => panic!(
            "expected an abort, got {:?}",
            matches!(other, Outcome::Keys(_))
        ),
    }
}
fn only(v: usize) -> BTreeSet<Blame> {
    [Blame::Validator(v)].into()
}

#[test]
fn each_deviation_aborts_before_the_public_key_and_blames_only_its_author() {
    let shape = MlKem768::new();
    let corr = ideal(5, 1, 4, b"dev");
    let st = setup(7, 5, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"k"]));
    // A shifted share of x^2 in one slot.
    let mut adv = adversary(
        &[1],
        Box::new(|_, msg, _| {
            if let Msg::Products(m) = msg {
                m.w[100] = m.w[100] + F(1)
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Products, only(1))
    );
    // A shift of x^2 with the matching shift of the mask square guessed blind: still caught.
    let mut adv = adversary(
        &[1],
        Box::new(|_, msg, _| {
            if let Msg::Products(m) = msg {
                m.w[7] = m.w[7] + F(5);
                m.total[0] = m.total[0] + F(9);
                m.c[0][7] = m.c[0][7] + F(1234);
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Products, only(1))
    );
    // An opening that differs from the commitment, and a withheld one: blamed without an audit.
    let mut adv = adversary(
        &[2],
        Box::new(|_, msg, _| {
            if let Msg::ProductsOpening(Some(m)) = msg {
                m.w[0] = m.w[0] + F(1)
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Products, only(2))
    );
    let mut adv = adversary(
        &[2],
        Box::new(|_, msg, _| {
            if let Msg::ProductsOpening(m) = msg {
                *m = None
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Products, only(2))
    );
    // A wrong explicit share in one dealing: the fingerprints leave degree 2f.
    let mut adv = adversary(
        &[6],
        Box::new(|_, msg, _| {
            if let Msg::Deal {
                round: 3,
                to: 4,
                share,
            } = msg
            {
                *share = *share + F(1)
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Fingerprint, only(6))
    );
    // A dealer moves the secret of one dealing and keeps its shares on a polynomial of degree 2f
    // (n = 7: dealer 6 computes the shares of validators 6, 0, 1; the others are pairwise-key
    // outputs). Every degree check passes; the value no longer matches the authenticated one.
    let xs: Vec<F> = [0u16, 3, 4, 5, 6].map(F).to_vec();
    let rows = lagrange_rows(&xs, &[F(7), F(1), F(2)]);
    let shift: BTreeMap<usize, F> = [(6, rows[0][0]), (0, rows[1][0]), (1, rows[2][0])].into();
    let mut adv = adversary(
        &[6],
        Box::new(move |_, msg, _| {
            if let Msg::Deal {
                round: 0,
                to,
                share,
            } = msg
            {
                *share = *share + shift[&to]
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Mac, only(6))
    );
    // A member opens value - R shifted: the sharing is consistent, the MAC check fails.
    let mut adv = adversary(
        &[3],
        Box::new(|_, msg, _| {
            if let Msg::ConvOpen(d) = msg {
                d[5] = d[5] + F(2)
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Mac, only(3))
    );
    // A validator lies in a fingerprint.
    let mut adv = adversary(
        &[5],
        Box::new(|_, msg, _| {
            if let Msg::Fingerprint { public, .. } = msg {
                public[0] = public[0] + Ext::ONE
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Fingerprint, only(5))
    );
    // A member lies in the MAC check value, or opens a different one, or withholds it.
    let mut adv = adversary(
        &[0],
        Box::new(|_, msg, _| {
            if let Msg::Sigma(s) = msg {
                *s = *s + Ext::ONE
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Mac, only(0))
    );
    let mut adv = adversary(
        &[0],
        Box::new(|_, msg, _| {
            if let Msg::SigmaOpening(Some(s)) = msg {
                *s = *s + Ext::ONE
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Mac, only(0))
    );
    let mut adv = adversary(
        &[0],
        Box::new(|_, msg, _| {
            if let Msg::SigmaOpening(s) = msg {
                *s = None
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Mac, only(0))
    );
    // Two members shift the conversion openings so that the opened sum is unchanged: nothing is
    // wrong with any shared value, the run completes, and the key is valid.
    let mut adv = adversary(
        &[3, 4],
        Box::new(|who, msg, _| {
            if let Msg::ConvOpen(d) = msg {
                d[5] = if who == 3 { d[5] + F(2) } else { d[5] - F(2) };
            }
        }),
    );
    let mut s = run(&st, &mut coins(), &mut adv);
    assert_keys_ok(&mut s, &mut Honest::new());
    // A deviating member that refuses to open its seeds on abort is blamed for that as well.
    let mut adv = adversary(
        &[1, 4],
        Box::new(|who, msg, _| match msg {
            Msg::Products(m) if who == 1 => m.w[3] = m.w[3] + F(1),
            Msg::SeedOpening(open) if who == 4 => *open = false,
            _ => {}
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (
            Stage::Products,
            [Blame::Validator(1), Blame::Validator(4)].into()
        )
    );
}

#[test]
fn a_tampered_correlation_is_caught_and_traced_to_its_sender() {
    let shape = MlKem768::new();
    let params = QaParams {
        log_n: 13,
        c: 2,
        log_t: 2,
    };
    for (set, stage) in [
        (Set::Product(0), Stage::Products),
        (Set::Product(1), Stage::Products),
        (Set::MacLow, Stage::Mac),
        (Set::MacHigh, Stage::Mac),
    ] {
        let side = usize::from(matches!(set, Set::Product(1) | Set::MacHigh));
        let fault = Fault {
            side,
            message: Message::Last,
        };
        let tamper = Tamper {
            pair: (0, 2),
            set,
            key: 1,
            fault,
        };
        let corr = DealtPcg::deal(params, 3, b"public", b"simulation", Some(tamper), 3);
        let mut st = setup(4, 3, 1, &shape, &corr);
        st.committee = vec![3, 2, 1];
        let s = run(&st, &mut PrfCoins(h256(&[b"k"])), &mut Honest::new());
        assert_eq!(blamed(&s), (stage, only(st.committee[2 * side])), "{set:?}");
    }
    // The same in the ideal model: one member's share of a product is wrong at the source.
    let mut corr = ideal(3, 1, 4, b"bad");
    corr.corr[1].c[0][50] = corr.corr[1].c[0][50] + F(1);
    let s = run(
        &setup(4, 3, 1, &shape, &corr),
        &mut PrfCoins(h256(&[b"k"])),
        &mut Honest::new(),
    );
    assert_eq!(blamed(&s), (Stage::Products, [Blame::SeedSource].into()));
    let mut corr = ideal(3, 1, 4, b"bad");
    corr.corr[2].mac[10] = corr.corr[2].mac[10] + Ext::ONE;
    let s = run(
        &setup(4, 3, 1, &shape, &corr),
        &mut PrfCoins(h256(&[b"k"])),
        &mut Honest::new(),
    );
    assert_eq!(blamed(&s), (Stage::Mac, [Blame::SeedSource].into()));
}

#[test]
fn output_and_release_never_abort_and_cannot_be_steered() {
    let shape = MlKem768::new();
    let corr = ideal(7, 1, 4, b"out");
    let st = setup(10, 7, 1, &shape, &corr);
    let mut honest = run(&st, &mut PrfCoins(h256(&[b"k"])), &mut Honest::new());
    let ek = assert_keys_ok(&mut honest, &mut Honest::new());
    // f = 3 validators post garbage, a consistent wrong share, or nothing in the output round.
    let mut adv = adversary(
        &[0, 4, 9],
        Box::new(|who, msg, _| match msg {
            Msg::TOpen(post) if who == 0 => *post = None,
            Msg::TOpen(Some(post)) if who == 4 => post.public[0][17] = post.public[0][17] + F(1),
            Msg::TOpen(Some(post)) if who == 9 => {
                post.public[0][0] = post.public[0][0] + F(1);
                post.blind[0] = post.blind[0] + Ext::ONE;
            }
            Msg::Release(post) if who == 0 => *post = None,
            Msg::Release(Some(post)) if who == 4 => post.stored[3] = post.stored[3] + F(1),
            _ => {}
        }),
    );
    let mut s = run(&st, &mut PrfCoins(h256(&[b"k"])), &mut adv);
    assert_eq!(s.bad_output_shares, [0, 4, 9].into());
    // One attempt, the same key as the honest run, and it releases with the corrupt posts dropped.
    let Outcome::Keys(keys) = s.outcome.clone() else {
        panic!()
    };
    assert_eq!(encapsulation_key(&keys[0].seed, &keys[0].public), ek[0]);
    let (s_hat, bad) = s.release(0, &mut adv).unwrap();
    assert_eq!(bad, [0, 4].into());
    validate_dk_against_ek(&ek[0], &decapsulation_key(&ek[0], &s_hat)).unwrap();
}

/// What 2f active colluders can do after the checks: withhold their shares of the public vector.
/// They are named, no key comes out, and nothing about the secret is opened. With more than f
/// deviating validators the chain itself is outside its fault model.
#[test]
fn a_coalition_of_2f_can_stall_the_output_and_is_named() {
    let shape = MlKem768::new();
    let corr = ideal(5, 1, 4, b"stall");
    let st = setup(7, 5, 1, &shape, &corr);
    let mut adv = adversary(
        &[0, 1, 2, 3],
        Box::new(|_, msg, _| {
            if let Msg::TOpen(post) = msg {
                *post = None
            }
        }),
    );
    let s = run(&st, &mut PrfCoins(h256(&[b"k"])), &mut adv);
    assert_eq!(s.outcome, Outcome::Stalled([0, 1, 2, 3].into()));
}

#[test]
fn fuzz_deviations_never_blame_an_honest_validator() {
    let shape = MlKem768::new();
    let mut rng = Rng::new(&[b"fuzz"]);
    let (mut aborts, mut completions) = (0, 0);
    for trial in 0..40u64 {
        let n = [4usize, 7, 10][(trial % 3) as usize];
        let f = (n - 1) / 3;
        let members = 2 * f + 1;
        let corr = ideal(members, 1, 4, &trial.to_le_bytes());
        let st = setup(n, members, 1, &shape, &corr);
        // Up to 2f corrupt validators: a dishonest majority of the committee in most trials.
        let count = 1 + rng.below(2 * f as u64) as usize;
        let mut corrupt = BTreeSet::new();
        while corrupt.len() < count {
            corrupt.insert(rng.below(n as u64) as usize);
        }
        // Which message kinds the adversary touches this trial, and how often.
        let kinds: Vec<bool> = (0..9).map(|_| rng.below(3) == 0).collect();
        let mut local = Rng::new(&[b"fuzz adv", &trial.to_le_bytes()]);
        let mut bump = move |v: &mut F| *v = *v + F(1 + local.below(3328) as u16);
        let mut pick = Rng::new(&[b"fuzz pick", &trial.to_le_bytes()]);
        let mut adv = FnAdversary {
            corrupt: corrupt.clone(),
            act: |_who: usize, msg: Msg<'_, F, Ext>, _: &Public<F, Ext>| match msg {
                Msg::Products(m) if kinds[0] => {
                    let k = pick.below(m.w.len() as u64) as usize;
                    match pick.below(3) {
                        0 => bump(&mut m.w[k]),
                        1 => bump(&mut m.total[0]),
                        _ => bump(&mut m.c[0][k]),
                    }
                }
                Msg::ProductsOpening(m) if kinds[1] && pick.below(4) == 0 => {
                    if pick.below(2) == 0 {
                        *m = None
                    } else if let Some(m) = m {
                        bump(&mut m.w[0])
                    }
                }
                Msg::Deal { share, .. } if kinds[2] && pick.below(50) == 0 => bump(share),
                Msg::ConvOpen(d) if kinds[3] => {
                    let k = pick.below(d.len() as u64) as usize;
                    bump(&mut d[k])
                }
                Msg::ShareCommit { stored, .. } if kinds[4] => stored[0][0] ^= 1,
                Msg::Fingerprint { stored, public } if kinds[5] => {
                    if pick.below(2) == 0 {
                        stored[0] = stored[0] + Ext::ONE
                    } else {
                        public[0] = public[0] + Ext::ONE
                    }
                }
                Msg::Sigma(s) if kinds[6] => *s = *s + Ext::ONE,
                Msg::SigmaOpening(s) if kinds[7] && pick.below(3) == 0 => *s = None,
                Msg::SeedOpening(open) if kinds[8] => *open = pick.below(2) == 0,
                _ => {}
            },
        };
        let mut s = run(
            &st,
            &mut PrfCoins(h256(&[b"k", &trial.to_le_bytes()])),
            &mut adv,
        );
        match s.outcome.clone() {
            Outcome::Abort(a) => {
                aborts += 1;
                assert!(!a.public_key_visible && s.public.t_opens.is_empty());
                assert!(!a.blamed.is_empty(), "trial {trial}: an abort names nobody");
                for b in &a.blamed {
                    match b {
                        Blame::Validator(v) => {
                            assert!(corrupt.contains(v), "trial {trial}: honest {v} blamed")
                        }
                        other => panic!("trial {trial}: {other:?} blamed with a sound source"),
                    }
                }
            }
            Outcome::Keys(_) => {
                completions += 1;
                // Whatever was touched did not change any shared value: the key is valid. A
                // release can lack valid shares only when more than f validators deviated.
                if keys_ok(&mut s, &mut Honest::new()).is_none() {
                    assert!(
                        corrupt.len() > f,
                        "trial {trial}: release failed with {} deviators",
                        corrupt.len()
                    );
                }
            }
            Outcome::Stalled(who) => {
                assert!(
                    who.is_subset(&corrupt) && corrupt.len() > f,
                    "trial {trial}: stalled by {who:?}"
                );
            }
            other => panic!("trial {trial}: {other:?}"),
        }
    }
    assert!(
        aborts >= 10 && completions >= 3,
        "aborts {aborts} completions {completions}"
    );
}

// ---------------------------------------------------------------------------------------------
// Exhaustive checks over a toy field
// ---------------------------------------------------------------------------------------------

/// Pairwise values with a corrupt endpoint are fixed (the coalition knows them); the others are
/// read from the enumerated tape.
struct TapeCoins<'a> {
    corrupt: &'a BTreeSet<usize>,
    fixed: &'a mut BTreeMap<(usize, usize, usize, bool), T5>,
    seed: Hash,
    tape: &'a mut Tape,
}
impl SharedCoins<T5> for TapeCoins<'_> {
    fn draw(&mut self, dealer: usize, other: usize, round: usize, additive: bool) -> T5 {
        if self.corrupt.contains(&dealer) || self.corrupt.contains(&other) {
            let seed = self.seed;
            *self
                .fixed
                .entry((dealer, other, round, additive))
                .or_insert_with(|| PrfCoins(seed).draw(dealer, other, round, additive))
        } else {
            crate::rng::Coins::<T5>::field(self.tape)
        }
    }
}

type Views = BTreeMap<Vec<u32>, BTreeMap<Vec<u32>, BTreeMap<Hash, u128>>>;

const TOY_P: u32 = 5;
type T5 = Fp<TOY_P>;

/// Run the whole protocol once for every value of the honest parties' randomness, with the
/// coalition's randomness fixed. Returns, per public output and per secret, the weighted multiset
/// of coalition views, and the number of runs.
fn enumerate_views(
    committee: &[usize],
    coalition: &BTreeSet<usize>,
    seed: u8,
    prefix: &[u32],
) -> (Views, u64) {
    let corrupt_members: BTreeSet<usize> = (0..committee.len())
        .filter(|i| coalition.contains(&committee[*i]))
        .collect();
    let fixed_seed = h256(&[b"coalition", &[seed]]);
    let mut fixed = BTreeMap::new();
    let shape = Toy(1);
    let mut out: Views = BTreeMap::new();
    let mut tape = Tape::with_prefix(prefix);
    let mut runs = 0;
    loop {
        tape.used = 0;
        runs += 1;
        // One sign slot and two blind slots.
        let corr = IdealCorr::<T5, T5>::sample_split(
            committee.len(),
            3,
            1,
            2,
            &corrupt_members,
            &mut Rng::new(&[b"coalition corr", &fixed_seed]),
            &mut tape,
        );
        let st = Setup {
            n: 4,
            committee: committee.to_vec(),
            keys: 1,
            shape: &shape,
            corr: &corr,
            session: h256(&[b"toy"]),
            commitments: Commitments::Ideal,
        };
        let mut coins = TapeCoins {
            corrupt: coalition,
            fixed: &mut fixed,
            seed: fixed_seed,
            tape: &mut tape,
        };
        let s = run(&st, &mut coins, &mut Honest::new());
        match &s.outcome {
            Outcome::Keys(keys) => {
                // A tape of `used` digits stands for all its extensions: weight P^(24 - used).
                let weight = (TOY_P as u128).pow(24 - tape.used.max(prefix.len()) as u32);
                let public: Vec<u32> = keys[0].public.iter().map(|v| v.0).collect();
                let secret: Vec<u32> = s.debug_signs[0].iter().map(|v| v.0).collect();
                *out.entry(public)
                    .or_default()
                    .entry(secret)
                    .or_default()
                    .entry(h256(&[&s.view(coalition)]))
                    .or_default() += weight;
            }
            Outcome::TooFewSlots => {}
            other => panic!("an honest run did not finish: {other:?}"),
        }
        if !tape.advance(TOY_P) {
            return (out, runs);
        }
    }
}

/// Exact comparison of the coalition's view distributions at toy size: GF(5), n = 4, f = 1, one
/// shared sign. Enumerates every value of the honest parties' randomness. `Ok` when, for every
/// public output, the distribution of the coalition's whole view (every broadcast, and every share
/// dealt to it) is the same for both signs and the signs are equally likely.
fn compare_views(committee: &[usize], coalition: &[usize], seed: u8) -> Result<String, String> {
    let coalition: BTreeSet<usize> = coalition.iter().copied().collect();
    let prefixes: Vec<[u32; 1]> = (0..TOY_P).map(|a| [a]).collect();
    let parts: Vec<(Views, u64)> = std::thread::scope(|scope| {
        let handles: Vec<_> = prefixes
            .iter()
            .map(|p| {
                let coalition = &coalition;
                scope.spawn(move || enumerate_views(committee, coalition, seed, p))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut all: Views = BTreeMap::new();
    let mut runs = 0;
    for (part, r) in parts {
        runs += r;
        for (public, secrets) in part {
            for (secret, views) in secrets {
                for (view, w) in views {
                    *all.entry(public.clone())
                        .or_default()
                        .entry(secret.clone())
                        .or_default()
                        .entry(view)
                        .or_default() += w;
                }
            }
        }
    }
    let mut by_secret: BTreeMap<Vec<u32>, u128> = BTreeMap::new();
    let mut distinct_views = 0;
    for (public, secrets) in &all {
        let totals: Vec<u128> = secrets.values().map(|v| v.values().sum()).collect();
        for (secret, total) in secrets.keys().zip(&totals) {
            *by_secret.entry(secret.clone()).or_default() += total;
        }
        let first = secrets.values().next().unwrap();
        distinct_views += first.len();
        for (views, total) in secrets.values().zip(&totals) {
            if views.len() != first.len() {
                return Err(format!(
                    "public {public:?}: the sets of possible views differ between secrets"
                ));
            }
            for (view, w) in views {
                let Some(w0) = first.get(view) else {
                    return Err(format!(
                        "public {public:?}: a view occurs for one secret only"
                    ));
                };
                // w / total == w0 / totals[0], in integers.
                if w * totals[0] != w0 * total {
                    return Err(format!(
                        "public {public:?}: view probabilities differ between secrets"
                    ));
                }
            }
        }
    }
    // Not vacuous: both signs occur under the one public output, and the views do vary.
    if by_secret.len() != 2 || all.len() != 1 || distinct_views < 100 {
        return Err(format!(
            "degenerate enumeration: {} secrets, {} outputs, {distinct_views} views",
            by_secret.len(),
            all.len()
        ));
    }
    let w: Vec<u128> = by_secret.values().copied().collect();
    if w[0] != w[1] {
        return Err(format!("the signs are not equally likely: {w:?}"));
    }
    Ok(format!(
        "{runs} runs, {distinct_views} distinct views per sign"
    ))
}

/// The committee is 2f + 1 = 3 validators and both colluders are members: one honest member.
#[test]
#[ignore = "minutes of CPU; run by name, see REPORT.md section 6"]
fn exhaustive_privacy_two_of_three_members_collude() {
    println!("{}", compare_views(&[0, 1, 2], &[0, 2], 1).unwrap());
}

/// The committee is f + 1 = 2 validators; one member and one validator outside it collude.
#[test]
#[ignore = "minutes of CPU; run by name, see REPORT.md section 6"]
fn exhaustive_privacy_member_and_outside_validator_collude() {
    println!("{}", compare_views(&[0, 1], &[0, 2], 2).unwrap());
}

/// The comparison is able to fail: 2f + 1 = 3 colluders (two members and an outside validator)
/// see views that determine the sign.
#[test]
fn exhaustive_comparison_fails_for_a_full_quorum() {
    let err = compare_views(&[0, 1, 3], &[0, 1, 2], 3).unwrap_err();
    assert!(
        err.contains("differ") || err.contains("one secret only"),
        "{err}"
    );
}

/// Exhaust all nonzero y shifts and all c, M shifts for one used slot.
#[test]
fn exhaustive_product_check_soundness() {
    fn worst<const P: u32>(d: usize) {
        let mut worst = 0;
        let q = (P as u64).pow(d as u32);
        let limbs = |v: u64| {
            (0..d)
                .map(|l| Fp::<P>(((v / (P as u64).pow(l as u32)) % P as u64) as u32))
                .collect::<Vec<_>>()
        };
        for dy in 1..P {
            for dc in (0..q).map(limbs) {
                for dm in (0..q).map(limbs) {
                    let mut passes = 0;
                    for x in (0..P).map(Fp::<P>) {
                        let y = x * x + Fp(dy);
                        if y == Fp(0) {
                            continue;
                        }
                        for m in (0..q).map(limbs) {
                            let mu =
                                crate::field::mask_mul(&m, &m, crate::field::least_non_residue());
                            let open = ProductOpen {
                                w: vec![y],
                                root: [0; 32],
                                c: (0..d).map(|l| vec![x * m[l] + dc[l]]).collect(),
                                total: (0..d).map(|l| mu[l] + dm[l]).collect(),
                            };
                            passes += check_products(&[&open], &[y], &[], d) as u64;
                        }
                    }
                    worst = worst.max(passes);
                }
            }
        }
        assert!(
            worst > 0 && worst <= 2 * P as u64,
            "p={P}, d={d}: {worst} of {}",
            P as u64 * q
        );
    }
    worst::<5>(1);
    worst::<7>(1);
    worst::<5>(2);
}

#[test]
fn zero_slots_require_bound_mask_openings() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"zero slots");
    let st = setup(4, 3, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"zero coins"]));
    let mut honest = run(&st, &mut coins(), &mut Honest::new());
    assert_keys_ok(&mut honest, &mut Honest::new());
    let count = (0..corr.slots() - BLIND)
        .filter(|&k| corr.corr.iter().fold(F(0), |a, m| a + m.x[k]) == F(0))
        .count();
    assert!(count > 0);
    assert!(honest.public.zero_opens.iter().all(|p| p.len() == count));
    for which in 0..4 {
        let mut adv = adversary(
            &[2],
            Box::new(move |_, msg, _| {
                if let Msg::ZeroOpenings(p) = msg {
                    match which {
                        0 => p[0].value[3] = p[0].value[3] + F(1),
                        1 => p[0].path[0][0] ^= 1,
                        2 => p[0].salt[0] ^= 1,
                        _ => p.clear(),
                    }
                }
            }),
        );
        assert_eq!(
            blamed(&run(&st, &mut coins(), &mut adv)),
            (Stage::Products, only(2))
        );
    }
}

#[test]
fn toy_slot_selection_preserves_the_enumeration() {
    let mut rng = Rng::new(&[b"toy slot selection"]);
    let mut counts = [0usize; 2];
    for _ in 0..32 {
        let corr = IdealCorr::<T5, T5>::sample(3, 3, 1, 2, &mut rng);
        let st = Setup {
            n: 4,
            committee: vec![0, 1, 2],
            keys: 1,
            shape: &Toy(1),
            corr: &corr,
            session: h256(&[b"toy"]),
            commitments: Commitments::Ideal,
        };
        let (x, m) = corr.corr.iter().fold((Fp(0), Fp(0)), |(x, m), row| {
            (x + row.x[0], m + row.m[0][0])
        });
        let usable = x != Fp(0) && m != Fp(0);
        let out = run(
            &st,
            &mut PrfCoins(h256(&[b"toy coins"])),
            &mut Honest::new(),
        )
        .outcome;
        if usable {
            assert!(matches!(out, Outcome::Keys(_)));
        } else {
            assert_eq!(out, Outcome::TooFewSlots);
        }
        counts[usable as usize] += 1;
    }
    assert!(counts.iter().all(|&n| n > 0));
}

#[test]
fn signed_envelopes_reject_mutations_at_every_stage() {
    use crate::auth::Kind;
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"zero slots");
    let st = setup(4, 3, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"signatures"]));
    for (kind, stage) in [
        (Kind::ProductCommit, Stage::Products),
        (Kind::Products, Stage::Products),
        (Kind::Zeros, Stage::Products),
        (Kind::Deal, Stage::Deal),
        (Kind::Conversion, Stage::Conversion),
        (Kind::ShareCommit, Stage::Fingerprint),
        (Kind::Fingerprint, Stage::Fingerprint),
        (Kind::MacCommit, Stage::Mac),
        (Kind::Mac, Stage::Mac),
        (Kind::Output, Stage::Output),
        (Kind::Release, Stage::Release),
    ] {
        let mut adv = adversary(
            &[1],
            Box::new(move |_, msg, _| {
                if let Msg::Signature { kind: k, signature } = msg
                    && k == kind
                {
                    signature[0] ^= 1;
                }
            }),
        );
        let mut s = run(&st, &mut coins(), &mut adv);
        match kind {
            Kind::Output => {
                assert_eq!(s.bad_output_shares, [1].into());
                assert_keys_ok(&mut s, &mut Honest::new());
            }
            Kind::Release => assert_eq!(s.release(0, &mut adv).unwrap().1, [1].into()),
            _ => assert_eq!(blamed(&s), (stage, only(1)), "{kind:?}"),
        }
    }
}

#[test]
fn private_deal_openings_bind_each_recipient() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"private");
    let st = setup(4, 3, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"deal test"]));
    let mut s = run(&st, &mut coins(), &mut Honest::new());
    assert_keys_ok(&mut s, &mut Honest::new());
    assert_eq!(s.public.deal_commits.len(), 4);
    assert!(s.public.deal_commits.iter().all(|v| v.len() == 3));
    let rounds = st.converted().div_ceil(2);
    assert_eq!(
        s.traffic.stage(Stage::Deal, 0),
        12 * rounds as u64 + 3 * 512 + crate::auth::SIGNATURE_BITS
    );
    for recipient in [0, 1, 2] {
        let mut adv = adversary(
            &[3],
            Box::new(move |_, msg, _| {
                if let Msg::DealOpening { to, salt } = msg
                    && to == recipient
                {
                    salt[0] ^= 1;
                }
            }),
        );
        assert_eq!(
            blamed(&run(&st, &mut coins(), &mut adv)),
            (Stage::Deal, only(3))
        );
    }
}

/// `x + q`: the same residue as `x`, and not a field element.
fn lifted(x: F) -> F {
    F(x.0 + 3329)
}

#[test]
fn canonical_root_inv_is_total() {
    use crate::field::PrimeField;
    assert_eq!(F(4).canonical_root_inv(), Some(F::inv(F(2))));
    assert_eq!(F(0).canonical_root_inv(), None);
    for x in [3329, 3330, 3329 + 4, 6657, u16::MAX] {
        assert_eq!(F(x).canonical_root_inv(), None, "{x}");
    }
}

/// A member's term is the last one added to each sum when it is last in committee order, so a
/// lifted share of `x^2` leaves the opened square at or above `q` in about half of the slots.
#[test]
fn a_non_canonical_product_share_is_blamed_at_the_opening() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"canonical products");
    let st = setup(4, 3, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"canonical"]));
    for part in 0..3 {
        let mut adv = adversary(
            &[2],
            Box::new(move |_, msg, _| {
                if let Msg::Products(m) = msg {
                    match part {
                        0 => m.w[..64].iter_mut().for_each(|x| *x = lifted(*x)),
                        1 => m.c[0][..64].iter_mut().for_each(|x| *x = lifted(*x)),
                        _ => m.total[0] = lifted(m.total[0]),
                    }
                }
            }),
        );
        assert_eq!(
            blamed(&run(&st, &mut coins(), &mut adv)),
            (Stage::Products, only(2)),
            "part {part}"
        );
    }
}

/// The root of the mask tree is the member's own, so it can commit to leaves that are not field
/// elements and open them with valid paths.
#[test]
fn a_non_canonical_zero_opening_is_blamed_under_the_senders_own_root() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"zero slots");
    let st = setup(4, 3, 1, &shape, &corr);
    let masked = corr.slots() - st.blind_slots();
    let mut mu = corr.member(2).mu.clone();
    mu[0].iter_mut().for_each(|x| *x = F(u16::MAX));
    let tree = MuTree::new(&mu, masked, corr.salt_key(2), st.session);
    let mut opened = 0;
    let mut adv = adversary(
        &[2],
        Box::new(|_, msg, public| match msg {
            Msg::Products(m) => m.root = tree.nodes[1],
            Msg::ZeroOpenings(proofs) => {
                let square = |k: usize| {
                    public
                        .product_opens
                        .iter()
                        .flatten()
                        .fold(F(0), |a, m| a + m.w[k])
                };
                *proofs = (0..masked)
                    .filter(|&k| square(k) == F(0))
                    .map(|k| tree.open(&mu, k))
                    .collect();
                opened = proofs.len();
            }
            _ => {}
        }),
    );
    let s = run(&st, &mut PrfCoins(h256(&[b"canonical"])), &mut adv);
    drop(adv);
    assert!(opened > 0);
    assert_eq!(blamed(&s), (Stage::Products, only(2)));
}

/// A dealer's explicit share reaches one validator. That validator holds the dealer's signed
/// commitment to it and its salt, so a value that is not an element convicts the dealer. The
/// dealer's own share is its own state: its representation is nobody's business.
#[test]
fn a_non_canonical_dealt_share_is_blamed_on_its_dealer() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"canonical deal");
    let st = setup(4, 3, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"canonical"]));
    let mut done = false;
    let mut adv = adversary(
        &[3],
        Box::new(|_, msg, _| {
            if let Msg::Deal { to, share, .. } = msg
                && to != 3
                && !done
            {
                *share = lifted(*share);
                done = true;
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut coins(), &mut adv)),
        (Stage::Deal, only(3))
    );
    let mut adv = adversary(
        &[3],
        Box::new(|_, msg, _| {
            if let Msg::Deal { to: 3, share, .. } = msg {
                *share = lifted(*share);
            }
        }),
    );
    let mut s = run(&st, &mut coins(), &mut adv);
    assert_keys_ok(&mut s, &mut Honest::new());
}

#[test]
fn a_non_canonical_conversion_opening_is_blamed_on_its_sender() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"canonical conversion");
    let st = setup(4, 3, 1, &shape, &corr);
    let mut adv = adversary(
        &[1],
        Box::new(|_, msg, _| {
            if let Msg::ConvOpen(d) = msg {
                d[0] = lifted(d[0]);
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut PrfCoins(h256(&[b"canonical"])), &mut adv)),
        (Stage::Conversion, only(1))
    );
}

#[test]
fn a_non_canonical_fingerprint_is_blamed_on_its_sender() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"canonical fingerprint");
    let st = setup(4, 3, 1, &shape, &corr);
    for which in 0..2 {
        let mut adv = adversary(
            &[1],
            Box::new(move |_, msg, _| {
                if let Msg::Fingerprint { stored, public } = msg {
                    let limb = if which == 0 {
                        &mut stored[0].0[0]
                    } else {
                        &mut public[0].0[12]
                    };
                    *limb = lifted(*limb);
                }
            }),
        );
        let s = run(&st, &mut PrfCoins(h256(&[b"canonical"])), &mut adv);
        assert_eq!(blamed(&s), (Stage::Fingerprint, only(1)), "which {which}");
    }
}

/// The first member's term is the first one added to the sum of the MAC shares, and one addition
/// reduces it: before the check a lifted share went through with nobody named.
#[test]
fn a_non_canonical_mac_share_is_blamed_on_its_sender() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"canonical mac");
    let st = setup(4, 3, 1, &shape, &corr);
    let mut adv = adversary(
        &[0],
        Box::new(|_, msg, _| {
            if let Msg::Sigma(s) = msg {
                s.0[0] = lifted(s.0[0]);
            }
        }),
    );
    assert_eq!(
        blamed(&run(&st, &mut PrfCoins(h256(&[b"canonical"])), &mut adv)),
        (Stage::Mac, only(0))
    );
}

/// A validator that commits to a second encoding of its share of the public vector and opens it.
/// The fingerprint is the same for both encodings.
#[test]
fn a_non_canonical_output_share_is_rejected_under_the_senders_own_commitment() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"canonical output");
    let st = setup(4, 3, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"canonical"]));
    let mut honest = run(&st, &mut coins(), &mut Honest::new());
    let ek = assert_keys_ok(&mut honest, &mut Honest::new());
    let open = honest.public.t_opens[1].clone().unwrap();
    for which in 0..2 {
        let (mut public, mut blind) = (open.public[0].clone(), open.blind[0]);
        if which == 0 {
            public[0] = lifted(public[0]);
        } else {
            blind.0[0] = lifted(blind.0[0]);
        }
        let commit = hash_share(Commitments::Hash, b"public", &public, blind, &open.nonce[0]);
        let mut adv = adversary(
            &[1],
            Box::new(|_, msg, _| match msg {
                Msg::ShareCommit {
                    public: commits, ..
                } => commits[0] = commit,
                Msg::TOpen(Some(post)) => {
                    post.public[0] = public.clone();
                    post.blind[0] = blind;
                }
                _ => {}
            }),
        );
        let s = run(&st, &mut coins(), &mut adv);
        drop(adv);
        assert_eq!(s.bad_output_shares, [1].into(), "which {which}");
        let Outcome::Keys(keys) = &s.outcome else {
            panic!("no keys")
        };
        assert_eq!(encapsulation_key(&keys[0].seed, &keys[0].public), ek[0]);
    }
}

#[test]
fn a_non_canonical_released_share_is_rejected_under_the_senders_own_commitment() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"canonical release");
    let st = setup(4, 3, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"canonical"]));
    let mut honest = run(&st, &mut coins(), &mut Honest::new());
    let mut seen = None;
    let mut spy = adversary(
        &[1],
        Box::new(|_, msg, _| {
            if let Msg::Release(Some(post)) = msg {
                seen = Some(post.clone());
            }
        }),
    );
    let (want, _) = honest.release(0, &mut spy).unwrap();
    drop(spy);
    let post = seen.unwrap();
    for which in 0..2 {
        let (mut stored, mut blind) = (post.stored.clone(), post.blind);
        if which == 0 {
            stored[0] = lifted(stored[0]);
        } else {
            blind.0[0] = lifted(blind.0[0]);
        }
        let commit = hash_share(Commitments::Hash, b"stored", &stored, blind, &post.nonce);
        let mut adv = adversary(
            &[1],
            Box::new(|_, msg, _| match msg {
                Msg::ShareCommit {
                    stored: commits, ..
                } => commits[0] = commit,
                Msg::Release(Some(post)) => {
                    post.stored = stored.clone();
                    post.blind = blind;
                }
                _ => {}
            }),
        );
        let mut s = run(&st, &mut coins(), &mut adv);
        assert!(matches!(s.outcome, Outcome::Keys(_)));
        let (got, rejected) = s.release(0, &mut adv).unwrap();
        assert_eq!(rejected, [1].into(), "which {which}");
        assert_eq!(got, want);
    }
}

#[test]
fn release_on_a_session_without_that_key_returns_none() {
    let shape = MlKem768::new();
    let corr = ideal(3, 1, 4, b"release none");
    let st = setup(4, 3, 1, &shape, &corr);
    let coins = || PrfCoins(h256(&[b"canonical"]));
    let mut adv = adversary(
        &[1],
        Box::new(|_, msg, _| {
            if let Msg::ProductsOpening(m) = msg {
                *m = None
            }
        }),
    );
    let mut aborted = run(&st, &mut coins(), &mut adv);
    assert!(matches!(aborted.outcome, Outcome::Abort(_)));
    assert_eq!(aborted.release(0, &mut Honest::new()), None);
    let mut s = run(&st, &mut coins(), &mut Honest::new());
    assert_eq!(s.release(1, &mut Honest::new()), None);
    assert!(s.release(0, &mut Honest::new()).is_some());
}
