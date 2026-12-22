use super::*;
use Mode::*;
use pqtr_sched::Slot;
use proof::Domain;

type Book = Vec<Order>;
fn cfg(p: u32, f: usize, levels: usize, bits: usize, mode: Mode) -> Config {
    Config {
        tag: Tag::new(
            Kind::Aggregate,
            Slot {
                chain_id: 0,
                epoch: 0,
                round: 1,
                outcome: 0,
            },
        ),
        field: Field::new(p, if p == 251 || p == 524287 { 2 } else { 3 }),
        f,
        levels,
        bits,
        mode,
    }
}
fn dot(l: usize, s: bool) -> Order {
    Order::new(4, 0, l, s, 1)
}
fn books(levels: usize, b: usize, bits: usize) -> Vec<Book> {
    let mut kinds = vec![];
    for l in 0..levels {
        for s in [false, true] {
            for q in 0..1 << bits {
                kinds.push(Order::new(
                    levels,
                    bits,
                    l,
                    s,
                    if bits == 0 { 1 } else { q },
                ));
            }
        }
    }
    let mut out = vec![vec![]];
    for _ in 0..b {
        out = out
            .into_iter()
            .flat_map(|a| {
                kinds.iter().map(move |o| {
                    let mut b = a.clone();
                    b.push(o.clone());
                    b
                })
            })
            .collect()
    }
    out
}
fn reference(b: &[Order]) -> (usize, Row, u32) {
    let supply: u32 = b.iter().map(|o| o.supply).sum();
    let demand = |p: usize| {
        b.iter()
            .map(|o| o.w[p + 1..].iter().sum::<u32>())
            .sum::<u32>()
    };
    let p = (0..).find(|&p| demand(p) <= supply).unwrap();
    let mut left = supply - demand(p);
    let turn = left;
    let fills = b
        .iter()
        .map(|o| {
            let at = left.min(o.w[p]);
            left -= at;
            at + o.w[p + 1..].iter().sum::<u32>()
        })
        .collect();
    assert_eq!(left, 0);
    (p, fills, turn)
}
fn check(e: &Engine, b: &[Order], r: &Outcome, bad: Option<usize>) {
    let good: Book = b
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != bad)
        .map(|(_, o)| o.clone())
        .collect();
    let (p, fills, _) = reference(&good);
    assert_eq!(r.price, p);
    assert_eq!(
        r.rejected.iter().map(|x| x.0).collect::<Vec<_>>(),
        bad.into_iter().collect::<Vec<_>>()
    );
    let got: Row = b
        .iter()
        .enumerate()
        .filter_map(|(i, o)| Some(o.read(e.k, e.cfg.mode, p, r.padded[i]?, e.pads[i])))
        .collect();
    assert_eq!(got, fills);
    assert_eq!(r.certificate, (e.cfg.mode == Bit).then_some(0))
}
fn checked(e: &mut Engine, b: &Book) {
    let r = e.run(b).unwrap();
    check(e, b, &r, None)
}
fn random(c: Config, n: usize, seed: u64) -> Book {
    let mut d = Draw::new(seed, b"book", 0);
    (0..n)
        .map(|_| {
            Order::new(
                c.levels,
                c.bits,
                d.next(c.field) as usize % c.levels,
                d.next(c.field) % 2 == 0,
                if c.bits == 0 {
                    1
                } else {
                    d.next(c.field) % (1 << c.bits)
                },
            )
        })
        .collect()
}
#[test]
fn matches_reference_random() {
    for i in 0..200 {
        for mode in [Bit, Value] {
            let c = cfg(
                if i % 3 == 0 { 127 } else { 8191 },
                1 + i % 2,
                2 << (i % 4),
                0,
                mode,
            );
            checked(
                &mut Engine::new(c, i as u64),
                &random(c, 1 + i % 8, i as u64),
            )
        }
    }
}
#[test]
fn matches_reference_exhaustive() {
    let mut count = 0;
    for n in 1..=3 {
        for b in books(4, n, 0) {
            for mode in [Bit, Value] {
                checked(&mut Engine::new(cfg(31, 1, 4, 0, mode), count), &b);
                count += 1
            }
            let p = reference(&b).0;
            assert!(p == 0 || b.iter().any(|o| o.w[p] > 0))
        }
    }
    assert_eq!(count, 1168)
}
#[test]
fn blocks_match_reference() {
    for i in 0..150 {
        let c = cfg(
            if i % 3 == 0 { 251 } else { 8191 },
            1 + i % 2,
            2 << (i % 4),
            1 << (i % 3),
            Value,
        );
        checked(
            &mut Engine::new(c, i as u64),
            &random(c, 1 + i % 7, i as u64),
        )
    }
    for (i, b) in books(4, 2, 2).iter().enumerate() {
        checked(&mut Engine::new(cfg(31, 1, 4, 2, Value), i as u64), b)
    }
}
#[test]
fn wrong_and_missing_posts() {
    let c = cfg(8191, 2, 8, 0, Bit);
    for i in 0..40 {
        for silent in [false, true] {
            let mut e = Engine::new(c, i);
            if silent {
                e.fixture.silent = vec![1, 5]
            } else {
                e.fixture.wrong = vec![0, 6]
            }
            checked(&mut e, &random(c, 5, i));
            assert!(e.stats.exposed.is_empty());
        }
    }
    let mut e = Engine::new(c, 1);
    e.fixture.wrong = vec![4, 5, 6];
    assert_eq!(e.run(&random(c, 2, 1)).unwrap_err(), Error::Undecodable);
}
#[test]
fn adversary_recomputes_honest_posts() {
    let c = cfg(8191, 2, 16, 0, Bit);
    let mut e = Engine::new(c, 11);
    checked(&mut e, &random(c, 10, 5));
    for p in &e.view.posts {
        let mut ys = vec![p.value.unwrap()];
        ys.extend(&p.corrupt);
        for (w, &v) in e.weights.iter().zip(&p.sent) {
            assert_eq!(Some(e.k.dot(w, &ys)), v)
        }
    }
}
fn malformed(p: u32, bits: usize) -> Book {
    let a = p - 1;
    let cases = if bits == 0 {
        vec![
            ([0, 2, 0, 0], 0, 1, vec![]),
            ([0, 1, 1, 0], 0, 1, vec![]),
            ([0; 4], 1, 1, vec![]),
            ([2, 0, 0, a], 0, 1, vec![]),
            ([0, 0, 1, 0], 2, 1, vec![]),
            ([0, 0, 1, 0], a, 1, vec![]),
            ([0, 0, 0, 3], 0, 1, vec![]),
        ]
    } else {
        vec![
            ([0, 3, 3, 0], 0, 3, vec![1, 1]),
            ([0, 2, 0, 0], 0, 3, vec![1, 1]),
            ([1, 2, 0, 0], 0, 3, vec![1, 1]),
            ([0, 5, 0, 0], 0, 5, vec![1, 0]),
            ([0, 5, 0, 0], 0, 5, vec![1, 2]),
            ([0, 3, 0, 0], 1, 3, vec![1, 1]),
            ([0, a, 0, 0], 0, a, vec![1, 1]),
        ]
    };
    cases
        .into_iter()
        .map(|(w, supply, quantity, bits)| Order {
            w: w.to_vec(),
            supply,
            quantity,
            bits,
            mine: true,
            ..dot(0, false)
        })
        .collect()
}
fn reject(bits: usize, mode: Mode, n: usize) {
    let c = cfg(8191, 1, 4, bits, mode);
    for i in 0..60 {
        let mut b = random(c, n, i as u64);
        let j = i % (n + 1);
        b.insert(j, malformed(8191, bits)[i % 7].clone());
        let mut e = Engine::new(c, i as u64);
        let r = e.run(&b).unwrap();
        check(&e, &b, &r, Some(j));
        assert!(r.exposed.is_empty());
        assert_eq!(r.rejected[0].1, Error::Invalid)
    }
}
#[test]
fn malformed_orders_are_rejected() {
    for mode in [Bit, Value] {
        reject(0, mode, 4)
    }
}
#[test]
fn malformed_blocks_are_rejected() {
    reject(2, Value, 3)
}
#[test]
fn soundness_error_exhaustive() {
    let mut c = cfg(31, 0, 4, 0, Bit);
    c.field = Field::new(31, 1);
    let domain = Domain::new(c.field, 5);
    for cheat in [false, true] {
        let mut worst = 0;
        for o in malformed(31, 0) {
            for seed in 0..4 {
                let mut o = o.clone();
                if cheat {
                    o.cheat = (6 + seed..12 + seed).collect()
                }
                let mut hits = 0;
                for t in 6..31 {
                    let mut e = Engine::new(c, seed as u64);
                    e.fixture.script = vec![ONE, lift(t)];
                    hits += usize::from(e.deal(0, &o, &domain).is_ok())
                }
                worst = worst.max(hits)
            }
        }
        assert!(worst <= 10 && (!cheat || worst >= 6));
        println!("fitted={cheat}, worst {worst}/25")
    }
}
#[test]
fn inconsistent_sharing_is_rejected() {
    let c = cfg(8191, 1, 4, 0, Bit);
    for trial in 0..30 {
        for how in 0..3 {
            let mut b = random(c, 3, trial);
            let mut o = dot(1, false);
            o.split = if how == 1 { vec![2, 3] } else { vec![2] };
            b.insert(2, o);
            let mut e = Engine::new(c, trial);
            if how == 2 {
                e.fixture.wrong = vec![3]
            }
            let r = e.run(&b).unwrap();
            check(&e, &b, &r, Some(2));
            if how == 2 {
                assert_eq!(r.rejected[0].1, Error::Undecodable);
                assert!(r.exposed.is_empty())
            } else {
                assert_eq!(r.rejected[0].1, Error::Inconsistent);
                assert!(!r.exposed.is_empty());
                assert!(r.exposed.iter().all(|&(j, m)| j == 2 && m <= 3))
            }
        }
    }
}
#[test]
fn two_polynomials_decode_two_ways() {
    let c = cfg(8191, 1, 4, 0, Bit);
    let mut e = Engine::new(c, 3);
    e.fixture.skip = true;
    let mut o = dot(1, false);
    o.split = vec![2];
    let d = e.deal(0, &o, &Domain::new(c.field, 5)).unwrap();
    for back in [false, true] {
        let mut result = vec![];
        for (i, row) in d.w.iter().enumerate() {
            let mut v = row.clone();
            if back && i == 1 {
                v[3] = e.k.add(v[3], 1)
            }
            if back && i == 3 {
                v[3] = e.k.sub(v[3], 1)
            }
            result.push(e.open(1, "w", i, &v).unwrap())
        }
        assert_eq!(result, dot(if back { 3 } else { 1 }, false).w)
    }
}
#[test]
fn without_validity_a_bad_order_gets_through() {
    for (i, mut b) in [
        vec![dot(0, true); 4],
        vec![dot(2, true), dot(1, true), dot(0, true), dot(3, false)],
    ]
    .into_iter()
    .enumerate()
    {
        b.push(malformed(8191, 0).pop().unwrap());
        let c = cfg(8191, 1, 4, 0, Bit);
        let mut e = Engine::new(c, 1);
        e.fixture.skip = true;
        let r = e.run(&b);
        if i == 0 {
            let r = r.unwrap();
            assert_eq!(e.k.sub(r.padded[4].unwrap(), e.pads[4]), 3);
            assert_eq!(r.certificate, Some(0))
        } else {
            assert_eq!(r.unwrap_err(), Error::Certificate)
        }
        let mut e = Engine::new(c, 1);
        let r = e.run(&b).unwrap();
        check(&e, &b, &r, Some(4))
    }
}
#[test]
fn counts() {
    for (f, n, bits) in [(2, 10, 0), (3, 12, 0), (3, 12, 6)] {
        for mode in [Bit, Value] {
            if bits > 0 && mode == Bit {
                continue;
            }
            let c = cfg(8191, f, 16, bits, mode);
            let b = random(c, n, 21);
            let mut e = Engine::new(c, 2);
            let r = e.run(&b).unwrap();
            check(&e, &b, &r, None);
            assert_eq!(r.comparisons, 4 + if mode == Bit { n } else { 0 });
            assert_eq!(r.entries, 192 * r.comparisons);
            assert_eq!(
                e.view.posts.len(),
                n * (13 + usize::from(bits > 0))
                    + r.comparisons
                    + 4
                    + 2 * r.products
                    + n
                    + usize::from(mode == Bit)
            )
        }
    }
}
#[test]
fn checked_stock_end_to_end() {
    for mode in [Bit, Value] {
        let c = cfg(127, 2, 8, 0, mode);
        let b = random(c, 10, 3);
        let sim = c.simulate(&b, 3).unwrap();
        let mut e = Engine::new(c, 3);
        e.pads = sim.pads;
        check(&e, &b, &sim.public, None);
        assert_eq!(sim.public.rounds(), if mode == Bit { 16 } else { 12 })
    }
}
