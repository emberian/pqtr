use super::*;
use Mode::*;
use pqtr_sched::Slot;
use proof::Domain;

impl Engine {
    /// Deal and check one order on its own, under the scripted or opened
    /// beacon.
    fn check_one(&mut self, o: &Order, dom: &Domain) -> Result<()> {
        let d = self.deal(0, o, dom)?;
        let round = self.view.posts.iter().map(|p| p.round).max().unwrap_or(0) + 1;
        if self.validity(round, vec![Some(d)], dom)?.is_empty() {
            return Err(self.stats.rejected.pop().unwrap().1);
        }
        Ok(())
    }
}

type Book = Vec<Order>;
fn cfg(p: u32, f: usize, levels: usize, bits: usize, mode: Mode) -> Config {
    Config {
        tag: Tag::new(
            Kind::Clock,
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
        tickets: 4,
        fan: 1,
        delta: 3,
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
    assert!(r.exposed.is_empty());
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
    for (p, corrupt) in e.view.posts.iter().zip(&e.view.corrupt) {
        let mut ys = vec![p.value.unwrap()];
        ys.extend(corrupt);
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
                    let mut e = Engine::arithmetic(c, seed as u64);
                    e.fixture.script = vec![ONE, lift(t)];
                    hits += usize::from(e.check_one(&o, &domain).is_ok())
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
    let mut e = Engine::arithmetic(c, 3);
    e.fixture.skip = true;
    let mut o = dot(1, false);
    o.split = vec![2];
    let d = e.deal(0, &o, &Domain::new(c.field, 5)).unwrap();
    let mut round = 0;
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
            round += 1;
            result.push(e.open_one(round, "w", i, &v).unwrap())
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
                coins(c.field)
                    + n * (13 + usize::from(bits > 0))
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
        assert_eq!(sim.public.rounds(), if mode == Bit { 17 } else { 13 });
        assert_eq!(sim.online.roots, sim.public.rounds());
        assert!(sim.public.faulty.is_empty() && sim.public.exposed.is_empty())
    }
}

use std::collections::BTreeMap;
fn classes(n: usize, bits: usize) -> BTreeMap<usize, Vec<Book>> {
    let mut groups = BTreeMap::new();
    for b in books(4, n, bits) {
        groups
            .entry(reference(&b).0)
            .or_insert_with(Vec::new)
            .push(b)
    }
    groups
}
fn opened(e: &Engine) -> Row {
    e.view.posts.iter().map(|p| p.value.unwrap()).collect()
}

// The test is on the entire observed view, including every individual
// post. Replay has no targets, only the resulting private draw tape.
fn pair(a: &Book, b: &Book, mode: Mode, seed: u64, member: usize, mutation: &str) -> Result<()> {
    let c = cfg(31, 1, 4, b[0].bits.len(), mode);
    pair_in(c, a, b, seed, member, mutation)
}
fn pair_in(c: Config, a: &Book, b: &Book, seed: u64, member: usize, mutation: &str) -> Result<()> {
    let new = || {
        let mut e = Engine::new(c, seed);
        e.set_corrupt(vec![member - 1]);
        e.fixture.leak = mutation == "excess";
        e.fixture.no_pad = mutation == "pad";
        e
    };
    let mut first = new();
    let r = first.run(a)?;
    let mut moved = new();
    moved.fixture.forced = Some(opened(&first));
    moved.run(b)?;
    let mut replay = new();
    replay.fixture.replay = Some(moved.tape.clone());
    let got = replay.run(b)?;
    assert_eq!(replay.tape, moved.tape);
    assert_eq!(moved.view, first.view);
    assert_eq!(replay.view, first.view);
    assert_eq!(r.rejected, got.rejected);
    assert_eq!(got.exposed, r.exposed);
    let bad = if b.len() == 4 { Some(1) } else { None };
    if bad.is_some() {
        assert_eq!(got.rejected, vec![(1, Error::Invalid)]);
        assert!(got.exposed.is_empty())
    }
    check(&replay, b, &got, bad);
    Ok(())
}
fn view_classes(n: usize, bits: usize, modes: &[Mode], second: usize) -> (usize, usize) {
    let groups = classes(n, bits);
    let (mut same, mut cross) = (0, 0);
    for &mode in modes {
        for (seed, member) in [(1, 4), (2, second)] {
            for (p, group) in &groups {
                let a = &group[seed as usize % group.len()];
                for b in group {
                    pair(a, b, mode, seed, member, "").unwrap();
                    same += 1
                }
                for (q, others) in &groups {
                    if q != p {
                        assert_eq!(
                            pair(a, &others[0], mode, seed, member, ""),
                            Err(Error::Forcing)
                        );
                        cross += 1
                    }
                }
            }
        }
    }
    (same, cross)
}
#[test]
fn view_depends_only_on_the_price() {
    assert_eq!(view_classes(3, 0, &[Bit, Value], 1), (2048, 48))
}
#[test]
fn view_of_blocks_depends_only_on_the_price() {
    assert_eq!(view_classes(2, 2, &[Value], 2), (2048, 24))
}
#[test]
fn view_with_the_adversarys_own_orders() {
    let mut mine = dot(2, false);
    mine.mine = true;
    for mode in [Bit, Value] {
        let mut groups = BTreeMap::new();
        for mut b in books(4, 2, 0) {
            b.insert(0, mine.clone());
            let (p, f, t) = reference(&b);
            let told = if mode == Bit {
                Some(f[0])
            } else {
                (p == 2).then_some(t)
            };
            groups.entry((p, told)).or_insert_with(Vec::new).push(b)
        }
        let mut count = 0;
        let mut split = 0;
        for (key, g) in &groups {
            for b in g {
                pair(&g[0], b, mode, 3, 4, "").unwrap();
                count += 1
            }
            for (k, h) in &groups {
                if k != key && k.0 == key.0 {
                    assert_eq!(pair(&g[0], &h[0], mode, 3, 4, ""), Err(Error::Forcing));
                    split += 1
                }
            }
        }
        assert_eq!(count, 64);
        assert!(split > 0)
    }
}
#[test]
fn view_with_a_malformed_order_in_the_batch() {
    let mut pairs = 0;
    for j in [0, 3] {
        for mut g in classes(3, 0).into_values() {
            for b in &mut g {
                b.insert(1, malformed(31, 0)[j].clone())
            }
            for b in g.iter().step_by(5) {
                pair(&g[0], b, Bit, 4, 4, "").unwrap();
                pairs += 1
            }
        }
    }
    assert_eq!(pairs, 208)
}
#[test]
fn mutations_change_the_view() {
    for (mutation, expected) in [("excess", 284), ("pad", 448)] {
        let mut changed = 0;
        for g in classes(3, 0).values() {
            for b in g {
                match pair(&g[0], b, Bit, 1, 4, mutation) {
                    Ok(()) => (),
                    Err(Error::Forcing) => changed += 1,
                    Err(e) => panic!("{e:?}"),
                }
            }
        }
        assert_eq!(changed, expected)
    }
}

// Exact probabilities in units of 1/7^depth. Adaptive-length transcripts
// (e.g. a threshold falling on a digit boundary) receive their full mass.
type Dist = BTreeMap<Vec<(&'static str, usize, u32)>, u64>;
fn distribution(c: Config, depth: usize, mut run: impl FnMut(&mut Engine)) -> Dist {
    let mut e = Engine::arithmetic(c, 0);
    let mut dist = Dist::new();
    let mut digits = vec![];
    loop {
        e.fixture.replay = Some(digits);
        e.tape.clear();
        e.view.posts.clear();
        e.view.corrupt.clear();
        e.pads.clear();
        run(&mut e);
        let key = e
            .view
            .posts
            .iter()
            .map(|p| (p.label, p.index, p.value.unwrap()))
            .collect();
        *dist.entry(key).or_default() += 7u64.pow((depth - e.tape.len()) as u32);
        digits = e.tape.clone();
        while digits.last() == Some(&6) {
            digits.pop();
        }
        if let Some(x) = digits.last_mut() {
            *x += 1
        } else {
            break;
        }
    }
    assert_eq!(dist.values().sum::<u64>(), 7u64.pow(depth as u32));
    dist
}
fn toy(levels: usize, bits: usize) -> Config {
    let mut c = cfg(7, 0, levels, bits, Value);
    c.field = Field::new(7, 1);
    c
}
#[test]
fn valid_order_validity_view_exhaustive() {
    for bits in [0, 1] {
        let c = toy(2, bits);
        let dom = Domain::new(c.field, 3 + bits);
        for t in 4 + bits..7 {
            for lam in [1, 3] {
                let mut prev = None;
                for b in books(2, 1, bits) {
                    let d = distribution(c, 4, |e| {
                        e.fixture.script = vec![lift(lam), lift(t as u32)];
                        e.check_one(&b[0], &dom).unwrap();
                    });
                    assert_eq!(d.len(), 343);
                    assert!(
                        d.keys()
                            .flatten()
                            .all(|&(name, _, v)| !matches!(name, "bits" | "sum") || v == 0)
                    );
                    assert_eq!(&d, prev.get_or_insert_with(|| d.clone()))
                }
            }
        }
    }
}
#[test]
fn gadgets_exhaustive() {
    let c = toy(2, 0);
    for width in [2, 3, 4, 7] {
        let mut hidden = None;
        let mut shown = [None, None];
        for x in 0..7 {
            let bit = u32::from(x > 0 && x <= 3);
            for show in [false, true] {
                let d = distribution(c, 5, |e| {
                    e.width = width;
                    let b = e.gt(1, 0, &[x].to_vec(), 3).unwrap();
                    assert_eq!(b, [bit]);
                    if show {
                        e.open_one(3, "sign", 0, &b).unwrap();
                    }
                });
                let group = if show {
                    &mut shown[bit as usize]
                } else {
                    &mut hidden
                };
                assert_eq!(&d, group.get_or_insert_with(|| d.clone()))
            }
        }
        assert_ne!(shown[0], shown[1]);
    }
    let mut prev = None;
    for x in 0..7 {
        for y in 0..7 {
            let d = distribution(c, 2, |e| {
                assert_eq!(
                    e.product(1, "mul", 0, &vec![x], &vec![y]).unwrap(),
                    [x * y % 7]
                )
            });
            assert_eq!(d.len(), 49);
            assert_eq!(&d, prev.get_or_insert_with(|| d.clone()))
        }
    }
}
#[test]
fn price_search_exhaustive() {
    let c = toy(4, 0);
    let mut count = 0;
    for n in 1..=3 {
        let mut groups = BTreeMap::new();
        for b in books(4, n, 0) {
            let p = reference(&b).0;
            let live: Vec<_> = b
                .iter()
                .enumerate()
                .map(|(i, o)| {
                    proof::Dealt::plain(i, o.w.iter().map(|&v| vec![v]).collect(), vec![o.supply])
                })
                .collect();
            let d = distribution(c, 2, |e| {
                e.width = 7;
                assert_eq!(e.search(&live, n as u32).unwrap(), p)
            });
            assert_eq!(&d, groups.entry(p).or_insert_with(|| d.clone()));
            count += 1
        }
        for (p, a) in &groups {
            for (q, b) in &groups {
                if p != q {
                    assert_ne!(a, b)
                }
            }
        }
    }
    assert_eq!(count, 584)
}

// Enumerate every eligible point in both extensions of GF(7).
#[test]
fn extension_soundness() {
    for d in [2, 3] {
        let mut c = cfg(7, 0, 2, 0, Bit);
        c.field = Field::new(7, d);
        let dom = Domain::new(c.field, 3);
        let mut bad = Order::new(2, 0, 0, false, 1);
        bad.w = vec![2, 6]; // sum is one, both gates fail
        let mut checked = 0;
        let mut hits = 0;
        for i in 4..7u32.pow(d as u32) {
            let t = [i % 7, i / 7 % 7, i / 49];
            let mut e = Engine::arithmetic(c, 28);
            e.fixture.script = vec![[1, 1, 0], t];
            hits += usize::from(e.check_one(&bad, &dom).is_ok());
            checked += 1;
        }
        println!("degree {d}: {hits}/{checked}");
        assert!(hits <= 6);
    }
}

#[test]
fn hundred_validator_faults() {
    let c = cfg(8191, 33, 4, 0, Bit);
    let b = vec![dot(0, true), dot(2, false), dot(3, false)];
    let mut baseline = None;
    for how in 0..4 {
        let mut e = Engine::new(c, 15);
        // Same offline randomness in isolated counterfactual runs only.
        let stock = c.prepare(b.len(), 15, &Adversary::default()).unwrap();
        e.absent = stock.absent.clone();
        e.stock = Some(stock);
        if how > 0 {
            let split = match how {
                1 => 33,
                2 => 0,
                _ => 17,
            };
            e.fixture.wrong = (0..split).map(|i| i * 3).collect();
            e.fixture.silent = (split..33).map(|i| i * 3).collect();
        }
        let r = e.run(&b).unwrap();
        check(&e, &b, &r, None);
        assert!(r.exposed.is_empty());
        let transcript = opened(&e);
        assert_eq!(
            &transcript,
            baseline.get_or_insert_with(|| transcript.clone())
        );
    }
}

#[test]
fn reject_bad_parameters() {
    let mut c = cfg(127, 2, 8, 0, Bit);
    for invalid in [
        Config {
            field: Field::new(127, 1),
            ..c
        },
        Config { levels: 3, ..c },
        Config { f: 42, ..c },
        Config { bits: 3, ..c },
        Config {
            mode: Value,
            bits: 7,
            ..c
        },
    ] {
        assert!(matches!(invalid.simulate(&[], 1), Err(Error::Invalid)))
    }
    // Tickets refuse aggregate tags.
    c.tag.kind = Kind::Aggregate;
    assert!(matches!(c.simulate(&[], 1), Err(Error::Invalid)));
    c.tag.kind = Kind::Clock;
    assert!(matches!(c.simulate(&vec![dot(0, true); 17], 1), Err(Error::Invalid)))
}

// ---- The real components ----

fn faulty(r: &Outcome) -> Vec<Member> {
    r.faulty.iter().copied().collect()
}

/// Posts injected in honest validators' names open under no signed root:
/// nothing changes and nobody is blamed. Broken root signatures silence
/// their senders, which decoding absorbs.
#[test]
fn forged_posts_are_unreadable_and_blame_nobody() {
    for mode in [Bit, Value] {
        let c = cfg(8191, 2, 8, 0, mode);
        let b = random(c, 5, 9);
        let mut e = Engine::new(c, 9);
        e.fixture.forge = vec![0, 1, 2];
        let r = e.run(&b).unwrap();
        assert!(r.faulty.is_empty() && r.exposed.is_empty());
        check(&e, &b, &r, None);
        let mut e = Engine::new(c, 9);
        e.fixture.badsig = vec![5, 6];
        let r = e.run(&b).unwrap();
        assert!(e.view.posts.iter().all(|p| p.sent[5].is_none() && p.sent[6].is_none()));
        check(&e, &b, &r, None);
    }
}

/// Two readable posts for one slot under one signed root are evidence
/// against their author; that slot counts as missing.
#[test]
fn equivocation_is_evidence() {
    let c = cfg(8191, 2, 8, 0, Bit);
    let b = random(c, 4, 2);
    let mut e = Engine::new(c, 2);
    e.fixture.equivocate = vec![6];
    let r = e.run(&b).unwrap();
    check(&e, &b, &r, None);
    assert_eq!(faulty(&r), vec![7]);
    assert!(e.view.posts.iter().filter(|p| p.sent[6].is_none()).count() >= 17);
}

/// An owner that seals a column that does not open to field elements is
/// convicted by the recipient's show; the recipient is not blamed.
#[test]
fn bad_wrap_convicts_its_owner() {
    for mode in [Bit, Value] {
        let c = cfg(8191, 1, 4, 0, mode);
        let b = random(c, 4, 1);
        let mut e = Engine::new(c, 1);
        e.fixture.garble = vec![(2, 1)];
        let r = e.run(&b).unwrap();
        check(&e, &b, &r, Some(2));
        assert_eq!(r.rejected, vec![(2, Error::Inconsistent)]);
        assert_eq!(r.exposed, vec![(2, 2)]);
        assert!(r.faulty.is_empty());
    }
}

/// A validator that complains about a wrap that opens, or posts off the
/// polynomial, is faulty whether or not it shows; showing exposes only its
/// own share of that order.
#[test]
fn false_complaints_and_wrong_shows_blame_the_validator() {
    let c = cfg(8191, 1, 4, 0, Value);
    let b = random(c, 3, 4);
    for show in [false, true] {
        let mut e = Engine::new(c, 4);
        e.fixture.complain = vec![3];
        e.fixture.show = show;
        let r = e.run(&b).unwrap();
        check(&e, &b, &r, None);
        assert_eq!(faulty(&r), vec![4]);
        assert_eq!(r.exposed, if show { vec![(0, 4)] } else { vec![] });
        let mut e = Engine::new(c, 4);
        e.fixture.wrong = vec![3];
        e.fixture.show = show;
        let r = e.run(&b).unwrap();
        check(&e, &b, &r, None);
        assert_eq!(faulty(&r), vec![4]);
        let shown: Vec<_> = r.exposed.iter().map(|x| x.1).collect();
        assert_eq!(shown, if show { vec![4; 3] } else { vec![] });
    }
}

/// The order's header names its ticket for construction A's reader, and a
/// wrap moved to another ticket's order does not open there.
#[test]
fn sealed_orders_name_their_ticket_and_do_not_move() {
    let c = cfg(8191, 1, 4, 0, Bit);
    let reg = world::Registry::get(c.tag, 4, c.tickets);
    let mut w = World::new(reg);
    let t0 = pqtr_sched::Ticket::new(c.tag, 4, 0).unwrap();
    let t1 = pqtr_sched::Ticket::new(c.tag, 4, 1).unwrap();
    let (r0, r1) = (w.roster(t0, b"x", 8191, 5), w.roster(t1, b"x", 8191, 5));
    let cols: Vec<Row> = (0..4).map(|j| vec![j as u32, 1, 2, 3, 8190]).collect();
    let mut coins = Draw::keyed(&[1; 32], b"t");
    let a = r0.seal(&cols, &mut || coins.bytes32());
    let b = r1.seal(&cols, &mut || coins.bytes32());
    assert_eq!(pqtr_sched::sealed_to(&a).unwrap(), vec![(c.tag, Some(t0))]);
    w.derive(&[0, 1]);
    for (j, col) in cols.iter().enumerate() {
        assert_eq!(&r0.open(&a, j, w.ticket_key(j, 0).private_key()).unwrap(), col);
        assert_eq!(&r1.open(&b, j, w.ticket_key(j, 1).private_key()).unwrap(), col);
        // Ticket 0's wrap spliced into ticket 1's order.
        let mut moved = b.clone();
        let at = r1.wrap_range(j);
        moved[at.clone()].copy_from_slice(&a[at]);
        assert_ne!(r1.open(&moved, j, w.ticket_key(j, 1).private_key()).ok().as_ref(), Some(col));
        // The right key for the wrong ticket opens nothing either.
        assert_ne!(r0.open(&a, j, w.ticket_key(j, 1).private_key()).ok().as_ref(), Some(col));
    }
    assert_eq!(
        seal::Roster::check_batch(&[&r0, &r0], &[&a, &a]),
        Err(seal::Bad::Repeated)
    );
    assert_eq!(seal::Roster::check_batch(&[&r0, &r1], &[&a, &b]), Ok(()));
    // A value outside the field is refused on receipt.
    let mut wide = cols.clone();
    wide[1][2] = 8191;
    let wide = r0.seal(&wide, &mut || coins.bytes32());
    assert_eq!(r0.open(&wide, 1, w.ticket_key(1, 0).private_key()), Err(seal::Bad::Value));
    // The pad is keyed to the header: the same wraps under a header for
    // another column policy open to nothing.
    let other = w.roster(t0, b"y", 8191, 5);
    let mut reheaded = a.clone();
    let h = a.len() - 4 * r0.wrap_range(0).len();
    reheaded[..h].copy_from_slice(&other.seal(&cols, &mut || coins.bytes32())[..h]);
    for (j, col) in cols.iter().enumerate() {
        assert_ne!(other.open(&reheaded, j, w.ticket_key(j, 0).private_key()).ok().as_ref(), Some(col));
    }
}

/// A show counts only as the shower's own key for that very ticket.
#[test]
fn shows_are_checked_against_the_published_key() {
    let c = cfg(8191, 1, 4, 0, Bit);
    let reg = world::Registry::get(c.tag, 4, c.tickets);
    let mut w = World::new(reg.clone());
    w.derive(&[0, 1]);
    let t0 = pqtr_sched::Ticket::new(c.tag, 4, 0).unwrap();
    let key = |t: u32| {
        let t = pqtr_sched::Ticket { index: t, ..t0 };
        reg.epochs[2].publish_ticket(t).unwrap()
    };
    assert!(world::check_show(&key(0), &w.show(2, 0)).is_ok());
    // Another member's key, another ticket's key, a damaged seed.
    assert_eq!(world::check_show(&key(0), &w.show(1, 0)).err(), Some(world::Fault::Member));
    assert_eq!(world::check_show(&key(0), &w.show(2, 1)).err(), Some(world::Fault::Member));
    let mut bad = w.show(2, 0);
    bad.seed[0] ^= 1;
    assert_eq!(world::check_show(&key(0), &bad).err(), Some(world::Fault::Member));
}

/// The challenges are a function of the opened coins: other coins, other
/// points; the same coins, the same points.
#[test]
fn beacon_follows_the_opened_coins() {
    let c = cfg(127, 2, 8, 0, Value);
    let b = random(c, 3, 1);
    let mut points = vec![];
    for seed in [1, 1, 2] {
        let stock = c.prepare(b.len(), seed, &Adversary::default()).unwrap();
        let mut e = Engine::new(c, 1);
        e.stock = Some(stock);
        e.run(&b).unwrap();
        points.push(e.challenge(&Domain::new(c.field, 9)).t);
    }
    assert_eq!(points[0], points[1]);
    assert_ne!(points[0], points[2]);
}

/// After the validity round every validator has erased the lane: none can
/// derive a ticket key of the batch.
#[test]
fn keys_are_erased_after_validity() {
    let c = cfg(8191, 1, 4, 0, Value);
    let b = random(c, 3, 5);
    let mut e = Engine::new(c, 5);
    e.run(&b).unwrap();
    let w = &e.net.as_ref().unwrap().world;
    assert!((0..4).all(|j| w.punctured(j)));
}

/// Real preprocessing with a deviating validator: it is named, excluded,
/// and the batch clears with its positions absent.
#[test]
fn faulty_preprocessing_names_its_author_and_the_batch_clears() {
    for (who, dev) in [(6, Deviation::Product), (5, Deviation::Deal), (4, Deviation::Audit)] {
        for mode in [Bit, Value] {
            let c = cfg(127, 2, 8, 0, mode);
            let b = random(c, 6, 3);
            let stock = c.prepare(b.len(), 3, &Adversary { acts: vec![(who, dev)] }).unwrap();
            assert_eq!(stock.attempts[0].blamed, vec![who]);
            let mut e = Engine::new(c, 3);
            e.absent = stock.absent.clone();
            e.stock = Some(stock);
            let r = e.run(&b).unwrap();
            let mut ideal = Engine::new(c, 3);
            ideal.pads = e.pads.clone();
            check(&ideal, &b, &r, None);
            assert!(e.view.posts.iter().all(|p| p.sent[who].is_none()));
        }
    }
}

/// Wider search steps find the same price in three rounds per step, and the
/// signs they open are a function of the price: exactly for every draw of
/// the search at GF(7), and for the whole view on every same-price pair of
/// two-dot books.
#[test]
fn wide_search_matches_and_opens_only_the_price() {
    for (levels, fan, rounds) in [(16, 4, 7), (16, 3, 10), (8, 2, 10), (4, 8, 7)] {
        for mode in [Bit, Value] {
            for i in 0..6 {
                let c = Config { fan, ..cfg(8191, 1, levels, 0, mode) };
                let b = random(c, 6, i);
                let mut e = Engine::new(c, i);
                checked(&mut e, &b);
                let last = e.view.posts.iter().map(|p| p.round).max().unwrap();
                assert_eq!(last, rounds + if mode == Bit { 4 } else { 0 });
            }
        }
    }
    let c = Config { fan: 2, ..toy(4, 0) };
    let mut groups: BTreeMap<usize, Dist> = BTreeMap::new();
    for b in books(4, 2, 0) {
        let p = reference(&b).0;
        let live: Vec<_> = b
            .iter()
            .enumerate()
            .map(|(i, o)| proof::Dealt::plain(i, o.w.iter().map(|&v| vec![v]).collect(), vec![o.supply]))
            .collect();
        let d = distribution(c, 3, |e| {
            e.width = 7;
            assert_eq!(e.search(&live, 2).unwrap(), p)
        });
        assert_eq!(&d, groups.entry(p).or_insert_with(|| d.clone()));
    }
    assert_eq!(groups.len(), 4);
    let c = Config { fan: 2, ..cfg(31, 1, 4, 0, Value) };
    let groups = classes(2, 0);
    for (p, g) in &groups {
        for b in g {
            pair_in(c, &g[0], b, 1, 4, "").unwrap();
        }
        for (q, h) in &groups {
            if q != p {
                assert_eq!(pair_in(c, &g[0], &h[0], 1, 4, ""), Err(Error::Forcing));
            }
        }
    }
}

/// The scenario of `late_posts.py`: an order on two polynomials (limit 1 or
/// limit 3), and the honest validator that would expose it posts late.
#[test]
fn late_honest_post_does_not_admit_a_two_faced_order() {
    let c = cfg(8191, 1, 4, 0, Value);
    let mut o = dot(1, false);
    o.split = vec![2];
    let run = |blocks: u64, turn: bool| {
        let mut e = Engine::new(c, 3);
        e.fixture.late = vec![(2, 2, blocks)];
        if turn {
            e.fixture.turn = vec![(0, 3)];
        }
        let r = e.run(&vec![o.clone()]);
        let waited = e.net.as_ref().unwrap().traffic.waited;
        (r, waited, e.absent)
    };
    // Within the bound: the round waits for it, and the order is refused.
    for blocks in 0..=3 {
        for turn in [false, true] {
            let (r, waited, absent) = run(blocks, turn);
            let r = r.unwrap();
            assert_eq!(r.rejected, vec![(0, Error::Inconsistent)]);
            assert_eq!(r.exposed, vec![(0, 3)]);
            assert!(r.faulty.is_empty() && absent.is_empty());
            assert_eq!(waited, blocks);
        }
    }
    // Past the bound synchrony has failed and the order is accepted, but
    // the late validator is out: the order opens at limit 1 or not at all.
    let (r, waited, absent) = run(4, false);
    let r = r.unwrap();
    assert!(r.rejected.is_empty());
    assert_eq!((r.price, waited, absent), (1, 3, vec![2]));
    assert_eq!(run(4, true).0.unwrap_err(), Error::Undecodable);
}

/// Late honest posts in other rounds change nothing: those rounds go on as
/// soon as they decode, and nobody is excluded or blamed.
#[test]
fn late_posts_elsewhere_change_nothing() {
    let c = cfg(8191, 1, 4, 0, Bit);
    let b = random(c, 4, 6);
    let mut e = Engine::new(c, 6);
    e.fixture.late = (1..20).map(|r| (r % 3, r, 2)).collect();
    let r = e.run(&b).unwrap();
    check(&e, &b, &r, None);
    assert!(e.absent.is_empty() && r.faulty.is_empty() && r.exposed.is_empty());
    assert_eq!(e.net.as_ref().unwrap().traffic.waited, 2);
}

/// Signs that are not ones followed by zeros stop the batch. Only an order
/// that skipped validity can produce them.
#[test]
fn wide_search_stops_on_signs_no_price_explains() {
    let c = Config { fan: 2, ..cfg(8191, 1, 4, 0, Value) };
    let mut o = dot(0, false);
    o.w = vec![0, 8190, 1, 0];
    let mut e = Engine::new(c, 1);
    e.fixture.skip = true;
    assert_eq!(e.run(&vec![o.clone()]).unwrap_err(), Error::Sign);
    let r = Engine::new(c, 1).run(&vec![o]).unwrap();
    assert_eq!(r.rejected, vec![(0, Error::Invalid)]);
}

/// `trial` is `simulate` step by step; its faults are the fixtures.
#[test]
fn trial_is_simulate_with_faults() {
    for mode in [Bit, Value] {
        let c = cfg(8191, 2, 16, 0, mode);
        let b = random(c, 6, 8);
        let sim = c.simulate(&b, 8).unwrap();
        let go = |f: &Faults, b: &Book| {
            let stock = c.prepare(b.len(), 8, &Adversary::default()).unwrap();
            c.trial(b, 8, stock, f, 0).unwrap()
        };
        let t = go(&Faults::default(), &b);
        assert_eq!(t.stopped, None);
        assert_eq!(t.public.posts, sim.public.posts);
        assert_eq!(t.public.padded, sim.public.padded);
        assert_eq!(t.pads, sim.pads);
        assert_eq!(t.column.len(), 6);
        assert_eq!(t.sealed.iter().flatten().map(|s| s.1.len()).sum::<usize>(), t.online.order_bytes);
        // One wrong, one late past the bound: the same price, both named.
        let f = Faults { wrong: vec![6], late: vec![(5, 2, 4)], ..Faults::default() };
        let t = go(&f, &b);
        assert_eq!((t.public.price, &t.public.padded), (sim.public.price, &sim.public.padded));
        assert_eq!((faulty(&t.public), t.absent.clone(), t.online.waited), (vec![7], vec![5], 3));
        // An unreadable wrap, and an order with two faces.
        let f = Faults { garbled: vec![(2, 1)], ..Faults::default() };
        assert_eq!(go(&f, &b).public.rejected, vec![(2, Error::Inconsistent)]);
        let mut two = b.clone();
        two[3] = two[3].clone().two_faced(vec![2]);
        assert_eq!(go(&Faults::default(), &two).public.rejected, vec![(3, Error::Inconsistent)]);
        // f + 1 silent validators stop the batch.
        let f = Faults { silent: vec![4, 5, 6], ..Faults::default() };
        assert_eq!(go(&f, &b).stopped, Some(Error::Undecodable));
    }
}

/// `same_view` at the parameters the demo uses: equal posts and equal
/// columns of a corrupt validator for two books with one price, none for
/// books with different prices.
#[test]
fn same_view_beyond_toy_size() {
    for (p, bits, mode, fan) in [(8191, 0, Value, 1), (8191, 0, Bit, 4), (524287, 4, Value, 1)] {
        let c = Config { fan, ..cfg(p, 2, 16, bits, mode) };
        let a = random(c, 5, 1);
        let want = reference(&a).0;
        let mut seen = [0, 0];
        for s in 2.. {
            let b = random(c, 5, s);
            let same = reference(&b).0 == want;
            if seen[usize::from(same)] == 1 {
                continue;
            }
            seen[usize::from(same)] = 1;
            match c.same_view(&a, &b, 7, 6) {
                Ok([x, y]) => {
                    assert!(same);
                    assert_eq!(x.public.posts, y.public.posts);
                    assert_eq!(x.column, y.column);
                    assert_ne!(x.pads, y.pads);
                    for (book, t) in [(&a, &x), (&b, &y)] {
                        let fills: Row = book
                            .iter()
                            .enumerate()
                            .map(|(i, o)| o.read(c.field, mode, want, t.public.padded[i].unwrap(), t.pads[i]))
                            .collect();
                        assert_eq!(fills, reference(book).1);
                    }
                }
                Err(e) => assert_eq!((same, e), (false, Error::Forcing)),
            }
            if seen == [1, 1] {
                break;
            }
        }
    }
}
