use super::*;
use Mode::*;
use pqtr_sched::Slot;
type Book = Vec<Order>;
fn cfg(p: u32, f: usize, levels: usize, bits: usize, mode: Mode) -> Config {
    Config {
        tag: Tag::new(
            Kind::Sealed,
            Slot {
                chain_id: 0,
                epoch: 0,
                round: 1,
                outcome: 0,
            },
        ),
        field: Field::new(p),
        f,
        levels,
        bits,
        mode,
        tickets: 4,
        fan: 1,
        digit: 4,
        coupling: None,
    }
}
fn dot(l: usize, s: bool) -> Order {
    Order::new(l, s, 1)
}
fn books(levels: usize, b: usize, bits: usize) -> Vec<Book> {
    let mut kinds = vec![];
    for l in 0..levels {
        for s in [false, true] {
            for q in 0..1 << bits {
                kinds.push(Order::new(l, s, if bits == 0 { 1 } else { q }));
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
    let supply: u32 = b.iter().filter(|o| o.sell).map(|o| o.quantity).sum();
    let demand = |p: usize| {
        b.iter()
            .filter(|o| o.limit > p)
            .map(|o| o.quantity)
            .sum::<u32>()
    };
    let p = (0..).find(|&p| demand(p) <= supply).unwrap();
    let mut left = supply - demand(p);
    let turn = left;
    let mut fills = vec![0; b.len()];
    for (i, o) in b.iter().enumerate() {
        if o.limit > p {
            fills[i] = o.quantity;
        }
    }
    for (i, o) in b.iter().enumerate() {
        if o.limit == p && !o.sell {
            let at = left.min(o.quantity);
            left -= at;
            fills[i] += at;
        }
    }
    for (i, o) in b.iter().enumerate().rev() {
        if o.limit == p && o.sell {
            let keep = left.min(o.quantity);
            left -= keep;
            fills[i] += keep;
        }
    }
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
        .filter_map(|(i, _)| Some(Order::read(e.k, r.padded[i]?, e.pads[i])))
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
                d.next(c.field) as usize % c.levels,
                d.next(c.field).is_multiple_of(2),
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
            assert!(p == 0 || b.iter().any(|o| o.limit == p))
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
    e.record = true;
    checked(&mut e, &random(c, 10, 5));
    for (p, corrupt) in e.view.posts.iter().zip(&e.view.corrupt) {
        let mut ys = vec![p.value.unwrap()];
        ys.extend(corrupt);
        for (w, &v) in e.weights.iter().zip(&p.sent) {
            assert_eq!(Some(e.k.dot(w, &ys)), v)
        }
    }
}
/// An order whose bytes are no order is dropped from its bytes alone, in
/// every position, with and without spare bits, and the others clear as if
/// it were absent. No opening concerns it.
fn reject(bits: usize, mode: Mode, n: usize) {
    for (levels, digit) in [(4, 4), (128, 4), (8, 2)] {
        let c = Config {
            digit,
            ..cfg(8191, 1, levels, bits, mode)
        };
        for i in 0..20 {
            let mut b = random(c, n, i as u64);
            let j = i % (n + 1);
            b.insert(j, Order::new(i % levels, i % 2 == 0, 1).malformed());
            let mut e = Engine::new(c, i as u64);
            let r = e.run(&b).unwrap();
            check(&e, &b, &r, Some(j));
            assert_eq!(r.rejected, vec![(j, Error::Invalid)]);
            let per_order = ["take", "side", "argmax", "fill", "digit", "quantity"];
            assert!(
                e.view
                    .posts
                    .iter()
                    .all(|p| p.index != j || !per_order.contains(&p.label))
            );
        }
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
/// Whatever an owner publishes, the validators hold one well-formed order:
/// for every payload, every digit size and both kinds of ticket (the ideal
/// dealer's and the validators' own), the indicators open to one unit
/// vector per digit, the side and quantity are in range, and the scaled
/// tables are what `reach` needs. This replaces the validity proof.
#[test]
fn every_payload_is_a_well_formed_order() {
    for (bits, digit) in [(0, 4), (0, 1), (2, 4), (2, 1)] {
        let c = Config {
            digit,
            ..cfg(127, 1, 4, bits, Value)
        };
        let shape = c.shape();
        for real in [false, true] {
            let mut e = Engine::arithmetic(c, 5);
            let o = Order::new(1, false, 1);
            let mask = if real {
                c.prepare(1, 5, &Adversary::default())
                    .unwrap()
                    .masks
                    .pop()
                    .unwrap()
            } else {
                e.ideal_mask(0, &o).0
            };
            let mut seen = BTreeSet::new();
            for x in 0..1u8 << shape.order_bits() {
                let public = Fields::decode(&shape, &[x]).unwrap();
                let mut live = vec![Placed::new(
                    e.k,
                    0,
                    mask.clone(),
                    &public,
                    e.constant(1),
                    None,
                )];
                let read = |e: &Engine, r: &Row| e.code.checked(r).expect("one polynomial");
                let units: Vec<Row> = live[0]
                    .digits
                    .iter()
                    .map(|d| d.iter().map(|r| read(&e, r)).collect())
                    .collect();
                let limit = units.iter().fold(0, |l, d| {
                    assert_eq!((d.iter().sum::<u32>(), d.iter().max()), (1, Some(&1)));
                    l * d.len() + d.iter().position(|&u| u == 1).unwrap()
                });
                let side = read(&e, &live[0].supply);
                let q = read(&e, &live[0].units());
                assert!(side <= 1 && q < 1 << bits.max(1) && (bits > 0 || q == 1));
                assert!(seen.insert((limit, side, q)));
                // The first digit, scaled, holds q at its place.
                e.stock = Some(Stock::default());
                e.reach(&mut live, 0).unwrap();
                e.stock = None;
                let scaled: Row = live[0].digits[0].iter().map(|r| read(&e, r)).collect();
                assert_eq!(scaled, units[0].iter().map(|u| u * q).collect::<Row>());
                assert_eq!(read(&e, &live[0].supply), side * q);
            }
            assert_eq!(seen.len(), 1 << shape.order_bits());
        }
    }
}
/// The consistency property behind the end of Proposition 10's attack.
/// A checked ticket's sharings are on one polynomial at every validator that
/// is left, so after any rotation every f + 1 honest validators read the
/// same order. No owner takes part in making them.
#[test]
fn every_honest_subset_reads_the_same_order() {
    let c = Config {
        digit: 2,
        ..cfg(8191, 2, 16, 2, Value)
    };
    let shape = c.shape();
    for adv in [
        Adversary::default(),
        Adversary {
            acts: vec![(1, Deviation::Deal)],
            late: vec![(0, 0)],
            lost: vec![],
        },
    ] {
        let stock = c.prepare(2, 6, &adv).unwrap();
        let here: Vec<usize> = (0..7).filter(|j| !stock.absent.contains(j)).collect();
        assert_eq!(here.len(), if adv.acts.is_empty() { 7 } else { 5 });
        let one = vec![1; 7];
        for (i, mask) in stock.masks.into_iter().enumerate() {
            let public = Fields::of(&shape, 9 + i, true, 3);
            let d = Placed::new(c.field, i, mask, &public, one.clone(), None);
            let rows = d.digits.iter().flatten().chain([&d.supply]);
            for row in rows {
                let mut values = BTreeSet::new();
                for a in 0..here.len() {
                    for b in 0..a {
                        for s in 0..b {
                            let at = [here[a], here[b], here[s]];
                            let xs: Row = at.iter().map(|&j| j as u32 + 1).collect();
                            let ys: Row = at.iter().map(|&j| row[j]).collect();
                            values.insert(c.field.dot(&c.field.lagrange(&xs, 0), &ys));
                        }
                    }
                }
                assert_eq!(values.len(), 1);
            }
        }
    }
}
/// What the certificate covers: indicators that no preprocessing with at
/// most f corrupt validators makes. It catches a fill that breaks the
/// clearing and passes one that happens to clear.
#[test]
fn crooked_preprocessing_and_the_certificate() {
    for (i, mut b) in [
        vec![dot(0, true); 4],
        vec![dot(2, true), dot(1, true), dot(0, true), dot(3, false)],
    ]
    .into_iter()
    .enumerate()
    {
        b.push(dot(0, false));
        let mut e = Engine::new(cfg(8191, 1, 4, 0, Bit), 1);
        e.fixture.crooked = Some((4, vec![0, 0, 0, 3]));
        let r = e.run(&b);
        if i == 0 {
            let r = r.unwrap();
            assert_eq!(e.k.sub(r.padded[4].unwrap(), e.pads[4]), 3);
            assert_eq!(r.certificate, Some(0))
        } else {
            assert_eq!(r.unwrap_err(), Error::Certificate)
        }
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
            assert_eq!(r.comparisons, 4 + Clamp::of(2 * n).comparisons());
            let clamp = e
                .view
                .posts
                .iter()
                .filter(|p| ["select", "keep", "clip"].contains(&p.label))
                .count();
            assert_eq!(clamp, 2 * Clamp::of(2 * n).products());
            assert_eq!(r.entries, 192 * r.comparisons);
            assert_eq!(
                e.view.posts.len(),
                r.comparisons
                    + if mode == Bit { coins(c.field) } else { 0 }
                    + if bits > 0 { n } else { 0 }
                    + 4
                    + 2 * r.products
                    + n
                    + if mode == Bit { cert_ext(c.field).d } else { 0 }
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
        // Three rounds per step; the side-splitting product, the clamp's two
        // comparisons of two rounds and its two rounds of products; the fills;
        // and the certificate's products and its opening.
        assert_eq!(sim.public.rounds(), 9 + 8 + if mode == Bit { 2 } else { 0 });
        assert_eq!(sim.online.roots, sim.public.rounds());
        assert!(sim.public.faulty.is_empty());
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

// The test is on the entire observed view of a corrupt validator, on the
// protocol that runs: in preprocessing every post, the deals to and from it
// and who took part; then every post, its share of everything opened, the
// published orders and what its own owners learned. The second run gets
// nothing but the honest dealers' coins.
fn first(
    c: Config,
    a: &Book,
    seed: u64,
    member: usize,
    mutation: &str,
    adv: &Adversary,
    then: &mut dyn FnMut(&view::First),
) {
    let setup = |e: &mut Engine| {
        e.fixture.leak = mutation == "excess";
        e.fixture.no_pad = mutation == "pad";
    };
    let f = view::First::run(c, a, seed, &[member - 1], adv, &setup).unwrap();
    then(&f)
}
fn again(first: &view::First, b: &Book) -> Result<()> {
    let second = first.against(b)?;
    let e = second.engine;
    assert!(second.same_preprocessing);
    assert_eq!(e.view, first.engine.view);
    let bad = b.iter().position(|o| o.malformed);
    assert_eq!(
        second.outcome.rejected,
        bad.map(|i| (i, Error::Invalid))
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(first.outcome.rejected, second.outcome.rejected);
    check(&e, b, &second.outcome, bad);
    Ok(())
}
fn small(mode: Mode, bits: usize) -> Config {
    cfg(31, 1, 4, bits, mode)
}
fn view_classes(
    c: Config,
    n: usize,
    runs: [(u64, usize); 2],
    modes: &[Mode],
    adv: &Adversary,
) -> (usize, usize) {
    let groups = classes(n, c.bits);
    let (mut same, mut cross) = (0, 0);
    for &mode in modes {
        for (seed, member) in runs {
            for (p, group) in &groups {
                let a = &group[seed as usize % group.len()];
                first(Config { mode, ..c }, a, seed, member, "", adv, &mut |f| {
                    for b in group {
                        again(f, b).unwrap();
                        same += 1
                    }
                    for (q, others) in &groups {
                        if q != p {
                            assert_eq!(again(f, &others[0]), Err(Error::Forcing));
                            cross += 1
                        }
                    }
                })
            }
        }
    }
    let (kind, late, lost) = (
        if c.bits == 0 { "unit" } else { "block" },
        adv.late.len(),
        adv.lost.len(),
    );
    println!(
        "books of {n} {kind} orders, digits of {} bits, {late} late, {lost} deals lost: {same} pairs with one price agree, {cross} with two prices do not",
        c.digit
    );
    (same, cross)
}
#[test]
fn view_depends_only_on_the_price() {
    let runs = [(1, 4), (2, 1)];
    assert_eq!(
        view_classes(small(Bit, 0), 3, runs, &[Bit, Value], &Adversary::default()),
        (2048, 48)
    )
}
/// The same with an honest validator excluded from preprocessing as late,
/// so that two honest ones are left beside the corrupt one, and with two
/// digits, whose scalars and openings the one-digit books do not have.
#[test]
fn view_without_a_late_validator_and_with_two_digits() {
    let runs = [(1, 4), (2, 3)];
    let late = Adversary {
        acts: vec![],
        late: vec![(0, 0)],
        lost: vec![],
    };
    assert_eq!(
        view_classes(small(Bit, 0), 2, runs, &[Bit, Value], &late),
        (256, 48)
    );
    // A deal between two honest validators lost, and relayed.
    let lost = Adversary {
        lost: vec![(0, 0, 1)],
        ..Adversary::default()
    };
    assert_eq!(
        view_classes(small(Bit, 0), 2, runs, &[Value], &lost),
        (128, 24)
    );
    let c = Config {
        digit: 1,
        ..small(Value, 0)
    };
    assert_eq!(
        view_classes(c, 2, runs, &[Bit, Value], &Adversary::default()),
        (256, 48)
    );
}
#[test]
fn view_of_blocks_depends_only_on_the_price() {
    let runs = [(1, 4), (2, 2)];
    assert_eq!(
        view_classes(small(Value, 2), 2, runs, &[Value], &Adversary::default()),
        (2048, 24)
    )
}
#[test]
fn view_with_the_adversarys_own_orders() {
    let mut mine = dot(2, false);
    mine.mine = true;
    for mode in [Bit, Value] {
        let mut groups = BTreeMap::new();
        for mut b in books(4, 2, 0) {
            b.insert(0, mine.clone());
            let (p, f, _) = reference(&b);
            groups.entry((p, f[0])).or_insert_with(Vec::new).push(b)
        }
        let mut count = 0;
        let mut split = 0;
        for (key, g) in &groups {
            first(
                small(mode, 0),
                &g[0],
                3,
                4,
                "",
                &Adversary::default(),
                &mut |f| {
                    for b in g {
                        again(f, b).unwrap();
                        count += 1
                    }
                    for (k, h) in &groups {
                        if k != key && k.0 == key.0 {
                            assert_eq!(again(f, &h[0]), Err(Error::Forcing));
                            split += 1
                        }
                    }
                },
            )
        }
        assert_eq!(count, 64);
        assert!(split > 0)
    }
}
#[test]
fn view_with_a_malformed_order_in_the_batch() {
    let mut pairs = 0;
    for limit in [0, 3] {
        for mut g in classes(3, 0).into_values() {
            for b in &mut g {
                b.insert(1, dot(limit, false).malformed())
            }
            first(
                small(Bit, 0),
                &g[0],
                4,
                4,
                "",
                &Adversary::default(),
                &mut |f| {
                    for b in g.iter().step_by(5) {
                        again(f, b).unwrap();
                        pairs += 1
                    }
                },
            )
        }
    }
    assert_eq!(pairs, 208)
}
#[test]
fn mutations_change_the_view() {
    for (mutation, expected) in [("excess", 284), ("pad", 448)] {
        let (mut changed, mut pairs) = (0, 0);
        for g in classes(3, 0).values() {
            pairs += g.len();
            first(
                small(Bit, 0),
                &g[0],
                1,
                4,
                mutation,
                &Adversary::default(),
                &mut |f| {
                    for b in g {
                        match again(f, b) {
                            Ok(()) => (),
                            Err(Error::Forcing) => changed += 1,
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                },
            )
        }
        println!("mutation {mutation}: {changed} of {pairs} pairs differ");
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
        e.round = 0;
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
    cfg(7, 0, levels, bits, Value)
}
/// Exactly, over every random order and every sharing coefficient at GF(7),
/// n = 4, f = 1: what an owner publishes, with the corrupt validator's
/// shares of everything behind the ticket, is distributed the same for
/// every order, and the published part is uniform.
#[test]
fn published_order_view_exhaustive() {
    for (levels, digit, bits) in [(4, 4, 0), (4, 1, 0), (2, 1, 1)] {
        let c = Config {
            digit,
            ..cfg(7, 1, levels, bits, Value)
        };
        let s = c.shape();
        let mut orders = vec![];
        for limit in 0..levels {
            for sell in [false, true] {
                for q in 0..1 << bits {
                    orders.push(Order::new(limit, sell, if bits == 0 { 1 } else { q }))
                }
            }
        }
        // Tape entries: the mask's fields, then coefficients and scalars.
        // The latter are shares of the corrupt validator or free; vary the
        // fields fully and the rest along a set of fixed tapes.
        let fields = s.digits().len() + 1 + bits;
        let mut first = None;
        for o in &orders {
            let mut dist: BTreeMap<(Vec<u8>, Row), u32> = BTreeMap::new();
            for rest in 0..7u32 {
                for m in 0..1u32 << s.order_bits() {
                    let mask = Fields::decode(&s, &[m as u8]).unwrap();
                    let mut tape: Row = mask.digits.clone();
                    tape.push(mask.side);
                    tape.extend(&mask.quantity);
                    assert_eq!(tape.len(), fields);
                    tape.extend((0..40).map(|i| (rest * i + rest + i) % 7));
                    let mut e = Engine::arithmetic(c, 0);
                    e.fixture.replay = Some(tape);
                    e.place(std::slice::from_ref(o)).unwrap();
                    *dist
                        .entry((e.view.orders[0].clone(), e.view.held.clone()))
                        .or_default() += 1;
                }
            }
            assert_eq!(dist.len(), 7 << s.order_bits());
            assert!(dist.values().all(|&n| n == 1));
            assert_eq!(&dist, first.get_or_insert_with(|| dist.clone()))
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
                    let b = e.gt(0, &[x].to_vec(), 3).unwrap();
                    assert_eq!(b, [bit]);
                    if show {
                        e.open_one("sign", 0, &b).unwrap();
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
                    e.product("mul", 0, &vec![x], &vec![y]).unwrap(),
                    [x * y % 7]
                )
            });
            assert_eq!(d.len(), 49);
            assert_eq!(&d, prev.get_or_insert_with(|| d.clone()))
        }
    }
}
/// One validator's view of a one-digit order: the values themselves.
fn plain(i: usize, o: &Order, levels: usize) -> Placed {
    let units = (0..levels).map(|l| vec![u32::from(l == o.limit)]).collect();
    Placed::plain(i, units, vec![o.sell.into()])
}
#[test]
fn price_search_exhaustive() {
    let c = toy(4, 0);
    let mut count = 0;
    for n in 1..=3 {
        let mut groups = BTreeMap::new();
        for b in books(4, n, 0) {
            let p = reference(&b).0;
            let live = || -> Vec<_> { b.iter().enumerate().map(|(i, o)| plain(i, o, 4)).collect() };
            let d = distribution(c, 2, |e| {
                e.width = 7;
                assert_eq!(e.search(&mut live(), n as u32).unwrap(), p)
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

/// The search over two one-bit digits, exactly: every draw of the masks,
/// scalars and tables at GF(7) for every one- and two-dot book. The opened
/// signs, masked values and digit openings are a function of the price.
#[test]
fn digit_search_exhaustive() {
    let c = Config {
        digit: 1,
        ..toy(4, 0)
    };
    for n in 1..=2 {
        let mut groups: BTreeMap<usize, Dist> = BTreeMap::new();
        for b in books(4, n, 0) {
            let p = reference(&b).0;
            let d = distribution(c, 2 + n, |e| {
                e.width = 7;
                // Tickets whose random order is zero: only the scalars are
                // drawn from the tape.
                let mut live: Vec<_> = b
                    .iter()
                    .enumerate()
                    .map(|(i, o)| two_digits(e, i, o))
                    .collect();
                assert_eq!(e.search(&mut live, n as u32).unwrap(), p)
            });
            assert_eq!(&d, groups.entry(p).or_insert_with(|| d.clone()));
        }
        assert_eq!(groups.len(), 4);
    }
}
fn two_digits(e: &mut Engine, i: usize, o: &Order) -> Placed {
    let s = e.cfg.shape();
    let hot = |z: usize, x: u32| -> Vec<Row> {
        (0..2).map(|h| vec![if h == z { x } else { 0 }]).collect()
    };
    let a = e.draw();
    let mask = mask::Mask {
        digits: vec![hot(o.limit / 2, 1), hot(o.limit % 2, 1)],
        side: vec![o.sell.into()],
        quantity: vec![],
        scale: vec![
            None,
            Some(mask::Scale {
                a: vec![a],
                table: hot(o.limit % 2, a),
            }),
        ],
        lot: None,
        pad: vec![0],
    };
    Placed::new(e.k, i, mask, &Fields::of(&s, 0, false, 1), vec![1], None)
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
        Config { digit: 0, ..c },
        // A digit of 7 bits does not fit below p = 127.
        Config {
            digit: 8,
            levels: 256,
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
    // Only a lane that is never released will do.
    for kind in [Kind::Aggregate, Kind::Clock] {
        c.tag.kind = kind;
        assert!(matches!(c.simulate(&[], 1), Err(Error::Invalid)));
    }
    c.tag.kind = Kind::Sealed;
    assert!(matches!(
        c.simulate(&vec![dot(0, true); 17], 1),
        Err(Error::Invalid)
    ))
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
        assert!(r.faulty.is_empty());
        check(&e, &b, &r, None);
        let mut e = Engine::new(c, 9);
        e.fixture.badsig = vec![5, 6];
        let r = e.run(&b).unwrap();
        assert!(
            e.view
                .posts
                .iter()
                .all(|p| p.sent[5].is_none() && p.sent[6].is_none())
        );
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
    assert!(e.view.posts.iter().filter(|p| p.sent[6].is_none()).count() >= 13);
    // A post at a slot the round does not have: nothing its author sent in
    // the round is read.
    let mut e = Engine::new(c, 2);
    e.fixture.stray = vec![6];
    let r = e.run(&b).unwrap();
    check(&e, &b, &r, None);
    assert!(e.view.posts.iter().all(|p| p.sent[6].is_none()));
    // Two statements for a round convict too, and the first stands.
    let mut e = Engine::new(c, 2);
    e.fixture.tworoots = vec![4];
    let r = e.run(&b).unwrap();
    check(&e, &b, &r, None);
    assert_eq!(faulty(&r), vec![5]);
    assert!(e.view.posts.iter().all(|p| p.sent[4].is_some()));
}

/// An owner that got a wrong answer can show whose it was, to a judge that
/// has only the chain's record; nobody can show it of a validator that
/// answered rightly.
#[test]
fn wrong_answers_are_evidence() {
    let c = cfg(8191, 2, 8, 2, Value);
    let b = random(c, 3, 2);
    let mut e = Engine::new(c, 2);
    e.fixture.wrong = vec![6];
    e.fixture.wide = vec![1];
    e.place(&b).unwrap();
    let net = e.net.as_ref().unwrap();
    assert!(
        e.accusations
            .iter()
            .all(|a| a.judge(&c, &net.board).is_some())
    );
    fn on<'a>(b: &'a Board, a: &'a clear::Accusation) -> mask::Record<'a> {
        mask::Record {
            roots: &b.roots,
            round: b.at(ANSWERS),
            contact: &a.contact,
        }
    }
    let judge = |a: &clear::Accusation, ev: &mask::WrongAnswer| {
        a.roster.convicts(on(&net.board, a), c.terms(), ev)
    };
    let named: Vec<_> = e
        .accusations
        .iter()
        .map(|a| (a.order, judge(a, &a.evidence)))
        .collect();
    assert_eq!(
        named,
        (0..3)
            .flat_map(|i| [(i, Some(1)), (i, Some(6))])
            .collect::<Vec<_>>()
    );
    // The contact is the one on record, not one the owner names.
    for a in &e.accusations {
        assert_eq!(net.world.contact(a.order as u32), Some(&a.contact));
        // A value outside the field needs no other answer; a wrong value
        // needs 2f + 1.
        assert_eq!(
            a.evidence.others.len(),
            if a.evidence.accused.validator == 1 {
                0
            } else {
                5
            }
        );
    }
    // Framing: an honest answer put in the accused's place convicts nobody,
    // whatever stands beside it.
    let a = &e.accusations[1];
    let honest = a.evidence.others[0].clone();
    let mut others = a.evidence.others[1..].to_vec();
    let frame = |others: &[mask::Shown]| {
        judge(
            a,
            &mask::WrongAnswer {
                accused: honest.clone(),
                others: others.to_vec(),
            },
        )
    };
    assert_eq!(frame(&others), None);
    // With the wrong answer among the others they are on no polynomial.
    others.push(a.evidence.accused.clone());
    assert_eq!(frame(&others), None);
    others[4] = others[0].clone();
    assert_eq!(frame(&others), None);
    // One answer too few, one twice, one of another ticket, or a validator
    // whose name is changed.
    let mut ev = a.evidence.clone();
    ev.others.pop();
    assert_eq!(judge(a, &ev), None);
    ev.others.push(ev.others[0].clone());
    assert_eq!(judge(a, &ev), None);
    let mut ev = a.evidence.clone();
    ev.others[0] = e.accusations[3].evidence.others[0].clone();
    assert_eq!(judge(a, &ev), None);
    let mut ev = a.evidence.clone();
    ev.accused.validator = 5;
    assert_eq!(judge(a, &ev), None);
    // The wrong answer among the first f + 1, which fix the polynomial.
    let mut mixed = vec![a.evidence.accused.clone()];
    mixed.extend(a.evidence.others[1..].iter().cloned());
    assert_eq!(mixed.len(), 5);
    assert_eq!(frame(&mixed), None);
    // An honest answer beside 2f + 1 other good ones: five of the six that
    // a run with one wrong validator leaves. A run is a function of its
    // seed, so the sixth answer comes from the run where 4 is the wrong one.
    let one_wrong = |j: usize| {
        let mut e = Engine::new(c, 2);
        e.fixture.wrong = vec![j];
        e.place(&b).unwrap();
        e
    };
    let (six, four) = (one_wrong(6), one_wrong(4));
    let (a6, a4) = (&six.accusations[0], &four.accusations[0]);
    let board = &six.net.as_ref().unwrap().board;
    let five = a4
        .evidence
        .others
        .iter()
        .find(|o| o.validator == 5)
        .unwrap()
        .clone();
    let others = a6.evidence.others.clone();
    let verdict = |accused: mask::Shown| {
        let ev = mask::WrongAnswer {
            accused,
            others: others.clone(),
        };
        a6.roster.convicts(on(board, a6), c.terms(), &ev)
    };
    assert_eq!(verdict(a6.evidence.accused.clone()), Some(6));
    assert_eq!(verdict(five.clone()), None);
    // Changed on the way or by the owner: not what the validator signed.
    assert_eq!(verdict(five.changed()), None);
    // Coins other than the ones behind the ciphertext on record make an
    // honest answer decrypt to noise: with the recorded ciphertext, and
    // with the one they do make.
    for swap in [false, true] {
        let noise = honest.clone().with_coins(&a.roster, [8; 32], swap);
        let ev = mask::WrongAnswer {
            accused: noise,
            others: a.evidence.others.clone(),
        };
        assert_eq!(judge(a, &ev), None);
    }
    // Under another ticket's contact nothing holds.
    let other = &e.accusations[3];
    assert_eq!(
        other
            .roster
            .convicts(on(&net.board, a), c.terms(), &a.evidence),
        None
    );
    // Changed or withheld answers are no evidence against anyone.
    let mut e = Engine::new(c, 2);
    e.fixture.tamper = vec![0];
    e.fixture.silent = vec![3];
    e.place(&b).unwrap();
    assert!(e.accusations.is_empty());
}

/// The owner's channel: at most f wrong, silent, replaced or absent answers
/// change nothing; one more, and the owner cannot learn its mask, posts
/// nothing and leaves its ticket blank, while the others clear.
#[test]
fn owners_decode_their_masks_or_stay_out() {
    let c = cfg(8191, 2, 8, 2, Value);
    let b = random(c, 4, 2);
    let mut clean = Engine::new(c, 2);
    let want = clean.run(&b).unwrap();
    type Set = fn(&mut Fixture);
    let sets: [Set; 3] = [
        |f| f.wrong = vec![0, 5],
        |f| f.silent = vec![3, 4],
        |f| (f.tamper, f.wrong) = (vec![1], vec![6]),
    ];
    for set in sets {
        let mut e = Engine::new(c, 2);
        set(&mut e.fixture);
        let r = e.run(&b).unwrap();
        check(&e, &b, &r, None);
        assert_eq!(
            (r.price, r.padded, &e.pads),
            (want.price, want.padded.clone(), &clean.pads)
        );
    }
    let mut e = Engine::new(c, 2);
    e.fixture.tamper = vec![0, 1, 2];
    assert!(e.place(&b).unwrap().is_empty());
    assert_eq!(
        e.stats.rejected,
        (0..4).map(|i| (i, Error::Blank)).collect::<Vec<_>>()
    );
    assert!(e.view.orders.is_empty());
    // One owner's trouble is its own: a blank ticket is skipped.
    let mut e = Engine::new(c, 2);
    e.fixture.tamper = vec![0, 1, 2];
    e.fixture.only = Some(1);
    let r = e.run(&b).unwrap();
    assert_eq!(r.rejected, vec![(1, Error::Blank)]);
    check(&e, &b, &r, Some(1));
}

/// Who gets an answer: only a hello under the contact the chain has for the
/// ticket, only once the reservation is acknowledged, and only the owner can
/// read or accept it.
#[test]
fn answers_go_to_the_contact_on_record() {
    let c = cfg(8191, 1, 4, 0, Bit);
    let k = c.field;
    let reg = world::Registry::get(c.tag, 4, c.tickets);
    let mut w = World::new(reg);
    let mut coins = Draw::keyed(&[1; 32], b"t");
    let mut talks = vec![];
    for i in 0..2 {
        let ticket = w.next_free().unwrap();
        let roster = w.roster(ticket, b"x");
        let (ch, hellos) = roster.hello(&mut || coins.bytes32());
        let r = pqtr_sched::Reservation {
            ticket,
            holder: [i; 32],
        };
        w.request(r, ch.contact).unwrap();
        talks.push((roster, ch, hellos));
    }
    // Not acknowledged yet: nothing on record to answer.
    assert_eq!(w.contact(0), None);
    w.acknowledge().unwrap();
    assert_eq!(w.contact(0), Some(&talks[0].1.contact));
    assert_eq!(w.contact(2), None);
    assert_eq!(w.acknowledgments, 3);
    let shares = [5, 8190];
    let (roster, ch, hellos) = &talks[0];
    let (other, ch1, hellos1) = &talks[1];
    let t = |i: u32| pqtr_sched::Ticket::new(c.tag, 4, i).unwrap();
    let pki = net::Pki::new(&[6; 32], 4);
    fn rec<'a>(b: &'a Board, round: u64, ch: &'a mask::Channel) -> mask::Record<'a> {
        mask::Record {
            roots: &b.roots,
            round,
            contact: &ch.contact,
        }
    }
    for j in 0..4 {
        let sk = w.ticket_key(j, t(0));
        let body = roster
            .answer(k, j, sk.private_key(), &ch.contact, &hellos[j], &shares)
            .unwrap();
        assert_eq!(body.len(), mask::answer_bytes(k, 2));
        let mut board = Board::new(&pki, 0);
        let mut tr = pqtr_core::auth::Transcript::new(j as u32, 0, [j as u8; 32]);
        let handle = tr.register(roster.address(&ch.contact), &body).unwrap();
        let closed = tr.close([0; 32]);
        let a = mask::Answer {
            body,
            opening: closed.opening(handle).unwrap(),
        };
        // Nothing before the statement is on the board.
        assert!(!roster.is_from(rec(&board, 0, ch), j, &a));
        board.post(pki.sign(closed.statement()));
        assert!(roster.is_from(rec(&board, 0, ch), j, &a));
        assert_eq!(roster.read(k, ch, j, &a, 2), Some(shares.to_vec()));
        // Another validator's name, another ticket, another round, a changed
        // byte anywhere, a cut answer: nobody's.
        assert!(!roster.is_from(rec(&board, 0, ch), (j + 1) % 4, &a));
        assert!(!other.is_from(rec(&board, 0, ch), j, &a));
        assert!(!roster.is_from(rec(&board, 0, ch1), j, &a));
        assert!(!roster.is_from(rec(&board, 1, ch), j, &a));
        for at in 0..a.body.len() {
            let mut bad = a.clone();
            bad.body[at] ^= 1;
            assert!(!roster.is_from(rec(&board, 0, ch), j, &bad));
        }
        let cut = mask::Answer {
            body: a.body[1..].to_vec(),
            ..a.clone()
        };
        assert!(!roster.is_from(rec(&board, 0, ch), j, &cut));
        assert_eq!(roster.read(k, ch, j, &cut, 2), None);
        // A hello of another ticket or another place, or a stranger's fresh
        // one, is not under the contact on record.
        let fresh = roster.hello(&mut || coins.bytes32()).1;
        for h in [&hellos1[j], &hellos[(j + 1) % 4], &fresh[j]] {
            let r = roster.answer(k, j, sk.private_key(), &ch.contact, h, &shares);
            assert_eq!(r, Err(mask::Bad::Contact));
        }
        // A stranger that copies the contact and the hello onto its own
        // ticket gets nothing.
        let sk1 = w.ticket_key(j, t(1));
        assert_eq!(
            other.answer(k, j, sk1.private_key(), &ch.contact, &hellos[j], &shares),
            Err(mask::Bad::Contact)
        );
        // Only the owner's secret for this validator reads it.
        let body = |ch: &mask::Channel, j: usize| roster.read(k, ch, j, &a, 2);
        assert_ne!(body(ch1, j), Some(shares.to_vec()));
        assert_ne!(body(ch, (j + 1) % 4), Some(shares.to_vec()));
        // A value outside the field, or a spare bit, is refused.
        let wide = roster
            .answer(k, j, sk.private_key(), &ch.contact, &hellos[j], &[5, 8191])
            .unwrap();
        assert_eq!(
            roster.read(
                k,
                ch,
                j,
                &mask::Answer {
                    body: wide,
                    ..a.clone()
                },
                2
            ),
            None
        );
        let mut spare = a.clone();
        *spare.body.last_mut().unwrap() ^= 0x80;
        assert_eq!(roster.read(k, ch, j, &spare, 2), None);
    }
    // The order names its ticket for construction A's reader, and does not
    // count under another ticket.
    let order = roster.order(&[3]);
    let t0 = pqtr_sched::Ticket::new(c.tag, 4, 0).unwrap();
    assert_eq!(
        pqtr_sched::sealed_to(&order).unwrap(),
        vec![pqtr_sched::RosterName::Ticket(t0)]
    );
    assert_eq!(roster.payload(&order), Some(&[3][..]));
    assert_eq!(other.payload(&order), None);
}

/// The certificate's weights are a function of the opened coins, and the
/// coins open with the last posts they weigh, not before.
#[test]
fn weights_follow_the_opened_coins() {
    let c = cfg(127, 2, 8, 0, Bit);
    let b = random(c, 3, 1);
    let mut weights = vec![];
    for seed in [1, 1, 2] {
        let mut e = Engine::new(c, 1);
        e.stock = c.prepare(b.len(), seed, &Adversary::default());
        e.run(&b).unwrap();
        let of = |label| e.view.posts.iter().filter(move |p| p.label == label);
        let coins: Row = of("coin").map(|p| p.value.unwrap()).collect();
        assert_eq!(coins.len(), 22);
        // The coins open with the certificate's products, after every
        // product that fixes the fills.
        let round = of("coin").next().unwrap().round;
        assert!(of("coin").chain(of("argmax")).all(|p| p.round == round));
        assert!(
            of("side")
                .chain(of("select"))
                .chain(of("keep"))
                .chain(of("clip"))
                .all(|p| p.round < round)
        );
        assert!(of("certificate").all(|p| p.round == round + 1));
        weights.push(e.weights_from(&coins).next(c.field));
        let mut other = coins.clone();
        other[0] = (other[0] + 1) % 127;
        assert_ne!(
            e.weights_from(&coins).bytes32(),
            e.weights_from(&other).bytes32()
        );
    }
    assert_eq!(weights[0], weights[1]);
    assert_ne!(weights[0], weights[2]);
    // Without a certificate nothing needs coins.
    assert!(
        cfg(127, 2, 8, 0, Value)
            .prepare(3, 1, &Adversary::default())
            .unwrap()
            .coins
            .is_empty()
    );
}

/// The decision erases the lane, before any opening: from then on no
/// validator can derive a ticket key of the batch.
#[test]
fn keys_are_erased_at_the_decision() {
    let c = cfg(8191, 1, 4, 0, Value);
    let b = random(c, 3, 5);
    let mut e = Engine::new(c, 5);
    e.place(&b).unwrap();
    assert_eq!(e.round, 0);
    let w = &e.net.as_ref().unwrap().world;
    assert!((0..4).all(|j| w.punctured(j)));
}

/// The stock goes when the batch ends, and when it stops.
#[test]
fn the_stock_goes_with_the_batch() {
    let c = cfg(8191, 1, 4, 0, Value);
    let b = random(c, 3, 5);
    for wrong in [vec![], vec![2, 3]] {
        let mut e = Engine::new(c, 5);
        // One table more than the batch uses.
        let mut stock = c.prepare(b.len(), 5, &Adversary::default()).unwrap();
        stock.tables.push(stock.tables[0].clone());
        e.stock = Some(stock);
        e.fixture.wrong = wrong.clone();
        assert_eq!(e.run(&b).is_ok(), wrong.is_empty());
        assert!(e.stock.is_none());
    }
}

/// Real preprocessing with a deviating validator: it is named, excluded,
/// and the batch clears with its positions absent.
#[test]
fn faulty_preprocessing_names_its_author_and_the_batch_clears() {
    for (who, dev) in [
        (6, Deviation::Product),
        (5, Deviation::Deal),
        (4, Deviation::Audit),
    ] {
        for mode in [Bit, Value] {
            let c = cfg(127, 2, 8, 0, mode);
            let b = random(c, 6, 3);
            let stock = c
                .prepare(
                    b.len(),
                    3,
                    &Adversary {
                        acts: vec![(who, dev)],
                        late: vec![],
                        lost: vec![],
                    },
                )
                .unwrap();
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
    for (levels, fan, rounds) in [(16, 4, 5), (16, 3, 8), (8, 2, 8), (4, 8, 5)] {
        for mode in [Bit, Value] {
            for i in 0..6 {
                let c = Config {
                    fan,
                    ..cfg(8191, 1, levels, 0, mode)
                };
                let b = random(c, 6, i);
                let mut e = Engine::new(c, i);
                checked(&mut e, &b);
                // `rounds` counts the search and two for the fills as they
                // were; the clamp has six and the results one, and the
                // certificate two more.
                let last = e.view.posts.iter().map(|p| p.round).max().unwrap();
                assert_eq!(last, rounds + 6 + if mode == Bit { 2 } else { 0 });
            }
        }
    }
    let c = Config {
        fan: 2,
        ..toy(4, 0)
    };
    let mut groups: BTreeMap<usize, Dist> = BTreeMap::new();
    for b in books(4, 2, 0) {
        let p = reference(&b).0;
        let live = || -> Vec<_> { b.iter().enumerate().map(|(i, o)| plain(i, o, 4)).collect() };
        let d = distribution(c, 3, |e| {
            e.width = 7;
            assert_eq!(e.search(&mut live(), 2).unwrap(), p)
        });
        assert_eq!(&d, groups.entry(p).or_insert_with(|| d.clone()));
    }
    assert_eq!(groups.len(), 4);
    let c = Config {
        fan: 2,
        ..cfg(31, 1, 4, 0, Value)
    };
    let groups = classes(2, 0);
    for (p, g) in &groups {
        first(c, &g[0], 1, 4, "", &Adversary::default(), &mut |f| {
            for b in g {
                again(f, b).unwrap();
            }
            for (q, h) in &groups {
                if q != p {
                    assert_eq!(again(f, &h[0]), Err(Error::Forcing));
                }
            }
        })
    }
}

/// The scenario of `late_posts.py` cannot be set up any more. There an
/// owner deals two orders, an honest validator that would expose it posts
/// late, and the corrupt validator picks one. Here the owner's whole move is
/// one public string. For every string, every late honest validator, any
/// delay, and a corrupt validator that posts right, wrong, nothing, or
/// shares of another order: the price and the fill are the ones that string
/// has with everybody on time, and nobody is excluded.
#[test]
fn late_honest_post_does_not_admit_a_two_faced_order() {
    let mut orders = BTreeSet::new();
    for digit in [4, 1] {
        for limit in 0..4 {
            for sell in [false, true] {
                let c = Config {
                    digit,
                    ..cfg(8191, 1, 4, 0, Value)
                };
                // One owner's string against three fixed orders, so that the
                // price depends on it.
                let b = vec![dot(limit, sell), dot(1, true), dot(2, false), dot(3, true)];
                let run = |late: Vec<(usize, usize, u64)>, how: usize| {
                    let mut e = Engine::new(c, 3);
                    e.fixture.late = late;
                    match how {
                        1 => e.fixture.wrong = vec![3],
                        2 => e.fixture.silent = vec![3],
                        3 => e.fixture.turn = vec![3],
                        _ => (),
                    }
                    let r = e.run(&b).unwrap();
                    check(&e, &b, &r, None);
                    assert!(e.absent.is_empty());
                    assert!(r.faulty.iter().all(|&m| m == 4));
                    let string = e.view.orders[0].clone();
                    (string, r.price, r.padded, e.net.unwrap().traffic.waited)
                };
                let (string, price, padded, waited) = run(vec![], 0);
                assert_eq!(waited, 0);
                orders.insert((digit, string));
                for how in 0..4 {
                    for victim in 0..3 {
                        for blocks in [1, 4, 1000] {
                            let late: Vec<_> = (1..12).map(|r| (victim, r, blocks)).collect();
                            let got = run(late, how);
                            assert_eq!((got.1, &got.2), (price, &padded));
                            // The honest post is waited for only when the
                            // corrupt one does not agree.
                            assert_eq!(got.3 > 0, how > 0);
                        }
                    }
                }
            }
        }
    }
    // All eight strings of a unit order at four levels, for both digit sizes.
    assert_eq!(orders.len(), 16);
}

/// Late honest posts change nothing and cost nothing while 2f + 1 others
/// agree; nobody is excluded or blamed.
#[test]
fn late_posts_change_nothing() {
    let c = cfg(8191, 1, 4, 0, Bit);
    let b = random(c, 4, 6);
    let mut e = Engine::new(c, 6);
    e.fixture.late = (1..20).map(|r| (r % 3, r, 2)).collect();
    let r = e.run(&b).unwrap();
    check(&e, &b, &r, None);
    assert!(e.absent.is_empty() && r.faulty.is_empty());
    assert_eq!(e.net.as_ref().unwrap().traffic.waited, 0);
}

/// Signs that are not ones followed by zeros stop the batch. Only a ticket
/// that no checked preprocessing makes can produce them.
#[test]
fn wide_search_stops_on_signs_no_price_explains() {
    let c = Config {
        fan: 2,
        ..cfg(8191, 1, 4, 0, Value)
    };
    let mut e = Engine::new(c, 1);
    e.fixture.crooked = Some((0, vec![0, 8190, 1, 0]));
    assert_eq!(e.run(&[dot(0, false)]).unwrap_err(), Error::Sign);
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
        assert_eq!(
            t.posted.iter().flatten().map(|s| s.1.len()).sum::<usize>(),
            t.online.order_bytes
        );
        // One wrong, one late: the same price, the wrong one named.
        let f = Faults {
            wrong: vec![6],
            late: vec![(5, 2, 4)],
            ..Faults::default()
        };
        let t = go(&f, &b);
        assert_eq!(
            (t.public.price, &t.public.padded),
            (sim.public.price, &sim.public.padded)
        );
        assert_eq!(
            (faulty(&t.public), t.absent.clone(), t.online.waited),
            (vec![7], vec![], 0)
        );
        assert_eq!(t.provable, (0..6).map(|i| (i, 6)).collect::<Vec<_>>());
        // Bytes that are no order.
        let mut bad = b.clone();
        bad[3] = bad[3].clone().malformed();
        assert_eq!(
            go(&Faults::default(), &bad).public.rejected,
            vec![(3, Error::Invalid)]
        );
        // f + 1 silent validators: no owner learns its mask, nothing is
        // posted, and the first opening stops the batch.
        let f = Faults {
            silent: vec![4, 5, 6],
            ..Faults::default()
        };
        let t = go(&f, &b);
        assert_eq!(t.public.rejected.len(), 6);
        assert_eq!(t.stopped, Some(Error::Undecodable));
    }
}

/// `same_view` at the parameters the demo uses: equal posts and equal
/// columns of a corrupt validator for two books with one price, none for
/// books with different prices.
#[test]
fn same_view_beyond_toy_size() {
    for (p, bits, mode, fan) in [
        (8191, 0, Value, 1),
        (8191, 0, Bit, 4),
        (524287, 4, Value, 1),
    ] {
        let c = Config {
            fan,
            ..cfg(p, 2, 16, bits, mode)
        };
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
                            .map(|(i, _)| {
                                Order::read(c.field, t.public.padded[i].unwrap(), t.pads[i])
                            })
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

/// The audit's sandwich (finding 13): tickets are reserved in public before
/// orders exist, so an adversary can hold the tickets on either side of a
/// victim's and put a one-unit buy order at the price in each. Returns what
/// its two owners decode from their padded posts, `z - pad`. Seven units
/// are for sale; fillers after the adversary's second ticket keep the price
/// at 5 whatever the victim's quantity.
fn sandwich(victim: u32, seed: u64) -> (u32, u32) {
    let c = cfg(8191, 1, 16, 3, Value);
    let mut own = Order::new(5, false, 1);
    own.mine = true;
    let book = vec![
        Order::new(0, true, 7),
        own.clone(),
        Order::new(5, false, victim),
        own,
        Order::new(5, false, 7),
        Order::new(5, false, 7),
    ];
    let mut e = Engine::new(c, seed);
    let r = e.run(&book).unwrap();
    assert_eq!(r.price, 5);
    check(&e, &book, &r, None);
    let k = e.k;
    let decoded = |i: usize| k.sub(r.padded[i].unwrap(), e.pads[i]);
    (decoded(1), decoded(3))
}

/// Before the clamp moved inside, the two owners decoded 7 and 6 − q, the
/// units left at their turns, and 7 − (6 − q) − 1 is the victim's quantity
/// (`sandwich.out`). Now each decodes its fill: 1, and 1 exactly while the
/// victim leaves a unit for the second order, which any rule that serves
/// tickets in order tells the owner of the later one.
#[test]
fn sandwich_reads_only_its_own_fills() {
    for q in 1..=7 {
        let (before, after) = sandwich(q, 40 + q as u64);
        println!("victim {q}: the adversary decodes {before} and {after}");
        assert_eq!((before, after), (1, u32::from(q <= 5)));
    }
}

/// The exact view of the sandwich in the multi-unit mode: a corrupt
/// validator's whole view together with the secrets of the adversary's two
/// owners, on either side of a victim's ticket, for every victim order of
/// four levels, both sides and quantities 0 to 3. Books with the same price
/// and the same two fills give the same view; books with the same price and
/// other fills do not. Before the clamp moved inside, books such as a victim
/// bidding 2 or 3 units at the price (the second fill 0 in both, the units
/// left at its turn 0 and −1) were told apart.
#[test]
fn view_around_a_victim_depends_only_on_its_own_fills() {
    let mut own = Order::new(2, false, 1);
    own.mine = true;
    let mut groups = BTreeMap::new();
    for l in 0..4 {
        for s in [false, true] {
            for q in 0..4 {
                let b = vec![
                    Order::new(0, true, 3),
                    own.clone(),
                    Order::new(l, s, q),
                    own.clone(),
                ];
                let (p, f, _) = reference(&b);
                groups
                    .entry((p, f[1], f[3]))
                    .or_insert_with(Vec::new)
                    .push(b)
            }
        }
    }
    let (mut count, mut split) = (0, 0);
    for (key, g) in &groups {
        first(
            small(Value, 2),
            &g[0],
            5,
            4,
            "",
            &Adversary::default(),
            &mut |f| {
                for b in g {
                    again(f, b).unwrap();
                    count += 1
                }
                for (k, h) in &groups {
                    if k != key && k.0 == key.0 {
                        assert_eq!(again(f, &h[0]), Err(Error::Forcing));
                        split += 1
                    }
                }
            },
        )
    }
    println!(
        "{} classes of (price, own fills): {count} books agree within, {split} pairs across differ",
        groups.len()
    );
    assert_eq!(count, 32);
    assert!(split > 0)
}

/// Regression for #4a (Side-Aware Crossing Priority): Seller Bob (`sell = true`, ask 4) in Slot 0
/// ahead of Buyer Alice (`sell = false`, bid 4) in Slot 1 must trade 100% of crossing volume
/// (`p* = 4`, Bob post-clearing holding `x_0 = 0` so 1 unit sold, Alice `x_1 = 1` so 1 unit
/// bought), and multi-unit crossing books fill 100% of the shorter side while rationing only the
/// longer side in slot-sequence priority.
#[test]
fn crossing_seller_ahead_of_buyer_at_clearing_price_trades() {
    let book = vec![Order::new(4, true, 1), Order::new(4, false, 1)];
    for mode in [Bit, Value] {
        let c = cfg(8191, 1, 8, 0, mode);
        let mut e = Engine::new(c, 42);
        let r = e.run(&book).unwrap();
        assert_eq!(r.price, 4);
        let holdings: Vec<u32> = (0..book.len())
            .map(|i| Order::read(e.k, r.padded[i].unwrap(), e.pads[i]))
            .collect();
        // Seller Bob (Slot 0) sells 1 -> keeps 0; Buyer Alice (Slot 1) buys 1 -> holds 1.
        assert_eq!(
            holdings,
            vec![0, 1],
            "Seller Bob (Slot 0, ask 4) must trade with Buyer Alice (Slot 1, bid 4), not buy back his own unit!"
        );
    }

    // Multi-unit blocks: shorter side fills 100%, longer side rationed in forward slot priority.
    let c_blk = cfg(8191, 1, 8, 3, Value);
    // Sellers are longer side (5 + 3 = 8 > 6): Buyer (Slot 2) fills 6, Seller 0 sells 5 (x_0 = 0),
    // Seller 1 sells 1 (x_1 = 3 - 1 = 2 unsold).
    let sellers_long = vec![
        Order::new(4, true, 5),
        Order::new(4, true, 3),
        Order::new(4, false, 6),
    ];
    let mut e1 = Engine::new(c_blk, 43);
    let r1 = e1.run(&sellers_long).unwrap();
    assert_eq!(r1.price, 4);
    let h1: Vec<u32> = (0..3)
        .map(|i| Order::read(e1.k, r1.padded[i].unwrap(), e1.pads[i]))
        .collect();
    assert_eq!(h1, vec![0, 2, 6]);

    // Buyers are longer side (3 + 5 = 8 > 4): Seller 0 sells 4 (x_0 = 0), Buyer 1 buys 3 (x_1 = 3),
    // Buyer 2 buys 1 (x_2 = 1).
    let buyers_long = vec![
        Order::new(4, true, 4),
        Order::new(4, false, 3),
        Order::new(4, false, 5),
    ];
    let mut e2 = Engine::new(c_blk, 44);
    let r2 = e2.run(&buyers_long).unwrap();
    assert_eq!(r2.price, 4);
    let h2: Vec<u32> = (0..3)
        .map(|i| Order::read(e2.k, r2.padded[i].unwrap(), e2.pads[i]))
        .collect();
    assert_eq!(h2, vec![0, 3, 1]);
}

/// Verification for #4b (`GF(8191^13)` Fill-Only Equilibrium Check): `Mode::Bit` over `GF(8191)`
/// checks conservation and per-order argmax orthogonality across all 13 limbs of `GF(8191^13)`
/// (`13 * 13 = 169` bits = `21.125 B`, soundness `1 / (8191^13 - 1) ≈ 2^-169`), passing valid
/// clearings with 13 zero limbs and rejecting both forged non-binary marginal fills (`argmax != 0`)
/// and forged non-conserving fills (`sum x_o - S != 0` with `argmax == 0`) with nonzero extension
/// limbs outside the base field `GF(8191)`.
#[test]
fn extension_f8191_13_certificate_rejects_forged_non_equilibrium_fills() {
    let c = cfg(8191, 1, 4, 0, Bit);
    let ext = cert_ext(c.field);
    assert_eq!(ext.d, 13);
    assert_eq!((ext.d * 13).div_ceil(8), 22); // 169 bits = 21.125 B

    // Valid clearing opens all 13 extension limbs of `"certificate"` to 0.
    let valid_book = vec![dot(2, true), dot(2, false), dot(1, true), dot(3, false)];
    let mut e_ok = Engine::new(c, 99);
    let r_ok = e_ok.run(&valid_book).unwrap();
    assert_eq!(r_ok.certificate, Some(0));
    let cert_ok: Vec<u32> = e_ok
        .view
        .posts
        .iter()
        .filter(|p| p.label == "certificate")
        .map(|p| p.value.unwrap())
        .collect();
    assert_eq!(cert_ok, vec![0; 13]);

    // Case 1: crooked marginal fill violating `(x_o - s_o)(s_o + y_o - x_o) = 0`.
    let mut e_bad_argmax = Engine::new(c, 100);
    e_bad_argmax.fixture.crooked = Some((4, vec![0, 0, 0, 3]));
    let bad_book1 = vec![
        dot(2, true),
        dot(1, true),
        dot(0, true),
        dot(3, false),
        dot(0, false),
    ];
    assert_eq!(e_bad_argmax.run(&bad_book1).unwrap_err(), Error::Certificate);
    let cert_bad1: Vec<u32> = e_bad_argmax
        .view
        .posts
        .iter()
        .filter(|p| p.label == "certificate")
        .map(|p| p.value.unwrap())
        .collect();
    assert_eq!(cert_bad1.len(), 13);
    assert!(cert_bad1[1..].iter().any(|&v| v != 0), "must use full GF(8191^13) extension limbs");

    // Case 2: crooked strict fill where every `(x_o - s_o)(s_o + y_o - x_o) == 0` identically,
    // violating ONLY conservation `sum x_o - S != 0` (`5000 != 0`).
    let mut e_bad_cons = Engine::new(c, 101);
    e_bad_cons.fixture.crooked = Some((0, vec![0, 0, 5000, 0]));
    assert_eq!(e_bad_cons.run(&[dot(0, false)]).unwrap_err(), Error::Certificate);
    let cert_bad2: Vec<u32> = e_bad_cons
        .view
        .posts
        .iter()
        .filter(|p| p.label == "certificate")
        .map(|p| p.value.unwrap())
        .collect();
    assert_eq!(cert_bad2.len(), 13);
    assert!(cert_bad2[1..].iter().any(|&v| v != 0), "conservation check must span GF(8191^13)");
}
