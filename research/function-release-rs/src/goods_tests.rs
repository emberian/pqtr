//! The coupled books of `goods.rs` against a solver that tries every price
//! vector and every number of sets, and the exact view.
use super::*;
use Mode::*;
use pqtr_sched::Slot;
use std::collections::BTreeMap;
type Book = Vec<Order>;

fn cfg(p: u32, levels: usize, bits: usize, mode: Mode, goods: usize, set: u32) -> Config {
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
        f: 1,
        levels,
        bits,
        mode,
        tickets: 4,
        fan: 1,
        digit: levels.ilog2(),
        coupling: Some(Coupling { goods, set }),
    }
}

/// The least number of sets y at which some price vector adding up to the
/// set's price clears every book with y more units for sale; at that y the
/// lexicographically greatest such vector; and the tie rule's fills in each
/// book. A book clears at p if the units bid above p are at most those for
/// sale and those bid at p or above at least as many, except that at price 0
/// units may be left over. Nothing in it is the protocol's arithmetic: it
/// tries every vector.
fn reference(b: &[Order], goods: usize, levels: usize, set: usize) -> (Vec<usize>, i64, Row) {
    let units: i64 = b.iter().map(|o| o.quantity as i64).sum();
    let supply = |g: usize| -> i64 {
        b.iter()
            .filter(|o| o.good == g && o.sell)
            .map(|o| o.quantity as i64)
            .sum()
    };
    let bid = |g: usize, keep: &dyn Fn(usize) -> bool| -> i64 {
        b.iter()
            .filter(|o| o.good == g && keep(o.limit))
            .map(|o| o.quantity as i64)
            .sum()
    };
    let clears = |g: usize, p: usize, y: i64| {
        let s = supply(g) + y;
        s >= 0 && bid(g, &|l| l > p) <= s && (p == 0 || s <= bid(g, &|l| l >= p))
    };
    for y in -units - 1..=units + 1 {
        // Vectors in descending lexicographic order; the first that clears.
        let mut p = vec![levels - 1; goods];
        loop {
            if p.iter().sum::<usize>() == set && (0..goods).all(|g| clears(g, p[g], y)) {
                let mut left: Vec<i64> = (0..goods)
                    .map(|g| supply(g) + y - bid(g, &|l| l > p[g]))
                    .collect();
                let mut fills = vec![0; b.len()];
                for (i, o) in b.iter().enumerate() {
                    if o.limit > p[o.good] {
                        fills[i] = o.quantity;
                    }
                }
                for (i, o) in b.iter().enumerate() {
                    let g = o.good;
                    if o.limit == p[g] && !o.sell {
                        let take = left[g].clamp(0, o.quantity as i64);
                        left[g] -= take;
                        fills[i] += take as u32;
                    }
                }
                for (i, o) in b.iter().enumerate().rev() {
                    let g = o.good;
                    if o.limit == p[g] && o.sell {
                        let keep = left[g].clamp(0, o.quantity as i64);
                        left[g] -= keep;
                        fills[i] += keep as u32;
                    }
                }
                for g in 0..goods {
                    assert!(
                        left[g] == 0 || (p[g] == 0 && left[g] > 0),
                        "sold out unless free"
                    );
                }
                return (p, y, fills);
            }
            let Some(g) = (0..goods).rev().find(|&g| p[g] > 0) else {
                break;
            };
            p[g] -= 1;
            for h in g + 1..goods {
                p[h] = levels - 1
            }
        }
    }
    panic!("no equilibrium: {b:?}")
}

/// Sellers are one order in three, or two in three with low limits when
/// `crowded`, which with a dear set makes merging (y* < 0) common.
fn random(c: Config, n: usize, seed: u64, crowded: bool) -> Book {
    let goods = c.coupling.unwrap().goods;
    let mut d = Draw::new(seed, b"coupled", 0);
    (0..n)
        .map(|_| {
            let g = d.next(c.field) as usize % goods;
            let q = if c.bits == 0 {
                1
            } else {
                d.next(c.field) % (1 << c.bits)
            };
            let limit = d.next(c.field) as usize % c.levels;
            let sell = d.next(c.field).is_multiple_of(3) != crowded;
            // Crowded sellers ask little, so that the books are oversupplied.
            let limit = if crowded && sell {
                limit % (c.levels / 4 + 1)
            } else {
                limit
            };
            Order::new(limit, sell, q).in_good(g)
        })
        .collect()
}

/// The outcome is the reference's; every opened bit of the search over the
/// sets is 1[y < y*] at its point, so a function of y*.
fn check(e: &Engine, b: &[Order], r: &Outcome) {
    let c = e.cfg.coupling.unwrap();
    let (prices, y, fills) = reference(b, c.goods, e.cfg.levels, c.set as usize);
    assert_eq!((&r.prices, r.minted), (&prices, Some(y)), "{b:?}");
    let got: Row = (0..b.len())
        .map(|i| Order::read(e.k, r.padded[i].unwrap(), e.pads[i]))
        .collect();
    assert_eq!(got, fills, "{b:?}");
    let max = if e.cfg.bits == 0 {
        1
    } else {
        (1 << e.cfg.bits) - 1
    };
    let units = (b.len().max(1) * max) as i64;
    let (mut lo, mut hi) = (-units, units);
    let mut want = vec![];
    while lo < hi {
        let (part, points) = Coupling::points(lo, hi, 1 << e.cfg.fan);
        let bits: Vec<u32> = points.iter().map(|&p| u32::from(p < y)).collect();
        let above = bits.iter().take_while(|&&b| b == 1).count() as i64;
        want.extend(bits);
        lo += above * part;
        hi = hi.min(lo + part - 1);
    }
    let opened: Row = e
        .view
        .posts
        .iter()
        .filter(|p| p.label == "sets-sign")
        .map(|p| p.value.unwrap())
        .collect();
    assert_eq!(opened, want);
    let opened_prices: Vec<usize> = e
        .view
        .posts
        .iter()
        .filter(|p| p.label == "price")
        .map(|p| p.value.unwrap() as usize)
        .collect();
    assert_eq!(opened_prices, prices);
    assert_eq!(r.certificate, (e.cfg.mode == Bit).then_some(0))
}

#[test]
fn coupled_books_match_the_reference() {
    let mut minted = BTreeMap::new();
    let (mut raised, mut unsold) = (0, 0);
    for i in 0..120u64 {
        let goods = 2 + (i % 3) as usize;
        let levels = [4, 8, 16][(i % 4).min(2) as usize];
        let bits = if i % 5 == 4 { 2 } else { 0 };
        let mode = if bits == 0 && i % 2 == 1 { Bit } else { Value };
        let set = if i % 4 == 3 {
            levels as u32 - 1
        } else {
            (i as u32 * 7) % levels as u32
        };
        let mut c = cfg(
            if bits == 0 { 8191 } else { 524287 },
            levels,
            bits,
            mode,
            goods,
            set,
        );
        c.fan = 1 + (i % 3) as u32;
        let b = random(c, 2 + (i % 9) as usize, i, i % 4 == 3);
        let mut e = Engine::new(c, i);
        let r = e.run(&b).unwrap();
        check(&e, &b, &r);
        let y = r.minted.unwrap();
        *minted.entry(y.signum()).or_insert(0) += 1;
        // A price above its book's least clearing price at y*.
        let low = reference_low(&b, goods, levels, y);
        raised += usize::from(r.prices.iter().zip(&low).any(|(p, l)| p > l));
        let sold: u32 = (0..b.len())
            .map(|i| Order::read(e.k, r.padded[i].unwrap(), e.pads[i]))
            .sum();
        let offered: i64 = b.iter().filter(|o| o.sell).map(|o| o.quantity as i64).sum();
        unsold += usize::from((sold as i64) < offered + goods as i64 * y);
    }
    println!(
        "sets minted (1), none (0), merged (-1): {minted:?}; {raised} of 120 raise a price; {unsold} leave units unsold at price 0"
    );
    assert!(minted.values().all(|&n| n >= 10) && raised > 10 && unsold > 0);
}

/// lo_g(y) for every book, counted in the clear.
fn reference_low(b: &[Order], goods: usize, levels: usize, y: i64) -> Vec<usize> {
    (0..goods)
        .map(|g| {
            let s: i64 = b
                .iter()
                .filter(|o| o.good == g && o.sell)
                .map(|o| o.quantity as i64)
                .sum();
            (0..levels)
                .find(|&p| {
                    let d: i64 = b
                        .iter()
                        .filter(|o| o.good == g && o.limit > p)
                        .map(|o| o.quantity as i64)
                        .sum();
                    d <= s + y
                })
                .unwrap_or(levels)
        })
        .collect()
}

#[test]
fn coupled_books_with_the_checked_stock() {
    for (mode, bits) in [(Value, 0), (Bit, 0), (Value, 3)] {
        let p = if bits == 0 { 8191 } else { 524287 };
        let c = Config {
            f: 2,
            ..cfg(p, 16, bits, mode, 3, 11)
        };
        // All orders in one book, and spread: the stock covers every split.
        let spread = random(c, 12, 5, false);
        let one: Book = spread.iter().map(|o| o.clone().in_good(1)).collect();
        for b in [spread, one] {
            let sim = c.simulate(&b, 9).unwrap();
            let mut e = Engine::new(c, 9);
            e.pads = sim.pads;
            e.view.posts = sim.public.posts.clone();
            check(&e, &b, &sim.public);
            assert!(sim.public.faulty.is_empty());
        }
    }
}

#[test]
fn coupled_parameters_are_checked() {
    let c = cfg(8191, 16, 0, Value, 3, 11);
    assert!(c.valid(10));
    for bad in [
        Config { digit: 2, ..c },
        Config {
            coupling: Some(Coupling { goods: 3, set: 16 }),
            ..c
        },
        Config {
            coupling: Some(Coupling { goods: 0, set: 1 }),
            ..c
        },
        Config {
            field: Field::new(31),
            ..c
        },
    ] {
        assert!(!bad.valid(10))
    }
    let mut e = Engine::new(c, 1);
    assert_eq!(
        e.run(&[Order::new(3, false, 1).in_good(3)]).unwrap_err(),
        Error::Invalid
    );
}

/// Two books, four levels, prices adding up to 3; three unit orders, of
/// goods 0, 1, 1 (public), every limit and side: the whole view of a corrupt
/// validator depends only on (prices, sets); with an order of the
/// adversary's own in front, on (prices, sets, its fill).
#[test]
fn coupled_view_depends_only_on_the_outputs() {
    let c = cfg(31, 4, 0, Value, 2, 3);
    let kinds: Vec<(usize, bool)> = (0..4).flat_map(|l| [(l, false), (l, true)]).collect();
    let mut mine = Order::new(2, false, 1).in_good(0);
    mine.mine = true;
    for own in [false, true] {
        let mut groups: BTreeMap<(Vec<usize>, i64, u32), Vec<Book>> = BTreeMap::new();
        for a in &kinds {
            for b in &kinds {
                for d in &kinds {
                    let mut book = vec![
                        Order::new(a.0, a.1, 1).in_good(0),
                        Order::new(b.0, b.1, 1).in_good(1),
                        Order::new(d.0, d.1, 1).in_good(1),
                    ];
                    if own {
                        book.insert(0, mine.clone());
                    }
                    let (p, y, f) = reference(&book, 2, 4, 3);
                    let told = if own { f[0] } else { 0 };
                    groups.entry((p, y, told)).or_default().push(book)
                }
            }
        }
        let (mut same, mut cross) = (0, 0);
        for (key, g) in &groups {
            let setup = |_: &mut Engine| {};
            let adv = Adversary::default();
            let f = view::First::run(c, &g[0], 7, &[3], &adv, &setup).unwrap();
            for b in g.iter().step_by(if own { 1 } else { 3 }) {
                let second = f.against(b).unwrap();
                assert!(second.same_preprocessing);
                assert_eq!(second.engine.view, f.engine.view);
                check(&second.engine, b, &second.outcome);
                same += 1
            }
            for (other, h) in &groups {
                if other != key && (!own || (other.0 == key.0 && other.1 == key.1)) {
                    assert_eq!(f.against(&h[0]).err(), Some(Error::Forcing));
                    cross += 1
                }
            }
        }
        println!(
            "{} classes{}: {same} books agree with their class, {cross} pairs across differ",
            groups.len(),
            if own {
                " of (prices, sets, own fill)"
            } else {
                " of (prices, sets)"
            }
        );
        assert!(groups.len() > 4 && cross > 0);
    }
}

/// Preprocessing outside every assumption: an order whose level indicator
/// holds arbitrary entries, so that its book's excess need not fall. The
/// prices still add up to the set's price, because they telescope
/// (Σ p = Σ lo + M_0 − M_K = set); and in 400 random crooked vectors at
/// sixteen levels the hidden counts stayed monotone in y, so neither the
/// search's sign check nor its check of the grid was reached. Both stay as
/// guards (Lemma 15 assumes F_prep); their mutations survive for this
/// reason (`scripts/mutate.py`).
#[test]
fn coupled_prices_add_up_under_crooked_preprocessing() {
    let c = cfg(8191, 16, 0, Value, 2, 9);
    let book = vec![
        Order::new(5, false, 1).in_good(0),
        Order::new(9, true, 1).in_good(1),
        Order::new(12, false, 1).in_good(1),
        Order::new(3, true, 1).in_good(0),
    ];
    let mut ends: BTreeMap<String, usize> = BTreeMap::new();
    let mut d = Draw::new(3, b"crooked", 0);
    for code in 0..400u64 {
        let entries: Row = (0..16)
            .map(|_| [0, 0, 0, 1, 2, 3, 8190, 8189][d.next(c.field) as usize % 8])
            .collect();
        let mut e = Engine::new(c, code);
        e.fixture.crooked = Some((0, entries));
        let end = match e.run(&book) {
            Ok(r) if r.prices.iter().sum::<usize>() == 9 => "ok".to_string(),
            Ok(r) => format!("prices {:?}", r.prices),
            Err(err) => format!("{err:?}"),
        };
        *ends.entry(end).or_default() += 1;
    }
    println!("crooked level vectors: {ends:?}");
    assert_eq!(
        ends.into_iter().collect::<Vec<_>>(),
        [("ok".to_string(), 400)]
    );
}
