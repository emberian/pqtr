//! Conformance with the Isabelle model: what a batch publishes and what its owners read
//! against `price`, `fills` and `bisect` of Function_Release.thy, and every opening of a
//! clamp-mode run against `opens` of Function_Release_Openings.thy. The port is a protocol
//! among validators, so the code side is a whole run (`Config::simulate`): the price it
//! decides, the fill each owner reads from its padded post, and its openings.
//! Without a built runner the tests say so and pass.
use function_release::{Config, Field, Mode, Order, Post};
use pqtr_conformance::{Reply, Req, Rng, Runner};
use pqtr_sched::{Kind, Slot, Tag};

const NEEDS: &[&str] = &[
    "frel_clear",
    "frel_bisect",
    "frel_fills",
    "frel_excess",
    "frel_opens",
];
const P: u32 = 8191;
const LEVELS: usize = 16;

fn config(p: u32, bits: usize, mode: Mode, fan: u32, digit: u32) -> Config {
    let slot = Slot {
        chain_id: 1,
        epoch: 1,
        round: 1,
        outcome: 0,
    };
    Config {
        tag: Tag::new(Kind::Sealed, slot),
        field: Field::new(p),
        f: 1,
        levels: LEVELS,
        bits,
        mode,
        tickets: 3,
        fan,
        digit,
    }
}

fn book(req: Req, orders: &[Order]) -> Req {
    orders.iter().fold(req.tok(orders.len()), |r, o| {
        r.tok(o.limit).tok(o.quantity).flag(o.sell)
    })
}

fn random_book(rng: &mut Rng, bits: usize) -> Vec<Order> {
    let n = 1 + rng.below(6) as usize;
    // Limits crowd a few levels so that ties at the price are common.
    let centre = rng.below(LEVELS as u64) as usize;
    (0..n)
        .map(|_| {
            let limit = match rng.below(3) {
                0 => centre,
                1 => (centre + rng.below(3) as usize).min(LEVELS - 1),
                _ => rng.below(LEVELS as u64) as usize,
            };
            let quantity = if bits == 0 {
                1
            } else {
                rng.below(1 << bits) as u32
            };
            Order::new(limit, rng.coin(), quantity)
        })
        .collect()
}

struct Run {
    price: usize,
    fills: Vec<u32>,
    signs: Vec<u32>,
    posts: Vec<Post>,
}

fn run(cfg: Config, orders: &[Order], seed: u64) -> Run {
    let sim = cfg.simulate(orders, seed).unwrap();
    let out = sim.public;
    assert!(out.rejected.is_empty() && out.faulty.is_empty());
    let fills = orders
        .iter()
        .enumerate()
        .map(|(i, o)| {
            o.read(
                cfg.field,
                cfg.mode,
                out.price,
                out.padded[i].unwrap(),
                sim.pads[i],
            )
        })
        .collect();
    let signs = out
        .posts
        .iter()
        .filter(|p| p.label == "sign")
        .map(|p| p.value.unwrap())
        .collect();
    Run {
        price: out.price,
        fills,
        signs,
        posts: out.posts,
    }
}

fn model_clear(r: &mut Runner, orders: &[Order]) -> (usize, Vec<u32>) {
    let got = r.call(book(Req::new("frel_clear"), orders).as_str());
    let mut got = Reply::new(&got);
    let price = got.int() as usize;
    let fills = got.ints().iter().map(|&x| x as u32).collect();
    got.end();
    (price, fills)
}

fn model_bisect(r: &mut Runner, orders: &[Order]) -> (Vec<(usize, bool)>, usize) {
    let got = r.call(book(Req::new("frel_bisect").tok(LEVELS.ilog2()), orders).as_str());
    let mut got = Reply::new(&got);
    let steps = got.list(|g| (g.int() as usize, g.flag()));
    let price = got.int() as usize;
    got.end();
    (steps, price)
}

/// The decided price is `price`, and every owner reads the fill of the tie rule, in each mode
/// and for each shape of the search.
#[test]
fn price_and_fills_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xf7e1_0001);
    let mut ties = 0;
    for (p, bits, mode, fan, digit) in [
        (P, 0, Mode::Value, 1, 4),
        (P, 0, Mode::Bit, 1, 4),
        (P, 0, Mode::Value, 1, 2),
        (P, 0, Mode::Value, 2, 4),
        (P, 0, Mode::Bit, 2, 2),
        (524287, 3, Mode::Value, 1, 4),
        (524287, 3, Mode::Value, 1, 2),
        (524287, 3, Mode::Value, 2, 2),
    ] {
        let cfg = config(p, bits, mode, fan, digit);
        for case in 0..5 {
            let orders = random_book(&mut rng, bits);
            let code = run(cfg, &orders, 1000 + case);
            let (price, fills) = model_clear(&mut r, &orders);
            assert_eq!(code.price, price, "{orders:?}");
            assert_eq!(code.fills, fills, "{orders:?} at {price}");
            // The model's search over the levels ends at the same price.
            assert_eq!(model_bisect(&mut r, &orders).1, price, "{orders:?}");
            ties += orders
                .iter()
                .filter(|o| o.limit == price)
                .count()
                .saturating_sub(1);
            // Control: a buyer of one more unit above every limit moves a fill or the price.
            if orders.len() < 8 && orders.iter().all(|o| o.limit < LEVELS - 1) {
                let mut more = orders.clone();
                more.push(Order::new(LEVELS - 1, false, 1));
                let (p2, f2) = model_clear(&mut r, &more);
                assert!(
                    p2 != price || f2[..orders.len()] != fills[..],
                    "control {orders:?}"
                );
            }
        }
    }
    assert!(ties > 5, "{ties}");
}

/// With two-way steps the signs the validators open are the signs of the model's bisection,
/// in order, whatever the digit size.
#[test]
fn two_way_search_opens_the_bisections_signs() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xf7e1_0002);
    for digit in [4, 2, 1] {
        let cfg = config(P, 0, Mode::Value, 1, digit);
        for case in 0..5 {
            let orders = random_book(&mut rng, 0);
            let code = run(cfg, &orders, 2000 + case);
            let (steps, price) = model_bisect(&mut r, &orders);
            let signs: Vec<u32> = steps.iter().map(|s| s.1 as u32).collect();
            assert_eq!(code.signs, signs, "digit {digit} {orders:?}");
            assert_eq!(code.price, price);
            // Each sign is the sign of the model's excess at the level tested.
            for (level, sign) in &steps {
                let e = r.ints(book(Req::new("frel_excess"), &orders).tok(level).as_str())[0];
                assert_eq!(*sign, e > 0);
            }
        }
    }
}

/// An opening: what it is, its order or level, and which of the level's two table lookups, the
/// digit, or the sign.
type Entry = (&'static str, usize, usize);

/// The model's openings (`opens`), given the masked excesses the code opened.
fn model_opens(
    r: &mut Runner,
    p: u32,
    cfg: Config,
    orders: &[Order],
    masked: &[u32],
) -> Vec<Entry> {
    // The low digit of a comparison mask, and the comparisons' bound.
    let low = 1u32 << (p.ilog2() + 1).div_ceil(2);
    let bound = orders.len().max(1) * ((1usize << cfg.bits) - 1).max(1);
    let req = Req::new("frel_opens")
        .tok(p)
        .tok(low)
        .tok(bound)
        .tok(LEVELS.ilog2())
        .tok(cfg.digit)
        .tok(cfg.fan)
        .flag(cfg.bits == 0)
        .list(masked.iter());
    let got = r.call(book(req, orders).as_str());
    let mut got = Reply::new(&got);
    let kinds = [
        "digit", "masked", "lookup-a", "lookup-b", "sign", "take-a", "take-b", "fill",
    ];
    let out = got.list(|g| (kinds[g.int() as usize], g.int() as usize, g.int() as usize));
    got.end();
    out
}

/// The code's openings in the model's order: the openings of a round of comparisons one
/// comparison after another, and the comparisons by level. A post names its comparison by its
/// count; the levels are the model's, in that count's order.
fn code_opens(posts: &[Post], levels: &[usize]) -> Vec<Entry> {
    let of = |label: &str, i: usize| {
        posts
            .iter()
            .filter(|p| p.label == label && p.index == i)
            .count()
    };
    let mut out = vec![];
    let mut digit = 0;
    let mut at = 0;
    while at < posts.len() {
        let round = posts[at].round;
        let here: Vec<&Post> = posts[at..]
            .iter()
            .take_while(|p| p.round == round)
            .collect();
        at += here.len();
        match here[0].label {
            "digit" | "quantity" => {
                digit = if here[0].label == "quantity" {
                    0
                } else {
                    digit + 1
                };
                assert!(here.iter().all(|p| p.label == here[0].label));
                out.extend(here.iter().map(|p| ("digit", p.index, digit)))
            }
            "masked" => {
                for p in here {
                    assert_eq!(p.label, "masked");
                    let level = levels[p.index];
                    out.push(("masked", level, 0));
                    for (i, label) in ["high", "low"].into_iter().enumerate() {
                        match of(label, p.index) {
                            0 => (),
                            2 => out.extend([("lookup-a", level, i), ("lookup-b", level, i)]),
                            n => panic!("{n} posts of one lookup"),
                        }
                    }
                    let sign = posts
                        .iter()
                        .find(|q| q.label == "sign" && q.index == p.index)
                        .unwrap();
                    out.push(("sign", level, sign.value.unwrap() as usize))
                }
            }
            "high" | "low" => assert!(here.iter().all(|p| p.label == "high" || p.label == "low")),
            "sign" => assert!(here.iter().all(|p| p.label == "sign")),
            "take" => {
                assert!(here.iter().all(|p| p.label == "take"));
                for (i, label) in ["take-a", "take-b"].into_iter().enumerate() {
                    out.extend(here.iter().skip(i).step_by(2).map(|p| (label, p.index, 0)))
                }
            }
            "fill" => {
                assert!(here.iter().all(|p| p.label == "fill"));
                out.extend(here.iter().map(|p| ("fill", p.index, 0)))
            }
            other => panic!("an opening the model does not have: {other}"),
        }
    }
    out
}

/// Every opening of a clamp-mode clearing is one of the model's and the other way round, for
/// two-, four- and sixteen-way steps and digits of one, two and four bits, units and blocks:
/// the digit openings, the masked excess at each level tested, the two openings of each table
/// lookup that needs a product (which depends on the masked value), the signs, the fills'
/// products and the padded fills. `clearing_view` is about this list (`simout_opens`).
#[test]
fn openings_are_the_models() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xf7e1_0003);
    let (mut books, mut skipped) = (0, 0);
    for (p, bits) in [(P, 0), (524287, 3)] {
        for (fan, digit) in [
            (1, 4),
            (1, 2),
            (1, 1),
            (2, 4),
            (2, 2),
            (2, 1),
            (4, 4),
            (1, 3),
            (2, 3),
        ] {
            let cfg = config(p, bits, Mode::Value, fan, digit);
            for case in 0..3 {
                let orders = random_book(&mut rng, bits);
                let code = run(cfg, &orders, 3000 + case);
                let masked: Vec<u32> = code
                    .posts
                    .iter()
                    .filter(|p| p.label == "masked")
                    .map(|p| p.value.unwrap())
                    .collect();
                let model = model_opens(&mut r, p, cfg, &orders, &masked);
                let levels: Vec<usize> = model
                    .iter()
                    .filter(|e| e.0 == "masked")
                    .map(|e| e.1)
                    .collect();
                assert_eq!(levels.len(), masked.len(), "fan {fan} digit {digit}");
                assert_eq!(
                    code_opens(&code.posts, &levels),
                    model,
                    "fan {fan} digit {digit} {orders:?}"
                );
                let lookups = model.iter().filter(|e| e.0 == "lookup-a").count();
                skipped += 2 * masked.len() - lookups;
                books += 1;
                // Control: another fan, where it changes the search, is another list.
                if fan < digit {
                    let other = Config {
                        fan: fan + 1,
                        ..cfg
                    };
                    let shape = |es: &[Entry]| {
                        es.iter()
                            .filter(|e| e.0 == "sign")
                            .map(|e| e.1)
                            .collect::<Vec<_>>()
                    };
                    assert_ne!(
                        shape(&model_opens(&mut r, p, other, &orders, &masked)),
                        shape(&model)
                    )
                }
            }
        }
    }
    println!(
        "{books} books at {LEVELS} levels: the openings are the model's; {skipped} lookups needed no product"
    );
    // The input that pinned the old difference: six signs at four-way steps, and one opening
    // per order before the second of two digits.
    let orders = vec![
        Order::new(9, false, 1),
        Order::new(6, true, 1),
        Order::new(12, false, 1),
        Order::new(3, true, 1),
    ];
    let count = |es: &[Entry], kind: &str| es.iter().filter(|e| e.0 == kind).count();
    let wide = model_opens(&mut r, P, config(P, 0, Mode::Value, 2, 4), &orders, &[0; 6]);
    assert_eq!((count(&wide, "sign"), count(&wide, "digit")), (6, 0));
    let digits = model_opens(&mut r, P, config(P, 0, Mode::Value, 1, 2), &orders, &[0; 4]);
    assert_eq!((count(&digits, "sign"), count(&digits, "digit")), (4, 4));
}
