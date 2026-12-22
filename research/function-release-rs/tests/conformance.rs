//! Conformance with the Isabelle model: what a batch publishes and what its owners read
//! against `price`, `fills` and `bisect` of Function_Release.thy. The port is a protocol
//! among validators, so the code side is a whole run (`Config::simulate`): the price it
//! decides, the fill each owner reads from its padded post, and the signs it opens.
//! Without a built runner the tests say so and pass.
use function_release::{Config, Field, Mode, Order};
use pqtr_conformance::{Reply, Req, Rng, Runner};
use pqtr_sched::{Kind, Slot, Tag};

const NEEDS: &[&str] = &["frel_clear", "frel_bisect", "frel_fills", "frel_excess"];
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
    labels: Vec<&'static str>,
    /// Openings labelled "digit" or "quantity".
    digit_openings: usize,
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
    let mut labels: Vec<&'static str> = out.posts.iter().map(|p| p.label).collect();
    labels.dedup();
    let digit_openings = out
        .posts
        .iter()
        .filter(|p| p.label == "digit" || p.label == "quantity")
        .count();
    Run {
        price: out.price,
        fills,
        signs,
        labels,
        digit_openings,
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

/// DIFFERS. The theory's search is `bisect`: one sign a step, over one digit, and its view
/// (`sview`) holds the order shares, the posts of each masked excess and the signs. The port
/// (1) with `fan` above 1 opens 2^fan - 1 signs a step, which is not a run of `bisect`;
/// (2) with digits narrower than the price opens one masked value per order before each
/// further digit (label "digit"; "quantity" before the first for blocks), openings that are
/// not in the theory's view.
/// The price and the fills still agree (the test above). This test states the two
/// differences as they are and fails when either side moves. The comparison's own openings
/// ("high", "low") and the fill phase ("take", "fill") are outside the theory by its own text.
#[test]
fn differs_search_shape_and_digit_openings() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let orders = vec![
        Order::new(9, false, 1),
        Order::new(6, true, 1),
        Order::new(12, false, 1),
        Order::new(3, true, 1),
    ];
    let (steps, price) = model_bisect(&mut r, &orders);
    assert_eq!(steps.len(), 4);
    let kinds = |run: &Run| {
        run.labels
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    };
    // One digit, two-way steps: the model's run, and no opening per order before a digit.
    let plain = run(config(P, 0, Mode::Value, 1, 4), &orders, 7);
    assert_eq!(plain.signs.len(), 4);
    assert_eq!(
        kinds(&plain),
        ["masked", "high", "low", "sign", "take", "fill"].into()
    );
    // (1) Four-way steps: three signs a step, six in all.
    let wide = run(config(P, 0, Mode::Value, 2, 4), &orders, 7);
    assert_eq!(wide.price, price);
    assert_eq!(wide.signs.len(), 6);
    // (2) Two digits: the same signs, and an opening per order before the second digit.
    let digits = run(config(P, 0, Mode::Value, 1, 2), &orders, 7);
    assert_eq!(digits.price, price);
    assert_eq!(digits.signs, plain.signs);
    assert!(kinds(&digits).contains("digit"), "{:?}", digits.labels);
    assert_eq!(digits.digit_openings, orders.len());
    assert_eq!(plain.digit_openings, 0);
}
