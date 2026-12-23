use function_release::{Config, Coupling, Field, Mode, Order, Simulation, Wiping};
use pqtr_sched::{Kind, Slot, Tag};
use std::alloc::System;
use std::time::Instant;

#[global_allocator]
static HEAP: Wiping<System> = Wiping(System);

/// A signed statement standing alone (76 bytes and an ML-DSA-65 signature),
/// and what the round costs when its root rides in a vote.
const SIGNED: usize = 76 + 3309;
const ROOT: usize = 32;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let orders_n: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let f: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(33);
    let only: Option<usize> = args.get(3).and_then(|s| s.parse().ok());
    let tag = Tag::new(
        Kind::Sealed,
        Slot {
            chain_id: 1,
            epoch: 1,
            round: 1,
            outcome: 0,
        },
    );
    let tickets = (orders_n.max(2) - 1).ilog2() as u8 + 1;
    for (c, (bits, mode, p, fan, digit)) in [
        (0, Mode::Value, 8191, 1, 8),
        (0, Mode::Value, 8191, 1, 4),
        (0, Mode::Value, 8191, 1, 2),
        (0, Mode::Value, 8191, 4, 4),
        (0, Mode::Bit, 8191, 1, 4),
        (0, Mode::Bit, 8191, 4, 4),
        (8, Mode::Value, 524287, 1, 4),
        (8, Mode::Value, 524287, 1, 2),
        (8, Mode::Value, 524287, 4, 4),
        (0, Mode::Value, 8191, 2, 2),
        (0, Mode::Bit, 8191, 2, 2),
        (8, Mode::Value, 524287, 2, 2),
    ]
    .into_iter()
    .enumerate()
    {
        if only.is_some_and(|o| o != c) {
            continue;
        }
        let cfg = Config {
            tag,
            field: Field::new(p),
            f,
            levels: 256,
            bits,
            mode,
            tickets,
            fan,
            digit,
            coupling: None,
        };
        let orders: Vec<_> = (0..orders_n)
            .map(|i| {
                Order::new(
                    (137 * i + 73) % 256,
                    i % 5 < 2,
                    if bits == 0 {
                        1
                    } else {
                        ((31 * i + 19) % 256) as u32
                    },
                )
            })
            .collect();
        let start = Instant::now();
        let sim = cfg.simulate(&orders, 20261221).unwrap();
        let elapsed = start.elapsed();
        let out = &sim.public;
        assert!(out.rejected.is_empty() && out.faulty.is_empty());
        let mut supply: u32 = orders.iter().filter(|o| o.sell).map(|o| o.quantity).sum();
        let above = |j: usize| {
            orders
                .iter()
                .filter(|o| o.limit > j)
                .map(|o| o.quantity)
                .sum::<u32>()
        };
        assert_eq!(out.price, (0..256).find(|&j| above(j) <= supply).unwrap());
        supply -= above(out.price);
        let mut want = vec![0u32; orders.len()];
        for (i, o) in orders.iter().enumerate() {
            if o.limit > out.price {
                want[i] = o.quantity;
            }
        }
        for (i, o) in orders.iter().enumerate() {
            if o.limit == out.price && !o.sell {
                let take = supply.min(o.quantity);
                supply -= take;
                want[i] += take;
            }
        }
        for (i, o) in orders.iter().enumerate().rev() {
            if o.limit == out.price && o.sell {
                let keep = supply.min(o.quantity);
                supply -= keep;
                want[i] += keep;
            }
        }
        for (i, fill) in want.into_iter().enumerate() {
            assert_eq!(
                Order::read(cfg.field, out.padded[i].unwrap(), sim.pads[i]),
                fill
            );
        }
        assert_eq!(supply, 0);
        let headline = format!(
            "{mode:?} b={bits} fan={fan} digit={digit} n={} B={} p*={} rounds={} cmp={} mul={}",
            3 * f + 1,
            orders_n,
            out.price,
            out.rounds(),
            out.comparisons,
            out.products
        );
        report(&cfg, p, orders_n, &sim, elapsed, &headline);
    }
    coupled(tag, orders_n, f, tickets, only);
}

/// Several books tied by one conversion: K goods, T levels, a set worth
/// `set`; one digit for all levels. Checked against the equilibrium
/// conditions and the tie rule in every book.
fn coupled(tag: Tag, orders_n: usize, f: usize, tickets: u8, only: Option<usize>) {
    for (c, (goods, levels, set, fan)) in [
        (3, 64, 50, 1),
        (3, 64, 50, 2),
        (8, 256, 200, 1),
        (8, 256, 200, 2),
    ]
    .into_iter()
    .enumerate()
    {
        if only.is_some_and(|o| o != 12 + c) {
            continue;
        }
        let cfg = Config {
            tag,
            field: Field::new(8191),
            f,
            levels,
            bits: 0,
            mode: Mode::Value,
            tickets,
            fan,
            digit: levels.ilog2(),
            coupling: Some(Coupling { goods, set }),
        };
        let orders: Vec<_> = (0..orders_n)
            .map(|i| Order::new((137 * i + 73) % levels, i % 5 < 2, 1).in_good(i % goods))
            .collect();
        let start = Instant::now();
        let sim = cfg.simulate(&orders, 20261221).unwrap();
        let elapsed = start.elapsed();
        let out = &sim.public;
        assert!(out.rejected.is_empty() && out.faulty.is_empty());
        let y = out.minted.unwrap();
        assert_eq!(out.prices.iter().sum::<usize>(), set as usize);
        let mut sold = vec![0i64; goods];
        for (i, o) in orders.iter().enumerate() {
            sold[o.good()] += Order::read(cfg.field, out.padded[i].unwrap(), sim.pads[i]) as i64;
        }
        for g in 0..goods {
            let book = || orders.iter().filter(move |o| o.good() == g);
            let s = book().filter(|o| o.sell).count() as i64 + y;
            let p = out.prices[g];
            let above = book().filter(|o| o.limit > p).count() as i64;
            let at_least = book().filter(|o| o.limit >= p).count() as i64;
            assert!(above <= s && (p == 0 || s <= at_least), "book {g} clears");
            assert_eq!(sold[g], s.min(at_least), "book {g} sells what it can");
        }
        let headline = format!(
            "Coupled goods={goods} levels={levels} set={set} fan={fan} n={} B={} prices={:?} sets={y} rounds={} cmp={} mul={}",
            3 * f + 1,
            orders_n,
            out.prices,
            out.rounds(),
            out.comparisons,
            out.products
        );
        report(&cfg, 8191, orders_n, &sim, elapsed, &headline);
    }
}

fn report(
    cfg: &Config,
    p: u32,
    orders_n: usize,
    sim: &Simulation,
    elapsed: std::time::Duration,
    headline: &str,
) {
    let f = cfg.f;
    let width = p.ilog2() as usize + 1;
    let t = sim.traffic;
    let on = sim.online;
    let kb = |x: usize| x as f64 / 1000.0;
    let values = (on.elements * width).div_ceil(8);
    // The rounds of openings and the round of the answers.
    let rounds = on.roots + 1;
    let offline_values = ((t.private + t.broadcasts) * width).div_ceil(8);
    let values_all = kb(values + offline_values + t.path_bytes);
    let all_rounds = rounds + t.rounds;
    println!("{headline}");
    println!(
        "  online per validator: values {:.3} kB, {} rounds and the answers', signed {:.3} kB, in votes {:.3} kB; openings if every post carried one {:.3} kB",
        kb(values),
        on.roots,
        kb(rounds * SIGNED),
        kb(rounds * ROOT),
        kb(on.path_bytes)
    );
    println!(
        "  offline per validator: values {:.3} kB (products' check {:.3}), {} rounds, signed {:.3} kB, in votes {:.3} kB, deal paths {:.3} kB; {offline_traffic:?}",
        kb(offline_values),
        kb((t.check_broadcasts * width).div_ceil(8)),
        t.rounds,
        kb(t.rounds * SIGNED),
        kb(t.rounds * ROOT),
        kb(t.path_bytes),
        offline_traffic = t
    );
    println!(
        "  total per validator: signed {:.1} kB, in votes {:.1} kB",
        values_all + kb(all_rounds * SIGNED),
        values_all + kb(all_rounds * ROOT)
    );
    println!(
        "  chain, bytes per order: order {}, cell {}, request {}, receipt {} ({} in all for one block of requests)",
        on.order_bytes / orders_n,
        on.cell_bytes / orders_n,
        on.request_bytes / orders_n,
        on.receipt_bytes / orders_n,
        on.receipt_bytes
    );
    println!(
        "  owner's channel, bytes per order: sends {}, gets {}; per validator per batch: gets {:.3} kB, sends {:.3} kB",
        on.owner_sends,
        on.owner_gets,
        kb(on.owner_sends / (3 * f + 1) * orders_n),
        kb(on.owner_gets / (3 * f + 1) * orders_n)
    );
    println!("  acknowledgments: {}", on.acknowledgments);
    println!(
        "  signatures: {} statements online (all validators), offline {} per validator; time offline {:?}, rest {:?}",
        on.signatures,
        t.rounds,
        sim.offline,
        elapsed - sim.offline
    );
}
