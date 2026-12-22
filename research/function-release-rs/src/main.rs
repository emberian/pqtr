use function_release::{Config, Field, Mode, Order, Wiping};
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
        let out = sim.public;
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
        for (i, o) in orders.iter().enumerate() {
            let fill = if o.limit == out.price {
                let take = supply.min(o.quantity);
                supply -= take;
                take
            } else if o.limit > out.price {
                o.quantity
            } else {
                0
            };
            assert_eq!(
                o.read(
                    cfg.field,
                    mode,
                    out.price,
                    out.padded[i].unwrap(),
                    sim.pads[i]
                ),
                fill
            );
        }
        assert_eq!(supply, 0);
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
        println!(
            "{mode:?} b={bits} fan={fan} digit={digit} n={} B={} p*={} rounds={} cmp={} mul={}",
            3 * f + 1,
            orders_n,
            out.price,
            out.rounds(),
            out.comparisons,
            out.products
        );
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
}
