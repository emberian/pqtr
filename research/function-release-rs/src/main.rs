use function_release::{Config, Field, Mode, Order};
use pqtr_sched::{Kind, Slot, Tag};
use std::time::Instant;

fn main() {
    let tag = Tag::new(
        Kind::Aggregate,
        Slot {
            chain_id: 1,
            epoch: 1,
            round: 1,
            outcome: 0,
        },
    );
    for (bits, mode, p, d) in [
        (0, Mode::Value, 8191, 3),
        (0, Mode::Bit, 8191, 3),
        (8, Mode::Value, 524287, 2),
    ] {
        let cfg = Config {
            tag,
            field: Field::new(p, d),
            f: 33,
            levels: 256,
            bits,
            mode,
        };
        let orders: Vec<_> = (0..1000)
            .map(|i| {
                Order::new(
                    256,
                    bits,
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
        assert!(out.rejected.is_empty());
        let mut supply: u32 = orders.iter().map(|o| o.supply).sum();
        let demand = |j: usize| {
            orders
                .iter()
                .map(|o| o.w[j + 1..].iter().sum::<u32>())
                .sum::<u32>()
        };
        assert_eq!(out.price, (0..256).find(|&j| demand(j) <= supply).unwrap());
        supply -= demand(out.price);
        for (i, o) in orders.iter().enumerate() {
            let take = supply.min(o.w[out.price]);
            supply -= take;
            assert_eq!(
                o.read(
                    cfg.field,
                    mode,
                    out.price,
                    out.padded[i].unwrap(),
                    sim.pads[i]
                ),
                take + o.w[out.price + 1..].iter().sum::<u32>()
            );
        }
        assert_eq!(supply, 0);
        let width = p.ilog2() as usize + 1;
        let t = sim.traffic;
        println!(
            "{mode:?} b={bits} p*={} posts={} bytes={} rounds={} cmp={} table={} mul={} offline={t:?} bytes={} offline_time={:?} remaining={:?}",
            out.price,
            out.posts.len(),
            (out.posts.len() * width).div_ceil(8),
            out.rounds(),
            out.comparisons,
            out.entries,
            out.products,
            ((t.private + t.broadcasts) * width).div_ceil(8),
            sim.offline,
            elapsed - sim.offline
        );
    }
}
