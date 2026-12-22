use function_release::{Config, Field, Mode, Order};
use pqtr_sched::{Kind, Slot, Tag};
use std::time::Instant;

/// ML-DSA-65 signature bytes.
const SIG: usize = 3309;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let orders_n: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let f: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(33);
    let only: Option<usize> = args.get(3).and_then(|s| s.parse().ok());
    let tag = Tag::new(
        Kind::Clock,
        Slot {
            chain_id: 1,
            epoch: 1,
            round: 1,
            outcome: 0,
        },
    );
    let tickets = (orders_n.max(2) - 1).ilog2() as u8 + 1;
    for (c, (bits, mode, p, d, fan)) in [
        (0, Mode::Value, 8191, 3, 1),
        (0, Mode::Value, 8191, 3, 4),
        (0, Mode::Bit, 8191, 3, 1),
        (0, Mode::Bit, 8191, 3, 4),
        (8, Mode::Value, 524287, 2, 1),
        (8, Mode::Value, 524287, 2, 4),
    ]
    .into_iter()
    .enumerate()
    {
        if only.is_some_and(|o| o != c) {
            continue;
        }
        let cfg = Config {
            tag,
            field: Field::new(p, d),
            f,
            levels: 256,
            bits,
            mode,
            tickets,
            fan,
            delta: 1,
        };
        let orders: Vec<_> = (0..orders_n)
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
        assert!(out.rejected.is_empty() && out.faulty.is_empty());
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
                o.read(cfg.field, mode, out.price, out.padded[i].unwrap(), sim.pads[i]),
                take + o.w[out.price + 1..].iter().sum::<u32>()
            );
        }
        assert_eq!(supply, 0);
        let width = p.ilog2() as usize + 1;
        let t = sim.traffic;
        let on = sim.online;
        let kb = |x: usize| x as f64 / 1000.0;
        let values = (on.elements * width).div_ceil(8);
        let roots = on.roots * (44 + SIG);
        let offline_values = ((t.private + t.broadcasts) * width).div_ceil(8);
        let offline_roots = t.rounds * (44 + SIG);
        println!(
            "{mode:?} b={bits} fan={fan} n={} B={} p*={} rounds={} cmp={} mul={}",
            3 * f + 1,
            orders_n,
            out.price,
            out.rounds(),
            out.comparisons,
            out.products
        );
        println!(
            "  online per validator: values {:.3} kB, roots+sigs {:.3} kB ({} roots), paths if every post carried one {:.3} kB",
            kb(values),
            kb(roots),
            on.roots,
            kb(on.path_bytes)
        );
        println!(
            "  offline per validator: values {:.3} kB, roots+sigs {:.3} kB ({} rounds), deal paths {:.3} kB; {offline_traffic:?}",
            kb(offline_values),
            kb(offline_roots),
            t.rounds,
            kb(t.path_bytes),
            offline_traffic = t
        );
        println!(
            "  chain: {:.3} MB sealed orders, {:.3} MB cells, {:.3} kB per order, per validator {:.3} kB per order; {} reservation acknowledgments ({:.3} MB)",
            on.order_bytes as f64 / 1e6,
            on.cell_bytes as f64 / 1e6,
            kb(on.cell_bytes / orders_n),
            kb(on.order_bytes / orders_n / (3 * f + 1)),
            on.acknowledgments,
            (on.acknowledgments * SIG) as f64 / 1e6
        );
        println!(
            "  signatures: {} round roots online (all validators), offline {} per validator; time offline {:?}, rest {:?}",
            on.signatures,
            t.rounds,
            sim.offline,
            elapsed - sim.offline
        );
    }
}
