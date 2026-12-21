use crate::{
    Params,
    field::{Buffer, F, Q, zeros},
    sharing::{Code, dot, interpolate, parties, slots},
    traffic::Network,
};
use std::sync::LazyLock;

static ROOT_INV: LazyLock<[F; Q as usize]> = LazyLock::new(|| {
    let mut t = [F(0); Q as usize];
    for c in 1..=Q / 2 {
        t[(F(c) * F(c)).0 as usize] = F(c).inv();
    }
    t
});

// This lookup and the retry schedule depend only on public openings.
fn divisor(y: F) -> Option<F> {
    if y == F(0) {
        return None;
    }
    let d = ROOT_INV[y.0 as usize];
    assert_ne!(d, F(0), "invalid square opening");
    Some(d)
}
fn bit(sign: F) -> F {
    (sign + F(1)) * F(1665)
}

pub fn sample(p: Params, low: &Code, net: &mut Network) -> Buffer {
    sample_with(p, low, net, |batch| low.extract(p.f, batch, false))
}

fn sample_with(
    p: Params,
    low: &Code,
    net: &mut Network,
    mut draw: impl FnMut(usize) -> Buffer,
) -> Buffer {
    let Params { n, w, f, d } = p;
    let products = Code::new(n, w, 2 * d);
    let count = 4 * p.inputs() + 8 * p.z_blocks();
    let mut signs = zeros(n * count);
    let mut need = vec![Vec::<usize>::new(); w];
    let basis = interpolate(&slots(w), &parties(n));
    let mut first = true;
    loop {
        let wanted = if first {
            count
        } else {
            need.iter().map(Vec::len).max().unwrap()
        };
        if wanted == 0 {
            break;
        }
        let batch = wanted + 3;
        let dealers = batch + f * batch.div_ceil(low.capacity(f));
        net.stats.elements.random += net.deal(dealers, 1);
        net.stats.elements.zero_masks += net.deal(dealers, 1);
        net.finish_deal();
        let x = draw(batch);
        let mut masked = products.extract(f, batch, true);
        for (v, &r) in masked.iter_mut().zip(x.iter()) {
            *v = *v + r * r;
        }
        net.stats.elements.squares += net.openings(batch, w);
        for (idx, (row, sq)) in x.chunks_exact(n).zip(masked.chunks_exact(n)).enumerate() {
            let roots = products.reveal(sq);
            // In the main batch keep each nonzero slot in its own row.
            // Select replacement slots before multiplying by the public
            // interpolant so the resulting degree stays at D+w-1.
            if first && idx < count {
                let mut scale = vec![F(0); w];
                for j in 0..w {
                    if let Some(inv) = divisor(roots[j]) {
                        scale[j] = inv;
                    } else {
                        need[j].push(idx);
                        net.stats.retries += 1;
                    }
                }
                for i in 0..n {
                    signs[idx * n + i] = row[i] * dot(&basis[i * w..][..w], &scale);
                }
            } else {
                for j in 0..w {
                    if need[j].is_empty() {
                        continue;
                    }
                    if let Some(inv) = divisor(roots[j]) {
                        let target = need[j].pop().unwrap();
                        for i in 0..n {
                            let v = &mut signs[target * n + i];
                            *v = *v + row[i] * basis[i * w + j] * inv;
                        }
                    } else {
                        net.stats.retries += 1;
                    }
                }
            }
        }
        first = false;
    }
    for x in signs.iter_mut() {
        *x = bit(*x);
    }
    let mut combined = zeros(n * (p.inputs() + p.z_blocks()));
    let (noise, z) = combined.split_at_mut(p.inputs() * n);
    let (a, b) = signs.split_at(4 * noise.len());
    for (row, block) in noise.chunks_mut(n).zip(a.chunks(4 * n)) {
        for i in 0..n {
            row[i] = block[i] + block[n + i] - block[2 * n + i] - block[3 * n + i];
        }
    }
    for (row, block) in z.chunks_mut(n).zip(b.chunks(8 * n)) {
        for plane in block.chunks(n).rev() {
            for (v, &b) in row.iter_mut().zip(plane) {
                *v = *v + *v + b
            }
        }
    }
    combined
}

#[test]
fn exhaustive_bits() {
    assert_eq!(divisor(F(0)), None);
    let mut counts = [[0; 2]; Q as usize];
    for r in 1..Q {
        let y = F(r) * F(r);
        let b = bit(F(r) * divisor(y).unwrap());
        counts[y.0 as usize][b.0 as usize] += 1;
    }
    assert_eq!(counts.iter().filter(|&&c| c == [1, 1]).count(), 1664);
    assert!(counts.iter().all(|&c| c == [1, 1] || c == [0, 0]));
}

#[test]
fn exhausted_spares() {
    // One row has a zero in slot 1. All three initial spares also
    // fail in that slot. Only the first additional row supplies +1.
    let p = Params::new(16, 3).unwrap();
    let low = Code::new(p.n, p.w, p.d);
    let mut net = Network::new(p.n);
    let mut batches = 0;
    let result = sample_with(p, &low, &mut net, |len| {
        let mut slots = vec![F(Q - 1); len * p.w];
        if batches == 0 {
            slots[1] = F(0);
            for i in len - 3..len {
                slots[i * p.w + 1] = F(0);
            }
        } else {
            slots[1] = F(1);
        }
        batches += 1;
        low.share(&slots)
    });
    assert_eq!(batches, 2);
    assert_eq!(net.stats.retries, 4);
    assert_eq!(net.stats.rounds, 6);
    let high = Code::new(p.n, p.w, p.d + p.w - 1);
    assert_eq!(high.reveal(&result[..p.n]), [F(0), F(1), F(0)]);
    for row in result[p.n..].chunks_exact(p.n) {
        assert_eq!(high.reveal(row), [F(0); 3]);
    }
}
