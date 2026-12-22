//! Barycentric interpolation in the reference GF(2^16).
//! Log tables are variable-time. Each row contains one or eight independent
//! evaluations at the same point. The first 16 input words carry the key.
use std::sync::LazyLock;

const ORDER: usize = 65535;
struct Field {
    exp: Vec<u16>,
    log: Vec<usize>,
}
static FIELD: LazyLock<Field> = LazyLock::new(|| {
    let mut log = vec![0; ORDER + 1];
    let mut exp = Vec::with_capacity(ORDER * 2);
    let mut x = 1u16;
    for i in 0..ORDER {
        log[x as usize] = i;
        exp.push(x);
        x = (x << 1) ^ (0x100b * (x >> 15));
    }
    exp.extend_from_within(..);
    Field { exp, log }
});

/// Disjoint, internally distinct point sets. The caller validates member
/// indices and uses points 1..=n for shares and n+1..=n+t for values.
pub fn interpolate(xs: &[u16], values: &[u16], targets: &[u16], width: usize) -> Vec<u16> {
    let Field { exp, log } = &*FIELD;
    assert_eq!(values.len(), xs.len() * width);
    assert!(width == 1 || width == 8);
    // Log of the inverse denominator of each basis polynomial.
    let weights: Vec<_> = xs
        .iter()
        .map(|&x| {
            let sum: usize = xs
                .iter()
                .filter(|&&y| y != x)
                .map(|&y| log[(x ^ y) as usize])
                .sum();
            ORDER - sum % ORDER
        })
        .collect();
    let mut result = vec![0; targets.len() * width];
    for (&target, row) in targets.iter().zip(result.chunks_exact_mut(width)) {
        let mut product = 0;
        for ((&x, &weight), words) in xs.iter().zip(&weights).zip(values.chunks_exact(width)) {
            let dx = log[(x ^ target) as usize];
            product += dx;
            let factor = (ORDER + weight - dx) % ORDER;
            for (acc, &v) in row.iter_mut().zip(words) {
                if v != 0 {
                    *acc ^= exp[log[v as usize] + factor];
                }
            }
        }
        let scale = product % ORDER;
        for v in row {
            if *v != 0 {
                *v = exp[log[*v as usize] + scale];
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mul(x: u16, y: u16) -> u16 {
        if x == 0 || y == 0 {
            return 0;
        }
        FIELD.exp[FIELD.log[x as usize] + FIELD.log[y as usize]]
    }
    fn rank(mut rows: Vec<Vec<u16>>) -> usize {
        let mut r = 0;
        for c in 0..rows[0].len() {
            if let Some(i) = (r..rows.len()).find(|&i| rows[i][c] != 0) {
                rows.swap(i, r);
                for j in r + 1..rows.len() {
                    let (a, b) = (rows[r][c], rows[j][c]);
                    for k in c..rows[0].len() {
                        rows[j][k] = mul(a, rows[j][k]) ^ mul(b, rows[r][k]);
                    }
                }
                r += 1;
            }
        }
        r
    }
    #[test]
    fn privacy_rank() {
        for (width, t) in [(1, 21), (8, 7)] {
            let xs: Vec<_> = (33..33 + t as u16).collect();
            let shares = [2, 31, 14, 16, 21, 1, 3];
            let mut cols = vec![];
            for i in 16..t * width {
                let mut basis = vec![0; t * width];
                basis[i] = 1;
                cols.push(interpolate(&xs, &basis, &shares, width));
            }
            // Five shares have full rank on masks. Each extra share
            // reveals another width symbols of the key.
            for size in [4, 5, 6, 7] {
                let rows = (0..size * width)
                    .map(|i| cols.iter().map(|col| col[i]).collect())
                    .collect();
                assert_eq!(rank(rows), size.min(5) * width);
            }
        }
    }

    #[test]
    fn every_four_of_eight() {
        let xs = [9, 10, 11, 12];
        let input: Vec<_> = (0..32).map(|i| i * 1759).collect();
        let shares = interpolate(&xs, &input, &[1, 2, 3, 4, 5, 6, 7, 8], 8);
        for subset in (0u16..256).filter(|m| m.count_ones() == 4) {
            let pick: Vec<_> = (1..=8).filter(|i| subset & (1 << (i - 1)) != 0).collect();
            let vals: Vec<_> = pick
                .iter()
                .flat_map(|&i| &shares[i as usize * 8 - 8..i as usize * 8])
                .copied()
                .collect();
            assert_eq!(interpolate(&pick, &vals, &xs, 8), input);
        }
    }
}

#[cfg(test)]
#[test]
fn every_seventeen_of_nineteen() {
    let xs: Vec<u16> = (20..=36).collect();
    let input: Vec<u16> = (0..17).map(|i| i * 3607).collect();
    let targets: Vec<u16> = (1..=19).collect();
    let shares = interpolate(&xs, &input, &targets, 1);
    for i in 1..19 {
        for j in i + 1..=19 {
            let (pick, values): (Vec<_>, Vec<_>) = targets
                .iter()
                .copied()
                .zip(shares.iter().copied())
                .filter(|&(x, _)| x != i && x != j)
                .unzip();
            assert_eq!(interpolate(&pick, &values, &xs, 1), input);
        }
    }
}
