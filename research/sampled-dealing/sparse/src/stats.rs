//! Exact tails for the dealer sample. `t_D` is the smallest bound on corrupt dealers that fails
//! with probability at most `2^-sec`.

fn ln_choose(n: u64, k: u64) -> f64 {
    ln_gamma(n as f64 + 1.0) - ln_gamma(k as f64 + 1.0) - ln_gamma((n - k) as f64 + 1.0)
}

/// Lanczos approximation (g = 7, 9 terms); relative error below 1e-13 for x >= 1.
fn ln_gamma(x: f64) -> f64 {
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let x = x - 1.0;
    let mut a = C[0];
    for (i, c) in C.iter().enumerate().skip(1) {
        a += c / (x + i as f64);
    }
    let t = x + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

fn log2_sum(terms: impl Iterator<Item = f64>) -> f64 {
    let v: Vec<f64> = terms.collect();
    let m = v.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    if m == f64::NEG_INFINITY {
        return m;
    }
    (m + v.iter().map(|t| (t - m).exp()).sum::<f64>().ln()) / std::f64::consts::LN_2
}

/// `log2 P[Bin(n, p) >= k]`.
pub fn log2_binomial_upper(n: u64, p: f64, k: u64) -> f64 {
    if k == 0 {
        return 0.0;
    }
    log2_sum((k..=n).map(|i| ln_choose(n, i) + i as f64 * p.ln() + (n - i) as f64 * (-p).ln_1p()))
}

/// `log2 P[X >= k]` for `X` the number of marked items among `draws` taken without replacement
/// from `total` of which `marked` are marked.
pub fn log2_hypergeometric_upper(total: u64, marked: u64, draws: u64, k: u64) -> f64 {
    if k == 0 {
        return 0.0;
    }
    let hi = marked.min(draws);
    let lo = k.max(draws.saturating_sub(total - marked));
    log2_sum((lo..=hi).map(|i| {
        ln_choose(marked, i) + ln_choose(total - marked, draws - i) - ln_choose(total, draws)
    }))
}

/// Private lottery: each of `corrupt` validators wins independently with probability `p`.
pub fn t_d_private(corrupt: u64, p: f64, sec: f64) -> usize {
    (0..=corrupt)
        .find(|&t| log2_binomial_upper(corrupt, p, t + 1) <= -sec)
        .unwrap() as usize
}

/// Public sortition of exactly `seats` of `n` validators, `corrupt` of them corrupt.
pub fn t_d_public(n: u64, corrupt: u64, seats: u64, sec: f64) -> usize {
    (0..=seats)
        .find(|&t| log2_hypergeometric_upper(n, corrupt, seats, t + 1) <= -sec)
        .unwrap() as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tails_match_known_values() {
        // P[Bin(10, 1/2) >= 8] = 56 / 1024.
        assert!((log2_binomial_upper(10, 0.5, 8) - (56.0f64 / 1024.0).log2()).abs() < 1e-9);
        // Hypergeometric(10, 4, 5): P[X >= 3] = (C(4,3)C(6,2) + C(4,4)C(6,1)) / C(10,5) = 66/252.
        assert!((log2_hypergeometric_upper(10, 4, 5, 3) - (66.0f64 / 252.0).log2()).abs() < 1e-9);
        // The negatives-revisited figure: 400 dealers at one third corrupt, 2^-40, binomial model.
        assert_eq!(
            (0..=400).find(|&t| log2_binomial_upper(400, 1.0 / 3.0, t + 1) <= -40.0),
            Some(202)
        );
    }
}
