//! Shamir in evaluation form. A dealer picks the value at zero and
//! specifies 2f other points by independent, private SHAKE seeds. The
//! remaining receivers get explicit interpolations. Rotate the free
//! positions so every receiver has the same number of full packets.
use crate::{
    proof::{Params, Row},
    wire::{Kind, encode, fields, fresh},
};
use pqtr_core::Hash;
use pqtr_mpc::{
    ext::{EXT_DEG, Ext as K},
    field::F,
    sharing::{interpolate, parties},
};

pub fn free(p: Params, d: usize, v: usize) -> bool {
    let offset = (v + p.n - d) % p.n;
    (1..p.k()).contains(&offset)
}

fn nodes(p: Params, d: usize) -> Vec<F> {
    std::iter::once(F(0))
        .chain((1..p.k()).map(|i| F(((d + i) % p.n + 1) as u16)))
        .collect()
}

pub fn expand(p: Params, kind: Kind, seed: &Hash) -> Row {
    let (bits, aux) = match kind {
        Kind::Bits => (p.bits(), p.l + 1),
        Kind::Quotient => (0, p.m + 1),
        _ => unreachable!(),
    };
    let mut samples = K::sample_shake(
        b"bitslot/free",
        &[&[kind as u8], seed],
        aux + bits.div_ceil(EXT_DEG),
    );
    let bits = samples.drain(aux..).flat_map(|x| x.0).take(bits).collect();
    Row { bits, aux: samples }
}

pub fn explicit(row: &Row) -> Vec<u8> {
    let mut b = fields(&row.bits);
    b.extend(encode(&row.aux));
    b
}

fn combine(rows: &[Row], weights: &[F]) -> Row {
    let mut out = Row {
        bits: vec![F(0); rows[0].bits.len()],
        aux: vec![K::ZERO; rows[0].aux.len()],
    };
    for (row, &weight) in rows.iter().zip(weights) {
        for (v, &a) in out.bits.iter_mut().zip(&row.bits) {
            *v = *v + a * weight;
        }
        for (v, &a) in out.aux.iter_mut().zip(&row.aux) {
            *v = *v + a.scale(weight);
        }
    }
    out
}

pub fn share(p: Params, d: usize, kind: Kind, constant: Row) -> (Vec<Row>, Vec<Vec<u8>>) {
    let xs = nodes(p, d);
    let mut values = vec![constant];
    let mut packets = vec![vec![]; p.n];
    for &x in &xs[1..] {
        let seed = fresh();
        values.push(expand(p, kind, &seed));
        packets[x.0 as usize - 1] = seed.to_vec();
    }
    let ys: Vec<_> = parties(p.n)
        .into_iter()
        .filter(|x| !free(p, d, x.0 as usize - 1))
        .collect();
    for (x, w) in ys.iter().zip(interpolate(&xs, &ys).chunks_exact(p.k())) {
        packets[x.0 as usize - 1] = explicit(&combine(&values, w));
    }
    (values, packets)
}

/// Convert only the two short public polynomials from dealer-specific
/// samples to common monomial coefficients, via divided differences.
pub fn coefficients(p: Params, d: usize, ys: &mut [K]) {
    let xs = nodes(p, d);
    for gap in 1..ys.len() {
        for i in (gap..ys.len()).rev() {
            ys[i] = (ys[i] - ys[i - 1]).scale((xs[i] - xs[i - gap]).inv());
        }
    }
    for i in (0..ys.len() - 1).rev() {
        for j in i..ys.len() - 1 {
            ys[j] = ys[j] - ys[j + 1].scale(xs[i]);
        }
    }
}

#[test]
fn bitslot_seeded_rows() {
    use crate::{
        proof::{at, deal},
        wire::{block, read, size},
    };
    let p = Params::new(16);
    let mut board = crate::setup(p.n);
    let net = board.net.clone();
    let mut polys = vec![];
    let mut dealt = vec![];
    for d in 0..p.n {
        let (rows, bodies) = share(p, d, Kind::Bits, deal(p).remove(0));
        let mut poly: Vec<_> = rows.iter().map(|r| K::from_base(r.bits[0])).collect();
        coefficients(p, d, &mut poly);
        assert_eq!(poly[0], K::from_base(rows[0].bits[0]));
        polys.push(poly);
        dealt.push((d, bodies));
    }
    for (d, out) in block(&net, board.deal(Kind::Bits, dealt)) {
        for (v, b) in out.packets.iter().enumerate() {
            assert_eq!(b.body.len(), size(p, Kind::Bits, d, v));
            let row = read(p, Kind::Bits, d, v, &board, b).unwrap();
            assert_eq!(K::from_base(row.bits[0]), at(&polys[d], F(v as u16 + 1)));
        }
    }
    assert!(board.private.windows(2).all(|b| b[0] == b[1]));
}
