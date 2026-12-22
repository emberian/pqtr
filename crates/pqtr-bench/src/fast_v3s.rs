//! The V3S prover and the per-party check of pqtr-c1 rebuilt on the
//! `pqtr-arith` kernels: the same random draws in the same order, the same
//! proof, the same openings. `tests/equivalence.rs` compares them with
//! `pqtr_c1::v3s`; the benchmarks time both.
//!
//! This is the shape round two gives `pqtr_c1::v3s` itself. It lives here so
//! that nothing in pqtr-c1 changes while that crate is being edited.
use pqtr_arith::ternary::{self, Accumulator};
use pqtr_arith::zq62::{Fft62, Zq62};
use pqtr_c1::gauss::ShakeRng;
use pqtr_c1::shamir::ShamirCtx;
use pqtr_c1::v3s::{Challenge, ChallengeInput, SessionId, V3sError, V3sOpening, V3sProof, V3sSpec};
use pqtr_core::{Hash, keccak, merkle::Tree};

/// The transform that evaluates a sharing polynomial at every party's point.
pub fn share_domain(shamir: &ShamirCtx) -> Fft62 {
    let n_fft = (shamir.n + 1).next_power_of_two().max(4);
    Fft62::new(shamir.m.q, n_fft, shamir.alphas[0])
}

fn leaf_hash(
    session: &SessionId,
    block: u8,
    dealer: usize,
    party: usize,
    salt: &[u8; 32],
    x: &[u64],
    y: &[u64],
) -> Hash {
    let mut payload = Vec::with_capacity(8 * (x.len() + y.len()));
    for &v in x.iter().chain(y) {
        payload.extend_from_slice(&v.to_le_bytes());
    }
    keccak(&[
        b"c1v2/v3s-leaf",
        &session.bytes(),
        &[block],
        &(dealer as u32).to_le_bytes(),
        &(party as u32).to_le_bytes(),
        salt,
        &(x.len() as u32).to_le_bytes(),
        &payload,
    ])
}

/// Coordinates evaluated together before their values are spread over the parties' rows.
const BATCH: usize = 32;

/// Share every coordinate at `degree`. Returns `shares[party][coord]` and the
/// coefficients, coordinate by coordinate: `coeffs[coord * (degree + 1) + k]`.
fn share(
    domain: &Fft62,
    n: usize,
    secrets: &[u64],
    degree: usize,
    q_bits: u32,
    rng: &mut ShakeRng,
) -> (Vec<Vec<u64>>, Vec<u64>) {
    let (q, width, size) = (domain.zq.q, degree + 1, domain.n);
    let mut shares = vec![vec![0u64; secrets.len()]; n];
    let mut coeffs = vec![0u64; secrets.len() * width];
    let mut values = vec![0u64; BATCH * size];
    for (batch, (secs, coef_rows)) in secrets
        .chunks(BATCH)
        .zip(coeffs.chunks_mut(BATCH * width))
        .enumerate()
    {
        for ((&sec, row), buf) in secs
            .iter()
            .zip(coef_rows.chunks_exact_mut(width))
            .zip(values.chunks_exact_mut(size))
        {
            row[0] = sec;
            for slot in &mut row[1..] {
                *slot = rng.next_mod_q(q, q_bits);
            }
            buf[..width].copy_from_slice(row);
            buf[width..].fill(0);
            domain.evaluate(buf);
        }
        let first = batch * BATCH;
        for (p, row) in shares.iter_mut().enumerate() {
            for (k, slot) in row[first..first + secs.len()].iter_mut().enumerate() {
                *slot = values[k * size + p + 1];
            }
        }
    }
    (shares, coeffs)
}

/// `pqtr_c1::v3s::deal_with_blinding`, output for output.
#[allow(clippy::too_many_arguments)]
pub fn deal_with_blinding(
    spec: &V3sSpec,
    shamir: &ShamirCtx,
    domain: &Fft62,
    session: &SessionId,
    block: u8,
    dealer: usize,
    secret: &[u64],
    y: &[u64],
    rng: &mut ShakeRng,
) -> (V3sProof, Vec<V3sOpening>) {
    assert_eq!(secret.len(), spec.dim);
    assert_eq!(y.len(), spec.rows);
    let (n, q_bits) = (shamir.n, shamir.m.q_bits);
    let zq = Zq62::new(shamir.m.q);
    let width = spec.degree + 1;
    let (x_shares, x_coeffs) = share(domain, n, secret, spec.degree, q_bits, rng);
    let (y_shares, y_coeffs) = share(domain, n, y, spec.degree, q_bits, rng);
    let salts: Vec<[u8; 32]> = (0..n).map(|_| rng.next_bytes32()).collect();
    let leaves: Vec<Hash> = (0..n)
        .map(|p| {
            leaf_hash(
                session,
                block,
                dealer,
                p,
                &salts[p],
                &x_shares[p],
                &y_shares[p],
            )
        })
        .collect();
    let tree = Tree::new(leaves).expect("non-empty validator set");
    let root = tree.root();
    let challenge = Challenge::derive(&ChallengeInput {
        session,
        block,
        dealer,
        root: &root,
        rows: spec.rows,
        dim: spec.dim,
    });
    // Column-major copy of the matrix: one column is the signs one coordinate contributes.
    let mut columns = vec![0i8; spec.rows * spec.dim];
    for j in 0..spec.rows {
        for (c, &s) in challenge.row(j).iter().enumerate() {
            columns[c * spec.rows + j] = s;
        }
    }
    let mut acc = Accumulator::new(zq, spec.rows, width);
    for (signs, vals) in columns
        .chunks_exact(spec.rows)
        .zip(x_coeffs.chunks_exact(width))
    {
        acc.feed(signs.iter().copied(), vals);
    }
    // v_coeffs[k * rows + j] = (R x_k)[j] + y_k[j].
    let mut v_coeffs = vec![0u64; spec.rows * width];
    for j in 0..spec.rows {
        let (rx, yc) = (acc.row(j), &y_coeffs[j * width..(j + 1) * width]);
        for k in 0..width {
            v_coeffs[k * spec.rows + j] = zq.add(rx[k], yc[k]);
        }
    }
    let openings = x_shares
        .into_iter()
        .zip(y_shares)
        .enumerate()
        .map(|(p, (x_share, y_share))| V3sOpening {
            x_share,
            y_share,
            salt: salts[p],
            path: tree.path(p as u32).expect("leaf exists"),
        })
        .collect();
    (V3sProof { root, v_coeffs }, openings)
}

/// `pqtr_c1::v3s::verify_share`, verdict for verdict.
#[allow(clippy::too_many_arguments)]
pub fn verify_share(
    spec: &V3sSpec,
    shamir: &ShamirCtx,
    session: &SessionId,
    block: u8,
    dealer: usize,
    party: usize,
    proof: &V3sProof,
    opening: &V3sOpening,
) -> Result<(), V3sError> {
    let q = shamir.m.q;
    let zq = Zq62::new(q);
    if proof.v_coeffs.len() != spec.rows * (spec.degree + 1) {
        return Err(V3sError::Malformed);
    }
    if opening.x_share.len() != spec.dim
        || opening.y_share.len() != spec.rows
        || opening
            .x_share
            .iter()
            .chain(&opening.y_share)
            .any(|&c| c >= q)
    {
        return Err(V3sError::Malformed);
    }
    let leaf = leaf_hash(
        session,
        block,
        dealer,
        party,
        &opening.salt,
        &opening.x_share,
        &opening.y_share,
    );
    if opening.path.index != party as u32
        || !opening.path.verify(&proof.root, shamir.n as u32, leaf)
    {
        return Err(V3sError::InvalidMerkleOpening);
    }
    let challenge = Challenge::derive(&ChallengeInput {
        session,
        block,
        dealer,
        root: &proof.root,
        rows: spec.rows,
        dim: spec.dim,
    });
    let limbs = ternary::Limbs::new(&opening.x_share);
    // The powers of a party's point are the same for every dealing it checks; a validator
    // keeps them. Built here so that this function stands alone.
    let powers = zq.powers(shamir.alphas[party], spec.degree + 1);
    let mut acc = vec![0u64; spec.rows];
    for (coeff, &power) in proof.v_coeffs.chunks_exact(spec.rows).zip(&powers) {
        zq.mul_add_lazy(&mut acc, power, coeff);
    }
    zq.finish_lazy(&mut acc);
    let mut ok = true;
    for j in 0..spec.rows {
        let rx = ternary::row_dot(zq, challenge.row(j), &limbs);
        ok &= zq.add(rx, opening.y_share[j]) == acc[j];
    }
    if ok {
        Ok(())
    } else {
        Err(V3sError::ProjectionMismatch)
    }
}
