//! All-but-one vector commitments from a GGM tree, and the subfield VOLE
//! correlation they give (VOLE-in-the-head, eprint 2023/996 section 3, over
//! GF(3329) with the verifier's point drawn from N field elements).
//!
//! One repetition: a root seed expands to N leaf seeds; leaf i expands to a
//! vector v_i of m field elements and is committed by a hash. With points
//! e_i = i + 1 the prover holds u = sum v_i and V = -sum e_i v_i. A verifier
//! who is given every leaf but i* holds the point D = e_{i*} and
//! Q = sum_{i != i*} (D - e_i) v_i = V + D u. So each coordinate j is a line
//! V_j + X u_j known to the prover, and one point of it known to the verifier.
use crate::fq::{F, Q, red, sample};
use pqtr_core::{Hash, sha3_256};

pub type Seed = [u8; 16];

fn header(label: &[u8], salt: &[u8; 32], rep: u16, index: u32, seed: &Seed) -> Vec<u8> {
    let mut v = Vec::with_capacity(label.len() + 32 + 2 + 4 + 16);
    v.extend_from_slice(label);
    v.extend_from_slice(salt);
    v.extend_from_slice(&rep.to_le_bytes());
    v.extend_from_slice(&index.to_le_bytes());
    v.extend_from_slice(seed);
    v
}

fn children(salt: &[u8; 32], rep: u16, node: u32, seed: &Seed) -> (Seed, Seed) {
    let both: [u8; 32] = libcrux_sha3::shake128(&header(b"slotkeys/v1/ggm", salt, rep, node, seed));
    (
        both[..16].try_into().unwrap(),
        both[16..].try_into().unwrap(),
    )
}

fn leaf_commitment(salt: &[u8; 32], rep: u16, leaf: u32, seed: &Seed) -> Hash {
    sha3_256(&[&header(b"slotkeys/v1/com", salt, rep, leaf, seed)])
}

fn leaf_vector(salt: &[u8; 32], rep: u16, leaf: u32, seed: &Seed, m: usize) -> Vec<F> {
    sample(&header(b"slotkeys/v1/vec", salt, rep, leaf, seed), m)
}

fn reduce(acc: &[u64]) -> Vec<F> {
    acc.iter().map(|&x| red(x)).collect()
}

/// The prover's side of one repetition.
pub struct RepCommit {
    /// Heap order: node 1 is the root, leaf i is node N + i. Index 0 unused.
    nodes: Vec<Seed>,
    coms: Vec<Hash>,
    /// Hash of the N leaf commitments.
    pub h: Hash,
    pub u: Vec<F>,
    pub v: Vec<F>,
}

pub fn commit_rep(salt: &[u8; 32], rep: u16, root: Seed, log_n: u32, m: usize) -> RepCommit {
    let n = 1usize << log_n;
    assert!(n < Q as usize);
    let mut nodes = vec![[0u8; 16]; 2 * n];
    nodes[1] = root;
    for j in 1..n {
        let (l, r) = children(salt, rep, j as u32, &nodes[j]);
        nodes[2 * j] = l;
        nodes[2 * j + 1] = r;
    }
    let mut coms = Vec::with_capacity(n);
    let mut u = vec![0u64; m];
    let mut v = vec![0u64; m];
    for i in 0..n {
        let seed = &nodes[n + i];
        coms.push(leaf_commitment(salt, rep, i as u32, seed));
        let e = (i + 1) as u64;
        for (j, x) in leaf_vector(salt, rep, i as u32, seed, m).iter().enumerate() {
            u[j] += x.0 as u64;
            v[j] += e * x.0 as u64;
        }
    }
    let h = sha3_256(&[coms.as_flattened()]);
    let v = reduce(&v).into_iter().map(|x| F(0) - x).collect();
    RepCommit {
        nodes,
        coms,
        h,
        u: reduce(&u),
        v,
    }
}

impl RepCommit {
    /// The seeds beside the path to leaf `i_star`, root side first, and that
    /// leaf's commitment.
    pub fn open(&self, i_star: usize) -> (Vec<Seed>, Hash) {
        let n = self.coms.len();
        let log_n = n.trailing_zeros();
        let node = n + i_star;
        let copath = (1..=log_n)
            .map(|l| self.nodes[(node >> (log_n - l)) ^ 1])
            .collect();
        (copath, self.coms[i_star])
    }
}

/// The verifier's side: the commitment hash and Q, from every leaf but one.
pub fn rebuild_rep(
    salt: &[u8; 32],
    rep: u16,
    log_n: u32,
    m: usize,
    i_star: usize,
    copath: &[Seed],
    com_star: &Hash,
) -> Option<(Hash, Vec<F>)> {
    let n = 1usize << log_n;
    if i_star >= n || copath.len() != log_n as usize {
        return None;
    }
    let mut nodes: Vec<Option<Seed>> = vec![None; 2 * n];
    let target = n + i_star;
    for (l, seed) in (1..=log_n).zip(copath) {
        nodes[(target >> (log_n - l)) ^ 1] = Some(*seed);
    }
    for j in 1..n {
        if let Some(seed) = nodes[j] {
            let (l, r) = children(salt, rep, j as u32, &seed);
            nodes[2 * j] = Some(l);
            nodes[2 * j + 1] = Some(r);
        }
    }
    let delta = (i_star + 1) as u64;
    let mut coms = Vec::with_capacity(n);
    let mut q = vec![0u64; m];
    for i in 0..n {
        let Some(seed) = nodes[n + i] else {
            coms.push(*com_star);
            continue;
        };
        coms.push(leaf_commitment(salt, rep, i as u32, &seed));
        // (D - e_i) mod q, as a non-negative integer.
        let c = (delta + Q as u64 - (i as u64 + 1)) % Q as u64;
        for (j, x) in leaf_vector(salt, rep, i as u32, &seed, m)
            .iter()
            .enumerate()
        {
            q[j] += c * x.0 as u64;
        }
    }
    Some((sha3_256(&[coms.as_flattened()]), reduce(&q)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_verifier_holds_one_point_of_each_line() {
        let salt = [7u8; 32];
        for (log_n, i_star) in [(1u32, 0usize), (1, 1), (4, 9), (8, 0), (8, 255), (8, 77)] {
            let c = commit_rep(&salt, 3, [5; 16], log_n, 40);
            let (copath, com) = c.open(i_star);
            let (h, q) = rebuild_rep(&salt, 3, log_n, 40, i_star, &copath, &com).unwrap();
            assert_eq!(h, c.h);
            let delta = F((i_star + 1) as u16);
            for j in 0..40 {
                assert_eq!(q[j], c.v[j] + delta * c.u[j]);
            }
            // Another leaf's opening does not rebuild this commitment.
            let other = (i_star + 1) % (1 << log_n);
            let (h2, _) = rebuild_rep(&salt, 3, log_n, 40, other, &copath, &com).unwrap();
            assert_ne!(h2, c.h);
            assert!(rebuild_rep(&salt, 3, log_n, 40, 1 << log_n, &copath, &com).is_none());
        }
    }
}
