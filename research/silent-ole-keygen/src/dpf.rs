//! Distributed point functions (the tree construction of Boyle, Gilboa and Ishai, CCS 2016) with a
//! fixed-key AES length-doubling generator and vector payloads over GF(3329).
//!
//! A key shares a function on `2^depth` leaves that is zero except at one leaf, where it is a
//! vector of `leaf_len` field elements. Party 0's evaluation plus party 1's is that function.
#[cfg(test)]
use crate::rng::Rng;
use aes::{
    Aes128, Block,
    cipher::{BlockEncrypt, KeyInit},
};
use pqtr_mpc::field::F;
use sha3::{Digest, Sha3_256};

pub struct Prg {
    left: Aes128,
    right: Aes128,
    conv: Aes128,
}

impl Default for Prg {
    fn default() -> Self {
        Self::new()
    }
}

impl Prg {
    pub fn new() -> Self {
        let key = |b: u8| Aes128::new(&Block::from([b; 16]));
        Prg {
            left: key(0x51),
            right: key(0xa2),
            conv: key(0x3c),
        }
    }
    /// `G(s) = (AES_l(s) ^ s, AES_r(s) ^ s)`, with the low bit of each half split off as the
    /// control bit.
    #[cfg(test)]
    fn expand(&self, s: u128) -> (u128, bool, u128, bool) {
        let mut b = [Block::from(s.to_le_bytes()), Block::from(s.to_le_bytes())];
        self.left.encrypt_block(&mut b[0]);
        self.right.encrypt_block(&mut b[1]);
        let l = u128::from_le_bytes(b[0].into()) ^ s;
        let r = u128::from_le_bytes(b[1].into()) ^ s;
        (l & !1, l & 1 == 1, r & !1, r & 1 == 1)
    }
    /// `leaf_len` field elements from a leaf seed: block `j` is `AES_c(s ^ j) ^ s ^ j`, and each
    /// 64-bit half is reduced modulo 3329 (statistical distance below 2^-52 per element).
    fn convert(&self, s: u128, out: &mut [F]) {
        for (j, pair) in out.chunks_mut(2).enumerate() {
            let x = s ^ ((j as u128 + 1) << 1);
            let mut b = Block::from(x.to_le_bytes());
            self.conv.encrypt_block(&mut b);
            let y = u128::from_le_bytes(b.into()) ^ x;
            pair[0] = F::reduce_u64(y as u64);
            if pair.len() == 2 {
                pair[1] = F::reduce_u64((y >> 64) as u64);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpfKey {
    pub root: u128,
    pub cw_seed: Vec<u128>,
    pub cw_t: Vec<(bool, bool)>,
    pub last: Vec<F>,
}

impl DpfKey {
    /// Serialized size in bits: a root seed, one seed and two bits per level, the leaf correction.
    pub fn bits(&self) -> u64 {
        128 + self.cw_seed.len() as u64 * 130 + self.last.len() as u64 * 12
    }
    pub fn absorb(&self, h: &mut Sha3_256) {
        h.update(self.root.to_le_bytes());
        for (s, t) in self.cw_seed.iter().zip(&self.cw_t) {
            h.update(s.to_le_bytes());
            h.update([t.0 as u8, t.1 as u8]);
        }
        for v in &self.last {
            h.update(v.0.to_le_bytes());
        }
    }
}

/// Keys for the point function with value `beta` (a leaf vector) at leaf `alpha`.
#[cfg(test)]
fn generate(prg: &Prg, rng: &mut Rng, depth: u32, alpha: usize, beta: &[F]) -> [DpfKey; 2] {
    let root = [rng.u128() & !1, rng.u128() & !1];
    reference(prg, root, depth, alpha, beta)
}

#[cfg(test)]
pub(crate) fn reference(
    prg: &Prg,
    root: [u128; 2],
    depth: u32,
    alpha: usize,
    beta: &[F],
) -> [DpfKey; 2] {
    let (mut s, mut t) = (root, [false, true]);
    let mut cw_seed = Vec::with_capacity(depth as usize);
    let mut cw_t = Vec::with_capacity(depth as usize);
    for level in (0..depth).rev() {
        let bit = (alpha >> level) & 1 == 1;
        let e0 = prg.expand(s[0]);
        let e1 = prg.expand(s[1]);
        // The branch left behind gets equal seeds and equal control bits.
        let (lose0, lose1) = if bit { (e0.0, e1.0) } else { (e0.2, e1.2) };
        let scw = lose0 ^ lose1;
        let tl = e0.1 ^ e1.1 ^ bit ^ true;
        let tr = e0.3 ^ e1.3 ^ bit;
        cw_seed.push(scw);
        cw_t.push((tl, tr));
        for (b, e) in [e0, e1].into_iter().enumerate() {
            let (ks, kt, ktcw) = if bit { (e.2, e.3, tr) } else { (e.0, e.1, tl) };
            let was = t[b];
            s[b] = ks ^ if was { scw } else { 0 };
            t[b] = kt ^ (was & ktcw);
        }
    }
    let mut c0 = vec![F(0); beta.len()];
    let mut c1 = vec![F(0); beta.len()];
    prg.convert(s[0], &mut c0);
    prg.convert(s[1], &mut c1);
    let last: Vec<F> = (0..beta.len())
        .map(|i| {
            let v = beta[i] - c0[i] + c1[i];
            if t[1] { F(0) - v } else { v }
        })
        .collect();
    [0, 1].map(|b| DpfKey {
        root: root[b],
        cw_seed: cw_seed.clone(),
        cw_t: cw_t.clone(),
        last: last.clone(),
    })
}

/// Working memory for full-domain evaluation, reused across keys.
#[derive(Default)]
pub struct Scratch {
    seeds: Vec<u128>,
    ts: Vec<bool>,
    next_seeds: Vec<u128>,
    next_ts: Vec<bool>,
    left: Vec<Block>,
    right: Vec<Block>,
    conv: Vec<Block>,
}

impl Scratch {
    pub(crate) fn start(&mut self, root: u128, party: usize) {
        self.seeds.clear();
        self.ts.clear();
        self.seeds.push(root);
        self.ts.push(party == 1);
    }
    fn expand_layer(&mut self, prg: &Prg) {
        self.left.clear();
        self.left
            .extend(self.seeds.iter().map(|s| Block::from(s.to_le_bytes())));
        self.right.clear();
        self.right.extend_from_slice(&self.left);
        prg.left.encrypt_blocks(&mut self.left);
        prg.right.encrypt_blocks(&mut self.right);
    }
    /// XOR all raw children by branch, retaining the low control bit.
    pub(crate) fn branches(&mut self, prg: &Prg) -> [u128; 2] {
        self.expand_layer(prg);
        let parent = self.seeds.iter().fold(0, |v, s| v ^ s);
        [&self.left, &self.right].map(|nodes| {
            nodes
                .iter()
                .fold(parent, |v, b| v ^ u128::from_le_bytes((*b).into()))
        })
    }
    pub(crate) fn descend(&mut self, scw: u128, (tl, tr): (bool, bool)) {
        let n = self.seeds.len();
        self.next_seeds.clear();
        self.next_ts.clear();
        for i in 0..n {
            let s = self.seeds[i];
            let t = self.ts[i];
            let l = u128::from_le_bytes(self.left[i].into()) ^ s;
            let r = u128::from_le_bytes(self.right[i].into()) ^ s;
            let mask = if t { scw } else { 0 };
            self.next_seeds.push((l & !1) ^ mask);
            self.next_ts.push((l & 1 == 1) ^ (t & tl));
            self.next_seeds.push((r & !1) ^ mask);
            self.next_ts.push((r & 1 == 1) ^ (t & tr));
        }
        std::mem::swap(&mut self.seeds, &mut self.next_seeds);
        std::mem::swap(&mut self.ts, &mut self.next_ts);
    }

    pub(crate) fn totals<const N: usize>(&self, prg: &Prg) -> (F, [F; N]) {
        let mut sum = [F(0); N];
        let mut t = F(0);
        let mut v = [F(0); N];
        for (&seed, &control) in self.seeds.iter().zip(&self.ts) {
            prg.convert(seed, &mut v);
            t = t + F(control as u16);
            for j in 0..N {
                sum[j] = sum[j] + v[j];
            }
        }
        (t, sum)
    }
}

/// Evaluate `key` on every leaf and add the result into `out`.
///
/// A leaf holds `slots` consecutive positions with `out.len()` limbs each: limb `l` of position
/// `p` of leaf `j` goes to `out[l][base + j * slots + p]`. Party 1 subtracts.
pub fn full_eval_add(
    prg: &Prg,
    key: &DpfKey,
    party: usize,
    slots: usize,
    out: &mut [Vec<F>],
    base: usize,
    sc: &mut Scratch,
) {
    let depth = key.cw_seed.len();
    let w = out.len();
    let leaf_len = slots * w;
    debug_assert_eq!(key.last.len(), leaf_len);
    sc.start(key.root, party);
    for level in 0..depth {
        sc.expand_layer(prg);
        sc.descend(key.cw_seed[level], key.cw_t[level]);
    }
    let blocks_per_leaf = leaf_len.div_ceil(2);
    const CHUNK: usize = 1024;
    for (chunk_index, leaves) in sc.seeds.chunks(CHUNK).enumerate() {
        sc.conv.clear();
        for &s in leaves {
            for j in 0..blocks_per_leaf {
                sc.conv
                    .push(Block::from((s ^ ((j as u128 + 1) << 1)).to_le_bytes()));
            }
        }
        prg.conv.encrypt_blocks(&mut sc.conv);
        for (i, &s) in leaves.iter().enumerate() {
            let leaf = chunk_index * CHUNK + i;
            let t = sc.ts[leaf];
            for e in 0..leaf_len {
                let j = e / 2;
                let x = s ^ ((j as u128 + 1) << 1);
                let y = u128::from_le_bytes(sc.conv[i * blocks_per_leaf + j].into()) ^ x;
                let mut v = F::reduce_u64(if e % 2 == 0 {
                    y as u64
                } else {
                    (y >> 64) as u64
                });
                if t {
                    v = v + key.last[e];
                }
                let (p, l) = (e / w, e % w);
                let cell = &mut out[l][base + leaf * slots + p];
                *cell = if party == 0 { *cell + v } else { *cell - v };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn point_function_shares_sum_to_the_point() {
        let prg = Prg::new();
        let mut rng = Rng::new(&[b"dpf-test"]);
        for (depth, slots, w) in [
            (0u32, 2usize, 2usize),
            (1, 2, 2),
            (5, 2, 2),
            (7, 2, 26),
            (9, 1, 1),
        ] {
            let leaves = 1usize << depth;
            let alpha = rng.below(leaves as u64) as usize;
            let mut beta = vec![F(0); slots * w];
            let sub = rng.below(slots as u64) as usize;
            for l in 0..w {
                beta[sub * w + l] = rng.field();
            }
            let keys = generate(&prg, &mut rng, depth, alpha, &beta);
            let mut out = vec![vec![F(0); leaves * slots + 3]; w];
            let mut sc = Scratch::default();
            full_eval_add(&prg, &keys[0], 0, slots, &mut out, 3, &mut sc);
            // One share alone is not the point function.
            assert!(out.iter().flatten().filter(|v| v.0 != 0).count() > leaves * slots * w / 2);
            full_eval_add(&prg, &keys[1], 1, slots, &mut out, 3, &mut sc);
            for l in 0..w {
                for pos in 0..leaves * slots {
                    let want = if pos == alpha * slots + sub {
                        beta[sub * w + l]
                    } else {
                        F(0)
                    };
                    assert_eq!(out[l][3 + pos], want, "depth {depth} limb {l} pos {pos}");
                }
            }
        }
    }
}
