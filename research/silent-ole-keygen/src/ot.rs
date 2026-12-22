//! Semi-honest random OT for the pair simulator. MR19 base OT (ML-KEM-768),
//! IKNP for the short list of tree transfers, BCG+19 regular punctures, then
//! RRT23 expand-convolute compression. See REPORT.md for instantiation details.
//! The two private tapes are separate. Only explicit messages cross the channel.
use crate::rng::{Hash, Rng, h256};
use cryprot_codes::ExConvCode;
use cryprot_core::Block;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_mpc::{field::F, ring};

const TREES: usize = 256;
const K: usize = 128;
pub(crate) trait Channel {
    fn send(&mut self, side: usize, bytes: &[u8]);
    fn correction(&mut self, side: usize, v: u128) -> u128;
}

fn random<const N: usize>(rng: &mut Rng) -> [u8; N] {
    let mut out = [0; N];
    rng.bytes(&mut out);
    out
}

type Key = [u8; 1184];
fn shift(mut pk: Key, other: &Key, subtract: bool) -> Key {
    let mut xof = Rng::new(&[b"MR19 key mask", other]);
    let mut t = [F(0); 768];
    assert!(ring::decode_canonical(&pk[..1152], &mut t));
    for v in &mut t {
        let x = xof.field::<F>();
        *v = if subtract { *v - x } else { *v + x };
    }
    ring::encode(&t, &mut pk[..1152]);
    pk
}

fn request(rx: &mut Rng, choice: usize) -> ([Key; 2], kem::MlKem768PrivateKey) {
    let kp = kem::generate_key_pair(random(rx));
    let mut dummy = *kp.pk();
    let uniform: [F; 768] = std::array::from_fn(|_| rx.field());
    ring::encode(&uniform, &mut dummy[..1152]);
    let mut keys = [dummy; 2];
    keys[choice] = shift(*kp.pk(), &dummy, true);
    (keys, kp.private_key().clone())
}

fn answer(tx: &mut Rng, keys: [Key; 2]) -> [(kem::MlKem768Ciphertext, Hash); 2] {
    std::array::from_fn(|i| {
        let pk = kem::MlKem768PublicKey::from(shift(keys[i], &keys[1 - i], false));
        let (ct, ss) = kem::encapsulate(&pk, random(tx));
        (ct, ss)
    })
}

fn pad(tag: &[u8], index: usize, x: u128) -> u128 {
    let digest = h256(&[tag, &(index as u64).to_le_bytes(), &x.to_le_bytes()]);
    u128::from_le_bytes(digest[..16].try_into().unwrap())
}

// Receiver of the extended OTs sends the base transfers. Rows are expanded
// with SHAKE, then transposed into columns, one per requested OT.
fn extend(
    tx: &mut Rng,
    rx: &mut Rng,
    sender: usize,
    choices: &[bool],
    wire: &mut impl Channel,
) -> (Vec<[u128; 2]>, Vec<u128>) {
    let n = choices.len();
    let mut q = vec![0u128; n];
    let mut t = vec![0u128; n];
    let s = tx.u128();
    let mut packed = vec![0u8; n.div_ceil(8)];
    for (i, &b) in choices.iter().enumerate() {
        packed[i / 8] |= (b as u8) << (i % 8);
    }
    for j in 0..K {
        let bit = ((s >> j) & 1) as usize;
        let (keys, sk) = request(tx, bit);
        for key in &keys {
            wire.send(sender, key);
        }
        let replies = answer(rx, keys);
        for (ct, _) in &replies {
            wire.send(1 - sender, ct.as_ref());
        }
        let received = kem::decapsulate(&sk, &replies[bit].0);
        let row = |seed: &Hash| {
            let mut bytes = vec![0; packed.len()];
            Rng::new(&[b"IKNP row", seed]).bytes(&mut bytes);
            bytes
        };
        let a = row(&replies[0].1);
        let mut u = row(&replies[1].1);
        for i in 0..u.len() {
            u[i] ^= a[i] ^ packed[i];
        }
        wire.send(1 - sender, &u);
        let b = row(&received);
        for i in 0..n {
            let x = b[i / 8] ^ (u[i / 8] & 0u8.wrapping_sub(bit as u8));
            q[i] |= (((x >> (i % 8)) & 1) as u128) << j;
            t[i] |= (((a[i / 8] >> (i % 8)) & 1) as u128) << j;
        }
    }
    let sent = q
        .into_iter()
        .enumerate()
        .map(|(i, x)| [x, x ^ s].map(|v| pad(b"IKNP", i, v)))
        .collect();
    let got = t
        .into_iter()
        .enumerate()
        .map(|(i, x)| pad(b"IKNP", i, x))
        .collect();
    (sent, got)
}

// GGM expansion with domain-separated fixed-key AES, as in the DPF PRG.
// A receiver skips one parent at each level and recovers its off-path child
// from the OT-encrypted branch sum and all other parents' children.
fn children(layer: &[u128], missing: Option<usize>) -> (Vec<u128>, [u128; 2]) {
    use aes::{
        Aes128, Block as AesBlock,
        cipher::{BlockEncrypt, KeyInit},
    };
    let mut out = vec![0; 2 * layer.len()];
    let mut sums = [0; 2];
    for branch in 0..2 {
        let aes = Aes128::new(&AesBlock::from([0xd4 + branch as u8; 16]));
        let mut v: Vec<_> = layer
            .iter()
            .map(|x| AesBlock::from(x.to_le_bytes()))
            .collect();
        aes.encrypt_blocks(&mut v);
        for (i, x) in v.into_iter().enumerate() {
            if Some(i) != missing {
                let child = u128::from_le_bytes(x.into()) ^ layer[i];
                out[2 * i + branch] = child;
                sums[branch] ^= child;
            }
        }
    }
    (out, sums)
}

pub(crate) struct RandomOt {
    tx: Vec<Block>,
    rx: Vec<Block>,
    choices: Vec<u8>,
    delta: u128,
    at: usize,
}
pub(crate) struct Receiver<T> {
    pub bit: bool,
    pub pad: T,
}
impl RandomOt {
    pub fn new(seeds: [Hash; 2], sender: usize, count: usize, wire: &mut impl Channel) -> Self {
        let role = [sender as u8];
        let mut tx = Rng::new(&[b"silent OT sender", &seeds[sender], &role]);
        let mut rx = Rng::new(&[b"silent OT receiver", &seeds[1 - sender], &role]);
        let delta = tx.u128();
        let n = count.max(1 << 14).next_multiple_of(TREES / 2);
        let width = 2 * n / TREES;
        let depth = width.next_power_of_two().ilog2() as usize;
        let points: Vec<_> = (0..TREES)
            .map(|_| rx.below(width as u64) as usize)
            .collect();
        let choices: Vec<_> = points
            .iter()
            .flat_map(|&p| (0..depth).rev().map(move |l| p >> l & 1 == 0))
            .collect();
        let (pairs, selected) = extend(&mut tx, &mut rx, sender, &choices, wire);
        let mut b = vec![Block::ZERO; 2 * n];
        let mut a = b.clone();
        let mut bits = vec![0u8; 2 * n];
        for (tree, &p) in points.iter().enumerate() {
            let mut full = vec![tx.u128()];
            let mut partial = vec![0];
            let mut hole = 0;
            for l in 0..depth {
                let i = tree * depth + l;
                let (next, sums) = children(&full, None);
                let messages = [sums[0] ^ pairs[i][0], sums[1] ^ pairs[i][1]];
                for m in messages {
                    wire.send(sender, &m.to_le_bytes());
                }
                let (mut known, local) = children(&partial, Some(hole));
                let sibling = choices[i] as usize;
                known[2 * hole + sibling] = local[sibling] ^ messages[sibling] ^ selected[i];
                hole = 2 * hole + 1 - sibling;
                full = next;
                partial = known;
            }
            let correction =
                wire.correction(sender, full[..width].iter().fold(delta, |x, y| x ^ y));
            partial[p] = partial[..width].iter().fold(correction, |x, y| x ^ y);
            for j in 0..width {
                let idx = TREES * j + tree;
                b[idx] = Block::from(full[j]);
                a[idx] = Block::from(partial[j]);
            }
            bits[TREES * p + tree] = 1;
        }
        let code = ExConvCode::new(n);
        code.dual_encode(&mut b);
        code.dual_encode(&mut a);
        code.dual_encode(&mut bits);
        b.truncate(count);
        a.truncate(count);
        bits.truncate(count);
        Self {
            tx: b,
            rx: a,
            choices: bits,
            delta,
            at: 0,
        }
    }

    pub fn draw<T>(&mut self, sample: impl Fn(&mut Rng) -> T) -> ([T; 2], Receiver<T>) {
        let i = self.at;
        self.at += 1;
        let expand = |v: u128| {
            sample(&mut Rng::new(&[
                b"random OT pad",
                &(i as u64).to_le_bytes(),
                &v.to_le_bytes(),
            ]))
        };
        let x = u128::from(self.tx[i]);
        let pair = [expand(x), expand(x ^ self.delta)];
        let out = Receiver {
            bit: self.choices[i] != 0,
            pad: expand(self.rx[i].into()),
        };
        (pair, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Counter([usize; 2]);
    impl Channel for Counter {
        fn send(&mut self, side: usize, bytes: &[u8]) {
            self.0[side] += bytes.len();
        }
        fn correction(&mut self, side: usize, x: u128) -> u128 {
            self.send(side, &x.to_le_bytes());
            x
        }
    }
    #[test]
    fn silent_ot_matches_only_the_selected_pad() {
        for (direction, count) in [(0, 16384), (1, 19997)] {
            let mut wire = Counter::default();
            let mut ots = RandomOt::new([[23; 32], [45; 32]], direction, count, &mut wire);
            let mut ones = 0;
            let mut pads = std::collections::BTreeSet::new();
            for _ in 0..count {
                let (pair, r) = ots.draw(Rng::u128);
                ones += r.bit as usize;
                assert_eq!(r.pad, pair[r.bit as usize]);
                for v in pair {
                    assert!(pads.insert(v));
                }
            }
            assert!(ones.abs_diff(count / 2) < count / 30);
            assert!(wire.0.iter().all(|&n| n > 0));
        }
    }
}
