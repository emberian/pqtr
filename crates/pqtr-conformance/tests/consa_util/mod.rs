//! Shared by the construction A tests: words as sixteen field elements, formulas as tokens.
#![allow(dead_code)]
use pqtr_conformance::{Reply, Req, Rng};
use pqtr_sched::Formula;
use pqtr_sched::conformance::Word;

/// The sixteen little-endian limbs of a word, as the model's vector.
pub fn limbs(w: &Word) -> Vec<u16> {
    (0..16)
        .map(|i| u16::from_le_bytes([w[2 * i], w[2 * i + 1]]))
        .collect()
}

pub fn word_of(limbs: &[i128]) -> Word {
    assert_eq!(limbs.len(), 16);
    let mut w = [0u8; 32];
    for (i, &l) in limbs.iter().enumerate() {
        w[2 * i..2 * i + 2].copy_from_slice(&u16::try_from(l).unwrap().to_le_bytes());
    }
    w
}

pub fn random_word(rng: &mut Rng) -> Word {
    let mut w = [0u8; 32];
    for c in w.chunks_mut(8) {
        c.copy_from_slice(&rng.next().to_le_bytes());
    }
    w
}

/// The model's reading of a formula: preorder, an atom as `0 roster position`, a gate as
/// `1 k c` and its c children.
pub fn tokens(f: &Formula, out: &mut Vec<usize>) {
    match f {
        Formula::Member { roster, position } => out.extend([0, *roster, *position]),
        Formula::Threshold { k, children } => {
            out.extend([1, *k, children.len()]);
            children.iter().for_each(|c| tokens(c, out));
        }
    }
}

/// The same tokens read off the policy encoding the code puts on the wire
/// (`Compiled::encoding`: a tag byte and two little-endian 16-bit fields per node).
pub fn tokens_of_encoding(enc: &[u8]) -> Vec<usize> {
    assert_eq!(enc.len() % 5, 0);
    enc.chunks(5)
        .flat_map(|c| {
            [
                c[0] as usize,
                u16::from_le_bytes([c[1], c[2]]) as usize,
                u16::from_le_bytes([c[3], c[4]]) as usize,
            ]
        })
        .collect()
}

pub fn with_formula(req: Req, toks: &[usize]) -> Req {
    toks.iter().fold(req, |r, t| r.tok(t))
}

/// The path of every leaf and of every gate, each list in preorder.
pub fn paths(f: &Formula) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    fn go(
        f: &Formula,
        at: &mut Vec<usize>,
        leaves: &mut Vec<Vec<usize>>,
        gates: &mut Vec<Vec<usize>>,
    ) {
        match f {
            Formula::Member { .. } => leaves.push(at.clone()),
            Formula::Threshold { children, .. } => {
                gates.push(at.clone());
                for (i, c) in children.iter().enumerate() {
                    at.push(i);
                    go(c, at, leaves, gates);
                    at.pop();
                }
            }
        }
    }
    let (mut leaves, mut gates) = (vec![], vec![]);
    go(f, &mut vec![], &mut leaves, &mut gates);
    (leaves, gates)
}

/// A random formula over rosters of the given sizes: gates of 1 to `fan` children, to `depth`.
pub fn random_formula(rng: &mut Rng, sizes: &[usize], depth: usize, fan: usize) -> Formula {
    if depth == 0 || rng.below(4) == 0 {
        let roster = rng.below(sizes.len() as u64) as usize;
        return Formula::member(roster, rng.below(sizes[roster] as u64) as usize);
    }
    let c = rng.range(1, fan as u64 + 1) as usize;
    // Thresholds 1 and c come up often: they are the edges.
    let k = match rng.below(4) {
        0 => 1,
        1 => c,
        _ => rng.range(1, c as u64 + 1) as usize,
    };
    Formula::threshold(
        k,
        (0..c)
            .map(|_| random_formula(rng, sizes, depth - 1, fan))
            .collect(),
    )
}

pub fn read_vectors(reply: &str) -> Vec<Vec<i128>> {
    let mut r = Reply::new(reply);
    let v = r.list(Reply::ints);
    r.end();
    v
}
