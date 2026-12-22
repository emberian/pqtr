//! Binary Keccak trees of domain-separated leaf hashes. Duplicate an odd
//! last node at each level. The registry authenticates the count and root.
use super::{Hash, keccak};

pub fn leaf(data: &[u8]) -> Hash {
    keccak(&[b"pqtr/v1/leaf", data])
}

fn node(a: &Hash, b: &Hash) -> Hash {
    keccak(&[b"pqtr/v1/node", a, b])
}

pub struct Tree {
    levels: Vec<Vec<Hash>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    pub index: u32,
    pub siblings: Vec<Hash>,
}

impl Tree {
    /// Supply prehashed leaves, e.g. from [leaf] or the schedule's seed domain.
    pub fn new(leaves: Vec<Hash>) -> Option<Self> {
        if leaves.is_empty() || leaves.len() > u32::MAX as usize {
            return None;
        }
        let mut levels = vec![leaves];
        while levels.last()?.len() > 1 {
            let next = levels
                .last()?
                .chunks(2)
                .map(|p| node(&p[0], p.get(1).unwrap_or(&p[0])))
                .collect();
            levels.push(next);
        }
        Some(Self { levels })
    }

    pub fn root(&self) -> Hash {
        self.levels.last().unwrap()[0]
    }

    pub fn path(&self, index: u32) -> Option<Path> {
        let mut i = index as usize;
        self.levels[0].get(i)?;
        let siblings = self.levels[..self.levels.len() - 1]
            .iter()
            .map(|level| {
                let h = level.get(i ^ 1).unwrap_or(&level[i]);
                i >>= 1;
                *h
            })
            .collect();
        Some(Path { index, siblings })
    }

    /// The hashes that, with the leaves at `indices` (ascending and
    /// distinct), rebuild the root: level by level from the leaves up, left
    /// to right, every sibling that the leaves do not themselves rebuild and
    /// that is not the duplicate of an unpaired last node.
    pub fn multiproof(&self, indices: &[u32]) -> Option<Vec<Hash>> {
        if indices.is_empty()
            || indices.windows(2).any(|p| p[0] >= p[1])
            || *indices.last()? as usize >= self.levels[0].len()
        {
            return None;
        }
        let mut known = indices.to_vec();
        let mut out = Vec::new();
        for level in &self.levels[..self.levels.len() - 1] {
            let mut next = Vec::with_capacity(known.len());
            let mut k = 0;
            while k < known.len() {
                let i = known[k];
                let paired = i & 1 == 0 && known.get(k + 1) == Some(&(i + 1));
                if !paired && let Some(h) = level.get((i ^ 1) as usize) {
                    out.push(*h);
                }
                next.push(i >> 1);
                k += 1 + usize::from(paired);
            }
            known = next;
        }
        Some(out)
    }
}

/// One pass over a multiproof. Returns the root, and the sibling path of the
/// leaf `track` when it is one of `leaves`. Every proof hash must be used.
fn fold(
    count: u32,
    leaves: &[(u32, Hash)],
    proof: &[Hash],
    track: Option<u32>,
) -> Option<(Hash, Vec<Hash>)> {
    if leaves.is_empty()
        || leaves.windows(2).any(|p| p[0].0 >= p[1].0)
        || leaves.last()?.0 >= count
        || track.is_some_and(|t| leaves.binary_search_by_key(&t, |l| l.0).is_err())
    {
        return None;
    }
    let mut known = leaves.to_vec();
    let mut proof = proof.iter();
    let (mut width, mut at) = (count, track);
    let mut siblings = Vec::new();
    while width > 1 {
        let mut next = Vec::with_capacity(known.len());
        let mut k = 0;
        while k < known.len() {
            let (i, h) = known[k];
            // An odd index reached here has no rebuilt left sibling: that
            // sibling would have consumed it as its pair.
            let paired = i & 1 == 0 && known.get(k + 1).is_some_and(|n| n.0 == i + 1);
            let other = if paired {
                known[k + 1].1
            } else if i & 1 == 0 && i + 1 >= width {
                h
            } else {
                *proof.next()?
            };
            if at == Some(i) {
                siblings.push(other);
            } else if at == Some(i ^ 1) && paired {
                siblings.push(h);
            }
            next.push((
                i >> 1,
                if i & 1 == 0 {
                    node(&h, &other)
                } else {
                    node(&other, &h)
                },
            ));
            k += 1 + usize::from(paired);
        }
        known = next;
        width = width.div_ceil(2);
        at = at.map(|i| i >> 1);
    }
    (proof.next().is_none() && known.len() == 1).then(|| (known[0].1, siblings))
}

/// The root that the given leaves (index and hash, ascending and distinct)
/// and a [Tree::multiproof] rebuild in a tree of `count` leaves. Compare it
/// with an authenticated root; a proof with a missing or surplus hash gives
/// None. For one leaf the proof is that leaf's sibling path.
pub fn multiproof_root(count: u32, leaves: &[(u32, Hash)], proof: &[Hash]) -> Option<Hash> {
    fold(count, leaves, proof, None).map(|r| r.0)
}

/// The single path of one of the leaves of a multiproof.
pub fn multiproof_path(
    count: u32,
    leaves: &[(u32, Hash)],
    proof: &[Hash],
    index: u32,
) -> Option<Path> {
    let (_, siblings) = fold(count, leaves, proof, Some(index))?;
    Some(Path { index, siblings })
}

impl Path {
    pub fn verify(&self, root: &Hash, count: u32, mut h: Hash) -> bool {
        if self.index >= count
            || self.siblings.len() != (count - 1).checked_ilog2().map_or(0, |k| k + 1) as usize
        {
            return false;
        }
        let (mut i, mut width) = (self.index, count);
        for other in &self.siblings {
            if i ^ 1 >= width && *other != h {
                return false;
            }
            h = if i & 1 == 0 {
                node(&h, other)
            } else {
                node(other, &h)
            };
            i >>= 1;
            width = width.div_ceil(2);
        }
        h == *root
    }
}

#[test]
fn odd_and_singleton() {
    assert!(Tree::new(vec![]).is_none());
    for n in [1, 2, 3, 5, 17, 32] {
        let leaves: Vec<_> = (0..n).map(|i| leaf(&[i as u8])).collect();
        let tree = Tree::new(leaves.clone()).unwrap();
        assert!(tree.path(n).is_none());
        for i in 0..n {
            let mut p = tree.path(i).unwrap();
            let h = leaves[i as usize];
            assert!(p.verify(&tree.root(), n, h));
            assert!(!p.verify(&tree.root(), 0, h));
            assert!(!p.verify(&tree.root(), n, leaf(b"other")));
            p.siblings.push(h);
            assert!(!p.verify(&tree.root(), n, h));
            p.index = n;
            assert!(!p.verify(&tree.root(), n, h));
        }
    }
}

#[test]
fn multiproof_matches_paths() {
    for n in [1u32, 2, 3, 5, 17, 32, 33] {
        let leaves: Vec<_> = (0..n).map(|i| leaf(&[i as u8])).collect();
        let tree = Tree::new(leaves.clone()).unwrap();
        let root = tree.root();
        // Subsets chosen by hash bits, plus the two extremes.
        let mut sets: Vec<Vec<u32>> = (0..40u8)
            .map(|s| {
                let pick = keccak(&[b"pick", &[s], &n.to_le_bytes()]);
                (0..n)
                    .filter(|&i| pick[(i / 8) as usize] >> (i % 8) & 1 == 1)
                    .collect()
            })
            .filter(|s: &Vec<u32>| !s.is_empty())
            .collect();
        sets.push((0..n).collect());
        sets.extend((0..n).map(|i| vec![i]));
        for set in sets {
            let proof = tree.multiproof(&set).unwrap();
            let given: Vec<_> = set.iter().map(|&i| (i, leaves[i as usize])).collect();
            assert_eq!(multiproof_root(n, &given, &proof), Some(root));
            if set.len() == n as usize {
                assert!(proof.is_empty());
            }
            for &i in &set {
                let p = multiproof_path(n, &given, &proof, i).unwrap();
                assert_eq!(p, tree.path(i).unwrap());
            }
            if let [i] = set[..] {
                // One leaf: the proof is the path without its duplicates.
                let path = tree.path(i).unwrap();
                assert!(proof.iter().all(|h| path.siblings.contains(h)));
            }
            // A changed leaf, a changed, missing or surplus proof hash, a
            // wrong count and an unsorted list are all refused.
            let mut bad = given.clone();
            bad[0].1 = leaf(b"other");
            assert_ne!(multiproof_root(n, &bad, &proof), Some(root));
            let mut more = proof.clone();
            more.push(root);
            assert_eq!(multiproof_root(n, &given, &more), None);
            if let Some((last, rest)) = proof.split_last() {
                assert_eq!(multiproof_root(n, &given, rest), None);
                let mut flipped = proof.clone();
                flipped[0][0] ^= 1;
                assert_ne!(multiproof_root(n, &given, &flipped), Some(root));
                let _ = last;
            }
            // The count is authenticated with the root: a deeper tree needs
            // more hashes. (A tree of n + 1 leaves that repeats the last one
            // has the same root, as with single paths.)
            assert_eq!(multiproof_root(2 * n + 1, &given, &proof), None);
            if given.len() > 1 {
                let mut swapped = given.clone();
                swapped.swap(0, 1);
                assert_eq!(multiproof_root(n, &swapped, &proof), None);
            }
            let outside = set
                .iter()
                .position(|&i| i + 1 < n && !set.contains(&(i + 1)));
            if let Some(k) = outside {
                assert!(multiproof_path(n, &given, &proof, set[k] + 1).is_none());
            }
        }
        assert!(tree.multiproof(&[]).is_none());
        assert!(tree.multiproof(&[n]).is_none());
        assert!(tree.multiproof(&[0, 0]).is_none());
    }
}
