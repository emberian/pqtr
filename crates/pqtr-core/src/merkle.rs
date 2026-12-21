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
