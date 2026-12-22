//! The toy chain: blocks in a tree, tickets, encrypted transactions, the
//! payload timeliness committee's votes and the circuit breaker.
//!
//! Names follow the post. B[n] carries tickets. B[n+1], the next block that
//! exists on the same chain, carries `etx_seen` for B[n]. B[n+2] carries
//! the released keys and the decrypted transactions, or the refusals.
//! Nothing here is consensus: a test decides which blocks exist, which head
//! each party follows and which blocks it holds as confirmed.
use pqtr_core::{
    Hash, sha3_256,
    sig::{SigningKey, VerifyKey},
};
use pqtr_sched::{OneTimeKey, OneTimeSignature};
use std::collections::{BTreeMap, BTreeSet};

/// A ticket as it lands in a block: a hiding commitment to the transaction
/// and the hash of a one-time key that will sign the encrypted transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketTx {
    pub commitment: Hash,
    /// The commitment of the one-time ticket spending key
    /// ([OneTimeKey::holder]).
    pub holder: Hash,
    pub nonce: u64,
}

impl TicketTx {
    pub fn id(&self) -> Hash {
        sha3_256(&[
            b"ef/ticket",
            &self.commitment,
            &self.holder,
            &self.nonce.to_le_bytes(),
        ])
    }
}

/// The `etx_seen` bitfield of B[n+1]: one bit per ticket of `block`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub block: Hash,
    pub bits: Vec<bool>,
}

impl Seen {
    pub fn included(&self) -> Vec<u32> {
        (0u32..)
            .zip(&self.bits)
            .filter_map(|(j, &b)| b.then_some(j))
            .collect()
    }
}

/// What a block says about the keys of its grandparent's tickets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyPart {
    /// The parent's `etx_seen` had no bit set, or there was no parent
    /// bitfield.
    None,
    /// The decrypted transactions of the seen tickets of `block`, in ticket
    /// order. None marks a ticket whose ciphertext every opener rejects.
    Opened {
        block: Hash,
        transactions: Vec<(u32, Option<Vec<u8>>)>,
    },
    /// Enough committee members refused. The block carries no new tickets
    /// and no bitfield.
    Refused { block: Hash },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub slot: u64,
    pub parent: Hash,
    pub proposer: u32,
    pub tickets: Vec<TicketTx>,
    pub seen: Option<Seen>,
    pub key: KeyPart,
}

impl Block {
    pub fn hash(&self) -> Hash {
        let mut tickets = Vec::new();
        for t in &self.tickets {
            tickets.extend(t.id());
        }
        let seen = match &self.seen {
            None => vec![0],
            Some(s) => {
                let mut v = vec![1];
                v.extend(s.block);
                v.extend(s.bits.iter().map(|&b| b as u8));
                v
            }
        };
        let key = match &self.key {
            KeyPart::None => vec![0],
            KeyPart::Refused { block } => [&[1u8][..], block].concat(),
            KeyPart::Opened {
                block,
                transactions,
            } => {
                let mut v = vec![2];
                v.extend(block);
                for (j, tx) in transactions {
                    v.extend(j.to_le_bytes());
                    match tx {
                        None => v.push(0),
                        Some(tx) => {
                            v.push(1);
                            v.extend(sha3_256(&[tx]));
                        }
                    }
                }
                v
            }
        };
        sha3_256(&[
            b"ef/block",
            &self.slot.to_le_bytes(),
            &self.parent,
            &self.proposer.to_le_bytes(),
            &sha3_256(&[&tickets]),
            &sha3_256(&[&seen]),
            &sha3_256(&[&key]),
        ])
    }
}

/// A proposer's signature on a block of its slot. Two of them with
/// different roots are the proposer's equivocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHeader {
    pub slot: u64,
    pub proposer: u32,
    pub root: Hash,
    pub signature: Vec<u8>,
}

const HEADER: &[u8] = b"ef/header";

impl SignedHeader {
    fn digest(slot: u64, proposer: u32, root: &Hash) -> Hash {
        sha3_256(&[HEADER, &slot.to_le_bytes(), &proposer.to_le_bytes(), root])
    }
    pub fn sign(block: &Block, key: &SigningKey) -> Self {
        let root = block.hash();
        Self {
            slot: block.slot,
            proposer: block.proposer,
            root,
            signature: key.sign(HEADER, &Self::digest(block.slot, block.proposer, &root)),
        }
    }
    pub fn verify(&self, key: &VerifyKey) -> bool {
        key.verify(
            HEADER,
            &Self::digest(self.slot, self.proposer, &self.root),
            &self.signature,
        )
    }
}

/// Two blocks of one proposer in one slot.
pub struct ProposerEquivocation(pub SignedHeader, pub SignedHeader);

impl ProposerEquivocation {
    pub fn verify(&self, key: &VerifyKey) -> bool {
        self.0.slot == self.1.slot
            && self.0.proposer == self.1.proposer
            && self.0.root != self.1.root
            && self.0.verify(key)
            && self.1.verify(key)
    }
}

/// Why a block is not added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// The block's parent is not in the tree.
    UnknownParent,
    /// The block's slot is not after its parent's.
    NotLater,
}

/// Every block anyone has produced.
pub struct Chain {
    blocks: BTreeMap<Hash, Block>,
    /// Blocks whose payload was rejected: their tickets are void.
    pub rejected: BTreeSet<Hash>,
    pub genesis: Hash,
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}

impl Chain {
    pub fn new() -> Self {
        let genesis = Block {
            slot: 0,
            parent: [0; 32],
            proposer: 0,
            tickets: vec![],
            seen: None,
            key: KeyPart::None,
        };
        let hash = genesis.hash();
        Self {
            blocks: BTreeMap::from([(hash, genesis)]),
            rejected: BTreeSet::new(),
            genesis: hash,
        }
    }

    /// Add a block on a known parent in a later slot. Any other block is refused and the tree
    /// is unchanged.
    pub fn add(&mut self, block: Block) -> Result<Hash, BlockError> {
        let parent = self
            .blocks
            .get(&block.parent)
            .ok_or(BlockError::UnknownParent)?;
        if block.slot <= parent.slot {
            return Err(BlockError::NotLater);
        }
        let hash = block.hash();
        self.blocks.insert(hash, block);
        Ok(hash)
    }

    pub fn get(&self, hash: &Hash) -> Option<&Block> {
        self.blocks.get(hash)
    }

    /// The chain that ends at `head`, newest first.
    pub fn ancestors(&self, head: Hash) -> impl Iterator<Item = (Hash, &Block)> {
        let mut at = Some(head);
        std::iter::from_fn(move || {
            let h = at?;
            let b = self.blocks.get(&h)?;
            at = (h != self.genesis).then_some(b.parent);
            Some((h, b))
        })
    }

    /// Is `block` on the chain that ends at `head`?
    pub fn contains(&self, head: Hash, block: Hash) -> bool {
        self.ancestors(head).any(|(h, _)| h == block)
    }

    /// The child of `block` on the chain that ends at `head`: B[n+1] for
    /// B[n], whatever slots were missed between them.
    pub fn child_on(&self, head: Hash, block: Hash) -> Option<Hash> {
        self.ancestors(head)
            .find(|(_, b)| b.parent == block)
            .map(|(h, _)| h)
    }

    pub fn at_slot(&self, head: Hash, slot: u64) -> Option<Hash> {
        self.ancestors(head)
            .find(|(_, b)| b.slot == slot)
            .map(|(h, _)| h)
    }

    /// One state per slot in `from..=to` on the chain that ends at `head`.
    pub fn history(&self, head: Hash, from: u64, to: u64) -> Vec<SlotState> {
        (from..=to)
            .map(|slot| match self.at_slot(head, slot) {
                None => SlotState::Missed,
                Some(h) if self.rejected.contains(&h) => SlotState::Rejected,
                Some(h) => match self.blocks[&h].key {
                    KeyPart::Refused { .. } => SlotState::Refused,
                    _ => SlotState::Good,
                },
            })
            .collect()
    }
}

/// What a ciphertext is sealed under and what its signature covers: the
/// ticket-carrying block, the ticket's place in it and the ticket.
pub fn context(block: &Hash, index: u32, ticket: &Hash) -> Hash {
    sha3_256(&[b"ef/etx-context", block, &index.to_le_bytes(), ticket])
}

/// An encrypted transaction whose signature names the block: a ciphertext
/// for one ticket of one block, signed by the ticket spending key. It is
/// no encrypted transaction for the same ticket on a fork with another
/// block. `ticketbound` uses it, because its ciphertexts are not sealed to
/// a `pqtr-sched` ticket; `slot` uses that crate's cell and the context
/// check (`slot::admits`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Etx {
    pub block: Hash,
    pub index: u32,
    pub signature: OneTimeSignature,
    pub ciphertext: Vec<u8>,
}

const ETX: &[u8] = b"ef/etx";

impl Etx {
    fn digest(block: &Hash, index: u32, ticket: &Hash, ciphertext: &[u8]) -> Hash {
        sha3_256(&[
            ETX,
            &context(block, index, ticket),
            &sha3_256(&[ciphertext]),
        ])
    }

    /// Sign with the ticket's one-time key, which is spent.
    pub fn new(
        block: Hash,
        index: u32,
        ticket: &TicketTx,
        key: OneTimeKey,
        ciphertext: Vec<u8>,
    ) -> Self {
        Self {
            block,
            index,
            signature: key.sign(&Self::digest(&block, index, &ticket.id(), &ciphertext)),
            ciphertext,
        }
    }

    /// What a committee member checks before it votes "seen", apart from
    /// the length and the names in the ciphertext's header: the block
    /// exists, the ticket is at that index, and the ticket's spending key
    /// signed this ciphertext for this block.
    pub fn valid(&self, chain: &Chain) -> bool {
        let Some(ticket) = chain
            .get(&self.block)
            .and_then(|b| b.tickets.get(self.index as usize))
        else {
            return false;
        };
        self.signature.verify(
            &ticket.holder,
            &Self::digest(&self.block, self.index, &ticket.id(), &self.ciphertext),
        )
    }
}

/// What the votes of the payload timeliness committee allow for one ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// More than 80% voted seen.
    Must,
    /// At the proposer's choice.
    May,
    /// Fewer than 40% voted seen.
    MustNot,
}

/// The post's strawman rule, with fractions of the committee size, so that
/// an absent vote counts as "not seen". `votes` holds one bitfield per
/// committee member whose vote this party received.
pub fn bounds(committee: usize, tickets: usize, votes: &[Vec<bool>]) -> Vec<Bound> {
    (0..tickets)
        .map(|j| {
            let seen = votes
                .iter()
                .filter(|v| v.get(j).copied().unwrap_or(false))
                .count();
            if 5 * seen > 4 * committee {
                Bound::Must
            } else if 5 * seen < 2 * committee {
                Bound::MustNot
            } else {
                Bound::May
            }
        })
        .collect()
}

/// Whether a party with these votes accepts the bitfield.
pub fn seen_valid(bits: &[bool], bounds: &[Bound]) -> bool {
    bits.len() == bounds.len()
        && bits.iter().zip(bounds).all(|(&b, bound)| match bound {
            Bound::Must => b,
            Bound::MustNot => !b,
            Bound::May => true,
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    Good,
    Missed,
    Rejected,
    Refused,
}

/// The circuit breaker: with too many bad slots in the recent window no
/// new ticket is accepted; with too many in a row every pending encrypted
/// transaction is void and its lane is erased.
#[derive(Clone, Copy, Debug)]
pub struct Breaker {
    pub window: usize,
    pub pause_at: usize,
    pub void_at: usize,
}

impl Breaker {
    pub fn tickets_allowed(&self, history: &[SlotState]) -> bool {
        let recent = &history[history.len().saturating_sub(self.window)..];
        recent.iter().filter(|&&s| s != SlotState::Good).count() < self.pause_at
    }
    pub fn void_pending(&self, history: &[SlotState]) -> bool {
        history
            .iter()
            .rev()
            .take_while(|&&s| s != SlotState::Good)
            .count()
            >= self.void_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two fractions of the strawman rule, at their edges.
    #[test]
    fn vote_bounds_at_the_edges() {
        let votes = |seen: usize| -> Vec<Vec<bool>> { (0..10).map(|v| vec![v < seen]).collect() };
        let bound = |seen| bounds(10, 1, &votes(seen))[0];
        assert_eq!(bound(3), Bound::MustNot);
        assert_eq!(bound(4), Bound::May);
        assert_eq!(bound(8), Bound::May);
        assert_eq!(bound(9), Bound::Must);
        // A vote that never arrived counts as "not seen".
        assert_eq!(bounds(10, 1, &votes(10)[..8])[0], Bound::May);
        assert!(seen_valid(&[true], &[Bound::May]) && seen_valid(&[false], &[Bound::May]));
        assert!(!seen_valid(&[false], &[Bound::Must]) && !seen_valid(&[true], &[Bound::MustNot]));
        assert!(!seen_valid(&[true, true], &[Bound::Must]));
    }

    /// A block from a proposer is another party's: one with an unknown parent, or in a slot
    /// that is not after its parent's, is refused and leaves the tree as it was.
    #[test]
    fn a_block_off_the_tree_or_not_later_is_refused() {
        let mut chain = Chain::new();
        let block = |slot, parent| Block {
            slot,
            parent,
            proposer: 9,
            tickets: vec![],
            seen: None,
            key: KeyPart::None,
        };
        let b1 = chain.add(block(5, chain.genesis)).unwrap();
        assert_eq!(chain.add(block(6, [7; 32])), Err(BlockError::UnknownParent));
        assert_eq!(chain.add(block(5, b1)), Err(BlockError::NotLater));
        assert_eq!(
            chain.add(block(0, chain.genesis)),
            Err(BlockError::NotLater)
        );
        assert_eq!(chain.blocks.len(), 2);
        let b2 = chain.add(block(u64::MAX, b1)).unwrap();
        assert!(chain.contains(b2, b1) && chain.contains(b2, chain.genesis));
    }
}
