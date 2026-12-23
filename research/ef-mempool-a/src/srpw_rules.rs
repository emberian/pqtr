//! The consensus rules of the Construction S binding that are about the chain alone: which
//! ticket blocks keep their tickets, which batches a payload must execute and in what
//! order, and which refusals a block may count. Nothing here touches a key.
//!
//! Names follow the post, shifted by one so that the ticket block is B_0: B_0 carries
//! tickets, B_1 is the next block on the chain and carries `etx_seen` for B_0 in its
//! beacon part, and the payload of B_2, the block after B_1, executes the opened batch
//! of B_0.
//!
//! **Slot adjacency ([succession]).** The two transitions are not alike. Slots missed between
//! B_1 and B_2 execute nothing, so they are skipped. Slots missed between B_0 and B_1 are
//! the window of the post's fourth reorganisation case: members release for B_0 on a fork
//! where B_1 came at once, and the proposer of a later slot builds a sibling B_1' on B_0,
//! having read the plaintexts, and chooses its bitfield and its own transactions with
//! that knowledge. The rule closes the window on every fork: B_1 must be the block of
//! slot(B_0) + 1. On a chain whose next block after B_0 is later than that, the tickets
//! of B_0 are void at consensus and every reservation is returned in full, no member
//! releases, and no transaction of B_0 executes, so there is nothing to run in front of
//! and nothing reverts.
//!
//! **Two batches after a rejected payload ([due]).** A block's bitfield is in its beacon
//! part and the batch it executes is in its payload. When the beacon part of B_1 is
//! confirmed and its payload is rejected, the bitfield for B_0 stands and members release
//! for B_0, while the batch of B_{-1}, whose keys are public since B_0 was confirmed, was
//! not executed. The payload of the next block must then execute the batch of B_{-1} and
//! the batch of B_0, in that order, before any ordinary transaction: both plaintexts are
//! known, and an ordinary transaction ahead of either would be a front-run.
//!
//! **Refusals name the block they were made at ([BoundRefusal]).** A refusal means "no key
//! as of this head". A refusal that named only the ticket block could be shown again in
//! any later block, after its signers had released, to keep a batch from executing. A
//! refusal here signs its anchor, the block its signer followed, and a payload may count
//! it only if that anchor is the payload's parent. The refusals made at a block whose
//! payload was then rejected are spent with it.
use crate::{chain::Chain, slot::Reason};
use pqtr_core::{
    Hash, sha3_256,
    sig::{SigningKey, VerifyKey},
};
use std::collections::{BTreeMap, BTreeSet};

/// What the chain that ends at `head` says of the tickets of one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Succession {
    /// No block follows the ticket block on this chain yet.
    Pending,
    /// The next block is in the next slot: its bitfield decides which tickets open.
    Adjacent { child: Hash },
    /// The next block skipped a slot: the tickets are void and refunded in full.
    VoidRefunded { child: Hash },
}

/// What follows `block` on the chain that ends at `head`, or None if `block` is not on it.
pub fn succession(chain: &Chain, head: Hash, block: Hash) -> Option<Succession> {
    let b = chain.get(&block)?;
    if !chain.contains(head, block) {
        return None;
    }
    Some(match chain.child_on(head, block) {
        None => Succession::Pending,
        Some(child) => {
            let c = chain.get(&child).expect("a child is a block");
            if b.slot.checked_add(1) == Some(c.slot) {
                Succession::Adjacent { child }
            } else {
                Succession::VoidRefunded { child }
            }
        }
    })
}

/// A member's signed "no key as of `anchor`" for the tickets of `block`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundRefusal {
    pub member: u32,
    /// The ticket block.
    pub block: Hash,
    /// The head the member followed when it refused. A payload counts this refusal only
    /// if `anchor` is the payload's parent.
    pub anchor: Hash,
    pub reason: Reason,
    pub signature: Vec<u8>,
}

const REFUSAL: &[u8] = b"ef/v1/srpw-refusal";

impl BoundRefusal {
    fn digest(member: u32, block: &Hash, anchor: &Hash, reason: Reason) -> Hash {
        sha3_256(&[
            REFUSAL,
            &member.to_le_bytes(),
            block,
            anchor,
            &[reason as u8],
        ])
    }

    pub fn sign(member: u32, block: Hash, anchor: Hash, reason: Reason, key: &SigningKey) -> Self {
        Self {
            member,
            block,
            anchor,
            reason,
            signature: key.sign(REFUSAL, &Self::digest(member, &block, &anchor, reason)),
        }
    }

    pub fn verify(&self, key: &VerifyKey) -> bool {
        key.verify(
            REFUSAL,
            &Self::digest(self.member, &self.block, &self.anchor, self.reason),
            &self.signature,
        )
    }
}

/// Whether `refusals` are more than `n - t` distinct members' valid refusals of `block`
/// made at `anchor`: more than the committee can lose and still open, so fewer than `t`
/// members can have released.
pub fn refused(
    members: &[(u32, VerifyKey)],
    t: usize,
    block: &Hash,
    anchor: &Hash,
    refusals: &[BoundRefusal],
) -> bool {
    let signers: BTreeSet<u32> = refusals
        .iter()
        .filter(|r| {
            r.block == *block
                && r.anchor == *anchor
                && members
                    .iter()
                    .any(|(id, key)| *id == r.member && r.verify(key))
        })
        .map(|r| r.member)
        .collect();
    signers.len() > members.len().saturating_sub(t)
}

/// One step of an execution payload, in execution order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The opened batch of a ticket block, in ticket order: None for a void ticket.
    Batch {
        block: Hash,
        transactions: Vec<(u32, Option<Vec<u8>>)>,
    },
    /// The batch of `block` is not opened now: enough members refused at this payload's
    /// parent. The batch stays due.
    Refused {
        block: Hash,
        refusals: Vec<BoundRefusal>,
    },
    /// A transaction that never was in the encrypted mempool.
    Ordinary(Vec<u8>),
}

/// The execution payload of a block, as far as the encrypted mempool is concerned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Payload {
    pub steps: Vec<Step>,
}

impl Payload {
    fn executed(&self) -> BTreeSet<Hash> {
        self.steps
            .iter()
            .filter_map(|s| match s {
                Step::Batch { block, .. } => Some(*block),
                _ => None,
            })
            .collect()
    }
}

/// The accepted payloads, by block. A block in `Chain::rejected` has a beacon part and
/// no payload that counts, whatever is recorded here.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    payloads: BTreeMap<Hash, Payload>,
}

impl Ledger {
    pub fn payload(&self, block: &Hash) -> Option<&Payload> {
        self.payloads.get(block)
    }

    /// Record the payload of `block` after it passed [check_order] and the opening of
    /// each of its batches was verified.
    pub fn record(&mut self, block: Hash, payload: Payload) {
        self.payloads.insert(block, payload);
    }
}

/// The ticket block whose batch a payload built on `parent` executes in the ordinary
/// course: the parent of `parent`, if `parent` is the block of the next slot, carries a
/// bitfield for it with a bit set, and its own payload, where its tickets are, was not
/// rejected.
fn regular(chain: &Chain, parent: Hash) -> Option<Hash> {
    let p = chain.get(&parent)?;
    let seen = p.seen.as_ref()?;
    let g = chain.get(&p.parent)?;
    (parent != chain.genesis
        && seen.block == p.parent
        && g.slot.checked_add(1) == Some(p.slot)
        && seen.bits.iter().any(|&b| b)
        && !chain.rejected.contains(&p.parent))
    .then_some(p.parent)
}

/// The ticket blocks whose batch the payload of a block built on `parent` must deal with
/// before anything else, oldest first: those that were due to the payload of `parent`
/// and that it did not execute (it was rejected, or it carried a refusal), then the
/// ordinary one. A block that is neither rejected nor recorded in the ledger is taken to
/// have executed what was due to it.
pub fn due(chain: &Chain, ledger: &Ledger, parent: Hash) -> Vec<Hash> {
    let Some(p) = chain.get(&parent) else {
        return vec![];
    };
    let mut out = Vec::new();
    if parent != chain.genesis {
        let rejected = chain.rejected.contains(&parent);
        match ledger.payload(&parent) {
            None if !rejected => {}
            recorded => {
                let executed = match recorded {
                    Some(payload) if !rejected => payload.executed(),
                    _ => BTreeSet::new(),
                };
                out = due(chain, ledger, p.parent);
                out.retain(|b| !executed.contains(b));
            }
        }
    }
    out.extend(regular(chain, parent));
    out
}

/// Why the steps of a payload are not what its place on the chain requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderError {
    /// The payload's parent is not a block.
    UnknownParent,
    /// A batch that is not due, or not due yet: an older one comes first.
    NotDue(Hash),
    /// An ordinary transaction, or the end of the payload, before this due batch.
    Missing(Hash),
    /// A refusal made at another block than the payload's parent.
    StaleRefusal { block: Hash, member: u32 },
    /// Not more than n - t valid refusals of this batch at the payload's parent.
    NoQuorum(Hash),
}

/// Check the order of a payload built on `parent`: every due batch, oldest first, each
/// either executed or refused by a quorum at `parent`, and only then ordinary
/// transactions. Returns the batches the payload executes, in order; their openings are
/// the caller's to verify.
pub fn check_order(
    chain: &Chain,
    ledger: &Ledger,
    parent: Hash,
    payload: &Payload,
    members: &[(u32, VerifyKey)],
    t: usize,
) -> Result<Vec<Hash>, OrderError> {
    if chain.get(&parent).is_none() {
        return Err(OrderError::UnknownParent);
    }
    let dues = due(chain, ledger, parent);
    let mut next = 0usize;
    let mut executes = Vec::new();
    for step in &payload.steps {
        match step {
            Step::Batch { block, .. } => {
                if dues.get(next) != Some(block) {
                    return Err(OrderError::NotDue(*block));
                }
                executes.push(*block);
                next += 1;
            }
            Step::Refused { block, refusals } => {
                if dues.get(next) != Some(block) {
                    return Err(OrderError::NotDue(*block));
                }
                if let Some(stale) = refusals
                    .iter()
                    .find(|r| r.anchor != parent || r.block != *block)
                {
                    return Err(OrderError::StaleRefusal {
                        block: *block,
                        member: stale.member,
                    });
                }
                if !refused(members, t, block, &parent, refusals) {
                    return Err(OrderError::NoQuorum(*block));
                }
                next += 1;
            }
            Step::Ordinary(_) => {
                if let Some(missing) = dues.get(next) {
                    return Err(OrderError::Missing(*missing));
                }
            }
        }
    }
    match dues.get(next) {
        Some(missing) => Err(OrderError::Missing(*missing)),
        None => Ok(executes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{Block, KeyPart, Seen, TicketTx};
    use pqtr_core::sig;

    fn ticket(n: u64) -> TicketTx {
        TicketTx {
            commitment: [n as u8; 32],
            holder: [7; 32],
            nonce: n,
        }
    }

    /// A block at `slot` on `parent` with `tickets` tickets, carrying a full bitfield for
    /// its parent when `seen` is set.
    fn add(chain: &mut Chain, slot: u64, parent: Hash, tickets: u64, seen: bool) -> Hash {
        let bits = chain.get(&parent).unwrap().tickets.len();
        chain
            .add(Block {
                slot,
                parent,
                proposer: slot as u32,
                tickets: (0..tickets)
                    .map(|j| ticket(slot.wrapping_mul(100) + j))
                    .collect(),
                seen: seen.then(|| Seen {
                    block: parent,
                    bits: vec![true; bits],
                }),
                key: KeyPart::None,
            })
            .unwrap()
    }

    fn batch(block: Hash) -> Step {
        Step::Batch {
            block,
            transactions: vec![(0, Some(b"tx".to_vec()))],
        }
    }

    #[test]
    fn the_succession_is_adjacent_only_for_the_next_slot() {
        let mut chain = Chain::new();
        let g = chain.genesis;
        let b0 = add(&mut chain, 10, g, 1, false);
        assert_eq!(succession(&chain, b0, b0), Some(Succession::Pending));
        let b1 = add(&mut chain, 11, b0, 0, true);
        let late = add(&mut chain, 13, b0, 0, true);
        assert_eq!(
            succession(&chain, b1, b0),
            Some(Succession::Adjacent { child: b1 })
        );
        assert_eq!(
            succession(&chain, late, b0),
            Some(Succession::VoidRefunded { child: late })
        );
        // The second transition may skip slots: the batch of b0 is due to a block built
        // on b1 at any later slot, and on the late fork nothing is due at all.
        let ledger = Ledger::default();
        assert_eq!(due(&chain, &ledger, b1), vec![b0]);
        assert_eq!(due(&chain, &ledger, late), Vec::<Hash>::new());
        let far = add(&mut chain, 19, b1, 0, false);
        assert_eq!(
            succession(&chain, far, b1),
            Some(Succession::VoidRefunded { child: far })
        );
        assert_eq!(succession(&chain, far, late), None);
        // A block at the last slot has no next slot.
        let end = add(&mut chain, u64::MAX, g, 1, false);
        assert_eq!(succession(&chain, end, end), Some(Succession::Pending));
    }

    #[test]
    fn a_rejected_payload_leaves_two_batches_due_in_order_before_ordinary_ones() {
        let mut chain = Chain::new();
        let g = chain.genesis;
        let members: Vec<(u32, VerifyKey)> = vec![];
        let mut ledger = Ledger::default();
        let bm1 = add(&mut chain, 9, g, 1, false);
        let b0 = add(&mut chain, 10, bm1, 1, true);
        ledger.record(b0, Payload::default());
        let b1 = add(&mut chain, 11, b0, 0, true);
        // The payload of b1 was due the batch of bm1 and is rejected.
        assert_eq!(due(&chain, &ledger, b0), vec![bm1]);
        chain.rejected.insert(b1);
        assert_eq!(due(&chain, &ledger, b1), vec![bm1, b0]);

        let ok = Payload {
            steps: vec![batch(bm1), batch(b0), Step::Ordinary(b"swap".to_vec())],
        };
        assert_eq!(
            check_order(&chain, &ledger, b1, &ok, &members, 1),
            Ok(vec![bm1, b0])
        );
        let swapped = Payload {
            steps: vec![batch(b0), batch(bm1)],
        };
        assert_eq!(
            check_order(&chain, &ledger, b1, &swapped, &members, 1),
            Err(OrderError::NotDue(b0))
        );
        let front_run = Payload {
            steps: vec![Step::Ordinary(b"front".to_vec()), batch(bm1), batch(b0)],
        };
        assert_eq!(
            check_order(&chain, &ledger, b1, &front_run, &members, 1),
            Err(OrderError::Missing(bm1))
        );
        let between = Payload {
            steps: vec![batch(bm1), Step::Ordinary(b"mid".to_vec()), batch(b0)],
        };
        assert_eq!(
            check_order(&chain, &ledger, b1, &between, &members, 1),
            Err(OrderError::Missing(b0))
        );
        let short = Payload {
            steps: vec![batch(bm1)],
        };
        assert_eq!(
            check_order(&chain, &ledger, b1, &short, &members, 1),
            Err(OrderError::Missing(b0))
        );
        let twice = Payload {
            steps: vec![batch(bm1), batch(b0), batch(b0)],
        };
        assert_eq!(
            check_order(&chain, &ledger, b1, &twice, &members, 1),
            Err(OrderError::NotDue(b0))
        );

        // Once a block built on b1 executed both, nothing is carried further; a second
        // rejection in a row carries all of it.
        let b2 = add(&mut chain, 14, b1, 0, false);
        ledger.record(b2, ok);
        assert_eq!(due(&chain, &ledger, b2), Vec::<Hash>::new());
        chain.rejected.insert(b2);
        assert_eq!(due(&chain, &ledger, b2), vec![bm1, b0]);
    }

    #[test]
    fn a_refusal_counts_only_at_the_block_it_was_made_at() {
        let mut chain = Chain::new();
        let g = chain.genesis;
        let keys: Vec<_> = (0..4u8).map(|i| sig::keygen(&[0x40 + i; 32])).collect();
        let members: Vec<(u32, VerifyKey)> = keys
            .iter()
            .enumerate()
            .map(|(i, (v, _))| (i as u32, v.clone()))
            .collect();
        let t = 3;
        let mut ledger = Ledger::default();
        let b0 = add(&mut chain, 10, g, 1, false);
        let b1 = add(&mut chain, 11, b0, 0, true);
        ledger.record(b1, Payload::default());
        let at = |anchor: Hash, who: std::ops::Range<usize>| -> Vec<BoundRefusal> {
            who.map(|i| BoundRefusal::sign(i as u32, b0, anchor, Reason::NotConfirmed, &keys[i].1))
                .collect()
        };
        // Two of four refuse at b1: more than n - t = 1, so a block built on b1 may carry
        // the refusal, and the batch stays due.
        let made_at_b1 = at(b1, 0..2);
        let refuse = |refusals: &[BoundRefusal]| Payload {
            steps: vec![Step::Refused {
                block: b0,
                refusals: refusals.to_vec(),
            }],
        };
        assert_eq!(
            check_order(&chain, &ledger, b1, &refuse(&made_at_b1), &members, t),
            Ok(vec![])
        );
        assert_eq!(
            check_order(&chain, &ledger, b1, &refuse(&made_at_b1[..1]), &members, t),
            Err(OrderError::NoQuorum(b0))
        );
        let b2 = add(&mut chain, 12, b1, 0, false);
        ledger.record(b2, refuse(&made_at_b1));
        assert_eq!(due(&chain, &ledger, b2), vec![b0]);

        // The same refusals in a block built on b2: refused, whether b2's payload stood
        // or was rejected. Fresh ones made at b2 count.
        for reject in [false, true] {
            if reject {
                chain.rejected.insert(b2);
            }
            assert_eq!(
                check_order(&chain, &ledger, b2, &refuse(&made_at_b1), &members, t),
                Err(OrderError::StaleRefusal {
                    block: b0,
                    member: 0
                })
            );
            assert_eq!(
                check_order(&chain, &ledger, b2, &refuse(&at(b2, 1..3)), &members, t),
                Ok(vec![])
            );
        }
        // A signature does not carry over to another anchor, ticket block or member.
        let mut moved = made_at_b1.clone();
        for r in &mut moved {
            r.anchor = b2;
        }
        assert_eq!(
            check_order(&chain, &ledger, b2, &refuse(&moved), &members, t),
            Err(OrderError::NoQuorum(b0))
        );
        assert!(!refused(&members, t, &b1, &b1, &made_at_b1));
        // Asked directly, the quorum at b1 is no quorum at b2.
        assert!(!refused(&members, t, &b0, &b2, &made_at_b1));
        let mut same_member = made_at_b1.clone();
        same_member[1] = same_member[0].clone();
        assert!(!refused(&members, t, &b0, &b1, &same_member));
        assert!(refused(&members, t, &b0, &b1, &made_at_b1));
    }
}
