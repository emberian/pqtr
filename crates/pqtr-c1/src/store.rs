//! Stable storage for one validator: the records it must not lose across a restart.
//!
//! The store is `pqtr_core::durable`'s, the one facility for a record that must be durable
//! before the message that depends on it leaves: [`MemStore`] in memory (the simulator, and
//! tests that kill a validator at every write and build it again from the same records) and
//! [`FileStore`], one file per record in a directory (written to a temporary file, synced,
//! renamed over the old one, which is kept under a second name until then, the directory
//! synced, and the old one scrubbed only after the rename). This module names the records.
//!
//! The validator writes every record synchronously, inside the call that makes the message the
//! record protects, and returns the message only after `put` has returned. So when a driver
//! sends a message, every record it depends on is on stable storage. A `put` that fails stops
//! the validator for good: it sends nothing more ([`crate::validator::Halt::Storage`]).
//!
//! What is kept, and why (`Validator::recover` reads it back):
//!
//! | Record | Written | Protects |
//! |---|---|---|
//! | [`Key::KeyShare`] | end of the DKG, before `vk` is signed; again with the master key | the long-term share and the master key |
//! | [`Key::Genesis`] | when the chain state is created | the start of the chain state |
//! | [`Key::Block`]`(h)` | when `h` is decided, before the block is applied | the chain state, a function of the blocks |
//! | [`Key::Consensus`] | before any vote or proposal leaves | the lock and the last round signed in: no second vote in a round |
//! | [`Key::Ratchets`] | at first start, before any envelope key is derived (`Validator::ingest_keys`); whenever a window closes or the incoming states move on, before anything after it leaves | the envelope-key ratchets (`usable.md` E2): a restart resumes from the index reached, never from the epoch's roots, which the key file then no longer holds |
//! | [`Key::Pool`]`(p)` | when a pool is installed, bound to an identity (before ω), consumed (before ζ, which erases the share) | one identity per pool, erasure |
//! | [`Key::Partial`]`(p)` | when a pool closes without every share, and as late envelopes complete it | the shares held so far |
//! | [`Key::Echo`]`(p)` | before the echo leaves | one echo per pool, ever |
//! | [`Key::Pre`]`(h, p)`, [`Key::Rel`]`(h, p)` | before ω or ζ leaves | the message, sent again after a restart (Rule 8) |
//! | [`Key::Evidence`]`(k)` | when evidence is found | fault records |
//! | [`Key::Dealt`]`(p)` | in round 1 of Prep session `p`, before the header is returned; removed when the pool is consumed here | the dealing's header and committed envelopes, which answer complaints and requests again (`usable.md` E1: the dealing cannot be made again) |
//!
//! Erasure. Replacing a pool record by its consumed form removes the share from the record, and
//! replacing the ratchet record removes the states below the new index. What that reaches on
//! the medium is said in `pqtr_core::durable`: the old file is overwritten with zeros after the
//! new one has replaced it, which reaches a file system that writes in place and not a
//! copy-on-write one or a flash translation layer. A deployment that needs these values gone
//! from the medium (adaptive security) keeps the records on storage that erases, or encrypts
//! them under a key it destroys.

pub use pqtr_core::durable::{Name, Step, Store};

/// A validator's records in memory.
pub type MemStore = pqtr_core::durable::MemStore<Key>;
/// A validator's records in a directory.
pub type FileStore = pqtr_core::durable::FileStore<Key>;

/// The name of one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    KeyShare,
    Genesis,
    /// The decision certificate of a height.
    Block(u64),
    Consensus,
    Pool(u64),
    Partial(u64),
    Echo(u64),
    /// This validator's ω for `(height, pool)`.
    Pre(u64, u64),
    /// This validator's ζ for `(height, pool)`.
    Rel(u64, u64),
    Evidence(u64),
    /// This validator's dealing in Prep session `p`: header and committed envelopes.
    Dealt(u64),
    /// The envelope-key ratchet states, outgoing and incoming.
    Ratchets,
}

impl Name for Key {
    /// The file name of the record.
    fn name(&self) -> String {
        match self {
            Key::KeyShare => "key-share".into(),
            Key::Genesis => "genesis".into(),
            Key::Block(h) => format!("block-{h:020}"),
            Key::Consensus => "consensus".into(),
            Key::Pool(p) => format!("pool-{p:020}"),
            Key::Partial(p) => format!("partial-{p:020}"),
            Key::Echo(p) => format!("echo-{p:020}"),
            Key::Pre(h, p) => format!("pre-{h:020}-{p:020}"),
            Key::Rel(h, p) => format!("rel-{h:020}-{p:020}"),
            Key::Evidence(k) => format!("evidence-{k:020}"),
            Key::Dealt(p) => format!("dealt-{p:020}"),
            Key::Ratchets => "ratchets".into(),
        }
    }

    /// The key a file name stands for. Names of other files are `None`.
    fn parse(name: &str) -> Option<Self> {
        let num = |s: &str| -> Option<u64> {
            (s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse().ok())
                .flatten()
        };
        let two = |s: &str| -> Option<(u64, u64)> {
            let (a, b) = s.split_once('-')?;
            Some((num(a)?, num(b)?))
        };
        Some(match name {
            "key-share" => Key::KeyShare,
            "genesis" => Key::Genesis,
            "consensus" => Key::Consensus,
            "ratchets" => Key::Ratchets,
            _ => {
                let (kind, rest) = name.split_once('-')?;
                match kind {
                    "block" => Key::Block(num(rest)?),
                    "pool" => Key::Pool(num(rest)?),
                    "partial" => Key::Partial(num(rest)?),
                    "echo" => Key::Echo(num(rest)?),
                    "pre" => {
                        let (h, p) = two(rest)?;
                        Key::Pre(h, p)
                    }
                    "rel" => {
                        let (h, p) = two(rest)?;
                        Key::Rel(h, p)
                    }
                    "evidence" => Key::Evidence(num(rest)?),
                    "dealt" => Key::Dealt(num(rest)?),
                    _ => return None,
                }
            }
        })
    }
}
