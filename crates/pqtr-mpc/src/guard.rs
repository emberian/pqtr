//! A validator's release guard: a write-ahead record of what it has released at each height.
//!
//! [`SignedReleaseVote::sign_after_decision`] signs whenever it is shown a valid certificate. With
//! at most `f` corrupt validators two certificates for one height cannot exist. Beyond `f` they can,
//! and a validator that signs a release vote under each of them has helped to release two keys of
//! one round and is slashable for it. The guard makes an honest validator release at most one
//! outcome per `(chain, epoch, round)`, across restarts: the record is on disk, synced, before the
//! signature exists. If the record cannot be written, nothing is signed.
//!
//! The log is append-only. A record is 96 bytes: chain, epoch, round, outcome, the block hash, and
//! a 32-byte checksum. A short tail (fewer than 96 bytes after the last whole record) is a write
//! that a crash cut off: it is dropped, and its signature was never made. A record of full length
//! that fails its checksum is never dropped, the last one included: it may be a record that was
//! synced and signed under and damaged afterwards, and forgetting it would let the validator sign
//! another outcome at that height. Such a log is unusable and the validator must not sign until an
//! operator has looked at it. (On a file system that can show a file at its new length before the
//! data of an append is written, a crash during an append can leave such a record; that stops the
//! validator, which is the safe side.)
//!
//! The idea and the write-ahead discipline are from the second Carbon lane's uncompiled `signer.rs`
//! (`docs/carbon-mining.md` §1 A11); this version has no signature counter, no way around the guard,
//! creates the file with its final mode, and treats a failed sync as a failed write.
use crate::bft::{CommitCertificate, SignedReleaseVote, ValidatorRoster, ValidatorSigner};
use crate::release::Share;
use pqtr_core::{Hash, Slot, sha3_256};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const RECORD: usize = 96;

#[derive(Debug)]
pub enum GuardError {
    /// The log could not be read or written; nothing was signed.
    Io(io::Error),
    /// A record of full length fails its checksum.
    Damaged { record: usize },
    /// This validator has already released another outcome (or the same outcome on another block)
    /// at this height.
    Conflict { released_outcome: u32, released_block: Hash },
    /// The certificate is not valid.
    BadCertificate,
}

/// The heights at which this validator has released, and what.
pub struct ReleaseGuard {
    path: PathBuf,
    file: File,
    released: BTreeMap<(u64, u64, u64), (u32, Hash)>,
}

fn record(slot: Slot, block: &Hash) -> [u8; RECORD] {
    let mut r = [0u8; RECORD];
    r[..8].copy_from_slice(&slot.chain_id.to_le_bytes());
    r[8..16].copy_from_slice(&slot.epoch.to_le_bytes());
    r[16..24].copy_from_slice(&slot.round.to_le_bytes());
    r[24..28].copy_from_slice(&slot.outcome.to_le_bytes());
    r[32..64].copy_from_slice(block);
    let sum = sha3_256(&[b"pqtr/mpc/v2/release-guard", &r[..64]]);
    r[64..].copy_from_slice(&sum);
    r
}

impl ReleaseGuard {
    /// Open (or create, readable by its owner only) the log at `path` and read what was released.
    pub fn open(path: &Path) -> Result<Self, GuardError> {
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(GuardError::Io)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(GuardError::Io)?;
        let mut released = BTreeMap::new();
        let mut good = 0;
        for (i, r) in bytes.chunks_exact(RECORD).enumerate() {
            let u64_at = |at: usize| u64::from_le_bytes(r[at..at + 8].try_into().unwrap());
            let slot = Slot { chain_id: u64_at(0), epoch: u64_at(8), round: u64_at(16), outcome: u32::from_le_bytes(r[24..28].try_into().unwrap()) };
            let block: Hash = r[32..64].try_into().unwrap();
            if record(slot, &block)[..] != r[..] {
                return Err(GuardError::Damaged { record: i });
            }
            released.insert((slot.chain_id, slot.epoch, slot.round), (slot.outcome, block));
            good += 1;
        }
        // Drop a short tail (a write that never finished), so that the next record starts on a
        // record boundary.
        if bytes.len() != good * RECORD {
            file.set_len((good * RECORD) as u64).map_err(GuardError::Io)?;
            file.sync_all().map_err(GuardError::Io)?;
        }
        // The file's directory entry must be durable too before the first record counts.
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            File::open(dir).and_then(|d| d.sync_all()).map_err(GuardError::Io)?;
        }
        Ok(Self { path: path.to_path_buf(), file, released })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What this validator released at the height of `slot`, if anything.
    pub fn released(&self, slot: Slot) -> Option<(u32, Hash)> {
        self.released.get(&(slot.chain_id, slot.epoch, slot.round)).copied()
    }

    /// Record that this validator releases `slot` on `block`, durably, or say why it must not.
    /// Releasing the same outcome on the same block again is allowed and writes nothing.
    fn admit(&mut self, slot: Slot, block: &Hash) -> Result<(), GuardError> {
        match self.released(slot) {
            Some((outcome, b)) if outcome == slot.outcome && b == *block => return Ok(()),
            Some((released_outcome, released_block)) => return Err(GuardError::Conflict { released_outcome, released_block }),
            None => {}
        }
        self.file.write_all(&record(slot, block)).map_err(GuardError::Io)?;
        self.file.sync_all().map_err(GuardError::Io)?;
        self.released.insert((slot.chain_id, slot.epoch, slot.round), (slot.outcome, *block));
        Ok(())
    }

    /// Sign a release vote under `cert`, after recording the release. This is the only way to sign
    /// through the guard, and the record is written before the signature is made.
    pub fn sign_release(&mut self, signer: &ValidatorSigner, roster: &ValidatorRoster, n: usize, cert: &CommitCertificate, share: &Share) -> Result<SignedReleaseVote, GuardError> {
        if !cert.verify(roster, n) {
            return Err(GuardError::BadCertificate);
        }
        self.admit(cert.decided_slot, &cert.finalized_block_hash)?;
        SignedReleaseVote::sign_after_decision(signer, roster, n, cert, share).ok_or(GuardError::BadCertificate)
    }
}
