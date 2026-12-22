//! Keys per ticket, fetched when the ticket is made.
//!
//! The keys of `slot` are fixed before anyone knows which ticket will sit
//! at an index, so two blocks of one slot share them. Here a member derives
//! a key for the ticket itself: from the secret of a committed window lane
//! and the ticket's hash. The sender asks each member for that key before
//! it submits the ticket, which is not on the critical path, and the member
//! answers with a signed [Stamp]. A member releases the ticket's seed only
//! when that ticket is in the chain it follows with its `etx_seen` bit set
//! in a confirmed child. No other ticket's release opens the ciphertext,
//! on any fork.
//!
//! What this costs against `slot`: every sender talks to every member
//! before it can seal; the answer is signed, not committed ahead; a release
//! is one seed per seen ticket in place of one cover per slot; and a ticket
//! is erased with its window, not alone.
use pqtr_core::{
    Hash, sha3_256, shake256,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::{Access, Commitment, Epoch, Error, Master, PublishedKey, Release, Slot, Tag};
use zeroize::Zeroizing;

/// The chain id of window lanes, apart from the slot lanes of `slot`.
pub const CHAIN_ID: u64 = 2;

/// A window of slots in which a stamped ticket may land. The window's lane
/// is committed ahead; its seed is never released.
pub fn window(index: u64) -> Tag {
    Tag::round(Slot {
        chain_id: CHAIN_ID,
        epoch: 0,
        round: index,
        outcome: 0,
    })
}

/// A member's signed key for one ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub window: u64,
    pub ticket: Hash,
    /// The one-leaf schedule that holds the ticket's key.
    pub commitment: Commitment,
    pub key: PublishedKey,
    pub signature: Vec<u8>,
}

const STAMP: &[u8] = b"ef/stamp";

impl Stamp {
    fn digest(window: u64, ticket: &Hash, c: &Commitment) -> Hash {
        sha3_256(&[
            STAMP,
            &c.member.to_le_bytes(),
            &window.to_le_bytes(),
            ticket,
            &c.root,
        ])
    }

    /// The member signed this schedule for this ticket, and the key is the
    /// schedule's.
    pub fn verify(&self, member: u32, signer: &VerifyKey, ticket: &Hash) -> Result<(), Error> {
        if self.commitment.member != member
            || self.ticket != *ticket
            || !signer.verify(
                STAMP,
                &Self::digest(self.window, &self.ticket, &self.commitment),
                &self.signature,
            )
        {
            return Err(Error::BadSignature);
        }
        self.key.verify(&self.commitment, window(self.window))
    }
}

/// One member of the release committee.
pub struct Stamper {
    pub id: u32,
    master: Master,
    epoch: Epoch,
    signer: SigningKey,
    pub verify: VerifyKey,
}

impl Stamper {
    pub fn new(id: u32, windows: std::ops::Range<u64>) -> Result<Self, Error> {
        let master = Master::generate()?;
        let lanes: Vec<Tag> = windows.map(window).collect();
        let epoch = master.commit(id, &lanes)?;
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| Error::Random)?;
        let (verify, signer) = sig::keygen(&seed);
        Ok(Self {
            id,
            master,
            epoch,
            signer,
            verify,
        })
    }

    /// The ticket's own master and one-leaf schedule: a hash of the
    /// window's seed and the ticket. Fails once the window is erased.
    fn derive(&self, w: u64, ticket: &Hash) -> Result<(Master, Epoch), Error> {
        let lane = self.master.release(&self.epoch, window(w))?;
        let mut secret = Zeroizing::new([0u8; 32]);
        shake256(&[b"ef/ticket-key", &lane.seed, ticket], &mut *secret);
        let master = Master::from_secret(secret);
        let epoch = master.commit(self.id, &[window(w)])?;
        Ok((master, epoch))
    }

    /// Answer a sender's request for a ticket's key.
    pub fn stamp(&self, w: u64, ticket: &Hash) -> Result<Stamp, Error> {
        let (_, epoch) = self.derive(w, ticket)?;
        let commitment = epoch.commitment();
        Ok(Stamp {
            window: w,
            ticket: *ticket,
            commitment,
            key: epoch.publish(window(w))?,
            signature: self
                .signer
                .sign(STAMP, &Stamp::digest(w, ticket, &commitment)),
        })
    }

    /// The ticket's seed. Call only for a ticket that is in the chain this
    /// member follows with its bit set in a confirmed child.
    pub fn release(&self, w: u64, ticket: &Hash) -> Result<Release, Error> {
        let (master, epoch) = self.derive(w, ticket)?;
        master.release(&epoch, window(w))
    }

    /// Erase a window: no key of any ticket stamped in it can be derived
    /// from what this member still holds.
    pub fn close(&mut self, w: u64) {
        self.master.puncture_lane(window(w));
    }

    /// What a thief finds: a copy of the member's whole secret state.
    pub fn stolen(&self) -> Master {
        Master::import(&self.master.export()).expect("own export")
    }
}

/// The policy "t of these members" for a ticket, from their stamps. Each
/// stamp is checked against its member's signing key.
pub fn access(
    t: usize,
    ticket: &Hash,
    members: &[(u32, VerifyKey)],
    stamps: &[Stamp],
) -> Result<Access, Error> {
    if members.len() != stamps.len() || stamps.is_empty() {
        return Err(Error::InvalidAccess);
    }
    let mut pairs = Vec::with_capacity(stamps.len());
    for ((id, key), s) in members.iter().zip(stamps) {
        s.verify(*id, key, ticket)?;
        pairs.push((s.commitment, s.key.clone()));
    }
    Access::threshold(window(stamps[0].window), t, &pairs)
}

/// A member's seed for a ticket whose bit is not set in the finalized
/// chain, with the stamp that names the member. Whether the ticket was
/// seen is the verifier's fact, from the finalized chain.
pub struct LosingRelease {
    pub stamp: Stamp,
    pub release: Release,
}

impl LosingRelease {
    pub fn verify(&self, member: u32, signer: &VerifyKey, seen: bool) -> Result<(), Error> {
        self.stamp.verify(member, signer, &self.stamp.ticket)?;
        self.release
            .verify(&self.stamp.commitment, window(self.stamp.window))?;
        if self.release.key_hash != pqtr_core::keccak(&[&self.stamp.key.key]) {
            return Err(Error::KeyMismatch);
        }
        if seen {
            return Err(Error::NotExcluded);
        }
        Ok(())
    }
}
