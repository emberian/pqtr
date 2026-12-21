use super::{Commitment, Error, Member, PublishedKey, Release, Slot, random, sharing};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, body, sha3_256, shake256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const KEM: usize = 1088;
const WRAP: usize = KEM + 32 + 16;
const TAG: &[u8] = b"pqtr/v1/sched";
const PREFIX: usize = TAG.len() + Slot::LEN;

struct Recipient {
    root: Commitment,
    index: u32,
    key: kem::MlKem768PublicKey,
}

/// An authenticated ordered roster for one slot. Construct once from the
/// expected registry entries and off-chain keys, then reuse across messages.
/// Senders and openers must agree on list order and threshold.
pub struct Access {
    slot: Slot,
    t: usize,
    recipients: Vec<Recipient>,
    positions: BTreeMap<Member, usize>,
    header: Vec<u8>,
}

impl Access {
    pub fn new(
        slot: Slot,
        t: usize,
        members: &[(Commitment, PublishedKey)],
    ) -> Result<Self, Error> {
        let n = members.len();
        if t == 0 || t > n || n > 4096 {
            return Err(Error::InvalidAccess);
        }
        let mut recipients = Vec::with_capacity(n);
        let mut positions = BTreeMap::new();
        let mut keys = BTreeSet::new();
        let mut roster = Vec::with_capacity(68 * n);
        let mut header = TAG.to_vec();
        header.extend(slot.encode());
        header.extend((t as u16).to_le_bytes());
        header.extend((n as u16).to_le_bytes());
        for (i, (c, p)) in members.iter().enumerate() {
            p.verify(c, slot)?;
            if positions.insert(c.member, i).is_some() || !keys.insert(&p.key) {
                return Err(Error::InvalidAccess);
            }
            header.extend(c.member.to_le_bytes());
            roster.extend(c.count.to_le_bytes());
            roster.extend(c.seed_root);
            roster.extend(c.key_root);
            recipients.push(Recipient {
                root: *c,
                index: p.path.index,
                key: p.key.into(),
            });
        }
        header.extend(sha3_256(&[b"pqtr/v1/roster", &roster]));
        Ok(Self {
            slot,
            t,
            recipients,
            positions,
            header,
        })
    }

    fn prefix(&self, ctx: &[u8]) -> Vec<u8> {
        let mut h = self.header.clone();
        h.extend(sha3_256(&[b"pqtr/v1/context", ctx]));
        h
    }

    /// Returns the canonical wire bytes. The body authenticates *all* wraps,
    /// including the ones outside the eventual opening subset.
    pub fn encrypt(&self, ctx: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let key = random()?;
        let n = self.recipients.len();
        let mut shares = sharing::split(&key, n, self.t)?;
        let mut out = self.prefix(ctx);
        let header = sha3_256(&[&out]);
        out.reserve(WRAP * n + body::OVERHEAD + plaintext.len());
        for (i, (recipient, share)) in self.recipients.iter().zip(shares.iter_mut()).enumerate() {
            let coins = random()?;
            let (ct, ss) = kem::encapsulate(&recipient.key, *coins);
            let ss = Zeroizing::new(ss);
            let cipher = self.dem(&ss, i, &header);
            let tag = cipher
                .encrypt_in_place_detached(&Default::default(), ct.as_ref(), share)
                .map_err(|_| Error::ShareAuthentication)?;
            out.extend_from_slice(ct.as_ref());
            out.extend_from_slice(share);
            out.extend_from_slice(&tag);
        }
        let sealed = body::seal(&key, &out, plaintext).map_err(|_| Error::BodyAuthentication)?;
        out.extend(sealed);
        Ok(out)
    }

    fn dem(&self, secret: &[u8; 32], i: usize, header: &Hash) -> ChaCha20Poly1305 {
        let mut key = Zeroizing::new([0; 32]);
        shake256(
            &[
                b"pqtr/v1/wrap",
                secret,
                &self.slot.encode(),
                &(i as u16).to_le_bytes(),
                &self.recipients[i].root.member.to_le_bytes(),
                header,
            ],
            &mut *key,
        );
        ChaCha20Poly1305::new((&*key).into())
    }

    fn unwrap(
        &self,
        i: usize,
        r: &Release,
        header: &Hash,
        wrap: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let recipient = &self.recipients[i];
        r.verify(&recipient.root, self.slot)?;
        if r.path.index != recipient.index {
            return Err(Error::WrongIndex);
        }
        let pair = kem::generate_key_pair(r.seed);
        if pair.public_key().as_ref() != recipient.key.as_ref() {
            return Err(Error::KeyMismatch);
        }
        let ct =
            kem::MlKem768Ciphertext::try_from(&wrap[..KEM]).map_err(|_| Error::InvalidEncoding)?;
        let sk = pair.private_key();
        if !kem::validate_private_key(sk, &ct) {
            return Err(Error::InvalidKey);
        }
        let ss = Zeroizing::new(kem::decapsulate(sk, &ct));
        let mut share = Zeroizing::new([0; 32]);
        share.copy_from_slice(&wrap[KEM..KEM + 32]);
        self.dem(&ss, i, header)
            .decrypt_in_place_detached(
                &Default::default(),
                ct.as_ref(),
                &mut *share,
                wrap[KEM + 32..].into(),
            )
            .map_err(|_| Error::ShareAuthentication)?;
        Ok(share)
    }

    /// Ignore bad or duplicate candidates when a quorum of valid openings
    /// remains. Otherwise report the first failure, or a simple shortfall.
    pub fn decrypt(
        &self,
        ctx: &[u8],
        ciphertext: &[u8],
        releases: &[Release],
    ) -> Result<Vec<u8>, Error> {
        let prefix = self.prefix(ctx);
        let end = prefix.len() + WRAP * self.recipients.len();
        if ciphertext.len() < end + body::OVERHEAD || !ciphertext.starts_with(TAG) {
            return Err(Error::InvalidEncoding);
        }
        if prefix[..PREFIX] != ciphertext[..PREFIX] {
            return Err(Error::WrongSlot);
        }
        if self.header != ciphertext[..self.header.len()] {
            return Err(Error::InvalidAccess);
        }
        if prefix != ciphertext[..prefix.len()] {
            return Err(Error::WrongContext);
        }
        if releases.len() < self.t {
            return Err(Error::InsufficientReleases);
        }
        let header = sha3_256(&[&prefix]);
        let mut points = Zeroizing::new(Vec::with_capacity(self.t));
        let mut seen = vec![false; self.recipients.len()];
        let mut failure = None;
        for r in releases {
            let Some(&i) = self.positions.get(&r.member) else {
                failure.get_or_insert(Error::WrongMember);
                continue;
            };
            if seen[i] {
                failure.get_or_insert(Error::DuplicateRelease);
                continue;
            }
            let start = prefix.len() + WRAP * i;
            match self.unwrap(i, r, &header, &ciphertext[start..start + WRAP]) {
                Ok(share) => {
                    seen[i] = true;
                    points.push(((i + 1) as u16, *share));
                    if points.len() == self.t {
                        break;
                    }
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        if points.len() < self.t {
            return Err(failure.unwrap_or(Error::InsufficientReleases));
        }
        let key = sharing::reconstruct(&points, self.t)?;
        body::open(&key, &ciphertext[..end], &ciphertext[end..]).map_err(|e| match e {
            body::Error::KeyCommitment => Error::KeyCommitment,
            body::Error::Authentication => Error::BodyAuthentication,
        })
    }
}
