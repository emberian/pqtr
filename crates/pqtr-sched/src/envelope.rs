//! Envelope: every random choice after the message key K is a function of
//! K and the header digest, so an opener who reconstructs K re-encrypts the
//! whole ciphertext and compares bytes. Any qualified set of valid releases
//! therefore yields the same plaintext or the same error.
//!
//! A ciphertext may name a recipient: one extra ML-KEM ciphertext to the
//! recipient's key, with fresh coins, and a body key derived from both K and
//! the recipient's shared secret. Anyone holding the releases can still
//! check the policy layer; only the recipient opens the body.
use super::{Error, Release, random};
use crate::policy::{Compiled, Formula, Roster, RosterName};
use crate::schedule::{Commitment, Member, PublicKey, PublishedKey};
use crate::sharing::Word;
use crate::tag::Tag;
use crate::tickets::Ticket;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, body, sha3_256, shake256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const KEM: usize = 1088;
const WRAP: usize = KEM + 32;
const TAG: &[u8] = b"pqtr/v2/sched";
const MAX_ROSTERS: usize = 255;
const PUBLIC: u8 = 0;
const TO_RECIPIENT: u8 = 1;

pub(crate) mod sealed {
    pub trait Sealed {}
    impl<D: Sealed + ?Sized> Sealed for &D {}
}

/// What a member publishes to open its wraps: a slot seed ([Release]) or,
/// for a ticketed tag, a cover of the included tickets
/// ([crate::TicketRelease]). A policy whose rosters need both kinds opens
/// with a list of `&dyn Disclosure`.
pub trait Disclosure: sealed::Sealed {
    #[doc(hidden)]
    fn member(&self) -> Member;
    #[doc(hidden)]
    fn tag(&self) -> Tag;
    /// The hash-only checks against one roster position.
    #[doc(hidden)]
    fn check_at(&self, c: &Commitment, tag: Tag, ticket: Option<Ticket>) -> Result<(), Error>;
    /// The key generation seed offered for a position that passed
    /// `check_at` and whose policy key has this hash.
    #[doc(hidden)]
    fn seed_at(
        &self,
        ticket: Option<Ticket>,
        key_hash: &Hash,
    ) -> Result<Zeroizing<[u8; 64]>, Error>;
    /// The key pair offered for such a position: regenerated from the
    /// seed, unless the disclosure carries a decapsulation key
    /// ([crate::KeyOpening]). Whatever this returns, the position opens
    /// only if its encapsulation key is the policy's, byte for byte.
    #[doc(hidden)]
    fn pair_at(
        &self,
        ticket: Option<Ticket>,
        key_hash: &Hash,
    ) -> Result<kem::MlKem768KeyPair, Error> {
        Ok(kem::generate_key_pair(*self.seed_at(ticket, key_hash)?))
    }
}

impl<D: Disclosure + ?Sized> Disclosure for &D {
    fn member(&self) -> Member {
        (**self).member()
    }
    fn tag(&self) -> Tag {
        (**self).tag()
    }
    fn check_at(&self, c: &Commitment, tag: Tag, ticket: Option<Ticket>) -> Result<(), Error> {
        (**self).check_at(c, tag, ticket)
    }
    fn seed_at(&self, t: Option<Ticket>, key_hash: &Hash) -> Result<Zeroizing<[u8; 64]>, Error> {
        (**self).seed_at(t, key_hash)
    }
    fn pair_at(&self, t: Option<Ticket>, key_hash: &Hash) -> Result<kem::MlKem768KeyPair, Error> {
        (**self).pair_at(t, key_hash)
    }
}

impl sealed::Sealed for Release {}

impl Disclosure for Release {
    fn member(&self) -> Member {
        self.member
    }
    fn tag(&self) -> Tag {
        self.tag
    }
    fn check_at(&self, c: &Commitment, tag: Tag, ticket: Option<Ticket>) -> Result<(), Error> {
        // A ticketed tag has no slot seed.
        if ticket.is_some() {
            return Err(Error::WrongSlot);
        }
        self.verify(c, tag)
    }
    /// A verified release with another key hash is DuplicateSlot evidence.
    fn seed_at(&self, _: Option<Ticket>, key_hash: &Hash) -> Result<Zeroizing<[u8; 64]>, Error> {
        if self.key_hash != *key_hash {
            return Err(Error::KeyMismatch);
        }
        Ok(Zeroizing::new(self.seed))
    }
}

/// An access policy: rosters plus a formula over their members. Senders and
/// openers must construct it from the same registry records and keys; the
/// ciphertext binds a digest of all of them.
pub struct Access {
    rosters: Vec<Roster>,
    formula: Compiled,
    by_member: BTreeMap<(Tag, Member), Vec<(usize, usize)>>,
    /// Tag, roster names and policy digest.
    header: Vec<u8>,
    /// Length of the header up to the end of the roster names.
    names: usize,
}

/// The roster names at the front of a header, after the tag. Leaves the
/// cursor at the policy digest.
fn read_names(b: &mut &[u8]) -> Option<Vec<RosterName>> {
    let rosters = match pqtr_core::take(b) {
        Some([r]) if r > 0 => r,
        _ => return None,
    };
    (0..rosters).map(|_| RosterName::read(b)).collect()
}

/// What a ciphertext says it is sealed to: per roster, its tag, ticket or
/// code-indexed identity. Read from the header alone; whether the wraps
/// are sealed to those keys is the opener's check.
pub fn sealed_to(ciphertext: &[u8]) -> Result<Vec<RosterName>, Error> {
    let mut b = ciphertext.strip_prefix(TAG).ok_or(Error::InvalidEncoding)?;
    read_names(&mut b).ok_or(Error::InvalidEncoding)
}

/// Whether a ciphertext's header names this sender context. Read from the
/// header alone, with no release: it is the comparison that makes an
/// opener with another context fail with `WrongContext`. A chain that
/// admits a ciphertext for one block, and puts that block's hash into the
/// context, uses this to refuse a ciphertext that was sealed for another.
pub fn sealed_under(ciphertext: &[u8], ctx: &[u8]) -> Result<bool, Error> {
    let mut b = ciphertext.strip_prefix(TAG).ok_or(Error::InvalidEncoding)?;
    let named = read_names(&mut b)
        .and_then(|_| pqtr_core::take::<32>(&mut b))
        .and_then(|_policy| pqtr_core::take::<1>(&mut b))
        .filter(|[mode]| matches!(*mode, PUBLIC | TO_RECIPIENT))
        .and_then(|_| pqtr_core::take::<32>(&mut b))
        .ok_or(Error::InvalidEncoding)?;
    Ok(named == sha3_256(&[b"pqtr/v2/context", ctx]))
}

/// Per-ciphertext values derived from K. Only openers that already hold
/// K (or a qualified set of shares) can compute them.
struct Derived<'a> {
    key: &'a Word,
    digest: Hash,
}

impl Derived<'_> {
    fn xof(&self, label: &[u8], index: u32, out: &mut [u8]) {
        shake256(&[label, self.key, &self.digest, &index.to_le_bytes()], out);
    }
    fn coefficients(&self, gate: usize, m: usize) -> Zeroizing<Vec<Word>> {
        let mut v = Zeroizing::new(vec![[0u8; 32]; m]);
        self.xof(b"pqtr/v2/coefficients", gate as u32, v.as_flattened_mut());
        v
    }
    fn coins(&self, leaf: usize) -> Zeroizing<[u8; 32]> {
        let mut c = Zeroizing::new([0u8; 32]);
        self.xof(b"pqtr/v2/encapsulation", leaf as u32, &mut *c);
        c
    }
    fn body_key(&self) -> Zeroizing<[u8; 32]> {
        let mut k = Zeroizing::new([0u8; 32]);
        self.xof(b"pqtr/v2/body", 0, &mut *k);
        k
    }
    /// The combiner: neither K alone nor the recipient's secret alone
    /// gives the body key. The recipient's KEM ciphertext is in the digest.
    fn recipient_body_key(&self, ss: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let mut k = Zeroizing::new([0u8; 32]);
        shake256(
            &[b"pqtr/v2/recipient-body", self.key, ss, &self.digest],
            &mut *k,
        );
        k
    }
}

fn mask(secret: &[u8; 32], digest: &Hash, leaf: usize, share: &mut Word) {
    let mut pad = Zeroizing::new([0u8; 32]);
    shake256(
        &[
            b"pqtr/v2/wrap",
            secret,
            digest,
            &(leaf as u32).to_le_bytes(),
        ],
        &mut *pad,
    );
    for (s, p) in share.iter_mut().zip(pad.iter()) {
        *s ^= p;
    }
}

fn body_error(e: body::Error) -> Error {
    match e {
        body::Error::KeyCommitment => Error::KeyCommitment,
        body::Error::Authentication => Error::BodyAuthentication,
    }
}

/// Lets a test play a malicious sender at chosen leaves: it may change a
/// leaf's share or encapsulation coins before wrapping. Private; the public
/// API always passes None.
type Tamper<'a> = &'a dyn Fn(usize, &mut Word, &mut [u8; 32]);

/// The policy layer of a ciphertext after a successful check.
struct Opened<'a> {
    key: Zeroizing<Word>,
    digest: Hash,
    mode: u8,
    recipient_ct: &'a [u8],
    authenticated: &'a [u8],
    body: &'a [u8],
}

impl Access {
    pub fn new(rosters: Vec<Roster>, formula: &Formula) -> Result<Self, Error> {
        if rosters.is_empty() || rosters.len() > MAX_ROSTERS {
            return Err(Error::InvalidAccess);
        }
        let sizes: Vec<usize> = rosters.iter().map(Roster::len).collect();
        let compiled = Compiled::new(formula, &sizes)?;
        let mut by_member: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut keys = std::collections::BTreeSet::new();
        let mut policy = b"pqtr/v2/policy".to_vec();
        policy.push(rosters.len() as u8);
        for (r, roster) in rosters.iter().enumerate() {
            policy.extend(roster.name.encode());
            policy.extend((roster.len() as u16).to_le_bytes());
            for (p, m) in roster.members.iter().enumerate() {
                let c = &m.commitment;
                // A repeated key would give one secret two shares.
                if !keys.insert(m.key_hash) {
                    return Err(Error::InvalidAccess);
                }
                by_member
                    .entry((roster.tag, c.member))
                    .or_default()
                    .push((r, p));
                policy.extend(c.member.to_le_bytes());
                policy.extend(c.count.to_le_bytes());
                policy.extend(c.root);
                policy.extend(m.key_hash);
            }
        }
        policy.extend(&compiled.encoding);
        let mut header = TAG.to_vec();
        header.push(rosters.len() as u8);
        for roster in &rosters {
            header.extend(roster.name.encode());
        }
        let names = header.len();
        header.extend(sha3_256(&[&policy]));
        Ok(Self {
            rosters,
            formula: compiled,
            by_member,
            header,
            names,
        })
    }

    /// t of the given members for one tag.
    pub fn threshold(
        tag: impl Into<Tag>,
        t: usize,
        members: &[(Commitment, PublishedKey)],
    ) -> Result<Self, Error> {
        let n = members.len();
        Self::new(vec![Roster::new(tag, members)?], &Formula::roster(0, t, n))
    }

    /// Number of wraps, one per formula leaf.
    pub fn wraps(&self) -> usize {
        self.formula.leaves.len()
    }

    /// The length of a public ciphertext for a plaintext of this length:
    /// it depends on the policy's shape and on nothing the sender chooses.
    pub fn sealed_len(&self, plaintext: usize) -> usize {
        self.header.len() + 1 + 32 + WRAP * self.wraps() + body::OVERHEAD + plaintext
    }

    /// The roster tags, in roster order.
    pub fn tags(&self) -> Vec<Tag> {
        self.rosters.iter().map(|r| r.tag).collect()
    }

    /// t of the committee for the identity `id` of a ticketed tag, each
    /// member at its own leaf under the code index ([Roster::indexed]).
    pub fn indexed_threshold(
        tag: Tag,
        code: &crate::CodeIndex,
        id: &Hash,
        t: usize,
        members: &[(Commitment, crate::PublishedTicketKey)],
    ) -> Result<Self, Error> {
        let n = members.len();
        Self::new(
            vec![Roster::indexed(tag, code, id, members)?],
            &Formula::roster(0, t, n),
        )
    }

    /// t of the given members for one reserved ticket.
    pub fn ticket_threshold(
        ticket: Ticket,
        t: usize,
        members: &[(Commitment, crate::PublishedTicketKey)],
    ) -> Result<Self, Error> {
        let n = members.len();
        Self::new(
            vec![Roster::ticketed(ticket, members)?],
            &Formula::roster(0, t, n),
        )
    }

    fn prefix(&self, ctx: &[u8], mode: u8, recipient_ct: &[u8]) -> Vec<u8> {
        let mut h = self.header.clone();
        h.push(mode);
        h.extend(sha3_256(&[b"pqtr/v2/context", ctx]));
        h.extend_from_slice(recipient_ct);
        h
    }

    fn recipient(&self, leaf: usize) -> &crate::policy::Recipient {
        let (r, p) = self.formula.leaves[leaf];
        &self.rosters[r].members[p]
    }

    /// The canonical wraps for message key `key`. Decryption accepts only
    /// these bytes, so building them is also the opener's check.
    fn wraps_for(&self, d: &Derived, tamper: Option<Tamper>) -> Result<Vec<u8>, Error> {
        let mut shares = self
            .formula
            .distribute(d.key, &mut |g, m| d.coefficients(g, m))?;
        let mut out = Vec::with_capacity(WRAP * self.wraps());
        for (l, share) in shares.iter_mut().enumerate() {
            let mut coins = d.coins(l);
            if let Some(f) = tamper {
                f(l, share, &mut coins);
            }
            let (ct, ss) = kem::encapsulate(&self.recipient(l).key, *coins);
            let ss = Zeroizing::new(ss);
            mask(&ss, &d.digest, l, share);
            out.extend_from_slice(ct.as_ref());
            out.extend_from_slice(share);
        }
        Ok(out)
    }

    /// Returns the canonical wire bytes. Fresh K per call. Anyone holding a
    /// qualified set of releases opens it.
    pub fn encrypt(&self, ctx: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let key = random()?;
        self.seal(ctx, plaintext, &key, None, None)
    }

    /// Like [Access::encrypt], but only the holder of `recipient`'s seed
    /// opens the body, and only after the policy is met.
    pub fn encrypt_to(
        &self,
        ctx: &[u8],
        recipient: &PublicKey,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let ek = kem::MlKem768PublicKey::from(*recipient);
        if !kem::validate_public_key(&ek) {
            return Err(Error::InvalidKey);
        }
        let coins = random()?;
        let (ct, ss) = kem::encapsulate(&ek, *coins);
        let ss = Zeroizing::new(ss);
        let key = random()?;
        self.seal(ctx, plaintext, &key, Some((ct.as_ref(), &ss)), None)
    }

    pub(crate) fn seal(
        &self,
        ctx: &[u8],
        plaintext: &[u8],
        key: &Word,
        recipient: Option<(&[u8], &[u8; 32])>,
        tamper: Option<Tamper>,
    ) -> Result<Vec<u8>, Error> {
        let (mode, ct) = match recipient {
            Some((ct, _)) => (TO_RECIPIENT, ct),
            None => (PUBLIC, &[][..]),
        };
        let mut out = self.prefix(ctx, mode, ct);
        let d = Derived {
            key,
            digest: sha3_256(&[&out]),
        };
        out.extend(self.wraps_for(&d, tamper)?);
        let body_key = match recipient {
            Some((_, ss)) => d.recipient_body_key(ss),
            None => d.body_key(),
        };
        let sealed =
            body::seal(&body_key, &out, plaintext).map_err(|_| Error::BodyAuthentication)?;
        out.extend(sealed);
        Ok(out)
    }

    fn unwrap(
        &self,
        leaf: usize,
        sk: &kem::MlKem768PrivateKey,
        digest: &Hash,
        wrap: &[u8],
    ) -> Result<Word, Error> {
        let ct =
            kem::MlKem768Ciphertext::try_from(&wrap[..KEM]).map_err(|_| Error::InvalidEncoding)?;
        let ss = Zeroizing::new(kem::decapsulate(sk, &ct));
        let mut share = [0u8; 32];
        share.copy_from_slice(&wrap[KEM..]);
        mask(&ss, digest, leaf, &mut share);
        Ok(share)
    }

    /// Open a public ciphertext. Invalid, duplicate or surplus releases are
    /// skipped. On a shortfall the first failure is reported, else
    /// InsufficientReleases. A recipient ciphertext whose policy layer
    /// checks out gives RecipientOnly.
    pub fn decrypt<D: Disclosure>(
        &self,
        ctx: &[u8],
        ciphertext: &[u8],
        releases: &[D],
    ) -> Result<Vec<u8>, Error> {
        let o = self.open(ctx, ciphertext, releases, true)?;
        if o.mode != PUBLIC {
            return Err(Error::RecipientOnly);
        }
        let d = Derived {
            key: &o.key,
            digest: o.digest,
        };
        body::open(&d.body_key(), o.authenticated, o.body).map_err(body_error)
    }

    /// Open a recipient ciphertext with the recipient's 64-byte ML-KEM seed.
    pub fn decrypt_as<D: Disclosure>(
        &self,
        ctx: &[u8],
        ciphertext: &[u8],
        releases: &[D],
        recipient_seed: &[u8; 64],
    ) -> Result<Vec<u8>, Error> {
        let o = self.open(ctx, ciphertext, releases, true)?;
        if o.mode != TO_RECIPIENT {
            return Err(Error::InvalidEncoding);
        }
        let pair = kem::generate_key_pair(*recipient_seed);
        let ct = kem::MlKem768Ciphertext::try_from(o.recipient_ct)
            .map_err(|_| Error::InvalidEncoding)?;
        let ss = Zeroizing::new(kem::decapsulate(pair.private_key(), &ct));
        let d = Derived {
            key: &o.key,
            digest: o.digest,
        };
        body::open(&d.recipient_body_key(&ss), o.authenticated, o.body).map_err(body_error)
    }

    /// The public check of the policy layer: the releases satisfy the
    /// formula and every wrap is the canonical one for the key they give.
    /// For a recipient ciphertext this is all a third party can confirm.
    pub fn check<D: Disclosure>(
        &self,
        ctx: &[u8],
        ciphertext: &[u8],
        releases: &[D],
    ) -> Result<(), Error> {
        self.open(ctx, ciphertext, releases, true).map(|_| ())
    }

    fn open<'a, D: Disclosure>(
        &self,
        ctx: &[u8],
        ciphertext: &'a [u8],
        releases: &[D],
        check: bool,
    ) -> Result<Opened<'a>, Error> {
        if !ciphertext.starts_with(TAG) {
            return Err(Error::InvalidEncoding);
        }
        let tags = self.names;
        let h = self.header.len();
        if ciphertext.len() < h + 1 + 32 + body::OVERHEAD {
            return Err(Error::InvalidEncoding);
        }
        if self.header[..tags] != ciphertext[..tags] {
            return Err(Error::WrongSlot);
        }
        if self.header != ciphertext[..h] {
            return Err(Error::WrongPolicy);
        }
        let mode = ciphertext[h];
        let rct = match mode {
            PUBLIC => 0,
            TO_RECIPIENT => KEM,
            _ => return Err(Error::InvalidEncoding),
        };
        let start = h + 1 + 32 + rct;
        let end = start + WRAP * self.wraps();
        if ciphertext.len() < end + body::OVERHEAD {
            return Err(Error::InvalidEncoding);
        }
        let recipient_ct = &ciphertext[h + 1 + 32..start];
        let prefix = self.prefix(ctx, mode, recipient_ct);
        if prefix != ciphertext[..start] {
            return Err(Error::WrongContext);
        }
        let digest = sha3_256(&[&prefix]);
        let leaves = &self.formula.leaves;
        let mut keys: BTreeMap<(usize, usize), kem::MlKem768KeyPair> = BTreeMap::new();
        let mut failure = None;
        let mut plan = None;
        for r in releases {
            let Some(candidates) = self.by_member.get(&(r.tag(), r.member())) else {
                failure.get_or_insert(if self.rosters.iter().any(|ro| ro.tag == r.tag()) {
                    Error::WrongMember
                } else {
                    Error::WrongSlot
                });
                continue;
            };
            match self.admit(r, candidates, &keys) {
                Ok((at, pair)) => {
                    keys.insert(at, pair);
                    let have: Vec<bool> = leaves.iter().map(|l| keys.contains_key(l)).collect();
                    plan = self.formula.plan(&have);
                    if plan.is_some() {
                        break;
                    }
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        let Some(plan) = plan else {
            return Err(failure.unwrap_or(Error::InsufficientReleases));
        };
        let mut shares = vec![None; leaves.len()];
        for &l in &plan.leaves {
            let at = start + WRAP * l;
            let sk = keys[&leaves[l]].private_key();
            shares[l] = Some(self.unwrap(l, sk, &digest, &ciphertext[at..at + WRAP])?);
        }
        let key = self.formula.reconstruct(&plan, &shares)?;
        shares.iter_mut().for_each(|s| *s = None);
        let d = Derived { key: &key, digest };
        // The check that makes every qualified opener agree. Only tests
        // turn it off, to show what it prevents.
        if check && self.wraps_for(&d, None)? != ciphertext[start..end] {
            return Err(Error::Inconsistent);
        }
        Ok(Opened {
            key,
            digest,
            mode,
            recipient_ct,
            authenticated: &ciphertext[..end],
            body: &ciphertext[end..],
        })
    }

    /// The disclosure's hash-only checks for a roster position (for a slot
    /// seed the Keccak path and the leaf's key hash against the policy's
    /// key; for a ticket cover that it reaches the roster's ticket), then
    /// key regeneration from the seed. Only a seed that regenerates the
    /// policy's key is admitted. Returns the roster position opened and the
    /// regenerated key pair.
    fn admit<D: Disclosure>(
        &self,
        r: &D,
        candidates: &[(usize, usize)],
        open: &BTreeMap<(usize, usize), kem::MlKem768KeyPair>,
    ) -> Result<((usize, usize), kem::MlKem768KeyPair), Error> {
        let mut failure = Error::WrongRoot;
        for &(ro, p) in candidates {
            let roster = &self.rosters[ro];
            let m = &roster.members[p];
            if let Err(e) = r.check_at(&m.commitment, roster.tag, m.ticket) {
                failure = e;
                continue;
            }
            if open.contains_key(&(ro, p)) {
                return Err(Error::DuplicateRelease);
            }
            // A seed that misses the key its own leaf commits is a
            // FraudProof (TicketFraud for a ticket).
            let pair = r.pair_at(m.ticket, &m.key_hash)?;
            if pair.pk() != m.key.as_ref() {
                return Err(Error::KeyMismatch);
            }
            return Ok(((ro, p), pair));
        }
        Err(failure)
    }
}

const PRESENT: u8 = 1;
const ABSENT: u8 = 0;

/// Seal one payload per outcome of the same lanes. Branch i is encrypted
/// under `branches[i]`, whose rosters must name the same lanes as every
/// other branch with a different outcome each. Every ciphertext has the
/// same length: payloads are framed as flag || length:u32 || payload and
/// padded to the longest; a `None` payload is a dummy of that length.
/// With `recipient`, every branch is sealed to that recipient.
pub fn seal_branches(
    branches: &[&Access],
    ctx: &[u8],
    payloads: &[Option<&[u8]>],
    recipient: Option<&PublicKey>,
) -> Result<Vec<Vec<u8>>, Error> {
    if branches.len() < 2 || branches.len() != payloads.len() {
        return Err(Error::InvalidAccess);
    }
    let first = branches[0];
    for (i, a) in branches.iter().enumerate() {
        if a.rosters.len() != first.rosters.len() || a.wraps() != first.wraps() {
            return Err(Error::InvalidAccess);
        }
        for b in &branches[..i] {
            if a.rosters
                .iter()
                .zip(&b.rosters)
                .any(|(x, y)| !x.tag.conflicts(&y.tag))
            {
                return Err(Error::InvalidAccess);
            }
        }
    }
    let longest = payloads
        .iter()
        .flatten()
        .map(|p| p.len())
        .max()
        .unwrap_or(0);
    if longest > u32::MAX as usize {
        return Err(Error::InvalidEncoding);
    }
    branches
        .iter()
        .zip(payloads)
        .map(|(a, p)| {
            let mut framed = Zeroizing::new(vec![0u8; 5 + longest]);
            if let Some(p) = p {
                framed[0] = PRESENT;
                framed[1..5].copy_from_slice(&(p.len() as u32).to_le_bytes());
                framed[5..5 + p.len()].copy_from_slice(p);
            }
            match recipient {
                Some(r) => a.encrypt_to(ctx, r, &framed),
                None => a.encrypt(ctx, &framed),
            }
        })
        .collect()
}

/// Open the realized branch. `None` means the sender sealed no payload for
/// this outcome.
pub fn open_branch<D: Disclosure>(
    access: &Access,
    ctx: &[u8],
    ciphertext: &[u8],
    releases: &[D],
    recipient_seed: Option<&[u8; 64]>,
) -> Result<Option<Vec<u8>>, Error> {
    let framed = match recipient_seed {
        Some(s) => access.decrypt_as(ctx, ciphertext, releases, s)?,
        None => access.decrypt(ctx, ciphertext, releases)?,
    };
    let framed = Zeroizing::new(framed);
    let (&flag, rest) = framed.split_first().ok_or(Error::InvalidEncoding)?;
    let (len, payload) = rest
        .split_first_chunk::<4>()
        .ok_or(Error::InvalidEncoding)?;
    let len = u32::from_le_bytes(*len) as usize;
    match flag {
        ABSENT if len == 0 => Ok(None),
        PRESENT if len <= payload.len() => Ok(Some(payload[..len].to_vec())),
        _ => Err(Error::InvalidEncoding),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DuplicateSlot, FraudProof, LeafOpening, Master, slot_leaf};
    use pqtr_core::{Slot, keccak, merkle::Tree};

    const S: Tag = Tag::round(Slot {
        chain_id: 1,
        epoch: 1,
        round: 1,
        outcome: 0,
    });

    /// Open a public ciphertext with the consistency check on or off.
    fn plain(
        a: &Access,
        ctx: &[u8],
        ct: &[u8],
        rs: &[Release],
        check: bool,
    ) -> Result<Vec<u8>, Error> {
        let o = a.open(ctx, ct, rs, check)?;
        let d = Derived {
            key: &o.key,
            digest: o.digest,
        };
        body::open(&d.body_key(), o.authenticated, o.body).map_err(body_error)
    }

    struct Fixture {
        access: Access,
        releases: Vec<Release>,
    }

    fn fixture(n: u32, t: usize) -> Fixture {
        let mut members = Vec::new();
        let mut releases = Vec::new();
        for id in 0..n {
            let m = Master::generate().unwrap();
            let e = m.commit(id, &[S]).unwrap();
            members.push((e.commitment(), e.publish(S).unwrap()));
            releases.push(m.release(&e, S).unwrap());
        }
        Fixture {
            access: Access::threshold(S, t, &members).unwrap(),
            releases,
        }
    }

    /// Every ordered selection of distinct releases with at least `min` items.
    fn sequences(n: usize, min: usize) -> Vec<Vec<usize>> {
        let mut out = Vec::new();
        let mut stack: Vec<Vec<usize>> = vec![vec![]];
        while let Some(s) = stack.pop() {
            if s.len() >= min {
                out.push(s.clone());
            }
            for i in (0..n).filter(|i| !s.contains(i)) {
                let mut t = s.clone();
                t.push(i);
                stack.push(t);
            }
        }
        out
    }

    /// Decrypt with every ordered qualified selection; return the distinct
    /// outcomes.
    fn outcomes(f: &Fixture, ct: &[u8], t: usize, check: bool) -> Vec<Result<Vec<u8>, Error>> {
        let mut seen: Vec<Result<Vec<u8>, Error>> = Vec::new();
        for s in sequences(f.releases.len(), t) {
            let rs: Vec<Release> = s.iter().map(|&i| f.releases[i].clone()).collect();
            let got = plain(&f.access, b"ctx", ct, &rs, check);
            if !seen.contains(&got) {
                seen.push(got);
            }
        }
        seen
    }

    fn malicious(f: &Fixture, tamper: Tamper) -> Vec<u8> {
        f.access
            .seal(b"ctx", b"sealed bid", &[9; 32], None, Some(tamper))
            .unwrap()
    }

    /// The cold question. A sender flips one bit of the share it wraps for
    /// member 0 (a consistent KEM ciphertext, a wrong share). Without the
    /// re-encryption check, openers that use member 0 disagree with those
    /// that do not, and with all releases the result depends on order. With
    /// the check, every ordered qualified selection rejects identically.
    #[test]
    fn corrupted_share_is_rejected_by_every_opener() {
        let f = fixture(4, 2);
        let ct = malicious(&f, &|l, share, _| {
            if l == 0 {
                share[0] ^= 1
            }
        });
        assert_eq!(outcomes(&f, &ct, 2, true), vec![Err(Error::Inconsistent)]);
        let unchecked = outcomes(&f, &ct, 2, false);
        assert!(unchecked.contains(&Ok(b"sealed bid".to_vec())));
        assert!(unchecked.contains(&Err(Error::KeyCommitment)));
        let order = |o: [usize; 4]| {
            let rs: Vec<_> = o.iter().map(|&i| f.releases[i].clone()).collect();
            plain(&f.access, b"ctx", &ct, &rs, false)
        };
        assert_ne!(order([0, 1, 2, 3]), order([3, 2, 1, 0]));
    }

    /// The sender corrupts only the wrap of a member who never releases.
    /// No opener decapsulates that wrap, but every opener re-encrypts it.
    #[test]
    fn corrupted_unreleased_wrap_is_caught() {
        let f = fixture(4, 3);
        let ct = malicious(&f, &|l, share, _| {
            if l == 3 {
                share[31] ^= 0x80
            }
        });
        for rs in sequences(3, 3) {
            let rs: Vec<_> = rs.iter().map(|&i| f.releases[i].clone()).collect();
            assert_eq!(f.access.decrypt(b"ctx", &ct, &rs), Err(Error::Inconsistent));
            assert_eq!(
                plain(&f.access, b"ctx", &ct, &rs, false).unwrap(),
                b"sealed bid"
            );
        }
    }

    /// Off-derivation coins: a valid ML-KEM ciphertext for the right share,
    /// just not the one K dictates. Indistinguishable to its recipient.
    #[test]
    fn foreign_coins_are_caught() {
        let f = fixture(3, 2);
        let ct = malicious(&f, &|l, _, coins| {
            if l == 1 {
                coins[0] ^= 1
            }
        });
        assert_eq!(outcomes(&f, &ct, 2, true), vec![Err(Error::Inconsistent)]);
        assert_eq!(
            outcomes(&f, &ct, 2, false),
            vec![Ok(b"sealed bid".to_vec())]
        );
    }

    #[test]
    fn honest_ciphertext_agrees_everywhere() {
        let f = fixture(4, 3);
        let ct = f.access.encrypt(b"ctx", b"sealed bid").unwrap();
        assert_eq!(outcomes(&f, &ct, 3, true), vec![Ok(b"sealed bid".to_vec())]);
        let mut body = ct.clone();
        *body.last_mut().unwrap() ^= 1;
        assert_eq!(
            outcomes(&f, &body, 3, true),
            vec![Err(Error::BodyAuthentication)]
        );
    }

    /// The mechanism, not the count guard: a coalition of t-1 valid
    /// releases interpolates its shares as if the threshold were t-1, and
    /// also tries each share as the key. None of these opens the body.
    #[test]
    fn subthreshold_coalition_learns_nothing_usable() {
        for (n, t) in [(3, 2), (5, 3), (7, 5)] {
            let f = fixture(n, t);
            let key = [0x42; 32];
            let ct = f.access.seal(b"ctx", b"m", &key, None, None).unwrap();
            let prefix = f.access.prefix(b"ctx", PUBLIC, &[]);
            let digest = sha3_256(&[&prefix]);
            let end = prefix.len() + WRAP * f.access.wraps();
            let points: Vec<(u16, Word)> = (0..t - 1)
                .map(|i| {
                    let sk = kem::generate_key_pair(f.releases[i].seed);
                    let start = prefix.len() + WRAP * i;
                    let w = &ct[start..start + WRAP];
                    (
                        (i + 1) as u16,
                        f.access.unwrap(i, sk.private_key(), &digest, w).unwrap(),
                    )
                })
                .collect();
            let mut guesses: Vec<Word> = points.iter().map(|p| p.1).collect();
            guesses.push(*crate::sharing::reconstruct(&points, t - 1).unwrap());
            for g in guesses {
                assert_ne!(g, key);
                let d = Derived { key: &g, digest };
                assert!(body::open(&d.body_key(), &ct[..end], &ct[end..]).is_err());
            }
            let rs = &f.releases[..t - 1];
            assert_eq!(
                f.access.decrypt(b"ctx", &ct, rs),
                Err(Error::InsufficientReleases)
            );
            assert_eq!(
                f.access.decrypt(b"ctx", &ct, &f.releases[..t]).unwrap(),
                b"m"
            );
        }
    }

    /// A member commits two leaves for one slot: it publishes the first
    /// key and releases the second seed. The release passes the Keccak
    /// vote check and opens nothing; the pair is Keccak-only evidence.
    #[test]
    fn duplicate_slot_leaf_is_evidence() {
        let id = 9;
        let pairs: Vec<_> = [[1u8; 64], [2u8; 64]]
            .map(|s| (s, *kem::generate_key_pair(s).pk()))
            .into();
        let leaves: Vec<_> = pairs
            .iter()
            .map(|(s, k)| slot_leaf(id, S, &keccak(&[s]), &keccak(&[k])))
            .collect();
        let tree = Tree::new(leaves).unwrap();
        let c = Commitment {
            member: id,
            chain_id: 1,
            epoch: 1,
            count: 2,
            root: tree.root(),
        };
        let published = PublishedKey {
            member: id,
            tag: S,
            key: pairs[0].1,
            seed_hash: keccak(&[&pairs[0].0]),
            path: tree.path(0).unwrap(),
        };
        let release = Release {
            member: id,
            tag: S,
            seed: pairs[1].0,
            key_hash: keccak(&[&pairs[1].1]),
            path: tree.path(1).unwrap(),
        };
        assert_eq!(release.verify(&c, S), Ok(()));
        let access = Access::threshold(S, 1, &[(c, published.clone())]).unwrap();
        let ct = access.encrypt(b"", b"bid").unwrap();
        assert_eq!(
            access.decrypt(b"", &ct, std::slice::from_ref(&release)),
            Err(Error::KeyMismatch)
        );
        let evidence = DuplicateSlot((&release).into(), (&published).into());
        assert_eq!(evidence.verify(&c), Ok(()));
        let wire = evidence.encode().unwrap();
        assert_eq!(DuplicateSlot::decode(&wire).unwrap(), evidence);
        assert_eq!(FraudProof(release.clone()).verify(&c), Err(Error::NotFraud));
        let same = DuplicateSlot(LeafOpening::from(&release), LeafOpening::from(&release));
        assert_eq!(same.verify(&c), Err(Error::NotDuplicate));
        // An opener shown the member's other key has a different policy:
        // it refuses before any decapsulation instead of diverging.
        let other_key = PublishedKey {
            key: pairs[1].1,
            seed_hash: keccak(&[&pairs[1].0]),
            path: tree.path(1).unwrap(),
            ..published.clone()
        };
        let other_view = Access::threshold(S, 1, &[(c, other_key)]).unwrap();
        assert_eq!(
            other_view.decrypt(b"", &ct, std::slice::from_ref(&release)),
            Err(Error::WrongPolicy)
        );
        // The honest seed for the published leaf does open.
        let good = Release {
            seed: pairs[0].0,
            key_hash: keccak(&[&pairs[0].1]),
            path: tree.path(0).unwrap(),
            ..release
        };
        assert_eq!(access.decrypt(b"", &ct, &[good]).unwrap(), b"bid");
    }

    /// A leaf whose seed hash and key hash do not belong together: the
    /// release passes the Keccak check, is refused for decryption, and is
    /// itself a fraud proof.
    #[test]
    fn mismatched_leaf_is_fraud() {
        let id = 4;
        let real = [5u8; 64];
        let junk = [6u8; 64];
        let key = *kem::generate_key_pair(real).pk();
        let leaf = slot_leaf(id, S, &keccak(&[&junk]), &keccak(&[&key]));
        let tree = Tree::new(vec![leaf]).unwrap();
        let c = Commitment {
            member: id,
            chain_id: 1,
            epoch: 1,
            count: 1,
            root: tree.root(),
        };
        let published = PublishedKey {
            member: id,
            tag: S,
            key,
            seed_hash: keccak(&[&junk]),
            path: tree.path(0).unwrap(),
        };
        let release = Release {
            member: id,
            tag: S,
            seed: junk,
            key_hash: keccak(&[&key]),
            path: tree.path(0).unwrap(),
        };
        assert_eq!(release.verify(&c, S), Ok(()));
        let access = Access::threshold(S, 1, &[(c, published)]).unwrap();
        let ct = access.encrypt(b"", b"bid").unwrap();
        assert_eq!(
            access.decrypt(b"", &ct, std::slice::from_ref(&release)),
            Err(Error::KeyMismatch)
        );
        let proof = FraudProof(release);
        assert_eq!(proof.verify(&c), Ok(()));
        assert_eq!(FraudProof::decode(&proof.encode().unwrap()).unwrap(), proof);
    }

    /// With every release public, K is public; the body still needs the
    /// recipient's shared secret, and the recipient's secret alone needs K.
    #[test]
    fn recipient_body_needs_both_secrets() {
        let f = fixture(3, 2);
        let seed = [3u8; 64];
        let pair = kem::generate_key_pair(seed);
        let ct = f
            .access
            .encrypt_to(b"ctx", pair.pk(), b"owner only")
            .unwrap();
        let o = f.access.open(b"ctx", &ct, &f.releases, true).unwrap();
        let d = Derived {
            key: &o.key,
            digest: o.digest,
        };
        assert!(body::open(&d.body_key(), o.authenticated, o.body).is_err());
        assert!(body::open(&d.recipient_body_key(&[0; 32]), o.authenticated, o.body).is_err());
        let rct = kem::MlKem768Ciphertext::try_from(o.recipient_ct).unwrap();
        let ss = kem::decapsulate(pair.private_key(), &rct);
        let wrong = Derived {
            key: &[0; 32],
            digest: o.digest,
        };
        assert!(body::open(&wrong.recipient_body_key(&ss), o.authenticated, o.body).is_err());
        assert_eq!(
            body::open(&d.recipient_body_key(&ss), o.authenticated, o.body).unwrap(),
            b"owner only"
        );
    }
}
