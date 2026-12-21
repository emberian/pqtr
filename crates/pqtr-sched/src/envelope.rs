//! Envelope: every random choice after the message key K is a function of
//! K and the header digest, so an opener who reconstructs K re-encrypts the
//! whole ciphertext and compares bytes. Any qualified set of valid releases
//! therefore yields the same plaintext or the same error.
use super::{Error, Release, Slot, random};
use crate::policy::{Compiled, Formula, Roster};
use crate::schedule::{Commitment, Member, PublishedKey};
use crate::sharing::Word;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, body, sha3_256, shake256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const KEM: usize = 1088;
const WRAP: usize = KEM + 32;
const TAG: &[u8] = b"pqtr/v2/sched";
const MAX_ROSTERS: usize = 255;

/// An access policy: rosters plus a formula over their members. Senders and
/// openers must construct it from the same registry records and keys; the
/// ciphertext binds a digest of all of them.
pub struct Access {
    rosters: Vec<Roster>,
    formula: Compiled,
    by_member: BTreeMap<(Slot, Member), Vec<(usize, usize)>>,
    /// Tag, roster slots and policy digest.
    header: Vec<u8>,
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

/// Lets a test play a malicious sender at chosen leaves: it may change a
/// leaf's share or encapsulation coins before wrapping. Private; the public
/// API always passes None.
type Tamper<'a> = &'a dyn Fn(usize, &mut Word, &mut [u8; 32]);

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
            policy.extend(roster.slot.encode());
            policy.extend((roster.len() as u16).to_le_bytes());
            for (p, m) in roster.members.iter().enumerate() {
                let c = &m.commitment;
                // A repeated key would give one secret two shares.
                if !keys.insert(m.key_hash) {
                    return Err(Error::InvalidAccess);
                }
                by_member
                    .entry((roster.slot, c.member))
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
            header.extend(roster.slot.encode());
        }
        header.extend(sha3_256(&[&policy]));
        Ok(Self {
            rosters,
            formula: compiled,
            by_member,
            header,
        })
    }

    /// t of the given members for one slot.
    pub fn threshold(
        slot: Slot,
        t: usize,
        members: &[(Commitment, PublishedKey)],
    ) -> Result<Self, Error> {
        let n = members.len();
        Self::new(vec![Roster::new(slot, members)?], &Formula::roster(0, t, n))
    }

    /// Number of wraps, one per formula leaf.
    pub fn wraps(&self) -> usize {
        self.formula.leaves.len()
    }

    fn prefix(&self, ctx: &[u8]) -> Vec<u8> {
        let mut h = self.header.clone();
        h.extend(sha3_256(&[b"pqtr/v2/context", ctx]));
        h
    }

    fn recipient(&self, leaf: usize) -> &crate::policy::Recipient {
        let (r, p) = self.formula.leaves[leaf];
        &self.rosters[r].members[p]
    }

    /// The canonical ciphertext for message key `key`. Decryption accepts
    /// only these bytes, so building them is also the opener's check.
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

    /// Returns the canonical wire bytes. Fresh K per call.
    pub fn encrypt(&self, ctx: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let key = random()?;
        self.seal(ctx, plaintext, &key, None)
    }

    fn seal(
        &self,
        ctx: &[u8],
        plaintext: &[u8],
        key: &Word,
        tamper: Option<Tamper>,
    ) -> Result<Vec<u8>, Error> {
        let mut out = self.prefix(ctx);
        let d = Derived {
            key,
            digest: sha3_256(&[&out]),
        };
        out.extend(self.wraps_for(&d, tamper)?);
        let sealed =
            body::seal(&d.body_key(), &out, plaintext).map_err(|_| Error::BodyAuthentication)?;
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

    /// Check the header, then admit releases until the formula is met.
    /// Invalid, duplicate or surplus releases are skipped. On a shortfall
    /// the first failure is reported, else InsufficientReleases.
    pub fn decrypt(
        &self,
        ctx: &[u8],
        ciphertext: &[u8],
        releases: &[Release],
    ) -> Result<Vec<u8>, Error> {
        self.open(ctx, ciphertext, releases, true)
    }

    fn open(
        &self,
        ctx: &[u8],
        ciphertext: &[u8],
        releases: &[Release],
        check: bool,
    ) -> Result<Vec<u8>, Error> {
        let prefix = self.prefix(ctx);
        let end = prefix.len() + WRAP * self.wraps();
        if ciphertext.len() < end + body::OVERHEAD || !ciphertext.starts_with(TAG) {
            return Err(Error::InvalidEncoding);
        }
        let slots = TAG.len() + 1 + Slot::LEN * self.rosters.len();
        if prefix[..slots] != ciphertext[..slots] {
            return Err(Error::WrongSlot);
        }
        if self.header != ciphertext[..self.header.len()] {
            return Err(Error::WrongPolicy);
        }
        if prefix != ciphertext[..prefix.len()] {
            return Err(Error::WrongContext);
        }
        let digest = sha3_256(&[&prefix]);
        let leaves = &self.formula.leaves;
        let mut keys: BTreeMap<(usize, usize), kem::MlKem768KeyPair> = BTreeMap::new();
        let mut failure = None;
        let mut plan = None;
        for r in releases {
            let Some(candidates) = self.by_member.get(&(r.slot, r.member)) else {
                failure.get_or_insert(if self.rosters.iter().any(|ro| ro.slot == r.slot) {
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
            let start = prefix.len() + WRAP * l;
            let sk = keys[&leaves[l]].private_key();
            shares[l] = Some(self.unwrap(l, sk, &digest, &ciphertext[start..start + WRAP])?);
        }
        let key = self.formula.reconstruct(&plan, &shares)?;
        shares.iter_mut().for_each(|s| *s = None);
        let d = Derived { key: &key, digest };
        // The check that makes every qualified opener agree. Only tests
        // turn it off, to show what it prevents.
        if check && self.wraps_for(&d, None)? != ciphertext[prefix.len()..end] {
            return Err(Error::Inconsistent);
        }
        body::open(&d.body_key(), &ciphertext[..end], &ciphertext[end..]).map_err(|e| match e {
            body::Error::KeyCommitment => Error::KeyCommitment,
            body::Error::Authentication => Error::BodyAuthentication,
        })
    }

    /// Keccak path check, the leaf's key hash against the policy's key, then
    /// key regeneration from the seed. Returns the roster position opened
    /// and the regenerated key pair.
    fn admit(
        &self,
        r: &Release,
        candidates: &[(usize, usize)],
        open: &BTreeMap<(usize, usize), kem::MlKem768KeyPair>,
    ) -> Result<((usize, usize), kem::MlKem768KeyPair), Error> {
        let mut failure = Error::WrongRoot;
        for &(ro, p) in candidates {
            let m = &self.rosters[ro].members[p];
            if let Err(e) = r.verify(&m.commitment, self.rosters[ro].slot) {
                failure = e;
                continue;
            }
            if open.contains_key(&(ro, p)) {
                return Err(Error::DuplicateRelease);
            }
            // A verified release with another key hash is DuplicateSlot
            // evidence; one whose seed misses its own key hash is FraudProof.
            if r.key_hash != m.key_hash {
                return Err(Error::KeyMismatch);
            }
            let pair = kem::generate_key_pair(r.seed);
            if pair.pk() != m.key.as_ref() {
                return Err(Error::KeyMismatch);
            }
            return Ok(((ro, p), pair));
        }
        Err(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DuplicateSlot, FraudProof, LeafOpening, Master, slot_leaf};
    use pqtr_core::{keccak, merkle::Tree};

    const S: Slot = Slot {
        chain_id: 1,
        epoch: 1,
        round: 1,
        outcome: 0,
    };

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
            let got = f.access.open(b"ctx", ct, &rs, check);
            if !seen.contains(&got) {
                seen.push(got);
            }
        }
        seen
    }

    fn malicious(f: &Fixture, tamper: Tamper) -> Vec<u8> {
        f.access
            .seal(b"ctx", b"sealed bid", &[9; 32], Some(tamper))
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
            f.access.open(b"ctx", &ct, &rs, false)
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
                f.access.open(b"ctx", &ct, &rs, false).unwrap(),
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
            let ct = f.access.seal(b"ctx", b"m", &key, None).unwrap();
            let prefix = f.access.prefix(b"ctx");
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
            slot: S,
            key: pairs[0].1,
            seed_hash: keccak(&[&pairs[0].0]),
            path: tree.path(0).unwrap(),
        };
        let release = Release {
            member: id,
            slot: S,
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
            slot: S,
            key,
            seed_hash: keccak(&[&junk]),
            path: tree.path(0).unwrap(),
        };
        let release = Release {
            member: id,
            slot: S,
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
}
