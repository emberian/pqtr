//! The protocol around a dealing, for one lane (a slot and its outcomes).
//!
//! 1. A maker generates one stock ML-KEM-768 key per outcome, deals each
//!    secret vector to the holder body, seals every holder's share to it
//!    under their pair key, signs the lot and posts it. It speaks once and
//!    keeps nothing.
//! 2. The board (the chain's view) checks the signature and every proof. A
//!    post that fails is evidence against its maker.
//! 3. Each holder opens its envelopes. A share that does not open, does not
//!    match its commitment or misses the public combinations is answered by
//!    a complaint: the holder reveals the pair key's leaf, anyone opens the
//!    posted envelope, and either the maker or the holder is named.
//! 4. When the complaint window closes, the keys of unnamed makers are
//!    usable. A sender picks k of them and seals with construction A's
//!    envelope (`pqtr_sched::Access`), `need` of k.
//! 5. When the lane resolves, holders publish their shares of the usable
//!    keys of the admitted outcome and erase the lane. Anyone checks each
//!    share, rebuilds each secret vector, checks it against its key and
//!    decapsulates.
use crate::deal::{self, Checked, Dealing, Fault, Params, Share, Statement, Tamper};
use crate::fq::{Drbg, F, ZERO, lagrange_at_zero, red};
use crate::pair::{Pair, revealed};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::merkle::Tree;
use pqtr_core::sig::{SigningKey, VerifyKey};
use pqtr_core::{Hash, Slot, body, keccak, sha3_256};
use pqtr_mpc::release::validate_dk_against_ek;
use pqtr_mpc::ring;
use pqtr_sched::{Access, Commitment, KeyOpening, PublishedKey, Release, Tag, slot_leaf};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const SIG_CTX: &[u8] = b"slotkeys/v1/post";

/// One slot's lane: its outcomes, its holder body, its dealing parameters.
#[derive(Clone, Debug)]
pub struct Lane {
    pub params: Params,
    pub chain_id: u64,
    pub epoch: u64,
    pub lane: u64,
    pub outcomes: u32,
    /// Digest of the holder body's members in point order.
    pub holders: Hash,
}

impl Lane {
    pub fn tag(&self, outcome: u32) -> Tag {
        Tag::round(Slot {
            chain_id: self.chain_id,
            epoch: self.epoch,
            round: self.lane,
            outcome,
        })
    }
    pub fn tags(&self) -> Vec<Tag> {
        (0..self.outcomes).map(|o| self.tag(o)).collect()
    }
}

/// One dealt key as posted.
#[derive(Clone, Debug)]
pub struct Keyed {
    pub statement: Statement,
    pub dealing: Dealing,
    /// One per holder: its share sealed under the pair key.
    pub envelopes: Vec<Vec<u8>>,
}

impl Keyed {
    fn digest(&self, p: &Params) -> Hash {
        let lens: Vec<u8> = self
            .envelopes
            .iter()
            .flat_map(|e| (e.len() as u32).to_le_bytes())
            .collect();
        sha3_256(&[
            b"slotkeys/v1/keyed",
            &self.statement.digest(p),
            &sha3_256(&[&self.dealing.encode()]),
            &lens,
            &self.envelopes.concat(),
        ])
    }

    /// Bytes on the chain: key, dealing, envelopes.
    pub fn bytes(&self) -> usize {
        1184 + self.dealing.encode().len() + self.envelopes.iter().map(Vec::len).sum::<usize>()
    }
}

/// A maker's one message for a lane: a key per outcome, in outcome order.
#[derive(Clone, Debug)]
pub struct Post {
    pub maker: u32,
    pub keys: Vec<Keyed>,
    pub signature: Vec<u8>,
}

fn envelope_aad(statement: &Hash, holder: u16) -> Vec<u8> {
    [
        b"slotkeys/v1/envelope".as_slice(),
        statement,
        &holder.to_le_bytes(),
    ]
    .concat()
}

/// The maker's registry record for the lane and the opening of each leaf.
/// The leaf holds the digest of the whole dealing where a seed hash sits in
/// an operator's schedule.
fn register(lane: &Lane, maker: u32, keys: &[Keyed]) -> (Commitment, Vec<PublishedKey>) {
    let p = &lane.params;
    let digests: Vec<Hash> = keys.iter().map(|k| k.digest(p)).collect();
    let leaves = keys
        .iter()
        .zip(&digests)
        .map(|(k, d)| slot_leaf(maker, k.statement.tag, d, &keccak(&[&k.statement.ek])))
        .collect();
    let tree = Tree::new(leaves).expect("at least one outcome");
    let commitment = Commitment {
        member: maker,
        chain_id: lane.chain_id,
        epoch: lane.epoch,
        count: keys.len() as u32,
        root: tree.root(),
    };
    let published = keys
        .iter()
        .zip(digests)
        .enumerate()
        .map(|(i, (k, d))| PublishedKey {
            member: maker,
            tag: k.statement.tag,
            key: k.statement.ek,
            seed_hash: d,
            path: tree.path(i as u32).unwrap(),
        })
        .collect();
    (commitment, published)
}

fn signing_digest(lane: &Lane, c: &Commitment) -> Hash {
    sha3_256(&[
        b"slotkeys/v1/post",
        &c.member.to_le_bytes(),
        &c.chain_id.to_le_bytes(),
        &c.epoch.to_le_bytes(),
        &lane.lane.to_le_bytes(),
        &c.count.to_le_bytes(),
        &c.root,
    ])
}

/// Deviations of a dishonest maker, for tests. The default is honest.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cheat {
    /// Deal the secret of a different key than the one posted.
    pub other_secret: bool,
    pub tamper: Tamper,
    /// Post an envelope for this holder (not a derived one) that its pair
    /// key does not open.
    pub garbage_envelope: Option<u16>,
    /// Seal to this holder a share other than the committed one.
    pub wrong_share: Option<u16>,
}

/// The maker's algorithm. `pairs[h]` is its pair with holder `h`; the tags'
/// leaves are erased from each before returning.
pub fn make(
    lane: &Lane,
    maker: u32,
    signer: &SigningKey,
    pairs: &mut [Pair],
    rng: &mut Drbg,
    cheat: &Cheat,
) -> Post {
    let p = &lane.params;
    assert_eq!(pairs.len(), p.holders);
    let mut keys = Vec::with_capacity(lane.outcomes as usize);
    for tag in lane.tags() {
        let pair = kem::generate_key_pair(rng.bytes());
        let s = deal::secret_of(pair.sk());
        let shared = if cheat.other_secret {
            deal::secret_of(kem::generate_key_pair(rng.bytes()).sk())
        } else {
            s.clone()
        };
        let statement = Statement {
            maker,
            tag,
            ek: *pair.pk(),
            holders: lane.holders,
        };
        let stmt = statement.digest(p);
        let pair_keys: Vec<Zeroizing<[u8; 32]>> = pairs
            .iter()
            .map(|pair| pair.key(tag).expect("an unused pair key"))
            .collect();
        let dealt = deal::deal_with(p, &statement, &s, &shared, rng, &cheat.tamper, &|h| {
            *pair_keys[h as usize]
        });
        // Derived holders compute their own shares; only the others get an envelope.
        let envelopes = dealt.shares[p.derived()..]
            .iter()
            .map(|share| {
                let mut key = pair_keys[share.index as usize].clone();
                let mut plain = share.encode();
                if cheat.garbage_envelope == Some(share.index) {
                    key[0] ^= 1;
                }
                if cheat.wrong_share == Some(share.index) {
                    plain[0] ^= 1;
                }
                body::seal(&key, &envelope_aad(&stmt, share.index), &plain).expect("seal")
            })
            .collect();
        drop(pair_keys);
        pairs.iter_mut().for_each(|pair| pair.erase(tag));
        keys.push(Keyed {
            statement,
            dealing: dealt.dealing,
            envelopes,
        });
    }
    let (commitment, _) = register(lane, maker, &keys);
    let signature = signer.sign(SIG_CTX, &signing_digest(lane, &commitment));
    Post {
        maker,
        keys,
        signature,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Named {
    /// The maker's signed post does not verify. The post is the evidence.
    MakerPost { maker: u32, fault: Fault },
    /// A holder's complaint held. The complaint and the post are the evidence.
    MakerShare {
        maker: u32,
        holder: u16,
        outcome: u32,
    },
    /// A holder complained about an envelope that opens to a good share.
    Holder { holder: u16, maker: u32 },
    /// Shares that pass every check rebuilt something that is not the
    /// posted key's secret: the proof was forged. Evidence: those shares.
    MakerKey { maker: u32, outcome: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// Not attributable: anyone can send this.
    Unsigned,
    Shape,
    Duplicate,
    Closed,
    Named(Named),
}

struct Entry {
    keyed: Keyed,
    checked: Checked,
    commitment: Commitment,
    published: PublishedKey,
}

/// Holder `h`'s share of a posted key, as anyone holding its pair key for
/// the tag computes it: derived from the key, or opened from its envelope.
fn share_for(p: &Params, entry: &Entry, h: u16, pair_key: &[u8; 32]) -> Option<Share> {
    if p.is_derived(h) {
        return Some(deal::derived_share(
            pair_key,
            &entry.checked.statement,
            h,
            p,
        ));
    }
    let envelope = entry.keyed.envelopes.get(h as usize - p.derived())?;
    let plain = body::open(
        pair_key,
        &envelope_aad(&entry.checked.statement, h),
        envelope,
    )
    .ok()?;
    Share::decode(h, &plain, p)
}

/// A holder's complaint: the pair key's leaf for one envelope.
#[derive(Clone, Debug)]
pub struct Complaint {
    pub holder: u16,
    pub maker: u32,
    pub outcome: u32,
    pub reveal: Release,
}

/// A share published at release.
#[derive(Clone, Debug)]
pub struct Released {
    pub outcome: u32,
    pub maker: u32,
    pub share: Share,
}

/// The chain's view of one lane.
pub struct Board {
    pub lane: Lane,
    signers: BTreeMap<u32, VerifyKey>,
    /// Registered pair commitments, by (maker, holder).
    pairs: BTreeMap<(u32, u16), Commitment>,
    entries: BTreeMap<(u32, u32), Entry>,
    /// Hashes of the keys posted so far: one key serves one maker and tag.
    seen: BTreeSet<Hash>,
    excluded: BTreeSet<u32>,
    pub named: Vec<Named>,
    closed: bool,
}

impl Board {
    pub fn new(lane: Lane) -> Self {
        Self {
            lane,
            signers: BTreeMap::new(),
            pairs: BTreeMap::new(),
            entries: BTreeMap::new(),
            seen: BTreeSet::new(),
            excluded: BTreeSet::new(),
            named: Vec::new(),
            closed: false,
        }
    }

    pub fn register_signer(&mut self, maker: u32, key: VerifyKey) {
        self.signers.insert(maker, key);
    }

    pub fn register_pair(&mut self, maker: u32, holder: u16, commitment: Commitment) {
        self.pairs.insert((maker, holder), commitment);
    }

    fn name(&mut self, n: Named) -> Named {
        if let Named::MakerPost { maker, .. }
        | Named::MakerShare { maker, .. }
        | Named::MakerKey { maker, .. } = n
        {
            self.excluded.insert(maker);
        }
        self.named.push(n.clone());
        n
    }

    /// Check a maker's post. Nothing of it is usable until the complaint
    /// window closes; a post that fails names its maker.
    pub fn submit(&mut self, post: Post) -> Result<(), Rejected> {
        let lane = self.lane.clone();
        let p = &lane.params;
        if self.closed {
            return Err(Rejected::Closed);
        }
        if self.excluded.contains(&post.maker) || self.entries.contains_key(&(0, post.maker)) {
            return Err(Rejected::Duplicate);
        }
        // A post without a key has nothing to register, whatever the lane says.
        let well_formed = !post.keys.is_empty()
            && post.keys.len() == lane.outcomes as usize
            && post.keys.iter().zip(lane.tags()).all(|(k, tag)| {
                k.statement.maker == post.maker
                    && k.statement.tag == tag
                    && k.statement.holders == lane.holders
            });
        if !well_formed {
            return Err(Rejected::Shape);
        }
        // A copied key would give one secret two positions in a sender's
        // policy. Who copied is not decidable, so nobody is named.
        let key_hashes: BTreeSet<Hash> = post
            .keys
            .iter()
            .map(|k| keccak(&[&k.statement.ek]))
            .collect();
        if key_hashes.len() != post.keys.len() || !key_hashes.is_disjoint(&self.seen) {
            return Err(Rejected::Duplicate);
        }
        let (commitment, published) = register(&lane, post.maker, &post.keys);
        let signer = self.signers.get(&post.maker).ok_or(Rejected::Unsigned)?;
        if !signer.verify(
            SIG_CTX,
            &signing_digest(&lane, &commitment),
            &post.signature,
        ) {
            return Err(Rejected::Unsigned);
        }
        // From here the post is the maker's own, and a failure is evidence.
        let mut checked = Vec::with_capacity(post.keys.len());
        for k in &post.keys {
            let fault = if !kem::validate_public_key(&k.statement.ek.into()) {
                Some(Fault::Key)
            } else if k.envelopes.len() != p.holders - p.derived() {
                Some(Fault::Shape)
            } else {
                deal::verify(p, &k.statement, &k.dealing)
                    .map(|c| checked.push(c))
                    .err()
            };
            if let Some(fault) = fault {
                return Err(Rejected::Named(self.name(Named::MakerPost {
                    maker: post.maker,
                    fault,
                })));
            }
        }
        self.seen.extend(key_hashes);
        for (o, ((keyed, checked), published)) in post
            .keys
            .into_iter()
            .zip(checked)
            .zip(published)
            .enumerate()
        {
            self.entries.insert(
                (o as u32, post.maker),
                Entry {
                    keyed,
                    checked,
                    commitment,
                    published,
                },
            );
        }
        Ok(())
    }

    /// Judge a complaint from public data. One of the two parties is named.
    pub fn complain(&mut self, c: &Complaint) -> Option<Named> {
        if self.closed {
            return None;
        }
        let entry = self.entries.get(&(c.outcome, c.maker))?;
        let tag = self.lane.tag(c.outcome);
        let holder_at_fault = Named::Holder {
            holder: c.holder,
            maker: c.maker,
        };
        let Some(key) = self
            .pairs
            .get(&(c.maker, c.holder))
            .and_then(|pc| revealed(pc, tag, &c.reveal))
        else {
            return Some(self.name(holder_at_fault));
        };
        let good = share_for(&self.lane.params, entry, c.holder, &key)
            .is_some_and(|share| entry.checked.share_ok(&entry.keyed.dealing, &share));
        Some(self.name(if good {
            holder_at_fault
        } else {
            Named::MakerShare {
                maker: c.maker,
                holder: c.holder,
                outcome: c.outcome,
            }
        }))
    }

    /// End of the complaint window.
    pub fn close(&mut self) {
        self.closed = true;
    }

    pub fn is_excluded(&self, maker: u32) -> bool {
        self.excluded.contains(&maker)
    }

    /// The makers whose keys for `outcome` may be sealed to.
    pub fn usable(&self, outcome: u32) -> Vec<u32> {
        if !self.closed {
            return Vec::new();
        }
        self.entries
            .range((outcome, 0)..=(outcome, u32::MAX))
            .map(|(&(_, m), _)| m)
            .filter(|m| !self.excluded.contains(m))
            .collect()
    }

    fn entry(&self, outcome: u32, maker: u32) -> Option<&Entry> {
        self.entries
            .get(&(outcome, maker))
            .filter(|_| !self.excluded.contains(&maker))
    }

    /// The dealing alone (commitments, combinations, proof), in bytes.
    pub fn dealing_bytes(&self, outcome: u32, maker: u32) -> Option<usize> {
        self.entries
            .get(&(outcome, maker))
            .map(|e| e.keyed.dealing.encode().len())
    }

    /// The posted key of a maker, as bytes on the chain.
    pub fn posted_bytes(&self, outcome: u32, maker: u32) -> Option<usize> {
        self.entries.get(&(outcome, maker)).map(|e| e.keyed.bytes())
    }

    /// Does a published share pass the public checks?
    pub fn share_ok(&self, r: &Released) -> bool {
        self.entry(r.outcome, r.maker)
            .is_some_and(|e| e.checked.share_ok(&e.keyed.dealing, &r.share))
    }

    /// The policy "need of these makers' keys for this outcome". A sender
    /// may name only usable keys. An opener rebuilds the policy of a
    /// ciphertext as it was sealed, whatever happened to its makers since.
    fn access(
        &self,
        outcome: u32,
        makers: &[u32],
        need: usize,
        sealing: bool,
    ) -> Result<Access, OpenError> {
        if !self.closed {
            return Err(OpenError::NotUsable);
        }
        let members: Vec<(Commitment, PublishedKey)> = makers
            .iter()
            .map(|&m| {
                let e = if sealing {
                    self.entry(outcome, m)
                } else {
                    self.entries.get(&(outcome, m))
                };
                e.map(|e| (e.commitment, e.published.clone()))
            })
            .collect::<Option<_>>()
            .ok_or(OpenError::NotUsable)?;
        Access::threshold(self.lane.tag(outcome), need, &members).map_err(OpenError::Envelope)
    }

    /// Rebuild one maker's decapsulation key from published shares. Shares
    /// that fail the public checks are skipped; `threshold` good ones
    /// suffice, whichever they are.
    pub fn rebuild(
        &mut self,
        outcome: u32,
        maker: u32,
        released: &[Released],
    ) -> Result<KeyOpening, OpenError> {
        let p = self.lane.params;
        let entry = self.entry(outcome, maker).ok_or(OpenError::NotUsable)?;
        let mut seen = BTreeSet::new();
        let good: Vec<&Share> = released
            .iter()
            .filter(|r| r.outcome == outcome && r.maker == maker)
            .filter(|r| entry.checked.share_ok(&entry.keyed.dealing, &r.share))
            .filter(|r| seen.insert(r.share.index))
            .map(|r| &r.share)
            .take(p.threshold)
            .collect();
        if good.len() < p.threshold {
            return Err(OpenError::TooFewShares {
                maker,
                have: good.len(),
            });
        }
        let ek = entry.keyed.statement.ek;
        let tag = entry.keyed.statement.tag;
        let xs: Vec<F> = good.iter().map(|s| s.point()).collect();
        let weights = lagrange_at_zero(&xs);
        let y: Vec<F> = (0..deal::PACKED)
            .map(|m| {
                red(good
                    .iter()
                    .zip(&weights)
                    .map(|(s, w)| s.values[m].0 as u64 * w.0 as u64)
                    .sum())
            })
            .collect();
        match deal::unpack(&y).and_then(|s| decapsulation_key(&ek, &s)) {
            Some(key) => Ok(KeyOpening {
                member: maker,
                tag,
                key,
            }),
            None => {
                self.name(Named::MakerKey { maker, outcome });
                Err(OpenError::Forged { maker })
            }
        }
    }
}

/// dk = ByteEncode12(s-hat) || ek || H(ek) || z with the derived z of
/// `z` as a hash of the key. This prototype shares no randomness for `z`; `pqtr-mpc` derived `z`
/// this way until it took `z` from shared randomness (`pqtr_mpc::release::z_from_shared`).
fn derive_z(ek: &[u8; 1184], s_hat_bytes: &[u8]) -> [u8; 32] {
    let mut z = [0u8; 32];
    pqtr_core::shake256(&[b"pqtr/mpc/v2/z", ek, s_hat_bytes], &mut z);
    z
}

/// A decapsulation key in pqtr-mpc's layout, checked against ek (s and t - A s in -2..=2).
pub fn decapsulation_key(ek: &[u8; 1184], s: &[F]) -> Option<Zeroizing<[u8; 2400]>> {
    let mut s_hat = s.to_vec();
    ring::ntt(&mut s_hat);
    let mut dk = Zeroizing::new([0u8; 2400]);
    ring::encode(&s_hat, &mut dk[..1152]);
    dk[1152..2336].copy_from_slice(ek);
    dk[2336..2368].copy_from_slice(&libcrux_sha3::sha256(ek));
    let z = derive_z(ek, &dk[..1152]);
    dk[2368..].copy_from_slice(&z);
    s_hat.iter_mut().for_each(|x| *x = ZERO);
    validate_dk_against_ek(ek, &dk).ok()?;
    Some(dk)
}

/// A holder: its pair keys with the makers and the shares it holds.
pub struct Holder {
    pub index: u16,
    pairs: BTreeMap<u32, Pair>,
    held: BTreeMap<(u32, u32), Share>,
    read: BTreeSet<(u32, u32)>,
}

impl Holder {
    pub fn new(index: u16) -> Self {
        Self {
            index,
            pairs: BTreeMap::new(),
            held: BTreeMap::new(),
            read: BTreeSet::new(),
        }
    }

    pub fn add_pair(&mut self, maker: u32, pair: Pair) {
        self.pairs.insert(maker, pair);
    }

    /// Open every new envelope addressed to this holder. A share that
    /// passes is kept. One that does not is answered with a complaint. The
    /// pair key's leaf is erased either way.
    pub fn read(&mut self, board: &Board) -> Vec<Complaint> {
        let mut complaints = Vec::new();
        for (&(outcome, maker), entry) in &board.entries {
            if board.excluded.contains(&maker) || !self.read.insert((outcome, maker)) {
                continue;
            }
            let tag = board.lane.tag(outcome);
            let Some(pair) = self.pairs.get_mut(&maker) else {
                continue;
            };
            let Ok(key) = pair.key(tag) else { continue };
            let share = share_for(&board.lane.params, entry, self.index, &key)
                .filter(|share| entry.checked.share_ok(&entry.keyed.dealing, share));
            match share {
                Some(share) => {
                    self.held.insert((outcome, maker), share);
                }
                None => {
                    let reveal = pair.reveal(tag).expect("the key was just derived");
                    complaints.push(Complaint {
                        holder: self.index,
                        maker,
                        outcome,
                        reveal,
                    });
                }
            }
            pair.erase(tag);
        }
        complaints
    }

    /// Drop the shares of makers the board has excluded.
    pub fn prune(&mut self, board: &Board) {
        self.held
            .retain(|&(_, maker), _| !board.excluded.contains(&maker));
    }

    pub fn holds(&self, outcome: u32, maker: u32) -> bool {
        self.held.contains_key(&(outcome, maker))
    }

    /// Call only after this holder's own local commit of the block that
    /// admitted `outcome` (pqtr-sched's timing rule). Publishes its shares
    /// of the usable keys of that outcome and erases every share of the
    /// lane, the other outcomes' included.
    pub fn resolve(&mut self, board: &Board, outcome: u32) -> Vec<Released> {
        self.prune(board);
        let held = std::mem::take(&mut self.held);
        held.into_iter()
            .filter(|&((o, _), _)| o == outcome)
            .map(|((outcome, maker), share)| Released {
                outcome,
                maker,
                share,
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// A named key is not usable for this outcome (not posted, excluded, or
    /// the complaint window is still open).
    NotUsable,
    TooFewKeys {
        usable: usize,
    },
    TooFewShares {
        maker: u32,
        have: usize,
    },
    /// Checked shares rebuilt a wrong secret; the maker is named.
    Forged {
        maker: u32,
    },
    Envelope(pqtr_sched::Error),
}

/// A ciphertext with the policy an opener needs to rebuild.
#[derive(Clone, Debug)]
pub struct Sealed {
    pub outcome: u32,
    pub makers: Vec<u32>,
    pub need: usize,
    pub ciphertext: Vec<u8>,
}

impl Sealed {
    /// Wire size: the envelope plus four bytes per maker and the threshold.
    pub fn bytes(&self) -> usize {
        self.ciphertext.len() + 4 * self.makers.len() + 2
    }
}

/// Seal to `need` of `k` usable keys of the outcome, chosen by the sender.
pub fn seal(
    board: &Board,
    outcome: u32,
    k: usize,
    need: usize,
    ctx: &[u8],
    msg: &[u8],
    rng: &mut Drbg,
) -> Result<Sealed, OpenError> {
    let mut pool = board.usable(outcome);
    if pool.len() < k {
        return Err(OpenError::TooFewKeys { usable: pool.len() });
    }
    // A uniform k-subset, in maker order.
    for i in 0..k {
        let j = i + rng.below(pool.len() - i);
        pool.swap(i, j);
    }
    pool.truncate(k);
    pool.sort_unstable();
    seal_to(board, outcome, &pool, need, ctx, msg)
}

/// Seal to named makers.
pub fn seal_to(
    board: &Board,
    outcome: u32,
    makers: &[u32],
    need: usize,
    ctx: &[u8],
    msg: &[u8],
) -> Result<Sealed, OpenError> {
    let ciphertext = board
        .access(outcome, makers, need, true)?
        .encrypt(ctx, msg)
        .map_err(OpenError::Envelope)?;
    Ok(Sealed {
        outcome,
        makers: makers.to_vec(),
        need,
        ciphertext,
    })
}

/// Open with the shares the holders published. Keys that cannot be rebuilt
/// are skipped; `need` rebuilt keys open the ciphertext.
pub fn open(
    board: &mut Board,
    sealed: &Sealed,
    ctx: &[u8],
    released: &[Released],
) -> Result<Vec<u8>, OpenError> {
    let access = board.access(sealed.outcome, &sealed.makers, sealed.need, false)?;
    let mut openings = Vec::new();
    let mut failure = None;
    for &maker in &sealed.makers {
        match board.rebuild(sealed.outcome, maker, released) {
            Ok(k) => openings.push(k),
            Err(e) => {
                failure.get_or_insert(e);
            }
        }
        if openings.len() == sealed.need {
            break;
        }
    }
    if openings.len() < sealed.need {
        return Err(failure.unwrap_or(OpenError::NotUsable));
    }
    access
        .decrypt(ctx, &sealed.ciphertext, &openings)
        .map_err(OpenError::Envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A post with no key at all is refused for its shape before anything is built from it, on a
    /// lane with outcomes and on one without.
    #[test]
    fn a_post_without_keys_is_refused_for_its_shape() {
        for outcomes in [0, 2] {
            let lane = Lane {
                params: Params::new(9, 6, 64, 8),
                chain_id: 7,
                epoch: 3,
                lane: 40,
                outcomes,
                holders: sha3_256(&[b"holder body"]),
            };
            let mut board = Board::new(lane);
            let post = Post {
                maker: 1,
                keys: Vec::new(),
                signature: Vec::new(),
            };
            assert_eq!(
                board.submit(post),
                Err(Rejected::Shape),
                "outcomes {outcomes}"
            );
            assert!(board.named.is_empty() && !board.is_excluded(1));
        }
    }
}
