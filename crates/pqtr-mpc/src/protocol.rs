//! Message-passing engine for actively secure, dealer-free sessions with identifiable abort.
//!
//! Each participant is a [`Party`] that holds only its own seed, inbox and derived state. A session
//! is a fixed sequence of rounds; in every round each party's outgoing traffic is a deterministic
//! function of its seed, its inbox and the public chain. An [`Adversary`] replaces the outgoing
//! traffic of corrupt parties arbitrarily (it sees honest traffic of the round first, i.e. it is
//! rushing). Point-to-point messages are authenticated by one ML-DSA-65 signature per sender and
//! round, over the Merkle root of that round's messages, posted on the chain; each message carries
//! its Merkle path. Other chain posts are authenticated by the chain.
//!
//! Every session has two phases:
//! 1. **Preprocessing (abortable).** Deal random sharings, extract with a Vandermonde matrix,
//!    (key generation only) square-and-open the bit candidates through collectors, each square
//!    share masked by pairwise mask streams that cancel in the collector's sum, then draw coins by commit-reveal
//!    *after* everything checked is fixed, and open blinded random linear combinations over
//!    `GF(3329^13)`. If any check fails, the batch is discarded and every party publishes its seed
//!    and its inbox; everyone replays every party's honest program and blames exactly the parties
//!    whose signed traffic differs from the replay ([`resolve_dispute`]). Nothing secret has been
//!    opened yet, so publishing the discarded batch leaks nothing about any key.
//!
//!    A message that does not arrive does not end the session. A party knows from whom it must
//!    hear in each round ([`Plan::expects`]); after every point-to-point round it posts the
//!    senders it has not heard from ([`Round::Complain`]), and each sender named posts that
//!    message on the chain ([`Round::Answer`]), where the recipient reads it. A sender that leaves
//!    a complaint unanswered is excluded from the chain alone. The two members of a complaint are
//!    a pair, of whom one is faulty; their link goes over the chain in later sessions, and a party
//!    in pairs with more parties than could be faulty is excluded.
//!
//!    Silence is absence, not fault. A party with nothing on the chain where something was due
//!    (a coin reveal, an answer, a dispute reveal, any post of its program) is excluded from the
//!    session's re-run and listed as absent; a party that a round reached late looks like that,
//!    so nobody is slashed for it. Only a post that the chain shows to be wrong is slashable
//!    ([`DisputeResult`]). Every aborted session excludes a party that is corrupt or late, and of
//!    those there are at most `f`, so at most `f` sessions are aborted. What keeps a late honest
//!    party from being blamed, whatever drives it: the chain says which of its rounds are final
//!    ([`Chain::finalize`]), a party acts for a round only on a chain in which every earlier
//!    round is final ([`Party::step`]), and it stores no message of a point-to-point round after
//!    it has closed that round, which it does when it lists what is missing of it or, at the
//!    latest, when it first reads it ([`Party::complaints`], [`Party::step_stored`]). Its posts
//!    are then its program's output on the inbox it presents and on the chain as every later
//!    reader sees it, whenever they arrive; lateness shows as something missing and as nothing
//!    else, and a post that arrives after its round is closed is not admitted.
//! 2. **Output (never aborts).** After the checks pass, each party erases everything that could
//!    explain its part in the session. Then, unpacked, it posts its share of the output (`t̂` for key
//!    generation, `W = X + M` for resharing) on the chain and everyone Reed–Solomon decodes it at
//!    degree `f < n/3`; wrong posts are corrected and their senders listed as slashable, and
//!    missing ones are listed as absent.
//!    Packed key generation opens `t̂` from hash-committed shares instead (`crate::packed`). Either
//!    way the output is guaranteed.
//!
//! A party's whole program is [`Party::step`]; a session is [`Plan::schedule`]. The dispute replay
//! runs the same function on a presented seed and inbox.
//!
//! **Erasure and its timing.** Between the two phases lies [`Round::Erase`], a wait of length `Δ`
//! in which nothing is sent. A party erases when it sees the check round final on the chain, and
//! a party sends or posts its share of `t̂` only after it has erased and only once `Δ` has passed
//! since that finality. `Δ` is a protocol parameter that must exceed the time finality takes to
//! reach every honest party (a synchrony assumption on the chain). Then every honest party has
//! erased before any honest share of `t̂` is visible, which is what security against adaptive
//! corruption needs. A party that finality reaches later than `Δ` has not erased when the opening
//! starts: it stays out of the opening, the opening does not wait for it, and for that session it
//! counts among the parties the adversary may hold. It is listed as absent, not as slashed: a
//! missing post in the output phase is what lateness looks like, and is evidence of nothing.
use crate::{
    ext::{EXT_BYTES, EXT_DEG, Ext},
    field::{F, Q},
    ring::Matrix,
    sharing::{dot, dot_base_ext, interpolate, shamir_shares, slot_points, vandermonde_extractor},
};
use pqtr_core::{
    Hash,
    merkle::{self, Path, Tree},
    sha3_256, sig,
};
use libcrux_ml_kem::mlkem768;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

/// Participant index inside one session's roster (all committees concatenated).
pub type Pid = usize;

/// Rows sacrificed per sharing type as the `GF(3329^13)` blind of its check.
pub const BLIND: usize = EXT_DEG;
/// Field elements of a pairwise mask seed (22 * log2(3329) > 257 bits).
pub const PAIR_SEED: usize = 22;
/// Bits per ML-KEM-768 key: four bits per CBD₂ coefficient of `s` and `e` (`z` comes from
/// rows of its own, [`crate::release::Z_ELEMS`] per key, which are not bits).
pub const BITS_PER_KEY: usize = 4 * 1536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Round {
    Deal,
    Square,
    Announce,
    Commit,
    Reveal,
    Check,
    Open,
    Dispute,
    // Rounds of the packed key generation (`crate::packed`).
    /// Collectors send every member its evaluations of the root interpolants.
    Roots,
    /// Members send masked rows to the kings of the storage step.
    TSend,
    /// The kings return the reduced rows and the stored blocks.
    TReturn,
    /// Reveal of coin `i` (commit-reveal; all coins are committed in `Commit`).
    Coin(u8),
    /// Masked products of compression level `l` go to that level's king.
    MulSend(u8),
    /// The king of level `l` returns the reduced products.
    MulReturn(u8),
    /// The opening king posts the public keys.
    KingPost,
    /// Every member posts one combination of its opening shares.
    Claim,
    /// Fallback: every member posts its committed opening on the chain.
    ChainOpen,
    /// Members send their committed opening shares to the opening king.
    OSend,
    /// The wait between the check round and the opening, in which nothing is sent: every party
    /// erases when it sees the check round final on the chain. Its length is the protocol
    /// parameter `Δ`, which must exceed the time in which finality reaches every honest party.
    Erase,
    /// After point-to-point round number `i` of the schedule: every party posts the senders whose
    /// message of that round it expected and does not hold.
    Complain(u8),
    /// After `Complain(i)`, if anybody complained: the senders named post those messages.
    Answer(u8),
}

impl Round {
    /// Does this round carry point-to-point messages (and so a signed round root)? The other
    /// rounds carry one chain post per party.
    pub fn is_p2p(self) -> bool {
        matches!(self, Round::Deal | Round::Square | Round::Roots | Round::TSend | Round::TReturn | Round::MulSend(_) | Round::MulReturn(_) | Round::OSend)
    }

    /// The byte that stands for this round in Merkle leaves and signed digests.
    pub fn code(self) -> u8 {
        match self {
            Round::Deal => 1,
            Round::Square => 2,
            Round::Announce => 3,
            Round::Commit => 4,
            Round::Reveal => 5,
            Round::Check => 6,
            Round::Open => 7,
            Round::Dispute => 8,
            Round::Roots => 9,
            Round::TSend => 10,
            Round::TReturn => 11,
            Round::KingPost => 12,
            Round::Claim => 13,
            Round::ChainOpen => 14,
            Round::OSend => 15,
            Round::Erase => 16,
            Round::Coin(i) => 32 + (i & 31),
            Round::MulSend(l) => 64 + (l & 31),
            Round::MulReturn(l) => 96 + (l & 31),
            // These rounds carry no point-to-point messages and no round root.
            Round::Complain(i) => 128 + (i & 63),
            Round::Answer(i) => 192 + (i & 63),
        }
    }
}

/// Bytes of the salt in the Merkle leaf of a point-to-point message.
pub const LEAF_SALT: usize = 32;

/// A point-to-point message. It is authenticated by `path`: its position in the Merkle tree of
/// everything its sender committed to in that round, whose root the sender signed and posted on the
/// chain ([`PostBody::Root`]).
///
/// The leaf is a hash of the message with `salt`, which the sender draws afresh for every
/// message and sends with it. Roots are public and the path of one message holds hashes over the
/// others, so without the salt a leaf could be tested against a guess of a message (a body of
/// one field element has 3,329 values), and a party that erased its messages but kept shares
/// from which they can be recomputed would still be tied to the roots. The recipient stores the
/// salt with the message and erases both together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg {
    pub session: Hash,
    pub round: Round,
    pub from: Pid,
    pub to: Pid,
    pub body: Vec<F>,
    pub salt: [u8; LEAF_SALT],
    pub path: Path,
}

impl Msg {
    /// The Merkle leaf of this message.
    fn leaf(&self) -> Hash {
        merkle::leaf(&Self::leaf_bytes(&self.session, self.round, self.from, self.to, &self.body, &self.salt))
    }

    fn leaf_bytes(session: &Hash, round: Round, from: Pid, to: Pid, body: &[F], salt: &[u8; LEAF_SALT]) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + 2 * body.len());
        out.extend_from_slice(b"pqtr/mpc/v2/msg");
        out.extend_from_slice(session);
        out.push(round.code());
        out.extend_from_slice(&(from as u32).to_le_bytes());
        out.extend_from_slice(&(to as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        for x in body {
            out.extend_from_slice(&x.0.to_le_bytes());
        }
        out.extend_from_slice(salt);
        out
    }
}

/// Commit to the messages `from` sends in `round`: one salted Merkle leaf per `(to, body)` entry,
/// in order of recipient, each with a fresh salt. Returns the root, the leaf count and the
/// messages with their salts and paths (`None` if there is nothing to send). The sender signs
/// `(session, round, from, count, root)` once.
pub fn commit_round(session: &Hash, round: Round, from: Pid, entries: &[(Pid, Vec<F>)]) -> Option<(Hash, u32, Vec<Msg>)> {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| entries[i].0);
    let mut salts = vec![[0u8; LEAF_SALT]; entries.len()];
    for salt in salts.iter_mut() {
        getrandom::fill(salt).expect("OS randomness");
    }
    let leaves = order.iter().map(|&i| merkle::leaf(&Msg::leaf_bytes(session, round, from, entries[i].0, &entries[i].1, &salts[i]))).collect();
    let tree = Tree::new(leaves)?;
    let mut msgs: Vec<Option<Msg>> = vec![None; entries.len()];
    for (pos, &i) in order.iter().enumerate() {
        let (to, body) = entries[i].clone();
        msgs[i] = Some(Msg { session: *session, round, from, to, body, salt: salts[i], path: tree.path(pos as u32)? });
    }
    Some((tree.root(), entries.len() as u32, msgs.into_iter().collect::<Option<Vec<_>>>()?))
}

/// An on-chain relay of a point-to-point message, sealed to its recipient's pre-committed
/// one-time ML-KEM-768 public key for `(session, round, from -> to)`.
///
/// `leaf` and `path` open publicly under `from`'s signed [`PostBody::Root`] of `round`, while the
/// 32-byte message salt and the canonical field elements of the body are encrypted inside
/// `sealed_body` (`pqtr_core::body::seal`), so the public board reveals nothing about the share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRelay {
    pub session: Hash,
    pub round: Round,
    pub from: Pid,
    pub to: Pid,
    pub leaf: Hash,
    pub path: Path,
    pub kem_ct: Box<[u8; 1088]>,
    pub sealed_body: Vec<u8>,
}

/// Everything a party publishes in a dispute: its seed, the direct messages it received, the
/// one-time 64-byte ML-KEM-768 leaf seeds of any relayed or complained incoming slots, and the
/// leaf salts and encapsulation coins of any outgoing relays it posted on the chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisputeReveal {
    pub seed: [u8; 32],
    pub inbox: Vec<Msg>,
    pub relay_seeds: BTreeMap<(Round, Pid), [u8; 64]>,
    pub sent_relays: BTreeMap<(Round, Pid), ([u8; LEAF_SALT], [u8; 32])>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PostBody {
    Fields(Vec<F>),
    Commit(Hash),
    /// Packed key generation: the commitment to the opening shares, then one commitment per coin,
    /// the anchor root, and the pre-coin check commitment root.
    Commits(Vec<Hash>),
    Reveal([u8; 32]),
    Check {
        values: Vec<Ext>,
        complaint: bool,
        proof: Option<Box<crate::ligero::PrecoinOpening>>,
    },
    /// The signed Merkle root of everything the author sends point to point in this round.
    Root { root: Hash, count: u32, sig: Vec<u8> },
    /// A point-to-point message carried on the chain instead, sealed to its recipient's one-time
    /// ML-KEM-768 relay key: between a pair with an earlier complaint, or as the answer to a
    /// complaint.
    Relay(SealedRelay),
    /// The senders whose message of a point-to-point round the author expected and does not hold.
    Complain(Vec<Pid>),
    Dispute(Box<DisputeReveal>),
}

impl PostBody {
    /// Is this post in the one form its kind has? Field elements are canonical, and a list of
    /// complaints is strictly increasing: no sender twice, and a reader finds a sender in it by
    /// bisection, whatever its length.
    pub fn well_formed(&self) -> bool {
        match self {
            PostBody::Fields(v) => canonical(v),
            PostBody::Check { values, proof, .. } => {
                values.iter().all(|e| canonical(&e.0))
                    && proof.as_ref().is_none_or(|p| p.well_formed())
            }
            PostBody::Complain(list) => list.windows(2).all(|w| w[0] < w[1]),
            _ => true,
        }
    }

    fn wire_bytes(&self) -> usize {
        match self {
            PostBody::Fields(v) => (12 * v.len()).div_ceil(8),
            PostBody::Commit(_) | PostBody::Reveal(_) => 32,
            PostBody::Commits(v) => 32 * v.len(),
            PostBody::Check { values, proof, .. } => {
                values.len() * EXT_BYTES + 1 + proof.as_ref().map_or(0, |p| p.wire_bytes())
            }
            PostBody::Root { sig, .. } => 32 + 4 + sig.len(),
            PostBody::Relay(sr) => sealed_relay_wire_bytes(sr),
            PostBody::Complain(v) => 2 * v.len(),
            PostBody::Dispute(d) => {
                32 + d.inbox.iter().map(|m| msg_wire_bytes(m) + 8).sum::<usize>()
                    + 68 * d.relay_seeds.len()
                    + 68 * d.sent_relays.len()
            }
        }
    }
}

fn sealed_relay_wire_bytes(sr: &SealedRelay) -> usize {
    32 + 4 + 32 * sr.path.siblings.len() + 1088 + sr.sealed_body.len() + 4
}

/// Body (12 bits per element), leaf salt, and Merkle path (leaf index and 32 bytes per level).
fn msg_wire_bytes(m: &Msg) -> usize {
    msg_payload_bytes(m) + LEAF_SALT + msg_path_bytes(m)
}

fn msg_payload_bytes(m: &Msg) -> usize {
    (12 * m.body.len()).div_ceil(8)
}

fn msg_path_bytes(m: &Msg) -> usize {
    4 + 32 * m.path.siblings.len()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Post {
    pub round: Round,
    pub from: Pid,
    pub body: PostBody,
}

/// The public broadcast channel (the BFT chain). Every party sees the same ordered posts; a post's
/// author is authenticated by the chain. For each `(round, author)` only the first non-relay post
/// counts, and only if every field element in it is canonical.
///
/// [`Chain::get`] and [`Chain::relay`] are the only readers of posts. The parties during a session
/// and the dispute resolver afterwards both go through them, so they read the same thing.
///
/// **Finality.** A post names the round it belongs to, and the chain admits it only while that
/// round is open. When the chain closes a round ([`Chain::finalize`]) the round is *final*: its
/// posts are those the chain holds and no other will ever count. What is in a round that is not
/// final can still grow, so "nothing was posted" is a fact only about a final round. A copy of
/// the chain that a validator holds is a prefix of it, with the rounds final that were final
/// when the copy was taken. [`Party`] acts for a round only on a chain in which every earlier
/// round of the session is final ([`Plan::final_before`]), and [`resolve_dispute`] judges only
/// a chain in which every round it reads is: a view that lacks posts which are still to come
/// makes a party do nothing, and never something that a later reader of the whole chain finds
/// to contradict it.
#[derive(Clone, Debug, Default)]
pub struct Chain {
    pub posts: Vec<Post>,
    /// Position of the first non-relay post of each `(round, author)` among the first `indexed`
    /// posts. Posts appended through [`Chain::push`] are indexed; otherwise `get` scans.
    first: HashMap<(Round, Pid), usize>,
    indexed: usize,
    /// Positions of indexed posts that are malformed ([`PostBody::well_formed`]). Whether a
    /// post is well formed is decided once, when it is indexed, and not again by every reader:
    /// a post can be as long as its author likes.
    malformed: std::collections::HashSet<usize>,
    /// The rounds that are final.
    finals: BTreeSet<Round>,
}

impl Chain {
    /// Append a post, if its round is still open. A post of a round that is final is not
    /// admitted (`false`): for every reader it does not exist.
    pub fn push(&mut self, post: Post) -> bool {
        if self.finals.contains(&post.round) {
            return false;
        }
        if self.indexed == self.posts.len() {
            if !matches!(post.body, PostBody::Relay(_)) && !self.first.contains_key(&(post.round, post.from)) {
                self.first.insert((post.round, post.from), self.posts.len());
                if !post.body.well_formed() {
                    self.malformed.insert(self.posts.len());
                }
            }
            self.indexed += 1;
        }
        self.posts.push(post);
        true
    }

    /// Close `round`: it is final from here on. A round that ends with no post is closed like
    /// any other (an answer round when nobody complained; the rounds of a cheap opening that
    /// too few members took part in).
    pub fn finalize(&mut self, round: Round) {
        self.finals.insert(round);
    }

    /// Is `round` final in this chain: are its posts all there?
    pub fn is_final(&self, round: Round) -> bool {
        self.finals.contains(&round)
    }

    /// `from`'s post of `round`: its first non-relay post made in that round. A malformed post
    /// ([`PostBody::well_formed`]) counts as no post.
    pub fn get(&self, round: Round, from: Pid) -> Option<&PostBody> {
        if self.indexed == self.posts.len() {
            let &i = self.first.get(&(round, from))?;
            return (!self.malformed.contains(&i)).then(|| &self.posts[i].body);
        }
        let found = self.posts.iter().find(|p| p.round == round && p.from == from && !matches!(p.body, PostBody::Relay(_)))?;
        found.body.well_formed().then_some(&found.body)
    }

    /// The sealed relay `from` sent to `to` in `round` over the chain (a disputed pair's link):
    /// the first relay post that `from` made **in that round** whose outer Merkle path opens under
    /// `from`'s signed root. Decryption requires `to`'s one-time leaf seed.
    pub fn relay(&self, plan: &Plan, pki: &Pki, round: Round, from: Pid, to: Pid) -> Option<&SealedRelay> {
        self.carried_outer(plan, pki, round, round, from, to)
    }

    /// The sealed answer to `to`'s complaint about `from`'s message of `round`: the first
    /// outer-valid relay of that message that `from` posted in the answer round.
    pub fn answer(&self, plan: &Plan, pki: &Pki, round: Round, from: Pid, to: Pid) -> Option<&SealedRelay> {
        let (_, answer) = plan.complaint_rounds(round)?;
        self.carried_outer(plan, pki, answer, round, from, to)
    }

    /// Decrypt the message `from` relayed to `to` in `posted_in` for `round`, using `to`'s
    /// one-time 64-byte leaf seed `d_seed`.
    pub fn open_carried(
        &self,
        plan: &Plan,
        pki: &Pki,
        posted_in: Round,
        round: Round,
        from: Pid,
        to: Pid,
        d_seed: &[u8; 64],
    ) -> Option<Msg> {
        self.posts.iter().find_map(|p| match &p.body {
            PostBody::Relay(sr)
                if p.round == posted_in
                    && p.from == from
                    && sr.round == round
                    && sr.from == from
                    && sr.to == to =>
            {
                open_sealed_relay(plan, pki, self, sr, d_seed)
            }
            _ => None,
        })
    }

    /// There is no readable message from `from` to `to` of `round` on the chain where one was due
    /// (posted in `posted_in`: the round itself on a relayed link, the answer round after a
    /// complaint). Is that a wrong post of `from`, and not only a missing one?
    /// - `from`'s post of `round` is not a root with its signature: it posted, under its name,
    ///   something its program never posts.
    /// - Its signed root is there, and it posted a relay for this slot that fails outer Merkle
    ///   verification or fails decryption under `to`'s verified dispute leaf seed.
    ///
    /// With no post in `round`, or no message for the slot in `posted_in`, there is only an
    /// omission, which a party that the round reached late shows too.
    pub fn carried_wrongly(&self, plan: &Plan, pki: &Pki, posted_in: Round, round: Round, from: Pid, to: Pid) -> bool {
        if self.signed_root(plan, pki, round, from).is_none() {
            return self.posted(round, from);
        }
        self.posts.iter().any(|p| matches!(&p.body, PostBody::Relay(sr) if p.round == posted_in && p.from == from && sr.round == round && sr.from == from && sr.to == to && (!outer_readable(plan, pki, self, sr) || self.dispute_rejects_relay(plan, pki, sr))))
    }

    fn dispute_rejects_relay(&self, plan: &Plan, pki: &Pki, sr: &SealedRelay) -> bool {
        let Some(PostBody::Dispute(d)) = self.get(Round::Dispute, sr.to) else {
            return false;
        };
        let Some(d_seed) = d.relay_seeds.get(&(sr.round, sr.from)) else {
            return false;
        };
        pki.verify_relay_seed(&plan.session, sr.round, sr.from, sr.to, d_seed)
            && open_sealed_relay(plan, pki, self, sr, d_seed).is_none()
    }

    fn carried_outer(&self, plan: &Plan, pki: &Pki, posted_in: Round, round: Round, from: Pid, to: Pid) -> Option<&SealedRelay> {
        self.posts.iter().find_map(|p| match &p.body {
            PostBody::Relay(sr) if p.round == posted_in && p.from == from && sr.round == round && sr.from == from && sr.to == to && outer_readable(plan, pki, self, sr) => Some(sr),
            _ => None,
        })
    }

    /// Inspect a `SealedRelay` on a finalized dispute chain using the verified dispute reveals
    /// (`to`'s verified leaf seed if present, or `from`'s `(salt, enc_coins)` otherwise).
    pub fn inspect_disputed_relay(&self, plan: &Plan, pki: &Pki, sr: &SealedRelay) -> Option<Msg> {
        if !outer_readable(plan, pki, self, sr) {
            return None;
        }
        if let Some(PostBody::Dispute(d)) = self.get(Round::Dispute, sr.to)
            && let Some(d_seed) = d.relay_seeds.get(&(sr.round, sr.from))
            && pki.verify_relay_seed(&plan.session, sr.round, sr.from, sr.to, d_seed)
        {
            return open_sealed_relay(plan, pki, self, sr, d_seed);
        }
        if let Some(PostBody::Dispute(d)) = self.get(Round::Dispute, sr.from) {
            let mut inbox: BTreeMap<Round, BTreeMap<Pid, Vec<F>>> = BTreeMap::new();
            for m in &d.inbox {
                if m.to == sr.from && readable(plan, pki, self, m) {
                    inbox.entry(m.round).or_default().insert(m.from, m.body.clone());
                }
            }
            for &r in &plan.rounds_p2p() {
                for sender in plan.participants() {
                    if (plan.relayed(sender, sr.from) || plan.complained(self, r, sender, sr.from))
                        && let Some(d_seed) = d.relay_seeds.get(&(r, sender))
                        && pki.verify_relay_seed(&plan.session, r, sender, sr.from, d_seed)
                    {
                        let posted_in = if plan.relayed(sender, sr.from) {
                            r
                        } else {
                            plan.complaint_rounds(r).map_or(r, |(_, ans)| ans)
                        };
                        if let Some(m) = self.open_carried(plan, pki, posted_in, r, sender, sr.from, d_seed) {
                            inbox.entry(r).or_default().insert(sender, m.body);
                        }
                    }
                }
            }
            let (exp_p2p, _) = replay(plan, sr.from, d.seed, &inbox, self);
            if let (Some(body), Some(&(salt, coins))) = (
                exp_p2p.get(&(sr.round, sr.to)),
                d.sent_relays.get(&(sr.round, sr.to)),
            ) {
                let candidate = Msg {
                    session: sr.session,
                    round: sr.round,
                    from: sr.from,
                    to: sr.to,
                    body: body.clone(),
                    salt,
                    path: sr.path.clone(),
                };
                if candidate.leaf() == sr.leaf && &seal_relay_with(pki, &candidate, coins) == sr {
                    return Some(candidate);
                }
            }
        }
        None
    }

    /// Did `from` post anything but relays in `round`, well formed or not?
    pub fn posted(&self, round: Round, from: Pid) -> bool {
        if self.indexed == self.posts.len() {
            self.first.contains_key(&(round, from))
        } else {
            self.posts.iter().any(|p| p.round == round && p.from == from && !matches!(p.body, PostBody::Relay(_)))
        }
    }

    /// The root `from` committed its point-to-point messages of `round` to, with the leaf count:
    /// its post of that round, if that is a root carrying `from`'s valid signature.
    pub fn signed_root(&self, plan: &Plan, pki: &Pki, round: Round, from: Pid) -> Option<(Hash, u32)> {
        match self.get(round, from) {
            Some(PostBody::Root { root, count, sig }) if pki.verify_root(&plan.session, round, from, *count, root, sig) => Some((*root, *count)),
            _ => None,
        }
    }
}

/// Are all values field elements in canonical form?
fn canonical(v: &[F]) -> bool {
    v.iter().all(|x| x.0 < Q)
}

/// A point-to-point message a party may act on, and the only kind the dispute resolver considers:
/// from a participant of the session, with a canonical body, and opening (with its salt) under
/// the Merkle root that its sender signed and posted on the chain in the message's round. The
/// leaf and the signed digest both contain the session, so a message of another session does not
/// open.
pub(crate) fn readable(plan: &Plan, pki: &Pki, chain: &Chain, m: &Msg) -> bool {
    plan.committee_of(m.from).is_some()
        && canonical(&m.body)
        && chain
            .signed_root(plan, pki, m.round, m.from)
            .is_some_and(|(root, count)| m.path.verify(&root, count, m.leaf()))
}

/// Context string of round-root signatures inside ML-DSA.
const ROOT_SIG_CONTEXT: &[u8] = b"pqtr/mpc/v2/round-root";
/// Context string of per-round one-time ML-KEM-768 relay-key schedule roots inside ML-DSA.
const RELAY_KEY_SIG_CONTEXT: &[u8] = b"pqtr/mpc/v2/relay-key-root";

fn expected_sealed_body_len(body_len: usize) -> usize {
    pqtr_core::body::OVERHEAD + LEAF_SALT + 4 + crate::ligero::pack_fields_bytes(body_len)
}

fn relay_aad(session: &Hash, round: Round, from: Pid, to: Pid, leaf: &Hash) -> [u8; 73] {
    let mut out = [0u8; 73];
    out[..32].copy_from_slice(session);
    out[32] = round.code();
    out[33..37].copy_from_slice(&(from as u32).to_le_bytes());
    out[37..41].copy_from_slice(&(to as u32).to_le_bytes());
    out[41..73].copy_from_slice(leaf);
    out
}

/// Publicly checkable outer validity of a [`SealedRelay`]: its sender is in the session, its
/// ciphertext length matches the plan's message length, and its outer Merkle path opens `sr.leaf`
/// under `sr.from`'s signed root of `sr.round`.
pub(crate) fn outer_readable(plan: &Plan, pki: &Pki, chain: &Chain, sr: &SealedRelay) -> bool {
    sr.session == plan.session
        && plan.committee_of(sr.from).is_some()
        && plan
            .body_len(sr.round, sr.from, sr.to)
            .is_some_and(|len| sr.sealed_body.len() == expected_sealed_body_len(len))
        && chain
            .signed_root(plan, pki, sr.round, sr.from)
            .is_some_and(|(root, count)| sr.path.verify(&root, count, sr.leaf))
}

/// Seal `m` to recipient `m.to`'s committed one-time ML-KEM-768 relay public key for
/// `(m.session, m.round, m.from -> m.to)`.
pub fn seal_relay_with(pki: &Pki, m: &Msg, enc_coins: [u8; 32]) -> SealedRelay {
    let entry = pki
        .relay_public_key(&m.session, m.round, m.from, m.to)
        .expect("recipient has a committed relay key");
    assert!(entry.verify(pki, &m.session, m.round, m.from, m.to));
    let ek = mlkem768::MlKem768PublicKey::from(*entry.pk);
    let (ct, ss) = mlkem768::encapsulate(&ek, enc_coins);
    let aead_key = sha3_256(&[b"pqtr/mpc/v2/relay-aead", ss.as_ref()]);
    let leaf = m.leaf();
    let aad = relay_aad(&m.session, m.round, m.from, m.to, &leaf);
    let packed = crate::ligero::pack_fields(&m.body);
    let mut plain = Vec::with_capacity(LEAF_SALT + 4 + packed.len());
    plain.extend_from_slice(&m.salt);
    plain.extend_from_slice(&(m.body.len() as u32).to_le_bytes());
    plain.extend_from_slice(&packed);
    let sealed_body = pqtr_core::body::seal(&aead_key, &aad, &plain).expect("fresh key");
    SealedRelay {
        session: m.session,
        round: m.round,
        from: m.from,
        to: m.to,
        leaf,
        path: m.path.clone(),
        kem_ct: Box::new(ct.as_ref().try_into().expect("ML-KEM-768 ciphertext")),
        sealed_body,
    }
}

/// Open and authenticate `sr` using recipient `sr.to`'s 64-byte leaf seed `d_seed`: verifies outer
/// Merkle inclusion under `sr.from`'s signed root, decapsulates and opens `sealed_body`, checks
/// canonical field encoding and plan length, and checks that the decrypted `(salt, body)` hashes
/// to `sr.leaf`.
pub fn open_sealed_relay(
    plan: &Plan,
    pki: &Pki,
    chain: &Chain,
    sr: &SealedRelay,
    d_seed: &[u8; 64],
) -> Option<Msg> {
    if !outer_readable(plan, pki, chain, sr) {
        return None;
    }
    let want_len = plan.body_len(sr.round, sr.from, sr.to)?;
    let kp = mlkem768::generate_key_pair(*d_seed);
    let ct = mlkem768::MlKem768Ciphertext::from(*sr.kem_ct);
    let ss = mlkem768::decapsulate(kp.private_key(), &ct);
    let aead_key = sha3_256(&[b"pqtr/mpc/v2/relay-aead", ss.as_ref()]);
    let aad = relay_aad(&sr.session, sr.round, sr.from, sr.to, &sr.leaf);
    let plain = pqtr_core::body::open(&aead_key, &aad, &sr.sealed_body).ok()?;
    if plain.len() < LEAF_SALT + 4 {
        return None;
    }
    let salt: [u8; LEAF_SALT] = plain[..LEAF_SALT].try_into().ok()?;
    let len = u32::from_le_bytes(plain[LEAF_SALT..LEAF_SALT + 4].try_into().ok()?) as usize;
    if len != want_len {
        return None;
    }
    let body = crate::ligero::unpack_fields(&plain[LEAF_SALT + 4..], len)?;
    let msg = Msg {
        session: sr.session,
        round: sr.round,
        from: sr.from,
        to: sr.to,
        body,
        salt,
        path: sr.path.clone(),
    };
    (msg.leaf() == sr.leaf).then_some(msg)
}

/// Public Merkle-committed entry for validator `to`'s one-time ML-KEM-768 relay key for
/// `(session, round, from -> to)`.
#[derive(Clone, Debug)]
pub struct RelayKeyEntry {
    pub pk: Box<[u8; 1184]>,
    pub seed_commit: Hash,
    pub path: Path,
    pub root: Hash,
    pub count: u32,
    pub sig: Vec<u8>,
}

impl RelayKeyEntry {
    pub fn verify(&self, pki: &Pki, session: &Hash, round: Round, from: Pid, to: Pid) -> bool {
        let Some(vk) = pki.verifying.get(to) else {
            return false;
        };
        if self.sig.len() != sig::SIG_LEN {
            return false;
        }
        let digest = Pki::relay_root_digest(session, round, to, self.count, &self.root);
        let leaf = Pki::relay_key_leaf(session, round, from, to, &self.pk, &self.seed_commit);
        self.path.index == from as u32
            && self.path.verify(&self.root, self.count, leaf)
            && vk.verify(RELAY_KEY_SIG_CONTEXT, &digest, &self.sig)
    }
}

struct RelaySchedule {
    root: Hash,
    count: u32,
    sig: Vec<u8>,
    tree: Tree,
    pks: Vec<Box<[u8; 1184]>>,
    seed_commits: Vec<Hash>,
}

/// ML-DSA-65 keys and pre-committed one-time ML-KEM-768 relay-key trees of all participants.
/// Private signing keys and relay master secrets never leave the engine: honest parties' roots are
/// signed by it, an adversary can sign or read relay secrets only as corrupt parties
/// ([`AdvCtx::sign_root`]), and third parties verify dispute leaf-seed openings against the
/// committed Merkle roots ([`Pki::verify_relay_seed`]).
pub struct Pki {
    signing: Vec<sig::SigningKey>,
    verifying: Vec<sig::VerifyKey>,
    relay_masters: Vec<[u8; 32]>,
    relay_trees: Mutex<BTreeMap<(Hash, Round, Pid), RelaySchedule>>,
    /// Verdicts already reached, by signed digest: the signatures found valid and those found
    /// invalid. Verification is a pure function, so this changes no answer. A root is asked
    /// about once for every message under it and by every reader; a root whose signature was
    /// rejected is asked about exactly as often, and costs a verification each time unless the
    /// rejection is remembered too. One entry per root post read (a signature of another length
    /// is refused before it gets here).
    verdicts: Mutex<BTreeMap<Hash, RootVerdicts>>,
    /// Signature verifications run (what the verdicts are there to bound).
    verifications: std::sync::atomic::AtomicUsize,
}

#[derive(Default)]
struct RootVerdicts {
    valid: Vec<Vec<u8>>,
    invalid: Vec<Vec<u8>>,
}

impl Pki {
    pub fn new(tag: &[u8], count: usize) -> Self {
        let mut master = [0u8; 32];
        getrandom::fill(&mut master).expect("OS randomness");
        let (verifying, signing) = (0..count)
            .map(|i| sig::keygen(&sha3_256(&[b"pqtr/mpc/v2/pki", tag, &master, &(i as u64).to_le_bytes()])))
            .unzip();
        let relay_masters = (0..count)
            .map(|i| sha3_256(&[b"pqtr/mpc/v2/relay-master", tag, &master, &(i as u64).to_le_bytes()]))
            .collect();
        Self {
            signing,
            verifying,
            relay_masters,
            relay_trees: Mutex::new(BTreeMap::new()),
            verdicts: Mutex::new(BTreeMap::new()),
            verifications: Default::default(),
        }
    }

    pub(crate) fn derive_relay_leaf_seed(&self, session: &Hash, round: Round, from: Pid, to: Pid) -> [u8; 64] {
        let mut out = [0u8; 64];
        pqtr_core::shake256(
            &[
                b"pqtr/mpc/v2/relay-leaf-seed",
                &self.relay_masters[to],
                session,
                &[round.code()],
                &(from as u32).to_le_bytes(),
                &(to as u32).to_le_bytes(),
            ],
            &mut out,
        );
        out
    }

    fn relay_seed_commit(session: &Hash, round: Round, from: Pid, to: Pid, d_seed: &[u8; 64]) -> Hash {
        sha3_256(&[
            b"pqtr/mpc/v2/relay-seed-commit",
            session,
            &[round.code()],
            &(from as u32).to_le_bytes(),
            &(to as u32).to_le_bytes(),
            d_seed,
        ])
    }

    fn relay_key_leaf(
        session: &Hash,
        round: Round,
        from: Pid,
        to: Pid,
        pk: &[u8; 1184],
        seed_commit: &Hash,
    ) -> Hash {
        merkle::leaf(&[
            b"pqtr/mpc/v2/relay-key-leaf".as_slice(),
            session,
            &[round.code()],
            &(from as u32).to_le_bytes(),
            &(to as u32).to_le_bytes(),
            pk,
            seed_commit,
        ].concat())
    }

    fn relay_root_digest(session: &Hash, round: Round, to: Pid, count: u32, root: &Hash) -> Hash {
        sha3_256(&[
            b"pqtr/mpc/v2/relay-key-root",
            session,
            &[round.code()],
            &(to as u32).to_le_bytes(),
            &count.to_le_bytes(),
            root,
        ])
    }

    fn ensure_relay_schedule(&self, session: &Hash, round: Round, to: Pid) {
        if self.relay_trees.lock().unwrap().contains_key(&(*session, round, to)) {
            return;
        }
        let n = self.verifying.len();
        let mut pks = Vec::with_capacity(n);
        let mut seed_commits = Vec::with_capacity(n);
        let mut leaves = Vec::with_capacity(n);
        for from in 0..n {
            let d_seed = self.derive_relay_leaf_seed(session, round, from, to);
            let kp = mlkem768::generate_key_pair(d_seed);
            let pk = Box::new(*kp.pk());
            let sc = Self::relay_seed_commit(session, round, from, to, &d_seed);
            leaves.push(Self::relay_key_leaf(session, round, from, to, &pk, &sc));
            pks.push(pk);
            seed_commits.push(sc);
        }
        let tree = Tree::new(leaves).expect("non-empty roster");
        let root = tree.root();
        let count = n as u32;
        let sig = self.signing[to].sign(
            RELAY_KEY_SIG_CONTEXT,
            &Self::relay_root_digest(session, round, to, count, &root),
        );
        self.relay_trees.lock().unwrap().insert(
            (*session, round, to),
            RelaySchedule { root, count, sig, tree, pks, seed_commits },
        );
    }

    /// Publicly fetch validator `to`'s committed one-time ML-KEM-768 relay key and Merkle opening
    /// for `(session, round, from -> to)`.
    pub fn relay_public_key(
        &self,
        session: &Hash,
        round: Round,
        from: Pid,
        to: Pid,
    ) -> Option<RelayKeyEntry> {
        let n = self.verifying.len();
        if from >= n || to >= n {
            return None;
        }
        self.ensure_relay_schedule(session, round, to);
        let guard = self.relay_trees.lock().unwrap();
        let sched = guard.get(&(*session, round, to))?;
        Some(RelayKeyEntry {
            pk: sched.pks[from].clone(),
            seed_commit: sched.seed_commits[from],
            path: sched.tree.path(from as u32)?,
            root: sched.root,
            count: sched.count,
            sig: sched.sig.clone(),
        })
    }

    /// Publicly verify a 64-byte leaf seed revealed by `to` in `Round::Dispute` against `to`'s
    /// signed Merkle relay-key root for `(session, round, from -> to)`.
    pub fn verify_relay_seed(
        &self,
        session: &Hash,
        round: Round,
        from: Pid,
        to: Pid,
        d_seed: &[u8; 64],
    ) -> bool {
        let Some(entry) = self.relay_public_key(session, round, from, to) else {
            return false;
        };
        if !entry.verify(self, session, round, from, to) {
            return false;
        }
        if Self::relay_seed_commit(session, round, from, to, d_seed) != entry.seed_commit {
            return false;
        }
        let kp = mlkem768::generate_key_pair(*d_seed);
        kp.pk() == &*entry.pk
    }

    fn root_digest(session: &Hash, round: Round, from: Pid, count: u32, root: &Hash) -> Hash {
        sha3_256(&[b"pqtr/mpc/v2/round-root", session, &[round.code()], &(from as u32).to_le_bytes(), &count.to_le_bytes(), root])
    }

    pub(crate) fn sign_root(&self, session: &Hash, round: Round, from: Pid, count: u32, root: &Hash) -> Vec<u8> {
        self.signing[from].sign(ROOT_SIG_CONTEXT, &Self::root_digest(session, round, from, count, root))
    }

    /// Did `from` sign `root` as the root of its `count` messages of `round` in `session`?
    pub fn verify_root(&self, session: &Hash, round: Round, from: Pid, count: u32, root: &Hash, sig: &[u8]) -> bool {
        let Some(key) = self.verifying.get(from) else { return false };
        if sig.len() != sig::SIG_LEN {
            return false;
        }
        let digest = Self::root_digest(session, round, from, count, root);
        if let Some(known) = self.verdicts.lock().unwrap().get(&digest) {
            if known.valid.iter().any(|s| s == sig) {
                return true;
            }
            if known.invalid.iter().any(|s| s == sig) {
                return false;
            }
        }
        self.verifications.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ok = key.verify(ROOT_SIG_CONTEXT, &digest, sig);
        let mut verdicts = self.verdicts.lock().unwrap();
        let known = verdicts.entry(digest).or_default();
        if ok { known.valid.push(sig.to_vec()) } else { known.invalid.push(sig.to_vec()) }
        ok
    }

    /// How many signature verifications this has run.
    pub fn verifications(&self) -> usize {
        self.verifications.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[derive(Clone, Debug)]
pub struct Committee {
    /// Active members in evaluation order; member `members[i]` holds the evaluation at `F(point(members[i]))`.
    pub members: Vec<Pid>,
    /// Privacy threshold (sharing degree) of this committee.
    pub degree: usize,
    /// Upper bound on corrupt members still active (original `f` minus parties excluded as corrupt).
    pub corrupt_bound: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub committee: usize,
    pub degree: usize,
    pub zero: bool,
    /// Slots of the sharing (1: the secret at 0). A zero target vanishes on all of them: such a
    /// sharing can be added to stored packed shares without changing any key.
    pub slots: usize,
}

/// A family of random sharings: each dealer of committee `dealers` deals `chunks` random secrets,
/// each shared once per target (same secret on every target); outputs are Vandermonde-extracted.
#[derive(Clone, Debug)]
pub struct TypeSpec {
    pub dealers: usize,
    pub targets: Vec<Target>,
    pub rows: usize,
}

#[derive(Clone, Debug)]
pub enum Kind {
    KeyGen { rhos: Vec<[u8; 32]>, main_rows: usize },
    /// Packed key generation; everything about it is in [`Plan::packed`].
    KeyGenPacked,
    Refresh,
    Reshare,
}

/// What the members of a session that makes stored shares anchor ([`crate::anchor`]).
#[derive(Clone, Debug)]
pub struct AnchorPlan {
    /// The committee whose members hold the new shares and anchor them.
    pub committee: usize,
    /// The family whose extracted rows hold the mask sharings, and the first of those rows.
    pub family: usize,
    pub first: usize,
    /// Keys, and per key the elements of a stored share and the blocks among them.
    pub keys: usize,
    pub share_len: usize,
    pub blocks: usize,
    /// The stored degree: the degree of the fingerprint polynomial of each key.
    pub degree: usize,
    /// Participant `p` is validator `p - base` of the committee's `n` validators.
    pub base: Pid,
    pub n: usize,
}

pub struct Plan {
    pub session: Hash,
    pub kind: Kind,
    pub committees: Vec<Committee>,
    pub types: Vec<TypeSpec>,
    /// Unordered disputed pairs whose point-to-point traffic is relayed over the chain.
    pub relay: BTreeSet<(Pid, Pid)>,
    /// `points[p]`: evaluation point of participant `p` within its committee.
    pub points: BTreeMap<Pid, F>,
    member_of: BTreeMap<Pid, usize>,
    extractors: Vec<(usize, Vec<F>)>,
    /// Key generation: per collector (by member index), its basis of `2 * degree + 1` members and
    /// their Lagrange coefficients at 0.
    square: Vec<(Vec<Pid>, Vec<F>)>,
    /// Packed key generation: its layout and public tables.
    pub(crate) packed: Option<Box<crate::packed::Packed>>,
    /// Sessions that make stored shares (all but the packed key generation, which anchors in
    /// its own engine): what is anchored.
    pub anchor: Option<AnchorPlan>,
    checked: std::sync::OnceLock<bool>,
}

impl Plan {
    pub fn new(session: Hash, kind: Kind, committees: Vec<Committee>, types: Vec<TypeSpec>, relay: BTreeSet<(Pid, Pid)>, points: BTreeMap<Pid, F>) -> Self {
        let mut member_of = BTreeMap::new();
        for (c, com) in committees.iter().enumerate() {
            for &p in &com.members {
                member_of.insert(p, c);
            }
        }
        let extractors = types
            .iter()
            .map(|t| {
                let com = &committees[t.dealers];
                let m = com.members.len();
                let k = m - com.corrupt_bound;
                (k, vandermonde_extractor(k, m))
            })
            .collect();
        let square = match kind {
            Kind::KeyGen { .. } => {
                let com = &committees[0];
                let n = com.members.len();
                let size = 2 * com.degree + 1;
                assert!(size <= n, "key generation needs 2 * degree + 1 active members");
                // The square check opens a polynomial of degree `2 * degree` among the members.
                // Their posts fix it only if that many and one more of them are honest: with
                // fewer, corrupt members that post last can make any announced square pass.
                assert!(n - com.corrupt_bound >= size, "the square check needs 2 * degree + 1 honest members");
                (0..n)
                    .map(|ki| {
                        let basis: Vec<Pid> = (0..size).map(|j| com.members[(ki + j) % n]).collect();
                        let xs: Vec<F> = basis.iter().map(|p| points[p]).collect();
                        let lambda = interpolate(&xs, &[F(0)]);
                        (basis, lambda)
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        Self { session, kind, committees, types, relay, points, member_of, extractors, square, packed: None, anchor: None, checked: std::sync::OnceLock::new() }
    }

    /// The same plan with the members of `a.committee` anchoring what they will store.
    pub fn with_anchor(mut self, a: AnchorPlan) -> Self {
        self.anchor = Some(a);
        self
    }

    /// Key generation: the members that send square shares to the collector with member index
    /// `king_index`, and their Lagrange coefficients at 0. The basis rotates with the collector.
    pub fn square_basis(&self, king_index: usize) -> (&[Pid], &[F]) {
        let (basis, lambda) = &self.square[king_index];
        (basis, lambda)
    }

    /// Which member of an unordered pair chooses the pair's mask seed (balanced over all pairs).
    pub fn pair_seed_sender(a: Pid, b: Pid) -> Pid {
        let (lo, hi) = (a.min(b), a.max(b));
        if (lo + hi) % 2 == 0 { lo } else { hi }
    }

    /// Does `from`'s deal to `to` carry a pairwise mask seed?
    fn carries_pair_seed(&self, from: Pid, to: Pid) -> bool {
        matches!(self.kind, Kind::KeyGen { .. })
            && from != to
            && self.committee_of(from) == Some(0)
            && self.committee_of(to) == Some(0)
            && Self::pair_seed_sender(from, to) == from
    }

    pub fn participants(&self) -> Vec<Pid> {
        self.member_of.keys().copied().collect()
    }

    pub fn committee_of(&self, p: Pid) -> Option<usize> {
        self.member_of.get(&p).copied()
    }

    pub fn relayed(&self, a: Pid, b: Pid) -> bool {
        self.relay.contains(&(a.min(b), a.max(b)))
    }

    fn chunks(&self, t: usize) -> usize {
        self.types[t].rows.div_ceil(self.extractors[t].0)
    }

    fn keygen_rows(&self) -> Option<usize> {
        match self.kind {
            Kind::KeyGen { main_rows, .. } => Some(main_rows),
            _ => None,
        }
    }

    /// Key generation: the extracted rows of family 0 that make the blind of the square check,
    /// `BLIND` of them per unit of the committee's degree. They follow the blind of the degree
    /// check, the bit candidates and the rows of the randomness behind `z`, and like them they
    /// are sharings of degree `f` covered by the degree check (see [`Party::square_blind`]).
    pub(crate) fn square_blind_rows(&self) -> Option<std::ops::Range<usize>> {
        let Kind::KeyGen { ref rhos, main_rows } = self.kind else { return None };
        let start = BLIND + main_rows + rhos.len() * crate::release::Z_ELEMS;
        Some(start..start + BLIND * self.committees[0].degree)
    }

    /// The rows of family [`AnchorPlan::family`] that are the anchors' mask sharings, `BLIND` per
    /// key (one element of the challenge field each).
    pub(crate) fn anchor_mask_rows(&self) -> Option<std::ops::Range<usize>> {
        let a = self.anchor.as_ref()?;
        Some(a.first..a.first + BLIND * a.keys)
    }

    /// Does `p` anchor stored shares in this session?
    pub fn anchors(&self, p: Pid) -> bool {
        self.anchor.as_ref().is_some_and(|a| self.committee_of(p) == Some(a.committee))
    }

    /// The root of `p`'s anchor leaves, posted with its coin commitment.
    pub(crate) fn anchor_root(&self, chain: &Chain, p: Pid) -> Option<Hash> {
        match chain.get(Round::Commit, p) {
            Some(PostBody::Commits(v)) if self.anchors(p) && v.len() == 2 => Some(v[1]),
            _ => None,
        }
    }

    /// Where `p`'s fingerprints start among its check values: after one value per family it is
    /// a target of, and the square check in key generation.
    fn anchor_values_at(&self, p: Pid) -> usize {
        let c = self.committee_of(p).unwrap_or(usize::MAX);
        self.types.iter().filter(|s| s.targets.iter().any(|tg| tg.committee == c)).count() + usize::from(self.keygen_rows().is_some() && c == 0)
    }

    /// Validator `p`'s fingerprints of every key, as posted.
    fn fingerprints<'c>(&self, chain: &'c Chain, p: Pid) -> Option<&'c [Ext]> {
        let a = self.anchor.as_ref()?;
        let at = self.anchor_values_at(p);
        match chain.get(Round::Check, p) {
            Some(PostBody::Check { values, .. }) if values.len() == at + a.keys => Some(&values[at..]),
            _ => None,
        }
    }

    /// The anchors of the keys of a session whose checks passed, as the chain holds them: per
    /// key, every anchoring member's root and fingerprint, except those of `void` (refresh:
    /// members whose fingerprints the decoding found wrong). `offsets[b]` is key `b`'s offset
    /// (reshare: its opened `W`; otherwise nothing).
    pub(crate) fn session_anchors(&self, chain: &Chain, coin: Hash, offsets: &[Vec<F>], void: &BTreeSet<Pid>) -> Vec<crate::anchor::KeyAnchor> {
        let Some(a) = self.anchor.as_ref() else { return Vec::new() };
        let members = &self.committees[a.committee].members;
        (0..a.keys)
            .map(|b| crate::anchor::KeyAnchor {
                header: crate::anchor::AnchorHeader { session: self.session, coin, key: b as u32, keys: a.keys as u32, n: a.n as u32, offset: offsets.get(b).cloned().unwrap_or_default() },
                records: (0..a.n)
                    .map(|j| {
                        let p = j + a.base;
                        if !members.contains(&p) || void.contains(&p) {
                            return None;
                        }
                        Some((self.anchor_root(chain, p)?, self.fingerprints(chain, p)?[b]))
                    })
                    .collect(),
            })
            .collect()
    }

    /// A refresh's fingerprints, which the dispute cannot replay (they are of the members' old
    /// shares, which no dispute publishes). Per key, the fingerprints of the anchoring members
    /// must lie on one polynomial of the stored degree. If they do not and that degree is at most
    /// the committee's `f`, the polynomial is decoded (`n - f > 2f + degree`... the honest members
    /// over-determine it by more than twice what the corrupt ones can change), and the members off
    /// it posted something wrong: they are returned, to be slashed, and their anchors are void.
    /// Above `f` a decoding could put honest members off a polynomial of corrupt members' making,
    /// so nobody is named and the refresh ends without new shares (`Err`).
    pub(crate) fn refresh_anchor_faults(&self, chain: &Chain) -> Result<BTreeSet<Pid>, ()> {
        let Some(a) = self.anchor.as_ref() else { return Ok(BTreeSet::new()) };
        let com = &self.committees[a.committee];
        let xs: Vec<F> = com.members.iter().map(|p| self.points[p]).collect();
        let mut wrong = BTreeSet::new();
        for b in 0..a.keys {
            let ys: Option<Vec<Ext>> = com.members.iter().map(|&p| self.fingerprints(chain, p).map(|v| v[b])).collect();
            let Some(ys) = ys else { return Err(()) };
            if ext_degree_and_value(&xs, &ys, a.degree).is_some() {
                continue;
            }
            if a.degree > com.degree {
                return Err(());
            }
            let cols: Vec<&[F]> = ys.iter().map(|e| &e.0[..]).collect();
            let (_, bad) = crate::sharing::decode_columns(&xs, a.degree + 1, &[F(0)], &cols, &self.session).ok_or(())?;
            if bad.len() > com.corrupt_bound {
                return Err(());
            }
            wrong.extend(bad.into_iter().map(|i| com.members[i]));
        }
        Ok(wrong)
    }

    /// Is the post comparable by a dispute's replay as it stands? A refresh member's anchor root
    /// and fingerprints are of its old shares, which the replay does not have: they are left out
    /// of the comparison ([`Plan::refresh_anchor_faults`] judges them).
    fn replayable(&self, round: Round, p: Pid, post: &PostBody) -> PostBody {
        if !(matches!(self.kind, Kind::Refresh) && self.anchors(p)) {
            return post.clone();
        }
        match (round, post) {
            (Round::Commit, PostBody::Commits(v)) => PostBody::Commits(v[..1.min(v.len())].to_vec()),
            (Round::Check, PostBody::Check { values, complaint, proof }) => PostBody::Check {
                values: values[..self.anchor_values_at(p).min(values.len())].to_vec(),
                complaint: *complaint,
                proof: proof.clone(),
            },
            _ => post.clone(),
        }
    }

    /// The rounds before the output phase, in order. Everything in them can be replayed in a
    /// dispute; nothing after them can.
    pub fn schedule(&self) -> Vec<Round> {
        match self.kind {
            Kind::KeyGenPacked => self.packed().schedule(),
            Kind::KeyGen { .. } => vec![Round::Deal, Round::Square, Round::Announce, Round::Commit, Round::Reveal, Round::Check],
            Kind::Refresh | Kind::Reshare => vec![Round::Deal, Round::Commit, Round::Reveal, Round::Check],
        }
    }

    fn rounds_p2p(&self) -> Vec<Round> {
        self.schedule().into_iter().filter(|r| r.is_p2p()).collect()
    }

    /// The rounds of the abortable phase in the order the chain runs them: every round of the
    /// schedule, and after each point-to-point round its complaint round and its answer round.
    /// An answer round is in the list whether or not anybody complains; with no complaint the
    /// chain closes it empty.
    pub fn sequence(&self) -> Vec<Round> {
        let mut out = Vec::new();
        let mut i = 0u8;
        for r in self.schedule() {
            out.push(r);
            if r.is_p2p() {
                out.extend([Round::Complain(i), Round::Answer(i)]);
                i += 1;
            }
        }
        out
    }

    /// The rounds after the checks have passed, in order: the wait `Δ`, then the output. The
    /// chain fallback of a packed opening is last; if the claim is accepted it is not run.
    pub fn output_sequence(&self) -> Vec<Round> {
        match self.kind {
            Kind::KeyGenPacked => {
                let mut v = vec![Round::Erase];
                v.extend(self.packed().output_rounds());
                v.push(Round::ChainOpen);
                v
            }
            Kind::KeyGen { .. } | Kind::Reshare => vec![Round::Erase, Round::Open],
            Kind::Refresh => vec![Round::Erase],
        }
    }

    /// Is every round of this session that precedes `round` final in `chain`? Those are the
    /// rounds whose posts a step of `round` reads. [`Round::Dispute`] and the output rounds come
    /// after the whole abortable phase. `false` for a round the session does not have.
    ///
    /// This is what a party asks of the chain it is handed before it acts ([`Party::step`]): on
    /// a chain where an earlier round can still grow it would read "no post" where a post is to
    /// come, and its own posts would then differ from what the whole chain says they should be.
    pub fn final_before(&self, chain: &Chain, round: Round) -> bool {
        self.rounds_before(round).is_some_and(|rounds| rounds.iter().all(|r| chain.is_final(*r)))
    }

    /// The rounds of this session that precede `round`, in order; `None` for a round the
    /// session does not have.
    pub fn rounds_before(&self, round: Round) -> Option<Vec<Round>> {
        let mut rounds = self.sequence();
        if let Some(i) = rounds.iter().position(|r| *r == round) {
            rounds.truncate(i);
            return Some(rounds);
        }
        if round != Round::Dispute {
            let output = self.output_sequence();
            let i = output.iter().position(|r| *r == round)?;
            rounds.extend_from_slice(&output[..i]);
        }
        Some(rounds)
    }

    /// Does the honest program of `from` send `to` a point-to-point message in `round`? A public
    /// function of the plan: a party knows from whom it must hear, so it can complain on the
    /// chain when it does not ([`Round::Complain`]).
    pub fn expects(&self, round: Round, from: Pid, to: Pid) -> bool {
        let (Some(cf), Some(ct)) = (self.committee_of(from), self.committee_of(to)) else { return false };
        if let Some(pk) = self.packed.as_deref() {
            return pk.expects(round, from, to);
        }
        match round {
            Round::Deal => self.types.iter().any(|t| t.dealers == cf && t.targets.iter().any(|tg| tg.committee == ct)),
            Round::Square => match self.kind {
                Kind::KeyGen { main_rows, .. } => {
                    let members = &self.committees[0].members;
                    members.iter().position(|&p| p == to).is_some_and(|ki| ki < main_rows && self.square_basis(ki).0.contains(&from))
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// The complaint round and the answer round that follow the point-to-point round `round` of
    /// the schedule.
    pub fn complaint_rounds(&self, round: Round) -> Option<(Round, Round)> {
        let i = self.rounds_p2p().iter().position(|r| *r == round)? as u8;
        Some((Round::Complain(i), Round::Answer(i)))
    }

    /// May `to` complain about `from`'s message of `round`? Only a message that is expected on a
    /// direct link can be complained about.
    fn complainable(&self, round: Round, from: Pid, to: Pid) -> bool {
        from != to && !self.relayed(from, to) && self.expects(round, from, to)
    }

    /// Did `to` complain on the chain that it does not hold `from`'s message of `round`? Only a
    /// complaint about a message that is expected on a direct link counts. A list of complaints
    /// is strictly increasing ([`PostBody::well_formed`]), so it is searched by bisection.
    pub fn complained(&self, chain: &Chain, round: Round, from: Pid, to: Pid) -> bool {
        self.complainable(round, from, to)
            && self.complaint_rounds(round).is_some_and(|(c, _)| matches!(chain.get(c, to), Some(PostBody::Complain(list)) if list.binary_search(&from).is_ok()))
    }

    /// The senders whose message of `round` `to` complained about on the chain. The work is
    /// bounded by the number of participants, not by the length of the list `to` posted.
    pub fn complained_about(&self, chain: &Chain, round: Round, to: Pid) -> Vec<Pid> {
        let Some((c, _)) = self.complaint_rounds(round) else { return Vec::new() };
        let Some(PostBody::Complain(list)) = chain.get(c, to) else { return Vec::new() };
        self.participants().into_iter().filter(|&from| self.complainable(round, from, to) && list.binary_search(&from).is_ok()).collect()
    }

    /// Every complaint about a message of `round`, as `(from, to)`.
    pub fn complaints(&self, chain: &Chain, round: Round) -> BTreeSet<(Pid, Pid)> {
        self.participants().into_iter().flat_map(|to| self.complained_about(chain, round, to).into_iter().map(move |from| (from, to))).collect()
    }

    /// The length of the point-to-point message that `from` sends `to` in `round`: one the honest
    /// program of `from` sends in the abortable phase ([`Plan::expects`]), or a member's opening
    /// to the king of a packed opening. `None`: the plan has no such message. A public function
    /// of the plan, so a recipient knows the length of every message it is to store before it
    /// arrives.
    pub fn body_len(&self, round: Round, from: Pid, to: Pid) -> Option<usize> {
        if let Some(pk) = self.packed.as_deref() {
            return pk.body_len(round, from, to);
        }
        if !self.expects(round, from, to) {
            return None;
        }
        match round {
            Round::Deal => {
                let (cf, ct) = (self.committee_of(from)?, self.committee_of(to)?);
                let shares: usize = self.types.iter().enumerate().filter(|(_, spec)| spec.dealers == cf).map(|(t, spec)| self.chunks(t) * spec.targets.iter().filter(|tg| tg.committee == ct).count()).sum();
                Some(shares + if self.carries_pair_seed(from, to) { PAIR_SEED } else { 0 })
            }
            Round::Square => {
                let members = &self.committees[0].members;
                let ki = members.iter().position(|&p| p == to)?;
                Some((ki..self.keygen_rows()?).step_by(members.len()).count())
            }
            _ => None,
        }
    }

    /// The unordered pairs with a complaint between them in this session. One member of each is
    /// faulty: an honest sender's message reaches an honest recipient that is there in time.
    pub fn complaint_pairs(&self, chain: &Chain) -> BTreeSet<(Pid, Pid)> {
        self.rounds_p2p().into_iter().flat_map(|r| self.complaints(chain, r)).map(|(a, b)| (a.min(b), a.max(b))).collect()
    }

    /// The coin (by index) that is complete once `round` is over.
    fn coin_of(&self, round: Round) -> Option<u8> {
        match round {
            Round::Reveal => Some(0),
            Round::Coin(i) => Some(i),
            _ => None,
        }
    }

    /// The coin with index `i`: `Err` lists the parties whose opening is missing or wrong.
    pub(crate) fn coin(&self, chain: &Chain, i: u8) -> Result<Hash, CoinFault> {
        match self.kind {
            Kind::KeyGenPacked => crate::packed::public_coin(self, chain, i),
            _ => public_coin(self, chain),
        }
    }

    /// Has the check round passed? What a party looks at when it sees that round final; on a
    /// chain where it is not final the answer is no. (One session has one chain, so the answer
    /// for the final round is computed once.)
    pub(crate) fn check_passed(&self, chain: &Chain) -> bool {
        self.final_before(chain, Round::Erase) && *self.checked.get_or_init(|| self.check(chain).is_ok())
    }

    fn check(&self, chain: &Chain) -> Result<(), CheckFailure> {
        match &self.packed {
            Some(pk) => crate::packed::check_values(self, pk, chain),
            None => check_values(self, chain),
        }
    }

    /// Leave `benched` out of this session's opening (packed key generation; no other session has
    /// an opening that a silent member can send to the chain).
    pub(crate) fn bench(&mut self, benched: &BTreeSet<Pid>) {
        if let Some(pk) = self.packed.as_deref_mut() {
            pk.bench(benched);
        }
    }

    /// Is this a packed key-generation session?
    pub fn kind_is_packed(&self) -> bool {
        self.packed.is_some()
    }

    /// The packed layout of a packed key-generation session.
    pub fn packed(&self) -> &crate::packed::Packed {
        self.packed.as_deref().expect("a packed session")
    }

}

/// A SHAKE256 output stream, read one rate block at a time.
pub(crate) struct Tape {
    reader: sha3::Shake256Reader,
    buf: [u8; 136],
    pos: usize,
}

impl Tape {
    /// The mask stream of the pair that shares `seed`, towards the collector with member index
    /// `king_index`: element `j` masks that collector's `j`-th row. The seed is chosen afresh in
    /// every session (from the chooser's session tape), so the stream needs no session label.
    fn pair_mask(seed: &[F], king_index: usize) -> Self {
        let mut h = Shake256::default();
        h.update(b"pqtr/mpc/v2/pair-mask");
        for x in seed {
            h.update(&x.0.to_le_bytes());
        }
        h.update(&(king_index as u64).to_le_bytes());
        Self::from_reader(h.finalize_xof())
    }

    /// The stream of dealt values that a dealer and one recipient share (the recipient gets `seed`
    /// in the dealer's message). The seed is fresh in every session.
    pub(crate) fn stream(seed: &[F]) -> Self {
        let mut h = Shake256::default();
        h.update(b"pqtr/mpc/v2/deal-stream");
        for x in seed {
            h.update(&x.0.to_le_bytes());
        }
        Self::from_reader(h.finalize_xof())
    }

    pub(crate) fn fields(&mut self, n: usize) -> Vec<F> {
        (0..n).map(|_| self.field()).collect()
    }

    fn from_reader(reader: sha3::Shake256Reader) -> Self {
        Self { reader, buf: [0; 136], pos: 136 }
    }

    fn read(&mut self, out: &mut [u8]) {
        for b in out {
            if self.pos == self.buf.len() {
                self.reader.read(&mut self.buf);
                self.pos = 0;
            }
            *b = self.buf[self.pos];
            self.pos += 1;
        }
    }

    pub(crate) fn new(session: &Hash, seed: &[u8; 32], label: &[u8]) -> Self {
        let mut h = Shake256::default();
        h.update(b"pqtr/mpc/v2/tape");
        h.update(session);
        h.update(seed);
        h.update(&(label.len() as u64).to_le_bytes());
        h.update(label);
        Self::from_reader(h.finalize_xof())
    }

    pub(crate) fn field(&mut self) -> F {
        loop {
            let mut b = [0u8; 2];
            self.read(&mut b);
            let v = u16::from_le_bytes(b);
            if v < 19 * Q {
                return F::reduce_u32(v as u32);
            }
        }
    }

    pub(crate) fn bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        self.read(&mut b);
        b
    }
}

fn ext_from_rows(rows: &[F]) -> Ext {
    let mut e = Ext::ZERO;
    e.0.copy_from_slice(&rows[..EXT_DEG]);
    e
}

/// One participant's honest program. Holds only this participant's seed and state.
pub struct Party<'p> {
    pub(crate) plan: &'p Plan,
    pub me: Pid,
    pub(crate) seed: [u8; 32],
    /// Per type: this party's extracted rows (empty if it is not a target of the type).
    rows: Vec<Vec<F>>,
    /// Key generation: the mask seed of each pair this party is in. The seeds this party chooses
    /// come from its tape; the others arrive with the deals.
    pair_seeds: BTreeMap<Pid, Vec<F>>,
    pub(crate) complaint: bool,
    pub(crate) erased: bool,
    /// After the erasure step: what this party keeps and what it posts. Unpacked key generation:
    /// its shares of `ŝ` and of `t̂`. Refresh and resharing: its rows of the checked masks, and
    /// nothing to post.
    output: Option<(Vec<F>, Vec<F>)>,
    /// The messages this party received and those it committed to under its round roots. The
    /// received ones are what it publishes if the session is discarded; all go when it erases.
    inbox: Vec<Msg>,
    outbox: Vec<Msg>,
    /// The point-to-point rounds this party has closed: it has looked at what it holds of them
    /// and posted what is missing. A message of a closed round that arrives later is not stored.
    closed: BTreeSet<Round>,
    /// Per slot `(round, sender)`: where in `inbox` its stored messages are (two at most).
    held: BTreeMap<(Round, Pid), Vec<usize>>,
    /// Packed key generation: this party's state.
    pub(crate) pk: Option<Box<crate::packed::PkState>>,
    /// Unpacked key generation, from the commit round on: the root of this party's anchor leaves
    /// and, per key, what it opens them with ([`crate::anchor`]). The openings survive the
    /// erasure with the shares they open.
    anchor: Option<(Hash, Vec<crate::anchor::Opening>)>,
    /// From the commit round to the erasure: the shares it anchored, key after key.
    anchored: Vec<F>,
    /// Refresh: this member's stored shares before the refresh, in the pool's layout (all keys'
    /// blocks, then all keys' rows of `r`). A private input: no dispute publishes it.
    stored_in: Vec<F>,
    /// One-time 64-byte ML-KEM-768 leaf seeds used for incoming relayed or complained slots
    /// `(round, sender)`, published only if the session enters `Round::Dispute` and zeroized at
    /// `Round::Erase`.
    relay_seeds: BTreeMap<(Round, Pid), [u8; 64]>,
    /// Outgoing `(leaf_salt, enc_coins)` for relayed or answered slots `(round, recipient)`,
    /// zeroized at `Round::Erase`.
    sent_relays: BTreeMap<(Round, Pid), ([u8; LEAF_SALT], [u8; 32])>,
}

/// What a party still holds, by size: what an adversary that corrupts it at this moment finds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Footprint {
    /// The session seed (every tape, dealt polynomial and coin follows from it).
    pub seed: bool,
    /// Extracted rows of all dealt families.
    pub rows: usize,
    pub pair_seeds: usize,
    /// Messages of the abortable phase that are still stored: received, and committed to. They
    /// are what a dispute would publish.
    pub inbox: usize,
    pub outbox: usize,
    /// Messages of the opening that are still stored: received, and sent.
    pub opening_in: usize,
    pub opening_out: usize,
}

impl<'p> Party<'p> {
    pub fn new(plan: &'p Plan, me: Pid, seed: [u8; 32]) -> Self {
        let mut pair_seeds = BTreeMap::new();
        for other in plan.participants() {
            if plan.carries_pair_seed(me, other) {
                let mut tape = Tape::new(&plan.session, &seed, &[b"pair".as_slice(), &(other as u64).to_le_bytes()].concat());
                pair_seeds.insert(other, (0..PAIR_SEED).map(|_| tape.field()).collect());
            }
        }
        Self { plan, me, seed, rows: vec![Vec::new(); plan.types.len()], pair_seeds, complaint: false, erased: false, output: None, inbox: Vec::new(), outbox: Vec::new(), closed: BTreeSet::new(), held: BTreeMap::new(), pk: None, anchor: None, anchored: Vec::new(), stored_in: Vec::new(), relay_seeds: BTreeMap::new(), sent_relays: BTreeMap::new() }
    }

    /// Messages a party stores per slot `(round, sender)`: the one it reads, and one more with
    /// another body, which is all it takes to show that the sender signed two.
    pub const HELD_PER_SLOT: usize = 2;

    /// Store a message that was delivered to this party, if it is one the party can come to read
    /// or to present. What is stored is bounded by the plan, whatever arrives:
    /// - **Its round is not closed** ([`Party::complaints`]). The inbox a party presents in a
    ///   dispute is then the inbox it acted on: if its complaint about a message did not make it
    ///   to the chain in time and the message arrives afterwards, the party neither read it nor
    ///   presents it, and the resolver finds an omission (no complaint, no copy) and not a party
    ///   whose posts contradict its inbox.
    /// - **It is for this party, on a direct link, in a slot where the plan has a message for it,
    ///   and of that message's length** ([`Plan::body_len`]). A message of another length is
    ///   read as missing by every step; not storing it makes it missing in fact, so the party
    ///   complains and the sender has to post what it committed to under its own name.
    /// - **It is readable now**: it opens under the root its sender signed, which is on the
    ///   chain. Nobody but the sender can fill the sender's slot, so a slot cannot be used up by
    ///   forgeries before the true message comes. (A transport delivers a message once its
    ///   sender's root of the round is on the chain; what it holds until then is its own to
    ///   bound.)
    /// - **Its slot holds fewer than [`Party::HELD_PER_SLOT`] messages**, and none with this
    ///   body.
    ///
    /// So a party stores at most two messages for each message its plan expects, each of the
    /// length the plan gives it.
    pub fn receive(&mut self, m: Msg, pki: &Pki, chain: &Chain) {
        let plan = self.plan;
        if self.closed.contains(&m.round) || m.to != self.me || plan.relayed(m.from, self.me) || plan.body_len(m.round, m.from, self.me) != Some(m.body.len()) {
            return;
        }
        let held = self.held.get(&(m.round, m.from)).map_or(&[][..], |v| &v[..]);
        if held.len() >= Self::HELD_PER_SLOT || held.iter().any(|&i| self.inbox[i].body == m.body) || !readable(plan, pki, chain, &m) {
            return;
        }
        self.held.entry((m.round, m.from)).or_default().push(self.inbox.len());
        self.inbox.push(m);
    }

    /// Store a message this party committed to under one of its round roots.
    pub fn committed(&mut self, m: Msg) {
        self.outbox.push(m);
    }

    /// One round of this party's program on the messages it has stored. Nothing, on a chain in
    /// which a round before `round` is not final ([`Party::step`]).
    ///
    /// The step reads the earlier point-to-point rounds, so they are closed here if they are not
    /// yet ([`Party::complaints`] closes a round in time to post what is missing of it): what
    /// the party holds of them at this moment is what it reads, and what it will present.
    /// Whatever order a driver calls this party in, the inbox it presents in a dispute is the
    /// inbox it acted on.
    pub fn step_stored(&mut self, round: Round, pki: &Pki, chain: &Chain) -> Outgoing {
        use zeroize::Zeroize;
        let (plan, me, was_erased) = (self.plan, self.me, self.erased);
        if let Some(before) = plan.rounds_before(round).filter(|rounds| rounds.iter().all(|r| chain.is_final(*r))) {
            self.closed.extend(before.into_iter().filter(|r| r.is_p2p()));
            if !self.erased {
                for &r in &self.closed {
                    for from in plan.participants() {
                        if plan.relayed(from, me) || plan.complained(chain, r, from, me) {
                            self.relay_seeds
                                .entry((r, from))
                                .or_insert_with(|| pki.derive_relay_leaf_seed(&plan.session, r, from, me));
                        }
                    }
                }
            }
        }
        let mut inbox = std::mem::take(&mut self.inbox);
        let mut relay_seeds = self.relay_seeds.clone();
        let out = self.step(
            round,
            &|r| inbox_map_with_seeds(plan, pki, chain, &inbox, &relay_seeds, me, r),
            chain,
        );
        for v in relay_seeds.values_mut() {
            v.zeroize();
        }
        if self.erased && !was_erased {
            // The party erased in this step: the messages it was reading go too.
            inbox.iter_mut().for_each(|m| {
                m.body.zeroize();
                m.salt.zeroize();
            });
        } else {
            self.inbox = inbox;
        }
        out
    }

    /// Seal an outgoing message `m` for on-chain relay, recording `(m.salt, enc_coins)` until
    /// `Round::Erase`.
    pub fn seal_relay(&mut self, pki: &Pki, posted_in: Round, m: &Msg) -> SealedRelay {
        let label = [
            b"relay-enc".as_slice(),
            &[posted_in.code(), m.round.code()],
            &(m.to as u64).to_le_bytes(),
        ]
        .concat();
        let enc_coins = Tape::new(&self.plan.session, &self.seed, &label).bytes32();
        self.sent_relays
            .entry((m.round, m.to))
            .or_insert((m.salt, enc_coins));
        seal_relay_with(pki, m, enc_coins)
    }

    /// What this party publishes when the session is discarded: its seed, the direct messages it
    /// received, and the one-time relay openings of any relayed or complained slots.
    pub fn dispute_reveal(&self) -> DisputeReveal {
        DisputeReveal {
            seed: self.seed,
            inbox: self.inbox.clone(),
            relay_seeds: self.relay_seeds.clone(),
            sent_relays: self.sent_relays.clone(),
        }
    }

    /// After the point-to-point round `round`: the senders whose message this party expected on a
    /// direct link and does not hold in readable form. It posts them ([`PostBody::Complain`]).
    /// This closes the round: what the party holds of it now is what it will read and present.
    ///
    /// `None`, and nothing is closed, on a chain in which `round` is not final: a sender's root
    /// may still come, and with it a message the party holds would become readable.
    pub fn complaints(&mut self, round: Round, pki: &Pki, chain: &Chain) -> Option<Vec<Pid>> {
        let (complain, _) = self.plan.complaint_rounds(round)?;
        if !self.plan.final_before(chain, complain) {
            return None;
        }
        Some(self.close(round, pki, chain))
    }

    /// Close the point-to-point round `round` and list the senders whose message is missing.
    fn close(&mut self, round: Round, pki: &Pki, chain: &Chain) -> Vec<Pid> {
        self.closed.insert(round);
        let plan = self.plan;
        let have: BTreeSet<Pid> = self.inbox.iter().filter(|m| m.round == round && m.to == self.me && readable(plan, pki, chain, m)).map(|m| m.from).collect();
        plan.participants().into_iter().filter(|&from| from != self.me && plan.expects(round, from, self.me) && !plan.relayed(from, self.me) && !have.contains(&from)).collect()
    }

    /// The messages of `round` that this party committed to for the recipients who complained
    /// about it on the chain, to be posted there. None on a chain in which the complaint round
    /// is not final: the complaints are not all there yet.
    pub fn answers(&self, round: Round, chain: &Chain) -> Vec<Msg> {
        let mut out: Vec<Msg> = Vec::new();
        if !self.plan.complaint_rounds(round).is_some_and(|(_, answer)| self.plan.final_before(chain, answer)) {
            return out;
        }
        for m in self.outbox.iter().filter(|m| m.round == round && m.from == self.me) {
            if self.plan.complained(chain, round, self.me, m.to) && !out.iter().any(|a| a.to == m.to) {
                out.push(m.clone());
            }
        }
        out
    }

    /// One round of this party's program: its point-to-point messages and its chain post.
    /// `inbox(r)` gives the bodies it reads for the earlier point-to-point round `r`, one per
    /// sender; `chain` is the copy of the chain the party is handed. The session driver, the
    /// dispute replay and adversaries that rerun a corrupt party's program all go through this
    /// one function.
    ///
    /// **A party acts for `round` only on a chain in which every earlier round of the session is
    /// final** ([`Plan::final_before`]); on any other chain it sends and posts nothing and its
    /// state does not change. A step reads posts of earlier rounds only, and of a final round
    /// the chain holds every post there will ever be, so what the party does is a function of
    /// its seed, its inbox and the chain as every later reader sees it. If the party's copy
    /// catches up only after `round` is over, what it then posts is not admitted
    /// ([`Chain::push`]): it shows as absent, which is what it was.
    pub fn step(&mut self, round: Round, inbox: &(dyn Fn(Round) -> BTreeMap<Pid, Vec<F>> + Sync), chain: &Chain) -> Outgoing {
        let plan = self.plan;
        if !plan.final_before(chain, round) {
            return Outgoing::default();
        }
        if let Some(pk) = plan.packed.as_deref() {
            return crate::packed::step(self, pk, round, inbox, chain);
        }
        let keygen = plan.keygen_rows().is_some();
        let (p2p, post) = match round {
            Round::Deal => (self.deal(), None),
            Round::Square if keygen => {
                self.receive_deals(&inbox(Round::Deal));
                (self.squares(), None)
            }
            Round::Announce if keygen => (Vec::new(), self.announce(&inbox(Round::Square))),
            Round::Commit => {
                if !keygen {
                    self.receive_deals(&inbox(Round::Deal));
                }
                self.anchor_shares(chain);
                (Vec::new(), Some(self.commit()))
            }
            Round::Reveal => (Vec::new(), Some(self.reveal())),
            Round::Check => (Vec::new(), public_coin(plan, chain).ok().map(|coin| self.check(&derive_view(plan, chain, coin)))),
            Round::Erase if keygen => {
                // On seeing the check round final and passed: compute what to keep and what to
                // post, then erase everything else.
                if plan.check_passed(chain) && !self.erased {
                    self.erase();
                }
                (Vec::new(), None)
            }
            Round::Erase => {
                // Refresh and resharing: on seeing the check round final and passed, keep the rows
                // of the checked masks (of every type, in order) and erase everything else.
                if plan.check_passed(chain) && !self.erased {
                    self.output = self.rows.first().map(|_| ((0..self.rows.len()).flat_map(|t| self.payload_rows(t).to_vec()).collect(), Vec::new()));
                    self.erase();
                }
                (Vec::new(), None)
            }
            // A share of the public key leaves only a party that has erased.
            Round::Open if keygen && self.erased => (Vec::new(), self.output.as_ref().map(|(_, t)| PostBody::Fields(t.clone()))),
            _ => (Vec::new(), None),
        };
        Outgoing { p2p, post, ..Outgoing::default() }
    }

    /// Erase everything that could explain this party's part in the session: the seed (and with it
    /// every tape, dealt polynomial and coin), all extracted rows, the pair seeds, and the messages
    /// it received and sent (among them the stream seeds of the dealers). Called once
    /// the check round is final on the chain and before any share of the public key leaves the
    /// party; what the party keeps is handed to the caller before this.
    pub fn erase(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
        for r in self.rows.iter_mut() {
            r.zeroize();
            r.clear();
        }
        for s in self.pair_seeds.values_mut() {
            s.zeroize();
        }
        self.pair_seeds.clear();
        if let Some(pk) = self.pk.as_mut() {
            pk.erase();
        }
        for m in self.inbox.iter_mut().chain(self.outbox.iter_mut()) {
            m.body.zeroize();
            m.salt.zeroize();
        }
        self.anchored.zeroize();
        self.anchored.clear();
        self.stored_in.zeroize();
        self.stored_in.clear();
        for s in self.relay_seeds.values_mut() {
            s.zeroize();
        }
        self.relay_seeds.clear();
        for (salt, coins) in self.sent_relays.values_mut() {
            salt.zeroize();
            coins.zeroize();
        }
        self.sent_relays.clear();
        self.inbox.clear();
        self.outbox.clear();
        self.held.clear();
        self.erased = true;
    }

    /// What this party keeps once it has erased. Unpacked key generation: its shares of `ŝ` and of
    /// the randomness behind `z`.
    /// Refresh and resharing: its rows of the checked masks.
    pub fn kept_shares(&self) -> Option<&Vec<F>> {
        self.output.as_ref().map(|(s, _)| s)
    }

    pub fn footprint(&self) -> Footprint {
        // The opening has one point-to-point round; every other message is of the abortable phase.
        let abortable = |msgs: &[Msg]| msgs.iter().filter(|m| m.round != Round::OSend).count();
        Footprint {
            seed: !bool::from(subtle::ConstantTimeEq::ct_eq(&self.seed[..], &[0u8; 32][..])),
            rows: self.rows.iter().map(Vec::len).sum::<usize>() + self.pk.as_ref().map_or(0, |pk| pk.rows_held()),
            pair_seeds: self.pair_seeds.len(),
            inbox: abortable(&self.inbox),
            outbox: abortable(&self.outbox),
            opening_in: self.inbox.len() - abortable(&self.inbox),
            opening_out: self.outbox.len() - abortable(&self.outbox),
        }
    }

    pub fn complaint(&self) -> bool {
        self.complaint
    }

    /// Round `Deal`: for each recipient, the concatenation over types of this dealer's chunk evaluations.
    pub fn deal(&self) -> Vec<(Pid, Vec<F>)> {
        let plan = self.plan;
        let Some(my_com) = plan.committee_of(self.me) else { return Vec::new() };
        let mut out: BTreeMap<Pid, Vec<F>> = BTreeMap::new();
        for (t, spec) in plan.types.iter().enumerate() {
            if spec.dealers != my_com {
                continue;
            }
            let mut tape = Tape::new(&plan.session, &self.seed, &[b"deal".as_slice(), &[t as u8]].concat());
            let chunks = plan.chunks(t);
            // Per target: chunk-major evaluations for every member.
            let mut per_target: Vec<Vec<Vec<F>>> = spec
                .targets
                .iter()
                .map(|tg| vec![Vec::with_capacity(chunks); plan.committees[tg.committee].members.len()])
                .collect();
            let target_points: Vec<Vec<F>> = spec
                .targets
                .iter()
                .map(|tg| plan.committees[tg.committee].members.iter().map(|m| plan.points[m]).collect())
                .collect();
            for _ in 0..chunks {
                let secret = tape.field();
                for (ti, tg) in spec.targets.iter().enumerate() {
                    assert!(tg.slots == 1 || tg.zero, "only zero sharings are dealt with several slots here");
                    let randomizer: Vec<F> = (0..tg.degree + 1 - tg.slots).map(|_| tape.field()).collect();
                    let mut shares = shamir_shares(if tg.zero { F(0) } else { secret }, &randomizer, &target_points[ti]);
                    // Zero on the further slots too: multiply by their vanishing polynomial.
                    for (share, &x) in shares.iter_mut().zip(&target_points[ti]) {
                        *share = slot_points(tg.slots)[1..].iter().fold(*share, |acc, &b| acc * (x - b));
                    }
                    for (mi, share) in shares.into_iter().enumerate() {
                        per_target[ti][mi].push(share);
                    }
                }
            }
            for (ti, tg) in spec.targets.iter().enumerate() {
                for (mi, &member) in plan.committees[tg.committee].members.iter().enumerate() {
                    out.entry(member).or_default().extend_from_slice(&per_target[ti][mi]);
                }
            }
        }
        for (&to, body) in out.iter_mut() {
            if plan.carries_pair_seed(self.me, to) {
                body.extend_from_slice(&self.pair_seeds[&to]);
            }
        }
        out.into_iter().collect()
    }

    /// The mask stream this party shares with `other` towards collector `king_index` (from an
    /// all-zero seed if the seed never arrived; the party has then raised a complaint).
    pub(crate) fn pair_mask(&self, other: Pid, king_index: usize) -> impl FnMut() -> F {
        let zero = [F(0); PAIR_SEED];
        let seed = self.pair_seeds.get(&other).map_or(&zero[..], |s| &s[..]);
        let mut tape = Tape::pair_mask(seed, king_index);
        move || tape.field()
    }

    /// Process deals and Vandermonde-extract this party's rows.
    pub fn receive_deals(&mut self, inbox: &BTreeMap<Pid, Vec<F>>) {
        let plan = self.plan;
        let Some(my_com) = plan.committee_of(self.me) else { return };
        // Offset of each type inside a dealer's message to me.
        let mut offsets = vec![usize::MAX; plan.types.len()];
        let mut expected_len: BTreeMap<usize, usize> = BTreeMap::new();
        for (t, spec) in plan.types.iter().enumerate() {
            if spec.targets.iter().any(|tg| tg.committee == my_com) {
                let len = expected_len.entry(spec.dealers).or_insert(0);
                offsets[t] = *len;
                *len += plan.chunks(t);
            }
        }
        for (t, spec) in plan.types.iter().enumerate() {
            if offsets[t] == usize::MAX {
                continue;
            }
            let dealers = &plan.committees[spec.dealers].members;
            let base = expected_len[&spec.dealers];
            let (k, ref vmat) = plan.extractors[t];
            let m = dealers.len();
            let chunks = plan.chunks(t);
            let mut rows = Vec::with_capacity(chunks * k);
            let mut col = vec![F(0); m];
            for c in 0..chunks {
                for (di, d) in dealers.iter().enumerate() {
                    let want = base + if plan.carries_pair_seed(*d, self.me) { PAIR_SEED } else { 0 };
                    col[di] = match inbox.get(d) {
                        Some(body) if body.len() == want => body[offsets[t] + c],
                        _ => {
                            self.complaint = true;
                            F(0)
                        }
                    };
                }
                for r in 0..k {
                    rows.push(dot(&vmat[r * m..(r + 1) * m], &col));
                }
            }
            rows.truncate(spec.rows);
            self.rows[t] = rows;
        }
        if let Some(&base) = expected_len.get(&0) {
            for &d in &plan.committees[0].members {
                if plan.carries_pair_seed(d, self.me)
                    && let Some(body) = inbox.get(&d)
                    && body.len() == base + PAIR_SEED
                {
                    self.pair_seeds.insert(d, body[base..].to_vec());
                }
            }
        }
    }

    fn x(&self, m: usize) -> F {
        self.rows[0][BLIND + m]
    }

    /// Round `Square` (key generation): to every collector whose basis contains this party, for
    /// each of its rows, `lambda * x^2 + z`. `lambda` is this party's Lagrange coefficient at 0 in
    /// the basis and `z` its share of an additive sharing of zero over the basis: the sum over the
    /// other basis members of a value from the pair's mask stream, added by the member with the
    /// smaller index and subtracted by the other. The collector's sum is `x(0)^2`; each message on
    /// its own is uniform.
    pub fn squares(&self) -> Vec<(Pid, Vec<F>)> {
        let plan = self.plan;
        let Some(main) = plan.keygen_rows() else { return Vec::new() };
        if self.rows[0].is_empty() {
            return Vec::new();
        }
        let members = &plan.committees[0].members;
        let mut out = Vec::new();
        for (ki, &king) in members.iter().enumerate() {
            let (basis, lambda) = plan.square_basis(ki);
            let Some(pos) = basis.iter().position(|&p| p == self.me) else { continue };
            let mut vals: Vec<F> = (ki..main)
                .step_by(members.len())
                .map(|m| {
                    let x = self.x(m);
                    lambda[pos] * x * x
                })
                .collect();
            if vals.is_empty() {
                continue;
            }
            for &other in basis {
                if other == self.me {
                    continue;
                }
                let mut mask = self.pair_mask(other, ki);
                for v in vals.iter_mut() {
                    *v = if self.me < other { *v + mask() } else { *v - mask() };
                }
            }
            out.push((king, vals));
        }
        out
    }

    /// Round `Announce` (key generation): a collector posts, for each of its rows, the sum of its
    /// basis members' square messages, which is `y_m = x_m(0)^2`.
    pub fn announce(&mut self, inbox: &BTreeMap<Pid, Vec<F>>) -> Option<PostBody> {
        let plan = self.plan;
        let main = plan.keygen_rows()?;
        let members = &plan.committees[0].members;
        let ki = members.iter().position(|&p| p == self.me)?;
        let count = (ki..main).step_by(members.len()).count();
        if count == 0 {
            return None;
        }
        let mut ys = vec![F(0); count];
        for p in plan.square_basis(ki).0 {
            match inbox.get(p) {
                Some(body) if body.len() == count => {
                    for (y, &v) in ys.iter_mut().zip(body) {
                        *y = *y + v;
                    }
                }
                _ => self.complaint = true,
            }
        }
        Some(PostBody::Fields(ys))
    }

    fn coin(&self) -> [u8; 32] {
        Tape::new(&self.plan.session, &self.seed, b"coin").bytes32()
    }

    /// Round `Commit`: the commitment to this party's coin and, in key generation, the root of
    /// its anchor leaves.
    pub fn commit(&self) -> PostBody {
        let coin = coin_commitment(&self.plan.session, self.me, &self.coin());
        match &self.anchor {
            Some((root, _)) => PostBody::Commits(vec![coin, *root]),
            // An anchoring member without rows (it did not hold its deals) still posts the shape.
            None if self.plan.anchors(self.me) => PostBody::Commits(vec![coin, [0; 32]]),
            None => PostBody::Commit(coin),
        }
    }

    /// Refresh: hand this member its stored shares before the session (see `stored_in`).
    pub fn hold_stored(&mut self, stored: &[F]) {
        self.stored_in = stored.to_vec();
    }

    /// At the commit round: what this party will store is fixed by now, by its rows and the
    /// final rounds before. It computes it, key by key, and commits to a salted leaf per key of
    /// what it anchors and its mask share ([`crate::anchor::leaf`]), under one root:
    /// - key generation: its stored share (with too few usable rows, when the session will end
    ///   without keys, a zero share, so that the check round still has something to fingerprint);
    /// - refresh: its old share plus the dealt rows that refresh it;
    /// - reshare, a member of the new committee: the negated mask `-M'`; its share will be
    ///   `W - M'` with `W` opened after the coin, and is anchored with the offset `W`.
    pub(crate) fn anchor_shares(&mut self, chain: &Chain) {
        let plan = self.plan;
        let Some(a) = plan.anchor.as_ref() else { return };
        if !plan.anchors(self.me) || self.rows[a.family].is_empty() {
            return;
        }
        let by_key = |layout: &[F]| -> Vec<F> {
            let z = a.share_len - a.blocks;
            (0..a.keys).flat_map(|b| layout[b * a.blocks..(b + 1) * a.blocks].iter().chain(&layout[a.keys * a.blocks + b * z..a.keys * a.blocks + (b + 1) * z]).copied().collect::<Vec<_>>()).collect()
        };
        self.anchored = match plan.kind {
            Kind::KeyGen { .. } => {
                let (y, _) = public_y(plan, chain);
                self.output = select_rows(plan, &y).and_then(|valid| self.keygen_output(&PublicView { valid_rows: Some(valid), ..PublicView::default() }));
                self.output.as_ref().map_or_else(|| vec![F(0); a.keys * a.share_len], |(s, _)| s.clone())
            }
            Kind::Refresh => {
                let delta: Vec<F> = (0..2).flat_map(|t| self.payload_rows(t).to_vec()).collect();
                let mut new = vec![F(0); delta.len()];
                for (i, v) in new.iter_mut().enumerate() {
                    *v = self.stored_in.get(i).copied().unwrap_or(F(0)) + delta[i];
                }
                by_key(&new)
            }
            Kind::Reshare => by_key(self.payload_rows(0)).into_iter().map(|m| F(0) - m).collect(),
            Kind::KeyGenPacked => return,
        };
        let masks = &self.rows[a.family][plan.anchor_mask_rows().expect("an anchoring session")];
        let mut tape = Tape::new(&plan.session, &self.seed, b"anchor-salt");
        let parts: Vec<([u8; 32], Ext)> = (0..a.keys).map(|b| (tape.bytes32(), crate::anchor::mask_of(&masks[b * BLIND..]))).collect();
        let me = self.me - a.base;
        let leaves = parts.iter().enumerate().map(|(b, (salt, mask))| crate::anchor::leaf(&plan.session, me, b, salt, *mask, &self.anchored[b * a.share_len..(b + 1) * a.share_len])).collect();
        let tree = merkle::Tree::new(leaves).expect("at least one key");
        let openings = parts.into_iter().enumerate().map(|(b, (salt, mask))| crate::anchor::Opening { mask, salt, path: tree.path(b as u32).expect("a leaf per key") }).collect();
        self.anchor = Some((tree.root(), openings));
    }

    /// What this party opens its anchored shares with, once it has them.
    pub fn openings(&self) -> Option<&[crate::anchor::Opening]> {
        self.anchor.as_ref().map(|(_, o)| &o[..])
    }

    pub fn reveal(&self) -> PostBody {
        PostBody::Reveal(self.coin())
    }

    /// Round `Check`: blinded random linear combinations of every extracted family (and, for key
    /// generation, of `x_m^2 - y_m`), plus a complaint flag for any missing or malformed input.
    pub fn check(&self, view: &PublicView) -> PostBody {
        let plan = self.plan;
        let mut values = Vec::new();
        let complaint = self.complaint || view.missing_y;
        for (t, rows) in self.rows.iter().enumerate() {
            if rows.is_empty() {
                continue;
            }
            let gammas = &view.gammas[t];
            let mut acc = ext_from_rows(&rows[..BLIND]);
            for (g, &v) in gammas.iter().zip(&rows[BLIND..]) {
                acc = acc + g.scale(v);
            }
            values.push(acc);
        }
        if let Some(main) = plan.keygen_rows()
            && !self.rows[0].is_empty()
        {
            let mut acc = self.square_blind();
            for m in 0..main {
                let x = self.x(m);
                acc = acc + view.gamma_sq[m].scale(x * x - view.y[m]);
            }
            values.push(acc);
        }
        // The anchors: per key, the fingerprint of the stored share it committed to.
        if let (Some(a), Some((_, openings))) = (&plan.anchor, &self.anchor) {
            for (b, opening) in openings.iter().enumerate() {
                let share = &self.anchored[b * a.share_len..(b + 1) * a.share_len];
                values.push(crate::anchor::fingerprint(&crate::anchor::rho(&view.coin, b, a.share_len), share, opening.mask));
            }
        }
        PostBody::Check { values, complaint, proof: None }
    }

    /// The blind of the square check at this party's point `x`: per coordinate `c` of the
    /// challenge field, `Z_c(x) = sum_{i < f} x^(i+1) b_{i,c}(x)`, where the `b_{i,c}` are the
    /// rows of [`Plan::square_blind_rows`], extracted sharings of degree `f`. `Z_c` has degree at
    /// most `2f` and is zero at 0 whatever the dealers did, so it needs no check of its own; the
    /// rows are covered by the degree check with every other row of family 0.
    ///
    /// Why it is assembled and not dealt. A sharing *dealt* at degree `2f` has no redundancy at
    /// `n = 3f + 1`: once `f` members are corrupt, the `2f + 1` honest values fit a polynomial of
    /// degree `2f` whatever they are, so an error a dealer put on them is caught only by "zero at
    /// 0" on whichever `2f + 1` remain, and a member corrupted after the coin chooses which
    /// remain. Here every dealt row has degree `f`, which the honest values over-determine; once
    /// the degree check has pinned the rows down, the square check's polynomial is one fixed
    /// object and the choice selects nothing (`docs/horizon/04-precoin-commitment.md`, Theorem 2).
    ///
    /// Why `f` rows. Given the shares of `c <= f` members, each `b_i` is uniform up to a multiple
    /// of their vanishing polynomial `V_C` of degree at most `f - c`, so `Z` is uniform up to
    /// `x V_C(x) h(x)` with `h` uniform of degree at most `2f - c - 1`: the opened polynomial is
    /// uniform in the coset that the members' own shares leave, as a dealt blind would be. Fewer
    /// rows leave `h` in a smaller space, and the opening then gives linear equations in the
    /// bit candidates.
    pub(crate) fn square_blind(&self) -> Ext {
        let range = self.plan.square_blind_rows().expect("key generation");
        let x = self.plan.points[&self.me];
        let mut pow = x;
        let mut acc = Ext::ZERO;
        for b in self.rows[0][range].chunks_exact(BLIND) {
            acc = acc + ext_from_rows(b).scale(pow);
            pow = pow * x;
        }
        acc
    }

    /// Key generation output phase: per key, what this party stores (its shares of `ŝ`, then its
    /// shares of the randomness `r` behind `z`) and what it posts (its shares of `t̂`).
    pub fn keygen_output(&self, view: &PublicView) -> Option<(Vec<F>, Vec<F>)> {
        let Kind::KeyGen { ref rhos, main_rows } = self.plan.kind else { return None };
        let z = crate::release::Z_ELEMS;
        if self.rows[0].is_empty() {
            return None;
        }
        let valid = view.valid_rows.as_ref()?;
        let inv2 = F(2).inv();
        let mut s_hat = Vec::with_capacity(rhos.len() * (768 + z));
        let mut t_hat = Vec::with_capacity(rhos.len() * 768);
        for (k, rho) in rhos.iter().enumerate() {
            let bits: Vec<F> = valid[k * BITS_PER_KEY..(k + 1) * BITS_PER_KEY]
                .iter()
                .map(|&(m, u)| (self.x(m) * u + F(1)) * inv2)
                .collect();
            let mut se = vec![F(0); 1536];
            for (c, v) in se.iter_mut().enumerate() {
                *v = bits[4 * c] + bits[4 * c + 1] - bits[4 * c + 2] - bits[4 * c + 3];
            }
            Matrix::expand(*rho).apply(&mut se);
            s_hat.extend_from_slice(&se[..768]);
            // The rows of `r` come after the bit candidates: extracted sharings, used as they are.
            s_hat.extend((0..z).map(|i| self.x(main_rows + k * z + i)));
            t_hat.extend_from_slice(&se[768..]);
        }
        Some((s_hat, t_hat))
    }

    /// Extracted rows of type `t` after the blind (`rows - BLIND` values).
    pub fn payload_rows(&self, t: usize) -> &[F] {
        &self.rows[t][BLIND.min(self.rows[t].len())..]
    }
}

pub fn coin_commitment(session: &Hash, me: Pid, coin: &[u8; 32]) -> Hash {
    sha3_256(&[b"pqtr/mpc/v2/coin", session, &(me as u64).to_le_bytes(), coin])
}

/// Public values every party derives identically from the chain.
#[derive(Clone, Debug, Default)]
pub struct PublicView {
    pub y: Vec<F>,
    pub missing_y: bool,
    pub coin: Hash,
    pub gammas: Vec<Vec<Ext>>,
    pub gamma_sq: Vec<Ext>,
    /// Key generation: `(row, 1/sqrt(y))` of the main rows used for bits, in order.
    pub valid_rows: Option<Vec<(usize, F)>>,
}

fn public_y(plan: &Plan, chain: &Chain) -> (Vec<F>, bool) {
    let Some(main) = plan.keygen_rows() else { return (Vec::new(), false) };
    let mem = &plan.committees[0].members;
    let mut y = vec![F(0); main];
    let mut missing = false;
    let counts: Vec<usize> = (0..mem.len()).map(|i| (0..main).filter(|m| m % mem.len() == i).count()).collect();
    for (i, &k) in mem.iter().enumerate() {
        match chain.get(Round::Announce, k) {
            Some(PostBody::Fields(v)) if v.len() == counts[i] => {
                for (j, &val) in v.iter().enumerate() {
                    y[i + j * mem.len()] = val;
                }
            }
            _ if counts[i] == 0 => {}
            _ => missing = true,
        }
    }
    (y, missing)
}

/// Why a coin could not be drawn, from the chain alone. `wrong` posted a commitment that is not
/// one, or a reveal that does not open its commitment: a post the chain shows to be wrong.
/// `missing` posted no commitment, or no reveal for one: a party that the round reached late
/// looks exactly like that.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoinFault {
    pub wrong: BTreeSet<Pid>,
    pub missing: BTreeSet<Pid>,
}

impl CoinFault {
    /// File `p`, whose commitment (`committed`: is it well formed) or reveal in `reveal_round`
    /// did not give a coin share.
    pub(crate) fn file(&mut self, chain: &Chain, p: Pid, committed: bool, reveal_round: Round) {
        let wrong = if committed { chain.posted(reveal_round, p) } else { chain.posted(Round::Commit, p) };
        if wrong { self.wrong.insert(p) } else { self.missing.insert(p) };
    }

    pub fn is_empty(&self) -> bool {
        self.wrong.is_empty() && self.missing.is_empty()
    }

    /// Everybody whose share of the coin is not there.
    pub fn all(&self) -> BTreeSet<Pid> {
        self.wrong.union(&self.missing).copied().collect()
    }
}

/// Coin from commit-reveal over all session participants. `Err` lists the parties whose opening
/// is missing or does not match their commitment (attributable from the chain alone).
fn public_coin(plan: &Plan, chain: &Chain) -> Result<Hash, CoinFault> {
    let mut bad = CoinFault::default();
    let mut transcript = Vec::new();
    for p in plan.participants() {
        let c = match chain.get(Round::Commit, p) {
            Some(PostBody::Commit(c)) if !plan.anchors(p) => *c,
            Some(PostBody::Commits(v)) if plan.anchors(p) && v.len() == 2 => v[0],
            _ => {
                bad.file(chain, p, false, Round::Reveal);
                continue;
            }
        };
        match chain.get(Round::Reveal, p) {
            Some(PostBody::Reveal(r)) if coin_commitment(&plan.session, p, r) == c => {
                transcript.extend_from_slice(r);
            }
            _ => bad.file(chain, p, true, Round::Reveal),
        }
    }
    if bad.is_empty() {
        Ok(sha3_256(&[b"pqtr/mpc/v2/coins", &plan.session, &transcript]))
    } else {
        Err(bad)
    }
}

/// The public view after the coin is revealed (`None` if the coin failed).
pub fn public_view(plan: &Plan, chain: &Chain) -> Option<PublicView> {
    public_coin(plan, chain).ok().map(|c| derive_view(plan, chain, c))
}

/// The point-to-point bodies `p` acts on in `round`, one per sender: on a direct link the first
/// readable message among `msgs` (what `p` received), on a relayed link [`Chain::open_carried`]
/// decrypted with `p`'s one-time leaf seed in `relay_seeds`, and where `p` complained on the chain
/// the decrypted answer in `Round::Answer`. Unreadable or undecryptable messages are ignored, so
/// the sender counts as silent. [`resolve_dispute`] rebuilds a party's inbox by the same rules
/// from the party's presented inbox, verified relay leaf seeds, and the chain.
pub fn inbox_map_with_seeds(
    plan: &Plan,
    pki: &Pki,
    chain: &Chain,
    msgs: &[Msg],
    relay_seeds: &BTreeMap<(Round, Pid), [u8; 64]>,
    p: Pid,
    round: Round,
) -> BTreeMap<Pid, Vec<F>> {
    let mut map = BTreeMap::new();
    for m in msgs {
        if m.round == round && m.to == p && !plan.relayed(m.from, p) && readable(plan, pki, chain, m) {
            map.entry(m.from).or_insert_with(|| m.body.clone());
        }
    }
    for from in plan.participants() {
        if plan.relayed(from, p)
            && let Some(d_seed) = relay_seeds.get(&(round, from))
            && let Some(m) = chain.open_carried(plan, pki, round, round, from, p, d_seed)
        {
            map.insert(from, m.body);
        }
    }
    // Where `p` complained, the sender's answer on the chain is the message, whatever `p` holds.
    for from in plan.complained_about(chain, round, p) {
        let opened = plan
            .complaint_rounds(round)
            .and_then(|(_, answer)| {
                let d_seed = relay_seeds.get(&(round, from))?;
                chain.open_carried(plan, pki, answer, round, from, p, d_seed)
            });
        match opened {
            Some(m) => map.insert(from, m.body),
            None => map.remove(&from),
        };
    }
    map
}

/// Direct-only public inbox reader (without `p`'s private relay leaf seeds, on-chain encrypted
/// relays to `p` remain opaque).
pub fn inbox_map(plan: &Plan, pki: &Pki, chain: &Chain, msgs: &[Msg], p: Pid, round: Round) -> BTreeMap<Pid, Vec<F>> {
    inbox_map_with_seeds(plan, pki, chain, msgs, &BTreeMap::new(), p, round)
}

fn derive_view(plan: &Plan, chain: &Chain, coin: Hash) -> PublicView {
    let (y, missing_y) = public_y(plan, chain);
    let gammas = plan
        .types
        .iter()
        .enumerate()
        .map(|(t, spec)| Ext::sample_shake(b"pqtr/mpc/v2/gamma", &[&coin, &[t as u8]], spec.rows - BLIND))
        .collect();
    let gamma_sq = match plan.keygen_rows() {
        Some(main) => Ext::sample_shake(b"pqtr/mpc/v2/gamma-sq", &[&coin], main),
        None => Vec::new(),
    };
    PublicView { y, missing_y, coin, gammas, gamma_sq, valid_rows: None }
}

/// Which main rows become bits: `y != 0` (a quadratic residue after the checks), first
/// `keys * BITS_PER_KEY` of them. `None` if too few (a pre-output re-run with no blame).
fn select_rows(plan: &Plan, y: &[F]) -> Option<Vec<(usize, F)>> {
    let Kind::KeyGen { ref rhos, .. } = plan.kind else { return None };
    let need = rhos.len() * BITS_PER_KEY;
    let rows: Vec<(usize, F)> = y
        .iter()
        .enumerate()
        .filter_map(|(m, &v)| crate::canonical_root_inv(v).map(|u| (m, u)))
        .take(need)
        .collect();
    (rows.len() == need).then_some(rows)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckFailure {
    Missing(Pid),
    Complaint(Pid),
    Degree { family: usize, target: usize },
    NonZero { family: usize, target: usize },
    CrossMismatch { family: usize },
    SquareCheck,
    /// The fingerprints of key `key` do not lie on one polynomial of the stored degree.
    Anchor { key: usize },
    Packed(crate::packed::PackedCheck),
}

pub(crate) fn check_values(plan: &Plan, chain: &Chain) -> Result<(), CheckFailure> {
    // Per participant: its posted values, in the order `Party::check` produces them.
    let mut posted: BTreeMap<Pid, &Vec<Ext>> = BTreeMap::new();
    for p in plan.participants() {
        match chain.get(Round::Check, p) {
            Some(PostBody::Check { values, complaint, proof: None }) => {
                if *complaint {
                    return Err(CheckFailure::Complaint(p));
                }
                posted.insert(p, values);
            }
            _ => return Err(CheckFailure::Missing(p)),
        }
    }
    let value_index = |p: Pid, t: usize| -> usize {
        let c = plan.committee_of(p).unwrap();
        plan.types[..t]
            .iter()
            .filter(|s| s.targets.iter().any(|tg| tg.committee == c))
            .count()
    };
    let expected_len = |p: Pid| -> usize {
        let c = plan.committee_of(p).unwrap();
        plan.types.iter().filter(|s| s.targets.iter().any(|tg| tg.committee == c)).count()
            + usize::from(plan.keygen_rows().is_some() && c == 0)
            + if plan.anchors(p) { plan.anchor.as_ref().map_or(0, |a| a.keys) } else { 0 }
    };
    for p in plan.participants() {
        if posted[&p].len() != expected_len(p) {
            return Err(CheckFailure::Missing(p));
        }
    }
    for (t, spec) in plan.types.iter().enumerate() {
        let mut secrets = Vec::new();
        for (ti, tg) in spec.targets.iter().enumerate() {
            let mem = &plan.committees[tg.committee].members;
            let xs: Vec<F> = mem.iter().map(|p| plan.points[p]).collect();
            let ys: Vec<Ext> = mem.iter().map(|&p| posted[&p][value_index(p, t)]).collect();
            let Some(at0) = ext_degree_and_value(&xs, &ys, tg.degree) else {
                return Err(CheckFailure::Degree { family: t, target: ti });
            };
            if tg.zero && !at0.is_zero() {
                return Err(CheckFailure::NonZero { family: t, target: ti });
            }
            if tg.zero && tg.slots > 1 {
                // A packed zero sharing: zero on every slot. Its degree must be one the honest
                // shares fix (`opened` insists on that).
                let honest = mem.len() - plan.committees[tg.committee].corrupt_bound - 1;
                let on_slots = crate::packed::opened(&xs, &ys, tg.degree, honest, &slot_points(tg.slots));
                if !on_slots.is_some_and(|v| v.iter().all(Ext::is_zero)) {
                    return Err(CheckFailure::NonZero { family: t, target: ti });
                }
            }
            secrets.push(at0);
        }
        if secrets.windows(2).any(|w| w[0] != w[1]) {
            return Err(CheckFailure::CrossMismatch { family: t });
        }
    }
    if plan.keygen_rows().is_some() {
        let mem = &plan.committees[0].members;
        let xs: Vec<F> = mem.iter().map(|p| plan.points[p]).collect();
        let ys: Vec<Ext> = mem.iter().map(|p| posted[p][plan.types.len()]).collect();
        match ext_degree_and_value(&xs, &ys, 2 * plan.committees[0].degree) {
            Some(v) if v.is_zero() => {}
            _ => return Err(CheckFailure::SquareCheck),
        }
    }
    // The anchors: the fingerprints of each key lie on one polynomial of the stored degree. A
    // refresh's are of the members' old shares, which a dispute cannot replay; they are judged
    // apart (`Plan::refresh_anchor_faults`).
    if let Some(a) = plan.anchor.as_ref().filter(|_| !matches!(plan.kind, Kind::Refresh)) {
        let mem = &plan.committees[a.committee].members;
        let xs: Vec<F> = mem.iter().map(|p| plan.points[p]).collect();
        for b in 0..a.keys {
            let ys: Vec<Ext> = mem.iter().map(|p| posted[p][plan.anchor_values_at(*p) + b]).collect();
            if ext_degree_and_value(&xs, &ys, a.degree).is_none() {
                return Err(CheckFailure::Anchor { key: b });
            }
        }
    }
    Ok(())
}

/// If `(xs, ys)` lie on one polynomial of degree `<= d`, return its value at 0.
fn ext_degree_and_value(xs: &[F], ys: &[Ext], d: usize) -> Option<Ext> {
    if xs.len() < d + 1 {
        return None;
    }
    let mut targets = vec![F(0)];
    targets.extend_from_slice(&xs[d + 1..]);
    let m = interpolate(&xs[..d + 1], &targets);
    let mut at0 = Ext::ZERO;
    for (i, c) in m.chunks_exact(d + 1).enumerate() {
        let v = dot_base_ext(c, &ys[..d + 1]);
        if i == 0 {
            at0 = v;
        } else if v != ys[d + i] {
            return None;
        }
    }
    Some(at0)
}

/// What every party computes from the chain of a discarded session.
///
/// - `blamed`: parties with a post that the chain shows to be wrong (it differs from what their
///   own program gives on the seed and inbox they published, or it does not open what they
///   committed to). That is evidence of a deviation, and slashable.
/// - `silent`: parties with nothing where something was due (no coin commitment or reveal, a
///   complaint left unanswered, no dispute reveal, a chain post or a relayed message missing, a
///   message they neither complained about nor present). A party that a round reached late looks
///   exactly like that, so it is evidence of nothing and nobody is slashed for it. A party in
///   `blamed` is not listed here.
/// - `pairs`: pairs with a complaint between them (one of the two is faulty; their traffic goes
///   over the chain from then on).
///
/// Both `blamed` and `silent` are excluded from the sessions that follow: the session needs
/// every member, so it cannot go on with one that does not post. Every discarded session has a
/// party in one of the two sets (but for a session with too few usable rows), and an honest
/// party that every round reached in time is in neither.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisputeResult {
    pub blamed: BTreeSet<Pid>,
    pub silent: BTreeSet<Pid>,
    pub pairs: BTreeSet<(Pid, Pid)>,
}

impl DisputeResult {
    /// The parties the next session runs without.
    pub fn excluded(&self) -> BTreeSet<Pid> {
        self.blamed.union(&self.silent).copied().collect()
    }

    /// A party with a wrong post is not also listed as silent, and the pairs of an excluded party
    /// are moot.
    fn settled(mut self) -> Self {
        let (blamed, silent) = (&self.blamed, &mut self.silent);
        silent.retain(|p| !blamed.contains(p));
        let gone = self.excluded();
        self.pairs.retain(|(a, b)| !gone.contains(a) && !gone.contains(b));
        self
    }
}

/// Replay `p`'s honest program on a presented seed and inbox; return its expected point-to-point
/// traffic keyed by `(round, to)` and its expected chain posts keyed by round.
#[allow(clippy::type_complexity)]
pub(crate) fn replay(
    plan: &Plan,
    p: Pid,
    seed: [u8; 32],
    inbox: &BTreeMap<Round, BTreeMap<Pid, Vec<F>>>,
    chain: &Chain,
) -> (BTreeMap<(Round, Pid), Vec<F>>, BTreeMap<Round, PostBody>) {
    let mut party = Party::new(plan, p, seed);
    let mut p2p = BTreeMap::new();
    let mut posts = BTreeMap::new();
    for round in plan.schedule() {
        let out = party.step(round, &|r| inbox.get(&r).cloned().unwrap_or_default(), chain);
        for (to, body) in out.p2p {
            p2p.insert((round, to), body);
        }
        if let Some(post) = out.post {
            posts.insert(round, post);
        }
    }
    (p2p, posts)
}

/// Blame from a published dispute. Every party runs this on the same chain and gets the same answer.
///
/// A party that posts no dispute reveal is silent. For every other party `p` its program is run
/// again on the seed and the inbox it published. Then, for each point-to-point message slot
/// `(round, p, to)` the replay says `p` sent:
/// - the link is relayed, or `to` complained during the session, so the message is on the chain:
///   if it differs from the replay, `p` is blamed; if it is not there, `p` is silent;
/// - `to` presents a readable copy that differs from the replay: `p` is blamed;
/// - `to` presents no readable copy: `to` is silent. It did not complain when the message was
///   due, so it held a readable copy then, and a party that was there presents what it held.
///
/// A sender's own copy is never asked for. If a recipient presents two different readable
/// messages for one slot, their sender signed both and is blamed. Each chain post of `p` is
/// compared with the replay: a different post blames `p`, a missing one makes it silent.
///
/// So a message that does not arrive never ends a session with nobody to exclude: either its
/// recipient complains and the sender answers on the chain (or is excluded for not answering,
/// before any replay), or the recipient is the one at fault.
///
/// Only readable messages count: those that open under the root their sender signed and posted in
/// the message's round (a sender with no valid root has sent nothing readable). An honest party
/// that every round reached in time is neither blamed nor silent: only what it committed to
/// opens under its roots, its posts are what its replay produces on the inbox it used, and it
/// presents every message it did not complain about. An honest party that a round reached late
/// can be silent and is never blamed, for two reasons. The inbox it presents is the inbox it
/// acted on (a message that arrives after it closed the round is not stored,
/// [`Party::receive`]). And the chain it acted on agrees with this one on every round it read:
/// it acts only on a chain in which those rounds are final ([`Party::step`]), and a final round
/// does not change. So its posts are what the replay gives, and what it did not post in time
/// is missing and nothing more.
///
/// `None` on a chain in which a round of the abortable phase or the dispute round is not final:
/// nobody is judged by a round whose posts can still come.
pub fn resolve_dispute(plan: &Plan, pki: &Pki, chain: &Chain) -> Option<DisputeResult> {
    if !plan.final_before(chain, Round::Dispute) || !chain.is_final(Round::Dispute) {
        return None;
    }
    let mut res = DisputeResult::default();
    let rounds = plan.rounds_p2p();
    let mut reveals: BTreeMap<Pid, &DisputeReveal> = BTreeMap::new();
    for p in plan.participants() {
        match chain.get(Round::Dispute, p) {
            Some(PostBody::Dispute(d)) => {
                let mut seeds_ok = true;
                for (&(round, from), d_seed) in &d.relay_seeds {
                    if !rounds.contains(&round)
                        || !(plan.relayed(from, p) || plan.complained(chain, round, from, p))
                        || !pki.verify_relay_seed(&plan.session, round, from, p, d_seed)
                    {
                        seeds_ok = false;
                        break;
                    }
                }
                if seeds_ok {
                    for &round in &rounds {
                        for from in plan.participants() {
                            let has_outer = if plan.relayed(from, p) {
                                chain.relay(plan, pki, round, from, p).is_some()
                            } else if plan.complained(chain, round, from, p) {
                                chain.answer(plan, pki, round, from, p).is_some()
                            } else {
                                false
                            };
                            if has_outer && !d.relay_seeds.contains_key(&(round, from)) {
                                seeds_ok = false;
                                break;
                            }
                        }
                    }
                }
                if seeds_ok {
                    reveals.insert(p, d);
                } else {
                    res.blamed.insert(p);
                }
            }
            _ if chain.posted(Round::Dispute, p) => {
                res.blamed.insert(p);
            }
            _ => {
                res.silent.insert(p);
            }
        }
    }
    let valid = |m: &Msg| rounds.contains(&m.round) && readable(plan, pki, chain, m);
    let mut recv: BTreeMap<(Round, Pid, Pid), &Vec<F>> = BTreeMap::new();
    for (&p, d) in &reveals {
        for m in &d.inbox {
            if m.to == p && valid(m) && !plan.relayed(m.from, m.to) && !plan.complained(chain, m.round, m.from, m.to) {
                let key = (m.round, m.from, m.to);
                match recv.get(&key) {
                    Some(prev) if **prev != m.body => {
                        res.blamed.insert(m.from);
                    }
                    Some(_) => {}
                    None => {
                        recv.insert(key, &m.body);
                    }
                }
            }
        }
    }
    for (&p, d) in &reveals {
        let mut inbox: BTreeMap<Round, BTreeMap<Pid, Vec<F>>> = BTreeMap::new();
        for (&(round, from, to), body) in &recv {
            if to == p {
                inbox.entry(round).or_default().insert(from, (*body).clone());
            }
        }
        for &round in &rounds {
            for from in plan.participants() {
                let carried = if plan.relayed(from, p) {
                    d.relay_seeds
                        .get(&(round, from))
                        .and_then(|s| chain.open_carried(plan, pki, round, round, from, p, s))
                } else if plan.complained(chain, round, from, p) {
                    plan.complaint_rounds(round).and_then(|(_, answer)| {
                        let s = d.relay_seeds.get(&(round, from))?;
                        chain.open_carried(plan, pki, answer, round, from, p, s)
                    })
                } else {
                    None
                };
                if let Some(m) = carried {
                    inbox.entry(round).or_default().insert(from, m.body);
                }
            }
        }
        let (exp_p2p, exp_posts) = replay(plan, p, d.seed, &inbox, chain);
        for ((round, to), body) in &exp_p2p {
            if plan.relayed(p, *to) || plan.complained(chain, *round, p, *to) {
                let posted_in = if plan.relayed(p, *to) { *round } else { plan.complaint_rounds(*round).map_or(*round, |(_, answer)| answer) };
                let opened = if let Some(to_rev) = reveals.get(to) {
                    to_rev
                        .relay_seeds
                        .get(&(*round, p))
                        .and_then(|s| chain.open_carried(plan, pki, posted_in, *round, p, *to, s))
                } else if let Some(sr) = chain.carried_outer(plan, pki, posted_in, *round, p, *to) {
                    d.sent_relays.get(&(*round, *to)).and_then(|&(salt, coins)| {
                        let candidate = Msg {
                            session: sr.session,
                            round: *round,
                            from: p,
                            to: *to,
                            body: body.clone(),
                            salt,
                            path: sr.path.clone(),
                        };
                        (candidate.leaf() == sr.leaf && &seal_relay_with(pki, &candidate, coins) == sr)
                            .then_some(candidate)
                    })
                } else {
                    None
                };
                match opened {
                    Some(m) if &m.body == body => {}
                    None if !chain.carried_wrongly(plan, pki, posted_in, *round, p, *to) => {
                        res.silent.insert(p);
                    }
                    _ => {
                        res.blamed.insert(p);
                    }
                }
                continue;
            }
            match recv.get(&(*round, p, *to)) {
                Some(r) if *r != body => {
                    res.blamed.insert(p);
                }
                Some(_) => {}
                // A recipient with no dispute reveal is silent already.
                None if !reveals.contains_key(to) => {}
                None if plan.expects(*round, p, *to) => {
                    res.silent.insert(*to);
                }
                // A message nobody could have complained about: no telling which of the two.
                None => {
                    res.pairs.insert((p.min(*to), p.max(*to)));
                }
            }
        }
        for (round, post) in &exp_posts {
            match chain.get(*round, p) {
                Some(found) if plan.replayable(*round, p, found) == plan.replayable(*round, p, post) => {}
                _ if chain.posted(*round, p) => {
                    res.blamed.insert(p);
                }
                _ => {
                    res.silent.insert(p);
                }
            }
        }
    }
    res.pairs.extend(plan.complaint_pairs(chain));
    Some(res.settled())
}

/// What an adversary sees when acting for corrupt parties in a round: the chain so far (including
/// honest posts of this round), every message received by corrupt parties so far (including honest
/// messages of this round), and what corrupt parties have sent.
pub struct AdvCtx<'a> {
    pub plan: &'a Plan,
    pub round: Round,
    pub chain: &'a Chain,
    /// The messages corrupt parties received and committed to (the adversary's own copies; what an
    /// honest party stores is its own and is seen only by size, in `footprints`).
    pub inboxes: &'a BTreeMap<Pid, Vec<Msg>>,
    pub sent: &'a BTreeMap<Pid, Vec<Msg>>,
    /// Seeds of corrupt parties (an adversary knows its own randomness and can rerun their programs).
    pub corrupt_seeds: BTreeMap<Pid, [u8; 32]>,
    /// What every party still holds at this moment, by size: what corrupting it now would yield.
    /// After the erasure step an honest party has no seed, no rows and no stored messages.
    pub footprints: &'a BTreeMap<Pid, Footprint>,
    pki: &'a Pki,
    corrupt: &'a BTreeSet<Pid>,
}

impl AdvCtx<'_> {
    /// The point-to-point bodies `party` acts on in `round`, as its honest program reads them.
    /// Relay leaf seeds are available only for corrupt `party` (`None`/opaque for honest parties).
    pub fn inbox(&self, party: Pid, round: Round) -> BTreeMap<Pid, Vec<F>> {
        let mut seeds = BTreeMap::new();
        if self.corrupt.contains(&party) {
            for from in self.plan.participants() {
                if self.plan.relayed(from, party) || self.plan.complained(self.chain, round, from, party) {
                    seeds.insert(
                        (round, from),
                        self.pki.derive_relay_leaf_seed(&self.plan.session, round, from, party),
                    );
                }
            }
        }
        inbox_map_with_seeds(
            self.plan,
            self.pki,
            self.chain,
            self.inboxes.get(&party).map_or(&[][..], |v| &v[..]),
            &seeds,
            party,
            round,
        )
    }

    /// Seal a message as a corrupt sender (`None` for honest senders).
    pub fn seal_relay(&self, m: &Msg) -> Option<SealedRelay> {
        let seed = self.corrupt_seeds.get(&m.from)?;
        let label = [
            b"relay-enc".as_slice(),
            &[self.round.code(), m.round.code()],
            &(m.to as u64).to_le_bytes(),
        ]
        .concat();
        let coins = Tape::new(&m.session, seed, &label).bytes32();
        Some(seal_relay_with(self.pki, m, coins))
    }

    /// Sign an arbitrary round root as a corrupt party (`None` for honest parties).
    pub fn sign_root(&self, round: Round, from: Pid, count: u32, root: &Hash) -> Option<Vec<u8>> {
        self.corrupt
            .contains(&from)
            .then(|| self.pki.sign_root(&self.plan.session, round, from, count, root))
    }
}

/// Outgoing traffic of one party in one round.
#[derive(Clone, Debug, Default)]
pub struct Outgoing {
    /// Messages to commit to under this round's root and to deliver.
    pub p2p: Vec<(Pid, Vec<F>)>,
    pub post: Option<PostBody>,
    /// Adversary only: messages committed to under this round's root but not delivered. They stay
    /// in the party's outbox (a withheld message, or a second version of one that was sent).
    pub withheld: Vec<(Pid, Vec<F>)>,
    /// Adversary only: what to post as this round's root.
    pub root: RootPost,
    /// Adversary only: arbitrary messages, put into their recipients' inboxes as they are.
    pub inject: Vec<Msg>,
    /// Messages posted on the chain: the answers to complaints ([`Round::Answer`]).
    pub relays: Vec<Msg>,
}

#[derive(Clone, Debug, Default)]
pub enum RootPost {
    /// The root of `p2p` and `withheld`, signed by the party (what an honest party posts).
    #[default]
    Signed,
    /// No root.
    Omit,
    /// This post instead.
    Raw(PostBody),
}

/// An adversary controlling the outgoing traffic of its corrupt parties arbitrarily.
pub trait Adversary {
    /// Corrupt participants (session participant indices).
    fn corrupt(&self) -> BTreeSet<Pid>;
    /// Honest participants that finality of the check round does not reach within `Δ` (a network
    /// that breaks the synchrony assumption for them). They erase late, so they take no part in
    /// the opening; the session must not need them. By default there are none.
    fn delayed(&self) -> BTreeSet<Pid> {
        BTreeSet::new()
    }
    /// Replace the traffic corrupt `party` sends in `ctx.round`. `honest` is what its honest program
    /// would send given everything it received.
    fn act(&mut self, ctx: &AdvCtx<'_>, party: Pid, honest: Outgoing) -> Outgoing {
        let _ = (ctx, party);
        honest
    }
}

/// No corruption.
pub struct Honest;

impl Adversary for Honest {
    fn corrupt(&self) -> BTreeSet<Pid> {
        BTreeSet::new()
    }
}

/// An adversary given by a closure.
pub struct FnAdversary<G> {
    pub corrupt: BTreeSet<Pid>,
    pub act: G,
}

impl<G: FnMut(&AdvCtx<'_>, Pid, Outgoing) -> Outgoing> Adversary for FnAdversary<G> {
    fn corrupt(&self) -> BTreeSet<Pid> {
        self.corrupt.clone()
    }
    fn act(&mut self, ctx: &AdvCtx<'_>, party: Pid, honest: Outgoing) -> Outgoing {
        (self.act)(ctx, party, honest)
    }
}

/// Per-participant traffic, honest accounting: 12-bit field elements, 20-byte extension elements,
/// 32-byte hashes, and everything that authenticates point-to-point messages: a 32-byte leaf salt,
/// a 4-byte index and 32 bytes per tree level of Merkle path in each message, and per sender and
/// round one posted root (36 bytes) with its ML-DSA-65 signature (3,309 bytes). `signatures`
/// counts those.
#[derive(Clone, Debug, Default)]
pub struct Traffic {
    pub p2p_bytes: BTreeMap<Pid, usize>,
    pub chain_bytes: BTreeMap<Pid, usize>,
    /// The same bytes by round and kind, summed over all parties.
    pub by_round: BTreeMap<Round, RoundTraffic>,
    pub signatures: usize,
    pub chain_posts: usize,
    pub rounds: usize,
    pub sessions: usize,
    pub keys: usize,
}

/// Bytes of one round, summed over all parties. `payload + paths + salts` is the point-to-point
/// traffic; `roots + posts` is what went on the chain.
#[derive(Clone, Copy, Debug, Default)]
pub struct RoundTraffic {
    /// Bodies of point-to-point messages.
    pub payload: usize,
    /// Merkle paths of point-to-point messages (index and siblings).
    pub paths: usize,
    /// Leaf salts of point-to-point messages ([`LEAF_SALT`] bytes each).
    pub salts: usize,
    /// Signed round roots (root, count, ML-DSA-65 signature).
    pub roots: usize,
    /// Every other chain post (including messages of disputed pairs relayed on the chain).
    pub posts: usize,
    pub messages: usize,
}

impl Traffic {
    pub fn add(&mut self, other: &Traffic) {
        for (k, v) in &other.by_round {
            let e = self.by_round.entry(*k).or_default();
            e.payload += v.payload;
            e.paths += v.paths;
            e.salts += v.salts;
            e.roots += v.roots;
            e.posts += v.posts;
            e.messages += v.messages;
        }
        for (k, v) in &other.p2p_bytes {
            *self.p2p_bytes.entry(*k).or_default() += v;
        }
        for (k, v) in &other.chain_bytes {
            *self.chain_bytes.entry(*k).or_default() += v;
        }
        self.signatures += other.signatures;
        self.chain_posts += other.chain_posts;
        self.rounds += other.rounds;
        self.sessions += other.sessions;
    }

    /// Mean bytes sent per participant per key (point-to-point plus chain posts).
    pub fn mean_bytes_per_party_per_key(&self) -> f64 {
        let parties = self.p2p_bytes.len().max(self.chain_bytes.len()).max(1) as f64;
        let total: usize = self.p2p_bytes.values().sum::<usize>() + self.chain_bytes.values().sum::<usize>();
        total as f64 / parties / self.keys.max(1) as f64
    }

    pub fn mean_p2p_bytes_per_party_per_key(&self) -> f64 {
        let parties = self.p2p_bytes.len().max(1) as f64;
        self.p2p_bytes.values().sum::<usize>() as f64 / parties / self.keys.max(1) as f64
    }

    /// All chain bytes of the run, divided by the number of keys: what every participant has to
    /// download per key.
    pub fn chain_total_per_key(&self) -> f64 {
        self.chain_bytes.values().sum::<usize>() as f64 / self.keys.max(1) as f64
    }

    pub fn mean_chain_bytes_per_party_per_key(&self) -> f64 {
        let parties = self.chain_bytes.len().max(1) as f64;
        self.chain_bytes.values().sum::<usize>() as f64 / parties / self.keys.max(1) as f64
    }
}

/// Inputs to the output phase of a session.
pub enum OutputInput<'a> {
    KeyGen,
    /// Stored rows of every active member (refresh: committee 0; reshare: old committee 0).
    Stored(&'a BTreeMap<Pid, Vec<F>>),
}

#[derive(Clone, Debug)]
pub enum OutputValue {
    /// `s_hat`: per holder, its stored shares of every key and what it opens their anchors with;
    /// `anchors`: per key, the public record that makes those shares checkable one by one.
    KeyGen { t_hat: Vec<F>, s_hat: BTreeMap<Pid, (Vec<F>, Vec<crate::anchor::Opening>)>, anchors: Vec<crate::anchor::KeyAnchor> },
    /// Refresh and resharing: per holder, its new stored rows (in the pool's layout) and what it
    /// opens their anchors with; per key, the anchors.
    Shares { rows: BTreeMap<Pid, Vec<F>>, openings: BTreeMap<Pid, Vec<crate::anchor::Opening>>, anchors: Vec<crate::anchor::KeyAnchor> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbortReason {
    Coin,
    /// A sender did not answer a complaint about one of its messages on the chain. It is excluded
    /// from the chain alone: as silent, or as blamed if it posted an answer it never committed to.
    Unanswered,
    Check(CheckFailure),
    /// Too few usable rows (y = 0 rows); a fresh run with no blame.
    InsufficientRows,
    /// Packed key generation: the challenge of the last fold of the square check fell on a
    /// point of the real pairs ([`crate::packed::Packed::fold_exposes`]; probability below
    /// `2^-140` per session). Nothing was opened; a fresh run with no blame.
    ExposingChallenge,
    /// Refresh: the fingerprints of the refreshed shares do not lie on one polynomial, and the
    /// stored degree is above what decoding can attribute (`Plan::refresh_anchor_faults`).
    /// Nothing was opened and nobody is named; the shares are not refreshed by this attempt.
    AnchorUndecided,
}

pub enum SessionResult {
    Aborted { reason: AbortReason, dispute: DisputeResult },
    /// Output phase reached. `slashed` posted something wrong in it (corrected or ignored);
    /// `absent` posted nothing where a post was due, which a party that finality reached late
    /// does too and is no evidence; `pairs` had a complaint between them; `benched` took part in
    /// the opening and then sent it to the chain, by silence or by a wrong post.
    Done { value: OutputValue, slashed: BTreeSet<Pid>, absent: BTreeSet<Pid>, pairs: BTreeSet<(Pid, Pid)>, benched: BTreeSet<Pid> },
    /// Decoding of the output failed. Impossible with at most `corrupt_bound` corrupt members unless a
    /// check was passed (probability at most 3329^-13 per check); never converted into a re-run.
    OutputUndecodable,
}

/// Apply `f` to every item, on several threads when there are many items (the per-party work of a
/// large session). The order of the results is the order of the items.
pub(crate) fn par_map<T: Send, R: Send>(items: Vec<T>, f: impl Fn(T) -> R + Sync) -> Vec<R> {
    let threads = if items.len() < 48 { 1 } else { std::thread::available_parallelism().map_or(1, |n| n.get()).min(16) };
    if threads == 1 {
        return items.into_iter().map(f).collect();
    }
    let n = items.len();
    let cells: Vec<Mutex<Option<T>>> = items.into_iter().map(|t| Mutex::new(Some(t))).collect();
    let results: Vec<Mutex<Option<R>>> = (0..n).map(|_| Mutex::new(None)).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let item = cells[i].lock().unwrap().take().expect("each item is taken once");
                    *results[i].lock().unwrap() = Some(f(item));
                }
            });
        }
    });
    results.into_iter().map(|r| r.into_inner().unwrap().expect("every item was processed")).collect()
}

/// The network and the chain of one session. Every party holds its own state, its stored
/// messages included ([`Party`]); the simulation keeps, for the adversary, copies of what the
/// corrupt parties know: their seeds and the messages they received and committed to.
struct Net<'a> {
    plan: &'a Plan,
    pki: &'a Pki,
    parties: BTreeMap<Pid, Party<'a>>,
    corrupt: BTreeSet<Pid>,
    chain: Chain,
    adv_seeds: BTreeMap<Pid, [u8; 32]>,
    adv_inboxes: BTreeMap<Pid, Vec<Msg>>,
    adv_sent: BTreeMap<Pid, Vec<Msg>>,
}

impl Net<'_> {
    /// Every party's honest traffic for `round`.
    fn step_all(&mut self, round: Round) -> BTreeMap<Pid, Outgoing> {
        self.step_except(round, &BTreeSet::new())
    }

    /// The honest traffic for `round` of every party not in `skip`.
    fn step_except(&mut self, round: Round, skip: &BTreeSet<Pid>) -> BTreeMap<Pid, Outgoing> {
        let (pki, chain) = (self.pki, &self.chain);
        let items: Vec<(Pid, &mut Party<'_>)> = self.parties.iter_mut().filter(|(p, _)| !skip.contains(p)).map(|(&p, party)| (p, party)).collect();
        par_map(items, |(p, party)| (p, party.step_stored(round, pki, chain))).into_iter().collect()
    }

    fn footprints(&self) -> BTreeMap<Pid, Footprint> {
        self.parties.iter().map(|(&p, party)| (p, party.footprint())).collect()
    }

    fn post(&mut self, round: Round, p: Pid, body: PostBody, traffic: &mut Traffic) {
        let bytes = body.wire_bytes();
        *traffic.chain_bytes.entry(p).or_default() += bytes;
        traffic.chain_posts += 1;
        let rt = traffic.by_round.entry(round).or_default();
        match body {
            PostBody::Root { .. } => rt.roots += bytes,
            _ => rt.posts += bytes,
        }
        self.chain.push(Post { round, from: p, body });
    }

    /// `p` stores a message it committed to.
    fn keep_sent(&mut self, p: Pid, m: Msg) {
        if self.corrupt.contains(&p) {
            self.adv_sent.entry(p).or_default().push(m.clone());
        }
        if let Some(party) = self.parties.get_mut(&p) {
            party.committed(m);
        }
    }

    /// `m` reaches its recipient, which stores it.
    fn keep_received(&mut self, m: Msg) {
        if self.corrupt.contains(&m.to) {
            self.adv_inboxes.entry(m.to).or_default().push(m.clone());
        }
        if let Some(party) = self.parties.get_mut(&m.to) {
            party.receive(m, self.pki, &self.chain);
        }
    }

    /// Put one party's traffic of `round` on the network. `committed` is the Merkle commitment to
    /// the party's messages, of which the first `delivered` are sent and the rest only committed
    /// to, with the party's signature on the root.
    #[allow(clippy::too_many_arguments)]
    fn deliver(&mut self, round: Round, p: Pid, delivered: usize, out: Outgoing, committed: Option<(Hash, u32, Vec<Msg>)>, sig: Option<Vec<u8>>, traffic: &mut Traffic) {
        match (out.root, &committed, sig) {
            (RootPost::Signed, Some((root, count, _)), Some(sig)) => {
                traffic.signatures += 1;
                self.post(round, p, PostBody::Root { root: *root, count: *count, sig }, traffic);
            }
            (RootPost::Raw(body), _, _) => self.post(round, p, body, traffic),
            _ => {}
        }
        for (i, m) in committed.map_or_else(Vec::new, |c| c.2).into_iter().enumerate() {
            let to = m.to;
            self.keep_sent(p, m.clone());
            if i >= delivered {
                continue;
            }
            if self.plan.relayed(p, to) {
                let sr = self
                    .parties
                    .get_mut(&p)
                    .expect("sender in session")
                    .seal_relay(self.pki, round, &m);
                self.post(round, p, PostBody::Relay(sr), traffic);
            } else {
                // A message a party keeps for itself is not traffic.
                if to != p {
                    *traffic.p2p_bytes.entry(p).or_default() += msg_wire_bytes(&m);
                    let rt = traffic.by_round.entry(round).or_default();
                    rt.payload += msg_payload_bytes(&m);
                    rt.paths += msg_path_bytes(&m);
                    rt.salts += LEAF_SALT;
                    rt.messages += 1;
                }
                self.keep_received(m);
            }
        }
        for m in out.inject {
            *traffic.p2p_bytes.entry(p).or_default() += msg_wire_bytes(&m);
            // A message may arrive after its round is over. It changes nothing: by then its
            // recipient has complained on the chain that it is missing, and from a complaint on
            // both the recipient and the replay read the sender's answer and nothing else.
            self.keep_received(m);
        }
        for m in out.relays {
            let sr = self
                .parties
                .get_mut(&p)
                .expect("sender in session")
                .seal_relay(self.pki, round, &m);
            self.post(round, p, PostBody::Relay(sr), traffic);
        }
        if let Some(body) = out.post {
            self.post(round, p, body, traffic);
        }
    }

    /// One round: honest traffic first, then the adversary acts for corrupt parties (seeing the
    /// honest traffic of the round), then everything is delivered.
    fn round(&mut self, round: Round, outs: BTreeMap<Pid, Outgoing>, adv: &mut dyn Adversary, traffic: &mut Traffic) {
        traffic.rounds += 1;
        let footprints = self.footprints();
        let (plan, pki) = (self.plan, self.pki);
        let commit = |p: Pid, out: &mut Outgoing| {
            let entries: Vec<(Pid, Vec<F>)> = std::mem::take(&mut out.p2p).into_iter().chain(std::mem::take(&mut out.withheld)).collect();
            let committed = commit_round(&plan.session, round, p, &entries);
            let sig = match (&out.root, &committed) {
                (RootPost::Signed, Some((root, count, _))) => Some(pki.sign_root(&plan.session, round, p, *count, root)),
                _ => None,
            };
            (committed, sig)
        };
        let (corrupt_outs, honest_outs): (Vec<_>, Vec<_>) = outs.into_iter().partition(|(p, _)| self.corrupt.contains(p));
        let honest = par_map(honest_outs, |(p, mut out)| {
            let delivered = out.p2p.len();
            let (committed, sig) = commit(p, &mut out);
            (p, out, delivered, committed, sig)
        });
        for (p, out, delivered, committed, sig) in honest {
            self.deliver(round, p, delivered, out, committed, sig, traffic);
        }
        let mut tampered = Vec::new();
        for (p, out) in corrupt_outs {
            let ctx = AdvCtx { plan, round, chain: &self.chain, inboxes: &self.adv_inboxes, sent: &self.adv_sent, corrupt_seeds: self.adv_seeds.clone(), footprints: &footprints, pki, corrupt: &self.corrupt };
            tampered.push((p, adv.act(&ctx, p, out)));
        }
        for (p, mut out) in tampered {
            let delivered = out.p2p.len();
            let (committed, sig) = commit(p, &mut out);
            self.deliver(round, p, delivered, out, committed, sig, traffic);
        }
        // The round is over: the chain closes it, and its posts are those that are there.
        self.chain.finalize(round);
    }

    /// After the point-to-point round `round`: every party posts the senders whose message it
    /// expected and does not hold, and every sender named posts that message on the chain, where
    /// its recipient then reads it. `Err` lists the senders that left a complaint unanswered:
    /// blamed if what they posted is wrong ([`Chain::carried_wrongly`]), silent if they posted
    /// nothing.
    /// If nobody complains, nothing is posted and there is no answer round.
    fn settle(&mut self, round: Round, adv: &mut dyn Adversary, traffic: &mut Traffic) -> Result<(), DisputeResult> {
        let Some((complain, answer)) = self.plan.complaint_rounds(round) else { return Ok(()) };
        let (plan, pki, chain) = (self.plan, self.pki, &self.chain);
        let items: Vec<(Pid, &mut Party<'_>)> = self.parties.iter_mut().map(|(&p, party)| (p, party)).collect();
        let outs = par_map(items, |(p, party)| {
            let missing = party.complaints(round, pki, chain).unwrap_or_default();
            (p, Outgoing { post: (!missing.is_empty()).then_some(PostBody::Complain(missing)), ..Outgoing::default() })
        });
        self.round(complain, outs.into_iter().collect(), adv, traffic);
        let complaints = plan.complaints(&self.chain, round);
        if complaints.is_empty() {
            // Nobody complained: the answer round is closed empty.
            self.chain.finalize(answer);
            return Ok(());
        }
        let outs = self.parties.iter().map(|(&p, party)| (p, Outgoing { relays: party.answers(round, &self.chain), ..Outgoing::default() })).collect();
        self.round(answer, outs, adv, traffic);
        let mut fault = DisputeResult::default();
        for &(from, to) in complaints.iter().filter(|(from, to)| self.chain.answer(plan, pki, round, *from, *to).is_none()) {
            if self.chain.carried_wrongly(plan, pki, answer, round, from, to) { fault.blamed.insert(from) } else { fault.silent.insert(from) };
        }
        if fault.blamed.is_empty() && fault.silent.is_empty() { Ok(()) } else { Err(fault) }
    }

    /// The erasure round, between the check round and the output. Every party that sees the
    /// check round final within `Δ` erases its seed, rows, pair seeds and stored messages in its
    /// own program (`Round::Erase`). Parties in `late` do not see it in time: they keep
    /// everything, and since a party opens or posts nothing of the output before it has erased,
    /// the output does not wait for them or use them. From here on the session cannot be
    /// replayed.
    fn erase_round(&mut self, late: &BTreeSet<Pid>, adv: &mut dyn Adversary, traffic: &mut Traffic) {
        let outs = self.step_except(Round::Erase, late);
        self.round(Round::Erase, outs, adv, traffic);
    }

    /// Finality reaches the late parties after all: they erase too, and then hold what they keep.
    fn late_erase(&mut self, late: &BTreeSet<Pid>) {
        let in_time: BTreeSet<Pid> = self.parties.keys().copied().filter(|p| !late.contains(p)).collect();
        self.step_except(Round::Erase, &in_time);
    }
}

/// An abort that needs no replay: who posted something wrong and who posted nothing follows from
/// the chain alone. With them go the pairs that complaints of the session made, except those of
/// an excluded party, which are moot.
fn excluded_from_the_chain(plan: &Plan, chain: &Chain, blamed: BTreeSet<Pid>, silent: BTreeSet<Pid>) -> DisputeResult {
    DisputeResult { blamed, silent, pairs: plan.complaint_pairs(chain) }.settled()
}

/// Run one session to completion.
pub fn run_session(plan: &Plan, pki: &Pki, adv: &mut dyn Adversary, input: OutputInput<'_>, traffic: &mut Traffic) -> SessionResult {
    let participants = plan.participants();
    let corrupt = adv.corrupt();
    let mut parties = BTreeMap::new();
    let mut adv_seeds = BTreeMap::new();
    for &p in &participants {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).expect("OS randomness");
        if corrupt.contains(&p) {
            adv_seeds.insert(p, s);
        }
        let mut party = Party::new(plan, p, s);
        // A refresh member anchors its old shares plus the refresh: it holds them from the start.
        if let (Kind::Refresh, OutputInput::Stored(stored)) = (&plan.kind, &input)
            && let Some(st) = stored.get(&p)
        {
            party.hold_stored(st);
        }
        parties.insert(p, party);
    }
    let mut net = Net { plan, pki, parties, corrupt, chain: Chain::default(), adv_seeds, adv_inboxes: BTreeMap::new(), adv_sent: BTreeMap::new() };
    traffic.sessions += 1;

    // ---- Abortable phase: every round of the schedule, each coin drawn after what it checks. ----
    let trace = std::env::var_os("PQTR_TRACE").is_some();
    for round in plan.schedule() {
        if round == Round::Check && plan.packed.as_deref().is_some_and(|pk| pk.fold_exposes(plan, &net.chain)) {
            return SessionResult::Aborted { reason: AbortReason::ExposingChallenge, dispute: DisputeResult { pairs: plan.complaint_pairs(&net.chain), ..DisputeResult::default() } };
        }
        let t0 = std::time::Instant::now();
        let outs = net.step_all(round);
        let t1 = std::time::Instant::now();
        net.round(round, outs, adv, traffic);
        if trace {
            eprintln!("{round:?}: programs {:.2} s, delivery {:.2} s", (t1 - t0).as_secs_f64(), t1.elapsed().as_secs_f64());
        }
        if let Some(i) = plan.coin_of(round)
            && let Err(bad) = plan.coin(&net.chain, i)
        {
            return SessionResult::Aborted { reason: AbortReason::Coin, dispute: excluded_from_the_chain(plan, &net.chain, bad.wrong, bad.missing) };
        }
        // A message that did not arrive is asked for, and answered, on the chain.
        if let Err(fault) = net.settle(round, adv, traffic) {
            return SessionResult::Aborted { reason: AbortReason::Unanswered, dispute: excluded_from_the_chain(plan, &net.chain, fault.blamed, fault.silent) };
        }
    }
    if let Err(fail) = plan.check(&net.chain) {
        let outs = net.parties.iter().map(|(&p, party)| (p, Outgoing { post: Some(PostBody::Dispute(Box::new(party.dispute_reveal()))), ..Outgoing::default() })).collect();
        net.round(Round::Dispute, outs, adv, traffic);
        let dispute = resolve_dispute(plan, pki, &net.chain).expect("the dispute round is final");
        return SessionResult::Aborted { reason: AbortReason::Check(fail), dispute };
    }
    let pairs = plan.complaint_pairs(&net.chain);

    // ---- Output phase: no abort from here on. ----
    // The check round is final. During the wait Δ every party that sees this computes what it
    // keeps and what it will post or open, and erases the rest. Only after Δ does anything of the
    // output appear, and only from parties that erased.
    match (&plan.kind, input) {
        (Kind::KeyGen { rhos, .. }, OutputInput::KeyGen) => {
            let coin = plan.coin(&net.chain, 0).expect("the coin was drawn");
            if select_rows(plan, &derive_view(plan, &net.chain, coin).y).is_none() {
                return SessionResult::Aborted { reason: AbortReason::InsufficientRows, dispute: DisputeResult { pairs, ..DisputeResult::default() } };
            }
            let late = adv.delayed();
            net.erase_round(&late, adv, traffic);
            let outs = net.step_all(Round::Open);
            net.round(Round::Open, outs, adv, traffic);
            let com = &plan.committees[0];
            let decoded = decode_open(plan, &net.chain, com, rhos.len() * 768);
            // A late party erases when finality does reach it; it then holds its shares of ŝ.
            net.late_erase(&late);
            let s_hat = net.parties.iter().filter_map(|(&p, party)| Some((p, (party.kept_shares()?.clone(), party.openings()?.to_vec())))).collect();
            let anchors = plan.session_anchors(&net.chain, coin, &[], &BTreeSet::new());
            match decoded {
                Some((t_hat, slashed, absent)) => SessionResult::Done { value: OutputValue::KeyGen { t_hat, s_hat, anchors }, slashed, absent, pairs, benched: BTreeSet::new() },
                None => SessionResult::OutputUndecodable,
            }
        }
        (Kind::KeyGenPacked, OutputInput::KeyGen) => {
            let pk = plan.packed();
            if pk.announced(&net.chain).insufficient {
                return SessionResult::Aborted { reason: AbortReason::InsufficientRows, dispute: DisputeResult { pairs, ..DisputeResult::default() } };
            }
            let late = adv.delayed();
            net.erase_round(&late, adv, traffic);
            let [osend, claim_rounds @ ..] = pk.output_rounds();
            let outs = net.step_all(osend);
            net.round(osend, outs, adv, traffic);
            // The claim is taken only from an opening that enough members take part in, whoever
            // is late. Who takes part is fixed by the round `OSend`; with too few, the rounds of
            // the claim are closed empty and the openings go on the chain at once.
            let enough = pk.enough_take_part(plan, &net.chain);
            for round in claim_rounds {
                if enough {
                    let outs = net.step_all(round);
                    net.round(round, outs, adv, traffic);
                } else {
                    net.chain.finalize(round);
                }
            }
            let opened = match pk.claim_accepted(plan, &net.chain) {
                Some(rows) => {
                    // A benched member's opening on the chain that is not the committed one is a wrong post.
                    let on_chain: BTreeSet<Pid> = pk.chain_opened(plan, &net.chain).into_iter().map(|(j, _)| pk.mem[j]).collect();
                    let slashed = pk.benched.iter().map(|&j| pk.mem[j]).filter(|p| net.chain.posted(osend, *p) && !on_chain.contains(p)).collect();
                    crate::packed::Opened { rows, slashed, absent: pk.not_ready(&net.chain), benched: BTreeSet::new() }
                }
                None => {
                    // Too few took part, or the claim was not confirmed by everyone who did: the
                    // committed openings go on the chain.
                    let outs = net.step_all(Round::ChainOpen);
                    net.round(Round::ChainOpen, outs, adv, traffic);
                    match pk.chain_open(plan, &net.chain) {
                        Some(found) => found,
                        None => return SessionResult::OutputUndecodable,
                    }
                }
            };
            net.late_erase(&late);
            let s_hat = net.parties.iter().filter_map(|(&p, party)| party.pk.as_ref()?.kept.as_ref().map(|k| (p, (k.stored.clone(), k.openings.clone())))).collect();
            let coin = crate::packed::public_coin(plan, &net.chain, 0).expect("the coin was drawn");
            let anchors = pk.anchors(plan, &net.chain, coin);
            SessionResult::Done { value: OutputValue::KeyGen { t_hat: pk.keys_t_hat(&opened.rows), s_hat, anchors }, slashed: opened.slashed, absent: opened.absent, pairs, benched: opened.benched }
        }
        (Kind::Refresh, OutputInput::Stored(stored)) => {
            // The fingerprints of the refreshed shares, which no replay can judge: decoded where
            // that names only liars, otherwise the refresh ends here without new shares.
            let Ok(wrong) = plan.refresh_anchor_faults(&net.chain) else {
                return SessionResult::Aborted { reason: AbortReason::AnchorUndecided, dispute: DisputeResult { pairs, ..DisputeResult::default() } };
            };
            let coin = plan.coin(&net.chain, 0).expect("the coin was drawn");
            // Nothing is opened in a refresh, so nothing waits for Δ: every party erases when it
            // sees the check round final, keeping its rows of the masks, and adds them to its shares.
            net.erase_round(&BTreeSet::new(), adv, traffic);
            let mut rows = BTreeMap::new();
            let mut openings = BTreeMap::new();
            for (&p, party) in &net.parties {
                if let (Some(st), Some(mask), Some(o)) = (stored.get(&p), party.kept_shares(), party.openings()) {
                    rows.insert(p, st.iter().zip(mask).map(|(&a, &b)| a + b).collect());
                    openings.insert(p, o.to_vec());
                }
            }
            let anchors = plan.session_anchors(&net.chain, coin, &[], &wrong);
            SessionResult::Done { value: OutputValue::Shares { rows, openings, anchors }, slashed: wrong, absent: BTreeSet::new(), pairs, benched: BTreeSet::new() }
        }
        (Kind::Reshare, OutputInput::Stored(stored)) => {
            let old = &plan.committees[0];
            let rows = stored.values().next().map_or(0, Vec::len);
            let late = adv.delayed();
            net.erase_round(&late, adv, traffic);
            // `W = X + M` leaves only an old holder that has erased.
            let mut outs = BTreeMap::new();
            for &p in &old.members {
                let post = match (stored.get(&p), net.parties[&p].kept_shares()) {
                    (Some(st), Some(mask)) if net.parties[&p].erased => Some(PostBody::Fields(st.iter().zip(mask).map(|(&a, &b)| a + b).collect())),
                    _ => None,
                };
                outs.insert(p, Outgoing { post, ..Outgoing::default() });
            }
            net.round(Round::Open, outs, adv, traffic);
            let decoded = decode_open(plan, &net.chain, old, rows);
            net.late_erase(&late);
            let Some((w, slashed, absent)) = decoded else {
                return SessionResult::OutputUndecodable;
            };
            let mut out = BTreeMap::new();
            let mut openings = BTreeMap::new();
            for &p in &plan.committees[1].members {
                if let (Some(mask), Some(o)) = (net.parties[&p].kept_shares(), net.parties[&p].openings()) {
                    out.insert(p, w.iter().zip(mask).map(|(&a, &b)| a - b).collect());
                    openings.insert(p, o.to_vec());
                }
            }
            // A new member anchored `-M'`; its share is `W - M'`, so the offset of each key is its
            // part of `W` (in the layout of a share: its blocks, then its rows of `r`).
            let coin = plan.coin(&net.chain, 0).expect("the coin was drawn");
            let offsets: Vec<Vec<F>> = plan.anchor.as_ref().map_or_else(Vec::new, |a| {
                let z = a.share_len - a.blocks;
                (0..a.keys).map(|b| w[b * a.blocks..(b + 1) * a.blocks].iter().chain(&w[a.keys * a.blocks + b * z..a.keys * a.blocks + (b + 1) * z]).copied().collect()).collect()
            });
            let anchors = plan.session_anchors(&net.chain, coin, &offsets, &BTreeSet::new());
            SessionResult::Done { value: OutputValue::Shares { rows: out, openings, anchors }, slashed, absent, pairs, benched: BTreeSet::new() }
        }
        _ => unreachable!("session kind and output input must match"),
    }
}

/// Robustly decode a degree-`com.degree` opening of `rows` values posted by `com`'s members in round
/// `Open`. Missing posts are erasures; wrong values are corrected. Returns the opened values, the
/// posters that were wrong (a post that is not a vector of shares, or shares off the decoded
/// polynomial), and the members that posted nothing.
#[allow(clippy::type_complexity)]
fn decode_open(plan: &Plan, chain: &Chain, com: &Committee, rows: usize) -> Option<(Vec<F>, BTreeSet<Pid>, BTreeSet<Pid>)> {
    let mut slashed = BTreeSet::new();
    let mut absent = BTreeSet::new();
    let mut xs = Vec::new();
    let mut who = Vec::new();
    let mut cols: Vec<&[F]> = Vec::new();
    for &p in &com.members {
        match chain.get(Round::Open, p) {
            Some(PostBody::Fields(v)) if v.len() == rows && v.iter().all(|x| x.0 < Q) => {
                xs.push(plan.points[&p]);
                who.push(p);
                cols.push(v);
            }
            _ if chain.posted(Round::Open, p) => {
                slashed.insert(p);
            }
            _ => {
                absent.insert(p);
            }
        }
    }
    if rows == 0 {
        return Some((Vec::new(), slashed, absent));
    }
    let (out, bad) = crate::sharing::decode_columns(&xs, com.degree + 1, &[F(0)], &cols, &plan.session)?;
    slashed.extend(bad.into_iter().map(|i| who[i]));
    Some((out.to_vec(), slashed, absent))
}
