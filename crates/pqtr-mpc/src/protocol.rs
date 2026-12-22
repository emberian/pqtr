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
//!    `GF(3329^11)`. If any check fails, the batch is discarded and every party publishes its seed,
//!    inbox and outbox; everyone replays every party's honest program and blames exactly the parties
//!    whose signed traffic differs from the replay ([`resolve_dispute`]). Nothing secret has been
//!    opened yet, so publishing the discarded batch leaks nothing about any key.
//! 2. **Output (never aborts).** After the checks pass, each party posts its share of the output
//!    (`t̂` for key generation, `W = X + M` for resharing) on the chain and everyone Reed–Solomon
//!    decodes it at degree `f < n/3`. Wrong or missing posts are corrected and the senders listed as
//!    slashable; the output is guaranteed.
use crate::{
    ext::{EXT_BYTES, EXT_DEG, Ext},
    field::{F, Q},
    ring::Matrix,
    sharing::{dot, dot_base_ext, interpolate, shamir_shares, vandermonde_extractor},
};
use pqtr_core::{
    Hash,
    merkle::{self, Path, Tree},
    sha3_256, sig,
};
use std::cell::RefCell;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::collections::{BTreeMap, BTreeSet};

/// Participant index inside one session's roster (all committees concatenated).
pub type Pid = usize;

/// Rows sacrificed per sharing type as the `GF(3329^11)` blind of its check.
pub const BLIND: usize = EXT_DEG;
/// Field elements of a pairwise mask seed (22 * log2(3329) > 257 bits).
pub const PAIR_SEED: usize = 22;
/// Bits per ML-KEM-768 key: four bits per CBD₂ coefficient of `s` and `e` (`z` is derived, not shared).
pub const BITS_PER_KEY: usize = 4 * 1536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Round {
    Deal = 1,
    Square = 2,
    Announce = 3,
    Commit = 4,
    Reveal = 5,
    Check = 6,
    Open = 7,
    Dispute = 8,
}

/// A point-to-point message. It is authenticated by `path`: its position in the Merkle tree of
/// everything its sender committed to in that round, whose root the sender signed and posted on the
/// chain ([`PostBody::Root`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg {
    pub session: Hash,
    pub round: Round,
    pub from: Pid,
    pub to: Pid,
    pub body: Vec<F>,
    pub path: Path,
}

impl Msg {
    /// The Merkle leaf of this message.
    fn leaf(&self) -> Hash {
        merkle::leaf(&Self::leaf_bytes(&self.session, self.round, self.from, self.to, &self.body))
    }

    fn leaf_bytes(session: &Hash, round: Round, from: Pid, to: Pid, body: &[F]) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + 2 * body.len());
        out.extend_from_slice(b"pqtr/mpc/v2/msg");
        out.extend_from_slice(session);
        out.push(round as u8);
        out.extend_from_slice(&(from as u32).to_le_bytes());
        out.extend_from_slice(&(to as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        for x in body {
            out.extend_from_slice(&x.0.to_le_bytes());
        }
        out
    }
}

/// Commit to the messages `from` sends in `round`: one Merkle leaf per `(to, body)` entry, in order
/// of recipient. Returns the root, the leaf count and the messages with their paths (`None` if
/// there is nothing to send). The sender signs `(session, round, from, count, root)` once.
pub fn commit_round(session: &Hash, round: Round, from: Pid, entries: &[(Pid, Vec<F>)]) -> Option<(Hash, u32, Vec<Msg>)> {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| entries[i].0);
    let leaves = order.iter().map(|&i| merkle::leaf(&Msg::leaf_bytes(session, round, from, entries[i].0, &entries[i].1))).collect();
    let tree = Tree::new(leaves)?;
    let mut msgs: Vec<Option<Msg>> = vec![None; entries.len()];
    for (pos, &i) in order.iter().enumerate() {
        let (to, body) = entries[i].clone();
        msgs[i] = Some(Msg { session: *session, round, from, to, body, path: tree.path(pos as u32)? });
    }
    Some((tree.root(), entries.len() as u32, msgs.into_iter().collect::<Option<Vec<_>>>()?))
}

/// Everything a party publishes in a dispute: its seed and the messages it received and committed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputeReveal {
    pub seed: [u8; 32],
    pub inbox: Vec<Msg>,
    pub outbox: Vec<Msg>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PostBody {
    Fields(Vec<F>),
    Commit(Hash),
    Reveal([u8; 32]),
    Check { values: Vec<Ext>, complaint: bool },
    /// The signed Merkle root of everything the author sends point to point in this round.
    Root { root: Hash, count: u32, sig: Vec<u8> },
    /// A point-to-point message between a disputed pair, carried on the chain instead.
    Relay(Msg),
    Dispute(Box<DisputeReveal>),
}

impl PostBody {
    fn wire_bytes(&self) -> usize {
        match self {
            PostBody::Fields(v) => (12 * v.len()).div_ceil(8),
            PostBody::Commit(_) | PostBody::Reveal(_) => 32,
            PostBody::Check { values, .. } => values.len() * EXT_BYTES + 1,
            PostBody::Root { sig, .. } => 32 + 4 + sig.len(),
            PostBody::Relay(m) => msg_wire_bytes(m) + 4,
            PostBody::Dispute(d) => {
                32 + d.inbox.iter().chain(&d.outbox).map(|m| msg_wire_bytes(m) + 8).sum::<usize>()
            }
        }
    }
}

/// Body (12 bits per element) and Merkle path (leaf index and 32 bytes per level).
fn msg_wire_bytes(m: &Msg) -> usize {
    (12 * m.body.len()).div_ceil(8) + 4 + 32 * m.path.siblings.len()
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
#[derive(Clone, Debug, Default)]
pub struct Chain {
    pub posts: Vec<Post>,
}

impl Chain {
    /// `from`'s post of `round`: its first non-relay post made in that round. A post that carries a
    /// value outside `[0, q)` is malformed and counts as no post.
    pub fn get(&self, round: Round, from: Pid) -> Option<&PostBody> {
        self.posts
            .iter()
            .find(|p| p.round == round && p.from == from && !matches!(p.body, PostBody::Relay(_)))
            .map(|p| &p.body)
            .filter(|body| match body {
                PostBody::Fields(v) => canonical(v),
                PostBody::Check { values, .. } => values.iter().all(|e| canonical(&e.0)),
                _ => true,
            })
    }

    /// The message `from` sent to `to` in `round` over the chain (a disputed pair's link): the first
    /// relay post that `from` made **in that round** and that is readable. Anything else `from`
    /// posts as a relay is ignored: a relay that does not open under its signed root, of another
    /// session, or posted after the round in which the recipient needed it.
    pub fn relay(&self, plan: &Plan, pki: &Pki, round: Round, from: Pid, to: Pid) -> Option<&Msg> {
        self.posts.iter().find_map(|p| match &p.body {
            PostBody::Relay(m) if p.round == round && p.from == from && m.round == round && m.from == from && m.to == to && readable(plan, pki, self, m) => Some(m),
            _ => None,
        })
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
/// with a canonical body, and opening under the Merkle root that its sender signed and posted on
/// the chain in the message's round. The leaf and the signed digest both contain the session, so a
/// message of another session does not open.
fn readable(plan: &Plan, pki: &Pki, chain: &Chain, m: &Msg) -> bool {
    canonical(&m.body)
        && chain
            .signed_root(plan, pki, m.round, m.from)
            .is_some_and(|(root, count)| m.path.verify(&root, count, m.leaf()))
}

/// Context string of round-root signatures inside ML-DSA.
const ROOT_SIG_CONTEXT: &[u8] = b"pqtr/mpc/v2/round-root";

/// ML-DSA-65 keys of all participants (`pqtr_core::sig`). The signing keys never leave the engine:
/// honest parties' roots are signed by it, and an adversary can sign only as corrupt parties
/// ([`AdvCtx::sign_root`]).
pub struct Pki {
    signing: Vec<sig::SigningKey>,
    verifying: Vec<sig::VerifyKey>,
    /// Signatures already verified, by signed digest. Verification is a pure function; this only
    /// spares the simulation from verifying one root once per reader.
    accepted: RefCell<BTreeMap<Hash, Vec<Vec<u8>>>>,
}

impl Pki {
    pub fn new(tag: &[u8], count: usize) -> Self {
        let mut master = [0u8; 32];
        getrandom::fill(&mut master).expect("OS randomness");
        let (verifying, signing) = (0..count)
            .map(|i| sig::keygen(&sha3_256(&[b"pqtr/mpc/v2/pki", tag, &master, &(i as u64).to_le_bytes()])))
            .unzip();
        Self { signing, verifying, accepted: RefCell::new(BTreeMap::new()) }
    }

    fn root_digest(session: &Hash, round: Round, from: Pid, count: u32, root: &Hash) -> Hash {
        sha3_256(&[b"pqtr/mpc/v2/round-root", session, &[round as u8], &(from as u32).to_le_bytes(), &count.to_le_bytes(), root])
    }

    fn sign_root(&self, session: &Hash, round: Round, from: Pid, count: u32, root: &Hash) -> Vec<u8> {
        self.signing[from].sign(ROOT_SIG_CONTEXT, &Self::root_digest(session, round, from, count, root))
    }

    /// Did `from` sign `root` as the root of its `count` messages of `round` in `session`?
    pub fn verify_root(&self, session: &Hash, round: Round, from: Pid, count: u32, root: &Hash, sig: &[u8]) -> bool {
        let Some(key) = self.verifying.get(from) else { return false };
        let digest = Self::root_digest(session, round, from, count, root);
        if self.accepted.borrow().get(&digest).is_some_and(|sigs| sigs.iter().any(|s| s == sig)) {
            return true;
        }
        let ok = key.verify(ROOT_SIG_CONTEXT, &digest, sig);
        if ok {
            self.accepted.borrow_mut().entry(digest).or_default().push(sig.to_vec());
        }
        ok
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
    Refresh,
    Reshare,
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
        Self { session, kind, committees, types, relay, points, member_of, extractors, square }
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

    fn rounds_p2p(&self) -> &'static [Round] {
        match self.kind {
            Kind::KeyGen { .. } => &[Round::Deal, Round::Square],
            _ => &[Round::Deal],
        }
    }

}

/// A SHAKE256 output stream, read one rate block at a time.
struct Tape {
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

    fn new(session: &Hash, seed: &[u8; 32], label: &[u8]) -> Self {
        let mut h = Shake256::default();
        h.update(b"pqtr/mpc/v2/tape");
        h.update(session);
        h.update(seed);
        h.update(&(label.len() as u64).to_le_bytes());
        h.update(label);
        Self::from_reader(h.finalize_xof())
    }

    fn field(&mut self) -> F {
        loop {
            let mut b = [0u8; 2];
            self.read(&mut b);
            let v = u16::from_le_bytes(b);
            if v < 19 * Q {
                return F::reduce_u32(v as u32);
            }
        }
    }

    fn bytes32(&mut self) -> [u8; 32] {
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
    plan: &'p Plan,
    pub me: Pid,
    seed: [u8; 32],
    /// Per type: this party's extracted rows (empty if it is not a target of the type).
    rows: Vec<Vec<F>>,
    /// Key generation: the mask seed of each pair this party is in. The seeds this party chooses
    /// come from its tape; the others arrive with the deals.
    pair_seeds: BTreeMap<Pid, Vec<F>>,
    complaint: bool,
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
        Self { plan, me, seed, rows: vec![Vec::new(); plan.types.len()], pair_seeds, complaint: false }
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
                    let randomizer: Vec<F> = (0..tg.degree).map(|_| tape.field()).collect();
                    let shares = shamir_shares(if tg.zero { F(0) } else { secret }, &randomizer, &target_points[ti]);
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

    pub fn commit(&self) -> PostBody {
        PostBody::Commit(coin_commitment(&self.plan.session, self.me, &self.coin()))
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
            let mut acc = ext_from_rows(&self.rows[1][BLIND..2 * BLIND]);
            for m in 0..main {
                let x = self.x(m);
                acc = acc + view.gamma_sq[m].scale(x * x - view.y[m]);
            }
            values.push(acc);
        }
        PostBody::Check { values, complaint }
    }

    /// Key generation output phase: this party's shares of `ŝ` (stored) and `t̂` (posted) per key.
    pub fn keygen_output(&self, view: &PublicView) -> Option<(Vec<F>, Vec<F>)> {
        let Kind::KeyGen { ref rhos, .. } = self.plan.kind else { return None };
        if self.rows[0].is_empty() {
            return None;
        }
        let valid = view.valid_rows.as_ref()?;
        let inv2 = F(2).inv();
        let mut s_hat = Vec::with_capacity(rhos.len() * 768);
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

/// Coin from commit-reveal over all session participants. `Err` lists parties whose opening is
/// missing or does not match their commitment (attributable from the chain alone).
fn public_coin(plan: &Plan, chain: &Chain) -> Result<Hash, BTreeSet<Pid>> {
    let mut bad = BTreeSet::new();
    let mut transcript = Vec::new();
    for p in plan.participants() {
        let c = match chain.get(Round::Commit, p) {
            Some(PostBody::Commit(c)) => *c,
            _ => {
                bad.insert(p);
                continue;
            }
        };
        match chain.get(Round::Reveal, p) {
            Some(PostBody::Reveal(r)) if coin_commitment(&plan.session, p, r) == c => {
                transcript.extend_from_slice(r);
            }
            _ => {
                bad.insert(p);
            }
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
/// readable message among `msgs` (what `p` received), on a relayed link [`Chain::relay`]. Unreadable
/// messages are ignored, so the sender counts as silent. [`resolve_dispute`] rebuilds a party's inbox
/// by the same two rules from the party's presented inbox and the chain.
pub fn inbox_map(plan: &Plan, pki: &Pki, chain: &Chain, msgs: &[Msg], p: Pid, round: Round) -> BTreeMap<Pid, Vec<F>> {
    let mut map = BTreeMap::new();
    for m in msgs {
        if m.round == round && m.to == p && !plan.relayed(m.from, p) && readable(plan, pki, chain, m) {
            map.entry(m.from).or_insert_with(|| m.body.clone());
        }
    }
    for from in plan.participants() {
        if plan.relayed(from, p)
            && let Some(m) = chain.relay(plan, pki, round, from, p)
        {
            map.insert(from, m.body.clone());
        }
    }
    map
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
}

fn check_values(plan: &Plan, chain: &Chain) -> Result<(), CheckFailure> {
    // Per participant: its posted values, in the order `Party::check` produces them.
    let mut posted: BTreeMap<Pid, &Vec<Ext>> = BTreeMap::new();
    for p in plan.participants() {
        match chain.get(Round::Check, p) {
            Some(PostBody::Check { values, complaint }) => {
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
            secrets.push(at0);
        }
        if secrets.windows(2).any(|w| w[0] != w[1]) {
            return Err(CheckFailure::CrossMismatch { family: t });
        }
    }
    if plan.keygen_rows().is_some() {
        let mem = &plan.committees[0].members;
        let xs: Vec<F> = mem.iter().map(|p| plan.points[p]).collect();
        let ys: Vec<Ext> = mem.iter().map(|p| *posted[p].last().unwrap()).collect();
        match ext_degree_and_value(&xs, &ys, 2 * plan.committees[0].degree) {
            Some(v) if v.is_zero() => {}
            _ => return Err(CheckFailure::SquareCheck),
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

/// What every party computes from a published dispute: parties provably deviating (slashable) and
/// pairs whose point-to-point link is disputed (one of the two is corrupt; neither is blamed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisputeResult {
    pub blamed: BTreeSet<Pid>,
    pub pairs: BTreeSet<(Pid, Pid)>,
}

/// Replay `p`'s honest program on a presented seed and inbox; return its expected point-to-point
/// traffic keyed by `(round, to)` and its expected chain posts keyed by round.
#[allow(clippy::type_complexity)]
fn replay(
    plan: &Plan,
    p: Pid,
    seed: [u8; 32],
    inbox: &BTreeMap<Round, BTreeMap<Pid, Vec<F>>>,
    chain: &Chain,
    coin: Option<Hash>,
) -> (BTreeMap<(Round, Pid), Vec<F>>, BTreeMap<Round, PostBody>) {
    let empty = BTreeMap::new();
    let mut party = Party::new(plan, p, seed);
    let mut p2p = BTreeMap::new();
    let mut posts = BTreeMap::new();
    for (to, body) in party.deal() {
        p2p.insert((Round::Deal, to), body);
    }
    party.receive_deals(inbox.get(&Round::Deal).unwrap_or(&empty));
    if plan.keygen_rows().is_some() {
        for (to, body) in party.squares() {
            p2p.insert((Round::Square, to), body);
        }
        if let Some(post) = party.announce(inbox.get(&Round::Square).unwrap_or(&empty)) {
            posts.insert(Round::Announce, post);
        }
    }
    posts.insert(Round::Commit, party.commit());
    posts.insert(Round::Reveal, party.reveal());
    if let Some(coin) = coin {
        let view = derive_view(plan, chain, coin);
        posts.insert(Round::Check, party.check(&view));
    }
    (p2p, posts)
}

/// Blame from a published dispute. Every party runs this on the same chain and gets the same answer.
///
/// Rules, for each point-to-point message slot `(round, from, to)` the sender's replay says it sent:
/// - the recipient presents a readable copy that differs from the replay: blame the sender;
/// - the sender and the recipient present different readable copies: blame the sender;
/// - only the sender presents it: the pair `{from, to}` is disputed (no blame);
/// - nobody presents it: blame the sender (an honest sender always presents its outbox).
///
/// Only readable messages count: those that open under the root their sender signed and posted in
/// the message's round (a sender with no valid root has sent nothing readable). Chain posts are
/// compared to the replay directly. An honest party is never blamed: its outbox is what its replay
/// produces, no message it did not commit to opens under its root, and its presented inbox is the
/// one it used.
pub fn resolve_dispute(plan: &Plan, pki: &Pki, chain: &Chain) -> DisputeResult {
    let mut res = DisputeResult::default();
    let rounds = plan.rounds_p2p();
    let coin = public_coin(plan, chain).ok();
    let mut reveals: BTreeMap<Pid, &DisputeReveal> = BTreeMap::new();
    for p in plan.participants() {
        match chain.get(Round::Dispute, p) {
            Some(PostBody::Dispute(d)) => {
                reveals.insert(p, d);
            }
            _ => {
                res.blamed.insert(p);
            }
        }
    }
    let valid = |m: &Msg| rounds.contains(&m.round) && readable(plan, pki, chain, m);
    let mut sent: BTreeMap<(Round, Pid, Pid), &Vec<F>> = BTreeMap::new();
    let mut recv: BTreeMap<(Round, Pid, Pid), &Vec<F>> = BTreeMap::new();
    for (&p, d) in &reveals {
        for m in &d.outbox {
            if m.from == p && valid(m) && !plan.relayed(m.from, m.to) {
                let key = (m.round, m.from, m.to);
                match sent.get(&key) {
                    Some(prev) if **prev != m.body => {
                        res.blamed.insert(p);
                    }
                    Some(_) => {}
                    None => {
                        sent.insert(key, &m.body);
                    }
                }
            }
        }
        for m in &d.inbox {
            if m.to == p && valid(m) && !plan.relayed(m.from, m.to) {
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
    for (key, body) in &sent {
        if let Some(r) = recv.get(key)
            && r != body
        {
            res.blamed.insert(key.1);
        }
    }
    for (&p, d) in &reveals {
        let mut inbox: BTreeMap<Round, BTreeMap<Pid, Vec<F>>> = BTreeMap::new();
        for (&(round, from, to), body) in &recv {
            if to == p {
                inbox.entry(round).or_default().insert(from, (*body).clone());
            }
        }
        for &round in rounds {
            for from in plan.participants() {
                if plan.relayed(from, p)
                    && let Some(m) = chain.relay(plan, pki, round, from, p)
                {
                    inbox.entry(round).or_default().insert(from, m.body.clone());
                }
            }
        }
        let (exp_p2p, exp_posts) = replay(plan, p, d.seed, &inbox, chain, coin);
        for ((round, to), body) in &exp_p2p {
            if plan.relayed(p, *to) {
                match chain.relay(plan, pki, *round, p, *to) {
                    Some(m) if &m.body == body => {}
                    _ => {
                        res.blamed.insert(p);
                    }
                }
                continue;
            }
            let key = (*round, p, *to);
            match (recv.get(&key), sent.contains_key(&key)) {
                (Some(r), _) if *r != body => {
                    res.blamed.insert(p);
                }
                (Some(_), _) => {}
                (None, true) => {
                    res.pairs.insert((p.min(*to), p.max(*to)));
                }
                (None, false) => {
                    res.blamed.insert(p);
                }
            }
        }
        for (round, post) in &exp_posts {
            if chain.get(*round, p) != Some(post) {
                res.blamed.insert(p);
            }
        }
    }
    // A blamed party's pairs are moot.
    let blamed = res.blamed.clone();
    res.pairs.retain(|(a, b)| !blamed.contains(a) && !blamed.contains(b));
    res
}

/// What an adversary sees when acting for corrupt parties in a round: the chain so far (including
/// honest posts of this round), every message received by corrupt parties so far (including honest
/// messages of this round), and what corrupt parties have sent.
pub struct AdvCtx<'a> {
    pub plan: &'a Plan,
    pub round: Round,
    pub chain: &'a Chain,
    pub inboxes: &'a BTreeMap<Pid, Vec<Msg>>,
    pub sent: &'a BTreeMap<Pid, Vec<Msg>>,
    /// Seeds of corrupt parties (an adversary knows its own randomness and can rerun their programs).
    pub corrupt_seeds: BTreeMap<Pid, [u8; 32]>,
    pki: &'a Pki,
    corrupt: &'a BTreeSet<Pid>,
}

impl AdvCtx<'_> {
    /// The point-to-point bodies `party` acts on in `round`, as its honest program reads them.
    pub fn inbox(&self, party: Pid, round: Round) -> BTreeMap<Pid, Vec<F>> {
        inbox_map(self.plan, self.pki, self.chain, self.inboxes.get(&party).map_or(&[][..], |v| &v[..]), party, round)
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

/// Per-participant traffic, honest accounting: 12-bit field elements, 17-byte extension elements,
/// 32-byte hashes, and everything that authenticates point-to-point messages: a 4-byte index and
/// 32 bytes per tree level of Merkle path in each message, and per sender and round one posted
/// root (36 bytes) with its ML-DSA-65 signature (3,309 bytes). `signatures` counts those.
#[derive(Clone, Debug, Default)]
pub struct Traffic {
    pub p2p_bytes: BTreeMap<Pid, usize>,
    pub chain_bytes: BTreeMap<Pid, usize>,
    pub signatures: usize,
    pub chain_posts: usize,
    pub rounds: usize,
    pub sessions: usize,
    pub keys: usize,
}

impl Traffic {
    pub fn add(&mut self, other: &Traffic) {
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
    KeyGen { t_hat: Vec<F>, s_hat: BTreeMap<Pid, Vec<F>> },
    Shares(BTreeMap<Pid, Vec<F>>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbortReason {
    Coin,
    Check(CheckFailure),
    /// Too few usable rows (y = 0 rows); a fresh run with no blame.
    InsufficientRows,
}

pub enum SessionResult {
    Aborted { reason: AbortReason, dispute: DisputeResult },
    /// Output phase reached; `slashed` posted wrong or no output shares (corrected by decoding).
    Done { value: OutputValue, slashed: BTreeSet<Pid> },
    /// Decoding of the output failed. Impossible with at most `corrupt_bound` corrupt members unless a
    /// check was passed (probability at most 3329^-11 per check); never converted into a re-run.
    OutputUndecodable,
}

/// Run one session to completion.
pub fn run_session(plan: &Plan, pki: &Pki, adv: &mut dyn Adversary, input: OutputInput<'_>, traffic: &mut Traffic) -> SessionResult {
    let corrupt = adv.corrupt();
    let participants = plan.participants();
    let mut seeds = BTreeMap::new();
    for &p in &participants {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).expect("OS randomness");
        seeds.insert(p, s);
    }
    let mut parties: BTreeMap<Pid, Party<'_>> = participants.iter().map(|&p| (p, Party::new(plan, p, seeds[&p]))).collect();
    let mut chain = Chain::default();
    let mut inboxes: BTreeMap<Pid, Vec<Msg>> = BTreeMap::new();
    let mut sent: BTreeMap<Pid, Vec<Msg>> = BTreeMap::new();
    traffic.sessions += 1;

    // Generic round driver: honest traffic first, then the adversary acts for corrupt parties
    // (seeing honest traffic of the round), then everything is delivered.
    let run_round = |round: Round,
                         outs: BTreeMap<Pid, Outgoing>,
                         chain: &mut Chain,
                         inboxes: &mut BTreeMap<Pid, Vec<Msg>>,
                         sent: &mut BTreeMap<Pid, Vec<Msg>>,
                         adv: &mut dyn Adversary,
                         traffic: &mut Traffic| {
        traffic.rounds += 1;
        let deliver = |p: Pid, out: Outgoing, chain: &mut Chain, inboxes: &mut BTreeMap<Pid, Vec<Msg>>, sent: &mut BTreeMap<Pid, Vec<Msg>>, traffic: &mut Traffic| {
            let delivered = out.p2p.len();
            let entries: Vec<(Pid, Vec<F>)> = out.p2p.into_iter().chain(out.withheld).collect();
            let post = |body: PostBody, chain: &mut Chain, traffic: &mut Traffic| {
                *traffic.chain_bytes.entry(p).or_default() += body.wire_bytes();
                traffic.chain_posts += 1;
                chain.posts.push(Post { round, from: p, body });
            };
            let committed = commit_round(&plan.session, round, p, &entries);
            match (out.root, &committed) {
                (RootPost::Signed, Some((root, count, _))) => {
                    traffic.signatures += 1;
                    post(PostBody::Root { root: *root, count: *count, sig: pki.sign_root(&plan.session, round, p, *count, root) }, chain, traffic);
                }
                (RootPost::Raw(body), _) => post(body, chain, traffic),
                _ => {}
            }
            for (i, m) in committed.map_or_else(Vec::new, |c| c.2).into_iter().enumerate() {
                let to = m.to;
                sent.entry(p).or_default().push(m.clone());
                if i >= delivered {
                    continue;
                }
                if plan.relayed(p, to) {
                    *traffic.chain_bytes.entry(p).or_default() += msg_wire_bytes(&m) + 4;
                    traffic.chain_posts += 1;
                    chain.posts.push(Post { round, from: p, body: PostBody::Relay(m) });
                } else {
                    *traffic.p2p_bytes.entry(p).or_default() += msg_wire_bytes(&m);
                    inboxes.entry(to).or_default().push(m);
                }
            }
            for m in out.inject {
                *traffic.p2p_bytes.entry(p).or_default() += msg_wire_bytes(&m);
                inboxes.entry(m.to).or_default().push(m);
            }
            if let Some(body) = out.post {
                post(body, chain, traffic);
            }
        };
        let mut corrupt_outs = Vec::new();
        for (p, out) in outs {
            if corrupt.contains(&p) {
                corrupt_outs.push((p, out));
            } else {
                deliver(p, out, chain, inboxes, sent, traffic);
            }
        }
        let mut tampered = Vec::new();
        for (p, out) in corrupt_outs {
            let corrupt_seeds = corrupt.iter().filter_map(|c| seeds.get(c).map(|s| (*c, *s))).collect();
            let ctx = AdvCtx { plan, round, chain, inboxes, sent, corrupt_seeds, pki, corrupt: &corrupt };
            tampered.push((p, adv.act(&ctx, p, out)));
        }
        for (p, out) in tampered {
            deliver(p, out, chain, inboxes, sent, traffic);
        }
    };

    let inbox_of = |p: Pid, round: Round, inboxes: &BTreeMap<Pid, Vec<Msg>>, chain: &Chain| -> BTreeMap<Pid, Vec<F>> {
        inbox_map(plan, pki, chain, inboxes.get(&p).map_or(&[][..], |v| &v[..]), p, round)
    };

    // Deal.
    let outs = parties.iter().map(|(&p, party)| (p, Outgoing { p2p: party.deal(), post: None, ..Outgoing::default() })).collect();
    run_round(Round::Deal, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);
    for (&p, party) in parties.iter_mut() {
        party.receive_deals(&inbox_of(p, Round::Deal, &inboxes, &chain));
    }
    // Square and announce (key generation).
    if plan.keygen_rows().is_some() {
        let outs = parties.iter().map(|(&p, party)| (p, Outgoing { p2p: party.squares(), post: None, ..Outgoing::default() })).collect();
        run_round(Round::Square, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);
        let outs = parties
            .iter_mut()
            .map(|(&p, party)| {
                let post = party.announce(&inbox_of(p, Round::Square, &inboxes, &chain));
                (p, Outgoing { post, ..Outgoing::default() })
            })
            .collect();
        run_round(Round::Announce, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);
    }
    // Coins, drawn after every checked value is fixed.
    let outs = parties.iter().map(|(&p, party)| (p, Outgoing { p2p: Vec::new(), post: Some(party.commit()), ..Outgoing::default() })).collect();
    run_round(Round::Commit, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);
    let outs = parties.iter().map(|(&p, party)| (p, Outgoing { p2p: Vec::new(), post: Some(party.reveal()), ..Outgoing::default() })).collect();
    run_round(Round::Reveal, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);
    let coin = match public_coin(plan, &chain) {
        Ok(c) => c,
        Err(bad) => {
            return SessionResult::Aborted {
                reason: AbortReason::Coin,
                dispute: DisputeResult { blamed: bad, pairs: BTreeSet::new() },
            };
        }
    };
    let mut view = derive_view(plan, &chain, coin);
    let outs = parties.iter().map(|(&p, party)| (p, Outgoing { p2p: Vec::new(), post: Some(party.check(&view)), ..Outgoing::default() })).collect();
    run_round(Round::Check, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);

    if let Err(fail) = check_values(plan, &chain) {
        let outs = parties
            .keys()
            .map(|&p| {
                let reveal = DisputeReveal {
                    seed: seeds[&p],
                    inbox: inboxes.get(&p).cloned().unwrap_or_default(),
                    outbox: sent.get(&p).cloned().unwrap_or_default(),
                };
                (p, Outgoing { p2p: Vec::new(), post: Some(PostBody::Dispute(Box::new(reveal))), ..Outgoing::default() })
            })
            .collect();
        run_round(Round::Dispute, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);
        let dispute = resolve_dispute(plan, pki, &chain);
        return SessionResult::Aborted { reason: AbortReason::Check(fail), dispute };
    }

    // ---- Output phase: no abort from here on. ----
    match (&plan.kind, input) {
        (Kind::KeyGen { rhos, .. }, OutputInput::KeyGen) => {
            let Some(valid) = select_rows(plan, &view.y) else {
                return SessionResult::Aborted { reason: AbortReason::InsufficientRows, dispute: DisputeResult::default() };
            };
            view.valid_rows = Some(valid);
            let mut s_hat = BTreeMap::new();
            let mut outs = BTreeMap::new();
            for (&p, party) in &parties {
                if let Some((s, t)) = party.keygen_output(&view) {
                    s_hat.insert(p, s);
                    outs.insert(p, Outgoing { p2p: Vec::new(), post: Some(PostBody::Fields(t)), ..Outgoing::default() });
                }
            }
            run_round(Round::Open, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);
            let com = &plan.committees[0];
            match decode_open(plan, &chain, com, rhos.len() * 768) {
                Some((t_hat, slashed)) => SessionResult::Done { value: OutputValue::KeyGen { t_hat, s_hat }, slashed },
                None => SessionResult::OutputUndecodable,
            }
        }
        (Kind::Refresh, OutputInput::Stored(stored)) => {
            let mut out = BTreeMap::new();
            for (&p, party) in &parties {
                let mask = party.payload_rows(0);
                if let Some(st) = stored.get(&p) {
                    out.insert(p, st.iter().zip(mask).map(|(&a, &b)| a + b).collect());
                }
            }
            SessionResult::Done { value: OutputValue::Shares(out), slashed: BTreeSet::new() }
        }
        (Kind::Reshare, OutputInput::Stored(stored)) => {
            let old = &plan.committees[0];
            let rows = stored.values().next().map_or(0, Vec::len);
            let mut outs = BTreeMap::new();
            for &p in &old.members {
                let mask = parties[&p].payload_rows(0);
                let w: Vec<F> = stored.get(&p).map_or_else(Vec::new, |st| st.iter().zip(mask).map(|(&a, &b)| a + b).collect());
                outs.insert(p, Outgoing { p2p: Vec::new(), post: Some(PostBody::Fields(w)), ..Outgoing::default() });
            }
            run_round(Round::Open, outs, &mut chain, &mut inboxes, &mut sent, adv, traffic);
            let Some((w, slashed)) = decode_open(plan, &chain, old, rows) else {
                return SessionResult::OutputUndecodable;
            };
            let mut out = BTreeMap::new();
            for &p in &plan.committees[1].members {
                let mask = parties[&p].payload_rows(0);
                out.insert(p, w.iter().zip(mask).map(|(&a, &b)| a - b).collect());
            }
            SessionResult::Done { value: OutputValue::Shares(out), slashed }
        }
        _ => unreachable!("session kind and output input must match"),
    }
}

/// Robustly decode a degree-`com.degree` opening of `rows` values posted by `com`'s members in round
/// `Open`. Missing or malformed posts are erasures; wrong values are corrected. Returns the opened
/// values and the posters that were wrong or silent.
fn decode_open(plan: &Plan, chain: &Chain, com: &Committee, rows: usize) -> Option<(Vec<F>, BTreeSet<Pid>)> {
    let mut slashed = BTreeSet::new();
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
            _ => {
                slashed.insert(p);
            }
        }
    }
    if rows == 0 {
        return Some((Vec::new(), slashed));
    }
    let (out, bad) = crate::release::decode_columns(&xs, com.degree + 1, &cols, &plan.session)?;
    slashed.extend(bad.into_iter().map(|i| who[i]));
    Some((out, slashed))
}
