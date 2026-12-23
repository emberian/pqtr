//! The key generation protocol as public data: message types, the broadcast
//! board, and the verdict every validator computes from the board alone.
//!
//! Phases, each one closed before the next opens (the board is the chain):
//!
//! 1. Commit. Each dealer posts one hash over its per-slot Merkle roots. A
//!    leaf is one receiver's shares of one slot.
//! 2. Deal. Each dealer posts a masked degree-test polynomial and sends
//!    each receiver its shares with Merkle paths. The challenge comes from
//!    every dealer's commitment and a beacon. Nothing a dealer posts before
//!    phase 6 depends on its contribution: its public key part t is not on
//!    the board while the dealer set can still change.
//! 3. Complain. A receiver posts the dealers whose shares are missing, and the
//!    openings that are committed but wrong.
//! 4. Answer. A dealer opens, on the board, the shares reported missing.
//!    The qualified set is now fixed, and it does not change again. Those
//!    shares are public from here on, so a pool's collusion threshold assumes
//!    that an honest dealer's openings reach honest receivers within phase 2.
//!
//!    When phase 4 has closed, one seed gives each slot a projection matrix
//!    R and CANDIDATES sign vectors, one sign per dealer. Every contribution
//!    and every mask was committed in phase 1 and the set of dealers whose
//!    contributions count was fixed in phase 4, so neither can depend on R
//!    or on the signs.
//! 5. ShareCommit. Each validator commits to its signed sum of shares of
//!    every slot, under every candidate.
//! 6. Fingerprint. Each qualified dealer posts its public key part
//!    t = A s + e and its projection v = R (s, e) + y, each with a
//!    fingerprint polynomial that ties it to the shares, and per slot the
//!    polynomial <rho, S(Y)> + M(Y) under a challenge rho drawn after
//!    phase 5. A dealer computes the whole post, destroys its dealing, and
//!    only then sends the post: when its t is first visible it holds
//!    nothing that could explain it (`validator`).
//! 7. FpComplain. A receiver posts an opening that contradicts any of the
//!    three polynomials.
//! 8. Reveal. For a dealer whose phase-6 post is missing or refuted, every
//!    validator opens its shares from that dealer, and the dealer's t,
//!    fingerprint and projection are rebuilt from them. The dealer stays in.
//!
//! The key of a slot is the sum of the qualified dealers' contributions under
//! the first candidate whose signed sum of projections is within AGG2. That
//! sum is the projection of the key itself, so by the detection lemma the
//! key has norm at most NOISE_CAP, however the corrupt dealers chose their
//! contributions: aligned contributions make the signed sum large for the
//! sign vectors that add them up, and those candidates are passed over.
//! A dealer whose own projection is over BV2 is named, and the pool is
//! abandoned: removing it would let the corrupt dealers choose, after R and
//! the signs are known, which of their contributions stay. The committee's
//! fault record (`faults::FaultRecord`) keeps every named dealer out of the
//! pools generated after it, so that colluding dealers cannot abandon every
//! pool in turn.
use crate::field::{Fp, Xof, ZQ, ZQ62, add, center, fp_add, fp_dot, from_i64, mul};
use crate::params::{AGG2, CANDIDATES, FP, K, N, OFF_S, Q_BITS, ROWS, Seat, Setup};
use crate::ring::{
    Matrix, Poly, PolyVec, all_reduced, expand_a_rank, flat, ntt_transpose, pack_bits, pack_fq,
    packed_len, vec_add, vec_sub, zero_vec,
};
use crate::shamir::{fp_interpolate, fp_poly_add, fp_poly_eval, fp_poly_sub};
use pqtr_arith::ternary::{Accumulator, Limbs, row_dot};
use pqtr_core::auth::{self, Address, Admission, Closed, PUBLIC, Roots, Signed, Transcript};
use pqtr_core::merkle::{Path, Tree};
use pqtr_core::sig::SigningKey;
use pqtr_core::{Hash, Slot, keccak};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
thread_local! {
    /// Wipes of dealings and openings on this thread, so that a test can
    /// see that dropping one wipes it.
    pub(crate) static WIPES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Opening {
    pub(crate) fn wipe(&mut self) {
        #[cfg(test)]
        WIPES.with(|c| c.set(c.get() + 1));
        self.shares.zeroize();
        self.salts.iter_mut().for_each(|s| s.zeroize());
    }
}

/// An opening is a receiver's shares: wiped wherever a copy is dropped.
impl Drop for Opening {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Commit,
    Deal,
    Complain,
    Answer,
    ShareCommit,
    Fingerprint,
    FpComplain,
    Reveal,
    /// A later pass: its hint, complaint and reveal phases.
    Hint1,
    HintComplain1,
    HintReveal1,
    Hint2,
    HintComplain2,
    HintReveal2,
}
pub const PHASES: usize = 14;

impl Phase {
    /// The three phases of pass `pass` >= 1.
    pub fn later(pass: usize) -> [Phase; 3] {
        match pass {
            1 => [Phase::Hint1, Phase::HintComplain1, Phase::HintReveal1],
            _ => [Phase::Hint2, Phase::HintComplain2, Phase::HintReveal2],
        }
    }
}

/// One dealer's shares for one receiver, with the proof that they are the
/// ones the dealer committed to.
#[derive(Clone, PartialEq, Eq)]
pub struct Opening {
    pub dealer: Seat,
    pub to: Seat,
    /// `Setup::coords()` field elements: per slot s, e, y, mu, z.
    pub shares: Vec<u32>,
    pub salts: Vec<[u8; 32]>,
    pub paths: Vec<Path>,
}

#[derive(Clone, Debug)]
pub struct Deal {
    pub slot_roots: Vec<Hash>,
    /// Degree test: a random functional of every shared coordinate, masked.
    pub g: Vec<Fp>,
}

#[derive(Clone, Debug)]
pub enum Body {
    Commit {
        root: Hash,
    },
    Deal(Deal),
    Complain {
        missing: Vec<Seat>,
        bad: Vec<Opening>,
    },
    Answer {
        openings: Vec<Opening>,
    },
    ShareCommit {
        root: Hash,
        /// From a dealer: its commitment to the t and the projections it
        /// will post ([tie_commitment]).
        tie: Option<Hash>,
    },
    Fingerprint {
        /// Per slot, A s + e in the transform domain.
        t: Vec<PolyVec>,
        /// Ties t to the shares: <ct, A S(Y) + E(Y)>, with constant <ct, t>.
        wt: Vec<Fp>,
        /// Per slot, the release fingerprint <rho, S(Y)> + M(Y).
        h: Vec<Vec<Fp>>,
        /// Per slot, the centered projection R (s, e) + y.
        v: Vec<Vec<i32>>,
        /// Ties v to the shares: its constant term is public.
        w: Vec<Fp>,
        /// Opens the phase-5 commitment to t and v.
        open: TieOpening,
    },
    FpComplain {
        bad: Vec<Opening>,
    },
    Reveal {
        openings: Vec<Opening>,
    },
    /// A pass after the first: the dealer's projection under that pass's
    /// matrix and mask, with the polynomial that ties it to the shares. A
    /// dealer computed it before it destroyed its dealing.
    Hint {
        pass: u8,
        v: Vec<Vec<i32>>,
        w: Vec<Fp>,
        /// Opens the phase-5 commitment to this pass's v.
        open: TieOpening,
    },
    HintComplain {
        pass: u8,
        bad: Vec<Opening>,
    },
    /// Openings of dealers whose hint is rebuilt, and of the dealers named
    /// so far, whose contributions are taken out of the key in public.
    HintReveal {
        pass: u8,
        openings: Vec<Opening>,
    },
}

/// What opens a dealer's phase-5 commitment for one post: the salt of the
/// leaf that the post's own t and v hash to, and every leaf.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TieOpening {
    pub salt: [u8; 32],
    /// One per pass: the first over t and the first projection, the others
    /// over the projection of their pass.
    pub leaves: Vec<Hash>,
}

/// A leaf of a dealer's commitment to what it will post: for pass 0 its t
/// and its projection of every slot, for a later pass that pass's
/// projection (`t` empty). The salt hides them until the dealer opens.
pub fn tie_leaf(
    setup: &Setup,
    dealer: Seat,
    pass: usize,
    salt: &[u8; 32],
    t: &[PolyVec],
    v: &[Vec<i32>],
) -> Hash {
    let mut enc = vec![];
    enc.extend((t.len() as u32).to_le_bytes());
    for t in t {
        pack_bits(flat(t), 32, &mut enc);
    }
    enc.extend((v.len() as u32).to_le_bytes());
    for v in v {
        enc.extend((v.len() as u32).to_le_bytes());
        v.iter().for_each(|x| enc.extend(x.to_le_bytes()));
    }
    keccak(&[
        b"pqtr/tske/v1/tie-leaf",
        &setup.id,
        &dealer.to_le_bytes(),
        &(pass as u32).to_le_bytes(),
        salt,
        &enc,
    ])
}

/// A dealer's phase-5 commitment: it fixes t and every pass's projection
/// before the seed of phase 5 exists, so the functionals that tie them to
/// the shares can be drawn from that seed once, for all dealers.
pub fn tie_commitment(setup: &Setup, dealer: Seat, leaves: &[Hash]) -> Hash {
    keccak(&[
        b"pqtr/tske/v1/tie-commitment",
        &setup.id,
        &dealer.to_le_bytes(),
        leaves.as_flattened(),
    ])
}

impl TieOpening {
    /// The post of `pass` with these t and v is what the dealer committed
    /// to in phase 5.
    pub fn opens(
        &self,
        setup: &Setup,
        dealer: Seat,
        pass: usize,
        commitment: Option<&Hash>,
        t: &[PolyVec],
        v: &[Vec<i32>],
    ) -> bool {
        self.leaves.len() == setup.masks
            && commitment == Some(&tie_commitment(setup, dealer, &self.leaves))
            && self.leaves[pass] == tie_leaf(setup, dealer, pass, &self.salt, t, v)
    }
}

/// What a seat posts on a board in one phase. It carries no signature: it is
/// a broadcast leaf of the seat's transcript of the phase's round
/// (`pqtr_core::auth`), and it is read only when it opens under the
/// statement on record for its seat and that round ([Board::post]).
#[derive(Clone, Debug)]
pub struct Post {
    pub from: Seat,
    pub body: Body,
}

impl Opening {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.dealer.to_le_bytes());
        out.extend(self.to.to_le_bytes());
        out.extend((self.shares.len() as u32).to_le_bytes());
        pack_bits(self.shares.iter().copied(), 32, out);
        for s in &self.salts {
            out.extend(s);
        }
        for p in &self.paths {
            out.extend(p.index.to_le_bytes());
            out.push(p.siblings.len() as u8);
            for h in &p.siblings {
                out.extend(h);
            }
        }
    }

    /// Bytes on the wire with shares packed at 20 bits. Equal to the length
    /// of a canonical encoding of a well-formed opening.
    pub fn wire_len(&self) -> usize {
        8 + packed_len(self.shares.len(), Q_BITS)
            + 32 * self.salts.len()
            + self
                .paths
                .iter()
                .map(|p| 5 + 32 * p.siblings.len())
                .sum::<usize>()
    }
}

/// Who dealt it to whom, and how much of it there is: never the shares.
impl std::fmt::Debug for Opening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Opening {{ dealer: {}, to: {}, {} shares, {} salts, {} paths }}",
            self.dealer,
            self.to,
            self.shares.len(),
            self.salts.len(),
            self.paths.len()
        )
    }
}

impl Opening {
    /// No part is longer than in a well-formed opening.
    pub(crate) fn bounded(&self, setup: &Setup) -> bool {
        let depth = setup.domain.size.trailing_zeros() as usize;
        self.shares.len() <= setup.coords()
            && self.salts.len() <= setup.slots.len()
            && self.paths.len() <= setup.slots.len()
            && self.paths.iter().all(|p| p.siblings.len() <= depth)
    }
}

impl Body {
    /// No list is longer than in the longest post an honest seat makes in
    /// this phase: one opening per dealer in a complaint or a reveal, one
    /// per receiver in an answer. The board admits nothing else, so the work
    /// of reading a post is bounded by the setup.
    pub fn bounded(&self, setup: &Setup) -> bool {
        let (slots, dealers, width) = (setup.slots.len(), setup.dealers.len(), setup.d + 1);
        let openings =
            |os: &[Opening], most: usize| os.len() <= most && os.iter().all(|o| o.bounded(setup));
        match self {
            Body::Commit { .. } | Body::ShareCommit { .. } => true,
            Body::Deal(d) => d.slot_roots.len() <= slots && d.g.len() <= width,
            Body::Complain { missing, bad } => missing.len() <= dealers && openings(bad, dealers),
            Body::Answer { openings: os } => openings(os, setup.n),
            Body::Fingerprint {
                t,
                wt,
                h,
                v,
                w,
                open,
            } => {
                open.leaves.len() <= crate::params::MAX_MASKS
                    && t.len() <= slots
                    && t.iter().all(|tv| tv.len() <= setup.k())
                    && wt.len() <= width
                    && h.len() <= slots
                    && h.iter().all(|p| p.len() <= width)
                    && v.len() <= slots
                    && v.iter().all(|v| v.len() <= ROWS)
                    && w.len() <= width
            }
            Body::FpComplain { bad } => openings(bad, dealers),
            Body::Reveal { openings: os } => openings(os, dealers),
            Body::Hint { pass, v, w, open } => {
                open.leaves.len() <= crate::params::MAX_MASKS
                    && (1..setup.masks).contains(&(*pass as usize))
                    && v.len() <= slots
                    && v.iter().all(|v| v.len() <= ROWS)
                    && w.len() <= width
            }
            Body::HintComplain { pass, bad: os } | Body::HintReveal { pass, openings: os } => {
                (1..setup.masks).contains(&(*pass as usize)) && openings(os, dealers)
            }
        }
    }

    pub fn phase(&self) -> Phase {
        match self {
            Body::Commit { .. } => Phase::Commit,
            Body::Deal(_) => Phase::Deal,
            Body::Complain { .. } => Phase::Complain,
            Body::Answer { .. } => Phase::Answer,
            Body::ShareCommit { .. } => Phase::ShareCommit,
            Body::Fingerprint { .. } => Phase::Fingerprint,
            Body::FpComplain { .. } => Phase::FpComplain,
            Body::Reveal { .. } => Phase::Reveal,
            Body::Hint { pass, .. } => Phase::later(*pass as usize)[0],
            Body::HintComplain { pass, .. } => Phase::later(*pass as usize)[1],
            Body::HintReveal { pass, .. } => Phase::later(*pass as usize)[2],
        }
    }

    /// Injective encoding of whatever the sender put in the message, valid or
    /// not: every vector carries its length and values are written in full.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let len = |n: usize, out: &mut Vec<u8>| out.extend((n as u32).to_le_bytes());
        let openings = |os: &[Opening], out: &mut Vec<u8>| {
            len(os.len(), out);
            for o in os {
                len(o.salts.len(), out);
                len(o.paths.len(), out);
                o.encode(out);
            }
        };
        let opening = |open: &TieOpening, out: &mut Vec<u8>| {
            out.extend(open.salt);
            len(open.leaves.len(), out);
            out.extend(open.leaves.as_flattened());
        };
        out.push(self.phase() as u8);
        match self {
            Body::Commit { root } => out.extend(root),
            Body::ShareCommit { root, tie } => {
                out.extend(root);
                out.push(tie.is_some() as u8);
                out.extend(tie.unwrap_or_default());
            }
            Body::Deal(d) => {
                len(d.slot_roots.len(), out);
                d.slot_roots.iter().for_each(|r| out.extend(r));
                len(d.g.len(), out);
                pack_bits(d.g.iter().flat_map(|f| f.iter().copied()), 32, out);
            }
            Body::Complain { missing, bad } => {
                len(missing.len(), out);
                missing.iter().for_each(|s| out.extend(s.to_le_bytes()));
                openings(bad, out);
            }
            Body::Answer { openings: os } | Body::Reveal { openings: os } => openings(os, out),
            Body::FpComplain { bad } => openings(bad, out),
            Body::HintComplain { bad: os, .. } | Body::HintReveal { openings: os, .. } => {
                openings(os, out)
            }
            Body::Hint { v, w, open, .. } => {
                opening(open, out);
                len(w.len(), out);
                pack_bits(w.iter().flat_map(|f| f.iter().copied()), 32, out);
                len(v.len(), out);
                for v in v {
                    len(v.len(), out);
                    v.iter().for_each(|x| out.extend(x.to_le_bytes()));
                }
            }
            Body::Fingerprint {
                t,
                wt,
                h,
                v,
                w,
                open,
            } => {
                opening(open, out);
                len(t.len(), out);
                for t in t {
                    pack_bits(flat(t), 32, out);
                }
                len(h.len(), out);
                for p in h.iter().chain([wt, w]) {
                    len(p.len(), out);
                    pack_bits(p.iter().flat_map(|f| f.iter().copied()), 32, out);
                }
                len(v.len(), out);
                for v in v {
                    len(v.len(), out);
                    v.iter().for_each(|x| out.extend(x.to_le_bytes()));
                }
            }
        }
    }

    /// Size of the compact wire form of a well-formed message (field elements
    /// at 20 bits, projection entries at 12 bits).
    pub fn wire_len(&self) -> usize {
        let fp_len = |n: usize| packed_len(n * FP, Q_BITS);
        let os = |os: &[Opening]| 4 + os.iter().map(Opening::wire_len).sum::<usize>();
        let opening = |open: &TieOpening| 32 + 1 + 32 * open.leaves.len();
        1 + match self {
            Body::Commit { .. } => 32,
            Body::ShareCommit { tie, .. } => 32 + 1 + 32 * tie.is_some() as usize,
            Body::Deal(d) => 32 * d.slot_roots.len() + fp_len(d.g.len()),
            Body::Complain { missing, bad } => 4 + 2 * missing.len() + os(bad),
            Body::Answer { openings } | Body::Reveal { openings } => os(openings),
            Body::FpComplain { bad } => os(bad),
            Body::HintComplain { bad: o, .. } | Body::HintReveal { openings: o, .. } => os(o),
            Body::Hint { v, w, open, .. } => {
                opening(open)
                    + v.iter().map(|v| packed_len(v.len(), 12)).sum::<usize>()
                    + fp_len(w.len())
            }
            Body::Fingerprint {
                t,
                wt,
                h,
                v,
                w,
                open,
            } => {
                opening(open)
                    + t.iter()
                        .map(|tv| packed_len(tv.len() * N, Q_BITS))
                        .sum::<usize>()
                    + fp_len(wt.len())
                    + h.iter().map(|p| fp_len(p.len())).sum::<usize>()
                    + v.iter().map(|v| packed_len(v.len(), 12)).sum::<usize>()
                    + fp_len(w.len())
            }
        }
    }
}

impl Post {
    pub fn digest(setup: &Setup, from: Seat, body: &Body) -> Hash {
        let mut enc = vec![];
        body.encode(&mut enc);
        keccak(&[b"pqtr/tske/v1/post", &setup.id, &from.to_le_bytes(), &enc])
    }

    /// The place of a post in its seat's transcript: one per pool and phase,
    /// to everybody.
    pub fn address(setup: &Setup, phase: Phase) -> Address {
        Address {
            session: setup.id,
            kind: phase as u32,
            to: PUBLIC,
            index: 0,
        }
    }

    /// The bytes registered and read.
    pub fn bytes(&self) -> Vec<u8> {
        let mut enc = vec![];
        self.body.encode(&mut enc);
        enc
    }

    /// Seat and body on the wire. The opening that authenticates it is
    /// counted apart ([Board::wire_bytes]).
    pub fn wire_len(&self) -> usize {
        2 + self.body.wire_len()
    }
}

/// One seat's posts of one round, on any number of boards, registered in
/// one transcript. The closed round's root goes into the seat's statement of
/// the round (in a deployment its RATIFY); each post comes with what opens
/// it. None if two posts share a board and phase. Posts are broadcasts and
/// so unsalted: `seed` salts nothing here and need not be secret.
pub fn seal(
    from: Seat,
    round: u64,
    seed: Hash,
    posts: &[(&Setup, &Post)],
) -> Option<(Closed, Vec<auth::Opening>)> {
    let mut transcript = Transcript::new(from as u32, round, seed);
    let mut handles = vec![];
    for (setup, post) in posts {
        let address = Post::address(setup, post.body.phase());
        handles.push(transcript.register(address, &post.bytes())?);
    }
    let closed = transcript.close([0; 32]);
    let openings = handles
        .into_iter()
        .map(|h| closed.opening(h))
        .collect::<Option<Vec<_>>>()?;
    Some((closed, openings))
}

/// Broadcast with agreement: every validator reads the same posts. One post
/// per seat per phase. A post is admitted when it opens under the statement
/// its seat signed for the phase's round, the first one on record
/// ([Board::admit]); posts longer than any honest one ([Body::bounded]) are
/// not admitted.
#[derive(Clone)]
pub struct Board {
    posts: [BTreeMap<Seat, Post>; PHASES],
    digests: [BTreeMap<Seat, Hash>; PHASES],
    openings: [BTreeMap<Seat, auth::Opening>; PHASES],
    roots: Roots,
    /// The statement round in which each phase's posts are sent.
    rounds: [u64; PHASES],
    /// Published after phase 1 closes.
    pub beacon1: Hash,
    /// Published after phase 4 closes: it goes into the seed of the
    /// projection matrices and the sign candidates.
    pub beacon_signs: Hash,
    /// Published after phase 5 closes.
    pub beacon2: Hash,
}

impl Board {
    /// An empty board for the roster of `setup`. Until [Board::open] says
    /// otherwise, phase k is sent in round k.
    pub fn new(setup: &Setup) -> Self {
        Self {
            posts: Default::default(),
            digests: Default::default(),
            openings: Default::default(),
            roots: Roots::new(setup.roster.clone()),
            rounds: std::array::from_fn(|k| k as u64),
            beacon1: [0; 32],
            beacon_signs: [0; 32],
            beacon2: [0; 32],
        }
    }

    /// The phase's posts are sent in this statement round.
    pub fn open(&mut self, phase: Phase, round: u64) {
        self.rounds[phase as usize] = round;
    }

    pub fn round(&self, phase: Phase) -> u64 {
        self.rounds[phase as usize]
    }

    /// A statement on record: the chain's, read off its blocks. Verified
    /// here once; the first for a seat and round stands.
    pub fn admit(&mut self, signed: Signed) -> Admission {
        self.roots.admit(signed)
    }

    /// The statement on record for a seat in the round of a phase.
    pub fn statement(&self, phase: Phase, seat: Seat) -> Option<&Signed> {
        self.roots.signed(seat as u32, self.round(phase))
    }

    pub fn post(&mut self, setup: &Setup, post: Post, opening: &auth::Opening) -> bool {
        let phase = post.body.phase();
        let at = phase as usize;
        if post.from as usize >= setup.n
            || self.posts[at].contains_key(&post.from)
            || !post.body.bounded(setup)
            || !self.roots.readable(
                post.from as u32,
                self.round(phase),
                &Post::address(setup, phase),
                &post.bytes(),
                opening,
            )
        {
            return false;
        }
        let digest = Post::digest(setup, post.from, &post.body);
        self.digests[at].insert(post.from, digest);
        self.openings[at].insert(post.from, opening.clone());
        self.posts[at].insert(post.from, post);
        true
    }

    /// Post under a statement the seat signs for this post alone, in place
    /// of its vote of the round: for a board read without a chain (one
    /// seat's measurement, tests of the verdict).
    pub fn post_alone(&mut self, setup: &Setup, post: Post, key: &SigningKey) -> bool {
        let round = self.round(post.body.phase());
        let seed = keccak(&[
            b"pqtr/tske/v1/post-alone",
            &setup.id,
            &post.from.to_le_bytes(),
        ]);
        let Some((closed, openings)) = seal(post.from, round, seed, &[(setup, &post)]) else {
            return false;
        };
        self.admit(closed.sign(key));
        self.post(setup, post, &openings[0])
    }

    /// The board as it will read once these posts are on record, for a
    /// rushing adversary that sees the honest posts of a phase before it
    /// sends its own. Nothing here is authenticated.
    #[cfg(test)]
    pub(crate) fn preview(&self, setup: &Setup, posts: &[Post]) -> Self {
        let mut board = self.clone();
        for p in posts {
            let at = p.body.phase() as usize;
            board.digests[at].insert(p.from, Post::digest(setup, p.from, &p.body));
            board.posts[at].insert(p.from, p.clone());
        }
        board
    }

    pub fn get(&self, phase: Phase, seat: Seat) -> Option<&Body> {
        self.posts[phase as usize].get(&seat).map(|p| &p.body)
    }

    pub fn phase(&self, phase: Phase) -> impl Iterator<Item = &Post> {
        self.posts[phase as usize].values()
    }

    /// Hash of every post of the phases up to and including `through`.
    pub fn digest(&self, through: Phase) -> Hash {
        let mut acc = vec![];
        for (p, phase) in self.digests[..=through as usize].iter().enumerate() {
            for (seat, d) in phase {
                acc.push(p as u8);
                acc.extend(seat.to_le_bytes());
                acc.extend(d);
            }
        }
        keccak(&[b"pqtr/tske/v1/board", &acc])
    }

    /// Bytes of the admitted posts of a phase: seats and bodies, and the
    /// openings that authenticate them. The statements are counted apart.
    pub fn wire_bytes(&self, phase: Phase) -> (u64, u64) {
        let at = phase as usize;
        let posts = self.posts[at].values().map(|p| p.wire_len() as u64);
        let openings = self.openings[at].values().map(|o| o.wire_len() as u64);
        (posts.sum(), openings.sum())
    }
}

/// The rank-4 matrix for `slot`.
pub fn slot_matrix(slot: &Slot) -> Matrix {
    slot_matrix_rank(slot, K)
}

/// The `k x k` matrix for `slot`.
pub fn slot_matrix_rank(slot: &Slot, k: usize) -> Matrix {
    expand_a_rank(&slot_rho(slot), k)
}

pub fn slot_rho(slot: &Slot) -> [u8; 32] {
    keccak(&[b"pqtr/tske/v1/rho", &slot.encode()])
}

pub fn deal_leaf(
    setup: &Setup,
    dealer: Seat,
    slot: usize,
    to: Seat,
    shares: &[u32],
    salt: &[u8; 32],
) -> Hash {
    let mut packed = Zeroizing::new(Vec::with_capacity(packed_len(shares.len(), Q_BITS)));
    pack_fq(shares, &mut packed);
    keccak(&[
        b"pqtr/tske/v1/deal-leaf",
        &setup.id,
        &dealer.to_le_bytes(),
        &(slot as u32).to_le_bytes(),
        &to.to_le_bytes(),
        &packed,
        salt,
    ])
}

pub fn commit_root(setup: &Setup, dealer: Seat, slot_roots: &[Hash]) -> Hash {
    keccak(&[
        b"pqtr/tske/v1/deal-root",
        &setup.id,
        &dealer.to_le_bytes(),
        slot_roots.as_flattened(),
    ])
}

/// The share of t that one slot's shares make: A s + e in the transform
/// domain. Shares of s and e are shares of A s + e on the same polynomial
/// degree, because the map is linear.
pub fn t_share(a_hat: &Matrix, shares: &[u32]) -> Vec<u32> {
    let kn = a_hat.len() * N;
    let part = |off: usize| -> PolyVec {
        let mut v = crate::ring::vec_from_flat(&shares[off..off + kn]);
        v.iter_mut().for_each(crate::ring::ntt);
        v
    };
    let t = vec_add(&crate::ring::mat_vec(a_hat, &part(OFF_S)), &part(kn));
    flat(&t).collect()
}

/// The salt of one leaf of a validator's share commitment, from a key only
/// that validator holds.
pub fn share_salt(key: &[u8; 32], slot: usize, cand: usize) -> [u8; 32] {
    keccak(&[
        b"pqtr/tske/v1/share-salt",
        key,
        &(slot as u32).to_le_bytes(),
        &(cand as u32).to_le_bytes(),
    ])
}

/// A validator's commitment to its share of `slot` under sign candidate
/// `cand`. The mask share mu is a public function of s once the fingerprint
/// of the summed sharing is on the board, so the salt is what hides s.
pub fn share_leaf(
    setup: &Setup,
    slot: usize,
    cand: usize,
    seat: Seat,
    s: &[u32],
    mu: &Fp,
    salt: &[u8; 32],
) -> Hash {
    let mut packed = Zeroizing::new(Vec::with_capacity(packed_len(s.len() + FP, Q_BITS)));
    pack_fq(s, &mut packed);
    pack_fq(mu, &mut packed);
    keccak(&[
        b"pqtr/tske/v1/share-leaf",
        &setup.id,
        &(slot as u32).to_le_bytes(),
        &(cand as u32).to_le_bytes(),
        &seat.to_le_bytes(),
        &packed,
        salt,
    ])
}

/// Index of the leaf of (slot, candidate) in a validator's share tree.
pub fn share_leaf_index(slot: usize, cand: usize) -> u32 {
    (slot * CANDIDATES + cand) as u32
}

/// The shortness projection R in {0, +1, -1}^(256 x 2kn) of one slot: an
/// entry is zero with probability 1/2. One matrix for every dealer, derived
/// from the seed that exists once phase 4 has closed.
pub struct Projection {
    dim: usize,
    /// ROWS rows of `dim = 2 * setup.kn()` entries.
    rows: Vec<i8>,
}

impl Projection {
    /// The matrix of `slot` in pass `pass`. Every pass has its own, all
    /// from the one seed.
    pub fn derive(setup: &Setup, seed: &Hash, slot: usize, pass: usize) -> Self {
        let dim = 2 * setup.kn();
        let words_per_row = dim / 64;
        let mut x = Xof::new(&[
            b"pqtr/tske/v1/projection",
            &setup.id,
            seed,
            &(slot as u32).to_le_bytes(),
            &(pass as u32).to_le_bytes(),
        ]);
        let words = |x: &mut Xof| {
            (0..ROWS * words_per_row)
                .map(|_| u64::from_le_bytes(x.bytes()))
                .collect()
        };
        // Entry (r, c): bit c of row r of the first ROWS * words_per_row words says
        // whether it is nonzero, the same bit of the next ROWS * words_per_row its
        // sign.
        let nonzero: Vec<u64> = words(&mut x);
        let sign: Vec<u64> = words(&mut x);
        let mut rows = vec![0i8; ROWS * dim];
        for (w, (nz, sg)) in nonzero.iter().zip(&sign).enumerate() {
            for (bit, entry) in rows[64 * w..64 * w + 64].iter_mut().enumerate() {
                *entry = (nz >> bit & 1) as i8 * (1 - 2 * (sg >> bit & 1) as i8);
            }
        }
        Self { dim, rows }
    }

    /// Row `r`: `2 * setup.kn()` entries in {0, 1, -1}.
    pub fn row(&self, r: usize) -> &[i8] {
        &self.rows[r * self.dim..(r + 1) * self.dim]
    }

    /// R x mod q for x of `2 * setup.kn()` reduced entries, which may be a secret's: the
    /// work does not depend on them.
    pub fn apply(&self, x: &[u32]) -> [u32; ROWS] {
        assert_eq!(x.len(), self.dim);
        let wide = Zeroizing::new(x.iter().map(|&v| v as u64).collect::<Vec<u64>>());
        let limbs = Limbs::with_bits(&wide, Q_BITS);
        std::array::from_fn(|r| row_dot(ZQ62, self.row(r), &limbs) as u32)
    }

    /// Adds c^T R, for each of the FP functionals, onto `weights` (FP rows of
    /// `2 * setup.kn()` entries are addressed through `at`). `c` is FP rows of ROWS
    /// entries.
    pub fn add_transpose(
        &self,
        c: &[u32],
        weights: &mut [u32],
        at: impl Fn(usize, usize) -> usize,
    ) {
        // Column `col` of R against the FP functionals at once: row r of R
        // is the column that is fed with the FP values c[.][r].
        let mut acc = Accumulator::new(ZQ62, self.dim, FP);
        for r in 0..ROWS {
            let values: [u64; FP] = std::array::from_fn(|a| c[a * ROWS + r] as u64);
            acc.feed(self.row(r).iter().copied(), &values);
        }
        for col in 0..self.dim {
            for (a, &sum) in acc.row(col).iter().enumerate() {
                let w = &mut weights[at(a, col)];
                *w = add(*w, sum as u32);
            }
        }
    }
}

/// One sign per seat, for one candidate of one slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signs(Vec<u64>);

impl Signs {
    pub fn derive(setup: &Setup, seed: &Hash, slot: usize, cand: usize) -> Self {
        let mut x = Xof::new(&[
            b"pqtr/tske/v1/signs",
            &setup.id,
            seed,
            &(slot as u32).to_le_bytes(),
            &(cand as u32).to_le_bytes(),
        ]);
        Self(
            (0..setup.n.div_ceil(64))
                .map(|_| u64::from_le_bytes(x.bytes()))
                .collect(),
        )
    }

    /// The contribution of `seat` enters the key with a minus.
    pub fn negative(&self, seat: Seat) -> bool {
        self.0[seat as usize / 64] >> (seat % 64) & 1 == 1
    }
}

/// Squared norm of the signed sum of the projections, reduced mod q. It is
/// the projection of the signed sum of the contributions: R is the same
/// matrix for every dealer.
pub fn signed_norm2(signs: &Signs, projections: &[(Seat, &[i32])]) -> u64 {
    let mut sum = [0i64; ROWS];
    for (seat, v) in projections {
        let negative = signs.negative(*seat);
        for (acc, x) in sum.iter_mut().zip(*v) {
            *acc += if negative { -(*x as i64) } else { *x as i64 };
        }
    }
    sum.iter()
        .map(|&a| {
            let c = center(from_i64(a)) as i64;
            (c * c) as u64
        })
        .sum()
}

/// The first sign candidate of `slot` under which the signed sum of the
/// projections is within AGG2.
pub fn choose_signs(
    setup: &Setup,
    seed: &Hash,
    slot: usize,
    projections: &[(Seat, &[i32])],
) -> Option<(usize, Signs)> {
    (0..CANDIDATES).find_map(|cand| {
        let signs = Signs::derive(setup, seed, slot, cand);
        (signed_norm2(&signs, projections) <= AGG2).then_some((cand, signs))
    })
}

/// What the board implies about one dealer whose phase-2 post passed the
/// public checks: the weights of its degree-test functional.
pub struct DealerPublic {
    pub deal: Deal,
    /// FP rows of `coords` weights: the degree-test functional.
    pub wg: Vec<u32>,
}

/// The degree-test challenge of one dealer. It depends on every dealer's
/// commitment and the beacon (through `seed1`) and on the dealer's own
/// roots: no share can be chosen after it.
pub fn deal_challenge(setup: &Setup, seed1: &Hash, dealer: Seat, deal: &Deal) -> Hash {
    let mut enc = vec![];
    deal.slot_roots.iter().for_each(|r| enc.extend(r));
    keccak(&[
        b"pqtr/tske/v1/deal-challenge",
        &setup.id,
        seed1,
        &dealer.to_le_bytes(),
        &enc,
    ])
}

/// Weights of the degree-test functional: random on every coordinate, and
/// the identity on the mask z.
pub fn deal_weights(setup: &Setup, challenge: &Hash) -> Vec<u32> {
    let slots = setup.slots.len();
    let coords = setup.coords();
    let mut wg = Xof::new(&[b"pqtr/tske/v1/cx", challenge]).fq_vec(FP * coords);
    let off_z = setup.off_z();
    for a in 0..FP {
        for b in 0..slots {
            for a2 in 0..FP {
                wg[a * coords + b * setup.slot_coords() + off_z + a2] = (a == a2) as u32;
            }
        }
    }
    wg
}

/// The coefficients of the functional that ties every dealer's t to its
/// shares: FP rows of slots * kn weights on t. One for all dealers, from
/// the seed of phase 5: each dealer's t was fixed by its commitment before.
pub fn t_coeffs(setup: &Setup, seed2: &Hash) -> Vec<u32> {
    Xof::new(&[b"pqtr/tske/v1/ct", seed2]).fq_vec(FP * setup.slots.len() * setup.kn())
}

/// The functional `ct` on the shared coordinates: <ct, A s + e> as weights
/// on (s, e), FP rows of `coords`.
pub fn t_weights(setup: &Setup, ct: &[u32]) -> Vec<u32> {
    let (k, kn, off_e) = (setup.k(), setup.kn(), setup.off_e());
    let slots = setup.slots.len();
    let coords = setup.coords();
    let mut ww = vec![0u32; FP * coords];
    for b in 0..slots {
        let a_hat = &setup.matrices[b];
        let base = b * setup.slot_coords();
        for a in 0..FP {
            let c = &ct[(a * slots + b) * kn..(a * slots + b + 1) * kn];
            let crow = |row: usize| -> Poly { std::array::from_fn(|i| c[row * N + i]) };
            for col in 0..k {
                let mut u = [0u32; N];
                for row in 0..k {
                    ZQ.mul_add_lanes(&mut u, &crow(row), &a_hat[row][col]);
                }
                ntt_transpose(&mut u);
                ww[a * coords + base + OFF_S + col * N..][..N].copy_from_slice(&u);
                let mut e = crow(col);
                ntt_transpose(&mut e);
                ww[a * coords + base + off_e + col * N..][..N].copy_from_slice(&e);
            }
        }
    }
    ww
}

/// The value the functional `ct` takes on t.
pub fn t_functional(ct: &[u32], t: &[PolyVec]) -> Fp {
    let flat_t: Vec<u32> = t.iter().flat_map(|tv| flat(tv)).collect();
    fp_dot(ct, &flat_t)
}

/// The coefficients of the functional on the projection entries of every
/// slot in `pass` (FP rows of slots * ROWS weights). One for all dealers,
/// from the seed of phase 5: every pass's projection was fixed by the
/// dealer's commitment before.
pub fn proj_coeffs(setup: &Setup, seed2: &Hash, pass: usize) -> Vec<u32> {
    Xof::new(&[b"pqtr/tske/v1/cv", seed2, &(pass as u32).to_le_bytes()])
        .fq_vec(FP * setup.slots.len() * ROWS)
}

/// The value the functional `cv` takes on v.
pub fn proj_value(cv: &[u32], v: &[Vec<i32>]) -> Fp {
    let flat: Vec<u32> = v.iter().flatten().map(|&x| from_i64(x as i64)).collect();
    fp_dot(cv, &flat)
}

/// The functional <cv, R (s, e) + y> on the shared coordinates, for the
/// matrices and the mask of `pass`: cv on the mask, cv^T R on (s, e). A
/// receiver's check of a dealer's projection is one inner product with
/// these weights; the matrix is applied here, once.
pub fn projection_weights(
    setup: &Setup,
    projs: &[Projection],
    cv: &[u32],
    pass: usize,
) -> Vec<u32> {
    let (slots, coords) = (setup.slots.len(), setup.coords());
    let mut weights = vec![0u32; FP * coords];
    for (b, proj) in projs.iter().enumerate().take(slots) {
        let base = b * setup.slot_coords();
        let cvb: Vec<u32> = (0..FP)
            .flat_map(|a| cv[a * slots * ROWS + b * ROWS..][..ROWS].iter().copied())
            .collect();
        for a in 0..FP {
            weights[a * coords + base + setup.off_y(pass)..][..ROWS]
                .copy_from_slice(&cvb[a * ROWS..(a + 1) * ROWS]);
        }
        proj.add_transpose(&cvb, &mut weights, |a, col| a * coords + base + col);
    }
    weights
}

/// Per slot, R (s, e) + y of one receiver's shares, with the matrices and
/// the mask of `pass`: its share of the dealer's projection in that pass.
/// Used where a projection is rebuilt from openings.
pub fn opening_projection(
    setup: &Setup,
    projs: &[Projection],
    o: &Opening,
    pass: usize,
) -> Vec<u32> {
    let mut out = Vec::with_capacity(projs.len() * ROWS);
    let dim = 2 * setup.kn();
    for (b, proj) in projs.iter().enumerate() {
        let base = b * setup.slot_coords();
        let rx = proj.apply(&o.shares[base..base + dim]);
        let y = base + setup.off_y(pass);
        out.extend((0..ROWS).map(|r| add(rx[r], o.shares[y + r])));
    }
    out
}

impl Deal {
    fn well_formed(&self, setup: &Setup) -> bool {
        let slots = setup.slots.len();
        self.slot_roots.len() == slots
            && self.g.len() == setup.d + 1
            && self.g.iter().all(|f| all_reduced(f))
    }
}

pub fn opening_shape_ok(setup: &Setup, o: &Opening) -> bool {
    let slots = setup.slots.len();
    setup.is_dealer(o.dealer)
        && (o.to as usize) < setup.n
        && o.shares.len() == setup.coords()
        && all_reduced(&o.shares)
        && o.salts.len() == slots
        && o.paths.len() == slots
}

/// The opening is what the dealer committed to for this receiver.
pub fn opening_committed(setup: &Setup, deal: &Deal, o: &Opening) -> bool {
    (0..setup.slots.len()).all(|b| {
        let leaf = deal_leaf(
            setup,
            o.dealer,
            b,
            o.to,
            &o.shares[b * setup.slot_coords()..(b + 1) * setup.slot_coords()],
            &o.salts[b],
        );
        o.paths[b].index == o.to as u32
            && o.paths[b].verify(&deal.slot_roots[b], setup.n as u32, leaf)
    })
}

pub fn point(setup: &Setup, seat: Seat) -> u32 {
    setup.domain.points[seat as usize]
}

impl DealerPublic {
    /// The receiver's shares lie on the dealer's degree-2f sharing.
    pub fn degree_ok(&self, setup: &Setup, o: &Opening) -> bool {
        fp_dot(&self.wg, &o.shares) == fp_poly_eval(&self.deal.g, point(setup, o.to))
    }
}

/// One t, one release-fingerprint polynomial of degree at most 2f and one
/// projection of ROWS entries of 12 bits per slot, and the two tie
/// polynomials, all with reduced coefficients.
pub fn fingerprint_well_formed(
    setup: &Setup,
    t: &[PolyVec],
    wt: &[Fp],
    h: &[Vec<Fp>],
    v: &[Vec<i32>],
    w: &[Fp],
) -> bool {
    let slots = setup.slots.len();
    let poly = |p: &[Fp]| p.len() == setup.d + 1 && p.iter().all(|f| all_reduced(f));
    t.len() == slots
        && t.iter()
            .all(|t| t.len() == setup.k() && t.iter().all(|p| all_reduced(p)))
        && poly(wt)
        && h.len() == slots
        && h.iter().all(|p| poly(p))
        && v.len() == slots
        && v.iter()
            .all(|v| v.len() == ROWS && v.iter().all(|x| (-2048..2048).contains(x)))
        && poly(w)
}

/// A qualified dealer's phase-6 post that passed the public checks.
pub struct FpPublic {
    pub t: Vec<PolyVec>,
    pub wt: Vec<Fp>,
    pub h: Vec<Vec<Fp>>,
    pub v: Vec<Vec<i32>>,
    pub w: Vec<Fp>,
}

impl FpPublic {
    /// The receiver's shares lie on the release fingerprint of every slot,
    /// on the tie of t and on the projection fingerprint.
    pub fn agrees(&self, setup: &Setup, public: &Public, o: &Opening) -> bool {
        let x = point(setup, o.to);
        (0..setup.slots.len()).all(|b| {
            fp_poly_eval(&self.h[b], x) == opening_fingerprint(setup, &public.rho2[b], o, b)
        }) && fp_poly_eval(&self.wt, x) == fp_dot(&public.ww, &o.shares)
            && fp_poly_eval(&self.w, x) == fp_dot(&public.pw, &o.shares)
    }
}

/// <rho, s> + mu for one slot of an opening.
pub fn opening_fingerprint(setup: &Setup, rho: &[u32], o: &Opening, slot: usize) -> Fp {
    let (kn, off_mu) = (setup.kn(), setup.off_mu());
    let base = slot * setup.slot_coords();
    let mu: Fp = std::array::from_fn(|a| o.shares[base + off_mu + a]);
    fp_add(
        &fp_dot(rho, &o.shares[base + OFF_S..base + OFF_S + kn]),
        &mu,
    )
}

/// Misbehaviour that the board proves: the posts involved, each with its
/// opening and its seat's statement of the round, are the evidence, and
/// anyone recomputes the verdict from them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Phase-2 post does not match the commitment or is malformed.
    BadDeal(&'static str),
    /// Committed shares for `to` contradict the dealer's own fingerprints.
    BadShare {
        to: Seat,
    },
    /// Complaint whose opening is not committed or is in fact correct.
    FalseComplaint {
        dealer: Seat,
    },
    /// Answer to a missing-share complaint that is not a correct opening.
    BadAnswer {
        to: Seat,
    },
    /// Release fingerprint, tie of t or projection fingerprint contradicted
    /// by a committed, on-polynomial share.
    BadFingerprint {
        to: Seat,
    },
    FalseFpComplaint {
        dealer: Seat,
    },
    MalformedFingerprint,
    /// The post does not open the dealer's phase-5 commitment: its t or its
    /// projection is not the one the dealer fixed before the challenges.
    TieCommitment,
    /// The constant of the tie of t is not the one the posted t requires.
    KeyConstant,
    /// The projection fingerprint's constant is not the one the posted
    /// projection requires.
    ProjectionConstant,
    /// The dealer's projection of this slot, as posted and confirmed by the
    /// receivers or as rebuilt from their openings, is over BV2.
    Oversized {
        slot: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stall {
    /// Fewer than 2f+1 correct openings were revealed for a dealer under
    /// reconstruction. Cannot happen with at most f corrupt validators.
    Rebuild(Seat),
    NoDealer,
    /// Every pass the pool has named a dealer whose projection is over
    /// BV2. The faults name them all; the pool has no keys and is generated
    /// again without them (`faults::FaultRecord`).
    Oversized,
    /// No sign candidate of this slot was accepted. With every projection
    /// within BV2 each candidate fails with probability at most
    /// 1/ACCEPT_MARGIN, independently.
    NoCandidate(usize),
}

/// What the verdict on a pass says to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The pool has its keys.
    Done,
    /// The pass named dealers and a mask is left: another pass without them.
    Rerun,
}

/// A dealer's hint of a later pass that passed the public checks.
pub struct HintPublic {
    pub v: Vec<Vec<i32>>,
    pub w: Vec<Fp>,
}

/// Everything a validator derives from the board. A pure function of
/// (setup, board): the harness computes it once and shares it.
#[derive(Default)]
pub struct Public {
    pub seed1: Hash,
    /// Dealers whose phase-1 and phase-2 posts pass the public checks.
    pub dealers: BTreeMap<Seat, DealerPublic>,
    pub faults: BTreeMap<Seat, Vec<Fault>>,
    /// Dealers excluded for a post that never appeared. The board shows the
    /// absence; it is not transferable evidence.
    pub absent: BTreeSet<Seat>,
    /// Shares opened on the board in answer to a complaint: (dealer, receiver).
    pub overrides: BTreeMap<(Seat, Seat), Opening>,
    pub qualified: Vec<Seat>,
    /// The pass in progress, from 0, and the dealers still in the key:
    /// the qualified ones less those named in earlier passes.
    pub pass: usize,
    pub active: Vec<Seat>,
    /// Dealers named for an oversized projection, in the order named. Their
    /// contributions are opened and leave the key.
    pub named: Vec<Seat>,
    /// Per named dealer whose openings are on the board, its s per slot.
    pub opened: BTreeMap<Seat, Vec<Vec<u32>>>,
    /// The hints of the pass in progress, when it is not the first.
    pub hints: BTreeMap<Seat, HintPublic>,
    /// Per qualified dealer, its release fingerprints.
    pub hs: BTreeMap<Seat, Vec<Vec<Fp>>>,
    /// Per slot, the sum of the named dealers' s under the signs in force:
    /// what a combiner subtracts from the interpolated value.
    pub correction: Vec<Vec<u32>>,
    /// Seed of the projection matrices and the sign candidates: every post
    /// of phases 1 to 4 and the beacon published after them.
    pub seed_signs: Hash,
    /// Per slot, the projection matrix.
    pub projs: Vec<Projection>,
    pub seed2: Hash,
    /// Per slot, FP rows of KN weights.
    pub rho2: Vec<Vec<u32>>,
    /// The functionals of the two ties, the same for every dealer: `ct` on
    /// t and `ww`, the same functional as weights on the shares; `cv` on
    /// the projection of the pass in progress and `pw`, that functional of
    /// R (s, e) + y as weights on the shares.
    pub ct: Vec<u32>,
    pub ww: Vec<u32>,
    pub cv: Vec<u32>,
    pub pw: Vec<u32>,
    /// Per qualified dealer, its phase-5 commitment to its t and projections.
    pub ties: BTreeMap<Seat, Hash>,
    pub share_roots: BTreeMap<Seat, Hash>,
    /// Qualified dealers whose phase-6 post passed the public checks and was
    /// not refuted.
    pub fps: BTreeMap<Seat, FpPublic>,
    /// Qualified dealers whose release fingerprint and projection are rebuilt
    /// from openings.
    pub rebuild: BTreeSet<Seat>,
    /// Per qualified dealer and slot, the projection of its contribution.
    pub v: BTreeMap<Seat, Vec<Vec<i32>>>,
    /// Per slot, the sign candidate in force and its signs.
    pub cand: Vec<u32>,
    pub signs: Vec<Signs>,
    /// Per qualified dealer, its t: posted and unrefuted, or rebuilt.
    pub ts: BTreeMap<Seat, Vec<PolyVec>>,
    /// Per slot, the signed sum of the qualified dealers' t.
    pub t: Vec<PolyVec>,
    /// Per slot, the fingerprint polynomial of the signed sum of the sharings.
    pub psi: Vec<Vec<Fp>>,
}

impl Public {
    fn fault(&mut self, seat: Seat, f: Fault) {
        self.faults.entry(seat).or_default().push(f);
    }

    pub fn after_commit(setup: &Setup, board: &Board) -> Self {
        let seed1 = keccak(&[
            b"pqtr/tske/v1/seed1",
            &setup.id,
            &board.digest(Phase::Commit),
            &board.beacon1,
        ]);
        Self {
            seed1,
            ..Self::default()
        }
    }

    pub fn after_deal(&mut self, setup: &Setup, board: &Board) {
        for &i in &setup.dealers {
            let Some(Body::Commit { root }) = board.get(Phase::Commit, i) else {
                self.absent.insert(i);
                continue;
            };
            let Some(Body::Deal(deal)) = board.get(Phase::Deal, i) else {
                self.absent.insert(i);
                continue;
            };
            if !deal.well_formed(setup) {
                self.fault(i, Fault::BadDeal("malformed"));
                continue;
            }
            if commit_root(setup, i, &deal.slot_roots) != *root {
                self.fault(i, Fault::BadDeal("slot roots differ from the commitment"));
                continue;
            }
            let challenge = deal_challenge(setup, &self.seed1, i, deal);
            let wg = deal_weights(setup, &challenge);
            self.dealers.insert(
                i,
                DealerPublic {
                    deal: deal.clone(),
                    wg,
                },
            );
        }
    }

    /// The opening is committed by `dealer` and consistent with its
    /// fingerprints.
    fn opening_correct(&self, setup: &Setup, dealer: Seat, to: Seat, o: &Opening) -> bool {
        let Some(dp) = self.dealers.get(&dealer) else {
            return false;
        };
        opening_shape_ok(setup, o)
            && o.dealer == dealer
            && o.to == to
            && opening_committed(setup, &dp.deal, o)
            && dp.degree_ok(setup, o)
    }

    pub fn after_answer(&mut self, setup: &Setup, board: &Board) {
        let mut out = BTreeSet::new();
        for post in board.phase(Phase::Complain) {
            let j = post.from;
            let Body::Complain { missing, bad } = &post.body else {
                continue;
            };
            let mut seen = BTreeSet::new();
            for o in bad {
                let Some(dp) = self.dealers.get(&o.dealer) else {
                    continue;
                };
                if !seen.insert(o.dealer) {
                    continue;
                }
                let committed = opening_shape_ok(setup, o)
                    && o.to == j
                    && opening_committed(setup, &dp.deal, o);
                if committed && !dp.degree_ok(setup, o) {
                    self.fault(o.dealer, Fault::BadShare { to: j });
                    out.insert(o.dealer);
                } else {
                    self.fault(j, Fault::FalseComplaint { dealer: o.dealer });
                }
            }
            for &i in missing {
                if !self.dealers.contains_key(&i) || !seen.insert(i) {
                    continue;
                }
                let answer = match board.get(Phase::Answer, i) {
                    Some(Body::Answer { openings }) => openings.iter().find(|o| o.to == j),
                    _ => None,
                };
                match answer {
                    Some(o) if self.opening_correct(setup, i, j, o) => {
                        self.overrides.insert((i, j), o.clone());
                    }
                    Some(_) => {
                        self.fault(i, Fault::BadAnswer { to: j });
                        out.insert(i);
                    }
                    None => {
                        self.absent.insert(i);
                        out.insert(i);
                    }
                }
            }
        }
        self.qualified = self
            .dealers
            .keys()
            .copied()
            .filter(|i| !out.contains(i))
            .collect();
        self.overrides.retain(|(i, _), _| !out.contains(i));
        self.active = self.qualified.clone();
        self.seed_signs = keccak(&[
            b"pqtr/tske/v1/seed-signs",
            &setup.id,
            &self.seed1,
            &board.digest(Phase::Answer),
            &board.beacon_signs,
        ]);
        self.projs = (0..setup.slots.len())
            .map(|b| Projection::derive(setup, &self.seed_signs, b, 0))
            .collect();
    }

    pub fn after_share_commit(&mut self, setup: &Setup, board: &Board) {
        for post in board.phase(Phase::ShareCommit) {
            if let Body::ShareCommit { root, tie } = &post.body {
                self.share_roots.insert(post.from, *root);
                if let (Some(tie), true) = (tie, self.qualified.contains(&post.from)) {
                    self.ties.insert(post.from, *tie);
                }
            }
        }
        self.seed2 = keccak(&[
            b"pqtr/tske/v1/seed2",
            &setup.id,
            &self.seed_signs,
            &board.digest(Phase::ShareCommit),
            &board.beacon2,
        ]);
        self.rho2 = (0..setup.slots.len())
            .map(|b| {
                Xof::new(&[b"pqtr/tske/v1/rho2", &self.seed2, &(b as u32).to_le_bytes()])
                    .fq_vec(FP * setup.kn())
            })
            .collect();
        // Every dealer's t and projections are fixed by its commitment in a
        // post this seed covers: one draw serves them all.
        self.tie_challenges(setup);
    }

    /// The functionals of the two ties, from the seed of phase 5.
    pub(crate) fn tie_challenges(&mut self, setup: &Setup) {
        self.ct = t_coeffs(setup, &self.seed2);
        self.ww = t_weights(setup, &self.ct);
        self.pass_challenge(setup);
    }

    /// The projection functional of the pass in progress, and the weights
    /// it puts on a receiver's shares under that pass's matrices.
    fn pass_challenge(&mut self, setup: &Setup) {
        self.cv = proj_coeffs(setup, &self.seed2, self.pass);
        self.pw = projection_weights(setup, &self.projs, &self.cv, self.pass);
    }

    /// Phase 6 is closed: which qualified dealers' posts pass the public
    /// checks, and which are rebuilt from openings.
    pub fn after_fingerprint(&mut self, setup: &Setup, board: &Board) {
        for i in self.qualified.clone() {
            let Some(Body::Fingerprint {
                t,
                wt,
                h,
                v,
                w,
                open,
            }) = board.get(Phase::Fingerprint, i)
            else {
                self.rebuild.insert(i);
                continue;
            };
            if !fingerprint_well_formed(setup, t, wt, h, v, w) {
                self.fault(i, Fault::MalformedFingerprint);
                self.rebuild.insert(i);
                continue;
            }
            if !open.opens(setup, i, 0, self.ties.get(&i), t, v) {
                self.fault(i, Fault::TieCommitment);
                self.rebuild.insert(i);
                continue;
            }
            if wt[0] != t_functional(&self.ct, t) {
                self.fault(i, Fault::KeyConstant);
                self.rebuild.insert(i);
                continue;
            }
            if w[0] != proj_value(&self.cv, v) {
                self.fault(i, Fault::ProjectionConstant);
                self.rebuild.insert(i);
                continue;
            }
            self.fps.insert(
                i,
                FpPublic {
                    t: t.clone(),
                    wt: wt.clone(),
                    h: h.clone(),
                    v: v.clone(),
                    w: w.clone(),
                },
            );
        }
    }

    /// The opening is committed and on the dealer's sharing, and the dealer's
    /// release fingerprint of some slot or its projection fingerprint
    /// disagrees with it.
    fn contradicts(
        &self,
        setup: &Setup,
        fp: &FpPublic,
        dealer: Seat,
        to: Seat,
        o: &Opening,
    ) -> bool {
        let dp = &self.dealers[&dealer];
        opening_shape_ok(setup, o)
            && o.dealer == dealer
            && o.to == to
            && opening_committed(setup, &dp.deal, o)
            && dp.degree_ok(setup, o)
            && !fp.agrees(setup, self, o)
    }

    pub fn after_fp_complain(&mut self, setup: &Setup, board: &Board) {
        let mut refuted = BTreeSet::new();
        for post in board.phase(Phase::FpComplain) {
            let j = post.from;
            let Body::FpComplain { bad } = &post.body else {
                continue;
            };
            let mut seen = BTreeSet::new();
            for o in bad {
                if !self.qualified.contains(&o.dealer) || !seen.insert(o.dealer) {
                    continue;
                }
                let verdict = self
                    .fps
                    .get(&o.dealer)
                    .map(|fp| self.contradicts(setup, fp, o.dealer, j, o));
                match verdict {
                    Some(true) => {
                        self.fault(o.dealer, Fault::BadFingerprint { to: j });
                        refuted.insert(o.dealer);
                    }
                    Some(false) => self.fault(j, Fault::FalseFpComplaint { dealer: o.dealer }),
                    None => {}
                }
            }
        }
        for i in refuted {
            self.fps.remove(&i);
            self.rebuild.insert(i);
        }
    }

    /// Phase 8 is closed. Every qualified dealer's release fingerprint and
    /// projection are known: posted and unrefuted, or rebuilt. The signs of
    /// each slot are chosen from them, and with the signs the public key and
    /// the fingerprint of the summed sharing.
    pub fn after_reveal(&mut self, setup: &Setup, board: &Board) -> Result<Step, Stall> {
        if self.qualified.is_empty() {
            return Err(Stall::NoDealer);
        }
        let slots = setup.slots.len();
        let mut hs: BTreeMap<Seat, Vec<Vec<Fp>>> = BTreeMap::new();
        for i in self.qualified.clone() {
            if let Some(fp) = self.fps.get(&i) {
                hs.insert(i, fp.h.clone());
                self.v.insert(i, fp.v.clone());
                self.ts.insert(i, fp.t.clone());
                continue;
            }
            // Openings that are committed and on the sharing all lie on one
            // polynomial of degree 2f; any 2f+1 of them give the fingerprint
            // and the projection.
            let dp = &self.dealers[&i];
            let mut found: BTreeMap<Seat, &Opening> = BTreeMap::new();
            let revealed = board.phase(Phase::Reveal).filter_map(|p| match &p.body {
                Body::Reveal { openings } => Some((p.from, openings)),
                _ => None,
            });
            for (from, openings) in revealed {
                for o in openings.iter().filter(|o| o.dealer == i && o.to == from) {
                    if opening_shape_ok(setup, o)
                        && opening_committed(setup, &dp.deal, o)
                        && dp.degree_ok(setup, o)
                    {
                        found.entry(from).or_insert(o);
                    }
                }
            }
            for ((_, j), o) in self.overrides.range((i, 0)..=(i, Seat::MAX)) {
                found.entry(*j).or_insert(o);
            }
            if found.len() < setup.d + 1 {
                return Err(Stall::Rebuild(i));
            }
            let chosen: Vec<(Seat, &Opening)> = found
                .iter()
                .take(setup.d + 1)
                .map(|(j, o)| (*j, *o))
                .collect();
            let seats: Vec<Seat> = chosen.iter().map(|(j, _)| *j).collect();
            let xs: Vec<u32> = seats.iter().map(|j| point(setup, *j)).collect();
            let h = (0..slots)
                .map(|b| {
                    let ys: Vec<Fp> = chosen
                        .iter()
                        .map(|(_, o)| opening_fingerprint(setup, &self.rho2[b], o, b))
                        .collect();
                    fp_interpolate(&xs, &ys)
                })
                .collect();
            let kn = setup.kn();
            let lambda = setup.domain.lagrange_at_zero(&seats);
            let mut v0 = vec![0u32; slots * ROWS];
            let mut t0 = vec![0u32; slots * kn];
            for ((_, o), l) in chosen.iter().zip(&lambda) {
                for (acc, x) in v0
                    .iter_mut()
                    .zip(opening_projection(setup, &self.projs, o, 0))
                {
                    *acc = add(*acc, mul(*l, x));
                }
                for b in 0..slots {
                    let row = &o.shares[b * setup.slot_coords()..(b + 1) * setup.slot_coords()];
                    let share = t_share(&setup.matrices[b], row);
                    for (acc, ts) in t0[b * kn..].iter_mut().zip(share) {
                        *acc = add(*acc, mul(*l, ts));
                    }
                }
            }
            let t = t0.chunks(kn).map(crate::ring::vec_from_flat).collect();
            self.ts.insert(i, t);
            hs.insert(i, h);
            self.v.insert(i, v0.chunks(ROWS).map(centered).collect());
        }
        self.hs = hs;
        self.conclude(setup, board)
    }

    /// Openings of `dealer` on the board that its roots commit to and that
    /// lie on its sharing, by receiver: those opened in answer to a
    /// complaint and those revealed in `phase`.
    fn openings_of<'a>(
        &'a self,
        setup: &Setup,
        board: &'a Board,
        phase: Phase,
        dealer: Seat,
    ) -> BTreeMap<Seat, &'a Opening> {
        let dp = &self.dealers[&dealer];
        let mut found: BTreeMap<Seat, &Opening> = BTreeMap::new();
        for p in board.phase(phase) {
            let (Body::Reveal { openings } | Body::HintReveal { openings, .. }) = &p.body else {
                continue;
            };
            for o in openings
                .iter()
                .filter(|o| o.dealer == dealer && o.to == p.from)
            {
                if opening_shape_ok(setup, o)
                    && opening_committed(setup, &dp.deal, o)
                    && dp.degree_ok(setup, o)
                {
                    found.entry(p.from).or_insert(o);
                }
            }
        }
        for ((_, j), o) in self.overrides.range((dealer, 0)..=(dealer, Seat::MAX)) {
            found.entry(*j).or_insert(o);
        }
        found
    }

    /// The verdict on a pass, once every active dealer's projection of the
    /// pass is known. A dealer over BV2 is named. If a mask is left the
    /// named dealers leave the key and another pass follows: who leaves is
    /// fixed by the commitments of phase 1 and the matrices so far, and the
    /// next matrix is another output of the same seed, so it is independent
    /// of the set it tests. Otherwise the signs of each slot are chosen.
    fn conclude(&mut self, setup: &Setup, board: &Board) -> Result<Step, Stall> {
        let (kn, bv2) = (setup.kn(), setup.bv2());
        let slots = setup.slots.len();
        let norm2 = |v: &[i32]| v.iter().map(|&x| (x as i64 * x as i64) as u64).sum::<u64>();
        let oversized: Vec<(Seat, usize)> = self
            .active
            .iter()
            .flat_map(|i| {
                let v = &self.v[i];
                (0..slots).filter(|&b| norm2(&v[b]) > bv2).map(|b| (*i, b))
            })
            .collect();
        if !oversized.is_empty() {
            for &(i, slot) in &oversized {
                self.fault(i, Fault::Oversized { slot });
                if !self.named.contains(&i) {
                    self.named.push(i);
                }
            }
            if self.pass + 1 >= setup.masks {
                return Err(Stall::Oversized);
            }
            self.pass += 1;
            self.active.retain(|i| !self.named.contains(i));
            self.projs = (0..slots)
                .map(|b| Projection::derive(setup, &self.seed_signs, b, self.pass))
                .collect();
            self.pass_challenge(setup);
            self.v.clear();
            self.hints.clear();
            self.rebuild.clear();
            return Ok(Step::Rerun);
        }
        if self.active.is_empty() {
            return Err(Stall::NoDealer);
        }
        // The named dealers' s, from the openings the last pass revealed.
        let phase = Phase::later(self.pass.max(1))[2];
        for i in self.named.clone() {
            let found = self.openings_of(setup, board, phase, i);
            if found.len() < setup.d + 1 {
                return Err(Stall::Rebuild(i));
            }
            let seats: Vec<Seat> = found.keys().copied().take(setup.d + 1).collect();
            let lambda = setup.domain.lagrange_at_zero(&seats);
            let mut s0 = vec![vec![0u32; kn]; slots];
            for (seat, l) in seats.iter().zip(&lambda) {
                for (b, acc) in s0.iter_mut().enumerate() {
                    let row = &found[seat].shares[b * setup.slot_coords()..][..kn];
                    for (a, x) in acc.iter_mut().zip(row) {
                        *a = add(*a, mul(*l, *x));
                    }
                }
            }
            self.opened.insert(i, s0);
        }
        for b in 0..slots {
            let projections: Vec<(Seat, &[i32])> = self
                .active
                .iter()
                .map(|i| (*i, self.v[i][b].as_slice()))
                .collect();
            let Some((cand, signs)) = choose_signs(setup, &self.seed_signs, b, &projections) else {
                return Err(Stall::NoCandidate(b));
            };
            // The key is the signed sum over the active dealers. Every
            // validator's committed share, and so the fingerprint it is
            // checked against, is the signed sum over all qualified ones:
            // the difference is public.
            let mut t = zero_vec(setup.k());
            let mut psi = vec![[0u32; FP]; setup.d + 1];
            let mut correction = vec![0u32; kn];
            for &i in &self.qualified {
                let negative = signs.negative(i);
                match negative {
                    true => fp_poly_sub(&mut psi, &self.hs[&i][b]),
                    false => fp_poly_add(&mut psi, &self.hs[&i][b]),
                }
                if let Some(s) = self.opened.get(&i) {
                    for (acc, x) in correction.iter_mut().zip(&s[b]) {
                        *acc = match negative {
                            true => crate::field::sub(*acc, *x),
                            false => add(*acc, *x),
                        };
                    }
                    continue;
                }
                let ti = &self.ts[&i][b];
                t = match negative {
                    true => vec_sub(&t, ti),
                    false => vec_add(&t, ti),
                };
            }
            self.cand.push(cand as u32);
            self.signs.push(signs);
            self.t.push(t);
            self.psi.push(psi);
            self.correction.push(correction);
        }
        Ok(Step::Done)
    }

    /// A later pass, its hint phase closed: which active dealers' hints
    /// pass the public checks, and which are rebuilt.
    pub fn after_hint(&mut self, setup: &Setup, board: &Board) {
        let phase = Phase::later(self.pass)[0];
        for i in self.active.clone() {
            let Some(Body::Hint { v, w, open, .. }) = board.get(phase, i) else {
                self.rebuild.insert(i);
                continue;
            };
            let poly = w.len() == setup.d + 1 && w.iter().all(|f| all_reduced(f));
            let shape = v.len() == setup.slots.len()
                && v.iter()
                    .all(|v| v.len() == ROWS && v.iter().all(|x| (-2048..2048).contains(x)));
            if !(poly && shape) {
                self.fault(i, Fault::MalformedFingerprint);
                self.rebuild.insert(i);
                continue;
            }
            if !open.opens(setup, i, self.pass, self.ties.get(&i), &[], v) {
                self.fault(i, Fault::TieCommitment);
                self.rebuild.insert(i);
                continue;
            }
            if w[0] != proj_value(&self.cv, v) {
                self.fault(i, Fault::ProjectionConstant);
                self.rebuild.insert(i);
                continue;
            }
            let (v, w) = (v.clone(), w.clone());
            self.hints.insert(i, HintPublic { v, w });
        }
    }

    /// The receiver's shares lie on the dealer's hint of this pass.
    pub fn hint_agrees(&self, setup: &Setup, hint: &HintPublic, o: &Opening) -> bool {
        fp_poly_eval(&hint.w, point(setup, o.to)) == fp_dot(&self.pw, &o.shares)
    }

    pub fn after_hint_complain(&mut self, setup: &Setup, board: &Board) {
        let mut refuted = BTreeSet::new();
        for post in board.phase(Phase::later(self.pass)[1]) {
            let j = post.from;
            let Body::HintComplain { bad, .. } = &post.body else {
                continue;
            };
            let mut seen = BTreeSet::new();
            for o in bad {
                let Some(hint) = self.hints.get(&o.dealer) else {
                    continue;
                };
                if !seen.insert(o.dealer) {
                    continue;
                }
                let dp = &self.dealers[&o.dealer];
                let contradicts = opening_shape_ok(setup, o)
                    && o.to == j
                    && opening_committed(setup, &dp.deal, o)
                    && dp.degree_ok(setup, o)
                    && !self.hint_agrees(setup, hint, o);
                match contradicts {
                    true => {
                        self.fault(o.dealer, Fault::BadFingerprint { to: j });
                        refuted.insert(o.dealer);
                    }
                    false => self.fault(j, Fault::FalseFpComplaint { dealer: o.dealer }),
                }
            }
        }
        for i in refuted {
            self.hints.remove(&i);
            self.rebuild.insert(i);
        }
    }

    /// A later pass, its reveal phase closed: every active dealer's
    /// projection of the pass is posted and unrefuted, or rebuilt from
    /// openings; then the verdict on the pass.
    pub fn after_hint_reveal(&mut self, setup: &Setup, board: &Board) -> Result<Step, Stall> {
        let slots = setup.slots.len();
        let phase = Phase::later(self.pass)[2];
        for i in self.active.clone() {
            if let Some(hint) = self.hints.get(&i) {
                self.v.insert(i, hint.v.clone());
                continue;
            }
            let found = self.openings_of(setup, board, phase, i);
            if found.len() < setup.d + 1 {
                return Err(Stall::Rebuild(i));
            }
            let seats: Vec<Seat> = found.keys().copied().take(setup.d + 1).collect();
            let lambda = setup.domain.lagrange_at_zero(&seats);
            let mut v0 = vec![0u32; slots * ROWS];
            for (seat, l) in seats.iter().zip(&lambda) {
                let share = opening_projection(setup, &self.projs, found[seat], self.pass);
                for (acc, p) in v0.iter_mut().zip(share) {
                    *acc = add(*acc, mul(*l, p));
                }
            }
            self.v.insert(i, v0.chunks(ROWS).map(centered).collect());
        }
        self.conclude(setup, board)
    }

    /// Seats the board proves misbehaved.
    pub fn blamed(&self) -> BTreeSet<Seat> {
        self.faults.keys().copied().collect()
    }
}

/// Merkle tree over one validator's leaves, one per slot.
pub fn share_tree(leaves: Vec<Hash>) -> Tree {
    Tree::new(leaves).expect("a pool has at least one slot")
}

pub fn centered(vals: &[u32]) -> Vec<i32> {
    vals.iter().map(|&v| center(v)).collect()
}
