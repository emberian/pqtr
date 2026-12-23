//! The block mix online (`pq-shuffle/PROOF.md`, sections 7 and 10).
//!
//! 1. **Masks.** A sender encapsulates to every validator's long-term
//!    ML-KEM key and asks for a slot on the chain with the Merkle root of
//!    the n ciphertexts and the commitment of a one-time signing key. It
//!    sends each validator its ciphertext with the path. A validator
//!    answers a ciphertext that opens under the root of the slot's request,
//!    and no other, with its share of the slot's mask r under a pad and a
//!    tag of the shared secret: the only private messages online. A
//!    validator sends 16 bytes more than the share; the ciphertexts are the
//!    sender's to send.
//! 2. **Inputs.** The sender decodes r and posts c = x + r, signed with its
//!    one-time key. A slot takes the first input its holder signed. An
//!    empty slot enters the mix as a public zero.
//! 3. **Mix.** Only after the inputs are closed is there a beacon, hence
//!    the layers' public partitions into blocks of B = 2 or 4 positions.
//!    Per layer and block (x_0, ..., x_{B-1}) the validators open
//!    e_k = x_k - x_0 - v_k for k = 1..B-1 and set
//!    [y_i] = [x_0] + sum_k e_k [Q_ik] + [w_i] for the rows i < B - 1, and
//!    the last row to the block's sum minus the others: y = Q x, with
//!    nothing multiplied online (section 10.6). For B = 2 this is the
//!    switch: e = x_a + x_b + v, and [s d] = e [s] + [s v] added to both.
//! 4. **Output.** Every position is opened.
//!
//! **Openings** (Beerliova-Trubiniova and Hirt 2008, ReconsPubl). n - 2t
//! values are the first n - 2t symbols of a codeword of n; every validator
//! sends validator k its share of the k-th symbol, k decodes and sends the
//! symbol to all, and everyone decodes the codeword. Both decodings accept
//! when enough whole rows lie on one codeword: 2t + 1 on a polynomial of
//! degree t, and n - t symbols on the outer code, whose polynomials have
//! degree n - 2t - 1. (At n = 3t + 1 both are 2t + 1 posts at degree t; for
//! larger n, 2t + 1 symbols would not fix the outer word.) Then at least as many
//! honest ones as fix the word are among them, so the value is right; and
//! the honest ones alone suffice, so nobody waits for a timeout. Decoding
//! n - t arbitrary posts would not do (REFEREE.md, section 4).
//!
//! **Sending less first** ([Opening]). The values sit at the points of
//! n - 2t validators, a set that moves from opening to opening, so the
//! symbols of those validators are the values and the other 2t symbols are
//! redundancy. `Majority` sends the symbols of n - t validators first, and
//! is done in the same two steps if they all agree. `Systematic` sends the
//! n - 2t that carry the values and then, in a third step, checks them:
//! every validator posts its share of a random combination of the opened
//! sharings, with coefficients hashed from the values it was given, and a
//! validator accepts when 2t + 1 posts made for the same values lie on a
//! polynomial of degree t whose constant is that combination of the
//! values. The hash covers a digest of the values the validator accepted
//! in every earlier opening. Without it the output opening, whose values
//! are the items themselves, could be attacked by senders who choose their
//! items after computing the coefficients of a wrong list; with it the
//! coefficients are fixed only after the last layer's opened values, which
//! are uniform and unknown until the inputs are closed (PROOF.md, Lemma 9).
//! In both, a validator that has not accepted when its timer ends
//! asks for the remaining symbols, and the opening ends as the full one
//! does. The value does not depend on the path taken, so nobody has to
//! agree on the path, and no step waits for a timer to be safe.
//!
//! **What the run shows, as the ideal functionality must** (READER-3.md, G1):
//! - who asked for a slot and which slots were filled, as they are filled;
//! - after the close, the list of empty slots, each of which counts as a
//!   zero item; then the output list, in the order of a random permutation;
//! - the item of a sender corrupted at any time. One corrupted before it
//!   posts can still change its item.
//!
//! A corrupt sender's item is fixed by its post: c + r, with r the mask
//! that the validators hold. An honest sender is in the list if 2t + 1
//! honest mask shares reach it and its post is in before the close: that,
//! and agreement on the posts at the close, needs a synchronous input phase
//! and is the caller's. Everything after the close is asynchronous.
//!
//! **t counts over all time.** The validators' shares are not erased by the
//! protocol, so t + 1 members of one committee who are ever corrupted, even
//! long after, can recompute that batch's permutation. This process drops
//! used shares from memory; a deployment should wipe them as a second line
//! of defence.
use crate::{code::*, draw::Stream, field::*, net::*, par, prep, schedule::*};
use pqtr_core::{
    Hash,
    merkle::{self, Path, Tree},
    sha3_256,
};
use pqtr_sched::{OneTimeKey, OneTimeSignature};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// One signed root per validator and message step; wrong posts leave
    /// evidence anyone can check.
    Signed,
    /// One 16-byte MAC per message; wrong posts are known to their readers
    /// only.
    Mac,
}

/// How much of an opening is sent before anybody asks for more. The result
/// is the same; see the module's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opening {
    /// All n symbols: two steps, 2n/(n - 2t) elements sent per value.
    Full,
    /// The symbols of n - t validators: two steps and 2(n - t)/(n - 2t)
    /// elements per value if those validators all answer rightly.
    Majority,
    /// The n - 2t symbols that are the values, then a check: three steps
    /// and 2 elements per value if those validators all answer rightly.
    Systematic,
}

/// Where the matchings come from. Either way it is fixed after the inputs
/// are closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Beacon {
    /// 32 bytes from outside. The caller owes: uniform, independent of the
    /// validators' secrets, and nobody's choice. An adversary that picks
    /// one of k values multiplies the distance from uniform by at most k.
    /// Being predictable before the inputs close costs nothing by itself:
    /// the bound covers inputs chosen as a function of the matchings. But
    /// whoever can then delay the close or force a rerun until it likes the
    /// matchings is choosing, and k counts its tries.
    Given(Hash),
    /// Preprocessed uniform sharings, opened now. No t validators predict
    /// or bias them.
    Opened,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub n: usize,
    pub t: usize,
    /// Bits per item; an item is ceil(bits / W) elements.
    pub item_bits: usize,
    pub schedule: Schedule,
    pub auth: Auth,
    pub opening: Opening,
    /// Layers are preprocessed in this many independent parts. A fault then
    /// repeats one part; each part costs its own signatures.
    pub parts: usize,
}

impl Config {
    pub fn limbs<F: Gf>(&self) -> usize {
        self.item_bits.div_ceil(F::W)
    }
    fn beacon_len<F: Gf>() -> usize {
        256usize.div_ceil(F::W)
    }
    /// The layers of each part.
    fn split(&self) -> Vec<usize> {
        let r = self.schedule.layers;
        (0..self.parts).map(|i| (i + 1) * r / self.parts - i * r / self.parts).collect()
    }
    fn encode<F: Gf>(&self) -> Vec<u8> {
        format!("{self:?}/{}", F::W).into_bytes()
    }
}

/// What the corrupt validators do online: change or drop any message they
/// send. `round`, sender, receiver, body.
pub type Tamper<'a> = dyn Fn(u32, Pid, Pid, &mut Option<Vec<u8>>) + Sync + 'a;
#[derive(Clone, Copy)]
pub struct Corrupt<'a> {
    pub who: &'a [Pid],
    pub tamper: &'a Tamper<'a>,
}
pub const HONEST: Corrupt<'static> = Corrupt {
    who: &[],
    tamper: &|_, _, _, _| {},
};

/// A sender's request for a slot, on the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub slot: u32,
    /// The root over the sender's n ciphertexts, one to each validator.
    pub asks: Hash,
    pub holder: Hash,
}
impl Request {
    pub const LEN: usize = 4 + 32 + 32;
}
/// What a sender sends one validator: its ciphertext, and where it sits
/// under the root of the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub ct: [u8; KEM],
    pub path: Path,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub slot: u32,
    pub masked: Vec<u8>,
    pub signature: OneTimeSignature,
}
impl Input {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.slot.to_le_bytes().to_vec();
        out.extend(self.signature.encode());
        out.extend(&self.masked);
        out
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (slot, b) = b.split_first_chunk::<4>()?;
        let (sig, masked) = b.split_at_checked(OneTimeSignature::LEN)?;
        Some(Self {
            slot: u32::from_le_bytes(*slot),
            masked: masked.to_vec(),
            signature: OneTimeSignature::decode(sig).ok()?,
        })
    }
}

pub struct Sender {
    seed: Zeroizing<Hash>,
    once: OneTimeKey,
    slot: u32,
    tree: Tree,
}
impl Sender {
    /// The sender's keys for one slot of one session, and its request.
    pub fn new(slot: u32, seed: &Hash, session: &Hash, pki: &Pki) -> (Self, Request) {
        let mut s = Stream::new(b"sender", &[seed, session, &slot.to_le_bytes()]);
        let once = OneTimeKey::from_seed(Zeroizing::new(s.seed()));
        let mut me = Self { seed: Zeroizing::new(s.seed()), once, slot, tree: Tree::new(vec![[0; 32]]).unwrap() };
        let leaves = (0..pki.len()).map(|j| ask_leaf(session, slot, j, &me.encapsulate(pki, j).0)).collect();
        me.tree = Tree::new(leaves).expect("a validator");
        let request = Request { slot, asks: me.tree.root(), holder: me.once.holder() };
        (me, request)
    }
    fn encapsulate(&self, pki: &Pki, j: Pid) -> ([u8; KEM], Zeroizing<[u8; 32]>) {
        let coins = Stream::new(b"ask", &[&*self.seed, &(j as u64).to_le_bytes()]).seed();
        encapsulate(pki.kem_key(j), coins)
    }
    /// What it sends validator j.
    pub fn ask(&self, pki: &Pki, j: Pid) -> Ask {
        Ask { ct: self.encapsulate(pki, j).0, path: self.tree.path(j as u32).unwrap() }
    }
    /// Validator j's share of the mask, from its answer. None unless the
    /// answer carries the tag of the secret that only j could decapsulate.
    pub fn read(&self, session: &Hash, pki: &Pki, j: Pid, answer: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (ct, ss) = self.encapsulate(pki, j);
        unwrap(&ss, &mask_ad(session, j, self.slot), &ct, answer)
    }
    /// Decode the mask from the validators' messages, correcting up to t
    /// wrong or missing ones, and hide x. None if fewer than 2t + 1 agree.
    pub fn input<F: Gf>(self, cfg: &Config, session: &Hash, x: &[F::E], got: &[Option<Zeroizing<Vec<u8>>>]) -> Option<Input> {
        let l = cfg.limbs::<F>();
        assert_eq!(x.len(), l);
        let rows: Vec<Option<Vec<F::E>>> = got.iter().map(|b| b.as_ref().and_then(|b| F::unpack(b, l))).collect();
        let rows: Vec<Option<&[F::E]>> = rows.iter().map(|r| r.as_deref()).collect();
        let mut c = decode::<F>(&rows, cfg.t + 1, 2 * cfg.t + 1, &[F::E::default()])?.values.remove(0);
        F::add_assign(&mut c, x);
        let masked = F::pack(&c);
        Some(Input {
            slot: self.slot,
            signature: self.once.sign(&input_digest(session, self.slot, &masked)),
            masked,
        })
    }
}
fn input_digest(session: &Hash, slot: u32, masked: &[u8]) -> Hash {
    sha3_256(&[b"pqtr/shuffle/v1/input", session, &slot.to_le_bytes(), masked])
}
fn ask_leaf(session: &Hash, slot: u32, to: Pid, ct: &[u8; KEM]) -> Hash {
    merkle::leaf(&sha3_256(&[b"pqtr/shuffle/v1/ask", session, &slot.to_le_bytes(), &(to as u32).to_le_bytes(), ct]))
}
/// The hash of a candidate in the check of a systematic opening. `before`
/// is the digest of what its holder accepted in the earlier openings.
fn opened_hash(before: &Hash, round: u32, values: &[u8]) -> Hash {
    sha3_256(&[b"pqtr/shuffle/v1/opened", before, &round.to_le_bytes(), values])
}
fn mask_ad(session: &Hash, from: Pid, slot: u32) -> Vec<u8> {
    [b"mask", &session[..], &(from as u32).to_le_bytes(), &slot.to_le_bytes()].concat()
}

/// Signed proof that a validator posted a wrong share: its message and
/// enough others of the same step that lie on one codeword.
#[derive(Clone, Debug)]
pub struct Evidence {
    pub session: Hash,
    pub wrong: (Message, Root),
    pub right: Vec<(Message, Root)>,
}

/// Validator `who` if the evidence convicts it. Every message must be
/// signed, of one step and to one reader. The `right` ones must all lie on
/// one codeword and come from enough validators that t of them being wrong
/// still leaves the codeword fixed by honest ones.
pub fn judge<F: Gf>(cfg: &Config, pki: &Pki, e: &Evidence) -> Option<Pid> {
    // With elements of a byte or more, a body's length fixes how many it has.
    assert!(F::W >= 8);
    let round = e.wrong.0.round;
    let to = e.wrong.0.item.to;
    let (dim, enough) = match to {
        Some(_) => (cfg.t + 1, 2 * cfg.t + 1),
        None => (cfg.n - 2 * cfg.t, cfg.n - cfg.t),
    };
    let mut board = Board::default();
    let mut rows: Vec<Option<Vec<F::E>>> = vec![None; cfg.n];
    let len = e.right.first()?.0.item.body.len() * 8 / F::W;
    let mut read = |(m, r): &(Message, Root)| {
        board.post(pki, &e.session, r.clone());
        (m.round == round && m.item.to == to && board.readable(&e.session, round, m.from, &m.item, &m.path))
            .then(|| F::unpack(&m.item.body, len))
    };
    let accused = read(&e.wrong)?;
    // A validator named twice, or the accused among its own witnesses,
    // needs no rule: every witness must agree, and each fills one row.
    for m in &e.right {
        rows[m.0.from] = Some(read(m)??);
    }
    let view: Vec<Option<&[F::E]>> = rows.iter().map(|r| r.as_deref()).collect();
    if e.right.len() < enough {
        return None;
    }
    let who = e.wrong.0.from;
    let d = decode::<F>(&view, dim, e.right.len(), &[point::<F>(who)])?;
    (accused.as_ref() != Some(&d.values[0])).then_some(who)
}

/// What the run reports besides its output.
#[derive(Default)]
pub struct Report {
    /// Per validator.
    pub setup: Vec<Sent>,
    pub prep: Vec<Sent>,
    pub masks: Vec<Sent>,
    pub online: Vec<Sent>,
    /// Bytes on the chain, posted by the senders: requests and inputs.
    pub chain: usize,
    /// Bytes each validator receives from the senders off the chain: per
    /// request a KEM ciphertext and its path.
    pub asks: usize,
    pub attempts: Vec<Vec<prep::Attempt>>,
    /// Message steps after the inputs closed. A full opening is two.
    pub steps: usize,
    /// Openings that needed the remaining symbols.
    pub completed: usize,
    /// Carriers accountably evicted from the active `Systematic` / `Majority`
    /// carrier ring after withholding or broadcasting a wrong Step-2 symbol.
    pub evicted: Vec<Pid>,
    pub evidence: Vec<Evidence>,
}

/// The committee, from preprocessing to output, in one process.
pub struct Committee<F: Gf> {
    pub cfg: Config,
    pub session: Hash,
    pki: Pki,
    macs: Option<MacKeys>,
    /// Pre-committed WOTS+C round-key chain roots for public carrier broadcasts.
    board: Board,
    carrier_round: u32,
    /// Carriers evicted from the fast-path carrier ring after accountable faults.
    evicted: BTreeSet<Pid>,
    /// Per part: its layers and every validator's stock.
    stock: Vec<(usize, Vec<Option<prep::Stock<F>>>)>,
    /// The requests on the chain, by slot.
    holders: BTreeMap<u32, Request>,
    round: u32,
    /// Openings so far: where the set that carries the values starts.
    opened: usize,
    /// Per validator, a digest of the values it accepted in every opening
    /// so far; the session at the start. The check of a systematic opening
    /// hashes it with the candidate.
    accepted: Vec<Hash>,
    pub report: Report,
    /// Every message of every opening, for the exact view tests.
    #[cfg(test)]
    log: Option<Vec<Vec<u8>>>,
}

/// The inputs are closed: nothing can be added, and only now can there be a
/// beacon.
pub struct Closed<F: Gf> {
    c: Committee<F>,
    inputs: Vec<Option<Vec<F::E>>>,
}

pub struct Output<F: Gf> {
    /// By position.
    pub items: Vec<Vec<F::E>>,
    /// The slots without an input. Each put a zero item into the mix, not
    /// told apart from a sender's own zero.
    pub empty: Vec<u32>,
    pub report: Report,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No such slot, or it was given out before.
    Slot,
}

impl<F: Gf> Committee<F> {
    /// Setup and preprocessing. `seed` stands for all validators' private
    /// randomness in this process.
    pub fn new(cfg: Config, tag: &[u8], seed: &Hash, adv: &prep::Adversary) -> Option<Self> {
        let n = cfg.n;
        assert!(n > 3 * cfg.t && cfg.t > 0 && cfg.parts > 0 && cfg.parts <= cfg.schedule.layers);
        let pki = Pki::new(&sha3_256(&[b"pki", seed]), n);
        let secrets: Vec<Hash> = (0..n).map(|i| sha3_256(&[b"secret", seed, &(i as u64).to_le_bytes()])).collect();
        let mut report = Report {
            setup: vec![pki.announcement(); n],
            prep: vec![Sent::default(); n],
            masks: vec![Sent::default(); n],
            online: vec![Sent::default(); n],
            ..Default::default()
        };
        let mut active: Vec<Pid> = (0..n).collect();
        let mut stock = vec![];
        let mut parts = vec![];
        for (i, layers) in cfg.split().into_iter().enumerate() {
            let p = prep::Params {
                n,
                t: cfg.t,
                block: cfg.schedule.block,
                layers,
                width: cfg.schedule.width(),
                short: 40,
                limbs: cfg.limbs::<F>(),
                extra: if i == 0 {
                    cfg.schedule.m * cfg.limbs::<F>() + Config::beacon_len::<F>()
                } else {
                    0
                },
            };
            let tag = [tag, b"/part/", &(i as u64).to_le_bytes()].concat();
            let got = prep::prepare::<F>(p, &pki, &tag, &secrets, &active, adv)?;
            active = got.attempts.last().unwrap().active.clone();
            for (a, b) in report.prep.iter_mut().zip(&got.sent) {
                *a += *b
            }
            report.attempts.push(got.attempts);
            parts.extend(got.session);
            stock.push((layers, got.stock));
        }
        let session = sha3_256(&[b"pqtr/shuffle/v1/online", &pki.identity(), &sha3_256(&[tag]), &cfg.encode::<F>(), &parts]);
        let (board, chain_sent) = Self::commit_carrier_chain(&cfg, &pki, &session);
        if cfg.auth == Auth::Mac {
            for (a, b) in report.setup.iter_mut().zip(&chain_sent) {
                *a += *b;
            }
        }
        let macs = (cfg.auth == Auth::Mac).then(|| {
            let (k, sent) = MacKeys::agree(&pki, &session, &secrets);
            for (a, b) in report.setup.iter_mut().zip(&sent) {
                *a += *b
            }
            k
        });
        Some(Self {
            cfg,
            session,
            pki,
            macs,
            board,
            carrier_round: 0,
            evicted: BTreeSet::new(),
            stock,
            holders: BTreeMap::new(),
            round: 0,
            opened: 0,
            accepted: vec![session; n],
            report,
            #[cfg(test)]
            log: None,
        })
    }

    pub(crate) fn commit_carrier_chain(cfg: &Config, pki: &Pki, session: &Hash) -> (Board, Vec<Sent>) {
        let max_carrier_rounds = 2 * (cfg.schedule.layers as u32 + 2) + 2;
        let chain = Chain { first: 0, rounds: max_carrier_rounds };
        let mut board = Board::default();
        let roots = par::map(cfg.n, |p| {
            let sheaf = Sheaf::new(session, 0, p, vec![Item { to: None, body: b"carrier-keys".to_vec() }]);
            let root = sheaf.sign(pki, session, chain);
            let s = Sent { board_roots: root.bytes(), ..Default::default() };
            (root, s)
        });
        let mut sent = Vec::with_capacity(cfg.n);
        for (root, s) in roots {
            sent.push(s);
            board.post(pki, session, root);
        }
        (board, sent)
    }

    /// Validators excluded by preprocessing.
    pub fn excluded(&self) -> Vec<Pid> {
        let last = &self.stock.last().unwrap().1;
        (0..self.cfg.n).filter(|&i| last[i].is_none()).collect()
    }
    pub fn pki(&self) -> &Pki {
        &self.pki
    }

    /// Validator j's answer to an ask for a slot: its share of the slot's
    /// mask, for the secret in the ciphertext. None unless the ciphertext
    /// is the one that the slot's request on the chain commits to for j,
    /// so nobody but the requester gets a share of the slot's mask.
    pub fn answer(&self, j: Pid, slot: u32, ask: &Ask) -> Option<Vec<u8>> {
        let l = self.cfg.limbs::<F>();
        let r = self.holders.get(&slot)?;
        let stock = self.stock[0].1.get(j)?.as_ref().filter(|_| !self.excluded().contains(&j))?;
        if !ask.path.verify(&r.asks, self.cfg.n as u32, ask_leaf(&self.session, r.slot, j, &ask.ct)) {
            return None;
        }
        let at = r.slot as usize * l;
        let plain = Zeroizing::new(F::pack(stock.extra.get(at..at + l)?));
        let ss = self.pki.decapsulate(j, &ask.ct);
        Some(wrap(&ss, &mask_ad(&self.session, j, r.slot), &ask.ct, &plain))
    }

    /// Record a batch of requests and answer them. Returns, per request,
    /// what its sender reads from each validator's answer (the sender's own
    /// work, done here with its secrets). A corrupt validator may answer
    /// with another share or not at all.
    pub fn masks(&mut self, senders: &[(&Sender, &Request)], adv: &Corrupt) -> Result<Vec<Vec<Option<Zeroizing<Vec<u8>>>>>, Refused> {
        let cfg = self.cfg;
        let mut fresh = BTreeSet::new();
        for (_, r) in senders {
            if r.slot as usize >= cfg.schedule.m || self.holders.contains_key(&r.slot) || !fresh.insert(r.slot) {
                return Err(Refused::Slot);
            }
        }
        for (_, r) in senders {
            self.holders.insert(r.slot, (*r).clone());
        }
        self.round += 1;
        let this = &*self;
        let got = par::map(senders.len(), |i| {
            let (sender, r) = &senders[i];
            (0..cfg.n)
                .map(|j| {
                    let ask = sender.ask(&this.pki, j);
                    let mut answer = this.answer(j, r.slot, &ask);
                    if adv.who.contains(&j) && answer.is_some() {
                        // It knows the secret, so its tag on another share is right.
                        let ss = this.pki.decapsulate(j, &ask.ct);
                        let ad = mask_ad(&this.session, j, r.slot);
                        let mut plain = unwrap(&ss, &ad, &ask.ct, answer.as_ref().unwrap()).map(|p| p.to_vec());
                        (adv.tamper)(0, j, i, &mut plain);
                        answer = plain.map(|p| wrap(&ss, &ad, &ask.ct, &p));
                    }
                    let len = answer.as_ref().map_or(0, Vec::len);
                    (len, answer.and_then(|a| sender.read(&this.session, &this.pki, j, &a)))
                })
                .collect::<Vec<_>>()
        });
        self.report.chain += senders.len() * Request::LEN;
        self.report.asks += senders.len() * (KEM + path_bytes(cfg.n));
        Ok(got
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .enumerate()
                    .map(|(j, (len, plain))| {
                        if len > 0 {
                            self.report.masks[j] += Sent { values: len - MAC, macs: MAC, ..Default::default() };
                        }
                        plain
                    })
                    .collect()
            })
            .collect())
    }

    /// Close the inputs: per slot the first one its holder signed.
    pub fn close(mut self, inputs: &[Input]) -> Closed<F> {
        let l = self.cfg.limbs::<F>();
        let mut taken: Vec<Option<Vec<F::E>>> = vec![None; self.cfg.schedule.m];
        for i in inputs {
            let Some(holder) = self.holders.get(&i.slot).map(|r| &r.holder) else {
                continue;
            };
            let place = &mut taken[i.slot as usize];
            if place.is_none() && i.signature.verify(holder, &input_digest(&self.session, i.slot, &i.masked)) {
                *place = F::unpack(&i.masked, l);
            }
            self.report.chain += i.encode().len();
        }
        Closed { c: self, inputs: taken }
    }

    /// One batched robust opening. `shares[p]` is validator p's share
    /// vector, None for an excluded one. Returns every validator's result.
    fn open(&mut self, adv: &Corrupt, shares: &[Option<Vec<F::E>>]) -> Vec<Option<Vec<F::E>>> {
        let (n, t) = (self.cfg.n, self.cfg.t);
        let len = shares.iter().flatten().next().unwrap().len();
        let outer = n - 2 * t;
        let width = len.div_ceil(outer);
        // The validators in the order of their symbols: the first n - 2t
        // carry the values. The start moves, so that the work is shared.
        let live: Vec<bool> = shares.iter().map(Option::is_some).collect();
        let active: Vec<Pid> = (0..n).filter(|&p| live[p] && !self.evicted.contains(&p)).collect();
        let start = self.opened * outer;
        self.opened += 1;
        let mut order: Vec<Pid> = if active.is_empty() {
            (0..n).filter(|&p| live[p]).collect()
        } else {
            (0..active.len()).map(|i| active[(start + i) % active.len()]).collect()
        };
        if !active.is_empty() {
            order.extend((0..n).filter(|&p| live[p] && self.evicted.contains(&p)));
        }
        order.extend((0..n).filter(|&p| !live[p]));
        let nodes: Vec<F::E> = order[..outer].iter().map(|&p| point::<F>(p)).collect();
        let rest: Vec<F::E> = order[outer..].iter().map(|&p| point::<F>(p)).collect();
        let code = lagrange::<F>(&nodes, &rest);
        let first = match self.cfg.opening {
            Opening::Full => n,
            Opening::Majority => n - t,
            Opening::Systematic => outer,
        };
        // rows[p][i]: p's share of the symbol of validator order[i].
        let rows: Vec<Option<Vec<Vec<u8>>>> = par::map(n, |p| {
            let mut x = shares[p].clone()?;
            x.resize(outer * width, F::E::default());
            let rows: Vec<&[F::E]> = x.chunks(width).collect();
            let mut more = vec![vec![F::E::default(); width]; n - outer];
            matmul::<F>(&mut more, &|i, j| code[i][j], &rows);
            Some(rows.iter().copied().chain(more.iter().map(|r| &r[..])).map(F::pack).collect())
        });
        // The two steps for the symbols of `order[part]`: everyone's share
        // of a symbol to its validator, which decodes it and sends it to
        // all. `held[q]` is what q has read of the symbols so far.
        let mut held: Vec<Vec<Option<Vec<F::E>>>> = vec![vec![None; n]; n];
        let wave = |this: &mut Self, part: std::ops::Range<usize>, rule: Option<usize>, held: &mut Vec<Vec<Option<Vec<F::E>>>>| {
            let mut to = vec![false; n];
            part.clone().for_each(|i| to[order[i]] = live[order[i]]);
            let mut at = vec![0; n];
            order.iter().enumerate().for_each(|(i, &p)| at[p] = i);
            let out: Vec<Option<Vec<Vec<u8>>>> = rows
                .iter()
                .map(|r| r.as_ref().map(|r| (0..n).map(|q| if to[q] { r[at[q]].clone() } else { vec![] }).collect()))
                .collect();
            let symbols = this.step(adv, &out, &to, t + 1, Some(2 * t + 1), width, &[F::E::default()], None);
            let out: Vec<Option<Vec<Vec<u8>>>> = symbols.into_iter().enumerate().map(|(k, s)| s.filter(|_| to[k]).map(|s| vec![F::pack(&s)])).collect();
            this.step(adv, &out, &live, outer, rule, width, &nodes, Some(held))
        };
        let mut got = match self.cfg.opening {
            Opening::Systematic => {
                wave(self, 0..first, None, &mut held);
                self.check(adv, &live, &order[..outer], &held, shares)
            }
            _ => wave(self, 0..first, Some(n - t), &mut held),
        };
        // A validator without a result when its timer ends asks for the
        // rest. Here the corrupt ones leave nobody waiting for nothing: the
        // rest is sent as soon as one honest validator lacks a result.
        let waiting = (0..n).any(|q| live[q] && !adv.who.contains(&q) && got[q].is_none());
        if first < n && waiting {
            self.report.completed += 1;
            let step2_held = held.clone();
            let all = wave(self, first..n, Some(n - t), &mut held);
            if let Some(honest_q) = (0..n).find(|&q| live[q] && !adv.who.contains(&q) && all[q].is_some()) {
                let mut padded = all[honest_q].clone().unwrap();
                padded.resize(outer * width, F::E::default());
                let chunks: Vec<&[F::E]> = padded.chunks(width).collect();
                let mut parity = vec![vec![F::E::default(); width]; n - outer];
                matmul::<F>(&mut parity, &|i, j| code[i][j], &chunks);
                for (idx, &carrier) in order[..first].iter().enumerate() {
                    if !live[carrier] {
                        continue;
                    }
                    let want_sym = if idx < outer { chunks[idx] } else { &parity[idx - outer] };
                    let delivered_all = (0..n)
                        .filter(|&q| live[q] && !adv.who.contains(&q))
                        .all(|q| step2_held[q][carrier].as_deref() == Some(want_sym));
                    if !delivered_all && self.evicted.insert(carrier) {
                        self.report.evicted.push(carrier);
                    }
                }
            }
            for (mine, all) in got.iter_mut().zip(all) {
                if mine.is_none() {
                    *mine = all
                }
            }
        }
        let got: Vec<Option<Vec<F::E>>> = got
            .into_iter()
            .map(|v| {
                let mut v = v?;
                v.truncate(len);
                Some(v)
            })
            .collect();
        let before = std::mem::take(&mut self.accepted);
        self.accepted = par::map(n, |q| match &got[q] {
            Some(v) => sha3_256(&[b"pqtr/shuffle/v1/accepted", &before[q], &F::pack(v)]),
            None => before[q],
        });
        got
    }

    /// The third step of a systematic opening. Validator q takes the
    /// symbols it holds of the validators that carry the values as the
    /// values, hashes them to a challenge, and posts its share of the
    /// challenge's combinations of the opened sharings, with the hash. The
    /// hash also covers what q accepted in the earlier openings
    /// ([Committee::accepted]). It accepts its values when 2t + 1 posts with its own tag lie
    /// on a polynomial of degree t whose constant is the same combination
    /// of the values: t + 1 of them are honest shares of the sharings and
    /// were made for these very values. A wrong vector passes with the
    /// probability that a combination drawn after it is zero on a non-zero
    /// vector, 2^-133 for each vector that is tried.
    fn check(
        &mut self,
        adv: &Corrupt,
        live: &[bool],
        carriers: &[Pid],
        held: &[Vec<Option<Vec<F::E>>>],
        shares: &[Option<Vec<F::E>>],
    ) -> Vec<Option<Vec<F::E>>> {
        let (n, t) = (self.cfg.n, self.cfg.t);
        let reps = prep::repetitions::<F>();
        let tag_len = 256usize.div_ceil(F::W);
        let round = self.round + 1;
        let accepted = &self.accepted;
        // What q holds for the values, and what it posts.
        let mine = par::map(n, |q| {
            let x = shares[q].as_ref()?;
            let values: Vec<F::E> = carriers.iter().map(|&k| held[q][k].as_deref()).collect::<Option<Vec<_>>>()?.concat();
            let h = opened_hash(&accepted[q], round, &F::pack(&values));
            let combine = prep::Combine::<F>::new(&h, b"opening", reps, 1, values.len());
            let mut post: Vec<F::E> = (0..reps).map(|j| combine.apply(j, &[x])).collect();
            let want: Vec<F::E> = (0..reps).map(|j| combine.apply(j, &[&values])).collect();
            // The hash itself, as elements.
            let mut tag = h.to_vec();
            tag.resize(F::packed_len(tag_len), 0);
            post.extend(F::unpack(&tag, tag_len).expect("32 bytes fit"));
            Some((values, want, post))
        });
        let out: Vec<Option<Vec<Vec<u8>>>> = mine.iter().map(|m| m.as_ref().map(|m| vec![F::pack(&m.2)])).collect();
        let mut posts = vec![vec![None; n]; n];
        self.step(adv, &out, live, t + 1, None, reps + tag_len, &[F::E::default()], Some(&mut posts));
        par::map(n, |q| {
            let (values, want, post) = mine[q].as_ref()?;
            let same: Vec<Option<&[F::E]>> = posts[q]
                .iter()
                .map(|r| r.as_deref().filter(|r| r[reps..] == post[reps..]).map(|r| &r[..reps]))
                .collect();
            let d = decode::<F>(&same, t + 1, 2 * t + 1, &[F::E::default()])?;
            (d.values[0] == *want).then(|| values.clone())
        })
    }

    /// One message step and its decoding. `out[p]` holds one body per
    /// receiver, or a single one for all; an empty body is not sent. The
    /// corrupt senders' messages arrive first, so every reader meets the
    /// worst order. `reads[q]`: whether q reads this step. A reader decodes
    /// as soon as `enough` rows agree, if a number is given. With `held`,
    /// q starts from the rows `held[q]` of an earlier step and leaves there
    /// every row it has read.
    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        adv: &Corrupt,
        out: &[Option<Vec<Vec<u8>>>],
        reads: &[bool],
        dim: usize,
        enough: Option<usize>,
        width: usize,
        targets: &[F::E],
        held: Option<&mut Vec<Vec<Option<Vec<F::E>>>>>,
    ) -> Vec<Option<Vec<F::E>>> {
        let n = self.cfg.n;
        self.round += 1;
        let round = self.round;
        let public = out.iter().flatten().next().is_some_and(|v| v.len() == 1);
        let carrier_bcast = public && targets != [F::E::default()];
        let c_round = if carrier_bcast && self.macs.is_some() {
            self.carrier_round += 1;
            self.carrier_round
        } else {
            0
        };
        let this = &*self;
        // bodies[p][q]: what p sends to q. A corrupt sender of a public
        // symbol may send different ones; under a signature they are then
        // separate leaves addressed to their readers, which no reader of a
        // public symbol accepts.
        let honest = |p: usize| !adv.who.contains(&p);
        // A step in which no honest validator has anything to send is a
        // timer running out, not a message step.
        let sent = (0..n).any(|p| honest(p) && out[p].as_ref().is_some_and(|b| b.iter().any(|x| !x.is_empty())));
        // Pre-sign each honest carrier's Step-2 broadcast once per sender under its WOTS+C key.
        let honest_carrier_sigs: Vec<Option<OneTimeSignature>> = if c_round > 0 {
            par::map(n, |p| {
                let b = out[p].as_ref().filter(|_| honest(p)).and_then(|v| v.first()).filter(|b| !b.is_empty())?;
                Some(this.pki.sign_carrier(&this.session, c_round, p, b))
            })
        } else {
            vec![None; n]
        };
        let sheaves: Vec<Option<(Sheaf, Root)>> = par::map(n, |p| {
            if this.cfg.auth == Auth::Mac {
                return None;
            }
            let bodies = out[p].as_ref()?;
            let mut items: Vec<Item> = bodies
                .iter()
                .enumerate()
                .filter(|(_, b)| !b.is_empty())
                .map(|(q, b)| Item { to: (!public).then_some(q), body: b.clone() })
                .collect();
            if items.is_empty() {
                return None;
            }
            if !honest(p) {
                items.retain_mut(|i| {
                    let mut b = Some(std::mem::take(&mut i.body));
                    (adv.tamper)(round, p, i.to.unwrap_or(n), &mut b);
                    b.map(|b| i.body = b).is_some()
                });
                if items.is_empty() {
                    return None;
                }
            }
            let sheaf = Sheaf::new(&this.session, round, p, items);
            let root = sheaf.sign(&this.pki, &this.session, Chain::single(round));
            Some((sheaf, root))
        });
        let mut board = Board::default();
        for (_, r) in sheaves.iter().flatten() {
            board.post(&this.pki, &this.session, r.clone())
        }
        let before = held.as_deref();
        let results = par::map(n, |q| {
            let mut rows: Vec<Option<Vec<F::E>>> = before.map_or_else(|| vec![None; n], |h| h[q].clone());
            // An excluded validator holds nothing and reads nothing.
            if !reads[q] {
                return (None, rows);
            }
            let mut arrived: Vec<(Pid, Option<Vec<F::E>>, Option<Message>)> = vec![];
            let order = adv.who.iter().copied().chain((0..n).map(|i| (q + i) % n).filter(|&p| honest(p)));
            let mut agree = None;
            for p in order {
                let Some(bodies) = out[p].as_ref() else {
                    continue;
                };
                let mine = if public { &bodies[0] } else { &bodies[q] };
                if mine.is_empty() {
                    continue;
                }
                let (row, message) = if p == q {
                    // Its own signed leaf serves as a witness too.
                    let m = sheaves[q].as_ref().and_then(|(s, _)| {
                        let i = s.items.iter().position(|i| i.to == (!public).then_some(q))?;
                        Some(s.message(i))
                    });
                    (F::unpack(mine, width), m)
                } else {
                    match &this.macs {
                        Some(keys) => {
                            let mut b = Some(mine.clone());
                            if !honest(p) {
                                (adv.tamper)(round, p, q, &mut b);
                            }
                            let Some(b) = b else { continue };
                            if c_round > 0 {
                                let sig = match &honest_carrier_sigs[p] {
                                    Some(s) => s.clone(),
                                    None => this.pki.sign_carrier(&this.session, c_round, p, &b),
                                };
                                let Some(holder) = this.board.root(0, p).and_then(|r0| r0.next.get((c_round - 1) as usize)) else {
                                    continue;
                                };
                                if !this.pki.verify_carrier(holder, &this.session, c_round, p, &b, &sig) {
                                    continue;
                                }
                                (F::unpack(&b, width), None)
                            } else {
                                let wire = keys.wire(&this.session, round, p, q, &b);
                                let Some(b) = keys.read(&this.session, round, p, q, &wire) else {
                                    continue;
                                };
                                (F::unpack(b, width), None)
                            }
                        }
                        None => {
                            let Some((s, _)) = &sheaves[p] else { continue };
                            let want = (!public).then_some(q);
                            let Some(i) = s.items.iter().position(|i| i.to == want) else {
                                continue;
                            };
                            let path = s.path(i);
                            if !board.readable(&this.session, round, p, &s.items[i], &path) {
                                continue;
                            }
                            let row = F::unpack(&s.items[i].body, width);
                            let m = Message { round, from: p, item: s.items[i].clone(), path };
                            (row, Some(m))
                        }
                    }
                };
                rows[p] = row.clone();
                arrived.push((p, row, message));
                let Some(enough) = enough.filter(|_| agree.is_none()) else {
                    continue;
                };
                if rows.iter().flatten().count() >= enough {
                    let view: Vec<Option<&[F::E]>> = rows.iter().map(|r| r.as_deref()).collect();
                    agree = decode::<F>(&view, dim, enough, targets);
                    if agree.is_some() && before.is_none() {
                        break;
                    }
                }
            }
            let Some(got) = agree else {
                return (None, rows);
            };
            let enough = enough.unwrap();
            // Who sent something else than the codeword, with the proof.
            let off: Vec<Pid> = arrived
                .iter()
                .filter(|(p, row, _)| got.wrong.contains(p) || row.is_none())
                .map(|a| a.0)
                .collect();
            let evidence: Vec<Evidence> = if this.cfg.auth == Auth::Signed && honest(q) && !off.is_empty() {
                let root = |p: Pid| board.root(round, p).unwrap().clone();
                let right: Vec<(Message, Root)> = arrived
                    .iter()
                    .filter(|a| !off.contains(&a.0))
                    .filter_map(|a| a.2.clone().map(|m| (m, root(a.0))))
                    .collect();
                // Rows of an earlier step are no witnesses of this one.
                off.iter()
                    .filter(|_| right.len() >= enough)
                    .filter_map(|p| {
                        let m = arrived.iter().find(|a| a.0 == *p)?.2.clone()?;
                        Some(Evidence { session: this.session, wrong: (m, root(*p)), right: right.clone() })
                    })
                    .collect()
            } else {
                vec![]
            };
            (Some((got.values.concat(), evidence)), rows)
        });
        self.report.steps += sent as usize;
        // Bytes.
        for p in 0..n {
            let sent = match (&sheaves[p], &out[p]) {
                (Some((s, _)), _) => {
                    // A share to oneself does not travel.
                    let mut b = s.sent(0, ROOT);
                    if let Some(own) = s.items.iter().find(|i| i.to == Some(p)) {
                        b.values -= own.body.len();
                        b.paths = b.paths.saturating_sub(path_bytes(s.items.len()));
                    }
                    b
                }
                (None, Some(bodies)) if self.macs.is_some() => {
                    if c_round > 0 {
                        if bodies[0].is_empty() {
                            Sent::default()
                        } else {
                            Sent {
                                board_values: bodies[0].len(),
                                board_roots: OneTimeSignature::LEN,
                                ..Default::default()
                            }
                        }
                    } else {
                        let sent = (0..n).filter(|&q| q != p).map(|q| bodies[if public { 0 } else { q }].len()).filter(|&b| b > 0);
                        Sent { values: sent.clone().sum(), macs: sent.count() * MAC, ..Default::default() }
                    }
                }
                _ => Sent::default(),
            };
            self.report.online[p] += sent;
        }
        #[cfg(test)]
        if let Some(log) = &mut self.log {
            for bodies in out.iter().flatten() {
                log.extend(bodies.iter().cloned())
            }
        }
        let known: BTreeSet<Pid> = self.report.evidence.iter().map(|e| e.wrong.0.from).collect();
        let mut fresh = BTreeSet::new();
        let mut values = vec![];
        let mut after = vec![];
        for (r, rows) in results {
            after.push(rows);
            values.push(r.map(|(v, evidence)| {
                for e in evidence {
                    if !known.contains(&e.wrong.0.from) && fresh.insert(e.wrong.0.from) {
                        self.report.evidence.push(e)
                    }
                }
                v
            }));
        }
        if let Some(held) = held {
            *held = after
        }
        values
    }
}

impl<F: Gf> Closed<F> {
    /// Every validator's shares of a slice of the extra sharings.
    fn extra(&self, at: std::ops::Range<usize>) -> Vec<Option<Vec<F::E>>> {
        let absent = self.c.excluded();
        self.c.stock[0]
            .1
            .iter()
            .enumerate()
            .map(|(p, s)| s.as_ref().filter(|_| !absent.contains(&p)).map(|s| s.extra[at.clone()].to_vec()))
            .collect()
    }

    /// The layers and the output. Err only if more than t validators are
    /// corrupt: some honest validator could not decode, or two disagree.
    pub fn mix(mut self, beacon: Beacon, adv: &Corrupt) -> Result<Output<F>, Report> {
        let start = self.c.report.steps;
        let items = self.run(beacon, adv);
        self.c.report.steps -= start;
        match items {
            Some(items) => Ok(Output {
                items,
                empty: (0..).zip(&self.inputs).filter(|i| i.1.is_none()).map(|i| i.0).collect(),
                report: self.c.report,
            }),
            None => Err(self.c.report),
        }
    }
    fn run(&mut self, beacon: Beacon, adv: &Corrupt) -> Option<Vec<Vec<F::E>>> {
        let cfg = self.c.cfg;
        let l = cfg.limbs::<F>();
        let m = cfg.schedule.m;
        let out: Vec<Pid> = [adv.who, &self.c.excluded()].concat();
        let seed = match beacon {
            Beacon::Given(b) => b,
            Beacon::Opened => {
                let at = m * l;
                let shares = self.extra(at..at + Config::beacon_len::<F>());
                let got = self.c.open(adv, &shares);
                sha3_256(&[b"pqtr/shuffle/v1/beacon", &self.c.session, &F::pack(one(&got, &out)?)])
            }
        };
        // x[p][limb * m + position].
        let masks = self.extra(0..m * l);
        let mut x: Vec<Option<Vec<F::E>>> = par::map(cfg.n, |p| {
            let r = masks[p].as_ref()?;
            let mut x = vec![F::E::default(); m * l];
            for (slot, c) in self.inputs.iter().enumerate() {
                if let Some(c) = c {
                    for k in 0..l {
                        x[k * m + slot] = F::add(c[k], r[slot * l + k])
                    }
                }
            }
            Some(x)
        });
        let (block, width) = (cfg.schedule.block, cfg.schedule.width());
        let kappa = block - 1;
        let all = cfg.schedule.layers(&seed);
        let mut layer = 0;
        for part in 0..self.c.stock.len() {
            let (layers, stock) = std::mem::take(&mut self.c.stock[part]);
            for i in 0..layers {
                let pos = &all[layer];
                // Per element and k = 1..B-1, block by block: e_k = x_k - x_0 - v_k.
                let shares = par::map(cfg.n, |p| {
                    let (x, s) = (x[p].as_ref()?, stock[p].as_ref()?);
                    let mut e = Vec::with_capacity(kappa * width * l);
                    for el in 0..l {
                        let x = &x[el * m..(el + 1) * m];
                        for k in 0..kappa {
                            let v = &s.v[((el * layers + i) * kappa + k) * width..][..width];
                            e.extend(pos.chunks_exact(block).zip(v).map(|(b, &v)| F::add(F::add(x[b[k + 1] as usize], x[b[0] as usize]), v)));
                        }
                    }
                    Some(e)
                });
                let opened = self.c.open(adv, &shares);
                one(&opened, &out)?;
                let next: Vec<Mutex<Option<Vec<F::E>>>> = x.into_iter().map(Mutex::new).collect();
                x = par::map(cfg.n, |p| {
                    let mut x = next[p].lock().unwrap().take()?;
                    let (e, s) = (opened[p].as_ref()?, stock[p].as_ref()?);
                    for el in 0..l {
                        let x = &mut x[el * m..(el + 1) * m];
                        let e = &e[el * kappa * width..][..kappa * width];
                        // Row i < B - 1: y_i = x_0 + w_i + sum_k e_k Q_ik; the
                        // last row keeps the block's sum.
                        let mut rows = vec![vec![F::E::default(); width]; kappa];
                        for (r, row) in rows.iter_mut().enumerate() {
                            row.copy_from_slice(&s.w[((el * layers + i) * kappa + r) * width..][..width]);
                            for k in 0..kappa {
                                let q = &s.q[(i * kappa * kappa + r * kappa + k) * width..][..width];
                                F::hadamard(row, &e[k * width..(k + 1) * width], q);
                            }
                        }
                        for (bi, b) in pos.chunks_exact(block).enumerate() {
                            let x0 = x[b[0] as usize];
                            let mut last = b.iter().fold(F::E::default(), |a, &p| F::add(a, x[p as usize]));
                            for r in 0..kappa {
                                let y = F::add(x0, rows[r][bi]);
                                last = F::add(last, y);
                                x[b[r] as usize] = y;
                            }
                            x[b[kappa] as usize] = last;
                        }
                    }
                    Some(x)
                });
                layer += 1;
            }
        }
        let got = self.c.open(adv, &x);
        let y = one(&got, &out)?;
        Some((0..m).map(|pos| (0..l).map(|k| y[k * m + pos]).collect()).collect())
    }
}

/// The honest validators' common result; `out` are not among them.
fn one<'a, E: PartialEq>(got: &'a [Option<Vec<E>>], out: &[Pid]) -> Option<&'a Vec<E>> {
    let mut honest = got.iter().enumerate().filter(|(p, _)| !out.contains(p)).map(|x| x.1.as_ref());
    let first = honest.next()??;
    honest.all(|v| v == Some(first)).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prep::{self, Deviation, tests::{perms, read}};
    type F = G8;

    fn cfg(auth: Auth) -> Config {
        Config {
            n: 7,
            t: 2,
            item_bits: 24,
            schedule: Schedule::custom(16, 2, 9),
            auth,
            opening: Opening::Full,
            parts: 2,
        }
    }
    fn items(m: usize) -> Vec<Vec<u8>> {
        (0..m).map(|i| vec![i as u8, 255u8.wrapping_sub(i as u8), 7u8.wrapping_mul(i as u8)]).collect()
    }
    /// Every block's permutation, layer by layer, read from the stock.
    fn coins(c: &Committee<F>) -> Vec<Vec<u8>> {
        let s = c.cfg.schedule;
        c.stock.iter().flat_map(|(_, st)| perms::<F>(s.block, s.width(), &read(st, c.cfg.t, |x| &x.q))).collect()
    }
    fn send(c: &mut Committee<F>, list: &[(u32, Vec<u8>)], adv: &Corrupt) -> Vec<Input> {
        let all: Vec<(Sender, Request)> = list.iter().map(|(i, _)| Sender::new(*i, &sha3_256(&[b"s", &i.to_le_bytes()]), &c.session, c.pki())).collect();
        let pairs: Vec<(&Sender, &Request)> = all.iter().map(|x| (&x.0, &x.1)).collect();
        let got = c.masks(&pairs, adv).unwrap();
        let (cfg, session) = (c.cfg, c.session);
        all.into_iter()
            .zip(list)
            .zip(got)
            .map(|(((s, _), (_, x)), g)| s.input::<F>(&cfg, &session, x, &g).expect("2t + 1 right shares"))
            .collect()
    }
    /// Run 14 items through 16 slots, check them against the coins, and
    /// return the list.
    fn run(cfg: Config, prep: &prep::Adversary, adv: &Corrupt, beacon: Beacon) -> (Vec<Vec<u8>>, Report) {
        let mut c = Committee::<F>::new(cfg, b"t", &[5; 32], prep).unwrap();
        let bits = coins(&c);
        let x = items(14);
        let list: Vec<(u32, Vec<u8>)> = x.iter().enumerate().map(|(i, x)| (i as u32, x.clone())).collect();
        let inputs = send(&mut c, &list, adv);
        let session = c.session;
        let pki = Pki::new(&sha3_256(&[b"pki", &[5; 32]]), cfg.n);
        let out = c.close(&inputs).mix(beacon, adv).ok().expect("an output");
        assert_eq!(out.empty, [14, 15]);
        if let Beacon::Given(b) = beacon {
            let at = network(cfg.schedule.m, cfg.schedule.block, &cfg.schedule.layers(&b), &bits);
            for (pos, &from) in at.iter().enumerate() {
                let want = x.get(from as usize).cloned().unwrap_or(vec![0; 3]);
                assert_eq!(out.items[pos], want, "position {pos}");
            }
        }
        for e in &out.report.evidence {
            assert_eq!(e.session, session);
            let who = judge::<F>(&cfg, &pki, e).expect("evidence convicts");
            assert!(adv.who.contains(&who));
        }
        (out.items, out.report)
    }

    const B: Beacon = Beacon::Given([4; 32]);

    /// The output is the coin permutation of the inputs, and nothing that
    /// two of seven validators post or withhold changes it.
    #[test]
    fn output_is_the_coin_permutation_whatever_t_validators_do() {
        use Opening::*;
        // n = 3t + 1 and n = 3t + 2; every way of opening.
        let full = [(Auth::Signed, 7, Full), (Auth::Mac, 7, Full), (Auth::Signed, 8, Full), (Auth::Mac, 8, Full)];
        let less = [(Auth::Signed, 7, Majority), (Auth::Mac, 8, Majority), (Auth::Signed, 7, Systematic), (Auth::Mac, 7, Systematic), (Auth::Mac, 8, Systematic)];
        let mut lists = vec![];
        for (auth, n, opening) in full.into_iter().chain(less) {
            let quiet = prep::Adversary::default();
            let cfg = Config { n, opening, ..cfg(auth) };
            let (want, r) = run(cfg, &quiet, &HONEST, B);
            assert!(r.evidence.is_empty());
            // Nine layers and the output: two steps each, or three with
            // the check. Nobody asks for more when everybody answers.
            assert_eq!(r.steps, if opening == Systematic { 30 } else { 20 });
            assert_eq!(r.completed, 0);
            // Sending less first sends less: per value, n symbols' worth,
            // n - t, or n - 2t and a check that does not grow with the
            // batch.
            // Shares and symbols, a signed symbol counted once per reader.
            let values = |s: &Sent| s.values + (n - 1) * s.board_values;
            let sent = r.online.iter().map(values).sum::<usize>();
            // The values sit with every validator in turn.
            let most = r.online.iter().map(values).max().unwrap();
            let least = r.online.iter().map(values).min().unwrap();
            assert!(2 * most < 3 * least, "{opening:?}: {least} to {most}");
            lists.push((n, opening, want.clone(), sent));
            let garbage: &Tamper = &|r, p, q, b| {
                for (i, x) in b.as_mut().unwrap().iter_mut().enumerate() {
                    *x = (r as usize * 31 + p * 7 + q * 3 + i) as u8
                }
            };
            let withhold: &Tamper = &|_, _, _, b| *b = None;
            let one_bit: &Tamper = &|_, _, _, b| b.as_mut().unwrap()[0] ^= 1;
            let one_reader: &Tamper = &|_, _, q, b| {
                if q == 3 {
                    b.as_mut().unwrap()[0] ^= 1
                }
            };
            let short: &Tamper = &|_, _, _, b| {
                b.as_mut().unwrap().pop();
            };
            let mixed: &Tamper = &|r, p, _, b| {
                if (r as usize + p) % 2 == 0 {
                    *b = None
                } else {
                    b.as_mut().unwrap()[0] ^= p as u8 + 1
                }
            };
            let all = [("garbage", garbage), ("withhold", withhold), ("reader", one_reader), ("bit", one_bit), ("short", short), ("mixed", mixed)];
            for (name, tamper) in all.into_iter().take(if opening == Full { 6 } else { 3 }) {
                for who in [[0, 1], [2, 6]] {
                    let (got, r) = run(cfg, &quiet, &Corrupt { who: &who, tamper }, B);
                    assert_eq!(got, want, "{name} {opening:?}");
                    let named: BTreeSet<Pid> = r.evidence.iter().map(|e| e.wrong.0.from).collect();
                    // Signed wrong posts convict both; silence and MACs
                    // leave no proof. When less is sent first, a wrong
                    // symbol of the first part is corrected and not proved.
                    if auth == Auth::Mac || name == "withhold" {
                        assert!(named.is_empty(), "{name}")
                    } else if opening == Full {
                        assert_eq!(named, who.into(), "{name}")
                    }
                    // Two of seven or eight hold a first symbol in most
                    // openings, and then the rest is asked for. (Under a
                    // signature a public symbol is one leaf for all
                    // readers, so "reader" changes private shares only,
                    // and those are corrected where they arrive.)
                    if opening == Full {
                        assert_eq!(r.completed, 0, "{name}")
                    } else if auth == Auth::Mac || name != "reader" {
                        assert!(r.completed > 0, "{name} {opening:?}")
                    }
                    assert!(r.steps <= if opening == Systematic { 50 } else { 40 });
                }
            }
        }
        // One list whatever the way, and fewer bytes.
        for n in [7, 8] {
            let of = |o: Opening| lists.iter().find(|l| l.0 == n && l.1 == o).unwrap();
            assert_eq!(of(Full).2, of(Majority).2);
            assert_eq!(of(Full).2, of(Systematic).2);
            assert!(of(Majority).3 < of(Full).3);
            // The check is 19 combinations and a hash to each other
            // validator in each of the ten openings, whatever is opened. At
            // this size it is most of what is sent; the symbols are fewer.
            let check = 10 * n * (n - 1) * (prep::repetitions::<F>() + 32);
            assert!(of(Systematic).3 - check < of(Majority).3);
        }
    }

    /// Blocks of four: the output is the permutation that the stock's
    /// matrices give, and nothing that two of seven or eight validators post
    /// or withhold changes it, with every way of opening.
    #[test]
    fn blocks_of_four_give_their_permutation_whatever_t_validators_do() {
        use Opening::*;
        let quiet = prep::Adversary::default();
        let garbage: &Tamper = &|r, p, q, b| {
            for (i, x) in b.as_mut().unwrap().iter_mut().enumerate() {
                *x = (r as usize * 29 + p * 5 + q * 3 + i) as u8
            }
        };
        let withhold: &Tamper = &|_, _, _, b| *b = None;
        let one_bit: &Tamper = &|_, _, _, b| b.as_mut().unwrap()[0] ^= 1;
        let mut lists = vec![];
        for (auth, n, opening) in [(Auth::Signed, 7, Full), (Auth::Mac, 8, Full), (Auth::Mac, 7, Systematic), (Auth::Signed, 8, Majority)] {
            let cfg = Config { n, opening, schedule: Schedule::custom(16, 4, 9), ..cfg(auth) };
            let (want, r) = run(cfg, &quiet, &HONEST, B);
            assert!(r.evidence.is_empty());
            assert_eq!(r.steps, if opening == Systematic { 30 } else { 20 });
            for (name, tamper) in [("garbage", garbage), ("withhold", withhold), ("bit", one_bit)] {
                for who in [[0, 1], [2, 6]] {
                    let (got, r) = run(cfg, &quiet, &Corrupt { who: &who, tamper }, B);
                    assert_eq!(got, want, "{name} {opening:?}");
                    if auth == Auth::Signed && opening == Full && name != "withhold" {
                        let named: BTreeSet<Pid> = r.evidence.iter().map(|e| e.wrong.0.from).collect();
                        assert_eq!(named, who.into(), "{name}");
                    }
                }
            }
            lists.push((n, want));
        }
        assert_eq!(lists[0].1, lists[2].1);
        assert_eq!(lists[1].1, lists[3].1);
    }

    /// One validator that carries values gives one reader, or everybody,
    /// another symbol in the first layer, and posts what it likes in the
    /// check. Nobody accepts a wrong vector: the reader, or everybody,
    /// asks for the rest, and the list is the honest one. Without the lie
    /// nothing more is sent.
    #[test]
    fn systematic_check_refuses_wrong_values() {
        let cfg = Config { opening: Opening::Systematic, ..cfg(Auth::Mac) };
        let quiet = prep::Adversary::default();
        let (want, r) = run(cfg, &quiet, &HONEST, B);
        assert_eq!((r.completed, r.steps), (0, 30));
        // Round 1 is the masks; the first layer is rounds 2, 3 and 4, and
        // validators 0, 1 and 2 carry its values.
        let one: &Tamper = &|r, _, q, b| {
            if r == 3 && q == 5 {
                b.as_mut().unwrap()[0] ^= 1
            }
        };
        let all: &Tamper = &|r, _, _, b| {
            if r == 3 {
                b.as_mut().unwrap()[0] ^= 1
            }
        };
        let and_check: &Tamper = &|r, _, _, b| {
            if r == 3 || r == 4 {
                b.as_mut().unwrap()[0] ^= 1
            }
        };
        let shares: &Tamper = &|r, _, _, b| {
            if r == 2 {
                b.as_mut().unwrap()[0] ^= 1
            }
        };
        for (name, tamper, completed) in [("one reader", one, 1), ("all", all, 1), ("and the check", and_check, 1), ("a share", shares, 0)] {
            let (got, r) = run(cfg, &quiet, &Corrupt { who: &[1], tamper }, B);
            assert_eq!(got, want, "{name}");
            assert_eq!((r.completed, r.steps), (completed, 30 + 2 * completed), "{name}");
        }
        // A carrier that sends no symbol leaves the honest validators
        // without a candidate: they send no check, wait for their timers
        // and ask for the rest. Two message steps, then two more.
        let silent: &Tamper = &|r, _, _, b| {
            if r == 3 {
                *b = None
            }
        };
        let (got, r) = run(cfg, &quiet, &Corrupt { who: &[1], tamper: silent }, B);
        assert_eq!((got, r.completed, r.steps), (want.clone(), 1, 31));
        // Validator 5 carries nothing in the first layer: its lies in the
        // check stop nobody.
        let (got, r) = run(cfg, &quiet, &Corrupt { who: &[5], tamper: and_check }, B);
        assert_eq!((got, r.completed), (want, 0));
    }

    /// A validator excluded by preprocessing is an erasure online, and the
    /// other corrupt one may still lie.
    #[test]
    fn excluded_validators_are_absent_online() {
        for part_fault in [Deviation::Deal, Deviation::Silent(prep::Rounds::of(2).check)] {
            let faulty = prep::Adversary { acts: vec![(1, part_fault)] };
            let lie: &Tamper = &|_, _, _, b| b.as_mut().unwrap()[0] ^= 1;
            let (_, r) = run(cfg(Auth::Signed), &faulty, &Corrupt { who: &[4], tamper: lie }, B);
            assert_eq!(r.attempts.iter().map(Vec::len).collect::<Vec<_>>(), [2, 1]);
            assert_eq!(r.online[1], Sent::default());
            assert_eq!(r.evidence.len(), 1);
        }
    }

    /// The threshold is t: three of seven that add one consistent
    /// polynomial, zero at two honest points, change an opened value and
    /// with it the output, and nobody can tell. Three that post garbage
    /// stop the run.
    #[test]
    fn t_plus_one_validators_break_an_opening() {
        let cfg = cfg(Auth::Mac);
        let (want, _) = run(cfg, &prep::Adversary::default(), &HONEST, B);
        let who = [0, 1, 2];
        let outer: Vec<u8> = (0..3).map(point::<F>).collect();
        let sym = lagrange::<F>(&outer, &(0..7).map(point::<F>).collect::<Vec<_>>());
        // 1 at zero, 0 at the points of validators 3 and 4.
        let delta = lagrange::<F>(&[0, point::<F>(3), point::<F>(4)], &(0..3).map(point::<F>).collect::<Vec<_>>());
        // Round 1 sends the masks; round 2 is the first layer's first step.
        let shift: &Tamper = &|r, p, q, b| {
            if r == 2 {
                // The first symbol's row: limb 0 of all eight switches. A
                // wrong e matters only where the coin is one.
                b.as_mut().unwrap().iter_mut().for_each(|x| *x ^= F::mul(sym[q][0], delta[p][0]))
            }
        };
        let start = |adv: &Corrupt| {
            let mut c = Committee::<F>::new(cfg, b"t", &[5; 32], &prep::Adversary::default()).unwrap();
            let list: Vec<(u32, Vec<u8>)> = items(14).into_iter().enumerate().map(|(i, x)| (i as u32, x)).collect();
            let inputs = send(&mut c, &list, &HONEST);
            c.close(&inputs).mix(B, adv).map(|o| o.items)
        };
        assert_eq!(start(&HONEST).ok(), Some(want.clone()));
        let got = start(&Corrupt { who: &who, tamper: shift }).ok().expect("honest validators agree");
        assert_ne!(got, want);
        let garbage: &Tamper = &|_, p, q, b| b.as_mut().unwrap()[0] ^= (1 + p * p + q) as u8;
        assert!(start(&Corrupt { who: &who, tamper: garbage }).is_err());
    }

    /// Every vector is a valid input, equal ones included.
    #[test]
    fn every_vector_is_accepted() {
        let mut c = Committee::<F>::new(cfg(Auth::Mac), b"t", &[6; 32], &prep::Adversary::default()).unwrap();
        let mut list: Vec<(u32, Vec<u8>)> = (0..16).map(|i| (i, vec![255; 3])).collect();
        for (i, x) in [[0, 0, 0], [0, 0, 1], [1, 0, 0], [128, 128, 128], [0, 255, 0]].into_iter().enumerate() {
            list[i].1 = x.to_vec()
        }
        let inputs = send(&mut c, &list, &HONEST);
        let out = c.close(&inputs).mix(Beacon::Opened, &HONEST).ok().unwrap();
        assert!(out.empty.is_empty());
        let mut want: Vec<Vec<u8>> = list.into_iter().map(|x| x.1).collect();
        let mut got = out.items;
        want.sort();
        got.sort();
        assert_eq!(got, want);
        // Beacon, nine layers, output.
        assert_eq!(out.report.steps, 22);
    }

    /// A slot is given out once and takes the first input its holder
    /// signed. A changed copy of a posted input is not one.
    #[test]
    fn slots_belong_to_their_holders() {
        let mut c = Committee::<F>::new(cfg(Auth::Mac), b"t", &[7; 32], &prep::Adversary::default()).unwrap();
        let inputs = send(&mut c, &[(0, vec![1, 2, 3]), (1, vec![4, 5, 6])], &HONEST);
        let (s, r) = Sender::new(1, &[1; 32], &c.session, c.pki());
        assert_eq!(c.masks(&[(&s, &r)], &HONEST).err(), Some(Refused::Slot));
        let (s, r) = Sender::new(16, &[1; 32], &c.session, c.pki());
        assert_eq!(c.masks(&[(&s, &r)], &HONEST).err(), Some(Refused::Slot));
        let (s, r) = Sender::new(3, &[1; 32], &c.session, c.pki());
        assert_eq!(c.masks(&[(&s, &r), (&s, &r)], &HONEST).err(), Some(Refused::Slot));
        // A validator answers the ciphertext that the slot's request
        // commits to for it, and nothing else: not another sender's, not
        // the owner's for another validator or slot, not a changed one, and
        // nothing for a slot nobody asked for. Only the owner reads it.
        let seed = |slot: u32| sha3_256(&[b"s", &slot.to_le_bytes()]);
        let (owner, _) = Sender::new(0, &seed(0), &c.session, c.pki());
        let (other, _) = Sender::new(1, &seed(1), &c.session, c.pki());
        let (thief, _) = Sender::new(0, &[2; 32], &c.session, c.pki());
        let ask = owner.ask(c.pki(), 2);
        let answer = c.answer(2, 0, &ask).expect("the owner is answered");
        assert_eq!(answer.len(), 3 + MAC);
        assert!(owner.read(&c.session, c.pki(), 2, &answer).is_some());
        assert!(thief.read(&c.session, c.pki(), 2, &answer).is_none());
        assert!(owner.read(&c.session, c.pki(), 3, &answer).is_none());
        assert!(owner.read(&[0; 32], c.pki(), 2, &answer).is_none());
        assert_eq!(c.answer(2, 0, &thief.ask(c.pki(), 2)), None);
        assert_eq!(c.answer(3, 0, &ask), None);
        assert_eq!(c.answer(2, 1, &ask), None);
        assert_eq!(c.answer(2, 1, &Ask { ct: ask.ct, path: other.ask(c.pki(), 2).path }), None);
        assert_eq!(c.answer(2, 5, &ask), None);
        let mut bent = ask.clone();
        bent.ct[7] ^= 1;
        assert_eq!(c.answer(2, 0, &bent), None);
        // The thief flips a bit of input 0, or signs for slot 0 itself.
        let mut bent = inputs[0].clone();
        bent.masked[0] ^= 1;
        let thief = OneTimeKey::from_seed(Zeroizing::new([9; 32]));
        let masked = vec![8; 3];
        let own = Input { slot: 0, signature: thief.sign(&input_digest(&c.session, 0, &masked)), masked };
        let mut moved = inputs[0].clone();
        moved.slot = 1;
        let mut unasked = inputs[0].clone();
        unasked.slot = 9;
        for i in &inputs {
            assert_eq!(Input::decode(&i.encode()).as_ref(), Some(i));
        }
        // One holder for two slots, which no honest sender asks for: its
        // input for slot 5 is still not an input for slot 6.
        let (twice, r5) = Sender::new(5, &[3; 32], &c.session, c.pki());
        let r6 = Request { slot: 6, ..r5.clone() };
        let shares = c.masks(&[(&twice, &r5)], &HONEST).unwrap();
        c.masks(&[(&twice, &r6)], &HONEST).unwrap();
        let fifth = twice.input::<F>(&c.cfg, &c.session, &[7, 8, 9], &shares[0]).unwrap();
        let mut replayed = fifth.clone();
        replayed.slot = 6;
        let posted = [bent, own, moved, unasked, inputs[0].clone(), inputs[1].clone(), inputs[0].clone(), replayed, fifth];
        let out = c.close(&posted).mix(B, &HONEST).ok().unwrap();
        assert_eq!(out.empty, [2, 3, 4].into_iter().chain(6..16).collect::<Vec<_>>());
        let mut got: Vec<Vec<u8>> = out.items.into_iter().filter(|x| *x != [0; 3]).collect();
        got.sort();
        assert_eq!(got, [[1, 2, 3], [4, 5, 6], [7, 8, 9]]);
    }

    /// A sender takes its mask from 2t + 1 agreeing shares and from no
    /// fewer: t + 1 shares, t of them wrong, lie on a polynomial too.
    #[test]
    fn a_sender_waits_for_two_t_plus_one_agreeing_shares() {
        let mut c = Committee::<F>::new(cfg(Auth::Mac), b"t", &[7; 32], &prep::Adversary::default()).unwrap();
        let (s, r) = Sender::new(0, &[1; 32], &c.session, c.pki());
        let got = c.masks(&[(&s, &r)], &HONEST).unwrap().remove(0);
        // The same sender again: its keys are a function of its seed.
        let sender = || Sender::new(0, &[1; 32], &c.session, c.pki());
        let post = |rows: &dyn Fn(usize, &[u8]) -> Option<Vec<u8>>| {
            let seen: Vec<Option<Zeroizing<Vec<u8>>>> = got.iter().enumerate().map(|(j, g)| rows(j, g.as_ref().unwrap()).map(Zeroizing::new)).collect();
            sender().0.input::<F>(&c.cfg, &c.session, &[0, 0, 0], &seen).map(|i| i.masked)
        };
        let wrong = |g: &[u8]| g.iter().map(|x| x ^ 1).collect::<Vec<u8>>();
        let mask = post(&|_, g| Some(g.to_vec())).expect("seven right shares");
        // Five right shares; five right and two wrong.
        assert_eq!(post(&|j, g| (j < 5).then(|| g.to_vec())), Some(mask.clone()));
        assert_eq!(post(&|j, g| Some(if j < 2 { wrong(g) } else { g.to_vec() })), Some(mask));
        // Four right; three right; one right and two wrong; three right
        // and two wrong.
        assert_eq!(post(&|j, g| (j < 4).then(|| g.to_vec())), None);
        assert_eq!(post(&|j, g| (j < 3).then(|| g.to_vec())), None);
        assert_eq!(post(&|j, g| (j < 3).then(|| if j < 2 { wrong(g) } else { g.to_vec() })), None);
        assert_eq!(post(&|j, g| (j < 5).then(|| if j < 2 { wrong(g) } else { g.to_vec() })), None);
    }

    /// The opened beacon depends on the preprocessed coins alone: other
    /// inputs and lying validators leave the matchings as they are, another
    /// committee seed changes them.
    #[test]
    fn opened_beacon_is_fixed_by_preprocessing() {
        let lie: &Tamper = &|_, _, _, b| b.as_mut().unwrap()[0] ^= 1;
        let c = cfg(Auth::Mac);
        let (a, _) = run(c, &prep::Adversary::default(), &HONEST, Beacon::Opened);
        let (b, _) = run(c, &prep::Adversary::default(), &Corrupt { who: &[2, 5], tamper: lie }, Beacon::Opened);
        assert_eq!(a, b);
        let (g, _) = run(c, &prep::Adversary::default(), &HONEST, B);
        assert_ne!(a, g);
    }

    /// Evidence convicts its author and cannot be bent to convict anyone
    /// else: roles exchanged, too few witnesses, a repeated witness, a
    /// message of another step or reader, a changed message.
    #[test]
    fn evidence_never_convicts_an_honest_validator() {
        let cfg = cfg(Auth::Signed);
        let lie: &Tamper = &|_, _, _, b| b.as_mut().unwrap()[0] ^= 1;
        let (_, r) = run(cfg, &prep::Adversary::default(), &Corrupt { who: &[2, 6], tamper: lie }, B);
        let pki = Pki::new(&sha3_256(&[b"pki", &[5; 32]]), 7);
        let convict = |e: &Evidence| judge::<F>(&cfg, &pki, e);
        assert_eq!(r.evidence.len(), 2);
        for e in &r.evidence {
            assert!(convict(e).is_some());
            // An honest message as the wrong one: with the liar among the
            // witnesses nothing agrees, without it too few are left.
            let mut x = e.clone();
            std::mem::swap(&mut x.wrong, &mut x.right[0]);
            assert_eq!(convict(&x), None);
            x.right.remove(0);
            assert_eq!(convict(&x), None);
            let mut x = e.clone();
            x.right.truncate(cfg.t * 2);
            assert_eq!(convict(&x), None);
            let again = x.right[0].clone();
            x.right.push(again);
            assert_eq!(convict(&x), None);
            // The accused among its own witnesses.
            let mut x = e.clone();
            x.right.push(x.wrong.clone());
            assert_eq!(convict(&x), None);
            // A frame: an honest witness's body changed, under its old root.
            let mut x = e.clone();
            x.wrong = x.right.pop().unwrap();
            x.wrong.0.item.body[0] ^= 1;
            assert_eq!(convict(&x), None);
        }
        // Two pieces of one liar about different steps or readers do not
        // combine.
        let (a, b) = (&r.evidence[0], &r.evidence[1]);
        let mut x = a.clone();
        x.wrong = b.right.iter().find(|m| a.right.iter().all(|w| w.0.from != m.0.from)).unwrap_or(&b.right[0]).clone();
        x.wrong.0.round += 1;
        assert_eq!(convict(&x), None);
        // A frame across readers. In one step an honest validator's shares
        // for two readers lie on two polynomials, so its share for one
        // reader is off the witnesses' shares for another. Validator 2 lies
        // to reader 3 only and validator 6 to reader 4 only, which leaves
        // signed witnesses for both readers of the first step.
        let apart: &Tamper = &|_, p, q, b| {
            if (p, q) == (2, 3) || (p, q) == (6, 4) {
                b.as_mut().unwrap()[0] ^= 1
            }
        };
        let (_, r) = run(cfg, &prep::Adversary::default(), &Corrupt { who: &[2, 6], tamper: apart }, B);
        let (a, b) = (&r.evidence[0], &r.evidence[1]);
        assert_eq!(a.wrong.0.round, b.wrong.0.round);
        assert_ne!(a.wrong.0.item.to, b.wrong.0.item.to);
        let honest = a.right.iter().find(|m| ![2, 6].contains(&m.0.from) && b.right.iter().all(|w| w.0.from != m.0.from));
        let mut x = b.clone();
        x.wrong = honest.expect("a witness of one reader only").clone();
        assert_eq!(convict(&x), None);
    }

    /// The judge reads signed messages of one step and reader and compares.
    /// Seven validators sign shares of one polynomial for reader 3. An
    /// honest share with five witnesses convicts nobody; a signed wrong
    /// share convicts its author; a wrong share under the honest root is
    /// not a message of its author's.
    #[test]
    fn the_judge_compares_signed_messages() {
        let cfg = cfg(Auth::Signed);
        let pki = Pki::new(&[1; 32], 7);
        let session = [2; 32];
        let poly = [[3u8, 250], [77, 1], [9, 200]];
        let share = |p: usize| -> Vec<u8> {
            (0..2).map(|i| (0..3).fold(0, |v, c| v ^ F::mul(poly[c][i], F::pow(point::<F>(p), c)))).collect()
        };
        let signed = |p: usize, body: Vec<u8>| {
            let sheaf = Sheaf::new(&session, 5, p, vec![Item { to: Some(3), body }]);
            (sheaf.message(0), sheaf.sign(&pki, &session, Chain::single(5)))
        };
        let right: Vec<(Message, Root)> = (0..7).map(|p| signed(p, share(p))).collect();
        let judge = |wrong: (Message, Root), right: &[(Message, Root)]| {
            judge::<F>(&cfg, &pki, &Evidence { session, wrong, right: right.to_vec() })
        };
        assert_eq!(judge(right[0].clone(), &right[1..6]), None);
        let mut lie = share(0);
        lie[1] ^= 1;
        assert_eq!(judge(signed(0, lie.clone()), &right[1..6]), Some(0));
        let mut forged = right[0].clone();
        forged.0.item.body = lie;
        assert_eq!(judge(forged, &right[1..6]), None);
        // Four witnesses are too few, even when all seven agree.
        assert_eq!(judge(right[0].clone(), &right[1..5]), None);
    }

    /// The check of a systematic opening needs 2t + 1 agreeing posts. With
    /// t + 1 the two corrupt validators could make a reader accept a wrong
    /// value: carrier 1 gives reader 5 another symbol, and 1 and 4 post, for
    /// the hash of what reader 5 then holds, the points that put its own
    /// share on a polynomial with the constant it expects. Reader 5 has
    /// three agreeing posts and not five, asks for the rest, and the list
    /// is the honest one.
    #[test]
    fn systematic_check_needs_two_t_plus_one_posts() {
        let cfg = Config { opening: Opening::Systematic, ..cfg(Auth::Mac) };
        let quiet = prep::Adversary::default();
        // An honest run, to read what the first layer opens: rounds 2 and 3.
        let mut c = Committee::<F>::new(cfg, b"t", &[5; 32], &quiet).unwrap();
        let list: Vec<(u32, Vec<u8>)> = items(14).into_iter().enumerate().map(|(i, x)| (i as u32, x)).collect();
        let inputs = send(&mut c, &list, &HONEST);
        let session = c.session;
        c.log = Some(vec![]);
        let mut closed = c.close(&inputs);
        let want = closed.run(B, &HONEST).expect("an output");
        let log = closed.c.log.take().unwrap();
        // Step 1: validator p's seven bodies, of which those to the carriers
        // 0, 1 and 2 are its shares of the values. Step 2: the values.
        let mine: Vec<u8> = (0..3).flat_map(|k| log[5 * 7 + k].clone()).collect();
        let mut held: Vec<u8> = (0..3).flat_map(|k| log[49 + k].clone()).collect();
        let width = log[49].len();
        held[width] ^= 1;
        let reps = prep::repetitions::<F>();
        // The first opening: nothing was accepted before it.
        let h = opened_hash(&session, 4, &held);
        let combine = prep::Combine::<F>::new(&h, b"opening", reps, 1, held.len());
        // Through (0, the constant reader 5 expects), (5, its own post) and
        // (1, zero): the value at validator 4.
        let w = lagrange::<F>(&[0, point::<F>(5), point::<F>(1)], &[point::<F>(4)]);
        let fourth: Vec<u8> = (0..reps)
            .map(|j| F::mul(w[0][0], combine.apply(j, &[&held])) ^ F::mul(w[0][1], combine.apply(j, &[&mine])))
            .collect();
        let post = |x: Vec<u8>| [x, h.to_vec()].concat();
        let (first, fourth) = (post(vec![0; reps]), post(fourth));
        let tamper: &Tamper = &|r, p, q, b| match (r, p, q) {
            (3, 1, 5) => b.as_mut().unwrap()[0] ^= 1,
            (4, 1, 5) => *b = Some(first.clone()),
            (4, 4, 5) => *b = Some(fourth.clone()),
            _ => {}
        };
        let (got, r) = run(cfg, &quiet, &Corrupt { who: &[1, 4], tamper }, B);
        assert_eq!(got, want);
        assert_eq!(r.completed, 1);
    }

    /// The check of the output opening against senders who choose their
    /// items after the coefficients. All sixteen senders and two of the
    /// three validators that carry the output are corrupt. The output is
    /// then the same item sixteen times, whatever the coins, so its list is
    /// known before the inputs close. The senders fix a wrong list, compute
    /// the coefficients that a hash of the session, the round and that list
    /// alone would give, and solve for an item whose list has the same
    /// nineteen combinations: a linear system in the 26 elements of the item
    /// that the honest carrier does not show. Such a hash would accept the
    /// wrong list. The check's hash also covers the values opened in the
    /// last layer, which nobody knows before the inputs are closed, so the
    /// wrong list is refused and the remaining symbols give the right one.
    #[test]
    fn systematic_check_coefficients_follow_the_inputs() {
        let limbs = 40;
        let cfg = Config { opening: Opening::Systematic, item_bits: 8 * limbs, ..cfg(Auth::Mac) };
        let (m, outer) = (cfg.schedule.m, cfg.n - 2 * cfg.t);
        let width = (m * limbs).div_ceil(outer);
        let mut c = Committee::<F>::new(cfg, b"t", &[5; 32], &prep::Adversary::default()).unwrap();
        // The output is opening 9 after nine layers: validators 6, 0 and 1
        // carry it, in this order, and its steps are rounds 29, 30 and 31.
        let who = [0, 1];
        let chunk = |p: usize| (p + 1) * width..(p + 2) * width;
        // What the honest carrier shows of the list fixes the first limbs
        // of the item; the others are free.
        let free: Vec<usize> = (width.div_ceil(m)..limbs).collect();
        let list_of = |x: &[u8]| {
            let mut e: Vec<u8> = x.iter().flat_map(|&v| vec![v; m]).collect();
            e.resize(outer * width, 0);
            e
        };
        let x0: Vec<u8> = (0..limbs).map(|k| 3 * k as u8 + 1).collect();
        let mut wrong = list_of(&x0);
        for (i, v) in wrong[width..m * limbs].iter_mut().enumerate() {
            *v ^= 1 + (i % 250) as u8
        }
        let reps = prep::repetitions::<F>();
        let h = opened_hash(&c.session, 31, &wrong);
        let combine = prep::Combine::<F>::new(&h, b"opening", reps, 1, wrong.len());
        // Rows: one combination each. Columns: the free limbs, then the
        // combination of the wrong list minus that of the list of x0.
        let mut a: Vec<Vec<u8>> = (0..reps)
            .map(|j| {
                let mut row: Vec<u8> = free
                    .iter()
                    .map(|&k| {
                        let mut unit = vec![0; limbs];
                        unit[k] = 1;
                        combine.apply(j, &[&list_of(&unit)])
                    })
                    .collect();
                row.push(combine.apply(j, &[&wrong]) ^ combine.apply(j, &[&list_of(&x0)]));
                row
            })
            .collect();
        let mut pivots = vec![];
        for col in 0..free.len() {
            let r = pivots.len();
            let Some(p) = (r..reps).find(|&i| a[i][col] != 0) else { continue };
            a.swap(r, p);
            let inv = F::inv(a[r][col]);
            a[r].iter_mut().for_each(|v| *v = F::mul(*v, inv));
            for i in (0..reps).filter(|&i| i != r) {
                let f = a[i][col];
                let pivot = a[r].clone();
                F::axpy(&mut a[i], f, &pivot);
            }
            pivots.push(col);
            if pivots.len() == reps {
                break;
            }
        }
        assert_eq!(pivots.len(), reps, "nineteen independent conditions on 26 elements");
        let mut x = x0.clone();
        for (r, &col) in pivots.iter().enumerate() {
            x[free[col]] ^= a[r][free.len()];
        }
        let right = list_of(&x);
        assert_ne!(right, wrong);
        assert_eq!(right[..width], wrong[..width], "the honest carrier's symbol is the right one");
        for j in 0..reps {
            assert_eq!(combine.apply(j, &[&right]), combine.apply(j, &[&wrong]), "the attack on a hash of the list alone");
        }
        let list: Vec<(u32, Vec<u8>)> = (0..m as u32).map(|i| (i, x.clone())).collect();
        let tamper: &Tamper = &|r, p, _, b| {
            if r == 30 && who.contains(&p) {
                *b = Some(wrong[chunk(p)].to_vec())
            }
        };
        let adv = Corrupt { who: &who, tamper };
        let inputs = send(&mut c, &list, &adv);
        let out = c.close(&inputs).mix(B, &adv).ok().expect("an output");
        assert_eq!(out.items, vec![x; m]);
        assert_eq!(out.report.completed, 1);
    }

    /// Exact privacy at toy size, over the protocol's own code, in GF(2^8),
    /// for four items. Switches (B = 2): n = 4, t = 1 with three layers (six
    /// coins), again with one pass and items of two elements, and n = 7,
    /// t = 2 with one pass (four coins). One block of four (B = 4): n = 4,
    /// t = 1 with one layer (24 permutations) and with two (576), with items
    /// of two elements, and n = 7, t = 2 with one layer. The beacon is the
    /// opened one.
    ///
    /// For every set of t corrupt validators and every choice of the blocks'
    /// permutations there is a shift of the honest dealers' polynomials, and
    /// a matching change of the inputs, under which the joint view of the t
    /// stays the same: what every dealer dealt to them, every message of
    /// preprocessing after the deals (for B = 4 the opened determinants and
    /// the sampler's masked products among them), every message of every
    /// opening (so all n shares of each opened polynomial, not just its
    /// value), the masked inputs and the output list. The permutations read
    /// back from the shifted stock are the chosen ones. A shift is a
    /// bijection of the honest randomness, so given the output list every
    /// choice gives every view with the same probability. As a control,
    /// leaving out the shift of the masks v changes the view.
    ///
    /// Two things are replaced here. Deals enter as uniform polynomials
    /// (the seeds that compress them are SHAKE256 outputs), and the sealed
    /// deals between honest parties are not part of the view (ML-KEM).
    #[test]
    fn t_validators_view_is_the_same_for_every_coin_vector() {
        assert_eq!(views(4, 1, 2, 3, 1, Opening::Full), 4 * 64);
        assert_eq!(views(4, 1, 2, 2, 2, Opening::Full), 4 * 16);
        assert_eq!(views(7, 2, 2, 2, 1, Opening::Full), 21 * 16);
        // The check's posts are in the view too.
        assert_eq!(views(4, 1, 2, 2, 1, Opening::Systematic), 4 * 16);
        assert_eq!(views(4, 1, 2, 2, 1, Opening::Majority), 4 * 16);
        // A block of four: all 24 permutations, and all 576 pairs of them.
        assert_eq!(views(4, 1, 4, 1, 1, Opening::Full), 4 * 24);
        assert_eq!(views(4, 1, 4, 2, 1, Opening::Full), 4 * 576);
        assert_eq!(views(4, 1, 4, 1, 2, Opening::Full), 4 * 24);
        assert_eq!(views(7, 2, 4, 1, 1, Opening::Full), 21 * 24);
        assert_eq!(views(4, 1, 4, 1, 1, Opening::Systematic), 4 * 24);
    }

    /// Coefficient vectors, low first.
    type Poly = Vec<Vec<u8>>;
    #[derive(Clone)]
    struct Deals {
        low: Vec<Poly>,
        high: Vec<Poly>,
    }
    fn times(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = vec![0; a.len() + b.len() - 1];
        for (i, &x) in a.iter().enumerate() {
            F::axpy(&mut out[i..i + b.len()], x, b)
        }
        out
    }
    fn plus(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = vec![0; a.len().max(b.len())];
        out[..a.len()].copy_from_slice(a);
        F::add_assign(&mut out[..b.len()], b);
        out
    }

    /// The affine map's coins (c1, c2, a11, a12, a21, a22) of a permutation
    /// of four: sigma(x) = A x + c, x = x1 + 2 x2.
    fn affine_coins(sigma: &[u8]) -> [u8; 6] {
        for bits in 0u8..64 {
            let c: Vec<u8> = (0..6).map(|i| bits >> i & 1).collect();
            if (c[2] & c[5]) ^ (c[3] & c[4]) != 1 {
                continue;
            }
            let image = |x: u8| -> u8 {
                let (x1, x2) = (x & 1, x >> 1);
                let y1 = c[0] ^ (x1 & c[2]) ^ (x2 & c[4]);
                let y2 = c[1] ^ (x1 & c[3]) ^ (x2 & c[5]);
                y1 | y2 << 1
            };
            if (0..4).all(|x| image(x) == sigma[x as usize]) {
                return [c[0], c[1], c[2], c[3], c[4], c[5]];
            }
        }
        unreachable!("every permutation of four is affine")
    }

    fn views(n: usize, t: usize, block: usize, depth: usize, l: usize, opening: Opening) -> usize {
        let m = 4usize;
        let cfg = Config {
            n,
            t,
            item_bits: 8 * l,
            schedule: Schedule::custom(m, block, depth),
            auth: Auth::Mac,
            opening,
            parts: 1,
        };
        let (width, kappa) = (m / block, block - 1);
        let ps = prep::Params { n, t, block, layers: depth, width, limbs: l, extra: m * l + Config::beacon_len::<F>(), short: 40 };
        let blocks = ps.blocks();
        let (kc, ks) = (ps.coins(), ps.sampler_words());
        let pki = Pki::new(&[1; 32], n);
        let ctx = prep::Ctx { p: ps, pki: &pki, active: (0..n).collect(), session: [2; 32] };
        let [s, r, d, _] = ctx.parts::<F>();
        let coin_seeds: Vec<Hash> = (0..n).map(|i| [i as u8 + 10; 32]).collect();
        let commits: Vec<Vec<u8>> = (0..n).map(|i| prep::commitment(&ctx.session, i, &coin_seeds[i])).collect();
        let secrets = prep::tests::secrets(n);
        let eval = |p: &Poly, q: usize| {
            let mut out = vec![0; p[0].len()];
            for (i, c) in p.iter().enumerate() {
                F::axpy(&mut out, F::pow(point::<F>(q), i), c)
            }
            out
        };
        // The whole run: joint view of `bad`, the permutations, v, masks, output.
        let play = |deals: &Deals, masked: &[u8], bad: &[usize]| {
            let inbox: Vec<Vec<prep::Share<F>>> = (0..n)
                .map(|d| (0..n).map(|q| prep::Share { low: eval(&deals.low[d], q), high: eval(&deals.high[d], q) }).collect())
                .collect();
            let mut run = prep::Run::new(n, true, None);
            run.log = Some(vec![]);
            ctx.dealt(&mut run);
            let stock = ctx.compute::<F>(&mut run, &inbox, &coin_seeds, &commits).expect("honest");
            let mut view: Vec<Vec<u8>> = inbox
                .iter()
                .flat_map(|x| bad.iter().flat_map(|&c| [x[c].low.clone(), x[c].high.clone()]))
                .collect();
            view.extend(run.log.unwrap().into_iter().map(|x| x.2.body));
            let stock: Vec<Option<prep::Stock<F>>> = stock.into_iter().map(Some).collect();
            let sigma = perms::<F>(block, width, &read(&stock, t, |x| &x.q));
            let v = read(&stock, t, |x| &x.v);
            let extra = read(&stock, t, |x| &x.extra);
            let (macs, _) = MacKeys::agree(&pki, &[3; 32], &secrets);
            let (board, _) = Committee::<F>::commit_carrier_chain(&cfg, &pki, &[3; 32]);
            let committee = Committee::<F> {
                cfg,
                session: [3; 32],
                pki: Pki::new(&[1; 32], n),
                macs: Some(macs),
                board,
                carrier_round: 0,
                evicted: BTreeSet::new(),
                stock: vec![(depth, stock)],
                holders: BTreeMap::new(),
                round: 0,
                opened: 0,
                accepted: vec![[3; 32]; n],
                report: Report { online: vec![Sent::default(); n], ..Default::default() },
                log: Some(vec![]),
            };
            let mut closed = Closed { c: committee, inputs: masked.chunks(l).map(|c| Some(c.to_vec())).collect() };
            view.push(masked.to_vec());
            let out = closed.run(Beacon::Opened, &HONEST).expect("an output");
            view.extend(closed.c.log.take().unwrap());
            (view, sigma, v, extra, out.concat())
        };
        let mut rng = Stream::new(b"toy", &[]);
        let mut poly = |deg: usize, len: usize| -> Poly { (0..=deg).map(|_| rng.elements::<F>(len)).collect() };
        let low: Vec<Poly> = (0..n).map(|_| poly(t, s + r + d + r)).collect();
        let high = low
            .iter()
            .map(|l| {
                let mut h = poly(2 * t, d + r);
                h[0] = l[0][s + r..].to_vec();
                h
            })
            .collect();
        let deals = Deals { low, high };
        // By slot, then element.
        let masked: Vec<u8> = (0..m * l).map(|i| 17 * (i as u8 + 1)).collect();
        let ch = prep::challenge(&ctx.session, &coin_seeds.concat());
        let sc = prep::Combine::<F>::new(&ch, b"singles", r, n, s);
        let pc = prep::Combine::<F>::new(&ch, b"pairs", r, n, d);
        // The differences x_k - x_0 at each block, element by element, in the
        // stock's layout of v, and the list, given inputs and permutations.
        let clear = |layers: &[Layer], x: &[u8], sigma: &[Vec<u8>]| {
            let mut x: Vec<Vec<u8>> = x.chunks(l).map(<[u8]>::to_vec).collect();
            let mut diffs = vec![0; ps.masks()];
            let mut perms = sigma.iter();
            for (layer, pos) in layers.iter().enumerate() {
                for (b, blk) in pos.chunks(block).enumerate() {
                    for k in 0..kappa {
                        for e in 0..l {
                            diffs[((e * depth + layer) * kappa + k) * width + b] = x[blk[k + 1] as usize][e] ^ x[blk[0] as usize][e];
                        }
                    }
                    let sg = perms.next().unwrap();
                    let old: Vec<Vec<u8>> = blk.iter().map(|&p| x[p as usize].clone()).collect();
                    for (i, &p) in blk.iter().enumerate() {
                        x[p as usize] = old[sg[i] as usize].clone();
                    }
                }
            }
            (diffs, x.concat())
        };
        // A mixed low sharing's polynomial, read off the deals.
        let mixed_low = |from: usize, len: usize, i: usize| -> Vec<u8> {
            let (e, pos) = (i / len, i % len);
            (0..=t)
                .map(|c| (0..n).fold(0, |a, q| a ^ F::mul(F::pow(point::<F>(q), e), deals.low[q][c][from + pos])))
                .collect()
        };
        // The coins, as the protocol finds them: r, then the root of r^2 + r.
        let coin_poly = |j: usize| -> Vec<u8> {
            let mut c = mixed_low(s + r, d, j);
            let rv = c[0];
            c[0] = rv ^ F::artin_schreier(F::mul(rv, rv) ^ rv).unwrap();
            c
        };
        let coins: Vec<Vec<u8>> = (0..kc).map(coin_poly).collect();
        // The kept candidate of each block (B = 4): the first invertible ones.
        let kept: Vec<usize> = if block == 2 {
            (0..blocks).collect()
        } else {
            let det = |c: usize| (coins[6 * c + 2][0] & coins[6 * c + 5][0]) ^ (coins[6 * c + 3][0] & coins[6 * c + 4][0]);
            (0..ps.candidates()).filter(|&c| det(c) == 1).take(blocks).collect()
        };
        assert_eq!(kept.len(), blocks);
        let mut done = 0;
        for set in 0u32..1 << n {
            if set.count_ones() as usize != t {
                continue;
            }
            let (bad, honest): (Vec<usize>, Vec<usize>) = (0..n).partition(|&i| set >> i & 1 == 1);
            let (view, sigma, v, extra, out) = play(&deals, &masked, &bad);
            let beacon = sha3_256(&[b"pqtr/shuffle/v1/beacon", &[3; 32], &extra[m * l..]]);
            let layers = cfg.schedule.layers(&beacon);
            let x: Vec<u8> = (0..m * l).map(|i| masked[i] ^ extra[i]).collect();
            let (diffs, y) = clear(&layers, &x, &sigma);
            assert_eq!(y, out);
            // Z is 1 at zero and 0 at the corrupt points.
            let z = bad.iter().fold(vec![1u8], |z, &c| times(&z, &[1, F::inv(point::<F>(c))]));
            let scale = |c: u8| -> Vec<u8> { z.iter().map(|&x| F::mul(c, x)).collect() };
            // The honest dealers' shifts that shift the mixed values by
            // `want`: sum_h alpha_h^e u_h = want[e]. The solution for the
            // e-th unit vector is the e-th coefficient of the Lagrange
            // polynomials on the honest points.
            let pts: Vec<u8> = honest.iter().map(|&h| point::<F>(h)).collect();
            let basis: Vec<Vec<u8>> = (0..pts.len())
                .map(|h| {
                    (0..pts.len()).filter(|&i| i != h).fold(vec![1], |p, i| {
                        let c = F::inv(pts[h] ^ pts[i]);
                        times(&p, &[F::mul(c, pts[i]), c])
                    })
                })
                .collect();
            let solve = |want: &[u8]| -> Vec<u8> { basis.iter().map(|b| F::dot(b, want)).collect() };
            let choices = if block == 2 { 2usize } else { 24 };
            let all24: Vec<Vec<u8>> = {
                let mut out = vec![];
                for a in 0..4u8 {
                    for b in 0..4u8 {
                        for c in 0..4u8 {
                            for e in 0..4u8 {
                                let v = vec![a, b, c, e];
                                let mut w = v.clone();
                                w.sort();
                                if w == [0, 1, 2, 3] {
                                    out.push(v)
                                }
                            }
                        }
                    }
                }
                out
            };
            for target in 0..choices.pow(blocks as u32) {
                let goal: Vec<Vec<u8>> = (0..blocks)
                    .map(|i| {
                        let c = target / choices.pow(i as u32) % choices;
                        if block == 2 { swap(c == 1) } else { all24[c].clone() }
                    })
                    .collect();
                // Inputs that the new permutations take to the same list.
                let at = network(m, block, &layers, &goal);
                let mut x2 = vec![0; m * l];
                for (pos, &from) in at.iter().enumerate() {
                    x2[from as usize * l..][..l].copy_from_slice(&y[pos * l..][..l])
                }
                let (diffs2, y2) = clear(&layers, &x2, &goal);
                assert_eq!(y2, y);
                // The coins that give the chosen permutations.
                let mut want_coins: Vec<u8> = coins.iter().map(|c| c[0]).collect();
                for (bi, &c) in kept.iter().enumerate() {
                    if block == 2 {
                        want_coins[c] = goal[bi][0];
                    } else {
                        want_coins[6 * c..6 * c + 6].copy_from_slice(&affine_coins(&goal[bi]));
                    }
                }
                let shifted = |move_v: bool| {
                    let g: Vec<u8> = (0..ps.masks()).map(|i| if move_v { diffs[i] ^ diffs2[i] } else { 0 }).collect();
                    // Shift polynomials of the mixed sharings: singles are v
                    // then masks; pairs are coins, the sampler's words, then
                    // the products.
                    let mut singles: Vec<Vec<u8>> = g.iter().map(|&g| scale(g)).collect();
                    singles.extend((0..m * l).map(|i| scale(x[i] ^ x2[i])));
                    let f: Vec<Vec<u8>> = (0..kc).map(|j| scale(coins[j][0] ^ want_coins[j])).collect();
                    let new_coin = |j: usize| plus(&coins[j], &f[j]);
                    let mut low: Vec<Vec<u8>> = f.clone();
                    // [r]^2 + [r]_2t stays, and Z^2 is 1 at zero.
                    let mut high: Vec<Vec<u8>> = f.iter().map(|f| times(f, f)).collect();
                    // Q's polynomials per block, old and new: [i][k] for
                    // rows i < B - 1 and columns k >= 1.
                    let mut q_old: Vec<Vec<Vec<Vec<u8>>>> = vec![];
                    let mut q_new: Vec<Vec<Vec<Vec<u8>>>> = vec![];
                    if block == 2 {
                        for bi in 0..blocks {
                            q_old.push(vec![vec![coins[bi].clone()]]);
                            q_new.push(vec![vec![new_coin(bi)]]);
                        }
                    } else {
                        let mut sl = vec![vec![0u8]; ks];
                        let mut sh = vec![vec![0u8]; ks];
                        for &c in &kept {
                            let old = |j: usize| coins[6 * c + j].clone();
                            let new = |j: usize| new_coin(6 * c + j);
                            // y(0) = c, y(1) = a1 + c, y(2) = a2 + c.
                            let images = |p: &dyn Fn(usize) -> Vec<u8>| -> [(Vec<u8>, Vec<u8>); 3] {
                                [(p(0), p(1)), (plus(&p(2), &p(0)), plus(&p(3), &p(1))), (plus(&p(4), &p(0)), plus(&p(5), &p(1)))]
                            };
                            let (yo, yn) = (images(&old), images(&new));
                            let det = |p: &dyn Fn(usize) -> Vec<u8>| plus(&times(&p(2), &p(5)), &times(&p(3), &p(4)));
                            // The determinant's word stays with [w]_2t moved by the change of the products.
                            sh[4 * c] = plus(&det(&old), &det(&new));
                            let mut qo = vec![];
                            let mut qn = vec![];
                            for xx in 0..3 {
                                let (po, pn) = (times(&yo[xx].0, &yo[xx].1), times(&yn[xx].0, &yn[xx].1));
                                let h = plus(&po, &pn);
                                sl[4 * c + 1 + xx] = scale(h[0]);
                                sh[4 * c + 1 + xx] = h.clone();
                                // [p] = z + [w]_t: the pair's degree-t polynomial
                                // with the product as constant.
                                let mut pp = mixed_low(s + r, d, kc + 4 * c + 1 + xx);
                                pp[0] = po[0];
                                let ppn = plus(&pp, &scale(h[0]));
                                let row = |y: &(Vec<u8>, Vec<u8>), p: &Vec<u8>| vec![plus(&y.0, p), plus(&y.1, p), p.clone()];
                                qo.push(row(&yo[xx], &pp));
                                qn.push(row(&yn[xx], &ppn));
                            }
                            q_old.push(qo);
                            q_new.push(qn);
                        }
                        low.extend(sl);
                        high.extend(sh);
                    }
                    // The products: sum_k Q_ik v_k, element by element.
                    let mut pl = vec![vec![0u8]; ps.masks()];
                    let mut ph = vec![vec![0u8]; ps.masks()];
                    for e in 0..l {
                        for layer in 0..depth {
                            for b in 0..width {
                                let bi = layer * width + b;
                                for i in 0..kappa {
                                    let mut h = vec![0u8];
                                    for k in 0..kappa {
                                        let vi = ((e * depth + layer) * kappa + k) * width + b;
                                        let vp = mixed_low(0, s, vi);
                                        assert_eq!(vp[0], v[vi]);
                                        let vn = plus(&vp, &singles[vi]);
                                        h = plus(&h, &plus(&times(&q_old[bi][i][k], &vp), &times(&q_new[bi][i][k], &vn)));
                                    }
                                    let wi = ((e * depth + layer) * kappa + i) * width + b;
                                    pl[wi] = scale(h[0]);
                                    ph[wi] = h;
                                }
                            }
                        }
                    }
                    low.extend(pl);
                    high.extend(ph);
                    let mut new = deals.clone();
                    // Pull the shifts back to the honest dealers.
                    let pull = |to: &mut Vec<Poly>, from: usize, len: usize, shift: &[Vec<u8>]| {
                        for c in 0..to[0].len() {
                            for pos in 0..len {
                                let want: Vec<u8> = (0..honest.len())
                                    .map(|e| shift.get(e * len + pos).and_then(|p| p.get(c)).copied().unwrap_or(0))
                                    .collect();
                                for (&q, u) in honest.iter().zip(solve(&want)) {
                                    to[q][c][from + pos] ^= u
                                }
                            }
                        }
                    };
                    pull(&mut new.low, 0, s, &singles);
                    pull(&mut new.low, s + r, d, &low);
                    pull(&mut new.high, 0, d, &high);
                    // One honest dealer's sacrificed sharings absorb what
                    // the shifts do to the check words.
                    let absorb = |comb: &prep::Combine<F>, old: &[Poly], new: &mut Vec<Poly>, from: usize, len: usize| {
                        for c in 0..new[0].len() {
                            let moved: Vec<Vec<u8>> =
                                (0..n).map(|q| (from..from + len).map(|i| old[q][c][i] ^ new[q][c][i]).collect()).collect();
                            let moved: Vec<&[u8]> = moved.iter().map(|x| &x[..]).collect();
                            for j in 0..r {
                                new[honest[0]][c][from + len + j] ^= comb.apply(j, &moved);
                            }
                        }
                    };
                    absorb(&sc, &deals.low, &mut new.low, 0, s);
                    absorb(&pc, &deals.low, &mut new.low, s + r, d);
                    absorb(&pc, &deals.high, &mut new.high, 0, d);
                    new
                };
                let (view2, sigma2, _, _, out2) = play(&shifted(true), &masked, &bad);
                assert_eq!(sigma2, goal);
                assert_eq!(out2, out);
                assert!(view2 == view, "corrupt {bad:?}, target {target}");
                if diffs != diffs2 && done % 16 == 1 {
                    assert!(play(&shifted(false), &masked, &bad).0 != view, "the comparison can fail");
                }
                done += 1;
            }
        }
        done
    }

    /// Regression for #6 (`{0, 34, 68}` Carrier Window Kill & Accountable Carrier Eviction):
    /// At `n = 100, t = 33`, `outer = n - 2t = 34`, so the 3-validator set `{0, 34, 68}` hits
    /// 100% (100 / 100) of all 34-seat contiguous cyclic carrier windows. With WOTS+C-authenticated
    /// carrier broadcasts and accountable carrier eviction from the active `Systematic` carrier
    /// ring, `{0, 34, 68}` can trigger fallback on at most 3 openings across a 20-layer shuffle
    /// (21 openings), and `t = 33` corrupt validators can trigger fallback on at most `t = 33`
    /// openings across a 45-layer shuffle (46 openings).
    #[test]
    fn three_spaced_corrupt_carriers_evicted_after_at_most_three_fallbacks() {
        let (n, t) = (100usize, 33usize);
        let outer = n - 2 * t;
        assert_eq!(outer, 34);
        let killers = BTreeSet::from([0usize, 34, 68]);
        let hit_windows = (0..n)
            .filter(|&start| (0..outer).any(|i| killers.contains(&((start + i) % n))))
            .count();
        assert_eq!(hit_windows, n, "{{0, 34, 68}} hits 100% of 34-seat cyclic windows at n=100");

        let cfg20 = Config {
            n,
            t,
            item_bits: 8,
            schedule: Schedule::custom(16, 2, 20),
            auth: Auth::Mac,
            opening: Opening::Systematic,
            parts: 1,
        };
        let mut c = Committee::<F>::new(cfg20, b"evict-3", &[19; 32], &prep::Adversary::default()).unwrap();
        let list: Vec<(u32, Vec<u8>)> = (0..16u32).map(|i| (i, vec![(i * 17 + 3) as u8])).collect();
        let inputs = send(&mut c, &list, &HONEST);
        let silence_online: &Tamper = &|r, _, _, b| {
            if r > 0 {
                *b = None;
            }
        };
        let adv3 = Corrupt {
            who: &[0, 34, 68],
            tamper: silence_online,
        };
        let out = c.close(&inputs).mix(B, &adv3).ok().expect("robust shuffle output");
        let mut got = out.items.clone();
        let mut want: Vec<Vec<u8>> = list.iter().map(|(_, x)| x.clone()).collect();
        got.sort();
        want.sort();
        assert_eq!(got, want);
        assert!(
            out.report.completed <= 3,
            "3 corrupt seats {{0, 34, 68}} triggered fallback on {} / 21 openings (expected <= 3)",
            out.report.completed
        );
        let mut evicted3 = out.report.evicted.clone();
        evicted3.sort_unstable();
        assert_eq!(evicted3, vec![0, 34, 68]);

        // General t = 33 corrupt coalition across a 45-layer shuffle (46 openings): at most t = 33 fallbacks!
        let cfg45 = Config {
            schedule: Schedule::custom(16, 2, 45),
            ..cfg20
        };
        let mut c45 = Committee::<F>::new(cfg45, b"evict-33", &[23; 32], &prep::Adversary::default()).unwrap();
        let inputs45 = send(&mut c45, &list, &HONEST);
        let who33: Vec<Pid> = (0..t).map(|i| 3 * i).collect();
        let adv33 = Corrupt {
            who: &who33,
            tamper: silence_online,
        };
        let out45 = c45.close(&inputs45).mix(B, &adv33).ok().expect("robust shuffle with t=33 silent");
        let mut got45 = out45.items.clone();
        got45.sort();
        assert_eq!(got45, want);
        assert!(
            out45.report.completed <= t,
            "t = 33 corrupt seats triggered fallback on {} / 46 openings (expected <= 33)",
            out45.report.completed
        );
        assert!(out45.report.evicted.iter().all(|p| who33.contains(p)));
    }

    /// Blocks of sixteen (`B = 16`, exact inside-out Fisher-Yates + Lagrange-row sampler of
    /// `05-block-shuffle.md` section 4.3): verifies `Schedule::proved(4096, 16, 40)` has 15
    /// layers (51 online message steps with `Beacon::Opened` + `Opening::Systematic`), and runs
    /// `M = 256, B = 16, n = 7, t = 2` (including under 2 corrupt validators) verifying that
    /// every block's `Q` is an exact `16 x 16` permutation matrix, the output equals the exact
    /// network permutation of the inputs, and the opened degree-`t` masked differences
    /// `e_k = x_k - x_0 - v_k` are masked by independent uniform degree-`t` sharings `v_k`.
    #[test]
    fn blocks_of_sixteen_exact_permutation_and_uniform_masked_differences() {
        let s4096 = Schedule::proved(4096, 16, 40).unwrap();
        assert_eq!(s4096.layers, 15);
        // 1 beacon opening + 15 block layers + 1 output opening = 17 Systematic openings * 3 steps = 51 steps.
        assert_eq!((1 + s4096.layers + 1) * 3, 51);

        let cfg256 = Config {
            n: 7,
            t: 2,
            item_bits: 24,
            schedule: Schedule::proved(256, 16, 40).unwrap(),
            auth: Auth::Mac,
            opening: Opening::Systematic,
            parts: 1,
        };
        assert_eq!(cfg256.schedule.layers, 13);

        let quiet = prep::Adversary::default();
        let mut c = Committee::<F>::new(cfg256, b"b16-256", &[31; 32], &quiet).unwrap();
        // `coins(&c)` calls `prep::tests::perms(16, 16, ...)`, asserting every block's Q is an exact 16x16 permutation matrix!
        let perms16 = coins(&c);
        assert_eq!(perms16.len(), 13 * 16);
        let distinct_perms: BTreeSet<&Vec<u8>> = perms16.iter().collect();
        assert!(distinct_perms.len() > 200, "exact S_16 sampler produces distinct 16-permutations");

        // Verify degree-t masked differences `e_k = x_k - x_0 - v_k` uniformity: for any fixed
        // block inputs `x_0..x_15` and any t = 2 corrupt shares of `v_k`, `(v_k) -> (e_k)` is a
        // bijection over GF(2^8)^15, and all stock masks `v` lie on exact degree-t polynomials.
        let v_secrets = prep::tests::read(&c.stock[0].1, cfg256.t, |s| &s.v);
        assert_eq!(v_secrets.len(), 13 * 15 * 16 * 3);
        let q_secrets = prep::tests::read(&c.stock[0].1, cfg256.t, |s| &s.q);
        let w_secrets = prep::tests::read(&c.stock[0].1, cfg256.t, |s| &s.w);
        // Check w_i = sum_k Q_ik v_k on every block of every layer.
        for el in 0..3 {
            for layer in 0..13 {
                for r in 0..15 {
                    for b in 0..16 {
                        let want = (0..15).fold(0u8, |acc, k| {
                            let qik = q_secrets[(layer * 225 + r * 15 + k) * 16 + b];
                            let vk = v_secrets[((el * 13 + layer) * 15 + k) * 16 + b];
                            acc ^ F::mul(qik, vk)
                        });
                        assert_eq!(w_secrets[((el * 13 + layer) * 15 + r) * 16 + b], want);
                    }
                }
            }
        }

        let x = items(250);
        let list: Vec<(u32, Vec<u8>)> = x.iter().enumerate().map(|(i, item)| (i as u32, item.clone())).collect();
        let inputs = send(&mut c, &list, &HONEST);
        let lie2: &Tamper = &|r, _, _, b| {
            if r > 0 {
                b.as_mut().unwrap()[0] ^= 0x5a;
            }
        };
        let adv = Corrupt { who: &[1, 5], tamper: lie2 };
        let out = c.close(&inputs).mix(B, &adv).ok().expect("B=16 shuffle output");
        assert_eq!(out.empty, (250..256).collect::<Vec<u32>>());
        let at = network(256, 16, &cfg256.schedule.layers(&[4; 32]), &perms16);
        for (pos, &from) in at.iter().enumerate() {
            let want = x.get(from as usize).cloned().unwrap_or(vec![0; 3]);
            assert_eq!(out.items[pos], want, "B=16 position {pos}");
        }
        assert!(out.report.completed <= 2, "at most t=2 fallbacks across 14 openings");
    }
}
