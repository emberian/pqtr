//! The coin-matching mix online (`pq-shuffle/PROOF.md`, section 7).
//!
//! 1. **Masks.** A sender asks for a slot with an ML-KEM key and the
//!    commitment of a one-time signing key. Each validator seals its shares
//!    of the slot's mask r to that key: the only private messages online.
//! 2. **Inputs.** The sender decodes r and posts c = x + r, signed with its
//!    one-time key. A slot takes the first input its holder signed. An
//!    empty slot enters the mix as a public zero.
//! 3. **Mix.** Only after the inputs are closed is there a beacon, hence
//!    matchings. Per layer and switch (a, b), with d = x_a + x_b, the
//!    validators open e = d + v and add e [s] + [s v] = [s d] to both x_a
//!    and x_b.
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
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, sha3_256};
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

/// A sender's request for a slot.
#[derive(Clone)]
pub struct Request {
    pub slot: u32,
    pub key: [u8; 1184],
    pub holder: Hash,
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
    pair: kem::MlKem768KeyPair,
    once: OneTimeKey,
    slot: u32,
}
impl Sender {
    pub fn new(slot: u32, seed: &Hash) -> (Self, Request) {
        let mut s = Stream::new(b"sender", &[seed]);
        let mut d = [0; 64];
        s.bytes(&mut d);
        let pair = kem::generate_key_pair(d);
        let once = OneTimeKey::from_seed(Zeroizing::new(s.seed()));
        let request = Request {
            slot,
            key: *pair.pk(),
            holder: once.holder(),
        };
        (Self { pair, once, slot }, request)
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
/// signed, from distinct validators, of one step and to one reader. The
/// `right` ones must be enough that t of them being wrong still leaves the
/// codeword fixed by honest ones.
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
    for m in &e.right {
        let row = read(m)??;
        if m.0.from == e.wrong.0.from || rows[m.0.from].replace(row).is_some() {
            return None;
        }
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
    pub attempts: Vec<Vec<prep::Attempt>>,
    /// Message steps after the inputs closed. An opening is two.
    pub steps: usize,
    pub evidence: Vec<Evidence>,
}

/// The committee, from preprocessing to output, in one process.
pub struct Committee<F: Gf> {
    pub cfg: Config,
    pub session: Hash,
    pki: Pki,
    secrets: Vec<Hash>,
    macs: Option<MacKeys>,
    /// Per part: its layers and every validator's stock.
    stock: Vec<(usize, Vec<Option<prep::Stock<F>>>)>,
    holders: BTreeMap<u32, Hash>,
    round: u32,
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
                switches: layers * cfg.schedule.m / 2,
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
            secrets,
            macs,
            stock,
            holders: BTreeMap::new(),
            round: 0,
            report,
            #[cfg(test)]
            log: None,
        })
    }

    /// Validators excluded by preprocessing.
    pub fn excluded(&self) -> Vec<Pid> {
        let last = &self.stock.last().unwrap().1;
        (0..self.cfg.n).filter(|&i| last[i].is_none()).collect()
    }
    pub fn pki(&self) -> &Pki {
        &self.pki
    }

    /// Every validator seals its mask shares for a batch of requests under
    /// one signed root. Returns, per request, what its sender holds of each
    /// validator after checking and opening (the sender's own work, done
    /// here with its key).
    pub fn masks(&mut self, senders: &[(&Sender, &Request)], adv: &Corrupt) -> Result<Vec<Vec<Option<Zeroizing<Vec<u8>>>>>, Refused> {
        let cfg = self.cfg;
        let l = cfg.limbs::<F>();
        let mut fresh = BTreeSet::new();
        for (_, r) in senders {
            if r.slot as usize >= cfg.schedule.m || self.holders.contains_key(&r.slot) || !fresh.insert(r.slot) {
                return Err(Refused::Slot);
            }
        }
        for (_, r) in senders {
            self.holders.insert(r.slot, r.holder);
        }
        self.round += 1;
        let round = self.round;
        let absent = self.excluded();
        let this = &*self;
        let sheaves = par::map(cfg.n, |j| {
            let stock = this.stock[0].1[j].as_ref().filter(|_| !absent.contains(&j))?;
            let items = senders
                .iter()
                .enumerate()
                .map(|(i, (_, r))| {
                    let at = r.slot as usize * l;
                    let mut plain = Some(F::pack(&stock.extra[at..at + l]));
                    if adv.who.contains(&j) {
                        (adv.tamper)(0, j, i, &mut plain)
                    }
                    let coins = Stream::new(b"mask-coins", &[&this.secrets[j], &this.session, &r.slot.to_le_bytes()]).seed();
                    // A withheld message is a leaf that opens to nothing.
                    Item {
                        to: Some(i),
                        body: plain.map_or(vec![], |p| seal(&r.key, coins, &mask_ad(&this.session, j, r.slot), &p)),
                    }
                })
                .collect();
            let sheaf = Sheaf::new(&this.session, round, j, items);
            let root = sheaf.sign(&this.pki, &this.session);
            Some((sheaf, root))
        });
        let mut board = Board::default();
        for (j, s) in sheaves.iter().enumerate() {
            if let Some((s, r)) = s {
                board.post(&self.pki, &self.session, r.clone());
                self.report.masks[j] += s.sent(SEAL);
            }
        }
        self.report.chain += senders.len() * (4 + 1184 + 32);
        let session = self.session;
        Ok(par::map(senders.len(), |i| {
            let (sender, r) = &senders[i];
            sheaves
                .iter()
                .map(|s| {
                    let (s, _) = s.as_ref()?;
                    board
                        .readable(&session, round, s.from, &s.items[i], &s.path(i))
                        .then(|| unseal(&sender.pair, &mask_ad(&session, s.from, r.slot), &s.items[i].body))?
                })
                .collect()
        }))
    }

    /// Close the inputs: per slot the first one its holder signed.
    pub fn close(mut self, inputs: &[Input]) -> Closed<F> {
        let l = self.cfg.limbs::<F>();
        let mut taken: Vec<Option<Vec<F::E>>> = vec![None; self.cfg.schedule.m];
        for i in inputs {
            let Some(holder) = self.holders.get(&i.slot) else {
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
        let nodes: Vec<F::E> = (0..outer).map(point::<F>).collect();
        let rest: Vec<F::E> = (outer..n).map(point::<F>).collect();
        let code = lagrange::<F>(&nodes, &rest);
        // Step 1: everyone's share of symbol k to validator k.
        let out: Vec<Option<Vec<Vec<u8>>>> = par::map(n, |p| {
            let mut x = shares[p].clone()?;
            x.resize(outer * width, F::E::default());
            let rows: Vec<&[F::E]> = x.chunks(width).collect();
            let mut more = vec![vec![F::E::default(); width]; n - outer];
            matmul::<F>(&mut more, &|i, j| code[i][j], &rows);
            Some(rows.iter().copied().chain(more.iter().map(|r| &r[..])).map(F::pack).collect())
        });
        let symbols = self.step(adv, &out, t + 1, 2 * t + 1, width, &[F::E::default()]);
        // Step 2: validator k's symbol to all.
        let out: Vec<Option<Vec<Vec<u8>>>> = symbols
            .into_iter()
            .enumerate()
            .map(|(k, s)| shares[k].as_ref().and(s).map(|s| vec![F::pack(&s)]))
            .collect();
        self.step(adv, &out, outer, n - t, width, &nodes)
            .into_iter()
            .map(|v| {
                let mut v = v?;
                v.truncate(len);
                Some(v)
            })
            .collect()
    }

    /// One message step and its decoding. `out[p]` holds one body per
    /// receiver, or a single one for all. The corrupt senders' messages
    /// arrive first, so every reader meets the worst order.
    fn step(&mut self, adv: &Corrupt, out: &[Option<Vec<Vec<u8>>>], dim: usize, enough: usize, width: usize, targets: &[F::E]) -> Vec<Option<Vec<F::E>>> {
        let n = self.cfg.n;
        self.round += 1;
        self.report.steps += 1;
        let round = self.round;
        let this = &*self;
        let public = out.iter().flatten().next().is_some_and(|v| v.len() == 1);
        // bodies[p][q]: what p sends to q. A corrupt sender of a public
        // symbol may send different ones; under a signature they are then
        // separate leaves addressed to their readers, which no reader of a
        // public symbol accepts.
        let honest = |p: usize| !adv.who.contains(&p);
        let sheaves: Vec<Option<(Sheaf, Root)>> = par::map(n, |p| {
            if this.cfg.auth == Auth::Mac {
                return None;
            }
            let bodies = out[p].as_ref()?;
            let mut items: Vec<Item> = bodies
                .iter()
                .enumerate()
                .map(|(q, b)| Item { to: (!public).then_some(q), body: b.clone() })
                .collect();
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
            let root = sheaf.sign(&this.pki, &this.session);
            Some((sheaf, root))
        });
        let mut board = Board::default();
        for (_, r) in sheaves.iter().flatten() {
            board.post(&this.pki, &this.session, r.clone())
        }
        let results = par::map(n, |q| {
            // An excluded validator holds nothing and reads nothing.
            out[q].as_ref()?;
            let mut arrived: Vec<(Pid, Option<Vec<F::E>>, Option<Message>)> = vec![];
            let order = adv.who.iter().copied().chain((0..n).map(|i| (q + i) % n).filter(|&p| honest(p)));
            let mut rows: Vec<Option<Vec<F::E>>> = vec![None; n];
            let mut agree = None;
            for p in order {
                let Some(bodies) = out[p].as_ref() else {
                    continue;
                };
                let mine = if public { &bodies[0] } else { &bodies[q] };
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
                            let wire = keys.wire(&this.session, round, p, q, &b);
                            let Some(b) = keys.read(&this.session, round, p, q, &wire) else {
                                continue;
                            };
                            (F::unpack(b, width), None)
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
                if rows.iter().flatten().count() >= enough {
                    let view: Vec<Option<&[F::E]>> = rows.iter().map(|r| r.as_deref()).collect();
                    agree = decode::<F>(&view, dim, enough, targets);
                    if agree.is_some() {
                        break;
                    }
                }
            }
            let got = agree?;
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
                off.iter()
                    .filter_map(|p| {
                        let m = arrived.iter().find(|a| a.0 == *p)?.2.clone()?;
                        Some(Evidence { session: this.session, wrong: (m, root(*p)), right: right.clone() })
                    })
                    .collect()
            } else {
                vec![]
            };
            Some((got.values.concat(), evidence))
        });
        // Bytes.
        for p in 0..n {
            let sent = match (&sheaves[p], &out[p]) {
                (Some((s, _)), _) => {
                    // A share to oneself does not travel.
                    let mut b = s.sent(0);
                    if !public {
                        b.values -= s.items.iter().find(|i| i.to == Some(p)).map_or(0, |i| i.body.len());
                        b.paths = b.paths.saturating_sub(path_bytes(s.items.len()));
                    }
                    b
                }
                (None, Some(bodies)) if self.macs.is_some() => Sent {
                    values: (0..n).filter(|&q| q != p).map(|q| bodies[if public { 0 } else { q }].len()).sum(),
                    macs: (n - 1) * MAC,
                    ..Default::default()
                },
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
        for r in results {
            values.push(r.map(|(v, evidence)| {
                for e in evidence {
                    if !known.contains(&e.wrong.0.from) && fresh.insert(e.wrong.0.from) {
                        self.report.evidence.push(e)
                    }
                }
                v
            }));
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
        let half = m / 2;
        let matchings = cfg.schedule.matchings(&seed);
        let mut layer = 0;
        for part in 0..self.c.stock.len() {
            let (layers, stock) = std::mem::take(&mut self.c.stock[part]);
            let switches = layers * half;
            for i in 0..layers {
                let pairs = &matchings[layer];
                let at = i * half..(i + 1) * half;
                let shares = par::map(cfg.n, |p| {
                    let (x, s) = (x[p].as_ref()?, stock[p].as_ref()?);
                    let mut e = Vec::with_capacity(half * l);
                    for k in 0..l {
                        let (x, v) = (&x[k * m..(k + 1) * m], &s.v[k * switches..][at.clone()]);
                        e.extend(pairs.iter().zip(v).map(|(&(a, b), &v)| F::add(F::add(x[a as usize], x[b as usize]), v)));
                    }
                    Some(e)
                });
                let opened = self.c.open(adv, &shares);
                one(&opened, &out)?;
                let next: Vec<Mutex<Option<Vec<F::E>>>> = x.into_iter().map(Mutex::new).collect();
                x = par::map(cfg.n, |p| {
                    let mut x = next[p].lock().unwrap().take()?;
                    let (e, s) = (opened[p].as_ref()?, stock[p].as_ref()?);
                    for k in 0..l {
                        let mut sd = s.sv[k * switches..][at.clone()].to_vec();
                        F::hadamard(&mut sd, &e[k * half..(k + 1) * half], &s.s[at.clone()]);
                        let x = &mut x[k * m..(k + 1) * m];
                        for (&(a, b), &d) in pairs.iter().zip(&sd) {
                            x[a as usize] = F::add(x[a as usize], d);
                            x[b as usize] = F::add(x[b as usize], d);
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
    use crate::prep::{self, Deviation, tests::read};
    type F = G8;

    fn cfg(auth: Auth) -> Config {
        Config {
            n: 7,
            t: 2,
            item_bits: 24,
            schedule: Schedule::custom(16, 9),
            auth,
            parts: 2,
        }
    }
    fn items(m: usize) -> Vec<Vec<u8>> {
        (0..m).map(|i| vec![i as u8, 255 - i as u8, 7 * i as u8]).collect()
    }
    /// Every coin of the network, layer by layer, read from the stock.
    fn coins(c: &Committee<F>) -> Vec<bool> {
        c.stock.iter().flat_map(|(_, s)| read(s, c.cfg.t, |x| &x.s)).map(|b| b == 1).collect()
    }
    fn send(c: &mut Committee<F>, list: &[(u32, Vec<u8>)], adv: &Corrupt) -> Vec<Input> {
        let all: Vec<(Sender, Request)> = list.iter().map(|(i, _)| Sender::new(*i, &sha3_256(&[b"s", &i.to_le_bytes()]))).collect();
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
            let at = network(cfg.schedule.m, &cfg.schedule.matchings(&b), &bits);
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
        // n = 3t + 1 and n = 3t + 2.
        for (auth, n) in [(Auth::Signed, 7), (Auth::Mac, 7), (Auth::Signed, 8), (Auth::Mac, 8)] {
            let quiet = prep::Adversary::default();
            let cfg = Config { n, ..cfg(auth) };
            let (want, r) = run(cfg, &quiet, &HONEST, B);
            assert!(r.evidence.is_empty());
            // Nine layers and the output, two steps each.
            assert_eq!(r.steps, 20);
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
            for (name, tamper) in [("garbage", garbage), ("withhold", withhold), ("bit", one_bit), ("reader", one_reader), ("short", short), ("mixed", mixed)] {
                for who in [[0, 1], [2, 6]] {
                    let (got, r) = run(cfg, &quiet, &Corrupt { who: &who, tamper }, B);
                    assert_eq!(got, want, "{name}");
                    let named: BTreeSet<Pid> = r.evidence.iter().map(|e| e.wrong.0.from).collect();
                    // Signed wrong posts convict both; silence and MACs
                    // leave no proof.
                    if auth == Auth::Mac || name == "withhold" {
                        assert!(named.is_empty(), "{name}")
                    } else {
                        assert_eq!(named, who.into(), "{name}")
                    }
                }
            }
        }
    }

    /// A validator excluded by preprocessing is an erasure online, and the
    /// other corrupt one may still lie.
    #[test]
    fn excluded_validators_are_absent_online() {
        for part_fault in [Deviation::Deal, Deviation::Silent(prep::CHECK)] {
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
        let (s, r) = Sender::new(1, &[1; 32]);
        assert_eq!(c.masks(&[(&s, &r)], &HONEST).err(), Some(Refused::Slot));
        let (s, r) = Sender::new(16, &[1; 32]);
        assert_eq!(c.masks(&[(&s, &r)], &HONEST).err(), Some(Refused::Slot));
        let (s, r) = Sender::new(3, &[1; 32]);
        assert_eq!(c.masks(&[(&s, &r), (&s, &r)], &HONEST).err(), Some(Refused::Slot));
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
        let posted = [bent, own, moved, unasked, inputs[0].clone(), inputs[1].clone(), inputs[0].clone()];
        let out = c.close(&posted).mix(B, &HONEST).ok().unwrap();
        assert_eq!(out.empty, (2..16).collect::<Vec<_>>());
        let mut got: Vec<Vec<u8>> = out.items.into_iter().filter(|x| *x != [0; 3]).collect();
        got.sort();
        assert_eq!(got, [[1, 2, 3], [4, 5, 6]]);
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
    }

    /// Exact privacy at toy size, over the protocol's own code, in GF(2^8),
    /// for four items: n = 4, t = 1 with three layers (six coins), again
    /// with one pass and items of two elements, and n = 7, t = 2 with one
    /// pass (four coins). The beacon is the opened one.
    ///
    /// For every set of t corrupt validators and every coin vector there is
    /// a shift of the honest dealers' polynomials, and a matching change of
    /// the inputs, under which the joint view of the t stays the same: what
    /// every dealer dealt to them, every message of preprocessing after the
    /// deals, every message of every opening (so all n shares of each
    /// opened polynomial, not just its value), the masked inputs and the
    /// output list. The coins read back from the shifted stock are the
    /// chosen ones. A shift is a bijection of the honest randomness, so
    /// given the output list every coin vector gives every view with the
    /// same probability. As a control, leaving out the shift of the masks v
    /// changes the view.
    ///
    /// Two things are replaced here. Deals enter as uniform polynomials
    /// (the seeds that compress them are SHAKE256 outputs), and the sealed
    /// deals between honest parties are not part of the view (ML-KEM).
    #[test]
    fn t_validators_view_is_the_same_for_every_coin_vector() {
        assert_eq!(views(4, 1, 3, 1), 4 * 64);
        assert_eq!(views(4, 1, 2, 2), 4 * 16);
        assert_eq!(views(7, 2, 2, 1), 21 * 16);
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

    fn views(n: usize, t: usize, depth: usize, l: usize) -> usize {
        let m = 4usize;
        let k = depth * m / 2;
        let cfg = Config {
            n,
            t,
            item_bits: 8 * l,
            schedule: Schedule::custom(m, depth),
            auth: Auth::Mac,
            parts: 1,
        };
        let ps = prep::Params { n, t, switches: k, limbs: l, extra: m * l + Config::beacon_len::<F>() };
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
        // The whole run: joint view of `bad`, coins, v, masks, output.
        let play = |deals: &Deals, masked: &[u8], bad: &[usize]| {
            let inbox: Vec<Vec<prep::Share<F>>> = (0..n)
                .map(|d| (0..n).map(|q| prep::Share { low: eval(&deals.low[d], q), high: eval(&deals.high[d], q) }).collect())
                .collect();
            let mut run = prep::Run::new(n, true, None);
            run.log = Some(vec![]);
            let stock = ctx.compute::<F>(&mut run, &inbox, &coin_seeds, &commits).expect("honest");
            let mut view: Vec<Vec<u8>> = inbox
                .iter()
                .flat_map(|x| bad.iter().flat_map(|&c| [x[c].low.clone(), x[c].high.clone()]))
                .collect();
            view.extend(run.log.unwrap().into_iter().map(|x| x.2.body));
            let stock: Vec<Option<prep::Stock<F>>> = stock.into_iter().map(Some).collect();
            let bits = read(&stock, t, |x| &x.s);
            let v = read(&stock, t, |x| &x.v);
            let extra = read(&stock, t, |x| &x.extra);
            let (macs, _) = MacKeys::agree(&pki, &[3; 32], &secrets);
            let committee = Committee::<F> {
                cfg,
                session: [3; 32],
                pki: Pki::new(&[1; 32], n),
                secrets: secrets.clone(),
                macs: Some(macs),
                stock: vec![(depth, stock)],
                holders: BTreeMap::new(),
                round: 0,
                report: Report { online: vec![Sent::default(); n], ..Default::default() },
                log: Some(vec![]),
            };
            let mut closed = Closed { c: committee, inputs: masked.chunks(l).map(|c| Some(c.to_vec())).collect() };
            view.push(masked.to_vec());
            let out = closed.run(Beacon::Opened, &HONEST).expect("an output");
            view.extend(closed.c.log.take().unwrap());
            (view, bits, v, extra, out.concat())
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
        // Differences at each switch, element by element, and the list,
        // given inputs and coins.
        let clear = |layers: &[Matching], x: &[u8], bits: &[u8]| {
            let mut x: Vec<Vec<u8>> = x.chunks(l).map(<[u8]>::to_vec).collect();
            let mut diffs = vec![0; k * l];
            for (i, &(a, b)) in layers.iter().flatten().enumerate() {
                let (a, b) = (a as usize, b as usize);
                for e in 0..l {
                    diffs[e * k + i] = x[a][e] ^ x[b][e]
                }
                if bits[i] == 1 {
                    x.swap(a, b)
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
        let mut done = 0;
        for set in 0u32..1 << n {
            if set.count_ones() as usize != t {
                continue;
            }
            let (bad, honest): (Vec<usize>, Vec<usize>) = (0..n).partition(|&i| set >> i & 1 == 1);
            let (view, bits, v, extra, out) = play(&deals, &masked, &bad);
            let beacon = sha3_256(&[b"pqtr/shuffle/v1/beacon", &[3; 32], &extra[m * l..]]);
            let layers = cfg.schedule.matchings(&beacon);
            let x: Vec<u8> = (0..m * l).map(|i| masked[i] ^ extra[i]).collect();
            let (diffs, y) = clear(&layers, &x, &bits);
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
            for target in 0u32..1 << k {
                let goal: Vec<u8> = (0..k).map(|i| (target >> i & 1) as u8).collect();
                // Inputs that the new coins take to the same list.
                let at = network(m, &layers, &goal.iter().map(|&b| b == 1).collect::<Vec<_>>());
                let mut x2 = vec![0; m * l];
                for (pos, &from) in at.iter().enumerate() {
                    x2[from as usize * l..][..l].copy_from_slice(&y[pos * l..][..l])
                }
                let (diffs2, y2) = clear(&layers, &x2, &goal);
                assert_eq!(y2, y);
                let shifted = |move_v: bool| {
                    let g: Vec<u8> = (0..k * l).map(|i| if move_v { diffs[i] ^ diffs2[i] } else { 0 }).collect();
                    // Shift polynomials of the mixed sharings: singles are v
                    // then masks; pairs are coins then products.
                    let mut singles: Vec<Vec<u8>> = g.iter().map(|&g| scale(g)).collect();
                    singles.extend((0..m * l).map(|i| scale(x[i] ^ x2[i])));
                    let f: Vec<Vec<u8>> = (0..k).map(|i| scale(bits[i] ^ goal[i])).collect();
                    let mut low: Vec<Vec<u8>> = f.clone();
                    // [r]^2 + [r]_2t stays, and Z^2 is 1 at zero.
                    let mut high: Vec<Vec<u8>> = f.iter().map(|f| times(f, f)).collect();
                    for i in 0..k * l {
                        // s(X) = r(X) + root, s(0) = the coin.
                        let c = i % k;
                        let mut sp = mixed_low(s + r, d, c);
                        sp[0] = bits[c];
                        let vp = mixed_low(0, s, i);
                        assert_eq!(vp[0], v[i]);
                        let h = plus(&times(&sp, &vp), &times(&plus(&sp, &f[c]), &plus(&vp, &singles[i])));
                        low.push(scale(h[0]));
                        high.push(h);
                    }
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
                let (view2, bits2, _, _, out2) = play(&shifted(true), &masked, &bad);
                assert_eq!(bits2, goal);
                assert_eq!(out2, out);
                assert!(view2 == view, "corrupt {bad:?}, coins {target:b}");
                if diffs != diffs2 && done % 16 == 1 {
                    assert!(play(&shifted(false), &masked, &bad).0 != view, "the comparison can fail");
                }
                done += 1;
            }
        }
        done
    }
}
