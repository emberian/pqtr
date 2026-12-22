//! Preprocessing among the validators, t < n/3, under synchrony with a
//! board: identifiable abort with at most t retries, each of which excludes
//! at least one corrupt validator and never an honest one.
//!
//! Output, as sharings of degree t among the active validators:
//! - uniform values: input masks, one v per switch and element, the beacon;
//! - per switch a uniform bit s;
//! - per switch and element the product s v.
//!
//! One attempt:
//! 1. **Deal.** Each dealer deals uniform *singles* (degree t) and *pairs*
//!    (one uniform value at degree t and at degree 2t). A dealer's
//!    polynomial is fixed by t + 1 (or, given its constant, 2t) uniform
//!    evaluations, so these come from a seed the dealer shares with their
//!    holder and only the rest travels. The deal to each recipient is
//!    sealed to it with ML-KEM; all deals and a commitment to a coin are
//!    under one signed root.
//! 2. Everybody mixes the dealers' sharings by n - t rows of a Vandermonde
//!    matrix (Damgard-Nielsen 2007): any n - t honest columns are
//!    invertible, so the outputs are uniform whatever the others dealt.
//! 3. **Coins** (rounds 2, 3). For a pair ([r]_t, [r]_2t), open
//!    a = r^2 + r as the degree-2t word [r]_t^2 + [r]_2t. The word is
//!    uniform given a, and r is one of the two roots rho, rho + 1 of
//!    X^2 + X = a with equal probability, so s = r + rho(a) is a uniform
//!    bit independent of everything opened. No product is spent on it.
//! 4. **Products** (rounds 4, 5). For a pair of w, open z = s v + w as a
//!    degree-2t word; [s v] = z - [w]_t.
//!    In both, 2t + 1 parties send their shares to one of the parties (its
//!    turn), which interpolates and publishes the value. It can lie; so:
//! 5. **Check** (rounds 6, 7). Coins are revealed and hashed into a
//!    challenge. Four random combinations are opened, repeated until the
//!    error is below 2^-133: the singles, the pairs at both degrees (each
//!    with one sacrificed sharing per dealer) and the opened words. Degrees
//!    are exact, a pair's constants agree, and the words open to the same
//!    combination of the published values.
//!
//! **Missing messages.** A recipient without a well-formed message that
//! opens under the sender's root complains on the board, and the sender
//! answers there: with the message, or for a deal with its plaintext and
//! encapsulation coins, from which anyone recomputes the ciphertext. No
//! valid answer names the sender. One of the two is corrupt, so what is
//! shown was the adversary's already. A false complaint costs an answer and
//! no retry; at most t senders per complainer are answered, which is as
//! many as an honest party can need.
//!
//! **Blame.** If a check fails, every party publishes its seed of the
//! attempt, which is then discarded; nothing secret had been opened. Every
//! message is a function of the seeds, so everyone recomputes every root.
//! In the first round with a difference, the parties whose signed root is
//! not the recomputed one are blamed. All earlier roots are right, so an
//! honest party's inbox was the recomputed one and so are its messages.
use crate::{code::*, draw::Stream, field::*, net::*, par};
use pqtr_core::{Hash, sha3_256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub n: usize,
    pub t: usize,
    pub switches: usize,
    /// Field elements per item.
    pub limbs: usize,
    /// Further uniform sharings: input masks and the beacon.
    pub extra: usize,
}

/// Per validator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stock<F: Gf> {
    pub s: Vec<F::E>,
    /// limb by limb: `v[limb * switches + switch]`.
    pub v: Vec<F::E>,
    pub sv: Vec<F::E>,
    pub extra: Vec<F::E>,
}

pub const DEAL: u32 = 1;
pub const COIN_SHARES: u32 = 2;
pub const COIN_VALUES: u32 = 3;
pub const PRODUCT_SHARES: u32 = 4;
pub const PRODUCT_VALUES: u32 = 5;
pub const REVEAL: u32 = 6;
pub const CHECK: u32 = 7;
/// Rounds of an attempt without a complaint: one per constant above.
pub const ROUNDS: usize = 7;
/// One ML-DSA signature per party and attempt, on the deal; the roots of
/// the later rounds are signed with one-time keys that it lists.
const CHAIN: Chain = Chain { first: DEAL, rounds: ROUNDS as u32 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deviation {
    /// A share off the dealer's polynomial at one honest recipient.
    Deal,
    /// A pair whose two sharings have different constants.
    Link,
    /// A changed byte in the body sealed to one honest recipient: it opens
    /// to a wrong share.
    Garble,
    /// A deal not delivered to one honest recipient, and an answer to its
    /// complaint with another plaintext than the committed one.
    Bluff,
    /// A wrong first element in this round (2 to 7).
    Wrong(u32),
    /// A message of the wrong length in this round (2 to 7).
    Short(u32),
    /// No root in this round.
    Silent(u32),
    /// A message committed but not delivered to one honest recipient;
    /// published when it complains.
    Hide(u32),
    /// Another version than the committed one delivered; the committed one
    /// published on complaint.
    Swap(u32),
    /// Does not answer complaints. Alone it does nothing.
    Mute,
    /// A complaint about a message that arrived.
    Complain(u32),
    /// Another seed published in the dispute.
    Lie,
    /// No seed published in the dispute.
    Hush,
}

#[derive(Clone, Default, Debug)]
pub struct Adversary {
    pub acts: Vec<(Pid, Deviation)>,
}
impl Adversary {
    fn does(&self, p: Pid, d: Deviation) -> bool {
        self.acts.contains(&(p, d))
    }
    fn corrupt(&self, p: Pid) -> bool {
        self.acts.iter().any(|a| a.0 == p)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub session: Hash,
    pub active: Vec<Pid>,
    /// Empty in the attempt that succeeded.
    pub blamed: Vec<Pid>,
    /// (complainer, sender, round).
    pub complaints: Vec<(Pid, Pid, u32)>,
    pub disputed: bool,
}

pub struct Prepared<F: Gf> {
    /// By validator; None for the excluded.
    pub stock: Vec<Option<Stock<F>>>,
    pub attempts: Vec<Attempt>,
    pub sent: Vec<Sent>,
    pub session: Hash,
}

#[derive(Debug)]
pub enum Stop {
    /// Named by the board alone.
    Named(BTreeSet<Pid>),
    /// A check failed: replay.
    Dispute,
}

/// One dealer's evaluations at one party.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share<F: Gf> {
    /// singles, one sacrifice per repetition, pairs at degree t, sacrifices.
    pub low: Vec<F::E>,
    /// pairs at degree 2t, sacrifices.
    pub high: Vec<F::E>,
}

/// One attempt's fixed data.
pub struct Ctx<'a> {
    pub p: Params,
    pub pki: &'a Pki,
    pub active: Vec<Pid>,
    pub session: Hash,
}

/// What a run produces besides the stock.
pub struct Run<'a> {
    adv: Option<&'a Adversary>,
    /// False in the replay of a dispute, which only recomputes roots.
    live: bool,
    board: Board,
    heads: BTreeMap<u32, Vec<(Hash, u32)>>,
    sent: Vec<Sent>,
    complaints: Vec<(Pid, Pid, u32)>,
    /// Every message after the deals, for the exact view tests.
    pub log: Option<Vec<(u32, Pid, Item)>>,
}

impl<'a> Run<'a> {
    pub fn new(n: usize, live: bool, adv: Option<&'a Adversary>) -> Self {
        Self {
            adv,
            live,
            board: Board::default(),
            heads: BTreeMap::new(),
            sent: vec![Sent::default(); n],
            complaints: vec![],
            log: None,
        }
    }
    fn does(&self, p: Pid, d: Deviation) -> bool {
        self.adv.is_some_and(|a| a.does(p, d))
    }
    fn corrupt(&self, p: Pid) -> bool {
        self.adv.is_some_and(|a| a.corrupt(p))
    }
    /// Whether a complaint is answered: at most t senders per complainer.
    fn admit(&mut self, t: usize, who: Pid, about: Pid, round: u32) -> bool {
        let known: BTreeSet<Pid> = self.complaints.iter().filter(|c| c.0 == who).map(|c| c.1).collect();
        if !known.contains(&about) && known.len() >= t {
            return false;
        }
        self.complaints.push((who, about, round));
        true
    }
}

/// Two-level random combinations: a coefficient per row of `WIDTH`
/// elements and one per column. A non-zero combination of errors vanishes
/// with probability at most 2/|F| per repetition.
pub(crate) struct Combine<F: Gf> {
    rows: Vec<Vec<F::E>>,
    cols: Vec<Vec<F::E>>,
}
const WIDTH: usize = 512;

impl<F: Gf> Combine<F> {
    pub(crate) fn new(challenge: &Hash, domain: &[u8], reps: usize, vectors: usize, len: usize) -> Self {
        let mut s = Stream::new(b"combine", &[challenge, domain]);
        Self {
            rows: (0..reps).map(|_| s.elements::<F>(vectors * len.div_ceil(WIDTH))).collect(),
            cols: (0..reps).map(|_| s.elements::<F>(WIDTH)).collect(),
        }
    }
    pub(crate) fn apply(&self, rep: usize, vectors: &[&[F::E]]) -> F::E {
        let mut acc = vec![F::E::default(); WIDTH];
        let mut c = self.rows[rep].iter();
        for v in vectors {
            for row in v.chunks(WIDTH) {
                F::axpy(&mut acc[..row.len()], *c.next().unwrap(), row);
            }
        }
        F::dot(&acc, &self.cols[rep])
    }
}

impl Params {
    fn singles(&self) -> usize {
        self.switches * self.limbs + self.extra
    }
    fn pairs(&self) -> usize {
        self.switches * (1 + self.limbs)
    }
    /// Outputs per column of deals: as many as dealers that are honest for
    /// certain.
    fn outputs(&self) -> usize {
        self.n - self.t
    }
    fn per_dealer(&self, needed: usize) -> usize {
        needed.div_ceil(self.outputs())
    }
}

/// Repetitions that bring (2/|F|)^reps to 2^-133 or below. A coalition sees
/// one challenge per attempt, so at most t + 1: together below 2^-127 at
/// t = 33 and 2^-124 at t = 333.
pub fn repetitions<F: Gf>() -> usize {
    133usize.div_ceil(F::W - 1)
}

/// An attempt's seed. A dispute publishes it, so no two attempts share one.
fn attempt_seed(secret: &Hash, session: &Hash) -> Hash {
    Stream::new(b"attempt", &[secret, session]).seed()
}
fn coin(seed: &Hash) -> Hash {
    Stream::new(b"prep-coin", &[seed]).seed()
}
pub(crate) fn commitment(session: &Hash, p: Pid, coin: &Hash) -> Vec<u8> {
    sha3_256(&[b"pqtr/shuffle/v1/coin", session, &(p as u64).to_le_bytes(), coin]).to_vec()
}

pub(crate) fn challenge(session: &Hash, coins: &[u8]) -> Hash {
    sha3_256(&[b"pqtr/shuffle/v1/challenge", session, coins])
}

struct Dealt<F: Gf> {
    own: Share<F>,
    /// By active index; the dealer's own is empty.
    plain: Vec<Vec<u8>>,
    coins: Vec<Hash>,
    items: Vec<Item>,
    /// Active index to position in `items`.
    slot: Vec<usize>,
}

impl Ctx<'_> {
    fn na(&self) -> usize {
        self.active.len()
    }
    /// Sizes of a deal: the low vector's four parts.
    pub(crate) fn parts<F: Gf>(&self) -> [usize; 4] {
        let r = repetitions::<F>();
        [
            self.p.per_dealer(self.p.singles()),
            r,
            self.p.per_dealer(self.p.pairs()),
            r,
        ]
    }
    /// Whether the share of the party `d` places after the dealer comes from
    /// their common seed: (degree t, degree 2t).
    fn derived(&self, d: usize) -> (bool, bool) {
        (d <= self.p.t, d < 2 * self.p.t)
    }
    fn ad(&self, from: Pid, to: Pid) -> Vec<u8> {
        let mut ad = self.session.to_vec();
        ad.extend((from as u32).to_le_bytes());
        ad.extend((to as u32).to_le_bytes());
        ad
    }

    /// A dealer's whole deal round from its seed.
    fn dealing<F: Gf>(&self, di: usize, seed: &Hash, run: &Run) -> Dealt<F> {
        let (na, t) = (self.na(), self.p.t);
        let me = self.active[di];
        let [s, r, d, _] = self.parts::<F>();
        let (low_len, high_len) = (s + d + 2 * r, d + r);
        let at = |i: usize| (di + i) % na;
        let pt = |i: usize| point::<F>(self.active[at(i)]);
        let pair: Vec<Hash> = (0..na)
            .map(|i| Stream::new(b"pair", &[seed, &(self.active[i] as u64).to_le_bytes()]).seed())
            .collect();
        // Low: uniform at the first t + 1 places, extended to the rest and
        // to the secret.
        let mut low: Vec<Vec<F::E>> = (0..=t).map(|i| derive_low::<F>(&pair[at(i)], low_len)).collect();
        let nodes: Vec<F::E> = (0..=t).map(pt).collect();
        let targets: Vec<F::E> = (t + 1..na).map(pt).chain([F::E::default()]).collect();
        let w = lagrange::<F>(&nodes, &targets);
        let mut rest = vec![vec![F::E::default(); low_len]; na - t];
        matmul::<F>(&mut rest, &|i, j| w[i][j], &low.iter().map(|v| &v[..]).collect::<Vec<_>>());
        let mut secret = rest.pop().unwrap().split_off(s + r);
        low.extend(rest);
        if run.does(me, Deviation::Link) {
            secret[0] = F::add(secret[0], F::one());
        }
        // High: the same secrets and uniform values at 2t places.
        let mut high: Vec<Vec<F::E>> = (0..2 * t).map(|i| derive_high::<F>(&pair[at(i)], high_len)).collect();
        let nodes: Vec<F::E> = [F::E::default()].into_iter().chain((0..2 * t).map(pt)).collect();
        let targets: Vec<F::E> = (2 * t..na).map(pt).collect();
        let w = lagrange::<F>(&nodes, &targets);
        let from: Vec<&[F::E]> = [&secret[..]].into_iter().chain(high.iter().map(|v| &v[..])).collect();
        let mut rest = vec![vec![F::E::default(); high_len]; na - 2 * t];
        matmul::<F>(&mut rest, &|i, j| w[i][j], &from);
        high.extend(rest);
        if run.does(me, Deviation::Deal) {
            let v = (t + 1..na).find(|&i| !run.corrupt(self.active[at(i)])).expect("an honest recipient");
            low[v][0] = F::add(low[v][0], F::one());
        }
        let mut out = Dealt {
            own: Share {
                low: low[0].clone(),
                high: high[0].clone(),
            },
            plain: vec![vec![]; na],
            coins: vec![[0; 32]; na],
            items: vec![],
            slot: vec![usize::MAX; na],
        };
        for i in 1..na {
            let ri = at(i);
            let to = self.active[ri];
            let mut plain = pair[ri].to_vec();
            let (l, h) = self.derived(i);
            if !l {
                plain.extend(F::pack(&low[i]))
            }
            if !h {
                plain.extend(F::pack(&high[i]))
            }
            let coins = Stream::new(b"seal-coins", &[seed, &(to as u64).to_le_bytes()]).seed();
            let mut body = seal(self.pki.kem_key(to), coins, &self.ad(me, to), &plain);
            if run.does(me, Deviation::Garble) && (1..i).all(|j| run.corrupt(self.active[at(j)])) && !run.corrupt(to) {
                *body.last_mut().unwrap() ^= 1;
            }
            out.slot[ri] = out.items.len();
            out.items.push(Item { to: Some(to), body });
            out.plain[ri] = plain;
            out.coins[ri] = coins;
        }
        out.items.push(Item {
            to: None,
            body: commitment(&self.session, me, &coin(seed)),
        });
        out
    }

    /// A recipient's reading of a deal's plaintext.
    fn parse<F: Gf>(&self, di: usize, ri: usize, plain: &[u8]) -> Option<Share<F>> {
        let [s, r, d, _] = self.parts::<F>();
        let (low_len, high_len) = (s + d + 2 * r, d + r);
        let (l, h) = self.derived((ri + self.na() - di) % self.na());
        let (pair, mut rest) = plain.split_first_chunk::<32>()?;
        let mut take = |derived: bool, len: usize, f: fn(&Hash, usize) -> Vec<F::E>| {
            if derived {
                return Some(f(pair, len));
            }
            let (head, tail) = rest.split_at_checked(F::packed_len(len))?;
            rest = tail;
            F::unpack(head, len)
        };
        let low = take(l, low_len, derive_low::<F>)?;
        let high = take(h, high_len, derive_high::<F>)?;
        rest.is_empty().then_some(Share { low, high })
    }

    /// Round 1. `inbox[d][r]` is dealer d's share at r.
    #[allow(clippy::type_complexity)]
    fn deal<F: Gf>(&self, seeds: &[Hash], run: &mut Run) -> Result<(Vec<Vec<Share<F>>>, Vec<Vec<u8>>), Stop> {
        let na = self.na();
        let per_dealer = {
            let run = &*run;
            par::map(na, |di| {
                let me = self.active[di];
                let dealt = self.dealing::<F>(di, &seeds[di], run);
                let sheaf = Sheaf::new(&self.session, DEAL, me, dealt.items);
                let mut board = Board::default();
                if run.live {
                    if run.does(me, Deviation::Silent(DEAL)) {
                        return (None, vec![], vec![], Sent::default(), vec![]);
                    }
                    board.post(self.pki, &self.session, sheaf.sign(self.pki, &self.session, CHAIN));
                }
                let mut shares = vec![];
                let mut unread = vec![];
                let mut hidden = false;
                for ri in 0..na {
                    let to = self.active[ri];
                    if ri == di {
                        shares.push(Some(dealt.own.clone()));
                        continue;
                    }
                    if !run.live {
                        // The replay needs what the committed deals say.
                        shares.push(self.parse(di, ri, &dealt.plain[ri]));
                        continue;
                    }
                    let i = dealt.slot[ri];
                    let mut item = sheaf.items[i].clone();
                    let first = !hidden && !run.corrupt(to);
                    if first {
                        hidden = true;
                        if run.does(me, Deviation::Swap(DEAL)) {
                            item.body = seal(self.pki.kem_key(to), [9; 32], &self.ad(me, to), &dealt.plain[ri]);
                        }
                    }
                    let bluff = first && run.does(me, Deviation::Bluff);
                    let arrived = !bluff && !(first && run.does(me, Deviation::Hide(DEAL)));
                    let got = (arrived && board.readable(&self.session, DEAL, me, &item, &sheaf.path(i)))
                        .then(|| self.pki.unseal(to, &self.ad(me, to), &item.body))
                        .flatten()
                        .and_then(|p| self.parse(di, ri, &p));
                    if got.is_none() {
                        // The dealer's answer: plaintext and coins. Anyone
                        // recomputes the ciphertext and its leaf.
                        let mut plain = dealt.plain[ri].clone();
                        if bluff {
                            plain[0] ^= 1
                        }
                        let answer = (!run.does(me, Deviation::Mute)).then(|| Item {
                            to: Some(to),
                            body: seal(self.pki.kem_key(to), dealt.coins[ri], &self.ad(me, to), &plain),
                        });
                        let good = answer
                            .filter(|a| board.readable(&self.session, DEAL, me, a, &sheaf.path(i)))
                            .and_then(|_| self.parse(di, ri, &plain));
                        unread.push((ri, 32 + dealt.plain[ri].len() + path_bytes(na), good.is_some()));
                        shares.push(good);
                    } else {
                        shares.push(got);
                    }
                }
                let root = board.root(DEAL, me).cloned();
                let commit = sheaf.items.last().unwrap().body.clone();
                let post = root.as_ref().map_or(ROOT, Root::bytes);
                (Some((sheaf.head(), root)), shares, commit, sheaf.sent(SEAL, post), unread)
            })
        };
        let mut named = BTreeSet::new();
        let (mut inbox, mut commits, mut heads) = (vec![], vec![], vec![]);
        for (di, (head, shares, commit, sent, unread)) in per_dealer.into_iter().enumerate() {
            let me = self.active[di];
            let Some((head, root)) = head else {
                named.insert(me);
                continue;
            };
            if let Some(root) = root {
                run.board.post(self.pki, &self.session, root)
            }
            heads.push(head);
            run.sent[me] += sent;
            for (ri, bytes, good) in unread {
                let ok = run.admit(self.p.t, self.active[ri], me, DEAL);
                assert!(ok, "an honest party complains of corrupt parties only");
                run.sent[me].board_values += bytes;
                if !good {
                    named.insert(me);
                }
            }
            inbox.push(shares);
            commits.push(commit);
        }
        if run.live {
            self.false_complaints(run, DEAL, &|run, si, ri| {
                let plain = self.parse_len::<F>(si, ri);
                run.sent[self.active[si]].board_values += 32 + plain + path_bytes(na);
            });
        }
        run.heads.insert(DEAL, heads);
        if !named.is_empty() {
            return Err(Stop::Named(named));
        }
        let inbox = inbox
            .into_iter()
            .map(|v| v.into_iter().map(|s| s.expect("read or answered")).collect())
            .collect();
        Ok((inbox, commits))
    }
    fn parse_len<F: Gf>(&self, di: usize, ri: usize) -> usize {
        let [s, r, d, _] = self.parts::<F>();
        let (l, h) = self.derived((ri + self.na() - di) % self.na());
        32 + if l { 0 } else { F::packed_len(s + d + 2 * r) } + if h { 0 } else { F::packed_len(d + r) }
    }
    /// Corrupt parties complain about honest senders: each is answered in
    /// public, up to the limit, and nothing else happens.
    fn false_complaints(&self, run: &mut Run, round: u32, answer: &dyn Fn(&mut Run, usize, usize)) {
        for ri in 0..self.na() {
            let who = self.active[ri];
            if !run.does(who, Deviation::Complain(round)) {
                continue;
            }
            for si in 0..self.na() {
                if !run.corrupt(self.active[si]) && run.admit(self.p.t, who, self.active[si], round) {
                    answer(run, si, ri)
                }
            }
        }
    }

    /// A round of messages of field elements or fixed bytes. `outs[i]` are
    /// the items of active party i's program, whose lengths are what
    /// readers expect. Returns the items as every reader has them: the
    /// committed ones, for nothing else is readable.
    fn exchange<F: Gf>(&self, run: &mut Run, round: u32, mut outs: Vec<Vec<Item>>, len: &dyn Fn(usize, usize) -> usize) -> Result<Vec<Vec<Item>>, Stop> {
        let na = self.na();
        let elements: Vec<Vec<usize>> = outs
            .iter()
            .enumerate()
            .map(|(i, v)| (0..v.len()).map(|j| len(i, j)).collect())
            .collect();
        for (i, items) in outs.iter_mut().enumerate() {
            let me = self.active[i];
            let Some(item) = items.iter_mut().find(|x| !x.body.is_empty()) else {
                continue;
            };
            if run.does(me, Deviation::Wrong(round)) {
                item.body[0] ^= 1
            }
            if run.does(me, Deviation::Short(round)) {
                item.body.pop();
            }
        }
        let sheaves = {
            let outs: Vec<std::sync::Mutex<Vec<Item>>> = outs.into_iter().map(std::sync::Mutex::new).collect();
            let run = &*run;
            par::map(na, |i| {
                let me = self.active[i];
                let sheaf = Sheaf::new(&self.session, round, me, std::mem::take(&mut *outs[i].lock().unwrap()));
                let root = (run.live && !run.does(me, Deviation::Silent(round))).then(|| sheaf.sign(self.pki, &self.session, CHAIN));
                (sheaf, root)
            })
        };
        let heads = sheaves.iter().map(|s| s.0.head()).collect();
        run.heads.insert(round, heads);
        if run.live {
            let mut named = BTreeSet::new();
            for (sheaf, root) in &sheaves {
                match root {
                    Some(r) => {
                        run.board.post(self.pki, &self.session, r.clone());
                        run.sent[sheaf.from] += sheaf.sent(0, r.bytes());
                    }
                    None => {
                        named.insert(sheaf.from);
                    }
                }
            }
            if !named.is_empty() {
                return Err(Stop::Named(named));
            }
            let well_formed = |i: usize, j: usize, body: &[u8]| match elements[i][j] {
                usize::MAX => body.len() == 32,
                len => F::unpack(body, len).is_some(),
            };
            // Every reader checks everything addressed to it.
            let unread = {
                let run = &*run;
                par::map(na, |ri| {
                    let me = self.active[ri];
                    let mut out = vec![];
                    if run.corrupt(me) {
                        return out;
                    }
                    for (si, (sheaf, _)) in sheaves.iter().enumerate().filter(|x| x.0 != ri) {
                        let reads = |q: Pid| q != sheaf.from && sheaf.items.iter().any(|x| x.to.is_none_or(|to| to == q));
                        // The adversary's victim: the first honest reader.
                        let target = self.active.iter().find(|&&q| !run.corrupt(q) && reads(q)) == Some(&me);
                        for (j, item) in sheaf.items.iter().enumerate() {
                            if item.to.is_some_and(|to| to != me) {
                                continue;
                            }
                            let hidden = target && run.does(sheaf.from, Deviation::Hide(round));
                            let mut swapped = None;
                            if target && run.does(sheaf.from, Deviation::Swap(round)) && !item.body.is_empty() {
                                let mut x = item.clone();
                                x.body[0] ^= 1;
                                swapped = Some(x)
                            }
                            let path = sheaf.path(j);
                            let got = swapped.as_ref().unwrap_or(item);
                            let ok = !hidden
                                && run.board.readable(&self.session, round, sheaf.from, got, &path)
                                && well_formed(si, j, &got.body);
                            if !ok {
                                // The answer is the message itself, in public.
                                let good = !run.does(sheaf.from, Deviation::Mute)
                                    && run.board.readable(&self.session, round, sheaf.from, item, &path)
                                    && well_formed(si, j, &item.body);
                                out.push((sheaf.from, item.body.len() + path_bytes(sheaf.items.len()), good));
                            }
                        }
                    }
                    out
                })
            };
            for (ri, list) in unread.into_iter().enumerate() {
                for (from, bytes, good) in list {
                    let ok = run.admit(self.p.t, self.active[ri], from, round);
                    assert!(ok, "an honest party complains of corrupt parties only");
                    run.sent[from].board_values += bytes;
                    if !good {
                        named.insert(from);
                    }
                }
            }
            self.false_complaints(run, round, &|run, si, ri| {
                let me = self.active[ri];
                let items = &sheaves[si].0.items;
                if let Some(x) = items.iter().find(|x| x.to.is_none_or(|q| q == me)) {
                    run.sent[self.active[si]].board_values += x.body.len() + path_bytes(items.len())
                }
            });
            if !named.is_empty() {
                return Err(Stop::Named(named));
            }
        }
        if let Some(log) = &mut run.log {
            for (s, _) in &sheaves {
                log.extend(s.items.iter().map(|i| (round, s.from, i.clone())))
            }
        }
        Ok(sheaves.into_iter().map(|s| s.0.items).collect())
    }

    /// Open the words of degree 2t whose shares are `q` (by active party):
    /// party k reconstructs the k-th slice from 2t + 1 shares and publishes
    /// it. Unchecked until round 7.
    fn open_words<F: Gf>(&self, run: &mut Run, round: u32, q: &[Vec<F::E>]) -> Result<Vec<F::E>, Stop> {
        let (na, t) = (self.na(), self.p.t);
        let len = q[0].len();
        let step = len.div_ceil(na);
        let slice = |k: usize| (k * step).min(len)..((k + 1) * step).min(len);
        let outs = par::map(na, |i| {
            (1..=2 * t)
                .map(|d| {
                    let k = (i + na - d) % na;
                    Item {
                        to: Some(self.active[k]),
                        body: F::pack(&q[i][slice(k)]),
                    }
                })
                .collect()
        });
        let got = self.exchange::<F>(run, round, outs, &|i, j| slice((i + na - j - 1) % na).len())?;
        let outs = par::map(na, |k| {
            let senders: Vec<usize> = (0..=2 * t).map(|d| (k + d) % na).collect();
            let rows: Vec<Vec<F::E>> = senders
                .iter()
                .enumerate()
                .map(|(d, &i)| match d {
                    0 => q[k][slice(k)].to_vec(),
                    // Only a corrupt k can be here with a malformed message:
                    // it did not complain, and goes on with zeros.
                    d => F::unpack(&got[i][d - 1].body, slice(k).len()).unwrap_or_else(|| vec![F::E::default(); slice(k).len()]),
                })
                .collect();
            let pts: Vec<F::E> = senders.iter().map(|&i| point::<F>(self.active[i])).collect();
            let w = lagrange::<F>(&pts, &[F::E::default()]);
            let mut z = vec![vec![F::E::default(); slice(k).len()]];
            matmul::<F>(&mut z, &|_, j| w[0][j], &rows.iter().map(|r| &r[..]).collect::<Vec<_>>());
            vec![Item {
                to: None,
                body: F::pack(&z[0]),
            }]
        });
        let got = self.exchange::<F>(run, round + 1, outs, &|k, _| slice(k).len())?;
        Ok((0..na).flat_map(|k| F::unpack(&got[k][0].body, slice(k).len()).unwrap()).collect())
    }

    /// Rounds 2 to 7, for every party at once, from the deals.
    pub fn compute<F: Gf>(&self, run: &mut Run, inbox: &[Vec<Share<F>>], coins: &[Hash], commits: &[Vec<u8>]) -> Result<Vec<Stock<F>>, Stop> {
        let p = self.p;
        let na = self.na();
        let [s, r, d, _] = self.parts::<F>();
        let keep = p.outputs();
        // Mix the dealers' sharings.
        struct Mixed<F: Gf> {
            singles: Vec<F::E>,
            low: Vec<F::E>,
            high: Vec<F::E>,
        }
        let powers: Vec<Vec<F::E>> = (0..keep)
            .map(|m| self.active.iter().map(|&q| F::pow(point::<F>(q), m)).collect())
            .collect();
        let mix = |rows: Vec<&[F::E]>, len: usize, want: usize| -> Vec<F::E> {
            let mut out = vec![vec![F::E::default(); len]; keep];
            matmul::<F>(&mut out, &|i, j| powers[i][j], &rows);
            let mut all = out.concat();
            all.truncate(want);
            all
        };
        let mixed: Vec<Mixed<F>> = par::map(na, |i| Mixed {
            singles: mix(inbox.iter().map(|x| &x[i].low[..s]).collect(), s, p.singles()),
            low: mix(inbox.iter().map(|x| &x[i].low[s + r..s + r + d]).collect(), d, p.pairs()),
            high: mix(inbox.iter().map(|x| &x[i].high[..d]).collect(), d, p.pairs()),
        });
        // Coins.
        let k = p.switches;
        let q1 = par::map(na, |i| {
            let mut q = mixed[i].high[..k].to_vec();
            let r = &mixed[i].low[..k];
            F::hadamard(&mut q, r, r);
            q
        });
        let a = self.open_words::<F>(run, COIN_SHARES, &q1)?;
        // A value with no root is some party's lie; the check will fail.
        let roots: Vec<F::E> = a.iter().map(|&a| F::artin_schreier(a).unwrap_or_default()).collect();
        let bits = par::map(na, |i| {
            let mut s = roots.clone();
            F::add_assign(&mut s, &mixed[i].low[..k]);
            s
        });
        // Products.
        let q2 = par::map(na, |i| {
            let mut q = mixed[i].high[k..].to_vec();
            for l in 0..p.limbs {
                F::hadamard(&mut q[l * k..(l + 1) * k], &bits[i], &mixed[i].singles[l * k..(l + 1) * k]);
            }
            q
        });
        let z = self.open_words::<F>(run, PRODUCT_SHARES, &q2)?;
        // Challenge.
        let outs = coins.iter().map(|c| vec![Item { to: None, body: c.to_vec() }]).collect();
        let shown = self.exchange::<F>(run, REVEAL, outs, &|_, _| usize::MAX)?;
        let mut all = vec![];
        let mut named = BTreeSet::new();
        for (i, items) in shown.iter().enumerate() {
            let c: Hash = items[0].body[..].try_into().unwrap();
            if commitment(&self.session, self.active[i], &c) != commits[i] {
                named.insert(self.active[i]);
            }
            all.extend(c);
        }
        if !named.is_empty() {
            return Err(Stop::Named(named));
        }
        let challenge = challenge(&self.session, &all);
        let singles = Combine::<F>::new(&challenge, b"singles", r, na, s);
        let pairs = Combine::<F>::new(&challenge, b"pairs", r, na, d);
        let coin_words = Combine::<F>::new(&challenge, b"coin-words", r, 1, k);
        let product_words = Combine::<F>::new(&challenge, b"product-words", r, 1, k * p.limbs);
        let outs = par::map(na, |i| {
            let get = |f: &dyn Fn(&Share<F>) -> F::E| inbox.iter().fold(F::E::default(), |x, y| F::add(x, f(&y[i])));
            let mine: Vec<Vec<&[F::E]>> = vec![
                inbox.iter().map(|x| &x[i].low[..s]).collect(),
                inbox.iter().map(|x| &x[i].low[s + r..s + r + d]).collect(),
                inbox.iter().map(|x| &x[i].high[..d]).collect(),
            ];
            let mut words = vec![];
            for j in 0..r {
                words.push(F::add(singles.apply(j, &mine[0]), get(&|x| x.low[s + j])));
                words.push(F::add(pairs.apply(j, &mine[1]), get(&|x| x.low[s + r + d + j])));
                words.push(F::add(pairs.apply(j, &mine[2]), get(&|x| x.high[d + j])));
                words.push(F::add(coin_words.apply(j, &[&q1[i]]), product_words.apply(j, &[&q2[i]])));
            }
            vec![Item {
                to: None,
                body: F::pack(&words),
            }]
        });
        let got = self.exchange::<F>(run, CHECK, outs, &|_, _| 4 * r)?;
        let words: Vec<Vec<F::E>> = got.iter().map(|x| F::unpack(&x[0].body, 4 * r).unwrap()).collect();
        let pts: Vec<F::E> = self.active.iter().map(|&q| point::<F>(q)).collect();
        let exact = |j: usize, c: usize, dim: usize| {
            let w: Vec<F::E> = words.iter().map(|x| x[4 * j + c]).collect();
            exact::<F>(&pts, &w, dim)
        };
        let good = (0..r).all(|j| {
            let public = F::add(coin_words.apply(j, &[&a]), product_words.apply(j, &[&z]));
            let low = exact(j, 1, p.t + 1);
            exact(j, 0, p.t + 1).is_some()
                && low.is_some()
                && low == exact(j, 2, 2 * p.t + 1)
                && exact(j, 3, 2 * p.t + 1) == Some(public)
        });
        if !good {
            return Err(Stop::Dispute);
        }
        let vlen = k * p.limbs;
        let stocks = mixed.into_iter().zip(bits).map(|(mut m, s)| {
            let extra = m.singles.split_off(vlen);
            let mut sv = z.clone();
            F::add_assign(&mut sv, &m.low[k..]);
            Stock {
                s,
                v: m.singles,
                sv,
                extra,
            }
        });
        Ok(stocks.collect())
    }

    /// For a test that enters after the deal: every party's first root of
    /// the chain, over a stand-in deal.
    #[cfg(test)]
    pub(crate) fn dealt(&self, run: &mut Run) {
        for &me in &self.active {
            let sheaf = Sheaf::new(&self.session, DEAL, me, vec![Item { to: None, body: vec![] }]);
            run.board.post(self.pki, &self.session, sheaf.sign(self.pki, &self.session, CHAIN));
        }
    }

    /// One attempt from the parties' seeds.
    fn execute<F: Gf>(&self, seeds: &[Hash], run: &mut Run) -> Result<Vec<Stock<F>>, Stop> {
        let (inbox, commits) = self.deal::<F>(seeds, run)?;
        let coins: Vec<Hash> = seeds.iter().map(coin).collect();
        self.compute(run, &inbox, &coins, &commits)
    }

    /// Whom a failed check blames. Every party publishes its seed; the
    /// first round in which a signed root is not the recomputed one names
    /// its signers.
    fn dispute<F: Gf>(&self, seeds: &[Hash], live: &mut Run) -> BTreeSet<Pid> {
        let mut silent = BTreeSet::new();
        let shown: Vec<Hash> = self
            .active
            .iter()
            .zip(seeds)
            .map(|(&me, s)| {
                live.sent[me].board_values += 32;
                live.sent[me].board_roots += ROOT;
                if live.does(me, Deviation::Hush) {
                    silent.insert(me);
                }
                if live.does(me, Deviation::Lie) { sha3_256(&[b"another", s]) } else { *s }
            })
            .collect();
        if !silent.is_empty() {
            return silent;
        }
        let mut replay = Run::new(self.p.n, false, None);
        // The replay cannot fail: it is an honest run.
        let _ = self.execute::<F>(&shown, &mut replay);
        for (round, heads) in &replay.heads {
            let wrong: BTreeSet<Pid> = self
                .active
                .iter()
                .zip(heads)
                .filter(|&(&q, h)| live.board.head(*round, q) != Some(*h))
                .map(|(&q, _)| q)
                .collect();
            if !wrong.is_empty() {
                return wrong;
            }
        }
        unreachable!("a failed check is a deviation in some signed message")
    }
}

fn derive_low<F: Gf>(pair: &Hash, len: usize) -> Vec<F::E> {
    Stream::new(b"low", &[pair]).elements::<F>(len)
}
fn derive_high<F: Gf>(pair: &Hash, len: usize) -> Vec<F::E> {
    Stream::new(b"high", &[pair]).elements::<F>(len)
}

/// The constant of a word that lies exactly on a polynomial of degree
/// below dim.
fn exact<F: Gf>(pts: &[F::E], word: &[F::E], dim: usize) -> Option<F::E> {
    let targets: Vec<F::E> = pts[dim..].iter().copied().chain([F::E::default()]).collect();
    let w = lagrange::<F>(&pts[..dim], &targets);
    let at = |i: usize| F::dot(&w[i], &word[..dim]);
    (0..pts.len() - dim).all(|i| at(i) == word[dim + i]).then(|| at(pts.len() - dim))
}

/// Run attempts until one succeeds. `secrets` are the validators' private
/// seeds; an attempt's seed is derived from one and the attempt's session.
/// `active` are the validators not yet excluded. None if more than t would
/// have to be excluded, which t corrupt validators cannot cause.
pub fn prepare<F: Gf>(p: Params, pki: &Pki, tag: &[u8], secrets: &[Hash], active: &[Pid], adv: &Adversary) -> Option<Prepared<F>> {
    assert!(p.n > 3 * p.t && p.t > 0 && p.n < 1 << F::W && pki.len() == p.n);
    assert!(active.is_sorted() && p.switches > 0 && p.limbs > 0);
    let mut active = active.to_vec();
    let mut attempts = vec![];
    let mut sent = vec![Sent::default(); p.n];
    let committee = pki.identity();
    while active.len() >= p.n - p.t {
        let shape: Vec<u8> = [p.n, p.t, p.switches, p.limbs, p.extra, F::W, attempts.len()]
            .iter()
            .chain(&active)
            .flat_map(|&x| (x as u64).to_le_bytes())
            .collect();
        let session = sha3_256(&[b"pqtr/shuffle/v1/prep", &committee, &sha3_256(&[tag]), &shape]);
        let ctx = Ctx {
            p,
            pki,
            active: active.clone(),
            session,
        };
        let seeds: Vec<Hash> = active.iter().map(|&q| attempt_seed(&secrets[q], &session)).collect();
        let mut run = Run::new(p.n, true, Some(adv));
        let result = ctx.execute::<F>(&seeds, &mut run);
        let disputed = matches!(result, Err(Stop::Dispute));
        let blamed = match &result {
            Ok(_) => BTreeSet::new(),
            Err(Stop::Named(who)) => who.clone(),
            Err(Stop::Dispute) => ctx.dispute::<F>(&seeds, &mut run),
        };
        for (a, b) in sent.iter_mut().zip(&run.sent) {
            *a += *b
        }
        attempts.push(Attempt {
            session,
            active: active.clone(),
            blamed: blamed.iter().copied().collect(),
            complaints: run.complaints,
            disputed,
        });
        if let Ok(stocks) = result {
            let mut stock: Vec<Option<Stock<F>>> = (0..p.n).map(|_| None).collect();
            for (s, &q) in stocks.into_iter().zip(&active) {
                stock[q] = Some(s)
            }
            return Some(Prepared {
                stock,
                attempts,
                sent,
                session,
            });
        }
        active.retain(|q| !blamed.contains(q));
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use Deviation::*;

    pub fn secrets(n: usize) -> Vec<Hash> {
        (0..n).map(|i| sha3_256(&[b"test secret", &[i as u8]])).collect()
    }
    /// The secrets of a sharing that must be exact at the active parties.
    pub fn read<F: Gf>(stock: &[Option<Stock<F>>], t: usize, f: impl Fn(&Stock<F>) -> &Vec<F::E>) -> Vec<F::E> {
        let who: Vec<usize> = (0..stock.len()).filter(|&i| stock[i].is_some()).collect();
        let rows: Vec<&Vec<F::E>> = who.iter().map(|&i| f(stock[i].as_ref().unwrap())).collect();
        let pts: Vec<F::E> = who.iter().map(|&i| point::<F>(i)).collect();
        (0..rows[0].len())
            .map(|c| {
                let w: Vec<F::E> = rows.iter().map(|r| r[c]).collect();
                exact::<F>(&pts, &w, t + 1).expect("an exact sharing")
            })
            .collect()
    }
    fn check<F: Gf>(p: Params, got: &Prepared<F>) -> Vec<bool> {
        let s = read(&got.stock, p.t, |x| &x.s);
        let v = read(&got.stock, p.t, |x| &x.v);
        let sv = read(&got.stock, p.t, |x| &x.sv);
        let extra = read(&got.stock, p.t, |x| &x.extra);
        assert_eq!((s.len(), v.len(), extra.len()), (p.switches, p.switches * p.limbs, p.extra));
        for i in 0..v.len() {
            assert_eq!(sv[i], F::mul(s[i % p.switches], v[i]));
        }
        s.iter()
            .map(|&s| {
                assert!(F::val(s) < 2, "a coin is a bit");
                F::val(s) == 1
            })
            .collect()
    }
    const P: Params = Params { n: 7, t: 2, switches: 40, limbs: 3, extra: 11 };
    fn run(p: Params, acts: &[(Pid, Deviation)]) -> Prepared<G8> {
        let pki = Pki::new(&[3; 32], p.n);
        let all: Vec<Pid> = (0..p.n).collect();
        let got = prepare::<G8>(p, &pki, b"test", &secrets(p.n), &all, &Adversary { acts: acts.to_vec() }).unwrap();
        check(p, &got);
        // Whatever happened, only corrupt parties were named, and every
        // failed attempt named one.
        let (last, failed) = got.attempts.split_last().unwrap();
        assert!(last.blamed.is_empty() && failed.len() <= p.t);
        let sessions: BTreeSet<Hash> = got.attempts.iter().map(|a| a.session).collect();
        assert_eq!(sessions.len(), got.attempts.len());
        for a in failed {
            assert!(!a.blamed.is_empty());
            assert!(a.blamed.iter().all(|b| acts.iter().any(|x| x.0 == *b)), "{acts:?} blamed {:?}", a.blamed);
        }
        got
    }

    #[test]
    fn prep_gives_bits_and_products() {
        let got = run(P, &[]);
        assert_eq!(got.attempts.len(), 1);
        assert!(got.attempts[0].complaints.is_empty());
        // n = 3t + 2: one more validator than t needs.
        let p = Params { n: 8, ..P };
        assert_eq!(run(p, &[]).attempts.len(), 1);
        for dev in [Deal, Link, Wrong(COIN_VALUES), Wrong(PRODUCT_SHARES), Wrong(CHECK), Silent(REVEAL)] {
            assert_eq!(run(p, &[(7, dev)]).attempts[0].blamed, vec![7], "{dev:?}");
        }
        // Larger, and in the other field: about half the coins are ones.
        let p = Params { n: 10, t: 3, switches: 4000, limbs: 1, extra: 1 };
        let pki = Pki::new(&[3; 32], p.n);
        let got = prepare::<G10>(p, &pki, b"test", &secrets(p.n), &(0..10).collect::<Vec<_>>(), &Adversary::default()).unwrap();
        let ones = check(p, &got).into_iter().filter(|&b| b).count();
        assert!((1800..2200).contains(&ones), "{ones}");
    }

    /// Every deviation that breaks an attempt names exactly its author in
    /// that attempt, and the next one completes without it.
    #[test]
    fn prep_deviations_name_their_author() {
        for (who, dev, disputed) in [
            (0, Deal, true),
            (6, Link, true),
            (3, Garble, true),
            (3, Bluff, false),
            (1, Wrong(COIN_SHARES), true),
            (2, Wrong(COIN_VALUES), true),
            (4, Wrong(PRODUCT_SHARES), true),
            (5, Wrong(PRODUCT_VALUES), true),
            (3, Wrong(REVEAL), false),
            (0, Wrong(CHECK), true),
            (0, Short(COIN_SHARES), false),
            (1, Short(PRODUCT_VALUES), false),
            (2, Short(REVEAL), false),
            (3, Short(CHECK), false),
            (0, Silent(DEAL), false),
            (1, Silent(COIN_SHARES), false),
            (2, Silent(COIN_VALUES), false),
            (3, Silent(PRODUCT_SHARES), false),
            (4, Silent(PRODUCT_VALUES), false),
            (5, Silent(REVEAL), false),
            (6, Silent(CHECK), false),
        ] {
            let got = run(P, &[(who, dev)]);
            assert_eq!(got.attempts.len(), 2, "{dev:?}");
            assert_eq!(got.attempts[0].blamed, vec![who], "{dev:?}");
            assert_eq!(got.attempts[0].disputed, disputed, "{dev:?}");
            assert!(got.stock[who].is_none());
        }
    }

    /// Undelivered or replaced messages are published on complaint and cost
    /// no attempt; whoever does not answer is named. A false complaint
    /// costs its victims an answer and nothing else, and stops at t.
    #[test]
    fn prep_complaints_are_settled_on_the_board() {
        for round in 1..=7 {
            for dev in [Hide(round), Swap(round)] {
                let got = run(P, &[(4, dev)]);
                assert_eq!(got.attempts.len(), 1, "{dev:?}");
                assert_eq!(got.attempts[0].complaints, vec![(0, 4, round)], "{dev:?}");
                let got = run(P, &[(4, dev), (4, Mute)]);
                assert_eq!(got.attempts[0].blamed, vec![4], "{dev:?}");
                assert!(!got.attempts[0].disputed);
            }
            let quiet = run(P, &[]);
            let got = run(P, &[(4, Complain(round))]);
            assert_eq!(got.attempts.len(), 1);
            assert_eq!(got.attempts[0].complaints, vec![(4, 0, round), (4, 1, round)]);
            assert!(got.sent[0].board_values > quiet.sent[0].board_values);
            assert_eq!(got.sent[2], quiet.sent[2]);
            assert_eq!(got.stock, quiet.stock);
        }
    }

    #[test]
    fn prep_disputes_name_liars_and_the_silent() {
        // A false seed does not regenerate the deal root.
        assert_eq!(run(P, &[(1, Wrong(CHECK)), (1, Lie)]).attempts[0].blamed, vec![1]);
        assert_eq!(run(P, &[(1, Wrong(CHECK)), (1, Hush)]).attempts[0].blamed, vec![1]);
        // Nothing can be recomputed without a seed, so whoever keeps it back
        // is named, whether or not it broke the check.
        assert_eq!(run(P, &[(1, Wrong(COIN_VALUES)), (5, Hush)]).attempts[0].blamed, vec![5]);
        // An accomplice that lies about its seed takes the blame first; the
        // other follows in the next attempt.
        let got = run(P, &[(1, Wrong(COIN_VALUES)), (5, Lie)]);
        assert_eq!(got.attempts[0].blamed, vec![5]);
        assert_eq!(got.attempts[1].blamed, vec![1]);
        assert_eq!(got.attempts.len(), 3);
        // Two at once, in one round and in two.
        assert_eq!(run(P, &[(0, Deal), (3, Link)]).attempts[0].blamed, vec![0, 3]);
        let got = run(P, &[(0, Deal), (3, Wrong(PRODUCT_VALUES))]);
        assert_eq!(got.attempts[0].blamed, vec![0]);
        assert_eq!(got.attempts[1].blamed, vec![3]);
    }

    /// Random pairs of corrupt parties with random deviations, up to four
    /// each. `run` checks that no honest party is named, that at most t
    /// attempts fail and that the output is right.
    #[test]
    fn prep_random_deviations_never_name_an_honest_party() {
        let p = Params { switches: 9, limbs: 1, extra: 2, ..P };
        let mut rng = Stream::new(b"fuzz", &[]);
        let mut retried = 0;
        for _ in 0..150 {
            let a = rng.below(7) as usize;
            let b = (a + 1 + rng.below(6) as usize) % 7;
            let acts: Vec<(Pid, Deviation)> = (0..1 + rng.below(8))
                .map(|_| {
                    let r = 1 + rng.below(7);
                    let dev = match rng.below(13) {
                        0 => Deal,
                        1 => Link,
                        2 => Garble,
                        3 | 4 => Wrong(r),
                        5 => Short(r),
                        6 => Silent(r),
                        7 => Hide(r),
                        8 => Swap(r),
                        9 => Mute,
                        10 => Complain(r),
                        11 => Bluff,
                        _ => [Lie, Hush][rng.below(2) as usize],
                    };
                    (if rng.below(2) == 0 { a } else { b }, dev)
                })
                .collect();
            retried += run(p, &acts).attempts.len() - 1;
        }
        assert!(retried > 50, "{retried}");
    }

    /// A dispute publishes the seeds of its attempt: they say nothing about
    /// another attempt's. And a deal's plaintext has one length.
    #[test]
    fn prep_seeds_and_deals_are_bound_to_their_attempt() {
        assert_ne!(attempt_seed(&[1; 32], &[2; 32]), attempt_seed(&[1; 32], &[3; 32]));
        let pki = Pki::new(&[3; 32], 7);
        let ctx = Ctx { p: P, pki: &pki, active: (0..7).collect(), session: [0; 32] };
        let run = Run::new(7, true, None);
        let deal = ctx.dealing::<G8>(2, &[5; 32], &run);
        for ri in (0..7).filter(|&r| r != 2) {
            let good = &deal.plain[ri];
            assert!(ctx.parse::<G8>(2, ri, good).is_some());
            assert_eq!(good.len(), ctx.parse_len::<G8>(2, ri));
            assert!(ctx.parse::<G8>(2, ri, &good[..good.len() - 1]).is_none());
            assert!(ctx.parse::<G8>(2, ri, &[&good[..], &[0]].concat()).is_none());
        }
    }

    /// The extraction lemma for every active set and every n - t honest
    /// dealers in it, at n = 7, t = 2: their columns of the mixing matrix
    /// are invertible, so the outputs are uniform given all other deals.
    #[test]
    fn mixing_has_full_rank_on_honest_dealers_exhaustive() {
        let (n, keep) = (7usize, 5usize);
        let mut sets = 0;
        for honest in 0u32..1 << n {
            if honest.count_ones() as usize != keep {
                continue;
            }
            let cols: Vec<usize> = (0..n).filter(|&i| honest >> i & 1 == 1).collect();
            let mut m: Vec<Vec<u8>> =
                (0..keep).map(|r| cols.iter().map(|&c| G8::pow(point::<G8>(c), r)).collect()).collect();
            for c in 0..keep {
                let p = (c..keep).find(|&r| m[r][c] != 0).expect("full rank");
                m.swap(c, p);
                let pivot = m[c].clone();
                for row in m.iter_mut().skip(c + 1) {
                    let f = G8::mul(row[c], G8::inv(pivot[c]));
                    G8::axpy(row, f, &pivot);
                }
            }
            sets += 1;
        }
        assert_eq!(sets, 21);
    }
}
