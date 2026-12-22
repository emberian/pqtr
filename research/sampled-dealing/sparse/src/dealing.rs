//! One-shot dealing by a sampled dealer set, with every check decided from public data.
//!
//! A dealer speaks once. Its message is, for each of the `n` recipients, a sealed body holding
//! that recipient's evaluations of `chunks` random degree-`f` polynomials and of `reps` blinds;
//! the Merkle root of the bodies goes on the chain under the dealer's lottery ticket and its
//! one-time signature. After that the dealer keeps only the sealed bodies, which are public data.
//!
//! What replaces the replay of an erased dealer:
//! - **Availability.** A recipient whose body is missing or does not open under the root
//!   complains; the body is then posted on the chain with its Merkle path, by the dealer or by
//!   anyone who holds it. If nobody can, the dealing is dropped and the dealer named.
//! - **Key reveal.** Bodies are sealed under a per-batch pair key that both members of the pair
//!   committed to beforehand (`Setup::pair_key`). A recipient that cannot open a body, or is asked
//!   to justify a check value, reveals that one key. Everyone then opens the committed body: the
//!   dealer is named if the body is not a well-formed payload under the committed key or holds an
//!   off-polynomial share, and the recipient is named otherwise.
//! - **Decoding.** The degree check opens, per recipient, `reps` blinded random combinations of
//!   everything dealt, with coins fixed after all roots. If the combined values are not on a
//!   polynomial of degree `f`, recipients post the same combinations per dealer; each dealer's
//!   vector is Reed–Solomon decoded (at most `f` recipients are corrupt, the radius is `f`), and
//!   each off position is settled by a key reveal.
use crate::{
    code::Code,
    field::{Fe, eval, pack, sample, unpack},
    lottery::{ONE_TIME_SIG_BYTES, OneTimeSig, PublicKey, SecretKey, Ticket, wins},
};
use pqtr_core::{
    Hash, body, keccak,
    merkle::{self, Path, Tree},
};
use pqtr_mpc::field::F;
use std::collections::{BTreeMap, BTreeSet};

/// Validator index, `0..n`. Validator `v` holds the evaluation at `E::point(v + 1)`.
pub type Vid = usize;

pub struct Setup<E: Fe> {
    pub session: Hash,
    pub n: usize,
    /// Sharing degree and bound on corrupt recipients.
    pub f: usize,
    /// Random sharings each dealer deals for extraction.
    pub chunks: usize,
    /// Blind sharings per dealer, which is the number of independent repetitions of the degree
    /// check. A bad dealing passes with probability `|E|^-reps`.
    pub reps: usize,
    pub points: Vec<E>,
    /// Stand-in for the epoch setup in which every pair agrees on a key chain and both members
    /// commit to the per-batch keys: here every pair key is derived from this value.
    pair_master: Hash,
    pub threads: usize,
}

/// Repetitions for a soundness error of at most `2^-128`.
pub fn reps_for<E: Fe>() -> usize {
    (128.0 / E::log2_size()).ceil() as usize
}

impl<E: Fe> Setup<E> {
    pub fn new(session: Hash, n: usize, chunks: usize, reps: usize) -> Self {
        assert!(
            n >= 4 && n <= E::MAX_POINTS,
            "{} has too few points for {n} recipients",
            E::NAME
        );
        let f = (n - 1) / 3;
        let threads = std::thread::available_parallelism()
            .map_or(4, |p| p.get())
            .min(8);
        Self {
            session,
            n,
            f,
            chunks,
            reps,
            points: (1..=n).map(E::point).collect(),
            pair_master: keccak(&[b"pair-master", &session]),
            threads,
        }
    }

    fn payload_len(&self) -> usize {
        self.chunks + self.reps
    }

    pub fn body_len(&self) -> usize {
        (self.payload_len() * E::LIMBS * 3).div_ceil(2) + body::OVERHEAD
    }

    fn aad(&self, dealer: Vid, to: Vid) -> Vec<u8> {
        [
            &self.session[..],
            &(dealer as u32).to_le_bytes(),
            &(to as u32).to_le_bytes(),
        ]
        .concat()
    }

    /// The key of the pair `(dealer, recipient)` for this batch.
    pub fn pair_key(&self, dealer: Vid, to: Vid) -> [u8; 32] {
        keccak(&[b"pair-key", &self.pair_master, &self.aad(dealer, to)])
    }

    fn key_leaf(&self, dealer: Vid, to: Vid) -> Hash {
        merkle::leaf(
            &[
                b"sparse/pair-key".as_slice(),
                &self.aad(dealer, to),
                &keccak(&[b"key-commit", &self.pair_key(dealer, to)]),
            ]
            .concat(),
        )
    }

    /// The dealer's registered commitment to the pair keys it shares with each recipient in this
    /// batch. In a deployment both members of a pair check each other's commitment at setup.
    pub fn key_book(&self, dealer: Vid) -> Tree {
        Tree::new((0..self.n).map(|to| self.key_leaf(dealer, to)).collect()).unwrap()
    }

    fn deal_leaf(&self, dealer: Vid, to: Vid, body: &[u8]) -> Hash {
        merkle::leaf(&[b"sparse/deal".as_slice(), &self.aad(dealer, to), body].concat())
    }

    fn path_bytes(&self) -> usize {
        4 + 32 * (self.n - 1).ilog2() as usize + 32
    }

    pub fn par<T: Send>(&self, count: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
        let mut out: Vec<Option<T>> = (0..count).map(|_| None).collect();
        let per = count.div_ceil(self.threads.max(1)).max(1);
        std::thread::scope(|s| {
            for (c, slots) in out.chunks_mut(per).enumerate() {
                let work = &work;
                s.spawn(move || {
                    for (k, slot) in slots.iter_mut().enumerate() {
                        *slot = Some(work(c * per + k));
                    }
                });
            }
        });
        out.into_iter().map(|x| x.unwrap()).collect()
    }
}

/// How a dealer deviates. Everything here happens before the dealer's one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DealerPlan {
    Honest,
    /// One dealt polynomial has degree `f + 1`.
    WrongDegree {
        chunk: usize,
    },
    /// Two dealt polynomials have degree `f + 1` with opposite leading coefficients, so their sum
    /// has degree `f`.
    Cancelling {
        a: usize,
        b: usize,
    },
    /// The committed share of one recipient is off its polynomial.
    OffShare {
        to: Vid,
        chunk: usize,
    },
    /// The committed body of one recipient is not a sealed payload at all.
    GarbageBody {
        to: Vid,
    },
    /// The committed body is sealed under a key other than the pair key.
    WrongKey {
        to: Vid,
    },
    /// The committed body is a correctly sealed payload of the wrong length.
    Malformed {
        to: Vid,
    },
    /// The recipient is sent bytes that do not open under the root. `answer`: whether the
    /// committed body appears on the chain when the recipient complains.
    Withhold {
        to: Vid,
        answer: bool,
    },
}

/// What is left of a dealer after its message: public data only.
pub struct Dealing {
    pub dealer: Vid,
    pub root: Hash,
    bodies: Vec<u8>,
    tree: Tree,
    withhold: Option<(Vid, bool)>,
}

impl Dealing {
    fn body(&self, len: usize, to: Vid) -> &[u8] {
        &self.bodies[to * len..(to + 1) * len]
    }
}

/// The dealer's one message: deal, seal, commit, forget. `seed` is the dealer's randomness and is
/// not kept.
pub fn deal<E: Fe>(setup: &Setup<E>, dealer: Vid, seed: &[u8; 32], plan: &DealerPlan) -> Dealing {
    let (f, len) = (setup.f, setup.payload_len());
    let mut polys: Vec<Vec<E>> =
        sample::<E>(&[b"sparse/deal-coins", &setup.session, seed], len * (f + 1))
            .chunks(f + 1)
            .map(|c| c.to_vec())
            .collect();
    if let DealerPlan::WrongDegree { chunk } = plan {
        polys[*chunk].push(E::ONE);
    }
    if let DealerPlan::Cancelling { a, b } = plan {
        polys[*a].push(E::ONE);
        polys[*b].push(E::ZERO.sub(E::ONE));
    }
    let body_len = setup.body_len();
    let mut bodies = Vec::with_capacity(setup.n * body_len);
    let mut leaves = Vec::with_capacity(setup.n);
    for (to, &x) in setup.points.iter().enumerate() {
        let mut payload: Vec<E> = polys.iter().map(|p| eval(p, x)).collect();
        let mut key = setup.pair_key(dealer, to);
        let mut sealed = None;
        match plan {
            DealerPlan::OffShare { to: t, chunk } if *t == to => {
                payload[*chunk] = payload[*chunk].add(E::ONE)
            }
            DealerPlan::WrongKey { to: t } if *t == to => key[0] ^= 1,
            DealerPlan::Malformed { to: t } if *t == to => {
                let mut bytes = pack(&payload);
                // Same length, but the first coefficient is 4095, which is not a field element.
                bytes[0] = 0xff;
                bytes[1] |= 0x0f;
                sealed = Some(body::seal(&key, &setup.aad(dealer, to), &bytes).unwrap());
            }
            DealerPlan::GarbageBody { to: t } if *t == to => {
                let mut junk = vec![0u8; body_len];
                pqtr_core::shake256(&[b"junk", seed], &mut junk);
                sealed = Some(junk);
            }
            _ => {}
        }
        let sealed = sealed
            .unwrap_or_else(|| body::seal(&key, &setup.aad(dealer, to), &pack(&payload)).unwrap());
        assert_eq!(sealed.len(), body_len);
        leaves.push(setup.deal_leaf(dealer, to, &sealed));
        bodies.extend_from_slice(&sealed);
    }
    let tree = Tree::new(leaves).unwrap();
    let withhold = match plan {
        DealerPlan::Withhold { to, answer } => Some((*to, *answer)),
        _ => None,
    };
    Dealing {
        dealer,
        root: tree.root(),
        bodies,
        tree,
        withhold,
    }
}

/// The chain post that makes a dealing count.
#[derive(Clone, Debug)]
pub struct DealPost {
    pub dealer: Vid,
    pub ticket: Ticket,
    pub root: Hash,
    pub sig: OneTimeSig,
}

pub fn post_digest(session: &Hash, dealer: Vid, root: &Hash) -> Hash {
    keccak(&[
        b"sparse/deal-post",
        session,
        &(dealer as u32).to_le_bytes(),
        root,
    ])
}

impl DealPost {
    pub fn new(session: &Hash, dealer: Vid, sk: &SecretKey, root: Hash) -> Self {
        Self {
            dealer,
            ticket: sk.evaluate(0),
            root,
            sig: sk.sign(&post_digest(session, dealer, &root)),
        }
    }

    pub fn bytes(&self) -> usize {
        4 + self.ticket.bytes() + 32 + ONE_TIME_SIG_BYTES
    }
}

/// The lottery of one batch.
#[derive(Clone, Copy, Debug)]
pub struct Lottery {
    /// Fixed after every validator's lottery key was registered.
    pub beacon: Hash,
    /// The key index this batch uses.
    pub index: u32,
    /// Each validator wins with probability `expected / n`.
    pub expected: u64,
    pub n: u64,
}

impl Lottery {
    pub fn input(&self, session: &Hash) -> Vec<u8> {
        [&b"sparse/lottery"[..], session, &self.beacon].concat()
    }

    pub fn won(&self, session: &Hash, ticket: &Ticket) -> bool {
        ticket.index == self.index
            && ticket.iteration == 0
            && wins(&ticket.value(&self.input(session)), self.expected, self.n)
    }
}

/// Which posts count, in the order the chain recorded them: the first post of each validator,
/// if its ticket is that validator's ticket for this batch, wins the lottery, and its root is
/// signed by the one-time key bound to the ticket. Returns the accepted dealers in ascending order
/// with the index of their post.
pub fn accepted(
    session: &Hash,
    registry: &[PublicKey],
    lottery: &Lottery,
    posts: &[DealPost],
) -> Vec<(Vid, usize)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (k, p) in posts.iter().enumerate() {
        if !seen.insert(p.dealer) {
            continue;
        }
        let Some(pk) = registry.get(p.dealer) else {
            continue;
        };
        if pk.verify_ticket(&p.ticket)
            && lottery.won(session, &p.ticket)
            && pk.verify_signature(&p.ticket, &post_digest(session, p.dealer, &p.root), &p.sig)
        {
            out.push((p.dealer, k));
        }
    }
    out.sort();
    out
}

/// How a recipient deviates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipientPlan {
    Honest,
    /// Posts a wrong combined value, and per-dealer values consistent with it.
    LieInCheck {
        about: Vid,
    },
    /// Posts a wrong combined value and honest per-dealer values.
    LieInSum,
    /// Complains that a body it can open is bad, revealing the pair key.
    FalseBadBody {
        dealer: Vid,
    },
    /// Complains that a body it received is missing.
    FalseMissing {
        dealer: Vid,
    },
    /// Posts nothing in the check.
    Silent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DealerFault {
    /// A recipient complained and the committed body never appeared on the chain.
    Unavailable { to: Vid },
    /// The body committed for `to` is not a well-formed payload under the committed pair key.
    BadBody { to: Vid },
    /// The share committed for `to` is off the polynomial the other shares define.
    OffPolynomial { to: Vid },
    /// The check values of the dealing are further than `f` positions from every polynomial of
    /// degree `f`: more than the corrupt recipients could cause.
    Undecodable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipientFault {
    /// Revealed a pair key under which the committed body opens to a well-formed payload.
    FalseComplaint { dealer: Vid },
    /// Posted a check value that differs from the one its committed share gives.
    LiedInCheck { dealer: Vid },
    /// Its combined value is not the sum of its per-dealer values.
    InconsistentSum,
    /// Posted no check value.
    Silent,
}

/// Bytes by kind. `p2p` and `chain` are what an honest run costs; the rest is paid only when
/// someone deviates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Bodies with their Merkle paths, dealer to recipient.
    pub p2p: usize,
    /// Of `p2p`: the sealed share payloads alone.
    pub p2p_payload: usize,
    /// Dealers' posts (ticket, root, one-time signature).
    pub chain_dealers: usize,
    /// Recipients' combined check values.
    pub chain_checks: usize,
    /// Bodies posted to answer complaints, key reveals, per-dealer check values.
    pub chain_disputes: usize,
}

impl Traffic {
    pub fn honest_total(&self) -> usize {
        self.p2p + self.chain_dealers + self.chain_checks
    }
}

pub struct Outcome<E: Fe> {
    /// Dealers whose dealings were extracted, ascending.
    pub dealers: Vec<Vid>,
    pub dropped: BTreeMap<Vid, DealerFault>,
    pub named: BTreeMap<Vid, RecipientFault>,
    /// Bound on corrupt dealers among `dealers` used for the extraction.
    pub t_d: usize,
    /// Extracted sharings per chunk: `dealers.len() - t_d`.
    pub per_chunk: usize,
    /// Each remaining recipient's shares of the extracted sharings, chunk-major.
    pub rows: BTreeMap<Vid, Vec<E>>,
    pub escalated: bool,
    pub traffic: Traffic,
}

/// Why a batch has no outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// So many recipients were named before the degree check that at most `f + 1` post a check
    /// value. A polynomial of degree `f` passes through any such values, so they check nothing.
    /// It takes more than `f` deviating recipients, which is outside the fault bound; they are
    /// the ones named here.
    TooFewChecks {
        named: BTreeMap<Vid, RecipientFault>,
    },
}

/// Whether a dealer dropped for unavailability counts against the bound on corrupt dealers. Under
/// synchrony with static corruption it does. Against an adversary that corrupts a dealer after its
/// message and then suppresses the answers, it must not: the dealing that vanished was honest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailability {
    CountsAsCorrupt,
    CostsYieldOnly,
}

/// `k x m` Vandermonde matrix `M[r][j] = (j + 1)^r` over GF(3329), `m <= 3328`. Every `k` columns
/// are independent, so with at most `m - k` dealers known to the adversary the `k` outputs are
/// uniform given everything it knows.
pub fn extractor(k: usize, m: usize) -> Vec<Vec<F>> {
    assert!(k <= m && m <= F::MAX_POINTS);
    if k == 0 {
        return Vec::new();
    }
    let mut rows = vec![vec![F(1); m]];
    for r in 1..k {
        let prev = &rows[r - 1];
        rows.push((0..m).map(|j| prev[j] * F((j + 1) as u16)).collect());
    }
    rows
}

/// One recipient's view of one batch.
struct Received<E: Fe> {
    /// Per dealer (by position): the opened payload, or why there is none.
    shares: Vec<Result<Vec<E>, Problem>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Problem {
    Missing,
    Bad,
}

fn open_payload<E: Fe>(
    setup: &Setup<E>,
    dealer: Vid,
    to: Vid,
    key: &[u8; 32],
    sealed: &[u8],
) -> Option<Vec<E>> {
    let bytes = body::open(key, &setup.aad(dealer, to), sealed).ok()?;
    unpack::<E>(&bytes, setup.payload_len())
}

/// `reps` combination values of one payload: `blind_r + sum_c gamma[r][c] * share_c`.
fn combine<E: Fe>(setup: &Setup<E>, gammas: &[E], payload: &[E]) -> Vec<E> {
    (0..setup.reps)
        .map(|r| {
            let g = &gammas[r * setup.chunks..(r + 1) * setup.chunks];
            payload[..setup.chunks]
                .iter()
                .zip(g)
                .fold(payload[setup.chunks + r], |acc, (&s, &c)| acc.add(s.mul(c)))
        })
        .collect()
}

/// Run delivery, complaints, the degree check and the extraction for the accepted dealings
/// (ascending by dealer). `coin` must be fixed after every root is on the chain. `t_d` bounds the
/// corrupt dealers among those accepted.
pub fn run<E: Fe>(
    setup: &Setup<E>,
    dealings: &[Dealing],
    post_bytes: usize,
    recipients: &BTreeMap<Vid, RecipientPlan>,
    coin: &Hash,
    t_d: usize,
    unavailability: Unavailability,
) -> Result<Outcome<E>, Stopped> {
    assert!(dealings.windows(2).all(|w| w[0].dealer < w[1].dealer));
    let (n, g, body_len) = (setup.n, dealings.len(), setup.body_len());
    let plan = |v: Vid| recipients.get(&v).unwrap_or(&RecipientPlan::Honest);
    let mut traffic = Traffic {
        chain_dealers: post_bytes,
        ..Traffic::default()
    };
    traffic.p2p = n * g * (body_len + setup.path_bytes());
    traffic.p2p_payload = n * g * body_len;
    let mut dropped: BTreeMap<Vid, DealerFault> = BTreeMap::new();
    let mut named: BTreeMap<Vid, RecipientFault> = BTreeMap::new();

    // Delivery. Each recipient checks every body against the dealer's root and opens it.
    let mut received: Vec<Received<E>> = setup.par(n, |to| Received {
        shares: dealings
            .iter()
            .map(|d| {
                let sealed = d.body(body_len, to);
                if matches!(d.withhold, Some((t, _)) if t == to) {
                    // What arrived does not open under the root.
                    let mut wrong = sealed.to_vec();
                    wrong[0] ^= 1;
                    let path = d.tree.path(to as u32).unwrap();
                    assert!(!path.verify(&d.root, n as u32, setup.deal_leaf(d.dealer, to, &wrong)));
                    return Err(Problem::Missing);
                }
                let path: Path = d.tree.path(to as u32).unwrap();
                if !path.verify(&d.root, n as u32, setup.deal_leaf(d.dealer, to, sealed)) {
                    return Err(Problem::Missing);
                }
                open_payload(setup, d.dealer, to, &setup.pair_key(d.dealer, to), sealed)
                    .ok_or(Problem::Bad)
            })
            .collect(),
    });

    // Complaints, settled on the chain in order of (recipient, dealer).
    let key_reveal_bytes = body_len + 2 * setup.path_bytes() + 32 + 8;
    for to in 0..n {
        for (j, d) in dealings.iter().enumerate() {
            let mut state = received[to].shares[j].as_ref().err().copied();
            if state.is_none() && *plan(to) == (RecipientPlan::FalseMissing { dealer: d.dealer }) {
                state = Some(Problem::Missing);
            }
            if state == Some(Problem::Missing) {
                // Anyone holding the committed body may post it. Here only the dealer's leftovers do.
                if matches!(d.withhold, Some((t, false)) if t == to) {
                    dropped
                        .entry(d.dealer)
                        .or_insert(DealerFault::Unavailable { to });
                    continue;
                }
                traffic.chain_disputes += body_len + setup.path_bytes() + 8;
                let opened = open_payload(
                    setup,
                    d.dealer,
                    to,
                    &setup.pair_key(d.dealer, to),
                    d.body(body_len, to),
                );
                state = opened.is_none().then_some(Problem::Bad);
                received[to].shares[j] = opened.ok_or(Problem::Bad);
            }
            let false_claim = *plan(to) == (RecipientPlan::FalseBadBody { dealer: d.dealer });
            if state == Some(Problem::Bad) || false_claim {
                // The recipient reveals the pair key with its opening in the dealer's key book, and
                // the committed body with its path. Everyone opens the body.
                traffic.chain_disputes += key_reveal_bytes;
                match public_opening(setup, d, to) {
                    Some(_) => {
                        named
                            .entry(to)
                            .or_insert(RecipientFault::FalseComplaint { dealer: d.dealer });
                    }
                    None => {
                        dropped
                            .entry(d.dealer)
                            .or_insert(DealerFault::BadBody { to });
                    }
                }
            }
        }
    }

    // Degree check. Coins after every root; one set of coefficients per dealer and repetition.
    let gammas: Vec<Vec<E>> = dealings
        .iter()
        .map(|d| {
            sample(
                &[
                    b"sparse/gamma",
                    &setup.session,
                    coin,
                    &(d.dealer as u32).to_le_bytes(),
                    &d.root,
                ],
                setup.reps * setup.chunks,
            )
        })
        .collect();
    let live = |dropped: &BTreeMap<Vid, DealerFault>| -> Vec<usize> {
        (0..g)
            .filter(|&j| !dropped.contains_key(&dealings[j].dealer))
            .collect()
    };
    let kept = live(&dropped);
    // What each recipient holds of each kept dealer: its true per-dealer values.
    let per_dealer = |to: Vid, j: usize| -> Vec<E> {
        combine(
            setup,
            &gammas[j],
            received[to].shares[j]
                .as_ref()
                .expect("kept dealers' bodies opened"),
        )
    };
    let posted_per_dealer = |to: Vid, j: usize| -> Vec<E> {
        let mut w = per_dealer(to, j);
        if *plan(to)
            == (RecipientPlan::LieInCheck {
                about: dealings[j].dealer,
            })
        {
            w[0] = w[0].add(E::ONE);
        }
        w
    };
    for to in 0..n {
        if *plan(to) == RecipientPlan::Silent {
            named.entry(to).or_insert(RecipientFault::Silent);
        }
    }
    let posting: Vec<Vid> = (0..n).filter(|v| !named.contains_key(v)).collect();
    let combined: Vec<Vec<E>> = setup.par(posting.len(), |k| {
        let to = posting[k];
        let mut v = vec![E::ZERO; setup.reps];
        for &j in &kept {
            for (a, b) in v.iter_mut().zip(posted_per_dealer(to, j)) {
                *a = a.add(b);
            }
        }
        if *plan(to) == RecipientPlan::LieInSum {
            v[0] = v[0].add(E::ONE);
        }
        v
    });
    let check_post = (setup.reps * E::LIMBS * 3).div_ceil(2) + 1;
    traffic.chain_checks = posting.len() * check_post;
    let Some(code) = Code::new(posting.iter().map(|&v| setup.points[v]).collect(), setup.f) else {
        return Err(Stopped::TooFewChecks { named });
    };
    let column = |values: &[Vec<E>], r: usize| -> Vec<E> { values.iter().map(|v| v[r]).collect() };
    let passed = (0..setup.reps).all(|r| code.is_codeword(&column(&combined, r)));

    let mut escalated = false;
    if !passed {
        escalated = true;
        // Every posting recipient posts its values per dealer.
        traffic.chain_disputes += posting.len() * kept.len() * (check_post - 1);
        let detail: Vec<Vec<Vec<E>>> = setup.par(posting.len(), |k| {
            kept.iter()
                .map(|&j| posted_per_dealer(posting[k], j))
                .collect()
        });
        for (k, &to) in posting.iter().enumerate() {
            let mut sum = vec![E::ZERO; setup.reps];
            for w in &detail[k] {
                for (a, &b) in sum.iter_mut().zip(w) {
                    *a = a.add(b);
                }
            }
            if sum != combined[k] {
                named.entry(to).or_insert(RecipientFault::InconsistentSum);
            }
        }
        // The quick test's coins come from everything just posted. Coins known beforehand would
        // let corrupt recipients choose their values to hide a bad dealing from it.
        let mut posted = Vec::new();
        for per_recipient in &detail {
            for w in per_recipient {
                posted.extend_from_slice(&pack(w));
            }
        }
        let dual = code.dual_vectors(&[b"sparse/dual", coin, &keccak(&[&posted])], setup.reps);
        // Per dealer: decode each repetition and settle every off position by a key reveal.
        let verdicts: Vec<Result<BTreeSet<usize>, ()>> = setup.par(kept.len(), |kj| {
            let mut off = BTreeSet::new();
            for r in 0..setup.reps {
                let y: Vec<E> = detail.iter().map(|d| d[kj][r]).collect();
                if code.passes(&y, &dual) {
                    continue;
                }
                off.extend(code.decode(&y).ok_or(())?);
            }
            Ok(off)
        });
        for (kj, verdict) in verdicts.into_iter().enumerate() {
            let d = &dealings[kept[kj]];
            match verdict {
                Err(()) => {
                    dropped.entry(d.dealer).or_insert(DealerFault::Undecodable);
                }
                Ok(off) => {
                    for k in off {
                        let to = posting[k];
                        traffic.chain_disputes += key_reveal_bytes;
                        let committed = public_opening(setup, d, to)
                            .map(|p| combine(setup, &gammas[kept[kj]], &p));
                        if committed.as_ref() == Some(&detail[k][kj]) {
                            dropped
                                .entry(d.dealer)
                                .or_insert(DealerFault::OffPolynomial { to });
                        } else {
                            named
                                .entry(to)
                                .or_insert(RecipientFault::LiedInCheck { dealer: d.dealer });
                        }
                    }
                }
            }
        }
    }

    // Extraction over the dealers that remain, for the recipients that remain.
    let kept = live(&dropped);
    let proven = dropped
        .values()
        .filter(|f| {
            unavailability == Unavailability::CountsAsCorrupt
                || !matches!(f, DealerFault::Unavailable { .. })
        })
        .count();
    let t_left = t_d.saturating_sub(proven);
    let per_chunk = kept.len().saturating_sub(t_left);
    let matrix = extractor(per_chunk, kept.len().clamp(1, F::MAX_POINTS));
    let remaining: Vec<Vid> = (0..n).filter(|v| !named.contains_key(v)).collect();
    let rows: Vec<Vec<E>> = setup.par(remaining.len(), |k| {
        let to = remaining[k];
        let mut out = Vec::with_capacity(setup.chunks * per_chunk);
        for c in 0..setup.chunks {
            let column: Vec<E> = kept
                .iter()
                .map(|&j| received[to].shares[j].as_ref().unwrap()[c])
                .collect();
            for row in &matrix {
                out.push(
                    column
                        .iter()
                        .zip(row)
                        .fold(E::ZERO, |acc, (&s, &m)| acc.add(s.scale(m))),
                );
            }
        }
        out
    });
    Ok(Outcome {
        dealers: kept.iter().map(|&j| dealings[j].dealer).collect(),
        dropped,
        named,
        t_d: t_left,
        per_chunk,
        rows: remaining.into_iter().zip(rows).collect(),
        escalated,
        traffic,
    })
}

/// What everyone computes when a recipient reveals the pair key for one committed body: the
/// payload, if the body under the dealer's root at that position is a well-formed payload sealed
/// under the key the pair committed to. (The path under the root and the key's opening in the
/// dealer's key book are checked here as a verifier would: a body that is not under the root, or
/// a key that is not in the book, is no opening.)
fn public_opening<E: Fe>(setup: &Setup<E>, d: &Dealing, to: Vid) -> Option<Vec<E>> {
    let sealed = d.body(setup.body_len(), to);
    let path = d.tree.path(to as u32)?;
    if !path.verify(
        &d.root,
        setup.n as u32,
        setup.deal_leaf(d.dealer, to, sealed),
    ) {
        return None;
    }
    let key = setup.pair_key(d.dealer, to);
    let book = setup.key_book(d.dealer);
    if !book
        .path(to as u32)?
        .verify(&book.root(), setup.n as u32, setup.key_leaf(d.dealer, to))
    {
        return None;
    }
    open_payload(setup, d.dealer, to, &key, sealed)
}
