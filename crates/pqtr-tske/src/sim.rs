//! Runs key generation among validator objects over a board on a chain,
//! with the corrupt seats driven by an adversary that sees every honest
//! message of a phase before it sends its own and may send anything.
//!
//! The chain is real consensus (`pqtr_bft`) among every seat's node on a
//! simulated network ([OnChain]). Each phase is one height: a seat's RATIFY
//! of that height carries the root of what it posted in the phase
//! (`dkg::seal`), and the board admits the statements the next block
//! records before it reads a post. Consensus is played honestly by every
//! node; the adversary chooses what its seats post and send.
use crate::app::{Releaser, instance};
use crate::dkg::{Board, Fault, Opening, PHASES, Phase, Post, Public, Stall, Step, seal};
use crate::params::{Seat, Setup};
use crate::pool::PoolPublic;
use crate::validator::{ShareBook, Validator};
use pqtr_bft::chain::Config;
use pqtr_bft::msg::Slot;
use pqtr_bft::sim::{Members, Rng, Sim};
use pqtr_core::auth::{Admission, Signed};
use pqtr_core::sig::{SigningKey, VerifyKey, keygen};
use pqtr_core::{Hash, keccak};
use std::collections::BTreeMap;
use std::sync::Arc;

/// What the adversary sees when it moves in a phase.
pub struct View<'a> {
    pub setup: &'a Setup,
    /// Every post of the closed phases.
    pub board: &'a Board,
    /// The honest posts of the current phase, as sent: they are on record
    /// only when the phase's height is.
    pub pending: &'a [Post],
    /// The verdict on all closed phases.
    pub public: &'a Public,
    /// Every private opening addressed to a corrupt seat.
    pub inbox: &'a [Opening],
}

#[derive(Default)]
pub struct Moves {
    /// Posts from corrupt seats, each registered in its seat's transcript
    /// of the phase's round. Posts naming an honest seat, and second posts
    /// of a seat in a phase, are dropped.
    pub posts: Vec<Post>,
    /// Private openings to honest seats. Phase 2 only. They are delivered
    /// before the honest dealers' own.
    pub private: Vec<Opening>,
}

pub trait Adversary {
    fn act(&mut self, phase: Phase, view: &View) -> Moves;

    /// The verdict on phase 8 named the signs of every slot.
    fn verdict(&mut self, _public: &Public) {}
}

/// Corrupt seats that send nothing.
pub struct Silent;

impl Adversary for Silent {
    fn act(&mut self, _: Phase, _: &View) -> Moves {
        Moves::default()
    }
}

#[derive(Default, Debug, Clone)]
pub struct Traffic {
    /// Bytes of posts (seat and body) on the board per phase.
    pub board: [u64; PHASES],
    /// Bytes of the openings that authenticate them, per phase: what a
    /// reader of all of a seat's posts of the round needs beside the root.
    pub openings: [u64; PHASES],
    /// Statements on record that cover posts. Each puts 32 bytes of root
    /// into a RATIFY its node signs anyway.
    pub statements: u64,
    /// Bytes of private openings.
    pub private: u64,
    /// What seat 0's consensus node received during the generation: every
    /// proposal, vote and RATIFY of its heights, signatures included.
    pub consensus: pqtr_bft::sim::Traffic,
}

impl Traffic {
    /// What the protocol sends beside consensus: posts, their openings, the
    /// roots, private openings.
    pub fn total(&self) -> u64 {
        self.board.iter().sum::<u64>()
            + self.openings.iter().sum::<u64>()
            + 32 * self.statements
            + self.private
    }
}

pub struct Outcome {
    pub board: Board,
    pub pool: Arc<PoolPublic>,
    /// Seats the board proves misbehaved, with the faults.
    pub faults: BTreeMap<Seat, Vec<Fault>>,
    pub absent: Vec<Seat>,
    pub rebuilt: Vec<Seat>,
    pub books: Vec<ShareBook>,
    pub traffic: Traffic,
    /// Projection passes the generation made: one, plus one for every pass
    /// that named a dealer.
    pub passes: usize,
}

/// A generation that produced no pool, with what the board proves about
/// why: the faults name every dealer whose projection was over the bound.
#[derive(Debug)]
pub struct Abandoned {
    pub stall: Stall,
    pub faults: BTreeMap<Seat, Vec<Fault>>,
}

/// Apply `f` to every item on all cores, preserving order.
pub fn par_map<T: Send, R: Send>(items: &mut [T], f: impl Fn(&mut T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(items.len().max(1));
    let chunk = items.len().div_ceil(threads).max(1);
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks_mut(chunk)
            .map(|c| s.spawn(|| c.iter_mut().map(&f).collect::<Vec<R>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("worker panicked"))
            .collect()
    })
}

/// Deterministic signing keys for a test roster.
pub fn roster(tag: &[u8], n: usize) -> (Vec<VerifyKey>, Vec<Arc<SigningKey>>) {
    let mut seats: Vec<usize> = (0..n).collect();
    let keys = par_map(&mut seats, |&mut i| {
        keygen(&keccak(&[
            b"pqtr/tske/v1/test-roster",
            tag,
            &(i as u32).to_le_bytes(),
        ]))
    });
    let (vks, sks): (Vec<_>, Vec<_>) = keys.into_iter().unzip();
    (vks, sks.into_iter().map(Arc::new).collect())
}

/// The chain of a generation: every seat's consensus node, with
/// [Releaser] as its application, on a network that delivers within three
/// units. One round of statements is one height.
pub struct OnChain {
    pub sim: Sim<Releaser>,
    rng: Rng,
}

impl OnChain {
    /// Nodes for the roster `keys` sign for, with equal power, and height 1
    /// decided. Their applications hold their RATIFYs for the roots of the
    /// rounds ([Releaser::sessions]).
    pub fn new(chain_id: u64, public: Vec<VerifyKey>, secret: Vec<Arc<SigningKey>>) -> Self {
        let seed = u64::from_le_bytes(
            keccak(&[b"pqtr/tske/v1/on-chain", &instance(chain_id)])[..8]
                .try_into()
                .unwrap(),
        );
        let members = Members { public, secret };
        let roster = members.equal().expect("a roster of at least four");
        let cfg = Config::new(instance(chain_id), roster);
        let app = |m: usize| {
            let mut app = Releaser::new(m as Seat, chain_id);
            app.sessions = true;
            app
        };
        let mut sim = Sim::new(cfg.into(), members, app).expect("one roster");
        sim.start();
        let mut chain = Self {
            sim,
            rng: Rng(seed),
        };
        chain.decide(1);
        chain
    }

    /// The height every honest node has decided: its RATIFY is the open
    /// round.
    pub fn height(&self) -> u64 {
        let heights = self.sim.honest().map(|(_, n)| n.chain().height());
        heights.min().unwrap_or(0)
    }

    /// The statement round of the open height.
    pub fn round(&self) -> u64 {
        Slot {
            height: self.height(),
            round: None,
        }
        .number()
    }

    fn decide(&mut self, height: u64) {
        let done = |s: &Sim<Releaser>| s.honest().all(|(_, n)| n.height() > height);
        let time = self.sim.run(&mut self.rng, 3, 1 << 24, done);
        time.expect("a height is decided with every node honest in consensus");
    }

    /// Close the open round: each seat named in `roots` signs its RATIFY with
    /// that root (None: it sent nothing), and the others sign none. Heights
    /// are decided until the record of the round's RATIFYs is closed
    /// (`Chain::closed`), and the statements it holds are returned: one
    /// record, read alike by every party.
    pub fn close(&mut self, roots: &BTreeMap<Seat, Option<Hash>>) -> Vec<Signed> {
        let at = self.height();
        let round = self.round();
        for (&seat, root) in roots {
            let m = seat as usize;
            let ext = match self.sim.nodes.get_mut(m).and_then(Option::as_mut) {
                Some(node) => node.app.extension(*root),
                None => continue,
            };
            self.sim.provide(m, at, ext);
        }
        let mut next = at + 1;
        loop {
            self.decide(next);
            let (_, node) = self.sim.honest().next().expect("an honest node");
            if node.chain().closed(at) {
                let all = node.chain().ratifies(at).filter_map(|r| r.signed());
                return all.filter(|s| s.statement.round == round).collect();
            }
            next += 1;
        }
    }
}

/// Run the eight phases on a chain of its own. `keys` sign for the roster
/// of `setup`; `honest` are the validators that follow the protocol, and
/// every other seat is the adversary's. `beacons` are published after phases
/// 1, 4 and 5 close.
pub fn run_dkg(
    setup: &Arc<Setup>,
    keys: &[Arc<SigningKey>],
    honest: Vec<Validator>,
    adv: &mut dyn Adversary,
    beacons: (Hash, Hash, Hash),
) -> Result<Outcome, Abandoned> {
    let mut chain = OnChain::new(setup.chain_id, setup.roster.clone(), keys.to_vec());
    run_dkg_on(&mut chain, setup, honest, adv, beacons)
}

/// Run the eight phases on `chain`, from its open height on: phase k is sent
/// in the round of one height and read off the next block.
pub fn run_dkg_on(
    chain: &mut OnChain,
    setup: &Arc<Setup>,
    mut honest: Vec<Validator>,
    adv: &mut dyn Adversary,
    beacons: (Hash, Hash, Hash),
) -> Result<Outcome, Abandoned> {
    let mut board = Board::new(setup);
    let mut traffic = Traffic::default();
    let mut adv_inbox: Vec<Opening> = vec![];
    let seat_index: BTreeMap<Seat, usize> = honest
        .iter()
        .enumerate()
        .map(|(i, v)| (v.seat, i))
        .collect();
    let mut public = Public::default();
    let before = chain.sim.received[0];

    macro_rules! phase {
        ($phase:expr, $honest:expr) => {{
            let posts: Vec<Option<Post>> = $honest;
            let posts: Vec<Post> = posts.into_iter().flatten().collect();
            let round = chain.round();
            board.open($phase, round);
            let moves = adv.act(
                $phase,
                &View {
                    setup,
                    board: &board,
                    pending: &posts,
                    public: &public,
                    inbox: &adv_inbox,
                },
            );
            let theirs = moves
                .posts
                .into_iter()
                .filter(|p| p.body.phase() == $phase && !seat_index.contains_key(&p.from));
            // Every seat signs a RATIFY; one that posted puts the root of its
            // round in it.
            let mut roots: BTreeMap<Seat, Option<Hash>> =
                (0..setup.n as Seat).map(|s| (s, None)).collect();
            let mut sent = vec![];
            for p in posts.into_iter().chain(theirs) {
                if roots.get(&p.from) != Some(&None) {
                    continue;
                }
                // The transcript's seed salts nothing for broadcasts (`dkg::seal`); its tag is
                // its own, apart from the round keys' seed commitments (`roundkey`).
                let seed = keccak(&[
                    b"pqtr/tske/v1/board-transcript-seed",
                    &setup.id,
                    &p.from.to_le_bytes(),
                    &round.to_le_bytes(),
                ]);
                if let Some((closed, openings)) = seal(p.from, round, seed, &[(setup, &p)]) {
                    roots.insert(p.from, Some(closed.statement().root));
                    sent.push((p, openings));
                }
            }
            for s in chain.close(&roots) {
                if board.admit(s) == Admission::Recorded {
                    traffic.statements += 1;
                }
            }
            for (p, openings) in sent {
                let ours = seat_index.contains_key(&p.from);
                let admitted = board.post(setup, p, &openings[0]);
                assert!(admitted || !ours, "an honest post is admitted");
            }
            let (posted, opened) = board.wire_bytes($phase);
            traffic.board[$phase as usize] = posted;
            traffic.openings[$phase as usize] = opened;
            moves.private
        }};
    }

    phase!(Phase::Commit, par_map(&mut honest, |v| v.commit()));
    board.beacon1 = beacons.0;
    public = Public::after_commit(setup, &board);

    let deals = par_map(&mut honest, |v| v.deal(&public));
    // The honest dealers' private openings. The adversary reads its own at
    // once; the ones between honest seats are in flight until it has moved.
    let mut in_flight: Vec<(Seat, usize, Opening)> = vec![];
    for d in 0..honest.len() {
        if honest[d].dealing.is_none() {
            continue;
        }
        let from = honest[d].seat;
        for to in 0..setup.n as Seat {
            let o = honest[d].opening_for(to).expect("dealer");
            traffic.private += o.wire_len() as u64;
            match seat_index.get(&to) {
                Some(&r) => in_flight.push((from, r, o)),
                None => adv_inbox.push(o),
            }
        }
    }
    let private = phase!(Phase::Deal, deals);
    // The adversary's openings arrive first, each on the channel of one of
    // its own seats: the dealer's when that seat is corrupt, some corrupt
    // seat when the opening names an honest dealer. A private channel names
    // its sender, so the receiver sees the difference.
    let corrupt = (0..setup.n as Seat).find(|s| !seat_index.contains_key(s));
    for o in private {
        let from = match seat_index.contains_key(&o.dealer) {
            true => corrupt,
            false => Some(o.dealer),
        };
        let (Some(from), Some(&r)) = (from, seat_index.get(&o.to)) else {
            continue;
        };
        traffic.private += o.wire_len() as u64;
        // A refused opening is one the receiver will report missing.
        let _ = honest[r].receive(from, o);
    }
    for (from, r, o) in in_flight {
        // A refused opening is one the receiver will report missing.
        let _ = honest[r].receive(from, o);
    }
    public.after_deal(setup, &board);

    phase!(
        Phase::Complain,
        par_map(&mut honest, |v| v.complain(&public))
    );
    phase!(
        Phase::Answer,
        par_map(&mut honest, |v| v.answer(&board, &public))
    );
    board.beacon_signs = beacons.1;
    public.after_answer(setup, &board);

    phase!(
        Phase::ShareCommit,
        par_map(&mut honest, |v| v.share_commit(&public))
    );
    board.beacon2 = beacons.2;
    public.after_share_commit(setup, &board);

    phase!(
        Phase::Fingerprint,
        par_map(&mut honest, |v| v.fingerprint(&public))
    );
    public.after_fingerprint(setup, &board);
    phase!(
        Phase::FpComplain,
        par_map(&mut honest, |v| v.fp_complain(&public))
    );
    public.after_fp_complain(setup, &board);

    phase!(Phase::Reveal, par_map(&mut honest, |v| v.reveal(&public)));
    let mut verdict = public.after_reveal(setup, &board);
    // A pass that named a dealer is followed by another without it: the
    // dealers post the hints they made in phase 6.
    while verdict == Ok(Step::Rerun) {
        let [hint, complain, reveal] = Phase::later(public.pass);
        phase!(hint, par_map(&mut honest, |v| v.hint(&public)));
        public.after_hint(setup, &board);
        phase!(complain, par_map(&mut honest, |v| v.hint_complain(&public)));
        public.after_hint_complain(setup, &board);
        phase!(reveal, par_map(&mut honest, |v| v.hint_reveal(&public)));
        verdict = public.after_hint_reveal(setup, &board);
    }
    if let Err(stall) = verdict {
        for node in chain.sim.nodes.iter_mut().flatten() {
            node.app.record_faults(&public.faults);
        }
        honest.iter_mut().for_each(Validator::abandon);
        return Err(Abandoned {
            stall,
            faults: public.faults,
        });
    }

    par_map(&mut honest, |v| v.settle(&public));
    adv.verdict(&public);
    let after = chain.sim.received[0];
    traffic.consensus = pqtr_bft::sim::Traffic {
        blocks: after.blocks - before.blocks,
        votes: after.votes - before.votes,
        ratifies: after.ratifies - before.ratifies,
        commits: after.commits - before.commits,
        app: after.app - before.app,
    };
    let faults = public.faults.clone();
    let absent = public.absent.iter().copied().collect();
    let rebuilt = public.rebuild.iter().copied().collect();
    let passes = public.pass + 1;
    let pool = Arc::new(
        PoolPublic::new(setup.clone(), public).expect("the verdict named every slot's signs"),
    );
    let books = honest.into_iter().map(Validator::finish).collect();
    Ok(Outcome {
        board,
        pool,
        faults,
        absent,
        rebuilt,
        books,
        traffic,
        passes,
    })
}
