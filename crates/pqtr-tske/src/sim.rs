//! Runs key generation among validator objects over a board, with the
//! corrupt seats driven by an adversary that sees every honest message of a
//! phase before it sends its own and may send anything.
use crate::dkg::{Board, Fault, Opening, PHASES, Phase, Post, Public, Stall, Step};
use crate::params::{Seat, Setup};
use crate::pool::PoolPublic;
use crate::sig::{SigningKey, VerifyKey, keygen};
use crate::validator::{ShareBook, Validator};
use pqtr_core::{Hash, keccak};
use std::collections::BTreeMap;
use std::sync::Arc;

/// What the adversary sees when it moves in a phase.
pub struct View<'a> {
    pub setup: &'a Setup,
    /// Every post so far, including the honest posts of the current phase.
    pub board: &'a Board,
    /// The verdict on all closed phases.
    pub public: &'a Public,
    /// Every private opening addressed to a corrupt seat.
    pub inbox: &'a [Opening],
}

#[derive(Default)]
pub struct Moves {
    /// Posts from corrupt seats. The board drops posts without a valid
    /// signature of a roster member, and second posts in a phase.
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
    /// Bytes posted on the board per phase, signatures included.
    pub board: [u64; PHASES],
    /// Bytes of private openings.
    pub private: u64,
}

impl Traffic {
    pub fn total(&self) -> u64 {
        self.board.iter().sum::<u64>() + self.private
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

/// Run the eight phases. `honest` are the validators that follow the
/// protocol; every other seat is the adversary's. `beacons` are published
/// after phases 1, 4 and 5 close.
pub fn run_dkg(
    setup: &Arc<Setup>,
    mut honest: Vec<Validator>,
    adv: &mut dyn Adversary,
    beacons: (Hash, Hash, Hash),
) -> Result<Outcome, Abandoned> {
    let mut board = Board::default();
    let mut traffic = Traffic::default();
    let mut adv_inbox: Vec<Opening> = vec![];
    let seat_index: BTreeMap<Seat, usize> = honest
        .iter()
        .enumerate()
        .map(|(i, v)| (v.seat, i))
        .collect();
    let mut public = Public::default();

    macro_rules! phase {
        ($phase:expr, $honest:expr) => {{
            let posts: Vec<Option<Post>> = $honest;
            for p in posts.into_iter().flatten() {
                assert!(board.post(setup, p), "an honest post is admitted");
            }
            let moves = adv.act(
                $phase,
                &View {
                    setup,
                    board: &board,
                    public: &public,
                    inbox: &adv_inbox,
                },
            );
            for p in moves.posts {
                if p.body.phase() == $phase && !seat_index.contains_key(&p.from) {
                    board.post(setup, p);
                }
            }
            traffic.board[$phase as usize] = board.wire_bytes($phase);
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
        honest.iter_mut().for_each(Validator::abandon);
        return Err(Abandoned {
            stall,
            faults: public.faults,
        });
    }

    par_map(&mut honest, |v| v.settle(&public));
    adv.verdict(&public);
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
