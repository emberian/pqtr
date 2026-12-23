//! pqtr-bft's certificate rule (`Subject::quorum`, which `Commit::settle` and `decides` call)
//! against the model's decision guard: `Decide` of `tstep` (Tendermint_Model.thy) in the state
//! whose precommits are the given votes (`cert_decides` of export `coupling`).
//!
//! The model is given the votes that are precommits of the subject's instance, epoch and height
//! under their seat's key; the code is given all of them. Lists hold valid votes of 2f - 1 to n
//! seats for the subject and any number of votes that do not belong: another round, another
//! block, nil, a prevote, another height, epoch or instance, a seat again, a signature under
//! another seat's key. The code counts the votes that belong and passes over the rest, as the
//! model counts senders (difference D1 of the pqtr-tske and pqtr-mpc certificates does not
//! hold here). `differs_a_long_list_is_refused_unread` pins what remains: a list of more than
//! four entries per seat is refused, whatever it holds.
use pqtr_bft::machine::Kind;
use pqtr_bft::msg::{Extension, Subject, Vote};
use pqtr_bft::sim::Members;
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_core::Hash;

const NEEDS: &[&str] = &["cert_decides"];

fn model(r: &mut Runner, f: usize, votes: &[(u32, u32, u64)], round: u32, value: u64) -> bool {
    let rows = votes.iter().map(|(p, r, v)| format!("{p} {r} {v}"));
    r.ints(
        Req::new("cert_decides")
            .tok(f)
            .list(rows)
            .tok(round)
            .tok(value)
            .as_str(),
    )[0] == 1
}

fn block(v: u64) -> Hash {
    let mut h = [0x33; 32];
    h[..8].copy_from_slice(&v.to_le_bytes());
    h
}

const INSTANCE: Hash = [7; 32];
const EPOCH: u64 = 2;
const HEIGHT: u64 = 11;

struct Made {
    vote: Vote,
    /// What the model is given: (seat, round, block) of a precommit of this height under its
    /// seat's key, or nothing.
    model: Option<(u32, u32, u64)>,
}

fn precommit(
    m: &Members,
    seat: u32,
    signer: usize,
    height: u64,
    round: u32,
    value: Option<u64>,
) -> Vote {
    Vote::new(
        Kind::Precommit,
        INSTANCE,
        EPOCH,
        height,
        round,
        value.map(block),
        seat,
        Extension::default(),
    )
    .signed_by(&m.secret[signer])
}

/// A vote that does not belong to the subject (round r, block 0), of kind `k`.
fn stray(m: &Members, rng: &mut Rng, n: usize, r: u32, k: u64) -> Made {
    let seat = rng.below(n as u64) as u32;
    let s = seat as usize;
    let (vote, model) = match k {
        0 => (
            precommit(m, seat, s, HEIGHT, r + 1, Some(0)),
            Some((seat, r + 1, 0)),
        ),
        1 => (
            precommit(m, seat, s, HEIGHT, r, Some(1)),
            Some((seat, r, 1)),
        ),
        2 => (precommit(m, seat, s, HEIGHT, r, None), None),
        3 => {
            let v = Vote::new(
                Kind::Prevote,
                INSTANCE,
                EPOCH,
                HEIGHT,
                r,
                Some(block(0)),
                seat,
                Extension::default(),
            )
            .signed_by(&m.secret[s]);
            (v, None)
        }
        4 => (precommit(m, seat, s, HEIGHT + 1, r, Some(0)), None),
        5 => {
            let v = Vote::new(
                Kind::Precommit,
                INSTANCE,
                EPOCH + 1,
                HEIGHT,
                r,
                Some(block(0)),
                seat,
                Extension::default(),
            )
            .signed_by(&m.secret[s]);
            (v, None)
        }
        6 => {
            let v = Vote::new(
                Kind::Precommit,
                [8; 32],
                EPOCH,
                HEIGHT,
                r,
                Some(block(0)),
                seat,
                Extension::default(),
            )
            .signed_by(&m.secret[s]);
            (v, None)
        }
        // under another seat's key
        _ => (precommit(m, seat, (s + 1) % n, HEIGHT, r, Some(0)), None),
    };
    Made { vote, model }
}

#[test]
fn quorum_is_the_models_decide() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xbf7);
    let (mut decided, mut not, mut with_strays) = (0, 0, 0);
    for n in [4usize, 7, 10] {
        let f = (n - 1) / 3;
        let members = Members::new(n, n as u64);
        let roster = members.equal().unwrap();
        for case in 0..60 {
            let round = rng.below(5) as u32;
            let k = rng.range((2 * f - 1) as u64, n as u64 + 1) as usize;
            let seats = rng.subset(n, k);
            let mut made: Vec<Made> = seats
                .iter()
                .map(|&s| Made {
                    vote: precommit(&members, s as u32, s, HEIGHT, round, Some(0)),
                    model: Some((s as u32, round, 0)),
                })
                .collect();
            let strays = rng.below(n as u64 + 1);
            for _ in 0..strays {
                let kind = rng.below(9);
                if kind == 8 && !made.is_empty() {
                    // a seat again: a copy of a vote already there
                    let i = rng.below(made.len() as u64) as usize;
                    let again = Made {
                        vote: made[i].vote.clone(),
                        model: made[i].model,
                    };
                    made.push(again);
                } else {
                    made.push(stray(&members, &mut rng, n, round, kind.min(7)));
                }
            }
            let order = {
                let mut o: Vec<usize> = (0..made.len()).collect();
                rng.shuffle(&mut o);
                o
            };
            let votes: Vec<Vote> = order.iter().map(|&i| made[i].vote.clone()).collect();
            let given: Vec<(u32, u32, u64)> = order.iter().filter_map(|&i| made[i].model).collect();
            let subject = Subject {
                kind: Kind::Precommit,
                instance: INSTANCE,
                epoch: EPOCH,
                height: HEIGHT,
                round,
                value: Some(block(0)),
            };
            let code = subject.quorum(&votes, &roster);
            let m = model(&mut r, f, &given, round, 0);
            assert_eq!(
                code.is_some(),
                m,
                "n {n}, case {case}: {k} seats for the subject, {strays} strays"
            );
            if let Some(counted) = code {
                // what is kept is one vote per seat, all for the subject
                assert_eq!(counted.len(), k, "n {n}, case {case}");
                decided += 1;
            } else {
                not += 1;
            }
            if strays > 0 {
                with_strays += 1;
            }
        }
    }
    eprintln!("decided {decided}, not {not}, with votes that do not belong {with_strays}");
    assert!(decided > 40 && not > 20 && with_strays > 100);
}

/// What remains of D1: a list of more than four entries per seat is refused unread. It holds a
/// quorum here, and the model decides.
#[test]
fn differs_a_long_list_is_refused_unread() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let n = 4;
    let members = Members::new(n, 99);
    let roster = members.equal().unwrap();
    let mut votes: Vec<Vote> = (0..3)
        .map(|s| precommit(&members, s, s as usize, HEIGHT, 0, Some(0)))
        .collect();
    let subject = Subject {
        kind: Kind::Precommit,
        instance: INSTANCE,
        epoch: EPOCH,
        height: HEIGHT,
        round: 0,
        value: Some(block(0)),
    };
    assert!(subject.quorum(&votes, &roster).is_some());
    while votes.len() <= 4 * n {
        votes.push(precommit(&members, 3, 3, HEIGHT, 1, Some(0)));
    }
    assert!(
        subject.quorum(&votes, &roster).is_none(),
        "seventeen entries for four seats"
    );
    let given: Vec<(u32, u32, u64)> = votes.iter().map(|v| (v.seat, v.round, 0)).collect();
    assert!(
        model(&mut r, 1, &given, 0, 0),
        "the model decides on the same precommits"
    );
}
