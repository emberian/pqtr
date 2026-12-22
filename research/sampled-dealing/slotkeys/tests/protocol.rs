//! End to end: makers deal, the board checks, holders read and complain,
//! senders seal with construction A's envelope, the lane resolves, holders
//! publish, anyone opens.
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::sha3_256;
use pqtr_core::sig::{self, SigningKey};
use slotkeys::deal::{Fault, Params, Statement, Tamper, deal_with, secret_of, verify};
use slotkeys::fq::{Drbg, F};
use slotkeys::pair::{Pair, pair_id};
use slotkeys::slot::{
    Board, Cheat, Complaint, Holder, Lane, Named, OpenError, Rejected, Released, make, open, seal,
    seal_to,
};
use std::collections::BTreeMap;

struct World {
    board: Board,
    holders: Vec<Holder>,
    signers: BTreeMap<u32, SigningKey>,
    /// Each maker's end of its pairs, by holder.
    pairs: BTreeMap<u32, Vec<Pair>>,
    rng: Drbg,
}

fn world(params: Params, outcomes: u32, makers: &[u32]) -> World {
    let lane = Lane {
        params,
        chain_id: 7,
        epoch: 3,
        lane: 40,
        outcomes,
        holders: sha3_256(&[b"holder body"]),
    };
    let tags = lane.tags();
    let mut board = Board::new(lane);
    let mut holders: Vec<Holder> = (0..params.holders as u16).map(Holder::new).collect();
    let mut signers = BTreeMap::new();
    let mut pairs = BTreeMap::new();
    for &m in makers {
        let (vk, sk) = sig::keygen(&sha3_256(&[b"maker", &m.to_le_bytes()]));
        board.register_signer(m, vk);
        signers.insert(m, sk);
        let mut mine = Vec::new();
        for h in holders.iter_mut() {
            // Stands for one KEM exchange per pair per epoch.
            let secret = sha3_256(&[b"pair", &m.to_le_bytes(), &h.index.to_le_bytes()]);
            let id = pair_id(m, h.index);
            let theirs = Pair::new(secret, id, &tags).unwrap();
            board.register_pair(m, h.index, theirs.public());
            h.add_pair(m, theirs);
            mine.push(Pair::new(secret, id, &tags).unwrap());
        }
        pairs.insert(m, mine);
    }
    World {
        board,
        holders,
        signers,
        pairs,
        rng: Drbg::new([42; 32]),
    }
}

impl World {
    fn post(&mut self, maker: u32, cheat: &Cheat) -> Result<(), Rejected> {
        let lane = self.board.lane.clone();
        let post = make(
            &lane,
            maker,
            &self.signers[&maker],
            self.pairs.get_mut(&maker).unwrap(),
            &mut self.rng,
            cheat,
        );
        self.board.submit(post)
    }

    /// Every holder reads; every complaint is judged.
    fn read_all(&mut self) -> Vec<Named> {
        let complaints: Vec<Complaint> = self
            .holders
            .iter_mut()
            .flat_map(|h| h.read(&self.board))
            .collect();
        let named = complaints
            .iter()
            .filter_map(|c| self.board.complain(c))
            .collect();
        for h in self.holders.iter_mut() {
            h.prune(&self.board);
        }
        named
    }

    fn resolve(&mut self, outcome: u32) -> Vec<Released> {
        let board = &self.board;
        self.holders
            .iter_mut()
            .flat_map(|h| h.resolve(board, outcome))
            .collect()
    }
}

fn p_dealing_bytes(w: &World, outcome: u32, maker: u32) -> usize {
    w.board.dealing_bytes(outcome, maker).unwrap()
}

fn small() -> Params {
    Params::new(9, 6, 64, 8)
}

#[test]
fn an_honest_lane_opens_its_realized_outcome_and_nothing_else() {
    let makers = [3u32, 11, 12, 40, 77, 90];
    let mut w = world(small(), 2, &makers);
    for m in makers {
        w.post(m, &Cheat::default()).unwrap();
    }
    // Not usable while complaints may still arrive.
    assert!(w.board.usable(0).is_empty());
    assert_eq!(
        seal(&w.board, 0, 5, 4, b"ctx", b"m", &mut w.rng).err(),
        Some(OpenError::TooFewKeys { usable: 0 })
    );
    assert!(w.read_all().is_empty());
    w.board.close();
    assert_eq!(w.board.usable(0), makers);
    assert_eq!(w.board.usable(1), makers);

    let yes = seal(
        &w.board,
        0,
        5,
        4,
        b"auction",
        b"bid if it passes",
        &mut w.rng,
    )
    .unwrap();
    let no = seal(
        &w.board,
        1,
        5,
        4,
        b"auction",
        b"bid if it fails",
        &mut w.rng,
    )
    .unwrap();
    assert_eq!(yes.ciphertext.len(), 127 + 41 + 1120 * 5 + 16);
    // Only the 4 holders that cannot derive their shares get an envelope.
    assert_eq!(w.board.posted_bytes(0, 3).unwrap(), {
        let p = small();
        1184 + p_dealing_bytes(&w, 0, 3) + 4 * (slotkeys::fq::packed_len(p.share_len()) + 16 + 48)
    });
    assert_eq!(yes.makers.len(), 5);
    // Before the lane resolves nothing is published and nothing opens.
    assert!(matches!(
        open(&mut w.board, &yes, b"auction", &[]),
        Err(OpenError::TooFewShares { have: 0, .. })
    ));

    // Outcome 0 is admitted. Holders publish its shares and erase the lane.
    let released = w.resolve(0);
    assert_eq!(released.len(), 9 * makers.len());
    assert!(
        released
            .iter()
            .all(|r| r.outcome == 0 && w.board.share_ok(r))
    );
    for h in &w.holders {
        for &m in &makers {
            assert!(!h.holds(0, m) && !h.holds(1, m));
        }
    }
    assert!(
        w.resolve(1).is_empty(),
        "nothing is left to publish for the other outcome"
    );

    assert_eq!(
        open(&mut w.board, &yes, b"auction", &released).unwrap(),
        b"bid if it passes"
    );
    assert_eq!(
        open(&mut w.board, &yes, b"other", &released).err(),
        Some(OpenError::Envelope(pqtr_sched::Error::WrongContext))
    );

    // Any 6 holders' shares suffice, 5 do not.
    let from = |holders: &[u16]| -> Vec<Released> {
        released
            .iter()
            .filter(|r| holders.contains(&r.share.index))
            .cloned()
            .collect()
    };
    assert_eq!(
        open(&mut w.board, &yes, b"auction", &from(&[8, 1, 3, 4, 6, 7])).unwrap(),
        b"bid if it passes"
    );
    assert!(matches!(
        open(&mut w.board, &yes, b"auction", &from(&[0, 1, 2, 3, 4])),
        Err(OpenError::TooFewShares { have: 5, .. })
    ));

    // Wrong shares are recognised one by one and skipped.
    let mut mixed = from(&[0, 1, 2, 3, 4, 5, 6]);
    for r in mixed.iter_mut().filter(|r| r.share.index == 2) {
        r.share.values[0] = r.share.values[0] + F(1);
    }
    assert!(mixed.iter().any(|r| !w.board.share_ok(r)));
    assert_eq!(
        open(&mut w.board, &yes, b"auction", &mixed).unwrap(),
        b"bid if it passes"
    );
    let mut short = from(&[0, 1, 2, 3, 4, 5]);
    for r in short.iter_mut().filter(|r| r.share.index == 2) {
        r.share.salt[0] ^= 1;
    }
    assert!(matches!(
        open(&mut w.board, &yes, b"auction", &short),
        Err(OpenError::TooFewShares { have: 5, .. })
    ));

    // The unrealized outcome stays sealed: its shares were erased, and the
    // realized outcome's shares are not shares of its keys.
    assert!(matches!(
        open(&mut w.board, &no, b"auction", &released),
        Err(OpenError::TooFewShares { have: 0, .. })
    ));
    let relabelled: Vec<Released> = released
        .iter()
        .cloned()
        .map(|r| Released { outcome: 1, ..r })
        .collect();
    assert!(relabelled.iter().all(|r| !w.board.share_ok(r)));
    assert!(matches!(
        open(&mut w.board, &no, b"auction", &relabelled),
        Err(OpenError::TooFewShares { have: 0, .. })
    ));
    assert!(w.board.named.is_empty());
}

#[test]
fn a_maker_whose_shares_do_not_rebuild_its_key_is_named_before_any_sender_can_use_it() {
    let makers: Vec<u32> = (1..=9).collect();
    let mut w = world(small(), 1, &makers);
    let honest = Cheat::default();
    w.post(1, &honest).unwrap();
    w.post(2, &honest).unwrap();

    // 3: shares the secret of another key. The proof cannot be completed.
    let r = w.post(
        3,
        &Cheat {
            other_secret: true,
            ..honest
        },
    );
    assert_eq!(
        r,
        Err(Rejected::Named(Named::MakerPost {
            maker: 3,
            fault: Fault::Proof
        }))
    );

    // 4: the same, and it makes the proof pass by taking each combination's
    // constant term from the proved secret. Its combinations then disagree
    // with the shares it dealt, and every holder can show that.
    let tamper = Tamper {
        constant_from_witness: true,
        ..Tamper::default()
    };
    w.post(
        4,
        &Cheat {
            other_secret: true,
            tamper,
            ..honest
        },
    )
    .unwrap();
    // 5: one committed share off the polynomials.
    w.post(
        5,
        &Cheat {
            tamper: Tamper {
                off_polynomial: Some(2),
                ..Tamper::default()
            },
            ..honest
        },
    )
    .unwrap();
    // 6: polynomials of too high a degree.
    w.post(
        6,
        &Cheat {
            tamper: Tamper {
                extra_degree: true,
                ..Tamper::default()
            },
            ..honest
        },
    )
    .unwrap();
    // Holders 0..5 derive their shares; 5..9 are sent theirs.
    // 7: an envelope that the pair key does not open.
    w.post(
        7,
        &Cheat {
            garbage_envelope: Some(6),
            ..honest
        },
    )
    .unwrap();
    // 8: an envelope that opens to something other than the committed share.
    w.post(
        8,
        &Cheat {
            wrong_share: Some(7),
            ..honest
        },
    )
    .unwrap();
    w.post(9, &honest).unwrap();

    let named = w.read_all();
    let against = |maker: u32| -> Vec<u16> {
        named
            .iter()
            .filter_map(|n| match n {
                Named::MakerShare {
                    maker: m, holder, ..
                } if *m == maker => Some(*holder),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        against(4).len(),
        9,
        "every holder's share misses the altered combinations"
    );
    assert_eq!(
        against(5),
        [2],
        "a derived holder whose commitment is not its derived share"
    );
    assert!(
        against(6).len() >= 9 - 6,
        "at most `threshold` shares can lie on truncated combinations"
    );
    assert_eq!(against(7), [6]);
    assert_eq!(against(8), [7]);
    assert!(
        named.iter().all(|n| matches!(n, Named::MakerShare { .. })),
        "no honest party is named"
    );
    for m in 3..=8 {
        assert!(w.board.is_excluded(m));
    }

    // A holder that complains about a good envelope names itself.
    let reveal = {
        let lane = w.board.lane.clone();
        let secret = sha3_256(&[b"pair", &9u32.to_le_bytes(), &0u16.to_le_bytes()]);
        Pair::new(secret, pair_id(9, 0), &lane.tags())
            .unwrap()
            .reveal(lane.tag(0))
            .unwrap()
    };
    let lie = Complaint {
        holder: 0,
        maker: 9,
        outcome: 0,
        reveal: reveal.clone(),
    };
    assert_eq!(
        w.board.complain(&lie),
        Some(Named::Holder {
            holder: 0,
            maker: 9
        })
    );
    // So does one whose reveal is not the registered pair key.
    let lie = Complaint {
        holder: 1,
        maker: 9,
        outcome: 0,
        reveal,
    };
    assert_eq!(
        w.board.complain(&lie),
        Some(Named::Holder {
            holder: 1,
            maker: 9
        })
    );
    assert!(!w.board.is_excluded(9));

    w.board.close();
    assert_eq!(w.board.usable(0), [1, 2, 9]);
    assert_eq!(
        seal(&w.board, 0, 4, 3, b"c", b"m", &mut w.rng).err(),
        Some(OpenError::TooFewKeys { usable: 3 })
    );
    assert_eq!(
        seal_to(&w.board, 0, &[1, 2, 5], 2, b"c", b"m").err(),
        Some(OpenError::NotUsable)
    );

    // Excluded keys stay sealed: no holder keeps or publishes a share of them.
    for h in &w.holders {
        for m in 3..=8 {
            assert!(!h.holds(0, m));
        }
    }
    let sealed = seal(&w.board, 0, 3, 3, b"c", b"all three", &mut w.rng).unwrap();
    let released = w.resolve(0);
    assert!(released.iter().all(|r| [1, 2, 9].contains(&r.maker)));
    assert_eq!(
        open(&mut w.board, &sealed, b"c", &released).unwrap(),
        b"all three"
    );
}

#[test]
fn a_post_that_is_not_the_makers_is_not_evidence() {
    let mut w = world(small(), 1, &[1, 2]);
    let lane = w.board.lane.clone();
    // Maker 2's key signs a post in maker 1's name.
    let mut post = make(
        &lane,
        1,
        &w.signers[&2],
        w.pairs.get_mut(&1).unwrap(),
        &mut w.rng,
        &Cheat::default(),
    );
    assert_eq!(w.board.submit(post.clone()), Err(Rejected::Unsigned));
    post.keys.clear();
    assert_eq!(w.board.submit(post), Err(Rejected::Shape));
    assert!(w.board.named.is_empty() && !w.board.is_excluded(1));
}

/// With parameters far too small, a dealing whose shares rebuild another
/// key's secret can be found by trying: here the single linking equation
/// over GF(3329) holds by chance once in 3329 attempts. Such a dealing
/// passes every check before use. At release the rebuilt secret fails
/// against the posted key and the maker is named. This is what remains of
/// the old failure mode, and `Params::new` prices it at 2^bits hash calls.
#[test]
fn with_undersized_parameters_a_forged_dealing_is_caught_at_release() {
    let params = Params {
        holders: 3,
        threshold: 2,
        rho: 1,
        log_n: 3,
        tau: 1,
        rho_gamma: 1,
    };
    let cheat = Cheat {
        other_secret: true,
        ..Cheat::default()
    };
    let mut w = world(params, 1, &[1, 2]);
    // Search with the maker's own steps (two key pairs, then the dealing)
    // for randomness under which the dealing verifies.
    let lane = w.board.lane.clone();
    // Maker 1's pair keys for the tag, as `world` set them up.
    let keys: Vec<[u8; 32]> = (0..params.holders as u16)
        .map(|h| {
            let secret = sha3_256(&[b"pair", &1u32.to_le_bytes(), &h.to_le_bytes()]);
            *Pair::new(secret, pair_id(1, h), &lane.tags())
                .unwrap()
                .key(lane.tag(0))
                .unwrap()
        })
        .collect();
    let mut attempts = 0u32;
    let seed = loop {
        let seed = sha3_256(&[b"forge", &attempts.to_le_bytes()]);
        attempts += 1;
        let mut rng = Drbg::new(seed);
        let posted = kem::generate_key_pair(rng.bytes());
        let other = kem::generate_key_pair(rng.bytes());
        let st = Statement {
            maker: 1,
            tag: lane.tag(0),
            ek: *posted.pk(),
            holders: lane.holders,
        };
        let dealt = deal_with(
            &params,
            &st,
            &secret_of(posted.sk()),
            &secret_of(other.sk()),
            &mut rng,
            &Tamper::default(),
            &|h| keys[h as usize],
        );
        if verify(&params, &st, &dealt.dealing).is_ok() {
            break seed;
        }
        assert!(attempts < 100_000, "no forgery found");
    };
    w.rng = Drbg::new(seed);
    w.post(1, &cheat).unwrap();
    println!("forged after {attempts} attempts at rho = 1");
    w.post(2, &Cheat::default()).unwrap();
    assert!(
        w.read_all().is_empty(),
        "the forged shares pass every holder's check"
    );
    w.board.close();
    assert_eq!(w.board.usable(0), [1, 2]);
    let both = seal_to(&w.board, 0, &[1, 2], 2, b"c", b"needs both").unwrap();
    let either = seal_to(&w.board, 0, &[1, 2], 1, b"c", b"needs one").unwrap();
    let released = w.resolve(0);
    assert_eq!(
        open(&mut w.board, &both, b"c", &released).err(),
        Some(OpenError::Forged { maker: 1 })
    );
    assert_eq!(
        w.board.named,
        [Named::MakerKey {
            maker: 1,
            outcome: 0
        }]
    );
    // The sender's margin is what saves a ciphertext from a forged key.
    assert_eq!(
        open(&mut w.board, &either, b"c", &released).unwrap(),
        b"needs one"
    );
}
