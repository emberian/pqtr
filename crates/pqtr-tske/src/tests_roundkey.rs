//! The per-round two-layer key: what a layer opens, for whom, and when. What
//! the layers on precommits do in consensus is in `tests_app`.
use crate::field::Xof;
use crate::params::*;
use crate::release::*;
use crate::roundkey::*;
use pqtr_core::keccak;
use pqtr_core::merkle::Path;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// A seat's seeds for an epoch of [epoch_books], from its test master.
fn epoch_seeds(setup: &Arc<RoundSetup>, seat: Seat) -> RoundSeeds {
    let master = keccak(&[b"test-round-master", &seat.to_le_bytes()]);
    RoundSeeds::generate(setup.clone(), seat, &master)
}

/// Every validator of a round-key epoch, with all pads granted.
fn epoch_books(n: usize, heights: u32, rounds: u32) -> (Arc<RoundKeys>, Vec<RoundBook>) {
    let setup = Arc::new(RoundSetup::new(9, 1, n, 1, heights, rounds).unwrap());
    let seeds: Vec<RoundSeeds> = (0..n as Seat)
        .map(|seat| epoch_seeds(&setup, seat))
        .collect();
    let keys = Arc::new(RoundKeys {
        setup,
        roots: seeds.iter().map(|s| (s.seat, s.root())).collect(),
    });
    let grants: Vec<Vec<Vec<Limbs>>> = seeds
        .iter()
        .map(|holder| (0..n as Seat).map(|dealer| holder.grant(dealer)).collect())
        .collect();
    let mut books: Vec<RoundBook> = seeds
        .into_iter()
        .map(|s| RoundBook::new(keys.clone(), s))
        .collect();
    for (holder, per_dealer) in grants.into_iter().enumerate() {
        for (dealer, grant) in per_dealer.into_iter().enumerate() {
            books[dealer].receive(holder as Seat, grant);
        }
    }
    (keys, books)
}

fn bind(seat: Seat, round: u32) -> Binding {
    Binding {
        chain_id: 9,
        height: 1,
        round,
        seat,
        block: [7; 32],
    }
}

/// The seeds these seats release in a round of height 1, as their layers
/// carry them. They are derived again from the test masters: a book gives
/// up its seed of a round once, in the layer it makes.
fn seeds_of(
    keys: &RoundKeys,
    round: u32,
    seats: impl IntoIterator<Item = Seat>,
) -> BTreeMap<Seat, [u8; 32]> {
    let index = keys.setup.index(1, round).unwrap();
    seats
        .into_iter()
        .map(|s| (s, epoch_seeds(&keys.setup, s).open(index).unwrap().seed))
        .collect()
}

/// A sealing key appears with any 2f+1 seeds of its round and with no 2f,
/// for rosters of 3f+1, 3f+2 and 3f+3 seats, whichever seats release.
#[test]
fn a_layer_opens_with_any_2f_plus_one_seeds_of_its_round_and_no_fewer() {
    for n in [4usize, 7, 8, 9, 13] {
        let (keys, mut books) = epoch_books(n, 1, 3);
        let t = keys.setup.threshold();
        assert_eq!(t, 2 * ((n - 1) / 3) + 1);
        let mut x = Xof::new(&[b"test-roundkey-subsets", &[n as u8]]);
        for dealer in [0, (n - 1) as Seat] {
            let b = bind(dealer, 1);
            let layer = books[dealer as usize].layer(&b, b"payload").unwrap();
            assert_eq!((layer.corrections.len(), layer.tags.len()), (n - t, n));
            let mut cache = LagrangeCache::new();
            let mut keys_seen = BTreeSet::new();
            for _ in 0..12 {
                let mut seats: Vec<Seat> = (0..n as Seat).collect();
                for i in 0..n {
                    seats.swap(i, i + x.below((n - i) as u64) as usize);
                }
                let enough = seeds_of(&keys, 1, seats[..t].iter().copied());
                let opened = keys.open(&b, &layer, &enough, &mut cache).unwrap();
                assert_eq!(opened.payload, b"payload");
                keys_seen.insert(opened.key);
                let short = seeds_of(&keys, 1, seats[..t - 1].iter().copied());
                assert_eq!(
                    keys.open(&b, &layer, &short, &mut cache).err(),
                    Some(LayerError::TooFew {
                        valid: t - 1,
                        need: t
                    })
                );
            }
            assert_eq!(
                keys_seen.len(),
                1,
                "one sealing key whichever seats release"
            );
            // The pads the holders granted another dealer are no shares of
            // this dealer's key.
            let index = keys.setup.index(1, 1).unwrap();
            let theirs = (0..n as Seat).map(|m| (m, books[1].granted(m, index).unwrap()));
            assert_eq!(
                keys.open_with_pads(&b, &layer, theirs, &mut cache).err(),
                Some(LayerError::TooFew { valid: 0, need: t })
            );
            // Seeds of another round are not shares of this round's key.
            let other = seeds_of(&keys, 2, 0..n as Seat);
            assert_eq!(
                keys.open(&b, &layer, &other, &mut cache).err(),
                Some(LayerError::TooFew { valid: 0, need: t })
            );
            // The same validator's key of another round is another key.
            let later = books[dealer as usize]
                .layer(&bind(dealer, 2), b"payload")
                .unwrap();
            let all2 = seeds_of(&keys, 2, 0..n as Seat);
            let key2 = keys
                .open(&bind(dealer, 2), &later, &all2, &mut cache)
                .unwrap()
                .key;
            assert!(!keys_seen.contains(&key2));
        }
    }
}

/// What an opener rejects: a seed that is not the committed one for the
/// round, a layer bound to another vote, and any altered field.
#[test]
fn a_layer_is_bound_to_its_seed_commitment_its_round_and_its_vote() {
    let (keys, mut books) = epoch_books(7, 2, 3);
    let b = bind(2, 1);
    let layer = books[2].layer(&b, b"payload").unwrap();
    let all = seeds_of(&keys, 1, 0..7);
    let mut cache = LagrangeCache::new();
    let mut open = |b: &Binding, l: &Layer| keys.open(b, l, &all, &mut cache).map(|o| o.payload);
    assert_eq!(open(&b, &layer).unwrap(), b"payload");

    // The seed commitment: per seat, per height and per round.
    assert!(keys.seed_ok(2, 1, 1, &layer.opening));
    assert!(!keys.seed_ok(2, 1, 0, &layer.opening));
    assert!(!keys.seed_ok(2, 2, 1, &layer.opening));
    assert!(!keys.seed_ok(3, 1, 1, &layer.opening));
    assert!(!keys.seed_ok(2, 1, 3, &layer.opening));
    let mut forged = layer.clone();
    forged.opening.seed[0] ^= 1;
    assert!(!keys.seed_ok(2, 1, 1, &forged.opening));
    assert_eq!(open(&b, &forged).err(), Some(LayerError::Seed));
    // Only committed seeds count as released.
    let claimed = [(2, &forged), (3, &layer)];
    assert!(keys.seeds(1, 1, claimed).is_empty());
    assert_eq!(keys.seeds(1, 1, [(2, &layer)]).len(), 1);
    // A seed opened at another round's position is refused, even by its owner.
    let mut moved = layer.clone();
    moved.opening = books[2].layer(&bind(2, 0), b"").unwrap().opening;
    assert_eq!(open(&b, &moved).err(), Some(LayerError::Seed));

    // The vote: height, round, seat and block.
    for other in [
        Binding { round: 2, ..b },
        Binding { height: 2, ..b },
        Binding { seat: 3, ..b },
    ] {
        assert!(open(&other, &layer).is_err());
    }
    let other_block = Binding {
        block: [8; 32],
        ..b
    };
    assert_eq!(open(&other_block, &layer).err(), Some(LayerError::Payload));
    let other_chain = Binding { chain_id: 10, ..b };
    assert_eq!(open(&other_chain, &layer).err(), Some(LayerError::Payload));

    // Altered fields.
    let mut l = layer.clone();
    *l.inner.last_mut().unwrap() ^= 1;
    assert_eq!(open(&b, &l).err(), Some(LayerError::Payload));
    let mut l = layer.clone();
    l.inner[0] ^= 1;
    assert_eq!(open(&b, &l).err(), Some(LayerError::Key));
    let mut l = layer.clone();
    l.corrections.pop();
    assert_eq!(open(&b, &l).err(), Some(LayerError::Shape));
    let mut l = layer.clone();
    l.tags.push([0; TAG_LEN]);
    assert_eq!(open(&b, &l).err(), Some(LayerError::Shape));
    let mut l = layer.clone();
    l.corrections[0][0] = Q;
    assert_eq!(open(&b, &l).err(), Some(LayerError::Shape));
    // A changed correction or tag removes one seat's share: with all seven
    // seeds the layer still opens, with exactly 2f+1 including that seat it
    // does not.
    let mut l = layer.clone();
    l.corrections[1][3] = (l.corrections[1][3] + 1) % Q;
    assert_eq!(open(&b, &l).unwrap(), b"payload");
    let five = seeds_of(&keys, 1, [0, 1, 2, 3, 6]);
    assert_eq!(
        keys.open(&b, &l, &five, &mut LagrangeCache::new()).err(),
        Some(LayerError::TooFew { valid: 4, need: 5 })
    );
    let mut l = layer.clone();
    l.tags[0][0] ^= 1;
    let five = seeds_of(&keys, 1, [0, 1, 2, 3, 4]);
    assert_eq!(
        keys.open(&b, &l, &five, &mut LagrangeCache::new()).err(),
        Some(LayerError::TooFew { valid: 4, need: 5 })
    );
    // The digest a vote signs covers every field.
    let mut digests = BTreeSet::from([layer.digest()]);
    for alter in [
        (|l: &mut Layer| l.opening.seed[31] ^= 1) as fn(&mut Layer),
        |l| l.opening.path.index ^= 1,
        |l| l.opening.path.siblings[0][0] ^= 1,
        |l| l.corrections[0][0] ^= 1,
        |l| l.tags[6][7] ^= 1,
        |l| l.inner[40] ^= 1,
    ] {
        let mut l = layer.clone();
        alter(&mut l);
        assert!(digests.insert(l.digest()));
    }
}

/// A holder can grant a dealer pads that its seeds will not yield, and the
/// dealer cannot tell. The tags then drop that holder's share and nothing
/// else: the layer opens with any 2f+1 other seeds. A holder that granted
/// nothing is in the same position.
#[test]
fn a_false_or_missing_pad_grant_costs_only_that_holders_share() {
    let (keys, mut books) = epoch_books(7, 1, 2);
    let setup = keys.setup.clone();
    let fresh = |seat: Seat| {
        let master = keccak(&[b"test-round-master", &seat.to_le_bytes()]);
        RoundBook::new(
            keys.clone(),
            RoundSeeds::generate(setup.clone(), seat, &master),
        )
    };
    // Seat 2 again, lied to by seat 1 (a base seat) and by seat 6 (a
    // corrected seat), and never granted anything by seat 4.
    let mut dealer = fresh(2);
    for holder in [0u16, 1, 3, 5, 6] {
        let mut grant = books[holder as usize].seeds.grant(2);
        if holder == 1 || holder == 6 {
            grant.iter_mut().for_each(|pad| pad[0] = (pad[0] + 1) % Q);
        }
        dealer.receive(holder, grant);
    }
    // A second grant does not replace the first.
    dealer.receive(0, vec![[0; LIMBS]; 2]);
    // A grant of the wrong length is ignored.
    dealer.receive(4, vec![[0; LIMBS]; 3]);
    books[2] = dealer;
    let b = bind(2, 0);
    let layer = books[2].layer(&b, b"payload").unwrap();
    let all = seeds_of(&keys, 0, 0..7);
    assert_eq!(
        keys.open(&b, &layer, &all, &mut LagrangeCache::new()).err(),
        Some(LayerError::TooFew { valid: 4, need: 5 }),
        "seats 1, 4 and 6 hold no share of this key"
    );
    // The share that stands in for seat 4's is not derivable from anything
    // the dealer releases: not from its seed of this round, at any index.
    let index = setup.index(1, 0).unwrap();
    let guesses = [index, u32::MAX, 0, 1].map(|i| (4, setup.pad(&layer.opening.seed, 4, 2, i)));
    let pads = all
        .iter()
        .map(|(&m, seed)| (m, setup.pad(seed, m, 2, index)))
        .chain(guesses);
    assert_eq!(
        keys.open_with_pads(&b, &layer, pads, &mut LagrangeCache::new())
            .err(),
        Some(LayerError::TooFew { valid: 4, need: 5 })
    );
    // With f = 2 liars instead of three, the 2f+1 others open it, and the
    // liars' seeds neither help nor hurt.
    let mut dealer = fresh(2);
    for holder in [0u16, 1, 3, 4, 5, 6] {
        let mut grant = books[holder as usize].seeds.grant(2);
        if holder == 1 || holder == 6 {
            grant.iter_mut().for_each(|pad| pad[0] = (pad[0] + 1) % Q);
        }
        dealer.receive(holder, grant);
    }
    books[2] = dealer;
    let layer = books[2].layer(&b, b"payload").unwrap();
    for seats in [vec![0u16, 2, 3, 4, 5], (0..7).collect()] {
        let seeds = seeds_of(&keys, 0, seats);
        let opened = keys.open(&b, &layer, &seeds, &mut LagrangeCache::new());
        assert_eq!(opened.unwrap().payload, b"payload");
    }
    let with_a_liar = seeds_of(&keys, 0, [0, 1, 2, 3, 4]);
    assert_eq!(
        keys.open(&b, &layer, &with_a_liar, &mut LagrangeCache::new())
            .err(),
        Some(LayerError::TooFew { valid: 4, need: 5 })
    );
    // The liars' own layers are unaffected.
    let b1 = bind(1, 0);
    let l1 = books[1].layer(&b1, b"mine").unwrap();
    let five = seeds_of(&keys, 0, [1, 2, 3, 4, 5]);
    assert_eq!(
        keys.open(&b1, &l1, &five, &mut LagrangeCache::new())
            .unwrap()
            .payload,
        b"mine"
    );
}

/// Once a validator has made its layer of a round, its state holds nothing
/// that yields the layer's sealing key: the pads it was granted for the
/// round, its own included, and its seed of the round are gone, and it makes
/// no second layer for the round. Every other round, of the same height and
/// of the next, is as it was. Nobody else is affected: the layer opens with
/// 2f+1 seeds as before, and the validator's seed, which the layer carries,
/// still counts toward the others' keys.
#[test]
fn a_validator_that_made_its_layer_no_longer_opens_it() {
    let (keys, mut books) = epoch_books(7, 2, 3);
    let t = keys.setup.threshold();
    let wiped: Vec<(Seat, Limbs)> = (0..7).map(|m| (m, [0; LIMBS])).collect();
    let before: Vec<Vec<(Seat, Limbs)>> =
        (0..keys.setup.count()).map(|i| books[3].held(i)).collect();
    let at = |height: u64, round: u32| Binding {
        height,
        ..bind(3, round)
    };
    let b = at(1, 1);
    let index = keys.setup.index(1, 1).unwrap();
    let mut cache = LagrangeCache::new();
    let sent = books[3].layer(&b, b"payload").unwrap();
    // What it held before the vote were the shares of the key.
    assert_eq!(
        keys.open_with_pads(&b, &sent, before[index as usize].clone(), &mut cache)
            .unwrap()
            .payload,
        b"payload"
    );
    // What it holds after the vote opens nothing.
    assert_eq!(books[3].held(index), wiped);
    assert_eq!(
        keys.open_with_pads(&b, &sent, books[3].held(index), &mut cache)
            .err(),
        Some(LayerError::TooFew { valid: 0, need: t })
    );
    assert!(books[3].seeds.open(index).is_none());
    // A second layer for the round is not made: not the same one again, and
    // not one for another block or payload, which would seal twice under one
    // key.
    assert!(books[3].layer(&b, b"payload").is_none());
    let other = Binding {
        block: [8; 32],
        ..b
    };
    assert!(books[3].layer(&other, b"other").is_none());
    assert!(books[3].layer_unspent(&b, b"payload").is_none());
    // Every other round is as it was, and its layer is the one its pads open.
    for (height, round) in [(1, 0), (1, 2), (2, 0), (2, 1), (2, 2)] {
        let i = keys.setup.index(height, round).unwrap();
        assert_ne!(i, index);
        assert_eq!(
            books[3].held(i),
            before[i as usize],
            "height {height} round {round}"
        );
        assert!(books[3].seeds.open(i).is_some());
        let layer = books[3].layer(&at(height, round), b"next").unwrap();
        let pads = before[i as usize].clone();
        assert_eq!(
            keys.open_with_pads(&at(height, round), &layer, pads, &mut cache)
                .unwrap()
                .payload,
            b"next"
        );
        assert_eq!(books[3].held(i), wiped);
    }
    // The layer is still what any 2f+1 seeds of its round open, the sender's
    // own among them or not.
    for seats in [[0, 1, 2, 3, 4], [0, 1, 2, 5, 6]] {
        let seeds = seeds_of(&keys, 1, seats);
        let opened = keys.open(&b, &sent, &seeds, &mut cache);
        assert_eq!(opened.unwrap().payload, b"payload");
    }
    assert_eq!(seeds_of(&keys, 1, [3])[&3], sent.opening.seed);
    // And the sender still counts as a holder in the others' keys of the
    // round, by the seed its layer carries.
    let b0 = bind(0, 1);
    let theirs = books[0].layer(&b0, b"theirs").unwrap();
    let mut seeds = seeds_of(&keys, 1, [1, 2, 4, 5]);
    assert_eq!(
        keys.open(&b0, &theirs, &seeds, &mut cache).err(),
        Some(LayerError::TooFew { valid: 4, need: t })
    );
    seeds.extend(keys.seeds(1, 1, [(3, &sent)]));
    let opened = keys.open(&b0, &theirs, &seeds, &mut cache);
    assert_eq!(opened.unwrap().payload, b"theirs");
}

/// A round's seed and pads are destroyed when its layer is made, those of
/// the other rounds of a height when the height is erased, and a round
/// outside the epoch has no layer.
#[test]
fn seeds_are_erased_by_height_and_absent_outside_the_epoch() {
    let (keys, mut books) = epoch_books(4, 2, 2);
    assert_eq!(keys.setup.count(), 4);
    assert!(books[0].layer(&bind(0, 2), b"").is_none());
    assert!(
        books[0]
            .layer(
                &Binding {
                    height: 3,
                    ..bind(0, 0)
                },
                b""
            )
            .is_none()
    );
    assert!(
        books[0]
            .layer(
                &Binding {
                    height: 0,
                    ..bind(0, 0)
                },
                b""
            )
            .is_none()
    );
    // The pads a dealer was granted for a round are all the shares of its
    // sealing key of that round: they open the layer it makes.
    let own_pads = |book: &RoundBook, height: u64, round: u32| -> Vec<(Seat, Limbs)> {
        let index = keys.setup.index(height, round).unwrap();
        (0..4)
            .map(|m| (m, book.granted(m, index).unwrap()))
            .collect()
    };
    let wiped: Vec<(Seat, Limbs)> = (0..4).map(|m| (m, [0; LIMBS])).collect();
    let later = Binding {
        height: 2,
        ..bind(0, 1)
    };
    let mut cache = LagrangeCache::new();
    let (before, before_later) = (own_pads(&books[0], 1, 1), own_pads(&books[0], 2, 1));
    let sent = books[0].layer(&bind(0, 1), b"payload").unwrap();
    assert_eq!(
        keys.open_with_pads(&bind(0, 1), &sent, before, &mut cache)
            .unwrap()
            .payload,
        b"payload"
    );
    // Once the layer is made they are gone, before any decision: the
    // dealer's state does not open the layer it sent,
    assert_eq!(own_pads(&books[0], 1, 1), wiped);
    assert_eq!(
        keys.open_with_pads(&bind(0, 1), &sent, own_pads(&books[0], 1, 1), &mut cache)
            .err(),
        Some(LayerError::TooFew { valid: 0, need: 3 })
    );
    // and it makes no second layer for the round.
    assert!(books[0].layer(&bind(0, 1), b"payload").is_none());
    // Round 0 of the height, in which the dealer has sent no layer, is as it
    // was: its pads open the layer the dealer would send.
    let unsent = books[0].layer_unspent(&bind(0, 0), b"payload").unwrap();
    let kept = own_pads(&books[0], 1, 0);
    assert_ne!(kept, wiped);
    assert_eq!(
        keys.open_with_pads(&bind(0, 0), &unsent, kept, &mut cache)
            .unwrap()
            .payload,
        b"payload"
    );
    books[0].erase_height(1);
    // After the erasure no round of the height has a pad or opens. (This is
    // read before any further call of `layer`, which would spend the round
    // itself.)
    for round in 0..2 {
        assert_eq!(own_pads(&books[0], 1, round), wiped);
    }
    assert_eq!(
        keys.open_with_pads(&bind(0, 0), &unsent, own_pads(&books[0], 1, 0), &mut cache)
            .err(),
        Some(LayerError::TooFew { valid: 0, need: 3 })
    );
    assert!(books[0].layer(&bind(0, 0), b"").is_none());
    assert!(books[0].layer(&bind(0, 1), b"").is_none());
    // The pads of the next height are untouched.
    assert_eq!(own_pads(&books[0], 2, 1), before_later);
    let sent_later = books[0].layer(&later, b"payload").unwrap();
    assert_eq!(
        keys.open_with_pads(&later, &sent_later, before_later, &mut cache)
            .unwrap()
            .payload,
        b"payload"
    );
    assert!(RoundSetup::new(9, 1, 3, 1, 1, 1).is_none());
    assert!(RoundSetup::new(9, 1, 4, 1, 0, 1).is_none());
    assert!(RoundSetup::new(9, 1, 4, 1, 1 << 20, 1 << 20).is_none());
}

/// A holder that granted nothing gets a stand-in pad from a secret of the
/// dealer's. That secret is one per round and goes when the round's layer is
/// made, or with the height when none was, so the dealer's state after its
/// vote does not open its layer even when enough holders granted nothing.
#[test]
fn stand_in_pads_are_erased_with_the_layer_and_with_the_height() {
    let setup = Arc::new(RoundSetup::new(9, 1, 4, 1, 2, 2).unwrap());
    let seeds: Vec<RoundSeeds> = (0..4 as Seat)
        .map(|seat| {
            let master = keccak(&[b"test-round-master", &seat.to_le_bytes()]);
            RoundSeeds::generate(setup.clone(), seat, &master)
        })
        .collect();
    let keys = Arc::new(RoundKeys {
        setup,
        roots: seeds.iter().map(|s| (s.seat, s.root())).collect(),
    });
    // Holders 2 and 3 grant the dealer, seat 0, nothing.
    let grant = seeds[1].grant(0);
    let mut dealer = RoundBook::new(keys.clone(), seeds.into_iter().next().unwrap());
    dealer.receive(1, grant);
    let (zeroth, first, second) = (
        keys.setup.index(1, 0).unwrap(),
        keys.setup.index(1, 1).unwrap(),
        keys.setup.index(2, 1).unwrap(),
    );
    let later = Binding {
        height: 2,
        ..bind(0, 1)
    };
    let wiped: Vec<(Seat, Limbs)> = vec![(0, [0; LIMBS]), (1, [0; LIMBS])];
    let mut cache = LagrangeCache::new();
    // Before the layer the dealer's state yields a pad for every seat: two
    // granted, two stand-ins.
    let before = dealer.held(first);
    assert_eq!(before.len(), 4);
    let stood_in = before[2].1;
    assert_eq!(dealer.seeds.stand_in_from(first, 2, first), Some(stood_in));
    let sent = dealer.layer(&bind(0, 1), b"payload").unwrap();
    // Its two granted pads are below the threshold of three; with the
    // stand-ins it held, the layer opens.
    assert_eq!(
        keys.open_with_pads(&bind(0, 1), &sent, before[..2].to_vec(), &mut cache)
            .err(),
        Some(LayerError::TooFew { valid: 2, need: 3 })
    );
    assert_eq!(
        keys.open_with_pads(&bind(0, 1), &sent, before, &mut cache)
            .unwrap()
            .payload,
        b"payload"
    );
    // Making the layer destroyed the round's stand-in seed with the granted
    // pads: the state the dealer is left with opens nothing.
    assert_eq!(
        dealer.held(first),
        wiped,
        "no stand-in pad once the layer is made"
    );
    assert_eq!(
        keys.open_with_pads(&bind(0, 1), &sent, dealer.held(first), &mut cache)
            .err(),
        Some(LayerError::TooFew { valid: 0, need: 3 })
    );
    assert!(dealer.layer(&bind(0, 1), b"").is_none());
    // Nor does a stand-in seed it still holds give the erased pad back.
    for kept in 0..keys.setup.count() {
        assert_ne!(dealer.seeds.stand_in_from(kept, 2, first), Some(stood_in));
    }
    // A round in which the dealer sent no layer keeps its stand-in seed
    // until the height is erased.
    let unsent = dealer.layer_unspent(&bind(0, 0), b"payload").unwrap();
    let before = dealer.held(zeroth);
    assert_eq!(before.len(), 4);
    let stood_in = before[3].1;
    assert_eq!(
        keys.open_with_pads(&bind(0, 0), &unsent, before, &mut cache)
            .unwrap()
            .payload,
        b"payload"
    );
    dealer.erase_height(1);
    assert_eq!(
        dealer.held(zeroth),
        wiped,
        "no stand-in pad after the erasure"
    );
    assert_eq!(
        keys.open_with_pads(&bind(0, 0), &unsent, dealer.held(zeroth), &mut cache)
            .err(),
        Some(LayerError::TooFew { valid: 0, need: 3 })
    );
    assert!(dealer.layer(&bind(0, 0), b"").is_none());
    for kept in 0..keys.setup.count() {
        assert_ne!(dealer.seeds.stand_in_from(kept, 3, zeroth), Some(stood_in));
    }
    // The next height is untouched.
    let before = dealer.held(second);
    assert_eq!(before.len(), 4);
    let sent_later = dealer.layer(&later, b"payload").unwrap();
    assert_eq!(
        keys.open_with_pads(&later, &sent_later, before, &mut cache)
            .unwrap()
            .payload,
        b"payload"
    );
}

/// The inner payload codec.
#[test]
fn vote_shares_round_trip() {
    let mut x = Xof::new(&[b"test-vote-shares"]);
    let shares: Vec<VoteShare> = (0..3)
        .map(|i| VoteShare {
            pool: x.bytes(),
            slot: i,
            share: x.fq_vec(KN),
            path: Path {
                index: i,
                siblings: (0..i).map(|_| x.bytes()).collect(),
            },
            salt: x.bytes(),
        })
        .collect();
    let enc = encode_vote_shares(&shares).unwrap();
    assert_eq!(decode_vote_shares(&enc).as_ref(), Some(&shares));
    // The count is one byte: 255 shares have an encoding, 256 have none.
    let many = |count: usize| vec![shares[0].clone(); count];
    assert!(encode_vote_shares(&many(255)).is_ok());
    assert_eq!(encode_vote_shares(&many(256)), Err(TooManyShares));
    assert_eq!(decode_vote_shares(&enc[..enc.len() - 1]), None);
    assert_eq!(decode_vote_shares(&[enc.as_slice(), &[0]].concat()), None);
    assert_eq!(decode_vote_shares(&[]), None);
    assert_eq!(decode_vote_shares(&[0]), Some(vec![]));
}

/// Bytes a layer adds to a precommit, and the time to build and open one.
fn measure_layer(n: usize, heights: u32, rounds: u32, pool_slots: usize) {
    use std::time::Instant;
    let start = Instant::now();
    let setup = Arc::new(RoundSetup::new(9, 1, n, 1, heights, rounds).unwrap());
    let (f, t) = (setup.f, setup.threshold());
    println!(
        "n = {n}, f = {f}, threshold = {t}, epoch = {heights} heights x {rounds} rounds = {} seeds per validator",
        setup.count()
    );
    println!(
        "setup (interpolation table): {:.2} s",
        start.elapsed().as_secs_f64()
    );
    let start = Instant::now();
    let seeds: Vec<RoundSeeds> = (0..n as Seat)
        .map(|seat| {
            let master = keccak(&[b"measure-round-master", &seat.to_le_bytes()]);
            RoundSeeds::generate(setup.clone(), seat, &master)
        })
        .collect();
    println!(
        "seed commitment: {:.1} ms per validator",
        start.elapsed().as_secs_f64() * 1e3 / n as f64
    );
    let keys = Arc::new(RoundKeys {
        setup: setup.clone(),
        roots: seeds.iter().map(|s| (s.seat, s.root())).collect(),
    });
    // One dealer's view is enough for sizes and per-layer times.
    let start = Instant::now();
    let grants: Vec<Vec<Limbs>> = seeds.iter().map(|s| s.grant(0)).collect();
    let grant_ms = start.elapsed().as_secs_f64() * 1e3 / n as f64;
    let grant_bytes = crate::ring::packed_len(setup.count() as usize * LIMBS, Q_BITS);
    // The two layers measured below are those of rounds 0 and 1: a book
    // makes one layer for a round.
    let released: Vec<BTreeMap<Seat, [u8; 32]>> = (0..2)
        .map(|round| {
            let index = setup.index(1, round).unwrap();
            seeds
                .iter()
                .take(t)
                .map(|s| (s.seat, s.open(index).unwrap().seed))
                .collect()
        })
        .collect();
    let mut seeds = seeds.into_iter();
    let mut book = RoundBook::new(keys.clone(), seeds.next().unwrap());
    drop(seeds);
    for (holder, grant) in grants.into_iter().enumerate().skip(1) {
        book.receive(holder as Seat, grant);
    }
    println!(
        "pad grant, one holder to one dealer: {grant_bytes} B ({:.1} B per enumerated round), {grant_ms:.2} ms to derive",
        grant_bytes as f64 / setup.count() as f64
    );
    println!(
        "pad grants per validator per epoch: {:.1} MB sent and as much received, pairwise and private",
        (n - 1) as f64 * grant_bytes as f64 / 1e6
    );
    let mut x = Xof::new(&[b"measure-layer"]);
    // A validator's share tree has a leaf per slot and sign candidate.
    let depth = (pool_slots * CANDIDATES)
        .next_power_of_two()
        .trailing_zeros() as usize;
    let share = |x: &mut Xof, slot: u32| VoteShare {
        pool: x.bytes(),
        slot,
        share: x.fq_vec(KN),
        path: Path {
            index: slot,
            siblings: (0..depth).map(|_| x.bytes()).collect(),
        },
        salt: x.bytes(),
    };
    for (round, slots) in [(0u32, 1usize), (1, 2)] {
        let b = bind(0, round);
        let released = &released[round as usize];
        let payload = encode_vote_shares(
            &(0..slots as u32)
                .map(|i| share(&mut x, i))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let start = Instant::now();
        let layer = book.layer(&b, &payload).unwrap();
        let build = start.elapsed().as_secs_f64() * 1e3;
        let (seed, corrections, tags, inner) = layer.wire_len();
        let outer = seed + corrections + tags;
        assert_eq!(layer.encode().len(), outer + inner);
        let start = Instant::now();
        let mut cache = LagrangeCache::new();
        let opened = keys.open(&b, &layer, released, &mut cache).unwrap();
        let first = start.elapsed().as_secs_f64() * 1e3;
        let start = Instant::now();
        keys.open(&b, &layer, released, &mut cache).unwrap();
        let next = start.elapsed().as_secs_f64() * 1e3;
        assert_eq!(opened.payload, payload);
        println!("layer with {slots} slot share(s) of a {pool_slots}-slot pool:");
        println!(
            "  seed and path {seed} B, corrections {corrections} B, tags {tags} B: round-key part {outer} B"
        );
        println!("  sealed shares {inner} B (payload {} B)", payload.len());
        println!(
            "  layer {} B = {:.1} B per validator; with the vote's signature ({} B) and header the precommit is {} B",
            outer + inner,
            (outer + inner) as f64 / n as f64,
            pqtr_core::sig::SIG_LEN,
            precommit(layer.encode()).wire_len(),
        );
        println!(
            "  build {build:.2} ms; open {first:.2} ms for the first layer of a seat set, {next:.2} ms for each further one"
        );
    }
    let one = share(&mut x, 0);
    println!(
        "bare precommit: {} B; a share released after the decision: {} B in the RATIFY, which is {} B with its signature and no share",
        precommit(vec![]).wire_len(),
        one.wire_len(),
        ratify(vec![]).wire_len(),
    );
}

/// A precommit of `pqtr_bft` with this data, as it goes on the wire.
fn precommit(data: Vec<u8>) -> pqtr_bft::msg::Vote {
    let ext = pqtr_bft::msg::Extension { root: None, data };
    let kind = pqtr_bft::machine::Kind::Precommit;
    pqtr_bft::msg::Vote::new(kind, [0; 32], 0, 1, 0, Some([0; 32]), 0, ext)
}

/// A RATIFY of `pqtr_bft` with this data.
fn ratify(data: Vec<u8>) -> pqtr_bft::msg::Ratify {
    pqtr_bft::msg::Ratify {
        instance: [0; 32],
        epoch: 0,
        height: 1,
        closing: [0; 32],
        digest: [0; 32],
        seat: 0,
        ext: pqtr_bft::msg::Extension { root: None, data },
        sig: Default::default(),
    }
}

#[test]
#[ignore = "measurement"]
fn measure_layer_n100() {
    measure_layer(100, 256, 4, 64);
}

#[test]
#[ignore = "measurement"]
fn measure_layer_n2000() {
    measure_layer(2000, 256, 4, 64);
}

/// The byte counts of a layer are those of its encoding, part by part and
/// in all, for every combination of list lengths and for the layers a
/// validator builds.
#[test]
fn a_layers_wire_length_is_the_length_of_its_encoding() {
    let shape = |siblings: usize, corrections: usize, tags: usize, inner: usize| Layer {
        opening: SeedOpening {
            seed: [3; 32],
            path: Path {
                index: 5,
                siblings: vec![[1; 32]; siblings],
            },
        },
        corrections: vec![[Q - 1; LIMBS]; corrections],
        tags: vec![[2; TAG_LEN]; tags],
        inner: vec![4; inner],
    };
    let empty = shape(0, 0, 0, 0).encode().len();
    let mut shapes = 0;
    for siblings in [0, 1, 10, MAX_SEED_DEPTH] {
        for corrections in [0, 1, 2, 33, 667] {
            for tags in [0, 1, 100, 2000] {
                for inner in [0, 1, 17, 2878] {
                    let layer = shape(siblings, corrections, tags, inner);
                    let (seed, corr, tag, sealed) = layer.wire_len();
                    assert_eq!(layer.encode().len(), seed + corr + tag + sealed);
                    // Each part is the growth of the encoding with its list.
                    let alone = |l: Layer| l.encode().len() - empty;
                    assert_eq!(
                        seed - shape(0, 0, 0, 0).wire_len().0,
                        alone(shape(siblings, 0, 0, 0))
                    );
                    assert_eq!(corr - 8, alone(shape(0, corrections, 0, 0)));
                    assert_eq!(tag - 8, alone(shape(0, 0, tags, 0)));
                    assert_eq!(sealed - 8, alone(shape(0, 0, 0, inner)));
                    shapes += 1;
                }
            }
        }
    }
    assert_eq!((shapes, empty), (320, 32 + 4 + 4 * 8));
    for n in [4usize, 7, 10, 100] {
        let (keys, mut books) = epoch_books(n, 1, 2);
        for (round, payload) in [(0, vec![]), (1, vec![9; 2878])] {
            let layer = books[0].layer(&bind(0, round), &payload).unwrap();
            let (seed, corr, tag, sealed) = layer.wire_len();
            assert_eq!(layer.encode().len(), seed + corr + tag + sealed, "n = {n}");
            assert_eq!(layer.corrections.len(), n - keys.setup.threshold());
            assert!(layer.well_formed() && layer.bounded(n));
        }
    }
}

/// Two layers that differ are two messages: their encodings differ, so a
/// precommit signed over one is not a precommit over the other. The pair
/// below is the one an encoding that packs limbs at 20 bits confuses: a limb
/// of 2^20 beside a 0, and a 0 beside a 1. With that confusion anyone could
/// turn one honest vote into evidence of a double vote. A precommit's data
/// is read as a layer only if it is the encoding of a well-formed one with
/// nothing after it, so each accepted layer has one encoding.
#[test]
fn layers_that_differ_never_share_a_digest_or_a_signature() {
    let members = pqtr_bft::sim::Members::new(4, 9);
    let roster = members.equal().unwrap();
    let base = Layer {
        opening: SeedOpening {
            seed: [3; 32],
            path: Path {
                index: 0,
                siblings: vec![],
            },
        },
        corrections: vec![[0; LIMBS]; 2],
        tags: vec![[0; TAG_LEN]; 4],
        inner: vec![1, 2, 3],
    };
    let with = |change: &dyn Fn(&mut Layer)| {
        let mut l = base.clone();
        change(&mut l);
        l
    };
    let vote = |seat: u32, layer: &Layer| {
        let mut v = precommit(layer.encode());
        v.seat = seat;
        v.signed_by(&members.secret[seat as usize])
    };
    // Seat 1 signs a vote with an honest layer. The same signature under the
    // other layer is not a vote, and the two together are no evidence.
    let honest = with(&|l| l.corrections[0][1] = 1);
    let forged = with(&|l| l.corrections[0][0] = 1 << 20);
    assert_ne!(
        honest.digest(),
        forged.digest(),
        "one digest for two layers"
    );
    assert_ne!(honest.encode(), forged.encode());
    let signed = vote(1, &honest);
    assert!(signed.verify(&roster));
    let mut relabelled = signed.clone();
    relabelled.ext.data = forged.encode();
    assert!(!relabelled.verify(&roster), "a relabelled vote verifies");
    let pair = pqtr_bft::evidence::Evidence::DoubleVote(Box::new((signed, relabelled)));
    assert!(
        pair.convicts(&[0; 32], &roster).is_empty(),
        "an honest seat is framed"
    );
    // Every accepted layer decodes from its encoding and from nothing else.
    for l in [&base, &honest, &forged] {
        if l.well_formed() {
            assert_eq!(Layer::decode(&l.encode(), 4).as_ref(), Some(l));
            let mut longer = l.encode();
            longer.push(0);
            assert_eq!(Layer::decode(&longer, 4), None);
            let shorter = &l.encode()[..l.encode().len() - 1];
            assert_eq!(Layer::decode(shorter, 4), None);
        }
    }
    assert!(!forged.well_formed() && Layer::decode(&forged.encode(), 4).is_none());
    // Not layers, whatever signature covers them.
    for bad in [
        with(&|l| l.corrections[1][LIMBS - 1] = Q),
        with(&|l| l.opening.path.siblings = vec![[0; 32]; MAX_SEED_DEPTH + 1]),
        with(&|l| l.opening.path.siblings = vec![[0; 32]; 256]),
        with(&|l| l.tags = vec![[0; TAG_LEN]; 5]),
        with(&|l| l.corrections = vec![[0; LIMBS]; 5]),
        with(&|l| l.inner = vec![0; MAX_INNER + 1]),
    ] {
        assert_ne!(bad.digest(), base.digest());
        assert_eq!(Layer::decode(&bad.encode(), 4), None);
    }
    assert!(base.well_formed() && vote(2, &base).verify(&roster));
}
