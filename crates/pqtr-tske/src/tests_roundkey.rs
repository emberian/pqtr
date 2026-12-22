//! The per-round two-layer key: what the layers on precommits open, for whom,
//! and when.
use crate::bft::*;
use crate::field::Xof;
use crate::kem::*;
use crate::params::*;
use crate::release::*;
use crate::ring::PolyVec;
use crate::roundkey::*;
use crate::tests_bft::*;
use pqtr_core::merkle::Path;
use pqtr_core::{Hash, Slot, keccak};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

fn round_setup(rounds: u32) -> RoundSetup {
    RoundSetup::new(9, 1, 7, 1, 2, rounds).unwrap()
}

impl Stage {
    fn keys(&self) -> &Arc<RoundKeys> {
        self.round_keys.as_ref().expect("a stage with round keys")
    }

    /// The payload an honest validator would seal for `block`.
    fn loot_payload(&self, seat: Seat, block: &Block) -> Vec<u8> {
        let book = &self.loot[&seat];
        let shares: Vec<VoteShare> = book
            .setup
            .slots_of_round(block.height)
            .filter(|(_, s)| s.outcome == block.outcome || s.outcome == ANY)
            .filter_map(|(i, _)| book.vote_share(i))
            .collect();
        encode_vote_shares(&shares).unwrap()
    }

    /// A corrupt seat's precommit for `block` whose layer seals `payload`.
    /// The seat keeps its round book whole: it makes as many layers for a
    /// round as it likes.
    pub(crate) fn precommit_sealing(
        &mut self,
        seat: Seat,
        round: u32,
        block: &Block,
        payload: &[u8],
    ) -> usize {
        let bind = Binding {
            chain_id: 9,
            height: block.height,
            round,
            seat,
            block: block.hash(),
        };
        let layer = self.round_loot[&seat].layer_unspent(&bind, payload);
        let v = Vote::sign_with_layer(
            9,
            &self.world.keys[seat as usize],
            seat,
            VoteKind::Precommit,
            block.height,
            round,
            Some(block.hash()),
            layer,
        );
        self.net.inject(seat, Msg::Vote(v))
    }

    /// A corrupt seat's precommit for `block` with the layer an honest
    /// holder of its books would attach.
    pub(crate) fn precommit_with_layer(&mut self, seat: Seat, round: u32, block: &Block) -> usize {
        let payload = self.loot_payload(seat, block);
        self.precommit_sealing(seat, round, block, &payload)
    }

    /// Every share of `slot` that the layers in the log yield, on votes of
    /// any kind. The public opens each layer with the seeds released for its
    /// round. The adversary adds the corrupt seats' own seeds of that round.
    fn layer_shares(&self, slot: usize, adversary: bool) -> BTreeMap<Seat, Vec<u32>> {
        let keys = self.keys();
        let layered: Vec<(&Vote, &Layer, Binding)> = self
            .net
            .log
            .iter()
            .filter_map(|(_, m)| match m {
                Msg::Vote(v) => Some((v, v.layer.as_ref()?, v.binding(9)?)),
                _ => None,
            })
            .collect();
        let mut have = BTreeMap::new();
        let mut rounds = BTreeMap::new();
        for (vote, layer, bind) in &layered {
            let (height, round) = (vote.height, vote.round);
            let (seeds, cache) = rounds.entry((height, round)).or_insert_with(|| {
                // Any seed in the log that is the committed one for this
                // round, whichever vote carried it.
                let mut seeds = keys.seeds(
                    height,
                    round,
                    layered
                        .iter()
                        .filter(|(v, ..)| v.height == height)
                        .map(|(v, l, _)| (v.seat, *l)),
                );
                if adversary {
                    for (seat, book) in &self.round_loot {
                        let own = keys.setup.index(height, round);
                        if let Some(o) = own.and_then(|i| book.seeds.open(i)) {
                            seeds.insert(*seat, o.seed);
                        }
                    }
                }
                (seeds, LagrangeCache::new())
            });
            let Ok(opened) = keys.open(bind, layer, seeds, cache) else {
                continue;
            };
            for s in decode_vote_shares(&opened.payload).unwrap_or_default() {
                if s.pool == self.pool.setup.id
                    && s.slot as usize == slot
                    && verify_share(&self.pool, slot, vote.seat, &s.share, &s.salt, &s.path).is_ok()
                {
                    have.entry(vote.seat).or_insert(s.share.clone());
                }
            }
        }
        have
    }

    fn open_with(
        &self,
        slot: usize,
        mut have: BTreeMap<Seat, Vec<u32>>,
    ) -> Result<PolyVec, CombineError> {
        for r in self.net.releases(&self.pool, slot) {
            if verify_release(&self.pool, &r).is_ok() {
                have.entry(r.rel.seat).or_insert(r.rel.share);
            }
        }
        let valid = have.iter().map(|(s, x)| (*s, x.as_slice())).collect();
        interpolate(&self.pool, slot, &valid)
    }

    /// What anyone can open from the log: bare releases and layers.
    pub(crate) fn public_opens(&self, slot: usize) -> Result<PolyVec, CombineError> {
        self.open_with(slot, self.layer_shares(slot, false))
    }

    /// Everything the adversary can put together for a slot: the corrupt
    /// seats' shares, every bare release, and every share it can unseal from
    /// any vote with every seed it has seen or holds.
    pub(crate) fn adversary_opens_layers(&self, slot: usize) -> Result<PolyVec, CombineError> {
        let mut have = self.layer_shares(slot, true);
        for (seat, book) in &self.loot {
            if let Some(s) = book.vote_share(slot) {
                have.insert(*seat, s.share.clone());
            }
        }
        self.open_with(slot, have)
    }

    fn honest_precommits(&self, honest: &[Seat], id: Hash) -> Vec<(Seat, u32, bool)> {
        self.net
            .log
            .iter()
            .filter_map(|(s, m)| match m {
                Msg::Vote(v)
                    if v.kind == VoteKind::Precommit
                        && v.block == Some(id)
                        && honest.contains(s) =>
                {
                    Some((*s, v.round, v.layer.is_some()))
                }
                _ => None,
            })
            .collect()
    }

    /// Every layer an honest validator has sent at height 1 so far, tried
    /// with everything that validator's state yields for the layer's round
    /// now: the pads it was granted and its stand-in pads. None opens.
    /// Returns (seat, round) of the layers tried, in the order sent.
    fn own_layers_stay_closed(&self) -> Vec<(Seat, u32)> {
        let Some(keys) = self.round_keys.as_ref() else {
            return vec![];
        };
        let need = keys.setup.threshold();
        let mut tried = vec![];
        for (seat, msg) in &self.net.log {
            let Msg::Vote(v) = msg else { continue };
            let (Some(layer), Some(bind)) = (v.layer.as_ref(), v.binding(9)) else {
                continue;
            };
            let Some(node) = self.net.honest().find(|n| n.seat == *seat) else {
                continue;
            };
            if v.height != 1 {
                continue;
            }
            let book = node.round_book.as_ref().unwrap();
            let index = keys.setup.index(1, v.round).unwrap();
            assert_eq!(
                keys.open_with_pads(&bind, layer, book.held(index), &mut LagrangeCache::new())
                    .err(),
                Some(LayerError::TooFew { valid: 0, need }),
                "seat {} round {}",
                node.seat,
                v.round
            );
            tried.push((*seat, v.round));
        }
        tried
    }
}

const G0: [Seat; 2] = [1, 3];
const G1: [Seat; 2] = [2, 5];
const G2: [Seat; 1] = [0];
const Z: [Seat; 2] = [4, 6];
const HONEST: [Seat; 5] = [0, 1, 2, 3, 5];

/// Height 1 through the six rounds in which every honest validator
/// precommits u and w is decided (the any-f execution of the timing lane).
/// Honest groups G0 (f), G1 (f), G2 (1); corrupt Z (f). Rounds 0, 1, 2 and 4
/// have honest proposers that propose what the algorithm tells them; Z leads
/// rounds 3 and 5. Z prevotes the proposed value once per round, precommits
/// only to complete the decision of w, and signs one value per round. Returns
/// (u, w).
fn six_rounds(st: &mut Stage) -> (Block, Block) {
    use VoteKind::*;
    let g01: Vec<Seat> = G0.iter().chain(&G1).copied().collect();
    let g02: Vec<Seat> = G0.iter().chain(&G2).copied().collect();
    let g12: Vec<Seat> = G1.iter().chain(&G2).copied().collect();
    let with_z = |seats: &[Seat]| -> Vec<Seat> { seats.iter().chain(&Z).copied().collect() };
    let z_prevotes = |st: &mut Stage, round: u32, block: &Block| {
        Z.iter().for_each(|&s| {
            st.vote(s, Prevote, 1, round, Some(block.hash()));
        });
    };
    let time_out = |st: &mut Stage, seats: &[Seat], t: Timeout| {
        seats.iter().for_each(|&s| st.net.timeout(s, t));
    };
    // The honest precommits of the round reach everyone, nothing is decided,
    // and the round ends. No validator's state opens a layer it has sent.
    let advance = |st: &mut Stage, round: u32| {
        st.own_layers_stay_closed();
        st.net
            .deliver_where(&HONEST, votes(Precommit, round, &HONEST));
        time_out(st, &HONEST, Timeout::Precommit);
        assert!(
            st.net
                .honest()
                .all(|n| n.round == round + 1 && n.height == 1)
        );
    };
    // These seats see 2f+1 prevotes of the round, too few of them for the
    // proposed block, and precommit nil when their timer fires.
    let miss_the_polka = |st: &mut Stage, round: u32, seats: &[Seat]| {
        st.net.deliver_where(seats, votes(Prevote, round, &HONEST));
        time_out(st, seats, Timeout::Prevote);
    };
    st.net.nodes[1].as_mut().unwrap().outcome = 0;
    st.net.nodes[2].as_mut().unwrap().outcome = 1;
    st.net.start();

    // Round 0. Seat 1 proposes u. G0, G1 and Z prevote it; G0 sees the polka
    // and locks u.
    let u = block_of(&st.net, 0);
    st.net.deliver_where(&g01, proposal(0));
    time_out(st, &G2, Timeout::Propose);
    z_prevotes(st, 0, &u);
    st.net.deliver_where(&G0, votes(Prevote, 0, &with_z(&g01)));
    miss_the_polka(st, 0, &g12);
    advance(st, 0);

    // Round 1. Seat 2 proposes w. G1, G2 and Z prevote it: a polka that no
    // honest validator sees in time.
    let w = block_of(&st.net, 1);
    assert_eq!((u.outcome, w.outcome), (0, 1));
    st.net.deliver_where(&g12, proposal(1));
    time_out(st, &G0, Timeout::Propose);
    z_prevotes(st, 1, &w);
    miss_the_polka(st, 1, &HONEST);
    advance(st, 1);

    // Round 2. Seat 3 (G0) re-proposes u, its valid value, justified by
    // round 0. G0, G1 and Z prevote it; G1 sees the polka and locks u.
    assert_eq!(proposed_in(&st.net, 2), (u.clone(), 0));
    st.net.deliver_where(&G1, votes(Prevote, 0, &Z));
    st.net.deliver_where(&g01, proposal(2));
    time_out(st, &G2, Timeout::Propose);
    z_prevotes(st, 2, &u);
    st.net.deliver_where(&G1, votes(Prevote, 2, &with_z(&g01)));
    miss_the_polka(st, 2, &g02);
    advance(st, 2);

    // Round 3. Z re-proposes w, justified by round 1. G0 may prevote it
    // (locked in round 0, before the polka of round 1) and G2 is unlocked:
    // a second unseen polka for w.
    st.propose(4, 3, w.clone(), 1);
    st.net.deliver_where(&g02, votes(Prevote, 1, &Z));
    st.net.deliver_where(&g02, proposal(3));
    time_out(st, &G1, Timeout::Propose);
    z_prevotes(st, 3, &w);
    miss_the_polka(st, 3, &HONEST);
    advance(st, 3);

    // Round 4. Seat 5 (G1) re-proposes u, justified by round 2. G0, G1 and
    // Z prevote it; G2, which prevoted nil, sees the polka and locks u.
    assert_eq!(proposed_in(&st.net, 4), (u.clone(), 2));
    st.net.deliver_where(&G0, votes(Prevote, 2, &Z));
    st.net.deliver_where(&g01, proposal(4));
    time_out(st, &G2, Timeout::Propose);
    z_prevotes(st, 4, &u);
    st.net.deliver_where(&G2, proposal(4));
    st.net.deliver_where(&G2, votes(Prevote, 4, &with_z(&g01)));
    miss_the_polka(st, 4, &g01);
    advance(st, 4);

    // Round 5. Z re-proposes w, justified by round 3. G0 and G1 may prevote
    // it, see the polka and precommit w; Z completes the decision.
    st.propose(6, 5, w.clone(), 3);
    st.net.deliver_where(&g01, votes(Prevote, 3, &Z));
    st.net.deliver_where(&g01, proposal(5));
    time_out(st, &G2, Timeout::Propose);
    z_prevotes(st, 5, &w);
    st.net.deliver_where(&g01, votes(Prevote, 5, &with_z(&g01)));
    // Every honest validator has precommitted u, G0 and G1 have precommitted
    // w, and nobody has decided. A validator taken over now does not open a
    // layer it sent: what it held of the layer's round went when it made the
    // layer. With a seed per round G0 and G1 sent a second layer in round 5;
    // with a seed per height their one seed was spent on the first.
    assert!(st.net.honest().all(|n| n.decided.is_empty()));
    if st.round_keys.is_some() {
        let sent = st.own_layers_stay_closed();
        let for_u: Vec<(Seat, u32)> = sent.iter().copied().filter(|x| x.1 < 5).collect();
        assert_eq!(for_u, vec![(1, 0), (3, 0), (2, 2), (5, 2), (0, 4)]);
        let per_round = st.keys().setup.index(1, 5) != st.keys().setup.index(1, 0);
        assert_eq!(sent.len(), if per_round { 9 } else { 5 });
        Z.iter().for_each(|&s| {
            st.precommit_with_layer(s, 5, &w);
        });
    } else {
        Z.iter().for_each(|&s| {
            st.vote(s, Precommit, 1, 5, Some(w.hash()));
        });
    }
    st.net.flood();

    // The premise: every honest validator precommitted u, at most f of them
    // in any one round, and w was decided.
    let for_u = st.honest_precommits(&HONEST, u.hash());
    assert_eq!(
        for_u.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(),
        vec![(1, 0), (3, 0), (2, 2), (5, 2), (0, 4)],
    );
    for node in st.net.honest() {
        assert_eq!(node.decided[&1].0, w, "seat {} decided w", node.seat);
    }
    (u, w)
}

/// The block and valid round of the proposal of a round of height 1.
fn proposed_in(net: &Net, round: u32) -> (Block, i64) {
    net.log
        .iter()
        .find_map(|(_, m)| match m {
            Msg::Proposal(p) if p.round == round && p.block.height == 1 => {
                Some((p.block.clone(), p.valid_round))
            }
            _ => None,
        })
        .unwrap()
}

const LOSING: Slot = Slot {
    chain_id: 9,
    epoch: 1,
    round: 1,
    outcome: 0,
};

/// Every honest validator's precommit for u carried its share of slot
/// (1, outcome of u) under its key of that round. No round saw more than f
/// honest precommits for u, so no round's seeds reach 2f+1, and the
/// adversary ends with its own f shares. The decided slot opens from the
/// certificate, with no release sent.
#[test]
fn six_rounds_of_relocking_leave_the_losing_slot_sealed() {
    let mut st = stage_with("six-rounds", &Z, Some(round_setup(6)));
    let (u, w) = six_rounds(&mut st);
    assert!(
        st.honest_precommits(&HONEST, u.hash()).iter().all(|x| x.2),
        "every honest precommit for u carried a layer"
    );
    let (lost, won, any) = (st.slot(1, 0), st.slot(1, 1), st.slot(1, ANY));
    assert_eq!(
        st.adversary_opens_layers(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
    // A validator corrupted after the decision has nothing left to give:
    // neither its share of the losing slot nor any seed of the height.
    for node in st.net.honest() {
        assert!(!node.holds_share(&LOSING));
        let book = node.round_book.as_ref().unwrap();
        for round in 0..6 {
            let index = st.keys().setup.index(1, round).unwrap();
            assert!(book.seeds.open(index).is_none(), "seat {}", node.seat);
        }
    }
    // Nor the sealing keys of the layers it sent. What it held of a round,
    // the pads it was granted (every seat's share of its own key) and its
    // stand-in seed, went when it made the round's layer: `six_rounds` took
    // every honest validator's state after its precommits and before the
    // decision. The rounds in which it sent no layer went at the decision.
    // Its own layers stay closed to whoever takes its state, then and now.
    let own_layers = st.own_layers_stay_closed();
    assert!(own_layers.len() >= 9, "every honest validator sent a layer");
    for node in st.net.honest() {
        let book = node.round_book.as_ref().unwrap();
        for round in 0..6 {
            let index = st.keys().setup.index(1, round).unwrap();
            for m in 0..7 {
                assert_eq!(
                    book.granted(m, index),
                    Some([0; LIMBS]),
                    "seat {}",
                    node.seat
                );
            }
        }
    }

    // The decided slot: no bare release, and the certificate alone opens it.
    assert!(st.net.releases(&st.pool, won).is_empty());
    assert!(st.net.releases(&st.pool, any).is_empty());
    let (block, cert) = st.net.honest().next().unwrap().decided[&1].clone();
    assert_eq!((block.clone(), cert.round), (w.clone(), 5));
    let opened = open_cert(&st.net.chain, st.keys(), &[st.pool.clone()], &block, &cert);
    let pk = st.pool.public_key(won);
    let ct = encrypt_with(&pk, b"bid", b"", &[1; 32]);
    assert_eq!(
        decrypt(&pk, &opened.keys[&(0, won)], &ct, b"").unwrap(),
        b"bid"
    );
    assert!(opened.keys.contains_key(&(0, any)));
    for node in st.net.honest() {
        assert_eq!(
            node.fast_keys[&st.pool.setup.slots[won]],
            opened.keys[&(0, won)]
        );
    }

    // Re-locking is not misbehaviour: nothing names an honest seat, and an
    // honest validator's two precommits of different rounds are no evidence.
    st.assert_evidence_names_only(&Z);
    let of_seat_1: Vec<Vote> = st
        .net
        .log
        .iter()
        .filter_map(|(s, m)| match m {
            Msg::Vote(v)
                if *s == 1
                    && v.height == 1
                    && v.kind == VoteKind::Precommit
                    && v.layer.is_some() =>
            {
                Some(v.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        of_seat_1
            .iter()
            .map(|v| (v.round, v.block))
            .collect::<Vec<_>>(),
        vec![(0, Some(u.hash())), (5, Some(w.hash()))]
    );
    let pair = Evidence::DoubleVote(of_seat_1[0].clone(), of_seat_1[1].clone());
    assert_eq!(pair.verify(&st.net.chain, &[st.pool.clone()]), None);
}

/// The counterexample the round binding answers. With one seed per height,
/// released with the precommit of any round, the same six rounds hand the
/// adversary every honest seed and with them every honest share of the
/// losing slot, while the other outcome is decided.
#[test]
fn six_rounds_open_the_losing_slot_when_the_seed_ignores_the_round() {
    let mut st = stage_with("six-rounds-free", &Z, Some(round_setup(6).round_free()));
    six_rounds(&mut st);
    let lost = st.slot(1, 0);
    let key = st
        .adversary_opens_layers(lost)
        .expect("a round-free seed opens the losing slot");
    let pk = st.pool.public_key(lost);
    let ct = encrypt_with(&pk, b"sealed to the outcome that lost", b"", &[2; 32]);
    assert_eq!(
        decrypt(&pk, &key, &ct, b"").unwrap(),
        b"sealed to the outcome that lost"
    );
    // Without the corrupt seats' own shares and seeds it opens just as well:
    // the honest votes alone carry it.
    assert!(st.public_opens(lost).is_ok());
}

/// The layer's collusion threshold is f: f corrupt seats and one seat that
/// leaks its seeds read a losing slot when f honest validators precommitted
/// the losing block in one round. Release after the decision does not have
/// this limit.
///
/// The six rounds again. Seat 2 follows the protocol to the end, and the
/// adversary has what seat 2 held when the height began: its round seeds
/// and its slot shares. In round 0 seats 1 and 3 precommitted u. Their two
/// seeds and the corrupt seats' two are 2f, and the two layers stay closed.
/// Seat 2's seed of round 0 is the (2f+1)-th: both layers open. The two
/// shares in them, the corrupt seats' two and seat 2's own are 2f+1 shares
/// of the losing slot, and they give its key, which decrypts.
#[test]
fn one_curious_seat_opens_a_losing_slot() {
    const CURIOUS: Seat = 2;
    let mut st = stage_with("six-rounds-curious", &Z, Some(round_setup(6)));
    let lost = st.slot(1, 0);
    let keys = st.keys().clone();
    let index = keys.setup.index(1, 0).unwrap();
    let (leaked_seed, leaked_share) = {
        let node = st.net.nodes[CURIOUS as usize].as_ref().unwrap();
        let book = node.round_book.as_ref().unwrap();
        (
            book.seeds.open(index).unwrap(),
            node.books[0].vote_share(lost).unwrap(),
        )
    };
    let (u, w) = six_rounds(&mut st);
    assert_eq!((u.outcome, w.outcome), (0, 1));
    // Seat 2 behaved as an honest validator does: it precommitted u once, in
    // round 2, and released nothing for the slot that lost.
    let for_u = st.honest_precommits(&[CURIOUS], u.hash());
    assert_eq!(for_u, vec![(CURIOUS, 2, true)]);
    assert!(st.net.releases(&st.pool, lost).is_empty());

    // The layers honest validators sent for u in round 0, and the seeds of
    // round 0 the adversary has without seat 2: every one a logged layer
    // carries, and the corrupt seats' own.
    let logged: Vec<(Seat, Layer, Binding)> = st
        .net
        .log
        .iter()
        .filter_map(|(_, m)| match m {
            Msg::Vote(v) if v.height == 1 => Some((v.seat, v.layer.clone()?, v.binding(9)?)),
            _ => None,
        })
        .collect();
    let for_u: Vec<&(Seat, Layer, Binding)> = logged
        .iter()
        .filter(|(seat, _, bind)| {
            HONEST.contains(seat) && bind.round == 0 && bind.block == u.hash()
        })
        .collect();
    assert_eq!(for_u.iter().map(|x| x.0).collect::<Vec<_>>(), G0);
    let mut seeds = keys.seeds(1, 0, logged.iter().map(|(seat, layer, _)| (*seat, layer)));
    for (seat, book) in &st.round_loot {
        seeds.insert(*seat, book.seeds.open(index).unwrap().seed);
    }
    assert_eq!(seeds.keys().copied().collect::<Vec<_>>(), [1, 3, 4, 6]);
    let mut cache = LagrangeCache::new();
    for (_, layer, bind) in &for_u {
        assert_eq!(
            keys.open(bind, layer, &seeds, &mut cache).err(),
            Some(LayerError::TooFew { valid: 4, need: 5 })
        );
    }
    assert_eq!(
        st.adversary_opens_layers(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );

    // With seat 2's seed of round 0 both layers open, and each holds its
    // sender's committed share of the losing slot.
    assert!(keys.seed_ok(CURIOUS, 1, 0, &leaked_seed));
    seeds.insert(CURIOUS, leaked_seed.seed);
    let mut have: BTreeMap<Seat, Vec<u32>> = BTreeMap::new();
    for (seat, layer, bind) in &for_u {
        let opened = keys.open(bind, layer, &seeds, &mut cache).unwrap();
        let shares = decode_vote_shares(&opened.payload).unwrap();
        let s = shares
            .iter()
            .find(|s| s.pool == st.pool.setup.id && s.slot as usize == lost)
            .expect("the layer holds a share of the losing slot");
        assert!(verify_share(&st.pool, lost, *seat, &s.share, &s.salt, &s.path).is_ok());
        have.insert(*seat, s.share.clone());
    }
    // The corrupt seats' own shares and the one seat 2 handed over.
    for (seat, book) in &st.loot {
        have.insert(*seat, book.vote_share(lost).unwrap().share.clone());
    }
    let s = &leaked_share;
    assert!(verify_share(&st.pool, lost, CURIOUS, &s.share, &s.salt, &s.path).is_ok());
    have.insert(CURIOUS, leaked_share.share.clone());
    assert_eq!(have.keys().copied().collect::<Vec<_>>(), [1, 2, 3, 4, 6]);
    let valid = have.iter().map(|(s, x)| (*s, x.as_slice())).collect();
    let key = interpolate(&st.pool, lost, &valid).expect("2f+1 shares of the losing slot");
    let pk = st.pool.public_key(lost);
    let ct = encrypt_with(&pk, b"sealed to the outcome that lost", b"", &[2; 32]);
    assert_eq!(
        decrypt(&pk, &key, &ct, b"").unwrap(),
        b"sealed to the outcome that lost"
    );
}

/// The same six rounds with the share bare on the precommit is the timing
/// lane's finding; here it is the layer-free baseline: no layers, release
/// after decision, and the losing slot stays sealed because no share left.
#[test]
fn six_rounds_without_round_keys_release_after_the_decision() {
    let mut st = stage("six-rounds-slow", &Z);
    six_rounds(&mut st);
    let (lost, won) = (st.slot(1, 0), st.slot(1, 1));
    assert!(st.net.releases(&st.pool, lost).is_empty());
    assert!(combine(&st.pool, won, &st.net.releases(&st.pool, won)).is_ok());
    assert_eq!(
        st.adversary_opens(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
}

/// With 2f+1 honest validators and f silent ones, the slot opens from the
/// precommits that decide the block: the first decision message in the log
/// already carries the key, and no validator ever sends a release.
#[test]
fn the_fast_path_opens_with_the_deciding_precommits_and_no_other_message() {
    let z = [3u16, 4];
    let mut st = stage_with("fast", &z, Some(round_setup(4)));
    st.net.start();
    st.net.flood();
    assert!(
        st.net
            .log
            .iter()
            .all(|(_, m)| !matches!(m, Msg::Release(_))),
        "a release was sent"
    );
    let first = st
        .net
        .log
        .iter()
        .position(|(_, m)| matches!(m, Msg::Decided { .. }))
        .unwrap();
    assert!(
        st.net.log[..first]
            .iter()
            .all(|(_, m)| matches!(m, Msg::Proposal(_) | Msg::Vote(_))),
        "something other than proposals and votes preceded the decision"
    );
    let Msg::Decided { block, cert } = st.net.log[first].1.clone() else {
        unreachable!()
    };
    assert_eq!((block.height, block.outcome, cert.round), (1, 0, 0));
    assert!(cert.decides(&st.net.chain, &block));
    let (won, any, lost) = (st.slot(1, 0), st.slot(1, ANY), st.slot(1, 1));
    let opened = open_cert(&st.net.chain, st.keys(), &[st.pool.clone()], &block, &cert);
    // Exactly the threshold: the five honest votes.
    assert_eq!(opened.valid[&(0, won)], 5);
    let pk = st.pool.public_key(won);
    let ct = encrypt_with(&pk, b"bid", b"", &[1; 32]);
    assert_eq!(
        decrypt(&pk, &opened.keys[&(0, won)], &ct, b"").unwrap(),
        b"bid"
    );
    assert!(opened.keys.contains_key(&(0, any)));
    assert!(!opened.keys.contains_key(&(0, lost)));
    assert!(opened.evidence.is_empty());
    for node in st.net.honest() {
        assert!(node.fast_keys.contains_key(&st.pool.setup.slots[won]));
        for outcome in [0, 1, ANY] {
            assert!(!node.holds_share(&Slot { outcome, ..LOSING }));
        }
    }
    assert_eq!(
        st.adversary_opens_layers(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
    // One vote fewer and the same certificate opens nothing.
    let mut short = cert.clone();
    short.votes.pop();
    let opened = open_cert(&st.net.chain, st.keys(), &[st.pool.clone()], &block, &short);
    assert!(opened.keys.is_empty());
    // The layer is under the vote's signature.
    let mut stripped = cert.votes[0].clone();
    assert!(stripped.verify(&st.net.chain));
    stripped.layer = None;
    assert!(!stripped.verify(&st.net.chain));
    let mut swapped = cert.votes[0].clone();
    swapped.layer = cert.votes[1].layer.clone();
    assert!(!swapped.verify(&st.net.chain));
    st.assert_evidence_names_only(&z);
}

/// The slow path. Four honest validators precommit the block with layers;
/// the fifth misses the polka. A corrupt seat completes the certificate with
/// its true seed over a share that is not its committed one. The certificate
/// then carries five seeds, so every layer opens, but only four valid
/// shares: every honest node falls back to a release after its decision,
/// and the slot opens from the releases.
#[test]
fn the_slow_path_releases_after_the_decision_when_too_few_layers_are_valid() {
    use VoteKind::*;
    let z = [3u16, 4];
    let (most, last) = ([0u16, 1, 2, 5], [6u16]);
    let honest = [0u16, 1, 2, 5, 6];
    let mut st = stage_with("slow", &z, Some(round_setup(4)));
    st.net.start();
    let b = block_of(&st.net, 0);
    st.net.deliver_where(&honest, proposal(0));
    st.net.deliver_where(&most, votes(Prevote, 0, &honest));
    st.net
        .deliver_where(&last, votes(Prevote, 0, &[0, 1, 2, 6]));
    st.vote(3, Prevote, 1, 0, None);
    st.net.deliver_where(&last, votes(Prevote, 0, &[3]));
    st.net.timeout(6, Timeout::Prevote);
    // Seat 4 seals its share of the slot with one coefficient changed.
    let mut bad = st.loot[&4].vote_share(st.slot(1, b.outcome)).unwrap();
    bad.share[5] = (bad.share[5] + 1) % Q;
    st.precommit_sealing(4, 0, &b, &encode_vote_shares(&[bad]).unwrap());
    st.net.flood();

    let (block, cert) = st.net.nodes[0].as_ref().unwrap().decided[&1].clone();
    assert_eq!((block.clone(), cert.round), (b, 0));
    let won = st.slot(1, block.outcome);
    let opened = open_cert(&st.net.chain, st.keys(), &[st.pool.clone()], &block, &cert);
    assert_eq!(opened.valid[&(0, won)], 4);
    assert!(opened.keys.is_empty());
    let layers = cert
        .votes
        .iter()
        .filter_map(|v| Some((v.seat, v.layer.as_ref()?)));
    assert_eq!(st.keys().seeds(1, 0, layers).len(), 5);
    for node in st.net.honest() {
        assert!(node.fast_keys.keys().all(|s| s.round != 1));
    }
    let releases = st.net.releases(&st.pool, won);
    assert_eq!(releases.len(), 5);
    let key = combine(&st.pool, won, &releases).unwrap();
    let pk = st.pool.public_key(won);
    let ct = encrypt_with(&pk, b"bid", b"", &[1; 32]);
    assert_eq!(decrypt(&pk, &key, &ct, b"").unwrap(), b"bid");
    assert_eq!(
        st.adversary_opens_layers(st.slot(1, 1 - block.outcome)),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
    st.assert_evidence_names_only(&z);
}

/// A round past the enumerated ones has no round key: its precommits carry
/// no layer and the decision is followed by releases.
#[test]
fn a_round_without_a_round_key_takes_the_slow_path() {
    let z = [3u16, 4];
    let honest = [0u16, 1, 2, 5, 6];
    let mut st = stage_with("unenumerated", &z, Some(round_setup(1)));
    st.net.start();
    for t in [Timeout::Propose, Timeout::Prevote, Timeout::Precommit] {
        honest.iter().for_each(|&s| st.net.timeout(s, t));
        st.net
            .deliver_where(&honest, |_, m| matches!(m, Msg::Vote(_)));
    }
    assert!(st.net.honest().all(|n| n.round == 1 && n.height == 1));
    st.net.flood();
    let (block, cert) = st.net.honest().next().unwrap().decided[&1].clone();
    assert_eq!(cert.round, 1);
    assert!(cert.votes.iter().all(|v| v.layer.is_none()));
    let won = st.slot(1, block.outcome);
    assert!(combine(&st.pool, won, &st.net.releases(&st.pool, won)).is_ok());
    // Height 2 decides in its round 0, which has a key: no release for it.
    let (block2, cert2) = st.net.honest().next().unwrap().decided[&2].clone();
    assert_eq!(cert2.round, 0);
    assert!(
        st.net
            .releases(&st.pool, st.slot(2, block2.outcome))
            .is_empty()
    );
    assert!(st.public_opens(st.slot(2, block2.outcome)).is_ok());
}

/// Two kinds of evidence. A validator that signs precommits for two values
/// in one round, each with a layer, has signed a double vote. A validator
/// whose one precommit seals a share of a slot its block does not realise is
/// convicted by the vote and the sealing key. Neither rule names an honest
/// validator.
#[test]
fn layers_for_two_values_in_one_round_are_evidence() {
    let z = [3u16, 4];
    let mut st = stage_with("two-values", &z, Some(round_setup(4)));
    st.net.start();
    let b = block_of(&st.net, 0);
    assert_eq!(b.outcome, 0);
    let other = Block {
        outcome: 1,
        nonce: 77,
        ..b.clone()
    };
    // Seat 3: two precommits in round 0, for b and for another block.
    let first = st.precommit_with_layer(3, 0, &b);
    let second = st.precommit_with_layer(3, 0, &other);
    // Seat 4: one precommit for b that also seals its share of the slot of
    // the other outcome.
    let both = {
        let book = &st.loot[&4];
        let shares: Vec<VoteShare> = [st.slot(1, 0), st.slot(1, 1)]
            .iter()
            .map(|&i| book.vote_share(i).unwrap())
            .collect();
        encode_vote_shares(&shares).unwrap()
    };
    st.precommit_sealing(4, 0, &b, &both);
    st.net.flood();

    let pools = [st.pool.clone()];
    let chain = st.net.chain.clone();
    for node in st.net.honest() {
        assert_eq!(node.decided[&1].0, b);
        let named: BTreeSet<(Seat, bool)> = node
            .evidence
            .iter()
            .map(|ev| {
                (
                    ev.verify(&chain, &pools).unwrap(),
                    matches!(ev, Evidence::WrongLayer { .. }),
                )
            })
            .collect();
        assert_eq!(
            named,
            BTreeSet::from([(3, false), (4, true)]),
            "seat {}",
            node.seat
        );
    }
    let (Msg::Vote(a), Msg::Vote(c)) = (&st.net.log[first].1, &st.net.log[second].1) else {
        unreachable!()
    };
    assert!(a.layer.is_some() && c.layer.is_some());
    assert_eq!(
        a.layer.as_ref().unwrap().opening,
        c.layer.as_ref().unwrap().opening
    );

    // What is not evidence: an honest vote with its true sealing key, the
    // guilty vote with another key, or against another block.
    let (block, cert) = st.net.honest().next().unwrap().decided[&1].clone();
    let layers = cert
        .votes
        .iter()
        .filter_map(|v| Some((v.seat, v.layer.as_ref()?)));
    let seeds = st.keys().seeds(1, 0, layers);
    let key_of = |v: &Vote| {
        st.keys()
            .open(
                &v.binding(9).unwrap(),
                v.layer.as_ref().unwrap(),
                &seeds,
                &mut LagrangeCache::new(),
            )
            .unwrap()
            .key
    };
    let honest_vote = cert.votes.iter().find(|v| v.seat == 0).unwrap().clone();
    let guilty = cert.votes.iter().find(|v| v.seat == 4).unwrap().clone();
    let wrong = |vote: &Vote, block: &Block, key: [u8; 32]| Evidence::WrongLayer {
        vote: vote.clone(),
        block: block.clone(),
        key,
    };
    assert_eq!(
        wrong(&guilty, &block, key_of(&guilty)).verify(&chain, &pools),
        Some(4)
    );
    assert_eq!(
        wrong(&honest_vote, &block, key_of(&honest_vote)).verify(&chain, &pools),
        None
    );
    assert_eq!(
        wrong(&guilty, &block, key_of(&honest_vote)).verify(&chain, &pools),
        None
    );
    assert_eq!(
        wrong(&guilty, &other, key_of(&guilty)).verify(&chain, &pools),
        None
    );
    let mut unsigned = guilty.clone();
    unsigned.sig[0] ^= 1;
    assert_eq!(
        wrong(&unsigned, &block, key_of(&guilty)).verify(&chain, &pools),
        None
    );
    // The guilty seat's share of the decided slot still counts; its share of
    // the other slot is its own to give away and opens nothing.
    assert_eq!(
        st.adversary_opens_layers(st.slot(1, 1)),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
}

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

/// The random schedules of `tests_bft`, with round keys on rounds 0 and 1
/// of each height and corrupt precommits that carry real layers half of the
/// time. The decided slot opens from what is public; the losing one does not
/// open for an adversary that also uses its own seeds.
#[test]
fn random_byzantine_schedules_with_round_keys_never_open_a_losing_slot() {
    random_schedules(Some(2));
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
            crate::sig::SIG_LEN,
            outer + inner + crate::sig::SIG_LEN + 48,
        );
        println!(
            "  build {build:.2} ms; open {first:.2} ms for the first layer of a seat set, {next:.2} ms for each further one"
        );
    }
    let one = share(&mut x, 0);
    let release = SignedRelease {
        rel: Release {
            pool: one.pool,
            slot: one.slot,
            seat: 0,
            block: [0; 32],
            cert: [0; 32],
            share: one.share.clone(),
            path: one.path.clone(),
            salt: one.salt,
        },
        sig: vec![],
    };
    println!(
        "bare precommit: {} B; release after decision: {} B plus its signature",
        crate::sig::SIG_LEN + 48,
        release.wire_len().0,
    );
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

/// Two layers that differ are two messages: they have different digests,
/// and a signature on a vote with one is not a signature on the vote with
/// the other. The pair below is the one an encoding that packs limbs at 20
/// bits confuses: a limb of 2^20 beside a 0, and a 0 beside a 1. With that
/// confusion anyone could turn one honest vote into evidence of a double
/// vote. A layer with an unreduced limb, or with a list longer than its
/// length field on the wire can say, is refused before its signature is
/// looked at.
#[test]
fn layers_that_differ_never_share_a_digest_or_a_signature() {
    let (vks, keys) = crate::sim::roster(b"layer-digest", 4);
    let chain = Chain {
        chain_id: 9,
        roster: vks,
    };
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
    let vote = |seat: Seat, layer: &Layer| {
        let block = Some([7; 32]);
        let key = &keys[seat as usize];
        Vote::sign_with_layer(
            9,
            key,
            seat,
            VoteKind::Precommit,
            5,
            0,
            block,
            Some(layer.clone()),
        )
    };
    // Seat 1 signs a vote with an honest layer. The same signature under the
    // other layer must not be a vote, and the two together no evidence.
    let honest = with(&|l| l.corrections[0][1] = 1);
    let forged = with(&|l| l.corrections[0][0] = 1 << 20);
    assert_ne!(
        honest.digest(),
        forged.digest(),
        "one digest for two layers"
    );
    let signed = vote(1, &honest);
    assert!(signed.verify(&chain));
    let mut relabelled = signed.clone();
    relabelled.layer = Some(forged);
    assert!(!relabelled.verify(&chain), "a relabelled vote verifies");
    let evidence = Evidence::DoubleVote(signed, relabelled);
    assert_eq!(
        evidence.verify(&chain, &[]),
        None,
        "an honest seat is framed"
    );
    // Not votes, even under their sender's own signature.
    for bad in [
        with(&|l| l.corrections[1][LIMBS - 1] = Q),
        with(&|l| l.opening.path.siblings = vec![[0; 32]; MAX_SEED_DEPTH + 1]),
        with(&|l| l.opening.path.siblings = vec![[0; 32]; 256]),
        with(&|l| l.tags = vec![[0; TAG_LEN]; 1 << 16]),
        with(&|l| l.corrections = vec![[0; LIMBS]; 1 << 16]),
    ] {
        assert!(!bad.well_formed());
        assert_ne!(bad.digest(), base.digest());
        assert!(!vote(2, &bad).verify(&chain));
    }
    assert!(base.well_formed() && vote(2, &base).verify(&chain));
}
