//! Release on the shared consensus harness: what an adversary that schedules
//! messages and controls f validators can and cannot collect, with and
//! without round keys, and what is evidence.
//!
//! Schedules are `pqtr_bft::script` text. The six rounds are the harness's
//! own fixture, played with the pool's application.
use crate::app::*;
use crate::evidence::Evidence;
use crate::field::Xof;
use crate::kem::*;
use crate::params::*;
use crate::pool::{Directory, PoolPublic};
use crate::release::*;
use crate::ring::PolyVec;
use crate::roundkey::*;
use crate::sim::*;
use crate::tests::*;
use crate::validator::ShareBook;
use pqtr_bft::chain::{Chain, Config};
use pqtr_bft::machine::{Kind, Value};
use pqtr_bft::msg::{Block, Commit, Extension, Header, Msg, Proposal, Ratify, Record, Vote};
use pqtr_bft::node::{Node, Reject};
use pqtr_bft::script::{Player, play_with};
use pqtr_bft::sim::{Members, Rng, Sim};
use pqtr_core::{Hash, Slot, keccak};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;

pub(crate) const ANY: u32 = OUTCOME_ANY;
pub(crate) const CHAIN: u64 = 9;

pub(crate) struct Stage {
    pub world: World,
    pub pool: Arc<PoolPublic>,
    pub p: Player<Releaser>,
    /// The corrupt seats' key shares.
    pub loot: BTreeMap<Seat, ShareBook>,
    /// With round keys: the public commitments, and the corrupt seats' seeds
    /// and pads.
    pub round_keys: Option<Arc<RoundKeys>>,
    pub round_loot: BTreeMap<Seat, RoundBook>,
}

/// An application with no pool: for a seat the adversary plays.
fn empty(m: usize) -> Releaser {
    Releaser::new(m as Seat, CHAIN)
}

pub(crate) fn members(world: &World) -> Members {
    Members {
        public: world.setup.roster.clone(),
        secret: world.keys.clone(),
    }
}

pub(crate) fn config(world: &World) -> Arc<Config> {
    let roster = members(world).equal().unwrap();
    Arc::new(Config::new(instance(CHAIN), roster))
}

/// Round keys for seven seats: every seat commits to its seeds and grants
/// every other seat its pads.
fn round_books(tag: &str, setup: RoundSetup) -> (Arc<RoundKeys>, BTreeMap<Seat, RoundBook>) {
    let setup = Arc::new(setup);
    let seeds: Vec<RoundSeeds> = (0..7)
        .map(|seat: Seat| {
            let master = keccak(&[b"test-round-master", tag.as_bytes(), &seat.to_le_bytes()]);
            RoundSeeds::generate(setup.clone(), seat, &master)
        })
        .collect();
    let keys = Arc::new(RoundKeys {
        setup,
        roots: seeds.iter().map(|s| (s.seat, s.root())).collect(),
    });
    let grants: Vec<Vec<_>> = seeds
        .iter()
        .map(|holder| (0..7).map(|dealer| holder.grant(dealer)).collect())
        .collect();
    let mut books: BTreeMap<Seat, RoundBook> = seeds
        .into_iter()
        .map(|s| (s.seat, RoundBook::new(keys.clone(), s)))
        .collect();
    for (holder, per_dealer) in grants.into_iter().enumerate() {
        for (dealer, grant) in per_dealer.into_iter().enumerate() {
            let book = books.get_mut(&(dealer as Seat)).unwrap();
            book.receive(holder as Seat, grant);
        }
    }
    (keys, books)
}

/// Generate a pool for heights 1 and 2 with outcomes 0, 1 and "any" on a
/// chain of its own, then a release chain of seven nodes whose applications
/// hold it, with `corrupt` taken over. Seat m proposes outcome
/// `outcomes(m)`. Nothing is started.
pub(crate) fn stage_with(
    tag: &str,
    corrupt: &[Seat],
    rounds: Option<RoundSetup>,
    outcomes: impl Fn(Seat) -> u32,
) -> Stage {
    let world = World::new(tag, 7, None, slots(1..3, &[0, 1, ANY]));
    let (round_keys, mut round_loot) = match rounds {
        Some(setup) => {
            let (keys, books) = round_books(tag, setup);
            (Some(keys), books)
        }
        None => (None, BTreeMap::new()),
    };
    let out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except(tag, &[]),
        &mut Silent,
        beacons(tag),
    )
    .unwrap();
    let cfg = config(&world);
    let genesis = Chain::new(cfg.clone());
    let mut loot = BTreeMap::new();
    let mut apps = BTreeMap::new();
    for book in out.books {
        let seat = book.seat;
        if corrupt.contains(&seat) {
            loot.insert(seat, book);
            continue;
        }
        let mut app = Releaser::new(seat, CHAIN);
        app.outcome = outcomes(seat);
        app.add_pool(&genesis, out.pool.clone(), book).unwrap();
        app.round_book = round_loot.remove(&seat);
        apps.insert(seat as usize, app);
    }
    let apps = Rc::new(RefCell::new(apps));
    let factory = move |m: usize| apps.borrow_mut().remove(&m).unwrap_or_else(|| empty(m));
    let m = members(&world);
    let keys = Box::new(move |_| Members {
        public: m.public.clone(),
        secret: m.secret.clone(),
    });
    let list: Vec<String> = corrupt.iter().map(|s| s.to_string()).collect();
    let text = match list.is_empty() {
        true => "net 7\n".to_string(),
        false => format!("net 7\ncorrupt {}\n", list.join(" ")),
    };
    let p = play_with(&text, instance(CHAIN), keys, factory).unwrap();
    Stage {
        world,
        pool: out.pool,
        p,
        loot,
        round_keys,
        round_loot,
    }
}

pub(crate) fn stage(tag: &str, corrupt: &[Seat]) -> Stage {
    stage_with(tag, corrupt, None, |_| 0)
}

impl Stage {
    pub(crate) fn sim(&self) -> &Sim<Releaser> {
        self.p.sim.as_ref().unwrap()
    }

    pub(crate) fn sim_mut(&mut self) -> &mut Sim<Releaser> {
        self.p.sim.as_mut().unwrap()
    }

    pub(crate) fn play(&mut self, text: &str) {
        if let Err(e) = self.p.more(text, empty) {
            panic!("script line {}: {}", e.0, e.1);
        }
    }

    pub(crate) fn honest(&self) -> impl Iterator<Item = &Node<Releaser>> {
        self.sim().honest().map(|(_, n)| n)
    }

    pub(crate) fn node(&self, seat: Seat) -> &Node<Releaser> {
        self.sim().nodes[seat as usize].as_ref().unwrap()
    }

    pub(crate) fn decided(&self, height: u64) -> Arc<Block> {
        let node = self.honest().next().unwrap();
        node.chain().at(height).unwrap().block.clone()
    }

    pub(crate) fn slot(&self, round: u64, outcome: u32) -> usize {
        self.pool
            .slot_index(&Slot {
                chain_id: CHAIN,
                epoch: 1,
                round,
                outcome,
            })
            .unwrap()
    }

    /// A corrupt seat's vote, logged.
    pub(crate) fn vote(
        &mut self,
        seat: Seat,
        kind: Kind,
        height: u64,
        round: u32,
        value: Option<Hash>,
        data: Vec<u8>,
    ) -> usize {
        let ext = Extension { root: None, data };
        let v = Vote::new(
            kind,
            instance(CHAIN),
            0,
            height,
            round,
            value,
            seat as u32,
            ext,
        );
        let sim = self.sim_mut();
        let msg = sim.sign_vote(seat as usize, v);
        sim.inject(seat as usize, msg)
    }

    /// A corrupt seat's RATIFY of `height` with this digest and data.
    pub(crate) fn ratify(&mut self, seat: Seat, height: u64, digest: Hash, data: Vec<u8>) -> usize {
        let closing = self.honest().next().unwrap().chain().digest(0).unwrap();
        let r = Ratify {
            instance: instance(CHAIN),
            epoch: 0,
            height,
            closing,
            digest,
            seat: seat as u32,
            ext: Extension { root: None, data },
            sig: Default::default(),
        };
        let sim = self.sim_mut();
        let msg = sim.sign_ratify(seat as usize, r);
        sim.inject(seat as usize, msg)
    }

    /// A corrupt seat's proposal.
    pub(crate) fn propose(
        &mut self,
        seat: Seat,
        round: u32,
        block: Arc<Block>,
        valid_round: Option<u32>,
    ) {
        let p = Proposal {
            round,
            block,
            valid_round,
            seat: seat as u32,
            polka: vec![],
            sig: vec![],
        };
        let sim = self.sim_mut();
        let msg = sim.sign_proposal(seat as usize, p);
        sim.inject(seat as usize, msg);
    }

    /// A block a corrupt seat makes for `height` on the honest chain.
    pub(crate) fn block(&self, maker: Seat, height: u64, round: u32, outcome: u32) -> Arc<Block> {
        let node = self.honest().next().unwrap();
        let parent = match height {
            1 => node.chain().head(),
            _ => node.chain().at(height - 1).unwrap().block.id(),
        };
        let header = Header {
            instance: instance(CHAIN),
            epoch: 0,
            height,
            parent,
            maker: maker as u32,
            round,
        };
        let items = vec![outcome_item(outcome)];
        Arc::new(Block::new(header, items, Record::default(), None).unwrap())
    }

    /// Deliver everything to every honest member.
    pub(crate) fn flood(&mut self) {
        let all: Vec<usize> = self.sim().honest().map(|x| x.0).collect();
        self.sim_mut().deliver_where(&all, |_, _| true);
    }

    /// Run a synchronous network until every honest member has decided
    /// `height`.
    pub(crate) fn settle(&mut self, height: u64, seed: u64) {
        let done = |s: &Sim<Releaser>| s.honest().all(|(_, n)| n.height() > height);
        let time = self.sim_mut().run(&mut Rng(seed), 3, 1 << 22, done);
        assert!(time.is_some(), "height {height} decided under synchrony");
    }

    pub(crate) fn binding(v: &Vote) -> Option<Binding> {
        Some(Binding {
            chain_id: CHAIN,
            height: v.height,
            round: v.round,
            seat: v.seat as Seat,
            block: v.value?,
        })
    }

    pub(crate) fn keys(&self) -> &Arc<RoundKeys> {
        self.round_keys.as_ref().expect("a stage with round keys")
    }

    /// The payload an honest validator would seal for `block`.
    pub(crate) fn loot_payload(&self, seat: Seat, block: &Block) -> Vec<u8> {
        let book = &self.loot[&seat];
        let shares: Vec<VoteShare> = book
            .setup
            .slots_of_round(block.header().height)
            .filter(|(_, slot)| realises(block, slot))
            .filter_map(|(i, _)| book.vote_share(i))
            .collect();
        encode_vote_shares(&shares).unwrap()
    }

    /// A corrupt seat's precommit for `block` sealing `payload` under its
    /// key of the round.
    pub(crate) fn precommit_sealing(
        &mut self,
        seat: Seat,
        round: u32,
        block: &Block,
        payload: &[u8],
    ) -> usize {
        let height = block.header().height;
        let bind = Binding {
            chain_id: CHAIN,
            height,
            round,
            seat,
            block: block.id(),
        };
        // A round without a round key: the precommit carries nothing.
        let layer = self.round_loot[&seat].layer_unspent(&bind, payload);
        let data = layer.map(|l| l.encode()).unwrap_or_default();
        self.vote(seat, Kind::Precommit, height, round, Some(block.id()), data)
    }

    /// A corrupt seat's precommit for `block` with the layer an honest
    /// holder of its books would attach.
    pub(crate) fn precommit_with_layer(&mut self, seat: Seat, round: u32, block: &Block) -> usize {
        let payload = self.loot_payload(seat, block);
        self.precommit_sealing(seat, round, block, &payload)
    }

    /// Every share of `slot` that RATIFYs in the log carry and that
    /// verifies, by the seat that signed the RATIFY.
    pub(crate) fn released(&self, slot: usize) -> Vec<(Seat, VoteShare)> {
        let mut out = vec![];
        for (_, m) in &self.sim().log {
            let Msg::Ratify(r) = m else { continue };
            for s in decode_vote_shares(&r.ext.data).unwrap_or_default() {
                let seat = r.seat as Seat;
                if s.pool == self.pool.setup.id
                    && s.slot as usize == slot
                    && verify_share(&self.pool, slot, seat, &s.share, &s.salt, &s.path).is_ok()
                {
                    out.push((seat, s));
                }
            }
        }
        out
    }

    /// Every share of `slot` that the layers in the log yield. The public
    /// opens each layer with the seeds released for its round; the adversary
    /// adds the corrupt seats' own seeds of that round.
    fn layer_shares(&self, slot: usize, adversary: bool) -> BTreeMap<Seat, Vec<u32>> {
        let Some(keys) = self.round_keys.as_ref() else {
            return BTreeMap::new();
        };
        let layered: Vec<(&Vote, Layer, Binding)> = self
            .sim()
            .log
            .iter()
            .filter_map(|(_, m)| match m {
                Msg::Vote(v) => Some((v, Layer::decode(&v.ext.data, 7)?, Self::binding(v)?)),
                _ => None,
            })
            .collect();
        let mut have = BTreeMap::new();
        let mut rounds = BTreeMap::new();
        for (vote, layer, bind) in &layered {
            let (height, round) = (vote.height, vote.round);
            let (seeds, cache) = rounds.entry((height, round)).or_insert_with(|| {
                let mut seeds = keys.seeds(
                    height,
                    round,
                    layered
                        .iter()
                        .filter(|(v, ..)| v.height == height)
                        .map(|(v, l, _)| (v.seat as Seat, l)),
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
            let seat = vote.seat as Seat;
            for s in decode_vote_shares(&opened.payload).unwrap_or_default() {
                if s.pool == self.pool.setup.id
                    && s.slot as usize == slot
                    && verify_share(&self.pool, slot, seat, &s.share, &s.salt, &s.path).is_ok()
                {
                    have.entry(seat).or_insert(s.share.clone());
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
        for (seat, s) in self.released(slot) {
            have.entry(seat).or_insert(s.share.clone());
        }
        let valid = have.iter().map(|(s, x)| (*s, x.as_slice())).collect();
        interpolate(&self.pool, slot, &valid)
    }

    /// What anyone can open from the log: shares in RATIFYs and in layers.
    pub(crate) fn public_opens(&self, slot: usize) -> Result<PolyVec, CombineError> {
        self.open_with(slot, self.layer_shares(slot, false))
    }

    /// Everything the adversary can put together for a slot: the corrupt
    /// seats' shares, every released share, and every share it can unseal
    /// from any vote with every seed it has seen or holds.
    pub(crate) fn adversary_opens(&self, slot: usize) -> Result<PolyVec, CombineError> {
        let mut have = self.layer_shares(slot, true);
        // A share that rides bare in any vote.
        for (_, m) in &self.sim().log {
            let Msg::Vote(v) = m else { continue };
            for s in decode_vote_shares(&v.ext.data).unwrap_or_default() {
                let seat = v.seat as Seat;
                if s.pool == self.pool.setup.id
                    && s.slot as usize == slot
                    && verify_share(&self.pool, slot, seat, &s.share, &s.salt, &s.path).is_ok()
                {
                    have.entry(seat).or_insert(s.share.clone());
                }
            }
        }
        for (seat, book) in &self.loot {
            if let Some(s) = book.vote_share(slot) {
                have.insert(*seat, s.share.clone());
            }
        }
        self.open_with(slot, have)
    }

    /// (seat, round, carries a layer) of every honest precommit for `id`.
    pub(crate) fn honest_precommits(&self, honest: &[Seat], id: Hash) -> Vec<(Seat, u32, bool)> {
        self.sim()
            .log
            .iter()
            .filter_map(|(s, m)| match m {
                Msg::Vote(v)
                    if v.kind == Kind::Precommit
                        && v.value == Some(id)
                        && honest.contains(&(*s as Seat)) =>
                {
                    Some((*s as Seat, v.round, !v.ext.data.is_empty()))
                }
                _ => None,
            })
            .collect()
    }

    /// Every layer an honest validator has sent at height 1 so far, tried
    /// with everything that validator's state yields for the layer's round
    /// now: the pads it was granted and its stand-in pads. None opens.
    /// Returns (seat, round) of the layers tried, in the order sent.
    pub(crate) fn own_layers_stay_closed(&self) -> Vec<(Seat, u32)> {
        let Some(keys) = self.round_keys.as_ref() else {
            return vec![];
        };
        let need = keys.setup.threshold();
        let mut tried = vec![];
        for (m, msg) in &self.sim().log {
            let Msg::Vote(v) = msg else { continue };
            let (Some(layer), Some(bind)) = (Layer::decode(&v.ext.data, 7), Self::binding(v))
            else {
                continue;
            };
            let Some(node) = self.sim().nodes[*m].as_ref() else {
                continue;
            };
            if v.height != 1 {
                continue;
            }
            let book = node.app.round_book.as_ref().unwrap();
            let index = keys.setup.index(1, v.round).unwrap();
            assert_eq!(
                keys.open_with_pads(&bind, &layer, book.held(index), &mut LagrangeCache::new())
                    .err(),
                Some(LayerError::TooFew { valid: 0, need }),
                "seat {m} round {}",
                v.round
            );
            tried.push((*m as Seat, v.round));
        }
        tried
    }

    /// Nothing an honest node holds as evidence names an honest seat, and
    /// what it holds verifies.
    pub(crate) fn assert_evidence_names_only(&self, corrupt: &[Seat]) {
        let pools = [self.pool.clone()];
        let cfg = self.sim().cfg.clone();
        let roster = cfg.roster(1).unwrap().clone();
        for node in self.honest() {
            for ev in &node.app.evidence {
                let seat = ev
                    .verify(CHAIN, &cfg, &pools)
                    .expect("stored evidence verifies");
                assert!(corrupt.contains(&seat), "evidence against {seat}: {ev:?}");
            }
            for ev in &node.evidence {
                for seat in ev.convicts(&cfg.instance, &roster) {
                    assert!(corrupt.contains(&(seat as Seat)), "{ev:?}");
                }
            }
        }
    }
}

/// The four-round execution in which 2f honest validators precommit a block
/// that then loses the height. f corrupt validators and message delay are
/// enough; nobody signs twice in a round. Groups: A = {0, 1}, B = {2, 5},
/// c = {6} honest; Z = {3, 4} corrupt. v realises outcome 0, x outcome 1.
const FOUR_ROUNDS: &str = "
start
# Round 0. Seat 1 proposes v. A, c and Z prevote it; only A sees all five.
name v 0
give proposal 0 to 0 1 6
timeout propose 2 5
prevote 3 0 v
prevote 4 0 v
give prevote 0 from 0 1 6 3 4 to 0 1
expect locked 0 v 0
expect locked 1 v 0
give prevote 0 from 2 5 6 3 4 to 2 5 6
timeout prevote 2 5 6
give precommit 0 from 0 1 2 5 6 to 0 1 2 5 6
timeout precommit 0 1 2 5 6
# Round 1. Seat 2 proposes x. B, c and Z prevote it; only A sees the five
# and moves its lock to x.
name x 1
give proposal 1 to 0 1 2 5 6
prevote 3 1 x
prevote 4 1 x
give prevote 1 from 2 5 6 3 4 to 0 1
expect locked 0 x 1
give prevote 1 from 0 1 2 5 6 to 2 5 6
timeout prevote 2 5 6
give precommit 1 from 0 1 2 5 6 to 0 1 2 5 6
timeout precommit 0 1 2 5 6
# Round 2. Z proposes v again, justified by round 0. B, c and Z prevote it;
# only B sees the five and precommits v.
propose 3 2 v 0
give prevote 0 from 0 1 6 3 4 to 2 5 6
give proposal 2 to 0 1 2 5 6
prevote 3 2 v
prevote 4 2 v
give prevote 2 from 2 5 6 3 4 to 2 5
expect locked 2 v 2
give prevote 2 from 0 1 2 5 6 to 0 1 6
timeout prevote 0 1 6
give precommit 2 from 0 1 2 5 6 to 0 1 2 5 6
timeout precommit 0 1 2 5 6
# Round 3. Z proposes x again, justified by round 1. A, c and Z prevote and
# precommit it: x is decided.
propose 4 3 x 1
give prevote 1 from 2 5 6 3 4 to 0 1 2 5 6
give proposal 3 to 0 1 2 5 6
prevote 3 3 x
prevote 4 3 x
give prevote 3 from 0 1 6 3 4 to 0 1 6
precommit 3 3 x
precommit 4 3 x
flood
expect precommits v 0@0 1@0 2@2 5@2
expect decided * x
expect innocent
";

#[test]
fn a_precommitted_block_that_loses_stays_sealed() {
    let z = [3, 4];
    let mut st = stage_with("relock", &z, None, |s| u32::from(s == 2));
    st.play(FOUR_ROUNDS);
    let (v, x) = (st.p.names["v"].clone(), st.p.names["x"].clone());
    assert_eq!((outcome(&v), outcome(&x)), (Some(0), Some(1)));

    // No honest share of the losing slot ever left its holder, and none is
    // left.
    let (lost, won, any) = (st.slot(1, 0), st.slot(1, 1), st.slot(1, ANY));
    assert!(
        st.released(lost).is_empty(),
        "shares of the losing slot left"
    );
    let losing = st.pool.setup.slots[lost];
    assert!(st.honest().all(|n| !n.app.holds_share(&losing)));
    assert_eq!(
        st.adversary_opens(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
    // The decided outcome and the round's outcome-independent slot open,
    // from the five honest RATIFYs.
    let pk = st.pool.public_key(won);
    let ct = encrypt_with(&pk, b"bid", b"", &[1; 32]);
    assert_eq!(st.released(won).len(), 5);
    let key = combine(&st.pool, won, &st.released(won)).unwrap();
    assert_eq!(decrypt(&pk, &key, &ct, b"").unwrap(), b"bid");
    assert!(combine(&st.pool, any, &st.released(any)).is_ok());
    // Height 2's slots are untouched.
    assert!(st.released(st.slot(2, 0)).is_empty());
    st.assert_evidence_names_only(&z);
}

/// The release rule in the order of events: a validator's RATIFY of height
/// 1, which carries its shares of height 1, is sent only after the node has
/// decided height 1; and a node's application opens the slot only from the
/// RATIFYs that block 2 records, as every party and judge reads them.
#[test]
fn shares_leave_after_the_decision_and_open_from_the_record() {
    let mut st = stage("after-decision", &[3, 4]);
    st.play("start");
    st.flood();
    let won = st.slot(1, 0);
    let slot = st.pool.setup.slots[won];
    for (m, (sender, msg)) in st.sim().log.iter().enumerate() {
        let Msg::Ratify(r) = msg else {
            continue;
        };
        // A member's RATIFY comes after its own precommit for height 1.
        let before = &st.sim().log[..m];
        assert!(before.iter().any(|(s, x)| s == sender
            && matches!(x, Msg::Vote(v) if v.kind == Kind::Precommit && v.height == 1)));
        assert_eq!(r.height, 1);
    }
    assert_eq!(st.released(won).len(), 5);
    // Decided, ratified, and not yet on record: nobody has the key.
    assert!(st.honest().all(|n| n.app.key(&slot).is_none()));
    // Block 2 records the RATIFYs; every honest application opens the slot.
    st.settle(2, 7);
    let block2 = st.decided(2);
    assert_eq!(block2.record().ratifies.len(), 5);
    for node in st.honest() {
        let key = node.app.keys.get(&slot).expect("opened from the record");
        assert_eq!(Ok(key.clone()), combine(&st.pool, won, &st.released(won)));
    }
    st.assert_evidence_names_only(&[3, 4]);
}

/// What is and is not evidence. A RATIFY that carries a share of the slot
/// that lost, of a slot of a later height, or a share that is not the
/// committed one, and a RATIFY of another chain that carries a share, each
/// convict their signer; so does a double vote. No honest RATIFY is evidence
/// under any of the rules.
#[test]
fn losing_and_early_releases_are_evidence_and_honest_releases_are_not() {
    let z = [5, 6];
    let mut st = stage("evidence", &z);
    st.play("start");
    st.flood();
    let b1 = st.decided(1);
    assert_eq!(outcome(&b1), Some(0));
    let digest1 = st.honest().next().unwrap().chain().digest(1).unwrap();
    let (lost, won) = (st.slot(1, 1), st.slot(1, 0));
    let share = |st: &Stage, seat: Seat, slot: usize| st.loot[&seat].vote_share(slot).unwrap();
    // Seat 5 sells its share of the losing slot in its RATIFY of height 1,
    // on the decided chain, and with it a share of a slot of height 2.
    let early_slot = st.slot(2, 1);
    let sold = encode_vote_shares(&[share(&st, 5, lost), share(&st, 5, early_slot)]).unwrap();
    st.ratify(5, 1, digest1, sold);
    // Seat 6 releases the winning slot in a RATIFY of another chain.
    let fork = keccak(&[b"fork"]);
    st.ratify(
        6,
        1,
        fork,
        encode_vote_shares(&[share(&st, 6, won)]).unwrap(),
    );
    // Seat 5 prevotes two blocks in one round of height 2.
    st.vote(5, Kind::Prevote, 2, 0, Some(keccak(&[b"x"])), vec![]);
    st.vote(5, Kind::Prevote, 2, 0, Some(keccak(&[b"y"])), vec![]);
    st.settle(2, 11);
    // Seat 6 signs a share of height 2 that is not its committed one.
    let b2 = st.decided(2);
    let won2 = st.slot(2, outcome(&b2).unwrap());
    let digest2 = st.honest().next().unwrap().chain().digest(2).unwrap();
    let mut wrong = share(&st, 6, won2);
    wrong.share[0] = (wrong.share[0] + 1) % Q;
    st.ratify(6, 2, digest2, encode_vote_shares(&[wrong]).unwrap());
    st.settle(3, 13);

    let pools = [st.pool.clone()];
    let cfg = st.sim().cfg.clone();
    let node = st.honest().next().unwrap();
    let named = |want: fn(&Evidence) -> bool| -> Vec<Seat> {
        let mut seats: Vec<Seat> = node
            .app
            .evidence
            .iter()
            .filter(|e| want(e))
            .filter_map(|e| e.verify(CHAIN, &cfg, &pools))
            .collect();
        seats.sort();
        seats
    };
    assert_eq!(
        named(|e| matches!(e, Evidence::NotRealised { .. })),
        vec![5]
    );
    assert_eq!(
        named(|e| matches!(e, Evidence::EarlyRelease { .. })),
        vec![5]
    );
    assert_eq!(named(|e| matches!(e, Evidence::OtherChain { .. })), vec![6]);
    assert_eq!(named(|e| matches!(e, Evidence::BadRelease { .. })), vec![6]);
    let roster = cfg.roster(2).unwrap();
    let doubles: Vec<u32> = node
        .evidence
        .iter()
        .flat_map(|e| e.convicts(&cfg.instance, roster))
        .collect();
    assert_eq!(doubles, vec![5]);
    st.assert_evidence_names_only(&z);

    // Every honest RATIFY, under every rule, accuses nobody.
    let chain = node.chain().clone();
    let mut honest_shares = 0;
    for (sender, m) in &st.sim().log {
        let Msg::Ratify(r) = m else { continue };
        if z.contains(&(*sender as Seat)) {
            continue;
        }
        let shares = decode_vote_shares(&r.ext.data).unwrap_or_default();
        for (i, s) in shares.iter().enumerate() {
            honest_shares += 1;
            let slot = st.pool.setup.slots[s.slot as usize];
            let d = chain.at(slot.round).unwrap();
            let at = chain.in_chain(slot.round, r.height).unwrap().1;
            let cert = chain.certificate(r.height).unwrap();
            for ev in [
                Evidence::NotRealised {
                    ratify: r.clone(),
                    share: i,
                    block: d.block.clone(),
                    at,
                },
                Evidence::EarlyRelease {
                    ratify: r.clone(),
                    share: i,
                },
                Evidence::BadRelease {
                    ratify: r.clone(),
                    share: i,
                },
                Evidence::OtherChain {
                    ratify: r.clone(),
                    cert,
                },
            ] {
                assert_eq!(ev.verify(CHAIN, &cfg, &pools), None, "{ev:?}");
            }
        }
    }
    // Five honest seats, two slots per decided height (the outcome and
    // "any"), heights 1 and 2.
    assert_eq!(honest_shares, 5 * 2 * 2);
    // Two more that do not convict an honest RATIFY: a "certificate" of one
    // corrupt RATIFY of another chain, and a block that is not the one its
    // chain holds at the slot's height.
    let honest = st
        .sim()
        .log
        .iter()
        .find_map(|(s, m)| match m {
            Msg::Ratify(r) if *s == 0 && r.height == 1 => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    let lone = st
        .sim()
        .log
        .iter()
        .find_map(|(s, m)| match m {
            Msg::Ratify(r) if *s == 6 && r.height == 1 => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    let cert = pqtr_bft::msg::Certificate::collect([&lone]).unwrap();
    let ev = Evidence::OtherChain {
        ratify: honest.clone(),
        cert,
    };
    assert_eq!(ev.verify(CHAIN, &cfg, &pools), None);
    let other = st.block(1, 1, 0, 1);
    let ev = Evidence::NotRealised {
        ratify: honest.clone(),
        share: 0,
        block: other,
        at: chain.in_chain(1, 1).unwrap().1,
    };
    assert_eq!(ev.verify(CHAIN, &cfg, &pools), None);

    // A released key gives the next generation its beacons, and the
    // directory serves both pools.
    let any = st.slot(2, ANY);
    let key = combine(&st.pool, any, &st.released(any)).unwrap();
    let seed = beacon(&st.pool, any, &key);
    let world2 = World {
        setup: Arc::new(
            Setup::new(
                CHAIN,
                1,
                1,
                st.world.setup.roster.clone(),
                (0..7).collect(),
                slots(3..4, &[0, 1]),
            )
            .unwrap(),
        ),
        keys: st.world.keys.clone(),
    };
    let out2 = run_dkg(
        &world2.setup,
        &world2.keys,
        world2.honest_except("next", &[]),
        &mut Silent,
        (seed, keccak(&[&seed]), keccak(&[b"second", &seed])),
    )
    .unwrap();
    let mut dir = Directory::default();
    assert!(dir.add(st.pool.clone()) && dir.add(out2.pool.clone()) && !dir.add(out2.pool.clone()));
    let at = |round| Slot {
        chain_id: CHAIN,
        epoch: 1,
        round,
        outcome: 1,
    };
    assert!(dir.public_key(&at(3)).is_some());
    assert!(dir.public_key(&at(4)).is_none());
}

/// An honest RATIFY altered in its shares, or a share moved to another slot,
/// no longer carries its seat's signature: none of the rules convicts it. A
/// share in a RATIFY of a lower height than its slot's does convict, on the
/// RATIFY alone, whether or not it is on record.
#[test]
fn an_altered_ratify_is_not_evidence_and_an_early_one_is() {
    let mut st = stage("relabel", &[3, 4]);
    st.play("start");
    st.flood();
    let pools = [st.pool.clone()];
    let cfg = st.sim().cfg.clone();
    let honest = st
        .sim()
        .log
        .iter()
        .find_map(|(s, m)| match m {
            Msg::Ratify(r) if *s == 0 => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    let mut shares = decode_vote_shares(&honest.ext.data).unwrap();
    assert_eq!(shares.len(), 2);
    let later = st.slot(2, 0);
    shares[0].slot = later as u32;
    let mut moved = honest.clone();
    moved.ext.data = encode_vote_shares(&shares).unwrap();
    for ev in [
        Evidence::EarlyRelease {
            ratify: moved.clone(),
            share: 0,
        },
        Evidence::BadRelease {
            ratify: moved.clone(),
            share: 0,
        },
    ] {
        assert_eq!(ev.verify(CHAIN, &cfg, &pools), None);
    }
    // Seat 3 signs a RATIFY of height 1 with its share of a slot of height
    // 2. Nobody needs to see it on chain.
    let digest = st.honest().next().unwrap().chain().digest(1).unwrap();
    let data = encode_vote_shares(&[st.loot[&3].vote_share(later).unwrap()]).unwrap();
    let i = st.ratify(3, 1, digest, data);
    let Msg::Ratify(early) = st.sim().log[i].1.clone() else {
        unreachable!()
    };
    let ev = Evidence::EarlyRelease {
        ratify: early.clone(),
        share: 0,
    };
    assert_eq!(ev.verify(CHAIN, &cfg, &pools), Some(3));
    // Under another chain's instance it says nothing.
    assert_eq!(ev.verify(CHAIN + 1, &cfg, &pools), None);
}

/// A commit with precommits from the corrupt seats only does not decide:
/// nobody decides the block and nothing is released for it.
#[test]
fn a_commit_below_quorum_releases_nothing() {
    let z = [3, 4];
    let mut st = stage("forged-commit", &z);
    st.play("start");
    let block = st.block(1, 1, 0, 1);
    let votes: Vec<Vote> = z
        .iter()
        .map(|&s| {
            let ext = Extension::default();
            let v = Vote::new(
                Kind::Precommit,
                instance(CHAIN),
                0,
                1,
                0,
                Some(block.id()),
                s as u32,
                ext,
            );
            v.signed_by(&st.world.keys[s as usize])
        })
        .collect();
    // Repeating one seat's vote does not make a quorum either.
    let repeated = vec![votes[0].clone(); 5];
    let roster = st.sim().cfg.roster(1).unwrap().clone();
    for votes in [votes, repeated] {
        let commit = Commit { round: 0, votes };
        assert!(!commit.decides(&block, &roster));
        let msg = Msg::Commit {
            block: block.clone(),
            commit,
        };
        let i = st.sim_mut().inject(3, msg);
        for seat in [0, 1, 2, 5, 6] {
            assert_eq!(st.sim_mut().deliver(i, seat), Some(Err(Reject::Commit)));
        }
    }
    assert!(st.honest().all(|n| n.chain().height() == 0));
    assert!(
        st.sim()
            .log
            .iter()
            .all(|(_, m)| !matches!(m, Msg::Ratify(_)))
    );
}

/// A block realises the slots of its chain, height and outcome, and those of
/// its chain and height with any outcome; a block is valid only with exactly
/// one outcome item, and the honest nodes prevote nil on any other.
#[test]
fn a_block_realises_its_outcome_and_needs_exactly_one() {
    let mut st = stage("valid-block", &[1, 4]);
    st.play("start");
    let b = st.block(1, 1, 0, 0);
    let at = |chain_id, round, outcome| Slot {
        chain_id,
        epoch: 1,
        round,
        outcome,
    };
    assert!(realises(&b, &at(CHAIN, 1, 0)) && realises(&b, &at(CHAIN, 1, ANY)));
    for other in [
        at(CHAIN + 1, 1, 0),
        at(CHAIN, 2, 0),
        at(CHAIN, 1, 1),
        at(CHAIN, 0, ANY),
    ] {
        assert!(!realises(&b, &other), "{other:?}");
    }
    // Corrupt seat 1 leads round 0 of height 1 and proposes a block with two
    // items; every honest node that receives it prevotes nil.
    let node = st.honest().next().unwrap();
    let header = Header {
        instance: instance(CHAIN),
        epoch: 0,
        height: 1,
        parent: node.chain().head(),
        maker: 1,
        round: 0,
    };
    let items = vec![outcome_item(0), outcome_item(1)];
    let two = Arc::new(Block::new(header, items, Record::default(), None).unwrap());
    assert_eq!(outcome(&two), None);
    st.propose(1, 0, two, None);
    st.flood();
    let prevotes: Vec<Option<Hash>> = st
        .sim()
        .log
        .iter()
        .filter_map(|(m, x)| match x {
            Msg::Vote(v) if v.kind == Kind::Prevote && *m != 1 && *m != 4 => Some(v.value),
            _ => None,
        })
        .collect();
    assert_eq!(prevotes, vec![None; 5]);
}

/// Two honest nodes can decide one block on different precommits. Here
/// four honest nodes decide on five valid layers (their own and corrupt seat
/// 3's) and open the slot without releasing; seat 6 decides later on a
/// commit whose fifth precommit carries no layer, and releases its share,
/// alone. The layers that decided are on record in block 2, and seat 6 opens
/// the slot from them.
#[test]
fn a_node_whose_commit_lacks_layers_opens_from_the_record() {
    let z = [3, 4];
    let mut st = stage_with("record-layers", &z, Some(round_setup(4)), |_| 0);
    st.play(
        "start
name b 0
give proposal 0 to 0 1 2 5
prevote 3 0 b
give prevote 0 from 0 1 2 5 3 to 0 1 2 5",
    );
    let b = st.p.names["b"].clone();
    st.precommit_with_layer(3, 0, &b);
    st.vote(4, Kind::Precommit, 1, 0, Some(b.id()), vec![]);
    st.play("give precommit 0 from 0 1 2 5 3 to 0 1 2 5");
    let won = st.pool.setup.slots[st.slot(1, 0)];
    let fast = st.node(0).app.fast_keys[&won].clone();
    let votes: Vec<Vote> = st
        .sim()
        .log
        .iter()
        .filter_map(|(m, x)| match x {
            Msg::Vote(v) if v.kind == Kind::Precommit && [0, 1, 2, 5, 4].contains(m) => {
                Some(v.clone())
            }
            _ => None,
        })
        .collect();
    let commit = Commit { round: 0, votes };
    let i = st.sim_mut().inject(
        3,
        Msg::Commit {
            block: b.clone(),
            commit,
        },
    );
    assert_eq!(st.sim_mut().deliver(i, 6), Some(Ok(())));
    assert!(!st.node(6).app.fast_keys.contains_key(&won));
    st.settle(2, 9);
    let carried: Vec<usize> = st
        .sim()
        .log
        .iter()
        .filter_map(|(m, x)| match x {
            Msg::Ratify(r) if r.height == 1 && !r.ext.data.is_empty() => Some(*m),
            _ => None,
        })
        .collect();
    assert_eq!(carried, vec![6], "only seat 6 released");
    assert_eq!(st.node(6).app.key(&won), Some(&fast));
    st.assert_evidence_names_only(&z);
}

/// A pool for the stage's roster with its own chain, epoch and slots.
pub(crate) fn pool_for(
    world: &World,
    tag: &str,
    (chain_id, epoch, pool): (u64, u64, u32),
    rounds: std::ops::Range<u64>,
    outcomes: &[u32],
) -> Outcome {
    let slots = rounds
        .flat_map(|round| {
            outcomes.iter().map(move |&outcome| Slot {
                chain_id,
                epoch,
                round,
                outcome,
            })
        })
        .collect();
    let roster = world.setup.roster.clone();
    let setup = Setup::new(chain_id, epoch, pool, roster, (0..7).collect(), slots).unwrap();
    let world = World {
        setup: Arc::new(setup),
        keys: world.keys.clone(),
    };
    let honest = world.honest_except(tag, &[]);
    run_dkg(&world.setup, &world.keys, honest, &mut Silent, beacons(tag)).unwrap()
}

/// A validator takes a pool only if it is its chain's, dealt by its roster,
/// with its own book, and at heights no held pool of another epoch claims. A
/// decision leaves another chain's shares alone. A pool that arrives after
/// one of its heights was decided is settled on arrival: the realised slot's
/// share leaves in the next RATIFY, bound to the chain that decided it; the
/// others are destroyed.
#[test]
fn a_validator_takes_only_its_chains_pools_and_settles_late_ones() {
    let mut st = stage_with("audit-pools", &[3, 4], None, |s| if s == 1 { 5 } else { 0 });
    let foreign = pool_for(&st.world, "audit-foreign", (8, 1, 0), 1..2, &[0, 5]);
    let other_epoch = pool_for(&st.world, "audit-epoch", (9, 2, 0), 1..2, &[5, 6]);
    let mut late = pool_for(&st.world, "audit-late-pool", (9, 1, 1), 1..3, &[5, 6]);
    let strangers = World::new("audit-strangers", 7, None, slots(5..6, &[0]));
    let dealt_by_strangers = run_dkg(
        &strangers.setup,
        &strangers.keys,
        strangers.honest_except("audit-strangers", &[]),
        &mut Silent,
        beacons("audit-strangers"),
    )
    .unwrap();
    let book_of = |out: Outcome, seat: Seat| {
        let book = out.books.into_iter().find(|b| b.seat == seat).unwrap();
        (out.pool, book)
    };
    let refused = |st: &mut Stage, (pool, book): (Arc<PoolPublic>, ShareBook)| {
        let node = st.sim_mut().nodes[0].as_mut().unwrap();
        let chain = node.chain().clone();
        let r = node.app.add_pool(&chain, pool, book).unwrap_err();
        assert_eq!(r.book.shares.len(), r.book.setup.slots.len());
        (r.why, r.book)
    };
    let (why, foreign_book) = refused(&mut st, book_of(foreign, 0));
    assert_eq!(why, PoolError::Chain);
    assert_eq!(
        refused(&mut st, book_of(dealt_by_strangers, 0)).0,
        PoolError::Chain
    );
    assert_eq!(
        refused(&mut st, book_of(other_epoch, 0)).0,
        PoolError::Epoch
    );
    let seat3 = late.books.iter().position(|b| b.seat == 3).unwrap();
    let wrong_seat = late.books.remove(seat3);
    assert_eq!(
        refused(&mut st, (late.pool.clone(), wrong_seat)).0,
        PoolError::Book
    );
    // A book that got in without `add_pool`: a decision must not touch it.
    let node = st.sim_mut().nodes[0].as_mut().unwrap();
    assert_eq!((node.app.pools.len(), node.app.books.len()), (1, 1));
    node.app.books.push(foreign_book);

    st.play("start");
    st.flood();
    let b1 = st.decided(1);
    assert_eq!(outcome(&b1), Some(5));
    let node = st.node(0);
    assert_eq!(node.app.books[1].shares.len(), 2);
    assert!(
        node.app.books[0]
            .shares
            .keys()
            .all(|&i| node.app.books[0].setup.slots[i].round == 2)
    );

    // The late pool has slots (1, 5), (1, 6), (2, 5), (2, 6).
    let slot = |round, outcome| Slot {
        chain_id: CHAIN,
        epoch: 1,
        round,
        outcome,
    };
    let (pool, book) = book_of(late, 0);
    let node = st.sim_mut().nodes[0].as_mut().unwrap();
    let chain = node.chain().clone();
    node.app.add_pool(&chain, pool.clone(), book).unwrap();
    assert!(!node.app.holds_share(&slot(1, 6)));
    assert!(node.app.holds_share(&slot(2, 5)) && node.app.holds_share(&slot(2, 6)));
    // The share of (1, 5) is due: it leaves in seat 0's RATIFY of height 2.
    st.settle(2, 5);
    let r = st
        .sim()
        .log
        .iter()
        .find_map(|(s, m)| match m {
            Msg::Ratify(r) if *s == 0 && r.height == 2 => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    let shares = decode_vote_shares(&r.ext.data).unwrap();
    let late_shares: Vec<&VoteShare> = shares.iter().filter(|s| s.pool == pool.setup.id).collect();
    // Block 2 realises outcome 0: (2, 5) and (2, 6) are erased at its
    // decision.
    assert_eq!(late_shares.len(), 1);
    assert!(!st.node(0).app.holds_share(&slot(2, 5)) && !st.node(0).app.holds_share(&slot(2, 6)));
    assert_eq!(pool.setup.slots[late_shares[0].slot as usize], slot(1, 5));
    let s = late_shares[0];
    assert_eq!(
        verify_share(&pool, s.slot as usize, 0, &s.share, &s.salt, &s.path),
        Ok(())
    );
    assert!(!st.node(0).app.holds_share(&slot(1, 5)));
    let cfg = st.sim().cfg.clone();
    let chain = st.node(0).chain().clone();
    let pools = std::slice::from_ref(&pool);
    let at = chain.in_chain(1, 2).unwrap().1;
    for ev in [
        Evidence::NotRealised {
            ratify: r.clone(),
            share: 0,
            block: chain.at(1).unwrap().block.clone(),
            at,
        },
        Evidence::EarlyRelease {
            ratify: r.clone(),
            share: 0,
        },
        Evidence::BadRelease {
            ratify: r.clone(),
            share: 0,
        },
    ] {
        assert_eq!(ev.verify(CHAIN, &cfg, pools), None);
    }
}

/// Shares of one slot can go on record far apart in height: a validator that
/// receives a pool after the slot's height was decided releases its share in
/// its next RATIFY, whenever that is. Seats 0, 1, 5 and 6 take the late pool
/// once height 1 is decided and release at once; seats 2, 3 and 4 take it
/// after height 8, more than `late` heights later. The first four keep the
/// four early shares (one short of 2f + 1) until the late ones arrive, and
/// open the slot.
#[test]
fn shares_recorded_far_apart_in_height_still_open_the_slot() {
    let mut st = stage_with("far-apart", &[], None, |_| 5);
    let late = pool_for(&st.world, "far-apart-pool", (CHAIN, 1, 1), 1..2, &[5]);
    let slot = late.pool.setup.slots[0];
    let mut books: BTreeMap<Seat, ShareBook> =
        late.books.into_iter().map(|b| (b.seat, b)).collect();
    let give = |st: &mut Stage, books: &mut BTreeMap<Seat, ShareBook>, seats: &[Seat]| {
        for &s in seats {
            let node = st.sim_mut().nodes[s as usize].as_mut().unwrap();
            let chain = node.chain().clone();
            let book = books.remove(&s).unwrap();
            node.app.add_pool(&chain, late.pool.clone(), book).unwrap();
        }
    };
    st.play("start");
    st.settle(1, 11);
    give(&mut st, &mut books, &[0, 1, 5, 6]);
    st.settle(8, 12);
    let late_cfg = st.sim().cfg.late;
    assert!(st.node(0).chain().height() > 1 + late_cfg);
    for s in [0, 1, 5, 6] {
        assert!(
            st.node(s).app.key(&slot).is_none(),
            "four shares do not open"
        );
    }
    let first = st.node(0).chain().height();
    give(&mut st, &mut books, &[2, 3, 4]);
    st.settle(first + 3, 13);
    let keys: Vec<PolyVec> = [0, 1, 5, 6]
        .iter()
        .map(|&s| st.node(s).app.key(&slot).expect("the slot opens").clone())
        .collect();
    assert!(keys.windows(2).all(|w| w[0] == w[1]));
    let pk = late.pool.public_key(0);
    let ct = encrypt_with(&pk, b"late", b"", &[2; 32]);
    assert_eq!(decrypt(&pk, &keys[0], &ct, b"").unwrap(), b"late");
}

/// A RATIFY that states another chain can go on record before the
/// certificate of its height does. Corrupt seat 3 signs a RATIFY of height 1
/// with another digest and its share of slot (1, any); block 2 records it
/// with fewer than 2f + 1 honest RATIFYs of height 1, which block 3 records.
/// Every honest node then holds `OtherChain` against seat 3.
#[test]
fn a_ratify_of_another_chain_recorded_before_the_certificate_is_evidence() {
    let mut st = stage("other-chain-early", &[3]);
    let honest: Vec<usize> = vec![0, 1, 2, 4, 5, 6];
    st.play("start");
    let not_ratify = |_: usize, m: &Msg| !matches!(m, Msg::Ratify(_));
    st.sim_mut().deliver_where(&honest, not_ratify);
    assert!(st.honest().all(|n| n.chain().height() == 1));
    let any = st.slot(1, ANY);
    let share = st.loot[&3].vote_share(any).unwrap();
    st.ratify(3, 1, [0xee; 32], encode_vote_shares(&[share]).unwrap());
    let from3 = |from: usize, m: &Msg| from == 3 && matches!(m, Msg::Ratify(_));
    st.sim_mut().deliver_where(&honest, from3);
    st.play("height 2\ntimeout commit 0 1 2 4 5 6");
    st.sim_mut().deliver_where(&honest, not_ratify);
    assert!(st.honest().all(|n| n.chain().height() == 2));
    let record = st.node(0).chain().at(2).unwrap().block.record().clone();
    assert!(
        record
            .ratifies
            .iter()
            .any(|r| r.seat == 3 && r.digest == [0xee; 32])
    );
    assert!(record.ratifies.iter().filter(|r| r.height == 1).count() < 5);
    let cfg = st.sim().cfg.clone();
    let powers = cfg.roster(1).unwrap().powers().clone();
    let quorum = |n: &Node<Releaser>| {
        n.chain()
            .certificate(1)
            .is_some_and(|c| c.power(&powers) >= powers.quorum())
    };
    assert!(st.honest().all(|n| !quorum(n)));
    st.flood();
    st.settle(3, 21);
    let pools = [st.pool.clone()];
    for node in st.honest() {
        assert!(quorum(node));
        let named: Vec<Seat> = node
            .app
            .evidence
            .iter()
            .filter(|e| matches!(e, Evidence::OtherChain { .. }))
            .filter_map(|e| e.verify(CHAIN, &cfg, &pools))
            .collect();
        assert_eq!(named, vec![3]);
    }
    st.assert_evidence_names_only(&[3]);
}

/// Random schedules: the driver delivers, delays and fires timers at random
/// while two corrupt seats propose, vote for anything and equivocate. Then
/// the network becomes synchronous. In every run the honest nodes agree,
/// the slots of the decided outcomes open, and for a slot whose outcome
/// lost the adversary holds only its own two shares.
#[test]
fn random_byzantine_schedules_never_open_a_losing_slot() {
    random_schedules(None);
}

/// Without round keys: release after decision only. With round keys on the
/// first `rounds` rounds of each height: honest precommits of those rounds
/// carry layers, and so does every other corrupt precommit for a known block.
pub(crate) fn random_schedules(rounds: Option<u32>) {
    // Decided slots opened without any release, with releases, and runs.
    let mut paths = (0, 0, 0);
    for seed in 0..12u32 {
        let tag = format!("sched-{seed}");
        let mut x = Xof::new(&[b"test-bft", tag.as_bytes()]);
        let first = x.below(7) as Seat;
        let z = [first, (first + 1 + x.below(6) as Seat) % 7];
        let honest: Vec<Seat> = (0..7).filter(|s| !z.contains(s)).collect();
        let setup = rounds.map(|r| RoundSetup::new(CHAIN, 1, 7, 1, 2, r).unwrap());
        let odd: Vec<Seat> = honest.iter().copied().skip(1).step_by(2).collect();
        let mut st = stage_with(&tag, &z, setup, |s| u32::from(odd.contains(&s)));
        paths.2 += 1;
        st.play("start");
        for height in 1..=2u64 {
            let mut blocks: Vec<Arc<Block>> = vec![];
            for _ in 0..400 {
                for (_, m) in &st.sim().log {
                    if let Msg::Proposal(p) = m
                        && p.block.header().height == height
                        && !blocks.contains(&p.block)
                    {
                        blocks.push(p.block.clone());
                    }
                }
                let to = honest[x.below(honest.len() as u64) as usize] as usize;
                let node = st.sim().nodes[to].as_ref().unwrap();
                let (h, round) = (node.height(), node.control().round);
                match x.below(10) {
                    0..=4 => {
                        let mine: Vec<usize> = st
                            .sim_mut()
                            .pending()
                            .into_iter()
                            .filter(|p| p.1 == to)
                            .map(|p| p.0)
                            .collect();
                        if !mine.is_empty() {
                            let i = mine[x.below(mine.len() as u64) as usize];
                            st.sim_mut().deliver(i, to);
                        }
                    }
                    5 => {
                        let set: Vec<_> = st.sim().timers[to].iter().copied().collect();
                        if !set.is_empty() {
                            let t = set[x.below(set.len() as u64) as usize];
                            st.sim_mut().timeout(to, t);
                        }
                    }
                    6 | 7 if h == height => {
                        let seat = z[x.below(2) as usize];
                        let kind = if x.below(2) == 0 {
                            Kind::Prevote
                        } else {
                            Kind::Precommit
                        };
                        let known = match x.below(4) {
                            0 => None,
                            _ if !blocks.is_empty() => {
                                Some(blocks[x.below(blocks.len() as u64) as usize].clone())
                            }
                            _ => None,
                        };
                        let value = match &known {
                            Some(b) => Some(b.id()),
                            None if x.below(4) == 0 => None,
                            None => Some(x.bytes()),
                        };
                        let r = round + x.below(2) as u32;
                        match known {
                            Some(b)
                                if rounds.is_some()
                                    && kind == Kind::Precommit
                                    && x.below(2) == 0 =>
                            {
                                st.precommit_with_layer(seat, r, &b);
                            }
                            _ => {
                                st.vote(seat, kind, height, r, value, vec![]);
                            }
                        }
                    }
                    8 if h == height => {
                        let r = round + x.below(2) as u32;
                        let roster = st.sim().cfg.roster(height).unwrap().clone();
                        let seat = roster.powers().proposer(height, r) as Seat;
                        if z.contains(&seat) {
                            let (block, vr) = match (blocks.is_empty(), x.below(2)) {
                                (false, 0) if r > 0 => (
                                    blocks[x.below(blocks.len() as u64) as usize].clone(),
                                    Some(r - 1),
                                ),
                                _ => (st.block(seat, height, r, x.below(2) as u32), None),
                            };
                            st.propose(seat, r, block, vr);
                        }
                    }
                    _ => {}
                }
            }
            // Synchrony: everything is delivered and timers run.
            st.settle(height, u64::from(seed));
            assert!(st.sim().agreement(), "seed {seed}");
            let decided = st.decided(height);
            let won = outcome(&decided).unwrap();
            // The RATIFYs of the height go on record with the next block, or
            // the one after for a node that decided late.
            st.settle(height + 2, u64::from(seed) + 100);
            for o in [0, 1, ANY] {
                let slot = st.slot(height, o);
                if o == won || o == ANY {
                    let released = st.released(slot);
                    let opened = match rounds {
                        None => combine(&st.pool, slot, &released),
                        Some(_) => st.public_opens(slot),
                    };
                    assert!(opened.is_ok(), "seed {seed}");
                    let s = st.pool.setup.slots[slot];
                    for node in st.honest() {
                        assert_eq!(node.app.key(&s), opened.as_ref().ok(), "seed {seed}");
                    }
                    if released.is_empty() {
                        paths.0 += 1;
                    } else {
                        paths.1 += 1;
                    }
                } else {
                    assert_eq!(
                        st.adversary_opens(slot),
                        Err(CombineError::TooFew { valid: 2, need: 5 }),
                        "seed {seed}"
                    );
                }
            }
        }
        st.assert_evidence_names_only(&z);
    }
    // Without round keys every decided slot needs releases. With them some
    // decisions carry their own key and some fall back.
    println!(
        "opened from votes alone: {}, with releases: {}, runs: {}",
        paths.0, paths.1, paths.2
    );
    assert!(
        paths.1 > 0 && (paths.0 > 0) == rounds.is_some(),
        "{paths:?}"
    );
}

// ---- round keys: the layer on a locked precommit ----

pub(crate) fn round_setup(rounds: u32) -> RoundSetup {
    RoundSetup::new(CHAIN, 1, 7, 1, 2, rounds).unwrap()
}

const G0: [Seat; 2] = [1, 3];
const Z: [Seat; 2] = [4, 6];
const HONEST: [Seat; 5] = [0, 1, 2, 3, 5];
const SIX_ROUNDS: &str = include_str!("../../pqtr-bft/fixtures/six_rounds_n7.txt");

/// Height 1 through the six rounds in which every honest validator
/// precommits u and w is decided: `pqtr-bft`'s fixture, played round by
/// round with the pool's application. Seat 1 proposes outcome 0 (u), seat 2
/// outcome 1 (w). After each round no honest validator's state opens a
/// layer it has sent. Z completes the decision of w in round 5 with the
/// layers an honest holder of its books would attach, when there are round
/// keys. Returns (u, w).
fn six_rounds(st: &mut Stage) -> (Arc<Block>, Arc<Block>) {
    let body = SIX_ROUNDS.split_once("\nstart\n").unwrap().1;
    let (rounds, end) = body.split_once("precommit 4 5 w\n").unwrap();
    st.play("start");
    for round in rounds.split("\n# Round") {
        st.play(round.split_once('\n').map_or("", |x| x.1));
        st.own_layers_stay_closed();
    }
    let (u, w) = (st.p.names["u"].clone(), st.p.names["w"].clone());
    assert_eq!((outcome(&u), outcome(&w)), (Some(0), Some(1)));
    // Every honest validator has precommitted u, G0 and G1 have precommitted
    // w, and nobody has decided. A validator taken over now does not open a
    // layer it sent: what it held of the layer's round went when it made the
    // layer. With a seed per round G0 and G1 sent a second layer in round 5;
    // with a seed per height their one seed was spent on the first.
    assert!(st.honest().all(|n| n.chain().height() == 0));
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
            st.vote(s, Kind::Precommit, 1, 5, Some(w.id()), vec![]);
        });
    }
    // `end` has the other corrupt precommit, the flood and the
    // expectations.
    let end = end.replace("precommit 6 5 w\n", "");
    st.play(&end);
    (u, w)
}

fn six_stage(tag: &str, rounds: Option<RoundSetup>) -> Stage {
    stage_with(tag, &Z, rounds, |s| u32::from(s == 2))
}

/// Every honest validator's precommit for u carried its share of slot
/// (1, 0) under its key of that round. No round saw more than f honest
/// precommits for u, so no round's seeds reach 2f+1, and the adversary
/// ends with its own f shares. The decided slot opens from the commit, with
/// no share in any RATIFY.
#[test]
fn six_rounds_of_relocking_leave_the_losing_slot_sealed() {
    let mut st = six_stage("six-rounds", Some(round_setup(6)));
    let (u, w) = six_rounds(&mut st);
    assert!(
        st.honest_precommits(&HONEST, u.id()).iter().all(|x| x.2),
        "every honest precommit for u carried a layer"
    );
    let (lost, won, any) = (st.slot(1, 0), st.slot(1, 1), st.slot(1, ANY));
    assert_eq!(
        st.adversary_opens(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
    // A validator corrupted after the decision has nothing left to give:
    // neither its share of the losing slot nor any seed of the height.
    let losing = st.pool.setup.slots[lost];
    for node in st.honest() {
        assert!(!node.app.holds_share(&losing));
        let book = node.app.round_book.as_ref().unwrap();
        for round in 0..6 {
            let index = st.keys().setup.index(1, round).unwrap();
            assert!(book.seeds.open(index).is_none());
            for m in 0..7 {
                assert_eq!(book.granted(m, index), Some([0; LIMBS]));
            }
        }
    }
    let own_layers = st.own_layers_stay_closed();
    assert!(own_layers.len() >= 9, "every honest validator sent a layer");

    // The decided slot: no share in a RATIFY, and the commit alone opens it.
    assert!(st.released(won).is_empty() && st.released(any).is_empty());
    let d = st.honest().next().unwrap().chain().at(1).unwrap().clone();
    assert_eq!((d.block.id(), d.commit.round), (w.id(), 5));
    let opened = open_cert(CHAIN, st.keys(), &[st.pool.clone()], &d.block, &d.commit);
    let pk = st.pool.public_key(won);
    let ct = encrypt_with(&pk, b"bid", b"", &[1; 32]);
    assert_eq!(
        decrypt(&pk, &opened.keys[&(0, won)], &ct, b"").unwrap(),
        b"bid"
    );
    assert!(opened.keys.contains_key(&(0, any)));
    for node in st.honest() {
        assert_eq!(
            node.app.fast_keys[&st.pool.setup.slots[won]],
            opened.keys[&(0, won)]
        );
    }
    // Re-locking is not misbehaviour: nothing names an honest seat.
    st.assert_evidence_names_only(&Z);
}

/// The counterexample the round binding answers. With one seed per height,
/// released with the precommit of any round, the same six rounds hand the
/// adversary every honest seed and with them every honest share of the
/// losing slot, while the other outcome is decided.
#[test]
fn six_rounds_open_the_losing_slot_when_the_seed_ignores_the_round() {
    let mut st = six_stage("six-rounds-free", Some(round_setup(6).round_free()));
    six_rounds(&mut st);
    let lost = st.slot(1, 0);
    let key = st
        .adversary_opens(lost)
        .expect("a round-free seed opens the losing slot");
    let pk = st.pool.public_key(lost);
    let ct = encrypt_with(&pk, b"sealed to the outcome that lost", b"", &[2; 32]);
    assert_eq!(
        decrypt(&pk, &key, &ct, b"").unwrap(),
        b"sealed to the outcome that lost"
    );
    // Without the corrupt seats' own shares and seeds it opens just as well.
    assert!(st.public_opens(lost).is_ok());
}

/// The layer's collusion threshold is f: f corrupt seats and one seat that
/// leaks its seeds read a losing slot when f honest validators precommitted
/// the losing block in one round. Release after the decision does not have
/// this limit. Seat 2 follows the protocol; the adversary has what seat 2
/// held when the height began.
#[test]
fn one_curious_seat_opens_a_losing_slot() {
    const CURIOUS: Seat = 2;
    let mut st = six_stage("six-rounds-curious", Some(round_setup(6)));
    let lost = st.slot(1, 0);
    let keys = st.keys().clone();
    let index = keys.setup.index(1, 0).unwrap();
    let (leaked_seed, leaked_share) = {
        let node = st.node(CURIOUS);
        let book = node.app.round_book.as_ref().unwrap();
        (
            book.seeds.open(index).unwrap(),
            node.app.books[0].vote_share(lost).unwrap(),
        )
    };
    let (u, _) = six_rounds(&mut st);
    assert_eq!(
        st.honest_precommits(&[CURIOUS], u.id()),
        vec![(CURIOUS, 2, true)]
    );
    assert!(st.released(lost).is_empty());

    let logged: Vec<(Seat, Layer, Binding)> = st
        .sim()
        .log
        .iter()
        .filter_map(|(_, m)| match m {
            Msg::Vote(v) if v.height == 1 => Some((
                v.seat as Seat,
                Layer::decode(&v.ext.data, 7)?,
                Stage::binding(v)?,
            )),
            _ => None,
        })
        .collect();
    let for_u: Vec<&(Seat, Layer, Binding)> = logged
        .iter()
        .filter(|(seat, _, bind)| HONEST.contains(seat) && bind.round == 0 && bind.block == u.id())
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
        st.adversary_opens(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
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
    for (seat, book) in &st.loot {
        have.insert(*seat, book.vote_share(lost).unwrap().share.clone());
    }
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

/// Without round keys: no layers, release after decision, and the losing
/// slot stays sealed because no share left.
#[test]
fn six_rounds_without_round_keys_release_after_the_decision() {
    let mut st = six_stage("six-rounds-slow", None);
    six_rounds(&mut st);
    let (lost, won) = (st.slot(1, 0), st.slot(1, 1));
    assert!(st.released(lost).is_empty());
    assert!(combine(&st.pool, won, &st.released(won)).is_ok());
    assert_eq!(
        st.adversary_opens(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
}

/// With 2f+1 honest validators and f silent ones, the slot opens from the
/// precommits that decide the block, and no RATIFY carries a share.
#[test]
fn the_fast_path_opens_with_the_deciding_precommits_and_no_other_message() {
    let z = [3, 4];
    let mut st = stage_with("fast", &z, Some(round_setup(4)), |_| 0);
    st.play("start");
    st.flood();
    assert!(
        st.sim()
            .log
            .iter()
            .all(|(_, m)| !matches!(m, Msg::Ratify(r) if !r.ext.data.is_empty())),
        "a share left in a RATIFY"
    );
    let d = st.honest().next().unwrap().chain().at(1).unwrap().clone();
    assert_eq!((outcome(&d.block), d.commit.round), (Some(0), 0));
    let (won, any, lost) = (st.slot(1, 0), st.slot(1, ANY), st.slot(1, 1));
    let opened = open_cert(CHAIN, st.keys(), &[st.pool.clone()], &d.block, &d.commit);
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
    for node in st.honest() {
        assert!(node.app.fast_keys.contains_key(&st.pool.setup.slots[won]));
        for slot in st.pool.setup.slots_of_round(1) {
            assert!(!node.app.holds_share(slot.1));
        }
    }
    assert_eq!(
        st.adversary_opens(lost),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
    // One vote fewer and the same commit opens nothing.
    let mut short = d.commit.clone();
    short.votes.pop();
    let opened = open_cert(CHAIN, st.keys(), &[st.pool.clone()], &d.block, &short);
    assert!(opened.keys.is_empty());
    // The layer is under the vote's signature.
    let roster = st.sim().cfg.roster(1).unwrap().clone();
    let mut stripped = d.commit.votes[0].clone();
    assert!(stripped.verify(&roster));
    stripped.ext.data.clear();
    assert!(!stripped.verify(&roster));
    let mut swapped = d.commit.votes[0].clone();
    swapped.ext.data = d.commit.votes[1].ext.data.clone();
    assert!(!swapped.verify(&roster));
    st.assert_evidence_names_only(&z);
}

/// The slow path. Four honest validators precommit the block with layers;
/// the fifth misses the polka. A corrupt seat completes the commit with its
/// true seed over a share that is not its committed one. Every layer opens,
/// but only four shares are valid: every honest node falls back to its
/// RATIFY, and the slot opens from those.
#[test]
fn the_slow_path_releases_after_the_decision_when_too_few_layers_are_valid() {
    let z = [3, 4];
    let mut st = stage_with("slow", &z, Some(round_setup(4)), |_| 0);
    st.play(
        "start
name b 0
give proposal 0 to 0 1 2 5 6
give prevote 0 from 0 1 2 5 6 to 0 1 2 5
give prevote 0 from 0 1 2 6 to 6
prevote 3 0 nil
give prevote 0 from 3 to 6
timeout prevote 6",
    );
    let b = st.p.names["b"].clone();
    let won = st.slot(1, outcome(&b).unwrap());
    // Seat 4 seals its share of the slot with one coefficient changed.
    let mut bad = st.loot[&4].vote_share(won).unwrap();
    bad.share[5] = (bad.share[5] + 1) % Q;
    st.precommit_sealing(4, 0, &b, &encode_vote_shares(&[bad]).unwrap());
    st.flood();

    let d = st.node(0).chain().at(1).unwrap().clone();
    assert_eq!((d.block.id(), d.commit.round), (b.id(), 0));
    let opened = open_cert(CHAIN, st.keys(), &[st.pool.clone()], &d.block, &d.commit);
    assert_eq!(opened.valid[&(0, won)], 4);
    assert!(opened.keys.is_empty());
    let layers: Vec<(Seat, Layer)> = d
        .commit
        .votes
        .iter()
        .filter_map(|v| Some((v.seat as Seat, Layer::decode(&v.ext.data, 7)?)))
        .collect();
    assert_eq!(
        st.keys()
            .seeds(1, 0, layers.iter().map(|(s, l)| (*s, l)))
            .len(),
        5
    );
    for node in st.honest() {
        assert!(node.app.fast_keys.keys().all(|s| s.round != 1));
    }
    // The bad share is evidence against seat 4: its own key opens its layer.
    let cfg = st.sim().cfg.clone();
    let pools = [st.pool.clone()];
    for node in st.honest() {
        let named: Vec<Seat> = node
            .app
            .evidence
            .iter()
            .filter(|e| matches!(e, Evidence::BadLayer { .. }))
            .filter_map(|e| e.verify(CHAIN, &cfg, &pools))
            .collect();
        assert_eq!(named, vec![4]);
    }
    // Not against an honest seat: seat 0's layer opened with its own key, and
    // seat 4's evidence with its vote's signature broken, convict nobody.
    let piece = st.node(0).app.evidence.iter().find_map(|e| match e {
        Evidence::BadLayer {
            vote,
            block,
            key,
            share,
        } => Some((vote.clone(), block.clone(), *key, *share)),
        _ => None,
    });
    let (vote4, block, _, share) = piece.unwrap();
    let seeds = st.keys().seeds(1, 0, layers.iter().map(|(s, l)| (*s, l)));
    let vote0 = d.commit.votes.iter().find(|v| v.seat == 0).unwrap().clone();
    let layer0 = Layer::decode(&vote0.ext.data, 7).unwrap();
    let bind0 = Stage::binding(&vote0).unwrap();
    let key0 = st
        .keys()
        .open(&bind0, &layer0, &seeds, &mut LagrangeCache::new())
        .unwrap()
        .key;
    let honest = Evidence::BadLayer {
        vote: vote0,
        block: block.clone(),
        key: key0,
        share: 0,
    };
    assert_eq!(honest.verify(CHAIN, &cfg, &pools), None);
    let mut forged = vote4.clone();
    let mut sig = forged.sig.to_vec();
    sig[0] ^= 1;
    forged.sig = sig.into();
    let key4 = st.node(0).app.evidence.iter().find_map(|e| match e {
        Evidence::BadLayer { key, .. } => Some(*key),
        _ => None,
    });
    let broken = Evidence::BadLayer {
        vote: forged,
        block,
        key: key4.unwrap(),
        share,
    };
    assert_eq!(broken.verify(CHAIN, &cfg, &pools), None);
    let released = st.released(won);
    assert_eq!(released.len(), 5);
    let key = combine(&st.pool, won, &released).unwrap();
    let pk = st.pool.public_key(won);
    let ct = encrypt_with(&pk, b"bid", b"", &[1; 32]);
    assert_eq!(decrypt(&pk, &key, &ct, b"").unwrap(), b"bid");
    assert_eq!(
        st.adversary_opens(st.slot(1, 1)),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
    st.assert_evidence_names_only(&z);
}

/// A round past the enumerated ones has no round key: its precommits carry
/// no layer and the decision is followed by releases.
#[test]
fn a_round_without_a_round_key_takes_the_slow_path() {
    let z = [3, 4];
    let mut st = stage_with("unenumerated", &z, Some(round_setup(1)), |_| 0);
    st.play(
        "start
timeout propose 0 2 5 6
give prevote 0 from * to *
timeout prevote 0 1 2 5 6
give precommit 0 from * to *
timeout precommit 0 1 2 5 6
expect round 0 1",
    );
    st.flood();
    let d = st.node(0).chain().at(1).unwrap().clone();
    assert_eq!(d.commit.round, 1);
    assert!(d.commit.votes.iter().all(|v| v.ext.data.is_empty()));
    let won = st.slot(1, outcome(&d.block).unwrap());
    assert!(combine(&st.pool, won, &st.released(won)).is_ok());
    // Height 2 decides in its round 0, which has a key: no share for it in a
    // RATIFY.
    st.settle(2, 3);
    let d2 = st.node(0).chain().at(2).unwrap().clone();
    assert_eq!(d2.commit.round, 0);
    let won2 = st.slot(2, outcome(&d2.block).unwrap());
    assert!(st.released(won2).is_empty());
    assert!(st.public_opens(won2).is_ok());
}

/// Two kinds of evidence. A validator that signs precommits for two values
/// in one round, each with a layer, has signed a double vote. A validator
/// whose one precommit seals a share of a slot its block does not realise is
/// convicted by the vote and the sealing key. Neither rule names an honest
/// validator.
#[test]
fn layers_for_two_values_in_one_round_are_evidence() {
    let z = [3, 4];
    let mut st = stage_with("two-values", &z, Some(round_setup(4)), |_| 0);
    st.play("start\nname b 0");
    let b = st.p.names["b"].clone();
    assert_eq!(outcome(&b), Some(0));
    let other = st.block(1, 1, 0, 1);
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
    st.flood();

    let pools = [st.pool.clone()];
    let cfg = st.sim().cfg.clone();
    let roster = cfg.roster(1).unwrap().clone();
    for node in st.honest() {
        assert_eq!(node.chain().at(1).unwrap().block.id(), b.id());
        let wrong: BTreeSet<Seat> = node
            .app
            .evidence
            .iter()
            .map(|ev| ev.verify(CHAIN, &cfg, &pools).unwrap())
            .collect();
        assert_eq!(wrong, BTreeSet::from([4]), "WrongLayer");
        let doubles: BTreeSet<u32> = node
            .evidence
            .iter()
            .flat_map(|e| e.convicts(&cfg.instance, &roster))
            .collect();
        assert_eq!(doubles, BTreeSet::from([3]), "DoubleVote");
    }
    let (Msg::Vote(a), Msg::Vote(c)) = (&st.sim().log[first].1, &st.sim().log[second].1) else {
        unreachable!()
    };
    let (la, lc) = (
        Layer::decode(&a.ext.data, 7).unwrap(),
        Layer::decode(&c.ext.data, 7).unwrap(),
    );
    assert_eq!(la.opening, lc.opening);

    // What is not evidence: an honest vote with its true sealing key, the
    // guilty vote with another key, or against another block.
    let d = st.node(0).chain().at(1).unwrap().clone();
    let layers: Vec<(Seat, Layer)> = d
        .commit
        .votes
        .iter()
        .filter_map(|v| Some((v.seat as Seat, Layer::decode(&v.ext.data, 7)?)))
        .collect();
    let seeds = st.keys().seeds(1, 0, layers.iter().map(|(s, l)| (*s, l)));
    let key_of = |v: &Vote| {
        let layer = Layer::decode(&v.ext.data, 7).unwrap();
        st.keys()
            .open(
                &Stage::binding(v).unwrap(),
                &layer,
                &seeds,
                &mut LagrangeCache::new(),
            )
            .unwrap()
            .key
    };
    let honest_vote = d.commit.votes.iter().find(|v| v.seat == 0).unwrap().clone();
    let guilty = d.commit.votes.iter().find(|v| v.seat == 4).unwrap().clone();
    let wrong = |vote: &Vote, block: &Arc<Block>, key: [u8; 32]| Evidence::WrongLayer {
        vote: vote.clone(),
        block: block.clone(),
        key,
    };
    let verify = |e: Evidence| e.verify(CHAIN, &cfg, &pools);
    assert_eq!(verify(wrong(&guilty, &d.block, key_of(&guilty))), Some(4));
    assert_eq!(
        verify(wrong(&honest_vote, &d.block, key_of(&honest_vote))),
        None
    );
    assert_eq!(verify(wrong(&guilty, &d.block, key_of(&honest_vote))), None);
    assert_eq!(verify(wrong(&guilty, &other, key_of(&guilty))), None);
    let mut unsigned = guilty.clone();
    let mut sig = unsigned.sig.to_vec();
    sig[0] ^= 1;
    unsigned.sig = sig.into();
    assert_eq!(verify(wrong(&unsigned, &d.block, key_of(&guilty))), None);
    // The guilty seat's share of the other slot is its own to give away and
    // opens nothing.
    assert_eq!(
        st.adversary_opens(st.slot(1, 1)),
        Err(CombineError::TooFew { valid: 2, need: 5 })
    );
}

/// The random schedules with round keys on rounds 0 and 1 of each height
/// and corrupt precommits that carry real layers half of the time. The
/// decided slot opens from what is public and for every honest node; the
/// losing one does not open for an adversary that also uses its own seeds.
#[test]
fn random_byzantine_schedules_with_round_keys_never_open_a_losing_slot() {
    random_schedules(Some(2));
}

/// Generation and release on one chain: a pool generated on the chain's
/// heights (each phase one height, its posts under the seats' RATIFYs) is
/// handed to the same nodes, and its first slot opens from their RATIFYs
/// once its height is decided. The pool is the one an off-chain run of the
/// same validators gives: generation's outputs do not depend on what
/// carries the statements.
#[test]
fn generation_and_release_share_one_chain() {
    let tag = "one-chain";
    let probe = World::new(tag, 7, None, slots(1..2, &[0]));
    let mut chain = OnChain::new(CHAIN, probe.setup.roster.clone(), probe.keys.clone());
    // Generation takes eight heights from the next one; the pool's slots
    // come after them.
    let from = chain.height() + 9;
    let world = World::new(tag, 7, None, slots(from..from + 2, &[0, ANY]));
    let mut out = run_dkg_on(
        &mut chain,
        &world.setup,
        world.honest_except(tag, &[]),
        &mut Silent,
        beacons(tag),
    )
    .unwrap();
    let alone = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except(tag, &[]),
        &mut Silent,
        beacons(tag),
    )
    .unwrap();
    assert_eq!(out.pool.t, alone.pool.t);
    assert_eq!(
        out.board.digest(crate::dkg::Phase::Reveal),
        alone.board.digest(crate::dkg::Phase::Reveal)
    );
    assert_eq!(
        out.traffic.statements,
        7 * 4,
        "four phases post, seven seats each"
    );
    assert!(chain.height() < from, "the slots are still ahead");
    // Hand each node its book; from now on RATIFYs carry shares.
    for book in std::mem::take(&mut out.books) {
        let node = chain.sim.nodes[book.seat as usize].as_mut().unwrap();
        let c = node.chain().clone();
        node.app.add_pool(&c, out.pool.clone(), book).unwrap();
        node.app.sessions = false;
    }
    // Close the open round, which is generation's last, and run on.
    let open: BTreeMap<Seat, Option<Hash>> = (0..7).map(|s| (s, None)).collect();
    chain.close(&open);
    let done = |s: &Sim<Releaser>| s.honest().all(|(_, n)| n.height() > from + 1);
    chain.sim.run(&mut Rng(1), 3, 1 << 22, done).unwrap();
    let slot = out.pool.setup.slots[0];
    let key = &chain.sim.nodes[0].as_ref().unwrap().app.keys[&slot];
    let pk = out.pool.public_key(0);
    let ct = encrypt_with(&pk, b"after generation", b"", &[4; 32]);
    assert_eq!(decrypt(&pk, key, &ct, b"").unwrap(), b"after generation");
}

/// What a caller can hand the public functions of the pool, the release and
/// a precommit's layer without a panic.
#[test]
fn public_functions_refuse_what_they_cannot_take() {
    let st = stage("typed", &[]);
    let share = vec![0u32; KN];
    let seat_7 = BTreeMap::from([(7 as Seat, share.as_slice())]);
    assert_eq!(
        interpolate(&st.pool, 0, &seat_7),
        Err(CombineError::Seat(7))
    );
    assert_eq!(
        interpolate(&st.pool, 99, &BTreeMap::new()),
        Err(CombineError::Slot)
    );
    let unfinished = PoolPublic::new(st.world.setup.clone(), crate::dkg::Public::default());
    assert!(matches!(unfinished, Err(crate::pool::Unfinished)));
    // A layer longer than an honest one on seven seats is not read.
    let layer = |corrections: usize| Layer {
        opening: SeedOpening {
            seed: [0; 32],
            path: pqtr_core::merkle::Path {
                index: 0,
                siblings: vec![],
            },
        },
        corrections: vec![[0; LIMBS]; corrections],
        tags: vec![],
        inner: vec![],
    };
    assert!(Layer::decode(&layer(7).encode(), 7).is_some());
    assert!(Layer::decode(&layer(8).encode(), 7).is_none());
    // Data that is no list of shares is no release.
    assert_eq!(decode_vote_shares(&[1, 2, 3]), None);
    assert_eq!(outcome_item(7), 7u32.to_le_bytes().to_vec());
}

/// Across pools on one chain, a validator's `Releaser` remembers every dealer
/// named in an earlier pool or generation and refuses any later pool whose
/// dealer set includes an excluded seat.
#[test]
fn releaser_excludes_faulted_dealers_across_pools() {
    let tag = "multi-pool-faults";
    let (vks, keys) = roster(tag.as_bytes(), 7);
    let mut chain = OnChain::new(CHAIN, vks.clone(), keys.clone());
    let corrupt = [6 as Seat];

    // Pool 0: seat 6 commits an oversized contribution, is named in pass 1,
    // and the pool completes in pass 2 without seat 6 in the key.
    let from0 = chain.height() + 14;
    let setup0 = Arc::new(
        Setup::new(
            CHAIN,
            1,
            0,
            vks.clone(),
            (0..7).collect(),
            slots(from0..from0 + 1, &[0]),
        )
        .unwrap(),
    );
    let world0 = World {
        setup: setup0.clone(),
        keys: keys.clone(),
    };
    let mut adv0 = Puppets::new(&world0, tag, &corrupt);
    adv0.before = Box::new(|phase, view, vals| {
        if phase == crate::dkg::Phase::Commit {
            let mut x = Xof::new(&[b"oversized-pool0"]);
            let long = |_: usize| Some(vec![8u32; 2 * KN]);
            let d = crate::validator::Dealing::generate_with(
                view.setup,
                6,
                &mut x,
                &long,
                &|_, _| None,
                &|_, _| {},
            );
            puppet(vals, 6).dealing = Some(d);
        }
    });
    let mut out0 = run_dkg_on(
        &mut chain,
        &setup0,
        world0.honest_except(tag, &corrupt),
        &mut adv0,
        beacons("pool0"),
    )
    .unwrap();
    assert_eq!(out0.pool.named, vec![6]);
    for book in std::mem::take(&mut out0.books) {
        let node = chain.sim.nodes[book.seat as usize].as_mut().unwrap();
        let c = node.chain().clone();
        node.app.add_pool(&c, out0.pool.clone(), book).unwrap();
    }

    // A later pool that still includes seat 6 among its dealers must be refused
    // by every honest validator's Releaser.
    let from1 = from0 + 20;
    let bad_setup = Arc::new(
        Setup::new(
            CHAIN,
            1,
            1,
            vks.clone(),
            (0..7).collect(),
            slots(from1..from1 + 1, &[0]),
        )
        .unwrap(),
    );
    let bad_world = World {
        setup: bad_setup.clone(),
        keys: keys.clone(),
    };
    let mut bad_out = run_dkg(
        &bad_setup,
        &keys,
        bad_world.honest_except(tag, &[]),
        &mut Silent,
        beacons("pool1-bad"),
    )
    .unwrap();
    for book in std::mem::take(&mut bad_out.books) {
        if corrupt.contains(&book.seat) {
            continue;
        }
        let node = chain.sim.nodes[book.seat as usize].as_mut().unwrap();
        let c = node.chain().clone();
        assert_eq!(
            node.app
                .add_pool(&c, bad_out.pool.clone(), book)
                .err()
                .map(|r| r.why),
            Some(PoolError::ExcludedDealer),
            "seat {} accepted a pool dealt by already-named dealer 6",
            node.app.seat
        );
    }

    // Next attempt on chain (1-pass pool with `dealers(7)` = 0..6): seat 5
    // commits an oversized contribution, abandoning the pool and adding 5 to
    // every Releaser's fault record.
    let corrupt2 = [5 as Seat, 6 as Seat];
    let dealers1 = chain.sim.nodes[0].as_ref().unwrap().app.dealers(7);
    assert_eq!(dealers1, vec![0, 1, 2, 3, 4, 5]);
    let from_ab = chain.height() + 20;
    let setup_ab = Arc::new(
        Setup::with_masks(
            CHAIN,
            1,
            2,
            vks.clone(),
            dealers1,
            slots(from_ab..from_ab + 1, &[0]),
            4,
            1,
        )
        .unwrap(),
    );
    let world_ab = World {
        setup: setup_ab.clone(),
        keys: keys.clone(),
    };
    let mut adv_ab = Puppets::new(&world_ab, tag, &corrupt2);
    adv_ab.before = Box::new(|phase, view, vals| {
        if phase == crate::dkg::Phase::Commit {
            let mut x = Xof::new(&[b"oversized-pool-ab"]);
            let long = |_: usize| Some(vec![8u32; 2 * KN]);
            let d = crate::validator::Dealing::generate_with(
                view.setup,
                5,
                &mut x,
                &long,
                &|_, _| None,
                &|_, _| {},
            );
            puppet(vals, 5).dealing = Some(d);
        }
    });
    let gone = run_dkg_on(
        &mut chain,
        &setup_ab,
        world_ab.honest_except(tag, &corrupt2),
        &mut adv_ab,
        beacons("pool-ab"),
    )
    .err()
    .expect("abandoned on seat 5");
    assert_eq!(gone.stall, crate::dkg::Stall::Oversized);

    // Every honest Releaser now excludes both 5 and 6, persists the record,
    // and generates + accepts + releases pool 3 dealt by 0..5.
    for s in 0..5usize {
        assert_eq!(
            chain.sim.nodes[s].as_ref().unwrap().app.dealers(7),
            vec![0, 1, 2, 3, 4]
        );
    }
    use pqtr_core::durable::{MemStore, Name, Record, Store};
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct FaultKey;
    impl Name for FaultKey {
        fn name(&self) -> String {
            "faults".into()
        }
        fn parse(name: &str) -> Option<Self> {
            (name == "faults").then_some(FaultKey)
        }
    }
    let mut store = MemStore::<FaultKey>::new();
    chain.sim.nodes[0]
        .as_ref()
        .unwrap()
        .app
        .persist_faults(&mut Record::new(&mut store, FaultKey))
        .unwrap();
    let persisted = store.get(FaultKey).unwrap().unwrap();
    assert_eq!(
        crate::faults::FaultRecord::decode(&persisted)
            .unwrap()
            .dealers(7),
        vec![0, 1, 2, 3, 4]
    );

    let from3 = chain.height() + 14;
    let setup3 = Arc::new(
        Setup::new(
            CHAIN,
            1,
            3,
            vks,
            vec![0, 1, 2, 3, 4],
            slots(from3..from3 + 1, &[0]),
        )
        .unwrap(),
    );
    let world3 = World {
        setup: setup3.clone(),
        keys,
    };
    let mut adv3 = Puppets::new(&world3, tag, &corrupt2);
    let mut out3 = run_dkg_on(
        &mut chain,
        &setup3,
        world3.honest_except(tag, &corrupt2),
        &mut adv3,
        beacons("pool3"),
    )
    .unwrap();
    for book in std::mem::take(&mut out3.books) {
        let node = chain.sim.nodes[book.seat as usize].as_mut().unwrap();
        let c = node.chain().clone();
        node.app.add_pool(&c, out3.pool.clone(), book).unwrap();
        node.app.sessions = false;
    }
    let open: BTreeMap<Seat, Option<Hash>> = (0..7).map(|s| (s, None)).collect();
    chain.close(&open);
    let done = |s: &Sim<Releaser>| s.honest().all(|(_, n)| n.height() > from3 + 1);
    chain.sim.run(&mut Rng(1), 3, 1 << 22, done).unwrap();
    let slot3 = out3.pool.setup.slots[0];
    let key3 = &chain.sim.nodes[0].as_ref().unwrap().app.keys[&slot3];
    let pk3 = out3.pool.public_key(0);
    let ct3 = encrypt_with(&pk3, b"clean rotation", b"", &[9; 32]);
    assert_eq!(decrypt(&pk3, key3, &ct3, b"").unwrap(), b"clean rotation");
}
