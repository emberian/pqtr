//! One seat: key generation in synchronous rounds, then the chain, over `pqtr_net::mesh`.

use crate::{Protocol, drop_roots, protocol, read_committee, read_secrets};
use pqtr_c1::chain::{ChainParams, Genesis};
use pqtr_c1::codec::{self, Ctx, DecodeError, Reader, Wire, Writer};
use pqtr_c1::consensus::{Timeout, TimeoutKind};
use pqtr_c1::dealing::{self, Answer, Complaint, DealHeader, DealingSpec, Envelope};
use pqtr_c1::ibe;
use pqtr_c1::msg::{Roster, SeatSecrets, Signed};
use pqtr_c1::params::{C1Params, Setup};
use pqtr_c1::release::VkMsg;
use pqtr_c1::ring::RingCtx;
use pqtr_c1::shamir::ShamirCtx;
use pqtr_c1::store::{FileStore, Key, Store};
use pqtr_c1::validator::{NetMsg, Out, Trace, Validator};
use pqtr_core::{keccak, sig};
use pqtr_net::committee::{Committee, hex};
use pqtr_net::mesh::{Config, Event, Flow, Mesh, unix_ms};
use pqtr_net::report::cpu_ms;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Frame categories: one per kind of message, so that the mesh's counters give the traffic of
/// each.
const CATEGORY_NAMES: [&str; 16] = [
    "proposal",
    "vote",
    "decision",
    "omega",
    "w-cert",
    "echo",
    "zeta",
    "posted-key",
    "tx-header",
    "tx-done",
    "tx-complaint-answer",
    "envelope",
    "resend",
    "sync",
    "sync-reply",
    "dkg",
];
const DKG: u8 = 15;

fn category(m: &NetMsg) -> u8 {
    use pqtr_c1::chain::Tx;
    match m {
        NetMsg::Proposal(_) => 0,
        NetMsg::Vote(_) => 1,
        NetMsg::Decision(_) => 2,
        NetMsg::Pre(_) => 3,
        NetMsg::WCert(_) => 4,
        NetMsg::Echo(_) => 5,
        NetMsg::Rel(_) => 6,
        NetMsg::Key(_) => 7,
        NetMsg::Tx(Tx::Header(_)) => 8,
        NetMsg::Tx(Tx::Done(_)) => 9,
        NetMsg::Tx(_) => 10,
        NetMsg::Envelope(_) => 11,
        NetMsg::Resend { .. } => 12,
        NetMsg::Sync { .. } => 13,
        NetMsg::SyncReply(_) => 14,
    }
}

/// The messages of the key generation, which runs before the chain (spec §4) in synchronous
/// rounds: a message that misses its round is not counted, as in `Sim::run_dealing`.
enum DkgMsg {
    Header(Arc<Signed<DealHeader>>),
    Envelope(Arc<Envelope>),
    Complaint(Arc<Signed<Complaint>>),
    Answer(Arc<Signed<Answer>>),
    Vk(Arc<Signed<VkMsg>>),
}

impl Wire for DkgMsg {
    fn put(&self, w: &mut Writer) {
        match self {
            DkgMsg::Header(m) => {
                w.u8(0);
                m.put(w);
            }
            DkgMsg::Envelope(m) => {
                w.u8(1);
                m.put(w);
            }
            DkgMsg::Complaint(m) => {
                w.u8(2);
                m.put(w);
            }
            DkgMsg::Answer(m) => {
                w.u8(3);
                m.put(w);
            }
            DkgMsg::Vk(m) => {
                w.u8(4);
                m.put(w);
            }
        }
    }
    fn get(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            0 => DkgMsg::Header(r.get()?),
            1 => DkgMsg::Envelope(r.get()?),
            2 => DkgMsg::Complaint(r.get()?),
            3 => DkgMsg::Answer(r.get()?),
            4 => DkgMsg::Vk(r.get()?),
            _ => return Err(DecodeError::Tag),
        })
    }
}

/// What a seat records of one height, in milliseconds from the common start.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HeightRow {
    pub height: u64,
    pub decided_ms: Option<f64>,
    /// First moment this seat's chain state had assigned a pool to the height.
    pub assigned_ms: Option<f64>,
    /// First moment this seat held a valid key for the height (combined, or sent to it).
    pub key_ms: Option<f64>,
    /// First moment the chain's key (`Done`) was in a block this seat applied.
    pub done_ms: Option<f64>,
    /// The pools the chain assigned to the height, and the block of the first assignment.
    pub pools: Vec<u64>,
    pub assigned_at: Option<u64>,
    /// Digest of the chain's key, to compare across seats.
    pub key_digest: Option<String>,
    /// A ciphertext made with the master key for the height's identity opens with that key.
    pub decrypts: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub seat: usize,
    pub n: usize,
    pub profile: String,
    /// The process found records in its store: it was started again.
    pub restarted: bool,
    pub silent: bool,
    pub halted: Option<String>,
    pub mpk_digest: Option<String>,
    /// Key generation: start and end, in milliseconds from the common start.
    pub dkg_ms: Option<(f64, f64)>,
    pub resumed_ms: Option<f64>,
    /// Every height consensus ran; 1 to `measured` are the ones the run must release.
    pub heights: Vec<HeightRow>,
    pub measured: u64,
    /// Prep sessions the chain opened, and those that left a pool.
    pub sessions: u64,
    pub pools: u64,
    pub finished: bool,
    pub end_ms: f64,
    pub cpu_ms: f64,
    pub sent: BTreeMap<String, Flow>,
    pub received: BTreeMap<String, Flow>,
    pub wire_sent: u64,
    pub wire_received: u64,
    pub evidence: usize,
    /// Bytes written to the store, and the number of records it holds at the end.
    pub records: usize,
    pub store_bytes: u64,
}

fn params_named(name: &str) -> io::Result<C1Params> {
    [
        C1Params::P_R4096_N4,
        C1Params::P_R4096_N7,
        C1Params::P_R4096,
        C1Params::P_R4096_N2000,
    ]
    .into_iter()
    .find(|p| p.name == name)
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unknown profile"))
}

fn bad(e: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
}

fn say(event: &str, value: serde_json::Value) {
    println!(
        "{}",
        serde_json::json!({ "at": unix_ms(), "event": event, "value": value })
    );
}

struct Seat {
    v: Validator,
    mesh: Mesh,
    ctx: Ctx,
    proto: Protocol,
    timeouts: pqtr_net::committee::Timeouts,
    timers: BinaryHeap<Reverse<(Instant, u64, TimeoutKey)>>,
    seq: u64,
    start_unix_ms: u64,
    start: Instant,
    rows: BTreeMap<u64, HeightRow>,
    ring: Arc<RingCtx>,
    /// When a restarted seat left its quarantine.
    resumed_ms: Option<f64>,
}

/// `Timeout` with an order, for the heap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TimeoutKey(u8, u64, u32);

impl TimeoutKey {
    fn of(t: &Timeout) -> Self {
        let k = match t.kind {
            TimeoutKind::Propose => 0,
            TimeoutKind::Prevote => 1,
            TimeoutKind::Precommit => 2,
        };
        Self(k, t.height, t.round)
    }
    fn timeout(&self) -> Timeout {
        let kind = match self.0 {
            0 => TimeoutKind::Propose,
            1 => TimeoutKind::Prevote,
            _ => TimeoutKind::Precommit,
        };
        Timeout {
            kind,
            height: self.1,
            round: self.2,
        }
    }
}

impl Seat {
    fn ms(&self) -> f64 {
        unix_ms() as f64 - self.start_unix_ms as f64
    }

    fn send_out(&mut self, outs: Vec<Out>) {
        for o in outs {
            match o {
                Out::Broadcast(m) => {
                    let body: Arc<[u8]> = codec::encode(&self.ctx, &m).into();
                    let _ = self.mesh.broadcast(category(&m), &body);
                }
                Out::Send { to, msg } => {
                    let body: Arc<[u8]> = codec::encode(&self.ctx, &msg).into();
                    let _ = self.mesh.send(to as u32, category(&msg), body);
                }
                Out::Timer(t) => {
                    let t_ms = match t.kind {
                        TimeoutKind::Propose => self.timeouts.propose,
                        TimeoutKind::Prevote => self.timeouts.prevote,
                        TimeoutKind::Precommit => self.timeouts.precommit,
                    } + self.timeouts.step * t.round as u64;
                    self.seq += 1;
                    let at = Instant::now() + Duration::from_millis(t_ms);
                    self.timers
                        .push(Reverse((at, self.seq, TimeoutKey::of(&t))));
                }
            }
        }
    }

    fn broadcast_dkg(&self, m: &DkgMsg) {
        let body: Arc<[u8]> = codec::encode(&self.ctx, m).into();
        let _ = self.mesh.broadcast(DKG, &body);
    }

    /// Note what changed for the measured heights.
    fn observe(&mut self) {
        let now = self.ms();
        if self.resumed_ms.is_none()
            && !self.v.in_quarantine()
            && self
                .v
                .trace
                .iter()
                .rev()
                .take(64)
                .any(|t| matches!(t, Trace::Resumed { .. }))
        {
            self.resumed_ms = Some(now);
        }
        let mpk = self.v.mpk.clone();
        let bounds = self.v.setup.key_bounds();
        for h in 1..=self.proto.heights + self.proto.extra {
            let row = self.rows.entry(h).or_insert_with(|| HeightRow {
                height: h,
                ..Default::default()
            });
            if row.decided_ms.is_none() && self.v.has_decided(h) {
                row.decided_ms = Some(now);
            }
            let Some(hr) = self.v.heights.get(&h) else {
                continue;
            };
            if row.key_ms.is_none() && hr.key.is_some() {
                row.key_ms = Some(now);
            }
            if let Some(chain) = &self.v.chain {
                let pools: Vec<u64> = chain.attempts(h).map(|(_, a)| a.pool).collect();
                if !pools.is_empty() {
                    row.assigned_at = chain.attempts(h).next().map(|(_, a)| a.at);
                    row.pools = pools;
                    row.assigned_ms.get_or_insert(now);
                }
            }
            if row.done_ms.is_none()
                && let (Some(key), Some(mpk)) = (self.v.agreed_key(h), &mpk)
            {
                row.done_ms = Some(now);
                let posted = key.to_posted_bytes(&self.ring);
                row.key_digest = Some(hex(&keccak(&[b"c1-node/key", &posted])[..8]));
                let ct = ibe::encrypt(&self.ring, mpk, &hr.id, b"c1-node", b"");
                row.decrypts = Some(
                    ibe::decrypt(&self.ring, mpk, &bounds, &hr.id, key, &ct, b"")
                        .is_ok_and(|m| m == b"c1-node"),
                );
            }
        }
    }

    fn all_done(&self) -> bool {
        (1..=self.proto.heights).all(|h| self.rows.get(&h).is_some_and(|r| r.done_ms.is_some()))
    }

    fn handle_frame(&mut self, from: u32, category: u8, body: &[u8]) {
        if category == DKG {
            return;
        }
        match codec::decode::<NetMsg>(&self.ctx, body) {
            Ok(m) => {
                let outs = self.v.handle(from as usize, &m);
                self.send_out(outs);
            }
            Err(e) => say(
                "undecodable",
                serde_json::json!({ "from": from, "error": format!("{e:?}") }),
            ),
        }
    }

    /// Run until `deadline`: frames, timers and ticks. Returns early when `stop` holds.
    fn run_until(
        &mut self,
        deadline: Instant,
        next_tick: &mut Instant,
        stop: impl Fn(&Self) -> bool,
    ) {
        let tick = Duration::from_millis(self.proto.tick_ms);
        loop {
            let now = Instant::now();
            if now >= deadline || stop(self) {
                return;
            }
            while let Some(Reverse((at, _, key))) = self.timers.peek().copied() {
                if at > now {
                    break;
                }
                self.timers.pop();
                let outs = self.v.on_timeout(key.timeout());
                self.send_out(outs);
            }
            if now >= *next_tick {
                *next_tick = now + tick;
                let outs = self.v.on_tick();
                self.send_out(outs);
                self.observe();
            }
            let wake = self
                .timers
                .peek()
                .map_or(deadline, |Reverse((at, _, _))| *at)
                .min(*next_tick)
                .min(deadline);
            if let Some(Event::Frame {
                from,
                category,
                body,
            }) = self.mesh.receive(wake)
            {
                self.handle_frame(from, category, &body);
                self.observe();
            }
        }
    }
}

/// Key generation in six synchronous rounds of `dkg_round_ms` from the common start: deal,
/// check and complain, answer, open, settle and send `vk`, finish. Consensus messages that
/// arrive meanwhile (a faster seat) are kept for the chain.
fn dkg(seat: &mut Seat, held: &mut Vec<(u32, u8, Vec<u8>)>) -> io::Result<()> {
    let setup = seat.v.setup;
    let spec = DealingSpec::dkg(&setup);
    let me = seat.v.index;
    let round = Duration::from_millis(seat.proto.dkg_round_ms);
    let t0 = seat.start;
    let mut headers: BTreeMap<usize, Arc<Signed<DealHeader>>> = BTreeMap::new();
    let mut envelopes: BTreeMap<usize, Arc<Envelope>> = BTreeMap::new();
    let mut complaints: Vec<Arc<Signed<Complaint>>> = Vec::new();
    let mut answers: Vec<Arc<Signed<Answer>>> = Vec::new();
    let mut vks: Vec<Arc<Signed<VkMsg>>> = Vec::new();
    // Receive until the end of round k, keeping each message for the round it belongs to; a
    // message of an earlier round that comes late is dropped.
    let collect = |seat: &mut Seat,
                   k: u32,
                   headers: &mut BTreeMap<usize, Arc<Signed<DealHeader>>>,
                   envelopes: &mut BTreeMap<usize, Arc<Envelope>>,
                   complaints: &mut Vec<Arc<Signed<Complaint>>>,
                   answers: &mut Vec<Arc<Signed<Answer>>>,
                   vks: &mut Vec<Arc<Signed<VkMsg>>>,
                   held: &mut Vec<(u32, u8, Vec<u8>)>| {
        let end = t0 + round * k;
        while let Some(ev) = seat.mesh.receive(end) {
            let Event::Frame {
                from,
                category,
                body,
            } = ev
            else {
                continue;
            };
            if category != DKG {
                held.push((from, category, body));
                continue;
            }
            let Ok(m) = codec::decode::<DkgMsg>(&seat.ctx, &body) else {
                continue;
            };
            match (k, m) {
                (1, DkgMsg::Header(h)) if h.signer == from as usize => {
                    headers.entry(h.signer).or_insert(h);
                }
                (1, DkgMsg::Envelope(e)) if e.recipient == me && e.dealer == from as usize => {
                    envelopes.entry(e.dealer).or_insert(e);
                }
                (2 | 4, DkgMsg::Complaint(c)) => complaints.push(c),
                (3, DkgMsg::Answer(a)) => answers.push(a),
                (5, DkgMsg::Vk(v)) => vks.push(v),
                _ => {}
            }
        }
    };
    let started = seat.ms();
    // Round 1: deal.
    let dealt = seat
        .v
        .deal_round1(&spec)
        .ok_or_else(|| bad("the seat cannot deal the key generation"))?;
    let header = Arc::new(dealt.header.clone());
    headers.insert(me, header.clone());
    seat.broadcast_dkg(&DkgMsg::Header(header));
    for (j, e) in dealt.envelopes.iter().enumerate() {
        if j == me {
            envelopes.insert(me, Arc::new(e.clone()));
        } else {
            let body: Arc<[u8]> =
                codec::encode(&seat.ctx, &DkgMsg::Envelope(Arc::new(e.clone()))).into();
            let _ = seat.mesh.send(j as u32, DKG, body);
        }
    }
    drop(dealt);
    collect(
        seat,
        1,
        &mut headers,
        &mut envelopes,
        &mut complaints,
        &mut answers,
        &mut vks,
        held,
    );
    // Round 2: check every dealing, complain.
    let incoming: Vec<dealing::Incoming> = headers
        .iter()
        .map(|(j, h)| (&**h, envelopes.get(j).map(|e| &**e)))
        .collect();
    let mine = seat
        .v
        .deal_round2_many(&spec, &incoming, pqtr_c1::par::available_threads());
    for c in mine.into_iter().flatten() {
        let c = Arc::new(c);
        complaints.push(c.clone());
        seat.broadcast_dkg(&DkgMsg::Complaint(c));
    }
    collect(
        seat,
        2,
        &mut headers,
        &mut envelopes,
        &mut complaints,
        &mut answers,
        &mut vks,
        held,
    );
    // Round 3: answer the complaints against this dealing with the committed envelopes.
    for a in seat.v.deal_round3(&spec, &complaints) {
        let a = Arc::new(a);
        answers.push(a.clone());
        seat.broadcast_dkg(&DkgMsg::Answer(a));
    }
    collect(
        seat,
        3,
        &mut headers,
        &mut envelopes,
        &mut complaints,
        &mut answers,
        &mut vks,
        held,
    );
    // Round 4: the answers to this seat's complaints.
    for a in answers.clone() {
        if a.body.envelope.recipient != me {
            continue;
        }
        let Some(h) = headers.get(&a.signer).cloned() else {
            continue;
        };
        if let Some(c) = seat.v.deal_round4(&spec, &h, &a) {
            let c = Arc::new(c);
            complaints.push(c.clone());
            seat.broadcast_dkg(&DkgMsg::Complaint(c));
        }
    }
    collect(
        seat,
        4,
        &mut headers,
        &mut envelopes,
        &mut complaints,
        &mut answers,
        &mut vks,
        held,
    );
    // Round 5: every dealer's verdict from the transcript; vk.
    for (j, h) in &headers {
        let against: Vec<_> = complaints
            .iter()
            .filter(|c| c.body.dealer == *j)
            .cloned()
            .collect();
        let by: Vec<_> = answers.iter().filter(|a| a.signer == *j).cloned().collect();
        seat.v.deal_settle(&spec, h, &against, &by);
    }
    match seat.v.dkg_round4() {
        Ok(vk) => {
            let vk = Arc::new(vk);
            vks.push(vk.clone());
            seat.broadcast_dkg(&DkgMsg::Vk(vk));
        }
        Err(e) => say("dkg-round4", serde_json::json!(format!("{e:?}"))),
    }
    collect(
        seat,
        5,
        &mut headers,
        &mut envelopes,
        &mut complaints,
        &mut answers,
        &mut vks,
        held,
    );
    // Round 6: the master key from 2f + 1 vk on one polynomial.
    if let Err(e) = seat.v.dkg_finish(&vks) {
        say("dkg-finish", serde_json::json!(format!("{e:?}")));
    }
    say(
        "dkg",
        serde_json::json!({
            "from_ms": started,
            "to_ms": seat.ms(),
            "qualified_headers": headers.len(),
            "complaints": complaints.len(),
            "vks": vks.len(),
            "mpk": seat.v.mpk.as_ref().map(|m| hex(&m.digest[..8])),
        }),
    );
    Ok(())
}

type Parts = (Setup, Arc<Roster>, Arc<RingCtx>, Arc<ShamirCtx>, [u8; 32]);

/// The seat's validator on its store in `state`, and whether it has restarted (its store holds
/// more than the ratchet record, which the first start writes before anything else). At the
/// first start the pairwise roots of the key file go into the store and then out of the key
/// file (`drop_roots`); at a restart the store's ratchets are the only copy. From here on a
/// corruption reads the indices reached, never `K^(0)` (audit C1-1).
fn start_validator(
    (setup, roster, ring, shamir, vseed): Parts,
    key: &Path,
    secrets: &SeatSecrets,
    state: &Path,
) -> io::Result<(Validator, bool)> {
    let store = FileStore::open(state)?;
    let records = store.keys()?;
    let restarted = records.iter().any(|k| *k != Key::Ratchets);
    if secrets.pair_out.is_empty() && !records.contains(&Key::Ratchets) {
        return Err(bad(
            "the key file's pairwise roots were moved into the seat's store, which has lost them",
        ));
    }
    let mut v = Validator::new(
        setup,
        secrets.keys(),
        roster,
        ring,
        shamir,
        vseed,
        Box::new(store),
    );
    v.ingest_keys()?;
    if !secrets.pair_out.is_empty() {
        drop_roots(key, secrets)?;
    }
    Ok((v, restarted))
}

pub fn run(committee: &Path, seat_index: usize, key: &Path, dir: &Path) -> io::Result<bool> {
    let c: Committee = read_committee(committee)?;
    let proto = protocol(&c)?;
    let n = c.n();
    if seat_index >= n {
        return Err(bad("no such seat"));
    }
    let secrets = read_secrets(key)?;
    let keys_c = c.keys().map_err(bad)?;
    let roster = Arc::new(Roster::new(keys_c.clone()));
    let (public, link_key) = sig::keygen(&secrets.sig_seed);
    if public.bytes() != keys_c[seat_index].bytes() || secrets.index != seat_index {
        return Err(bad("the key file is not this seat's"));
    }
    let params = params_named(&proto.profile)?;
    let f = (n - 1) / 3;
    let mut setup = Setup::try_new(params, n, f).map_err(bad)?;
    setup.chain = ChainParams {
        round: proto.round,
        stock: proto.stock,
        open_per_block: proto.open_per_block,
        retry: proto.retry,
    };
    let ring = Arc::new(RingCtx::new(params));
    let shamir = Arc::new(ShamirCtx::new(params.q, n));
    let state = dir.join(format!("seat-{seat_index}.state"));
    let vseed = keccak(&[b"c1-node/validator-seed", &secrets.sig_seed]);
    let parts = (setup, roster.clone(), ring.clone(), shamir, vseed);
    let (v, restarted) = start_validator(parts, key, &secrets, &state)?;
    let me = &c.validators[seat_index];
    let mesh = Mesh::start(Config {
        network: c.instance(),
        seat: seat_index as u32,
        key: Arc::new(link_key),
        keys: keys_c,
        listen: me.address,
        peers: c.addresses(seat_index as u32),
        limits: c.limits(),
        shape: c.shape(seat_index as u32),
    })?;
    // The common start, by the wall clock of this host.
    let start_unix_ms = c.start_ms;
    let wait = start_unix_ms.saturating_sub(unix_ms());
    let start = Instant::now() + Duration::from_millis(wait);
    let mut seat = Seat {
        ctx: Ctx::new(&setup, &roster),
        v,
        mesh,
        proto: proto.clone(),
        timeouts: c.timeouts,
        timers: BinaryHeap::new(),
        seq: 0,
        start_unix_ms,
        start,
        rows: BTreeMap::new(),
        ring,
        resumed_ms: None,
    };
    let silent = c.silent.contains(&(seat_index as u32));
    let last = proto.heights + proto.extra;
    let limit = start + Duration::from_millis(c.limit_ms);
    let mut report = Report {
        seat: seat_index,
        n,
        profile: proto.profile.clone(),
        restarted,
        silent,
        ..Default::default()
    };
    say(
        "begin",
        serde_json::json!({ "seat": seat_index, "restarted": restarted, "silent": silent }),
    );
    if silent {
        // Links and nothing else.
        while Instant::now() < limit {
            let _ = seat
                .mesh
                .receive(limit.min(Instant::now() + Duration::from_millis(200)));
        }
        return finish(seat, report, false, dir);
    }
    let mut held = Vec::new();
    if restarted {
        let outs = seat.v.recover(last).map_err(bad)?;
        seat.send_out(outs);
    } else {
        while Instant::now() < start {
            if let Some(Event::Frame {
                from,
                category,
                body,
            }) = seat.mesh.receive(start)
            {
                held.push((from, category, body));
            }
        }
        dkg(&mut seat, &mut held)?;
        report.dkg_ms = Some((0.0, seat.ms()));
        let genesis = Genesis {
            base: 1,
            first_session: 1,
            stock: Vec::new(),
            slot_identities: false,
        };
        let outs = seat.v.chain_genesis(&genesis);
        seat.send_out(outs);
        if seat.v.mpk.is_some() {
            let outs = seat.v.start_consensus(1, last);
            seat.send_out(outs);
        }
    }
    for (from, category, body) in std::mem::take(&mut held) {
        seat.handle_frame(from, category, &body);
    }
    let mut next_tick = Instant::now();
    seat.run_until(limit, &mut next_tick, |s| {
        s.all_done() || s.v.halted().is_some()
    });
    let finished = seat.all_done();
    // Stay for the others: a restarted or slower seat asks for decisions and messages.
    let linger = Instant::now() + Duration::from_millis(c.linger_ms);
    seat.run_until(linger.min(limit), &mut next_tick, |_| false);
    finish(seat, report, finished, dir)
}

fn finish(mut seat: Seat, mut report: Report, finished: bool, dir: &Path) -> io::Result<bool> {
    seat.observe();
    report.halted = seat.v.halted().map(|h| format!("{h:?}"));
    report.mpk_digest = seat.v.mpk.as_ref().map(|m| hex(&m.digest[..8]));
    report.resumed_ms = seat.resumed_ms;
    report.heights = seat.rows.values().cloned().collect();
    report.measured = seat.proto.heights;
    if let Some(chain) = &seat.v.chain {
        report.sessions = chain.next_session().saturating_sub(1);
        report.pools = (1..chain.next_session())
            .filter(|p| seat.v.pool_record(*p).is_some())
            .count() as u64;
    }
    report.finished = finished;
    report.end_ms = seat.ms();
    report.cpu_ms = cpu_ms();
    report.evidence = seat.v.evidence.len();
    for counters in seat.mesh.counters() {
        for (name, (s, r)) in CATEGORY_NAMES
            .iter()
            .zip(counters.sent.iter().zip(counters.received.iter()))
        {
            if s.frames > 0 {
                let at = report.sent.entry((*name).into()).or_default();
                *at = at.plus(*s);
            }
            if r.frames > 0 {
                let at = report.received.entry((*name).into()).or_default();
                *at = at.plus(*r);
            }
        }
        report.wire_sent += counters.wire_sent;
        report.wire_received += counters.wire_received;
    }
    let state = dir.join(format!("seat-{}.state", report.seat));
    for e in std::fs::read_dir(&state)? {
        let e = e?;
        report.records += 1;
        report.store_bytes += e.metadata()?.len();
    }
    seat.mesh.linger(Duration::from_millis(500));
    // A process that was killed wrote nothing; the one after it adds its own report.
    let life = if report.restarted { "b" } else { "a" };
    let path = dir.join(format!("seat-{}.{life}.report.json", report.seat));
    std::fs::write(path, serde_json::to_vec_pretty(&report)?)?;
    say(
        "end",
        serde_json::json!({ "seat": report.seat, "finished": finished }),
    );
    Ok(finished || report.silent)
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    Some(v[v.len() / 2])
}

/// The reports of one run agree: every seat that holds a master key holds the same one; every
/// measured height has one chain key at every seat that finished, and it opens a ciphertext.
/// Prints the figures of the run.
pub fn check(dir: &Path) -> io::Result<String> {
    let mut reports: Vec<Report> = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.file_name()
            .is_some_and(|f| f.to_string_lossy().ends_with(".report.json"))
        {
            reports.push(serde_json::from_slice(&std::fs::read(&p)?)?);
        }
    }
    reports.sort_by_key(|r| (r.seat, r.restarted));
    let fail = |why: String| Err(io::Error::other(why));
    if reports.is_empty() {
        return fail("no report".into());
    }
    // The last life of each seat.
    let mut last: BTreeMap<usize, &Report> = BTreeMap::new();
    for r in &reports {
        last.insert(r.seat, r);
    }
    // Every seat of the committee that is not silent has a report: a seat whose last process
    // ended without one (it could not start again, or was killed) fails the run.
    if let Ok(c) = read_committee(&dir.join("committee.json")) {
        for seat in 0..c.n() {
            if !c.silent.contains(&(seat as u32)) && !last.contains_key(&seat) {
                return fail(format!("seat {seat} wrote no report"));
            }
        }
    }
    let speaking: Vec<&Report> = last.values().filter(|r| !r.silent).copied().collect();
    let mpks: Vec<&String> = speaking
        .iter()
        .filter_map(|r| r.mpk_digest.as_ref())
        .collect();
    if mpks.windows(2).any(|w| w[0] != w[1]) {
        return fail(format!("master keys differ: {mpks:?}"));
    }
    let heights = speaking[0].measured;
    let mut release = Vec::new();
    let mut to_done = Vec::new();
    let mut from_assignment = Vec::new();
    for h in 1..=heights {
        let rows: Vec<&HeightRow> = speaking
            .iter()
            .filter_map(|r| r.heights.iter().find(|x| x.height == h))
            .collect();
        let digests: Vec<&String> = rows.iter().filter_map(|x| x.key_digest.as_ref()).collect();
        if digests.len() != speaking.len() {
            return fail(format!(
                "height {h}: {} of {} seats hold the chain's key",
                digests.len(),
                speaking.len()
            ));
        }
        if digests.windows(2).any(|w| w[0] != w[1]) {
            return fail(format!("height {h}: keys differ"));
        }
        if rows.iter().any(|x| x.decrypts != Some(true)) {
            return fail(format!("height {h}: a key does not open a ciphertext"));
        }
    }
    // Every height that two seats both have a chain key for has the same key there; the
    // timings are over every released height.
    let all: u64 = speaking
        .iter()
        .map(|r| r.heights.len() as u64)
        .max()
        .unwrap_or(0);
    for h in 1..=all {
        let rows: Vec<&HeightRow> = speaking
            .iter()
            .filter_map(|r| r.heights.iter().find(|x| x.height == h))
            .collect();
        let digests: Vec<&String> = rows.iter().filter_map(|x| x.key_digest.as_ref()).collect();
        if digests.windows(2).any(|w| w[0] != w[1]) {
            return fail(format!("height {h}: keys differ"));
        }
        if rows.iter().any(|x| x.decrypts == Some(false)) {
            return fail(format!("height {h}: a key does not open a ciphertext"));
        }
        for x in &rows {
            if let (Some(d), Some(k)) = (x.decided_ms, x.key_ms) {
                release.push(k - d);
            }
            if let (Some(d), Some(k)) = (x.decided_ms, x.done_ms) {
                to_done.push(k - d);
            }
            if let (Some(a), Some(k)) = (x.assigned_ms, x.key_ms) {
                from_assignment.push(k - a);
            }
        }
    }
    let bytes = |r: &Report, cats: &[&str]| -> f64 {
        cats.iter()
            .filter_map(|c| r.received.get(*c))
            .map(|f| f.bytes as f64)
            .sum::<f64>()
    };
    let frames = |r: &Report, cats: &[&str]| -> f64 {
        cats.iter()
            .filter_map(|c| r.sent.get(*c))
            .map(|f| f.frames as f64)
            .sum::<f64>()
    };
    let rows: Vec<serde_json::Value> = speaking
        .iter()
        .map(|r| {
            let decided = r.heights.iter().filter(|x| x.decided_ms.is_some()).count().max(1) as f64;
            let released = r.heights.iter().filter(|x| x.key_ms.is_some()).count().max(1) as f64;
            let rel = ["omega", "echo", "zeta", "w-cert", "posted-key"];
            serde_json::json!({
                "seat": r.seat,
                "restarted": r.restarted,
                "halted": r.halted,
                "heights_decided": decided,
                "heights_released": released,
                "sessions": r.sessions,
                "pools": r.pools,
                "release_bytes_received_per_released_height": bytes(r, &rel) / released,
                "release_frames_sent_per_released_height": frames(r, &["omega", "echo", "zeta"]) / released,
                "consensus_bytes_received_per_decided_height": bytes(r, &["proposal", "vote", "decision"]) / decided,
                "prep_bytes_received_per_pool": bytes(r, &["envelope", "tx-header", "tx-complaint-answer", "resend"]) / (r.pools.max(1) as f64),
                "done_tx_bytes_received": bytes(r, &["tx-done"]),
                "sync_bytes_received": bytes(r, &["sync", "sync-reply"]),
                "dkg_bytes_received": r.received.get("dkg").map_or(0, |f| f.bytes),
                "wire_received": r.wire_received,
                "cpu_ms": r.cpu_ms,
                "end_ms": r.end_ms,
                "evidence": r.evidence,
                "records": r.records,
                "store_bytes": r.store_bytes,
            })
        })
        .collect();
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "seats": last.len(),
        "speaking": speaking.len(),
        "heights": heights,
        "mpk": mpks.first(),
        "median_decision_to_key_ms": median(release.clone()),
        "max_decision_to_key_ms": release.iter().cloned().fold(None, |m: Option<f64>, x| Some(m.map_or(x, |m| m.max(x)))),
        "median_decision_to_chain_key_ms": median(to_done),
        "median_assignment_to_key_ms": median(from_assignment.clone()),
        "max_assignment_to_key_ms": from_assignment.iter().cloned().fold(None, |m: Option<f64>, x| Some(m.map_or(x, |m| m.max(x)))),

        "per_seat": rows,
    }))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtr_c1::msg::trusted_setup;

    /// The messages of the key generation survive the wire: a real dealing's header and
    /// envelope, decoded, are accepted by the recipient.
    #[test]
    fn dkg_messages_round_trip() {
        let setup = Setup::new(C1Params::TOY_D256, 4, 1);
        let (roster, keys) = trusted_setup(4, &[1; 32]);
        let ctx = Ctx::new(&setup, &roster);
        let shamir = ShamirCtx::new(setup.params.q, 4);
        let spec = DealingSpec::dkg(&setup);
        let mut rng = pqtr_c1::gauss::ShakeRng::from_parts(&[b"node-dkg"]);
        let secrets = dealing::sample_secrets(&spec, &shamir, &mut rng);
        let dealt = dealing::deal(&spec, &shamir, &keys[0], &secrets, None, &mut rng);
        let h = codec::encode(&ctx, &DkgMsg::Header(Arc::new(dealt.header.clone())));
        let e = codec::encode(
            &ctx,
            &DkgMsg::Envelope(Arc::new(dealt.envelopes[2].clone())),
        );
        let (Ok(DkgMsg::Header(h)), Ok(DkgMsg::Envelope(e))) = (
            codec::decode::<DkgMsg>(&ctx, &h),
            codec::decode::<DkgMsg>(&ctx, &e),
        ) else {
            panic!("decodes")
        };
        assert!(matches!(
            dealing::receive(&spec, &shamir, &roster, &keys[2], &h, Some(&e)),
            dealing::Received::Accepted(_)
        ));
        assert!(codec::decode::<DkgMsg>(&ctx, &[9]).is_err());
    }

    fn report(seat: usize, mpk: &str, key: &str, decrypts: bool) -> Report {
        Report {
            seat,
            n: 4,
            mpk_digest: Some(mpk.into()),
            measured: 1,
            heights: vec![HeightRow {
                height: 1,
                decided_ms: Some(10.0),
                assigned_ms: Some(20.0),
                key_ms: Some(30.0),
                done_ms: Some(40.0),
                key_digest: Some(key.into()),
                decrypts: Some(decrypts),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn check_of(reports: &[Report]) -> io::Result<String> {
        let dir = std::env::temp_dir().join(format!(
            "c1-node-check-{}-{}",
            std::process::id(),
            reports.iter().map(|r| r.seat).sum::<usize>() + reports.len() * 7
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        for r in reports {
            std::fs::write(
                dir.join(format!("seat-{}.a.report.json", r.seat)),
                serde_json::to_vec(r)?,
            )?;
        }
        let out = check(&dir);
        std::fs::remove_dir_all(&dir)?;
        out
    }

    /// The check of a run refuses two master keys, two keys for one height, a seat without the
    /// chain's key, and a key that does not open a ciphertext; it accepts agreement.
    /// Audit C1-1 at the node. The first start moves the pairwise roots into the seat's store
    /// and rewrites the key file without them (its old contents scrubbed); a restart reads the
    /// ratchets from the store, at the index reached, and a store that has lost its ratchet
    /// record is refused rather than started from nothing.
    #[test]
    fn a_seat_keeps_its_ratchets_in_its_store_and_not_in_its_key_file() {
        use crate::{KeyFile, read_secrets};
        use pqtr_c1::store::Name;
        let dir = std::env::temp_dir().join(format!("c1-node-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let setup = Setup::new(C1Params::TOY_D256, 4, 1);
        let seed = [5u8; 32];
        let s = SeatSecrets::derive(4, &seed, 2);
        let key = dir.join("seat-2.key");
        let file = KeyFile {
            seat: 2,
            sig_seed: hex(&s.sig_seed),
            pair_out: s.pair_out.iter().map(|x| hex(x)).collect(),
            pair_in: s.pair_in.iter().map(|x| hex(x)).collect(),
        };
        std::fs::write(&key, serde_json::to_vec(&file).unwrap()).unwrap();
        let roster = Arc::new(SeatSecrets::roster(4, &seed));
        let ring = Arc::new(RingCtx::new(setup.params));
        let shamir = Arc::new(ShamirCtx::new(setup.params.q, 4));
        let parts = || {
            (
                setup,
                roster.clone(),
                ring.clone(),
                shamir.clone(),
                [1u8; 32],
            )
        };
        let state = dir.join("seat-2.state");
        let (v, restarted) =
            start_validator(parts(), &key, &read_secrets(&key).unwrap(), &state).unwrap();
        assert!(!restarted);
        drop(v);
        // The key file has the seat and its signing seed, and no root, in any byte.
        let after = read_secrets(&key).unwrap();
        assert_eq!((after.index, after.sig_seed), (2, s.sig_seed));
        assert!(after.pair_out.is_empty() && after.pair_in.is_empty());
        let bytes = std::fs::read(&key).unwrap();
        for root in s.pair_out.iter().chain(&s.pair_in) {
            assert!(!String::from_utf8_lossy(&bytes).contains(&hex(root)));
        }
        let store = FileStore::open(&state).unwrap();
        assert_eq!(store.keys().unwrap(), vec![Key::Ratchets]);
        drop(store);
        // A restart from the rewritten key file: the ratchets come from the store.
        let (v, restarted) = start_validator(parts(), &key, &after, &state).unwrap();
        assert!(!restarted);
        drop(v);
        // The store loses its record: refused.
        std::fs::remove_file(state.join(Key::Ratchets.name())).unwrap();
        assert!(start_validator(parts(), &key, &after, &state).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_refuses_disagreement() {
        let good: Vec<Report> = (0..4).map(|i| report(i, "m", "k", true)).collect();
        assert!(check_of(&good).is_ok());
        let mut two_mpk = good.clone();
        two_mpk[1].mpk_digest = Some("x".into());
        assert!(check_of(&two_mpk).is_err());
        let mut two_keys = good.clone();
        two_keys[2].heights[0].key_digest = Some("x".into());
        assert!(check_of(&two_keys).is_err());
        let mut missing = good.clone();
        missing[3].heights[0].key_digest = None;
        assert!(check_of(&missing).is_err());
        let mut fails = good.clone();
        fails[0].heights[0].decrypts = Some(false);
        assert!(check_of(&fails).is_err());
        // A silent seat holds nothing and is not counted.
        let mut silent = good;
        silent[3] = Report {
            seat: 3,
            silent: true,
            ..Default::default()
        };
        assert!(check_of(&silent).is_ok());
    }
}
