//! Shared helpers for the protocol tests.

use crate::gauss::ShakeRng;
use crate::ibe::{self, Ciphertext, IdentityKey};
use crate::params::{C1Params, Setup};
use crate::ring::Poly;
use crate::sim::Sim;
use crate::validator::Validator;

pub(crate) fn toy(n: usize, f: usize) -> Setup {
    Setup::new(C1Params::TOY_D256, n, f)
}

/// The same shape at the real ring degree, with the small-committee profile derived for it
/// (`docs/c1/v2/params.md` §7.6).
pub(crate) fn real(n: usize, f: usize) -> Setup {
    let params = match (n, f) {
        (4, 1) => C1Params::P_R4096_N4,
        (7, 2) => C1Params::P_R4096_N7,
        _ => panic!("no small-committee profile for n = {n}, f = {f}"),
    };
    Setup::new(params, n, f)
}

/// DKG and Prep for the given pools, with every validator following the protocol.
pub(crate) fn boot(setup: Setup, corrupt: &[usize], pools: &[u64], seed: &[u8]) -> Sim {
    let mut sim = Sim::new(setup, corrupt, seed);
    sim.run_dkg();
    for &p in pools {
        sim.run_prep(p);
    }
    sim
}

/// The secret that the honest validators' long-term shares encode, by interpolation. Test-only:
/// no party in the protocol can do this.
pub(crate) fn honest_trapdoor(sim: &Sim) -> (Poly, Poly) {
    let honest = sim.honest();
    let k = sim.setup.f + 1;
    let parties: Vec<usize> = honest[..k].to_vec();
    let sp_rows: Vec<&[u64]> = parties
        .iter()
        .map(|&i| sim.validators[i].sk_share().unwrap().s_prime.0.as_slice())
        .collect();
    let s_rows: Vec<&[u64]> = parties
        .iter()
        .map(|&i| sim.validators[i].sk_share().unwrap().s.0.as_slice())
        .collect();
    let s_prime = Poly(sim.shamir.interpolate_at_zero(&parties, &sp_rows).unwrap());
    let s = Poly(sim.shamir.interpolate_at_zero(&parties, &s_rows).unwrap());
    // Every other honest share lies on the same polynomials.
    for &i in &honest[k..] {
        let mut p = parties[..k - 1].to_vec();
        p.push(i);
        let rows: Vec<&[u64]> = p
            .iter()
            .map(|&j| sim.validators[j].sk_share().unwrap().s.0.as_slice())
            .collect();
        assert_eq!(sim.shamir.interpolate_at_zero(&p, &rows).unwrap(), s.0);
    }
    (s_prime, s)
}

/// `b = beta - (a s + s')` for the given secret.
pub(crate) fn expected_b(sim: &Sim, s_prime: &Poly, s: &Poly) -> Poly {
    let ring = &sim.ring;
    let mpk = sim.validators[sim.honest()[0]].mpk.clone().unwrap();
    let beta = ring.constant(ring.m.reduce_u64(sim.setup.params.beta()));
    ring.sub(&beta, &ring.add(&ring.mul(&mpk.a, s), s_prime))
}

pub(crate) fn encrypt_to(sim: &Sim, id: &[u8], msg: &[u8]) -> Ciphertext {
    let mpk = sim.validators[sim.honest()[0]].mpk.clone().unwrap();
    let mut rng = ShakeRng::from_parts(&[b"test/enc", id, msg]);
    ibe::encrypt_with_seed(&sim.ring, &mpk, id, msg, b"", rng.next_bytes32())
}

pub(crate) fn decrypt_with(
    sim: &Sim,
    id: &[u8],
    key: &IdentityKey,
    ct: &Ciphertext,
) -> Result<Vec<u8>, ibe::C1Error> {
    let mpk = sim.validators[sim.honest()[0]].mpk.clone().unwrap();
    ibe::decrypt(&sim.ring, &mpk, &sim.setup.key_bounds(), id, key, ct, b"")
}

pub(crate) fn key_of(v: &Validator, height: u64) -> Option<&IdentityKey> {
    v.heights.get(&height).and_then(|h| h.key.as_ref())
}

/// Every honest validator decided `height`, on the same block, and holds a valid key for it.
/// Returns the identity.
pub(crate) fn assert_released(sim: &Sim, height: u64) -> Vec<u8> {
    let honest = sim.honest();
    let id = sim.validators[honest[0]].heights[&height].id.clone();
    let reference = key_of(&sim.validators[honest[0]], height)
        .expect("key")
        .clone();
    for &i in &honest {
        let v = &sim.validators[i];
        assert!(
            v.has_decided(height),
            "validator {i} did not decide {height}"
        );
        assert_eq!(v.heights[&height].id, id);
        let key =
            key_of(v, height).unwrap_or_else(|| panic!("validator {i} has no key for {height}"));
        assert_eq!(*key, reference, "combiners agree");
        // Order of this validator's own steps: decision, then ω (content identities), then ζ.
        let pos =
            |want: &dyn Fn(&crate::validator::Trace) -> bool| v.trace.iter().position(|t| want(t));
        let decided = pos(
            &|t| matches!(t, crate::validator::Trace::Decided { height: h, .. } if *h == height),
        )
        .expect("decided");
        let pre = pos(
            &|t| matches!(t, crate::validator::Trace::SentPre { height: h, .. } if *h == height),
        );
        let rel = pos(
            &|t| matches!(t, crate::validator::Trace::SentRel { height: h, .. } if *h == height),
        );
        if let Some(rel) = rel {
            assert!(
                decided < rel,
                "validator {i} sent ζ for {height} before deciding it"
            );
        }
        if let (Some(pre), false) = (pre, v.config.slot_bound) {
            assert!(
                decided < pre,
                "validator {i} sent ω for {height} before deciding it"
            );
        }
    }
    let mpk = sim.validators[honest[0]].mpk.clone().unwrap();
    ibe::key_valid(&sim.ring, &mpk, &sim.setup.key_bounds(), &id, &reference).unwrap();
    id
}

/// No evidence held by an honest validator accuses an honest validator, and all of it verifies.
pub(crate) fn assert_no_honest_blamed(sim: &Sim) {
    for e in sim.honest_evidence() {
        assert!(
            sim.corrupt.contains(&e.culprit()),
            "honest validator {} blamed",
            e.culprit()
        );
        assert!(
            e.verify(&sim.setup, &sim.shamir, &sim.roster),
            "evidence against {} does not verify: {}",
            e.culprit(),
            match e {
                crate::validator::Evidence::Dealing(..) => "dealing".to_string(),
                crate::validator::Evidence::Vk(o) =>
                    format!("vk, certificate of {}", o.certificate.len()),
                crate::validator::Evidence::Omega(o) =>
                    format!("omega, certificate of {}", o.certificate.len()),
                crate::validator::Evidence::Echo(a, _) => format!("two echoes of {}", a.signer),
                crate::validator::Evidence::Headers(a, _) => format!("two headers of {}", a.signer),
                crate::validator::Evidence::Zeta(o) => format!(
                    "zeta, height {}, certificate signers {:?}, degree {}, agree_min {}",
                    o.bad.body.height,
                    o.certificate.iter().map(|m| m.signer).collect::<Vec<_>>(),
                    sim.setup.degree(),
                    sim.setup.agree_min()
                ),
            }
        );
    }
}

/// Evaluate at `at` the vector polynomial of degree `< xs.len()` through `(xs[i], rows[i])`.
pub(crate) fn lagrange_eval(
    m: crate::field::ModCtx,
    xs: &[u64],
    rows: &[&[u64]],
    at: u64,
) -> Vec<u64> {
    let mut out = vec![0u64; rows[0].len()];
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u64;
        let mut den = 1u64;
        for (j, &xj) in xs.iter().enumerate() {
            if i != j {
                num = m.mul(num, m.sub(at, xj));
                den = m.mul(den, m.sub(xi, xj));
            }
        }
        let w = m.mul(num, m.inv(den).unwrap());
        for (o, &v) in out.iter_mut().zip(rows[i]) {
            *o = m.add(*o, m.mul(w, v));
        }
    }
    out
}

/// A short "trapdoor" of the adversary's own choosing.
pub(crate) fn adversary_trapdoor(sim: &Sim, tag: &[u8]) -> (Poly, Poly) {
    let mut rng = ShakeRng::from_parts(&[b"test/adv-trapdoor", tag]);
    let g = crate::gauss::GaussianSampler::new(4.0);
    let t = g.sample_poly(sim.ring.m, sim.ring.d, &mut rng);
    let t_prime = g.sample_poly(sim.ring.m, sim.ring.d, &mut rng);
    (t_prime, t)
}

use crate::consensus::VoteKind;
use crate::validator::NetMsg;

pub(crate) fn is_consensus(m: &NetMsg) -> bool {
    matches!(m, NetMsg::Proposal(_) | NetMsg::Vote(_))
}

pub(crate) fn is_pre(m: &NetMsg) -> bool {
    matches!(m, NetMsg::Pre(_))
}

pub(crate) fn is_rel(m: &NetMsg) -> bool {
    matches!(m, NetMsg::Rel(_))
}

pub(crate) fn is_echo(m: &NetMsg) -> bool {
    matches!(m, NetMsg::Echo(_))
}

/// `(kind, height, round, block id)` of a vote message.
pub(crate) fn vote_of(m: &NetMsg) -> Option<(VoteKind, u64, u32, Option<pqtr_core::Hash>)> {
    match m {
        NetMsg::Vote(v) => Some((
            v.vote.body.kind,
            v.vote.body.height,
            v.vote.body.round,
            v.vote.body.block_id,
        )),
        _ => None,
    }
}

/// The height a message belongs to.
pub(crate) fn height_of(m: &NetMsg) -> Option<u64> {
    Some(match m {
        NetMsg::Proposal(p) => p.body.height,
        NetMsg::Vote(v) => v.vote.body.height,
        NetMsg::Decision(d) => d.height,
        NetMsg::Pre(p) => p.body.height,
        NetMsg::WCert(w) => w.height,
        NetMsg::Echo(e) => e.body.height,
        NetMsg::Rel(r) => r.body.height,
        NetMsg::Key(k) => k.height,
        NetMsg::Tx(_)
        | NetMsg::Envelope(_)
        | NetMsg::Resend { .. }
        | NetMsg::Sync { .. }
        | NetMsg::SyncReply(_) => return None,
    })
}

/// Run consensus for `height` with every validator following the protocol, delivering only the
/// consensus messages of that height. Afterwards every validator has decided `height` and its
/// PreMsg is in the queue, undelivered.
pub(crate) fn decide_holding_release(sim: &mut Sim, height: u64, last: u64) {
    sim.start_consensus(height, last);
    sim.deliver_where(|m| is_consensus(&m.msg) && height_of(&m.msg) == Some(height));
    for i in 0..sim.setup.n {
        assert!(sim.validators[i].has_decided(height));
    }
}

/// The ω polynomial's value at 0 as the honest validators' own messages define it.
pub(crate) fn honest_w(sim: &Sim, height: u64) -> Poly {
    let honest = sim.honest();
    let k = sim.setup.f + 1;
    let parties: Vec<usize> = honest[..k].to_vec();
    let rows: Vec<&[u64]> = parties
        .iter()
        .map(|&i| {
            sim.validators[i].heights[&height]
                .first()
                .my_pre
                .as_ref()
                .unwrap()
                .body
                .omega
                .0
                .as_slice()
        })
        .collect();
    Poly(sim.shamir.interpolate_at_zero(&parties, &rows).unwrap())
}

/// `w' = t - beta * 1`: the syndrome that steers `c0` to the constant 1 (v1 audit, P1-3).
pub(crate) fn steered_w(sim: &Sim) -> Poly {
    let mpk = sim.validators[sim.honest()[0]].mpk.clone().unwrap();
    let beta = sim
        .ring
        .constant(sim.ring.m.reduce_u64(sim.setup.params.beta()));
    sim.ring.sub(&mpk.t, &beta)
}

pub(crate) fn sent_pre(v: &Validator, height: u64) -> usize {
    v.trace
        .iter()
        .filter(|t| matches!(t, crate::validator::Trace::SentPre { height: h, .. } if *h == height))
        .count()
}

pub(crate) fn sent_rel(v: &Validator, height: u64) -> usize {
    v.trace
        .iter()
        .filter(|t| matches!(t, crate::validator::Trace::SentRel { height: h, .. } if *h == height))
        .count()
}

use crate::consensus::Block;
use crate::release::{PreMsg, RelMsg};
use crate::sim::Event;
use crate::validator::Extension;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// A release message found on the wire before its sender could have decided.
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) struct EarlyRelease {
    pub from: usize,
    pub height: u64,
    pub what: &'static str,
}

fn release_parts(
    msg: &NetMsg,
) -> (
    Option<&Arc<crate::msg::Signed<PreMsg>>>,
    Option<&Arc<crate::msg::Signed<RelMsg>>>,
) {
    match msg {
        NetMsg::Pre(m) => (Some(m), None),
        NetMsg::Rel(m) => (None, Some(m)),
        NetMsg::Vote(v) => match &v.ext {
            Some(Extension::Pre(m)) => (Some(m), None),
            Some(Extension::Rel(m)) => (None, Some(m)),
            _ => (None, None),
        },
        _ => (None, None),
    }
}

/// tests.md R-8, checked from outside the validators: replay the event log and require that
/// whenever an honest validator emits ω or ζ for `(h, id)`, the messages delivered to it (or
/// sent by it) so far contain a block `b` with `identity(h, X(b)) = id` and a quorum of valid
/// precommits for `b` in one round; for ζ also `2f + 1` ω for `(h, id)`.
pub(crate) fn releases_before_decision(sim: &Sim) -> Vec<EarlyRelease> {
    let n = sim.setup.n;
    let mut blocks: Vec<BTreeMap<pqtr_core::Hash, Arc<Block>>> = vec![BTreeMap::new(); n];
    let mut precommits: Vec<BTreeMap<(u64, u32, pqtr_core::Hash), BTreeSet<usize>>> =
        vec![BTreeMap::new(); n];
    let mut pres: Vec<BTreeMap<(u64, Vec<u8>), BTreeSet<usize>>> = vec![BTreeMap::new(); n];
    let mut early = Vec::new();
    let absorb = |at: usize,
                  msg: &NetMsg,
                  blocks: &mut Vec<BTreeMap<pqtr_core::Hash, Arc<Block>>>,
                  precommits: &mut Vec<BTreeMap<(u64, u32, pqtr_core::Hash), BTreeSet<usize>>>,
                  pres: &mut Vec<BTreeMap<(u64, Vec<u8>), BTreeSet<usize>>>| {
        match msg {
            NetMsg::Proposal(p) if p.verify(&sim.roster) => {
                blocks[at].insert(p.body.block.id(), p.body.block.clone());
            }
            NetMsg::Vote(v) if v.vote.verify(&sim.roster) => {
                let b = &v.vote.body;
                if let (VoteKind::Precommit, Some(id)) = (b.kind, b.block_id) {
                    precommits[at]
                        .entry((b.height, b.round, id))
                        .or_default()
                        .insert(v.vote.signer);
                }
            }
            NetMsg::Decision(dc) if dc.verify(&sim.setup, &sim.roster) => {
                blocks[at].insert(dc.block.id(), dc.block.clone());
                let e = precommits[at]
                    .entry((dc.height, dc.round, dc.block.id()))
                    .or_default();
                e.extend(dc.precommits.iter().map(|p| p.signer));
            }
            _ => {}
        }
        if let (Some(m), _) = release_parts(msg) {
            if m.verify(&sim.roster) {
                pres[at]
                    .entry((m.body.height, m.body.id.clone()))
                    .or_default()
                    .insert(m.signer);
            }
        }
    };
    for ev in &sim.events {
        match ev {
            Event::Deliver { to, msg, .. } => {
                absorb(*to, msg, &mut blocks, &mut precommits, &mut pres)
            }
            Event::Emit { from, msg } => {
                let i = *from;
                if sim.is_honest(i) {
                    let decided = |height: u64, id: &[u8]| {
                        precommits[i].iter().any(|((h, _r, bid), signers)| {
                            *h == height
                                && signers.len() >= sim.setup.quorum()
                                && blocks[i].get(bid).is_some_and(|b| {
                                    crate::release::identity(&sim.setup, height, &b.outcome()) == id
                                })
                        })
                    };
                    let (pre, rel) = release_parts(msg);
                    if let Some(m) = pre.filter(|m| m.signer == i) {
                        if !decided(m.body.height, &m.body.id) {
                            early.push(EarlyRelease {
                                from: i,
                                height: m.body.height,
                                what: "omega",
                            });
                        }
                    }
                    if let Some(m) = rel.filter(|m| m.signer == i) {
                        let have = pres[i]
                            .get(&(m.body.height, m.body.id.clone()))
                            .map(|s| s.len())
                            .unwrap_or(0);
                        if !decided(m.body.height, &m.body.id) || have < sim.setup.agree_min() {
                            early.push(EarlyRelease {
                                from: i,
                                height: m.body.height,
                                what: "zeta",
                            });
                        }
                    }
                }
                // What a validator sends, it also holds.
                absorb(i, msg, &mut blocks, &mut precommits, &mut pres);
            }
            Event::Timer { .. } => {}
        }
    }
    early
}
