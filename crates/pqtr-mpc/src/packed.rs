//! Packed key generation ("PK"): pack across keys, move to per-key storage once, verify end to end.
//!
//! One packed sharing holds one value of `ell` keys: its slot `u` belongs to key `u` of a chunk.
//! With privacy `tau` the degrees are
//! - `D = tau + ell - 1` for a fresh sharing,
//! - `Dc = tau + 2 ell - 2` for a sharing multiplied by one public interpolant of degree `ell - 1`
//!   (bit rows, NTT rows, and the rows of `t̂`),
//! - `Ds = f + ell_s - 1` for the stored blocks, which hold `ell_s` coefficients of one key.
//!
//! `tau` is the corrupt bound `t` of the session (`f` minus the validators already excluded, all
//! of whom were corrupt), but at least `ell - 1`: the square check needs `2 (ell - 1) <= D`, so
//! that the public squares `C^2` are polynomials of degree at most `D`.
//!
//! All of them are at most `2f`, so the honest parties' shares alone fix every polynomial that is
//! posted as evidence ([`opened`] refuses anything above that). Products of two sharings (degree
//! `2D`) exist only as masked values sent to one collector or king and are never evidence.
//!
//! Rounds (`Packed::schedule`), all abortable until the check passes:
//! 1. `Deal`: random sharings, Vandermonde-extracted. Families: bit candidates `x` (degree `D`);
//!    square masks `r` (the mask is `Z r` with `Z` the vanishing polynomial of the slots, so it is
//!    zero on the slots whatever a dealer does); storage triples (a tile of `ell_s` rows at `Dc`,
//!    the same rows at `D`, and the tile's `ell` columns at `Ds`); double sharings for the square
//!    check; re-randomisers for `t̂`; a blind for the opening fingerprint; per key the sharings of
//!    the randomness `r` behind `z` (degree `f`, one secret each, stored as dealt). Only the last
//!    family has a check of its own (its degree), because nothing else uses it: an error in any
//!    other surfaces in one of the checks below, and the replay then names its author.
//! 2. `Square`, `Announce`, `Roots`: a basis of `2D + 1` members sends `x^2 + Z r` to the row's
//!    collector, which learns the slot values `y = x^2`, posts which slots are zero (and the
//!    squares of the spare rows), and sends every member one evaluation of `U` and of `C`, the
//!    interpolants of `1 / sqrt(y)` and `sqrt(y)`. A bit row is `(U x + A) / 2` with `A` the
//!    interpolant of the row's live slots; a dead slot is refilled from a spare row.
//! 3. CBD, NTT: local. `TSend`, `TReturn`: per tile, members send rows masked by the triple to a
//!    king, which returns the same rows at degree `D` and the transposed blocks. The reduced rows
//!    go into `t̂ = Â ∘ ŝ + ê`, which so has degree `Dc`; the blocks are what a member stores.
//!    `t̂` gets `Z r` added before anything of it can be opened.
//! 4. `Commit`: a hash of (salt, the member's shares of `t̂`, its blind share), one commitment
//!    per coin, and the root of the anchors of its stored shares (`crate::anchor`; a leaf per
//!    key over its stored blocks, its shares of `r` and its mask share). Every coin is revealed
//!    only after what it tests is fixed.
//! 5. `Coin(0)`, then the square check: all relations `x^2 = C^2` are compressed, level by level,
//!    into one product of three opened degree-`D` sharings (Goyal–Song 2020). Each level's
//!    products go through a king (`MulSend`, `MulReturn`) and are fixed before that level's coin.
//! 6. `Check`: one post per member with ten values of the challenge field and one per key:
//!    the public data `U, C` (two), the storage step (three), the fingerprint of the committed
//!    `t̂` shares, the three openings of the square check, the degree check of the randomness
//!    behind `z`, and per requested key the fingerprint of its anchored stored share (the
//!    fingerprints of a key must lie on one polynomial of degree `Ds`).
//!
//! After the check passes comes the wait `Δ` (`Round::Erase`): every member that sees the check
//! round final erases all but its stored blocks and its committed opening. Nothing of the opening
//! leaves a member that has not erased. Then the session cannot abort any more: `OSend` (openings to a king), `KingPost` (the public
//! keys), `Coin(last)` and `Claim` (one combination of each member's `t̂` shares, which decides the
//! king's claim). The members that take part are those that posted a round root in `OSend`; a
//! member that finality reached later than `Δ` is not among them, and the claim is decided
//! without it. The claim is taken only if `t + Dc + 1` members take part
//! ([`Packed::opening_quorum`]): then `Dc + 1` of them are honest whoever is late, and their
//! confirmations fix the polynomial the claim is checked against. If fewer take part, or the
//! claim is not confirmed by all who do, `ChainOpen`: every member posts
//! its opening, authentic openings (hash and fingerprint) give `t̂`, whoever posted something wrong
//! is listed as slashed, and whoever posted nothing as absent. A member that sent an opening to
//! the chain, by going silent in it or by staying out of it, is benched in the committee's
//! record: from then on it takes part by posting its own opening on the chain in `OSend`, which
//! counts like a confirmation and cannot hold anybody up.
use crate::{
    ext::{EXT_DEG, Ext},
    field::F,
    protocol::{Chain, CoinFault, Outgoing, Party, Pid, Plan, PostBody, Round, Tape},
    ring::{self, Matrix},
    sharing::{dot, dot_base_ext, interpolate, slot_points, vandermonde_extractor},
};
use pqtr_core::{Hash, sha3_256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};
use zeroize::Zeroize;

/// Spare rows per chunk. A column (one key) of a chunk has `6144` bit positions, each dead with
/// probability `1/3329`; more than 48 dead in one column has probability `2^-167`.
pub const SPARES: usize = 48;
/// At most this many collectors, and this many kings of the storage step, per session.
pub const MAX_KINGS: usize = 16;
/// Field elements of a stream seed (22 * log2(3329) > 257 bits).
pub const SEED_LEN: usize = 22;
const BITS: usize = 6144;
const COEF: usize = 768;
/// Rows per chunk: one per bit position, and the spares.
pub const ROWS_PER_CHUNK: usize = BITS + SPARES;

/// Dealt families, in the order of the deal message: bit candidates; storage triples;
/// re-randomisers of `t̂`; the fingerprint blind; the randomness behind `z`; then one family of
/// square masks per collector and one of double sharings per compression level.
pub(crate) const FX: usize = 0;
pub(crate) const FTILE: usize = 1;
pub(crate) const FTM: usize = 2;
pub(crate) const FFP: usize = 3;
pub(crate) const FZ: usize = 4;
pub(crate) const FANCHOR: usize = 5;
pub(crate) const FMASK: usize = 6;

/// How one component of a dealt object is laid out. Shared by all components of the same shape.
pub struct Class {
    /// Member indices that hold a share.
    pub group: Vec<usize>,
    pub degree: usize,
    /// Number of slot values fixed by earlier components (at the first slot points).
    pub fixed: usize,
    /// Members whose share is a value of the dealer's stream to them. Together with the fixed slots
    /// these `degree + 1` values define the polynomial.
    pub free: Vec<usize>,
    /// The other members of the group: their share is computed and sent.
    pub explicit: Vec<usize>,
    /// `explicit.len() x (degree + 1)`: shares of the explicit members from the defining values.
    table: Vec<F>,
    /// `slots x (degree + 1)`: slot values from the defining values (for components others link to).
    slot_table: Vec<F>,
    /// Per member index: 0 no share, 1 stream value, 2 sent.
    role: Vec<u8>,
}

pub struct Comp {
    pub class: Arc<Class>,
    /// Fixed slot `v` is slot `.1` of the earlier component `.0` of the same object.
    pub link: Vec<(usize, usize)>,
}

/// A family of dealt objects. Each dealer deals `per` objects; `k = dealers - t` objects are
/// extracted from each round of dealing with a Vandermonde matrix.
pub struct Family {
    pub comps: Vec<Comp>,
    pub count: usize,
    /// Dealers, by member index, in extraction order.
    pub dealers: Vec<usize>,
    pub per: usize,
    pub k: usize,
    /// `k x dealers`: extracted object `o` of a batch is the sum over dealers of `vmat[o][dealer]`
    /// times that dealer's object.
    pub(crate) vmat: Vec<F>,
    pub(crate) dealer_pos: Vec<Option<usize>>,
    /// Per member: shares per object that are sent, and that come from the stream.
    n_explicit: Vec<usize>,
    n_free: Vec<usize>,
}

pub struct Collector {
    /// Member index of the collector.
    pub king: usize,
    /// The `2D + 1` members that send it square shares.
    pub basis: Vec<usize>,
    /// Its rows (global row numbers, ascending).
    pub rows: Vec<usize>,
    /// Positions in `rows` of the main rows and of the spare rows.
    pub main: Vec<usize>,
    pub spare: Vec<usize>,
    /// `ell x basis`: slot values from basis shares of a degree-`2D` polynomial.
    open: Vec<F>,
}

pub struct TileKing {
    pub king: usize,
    /// The `Dc + 1` members that send it masked rows.
    pub basis: Vec<usize>,
    pub tiles: Vec<usize>,
    open: Vec<F>,
}

/// One level of the compression of the square check.
pub struct Level {
    /// Pairs entering this level.
    pub n_in: usize,
    /// Groups whose inner products sum to the claim, and groups in all (the last level has one
    /// more: a random pair).
    pub groups: usize,
    pub total: usize,
    pub size: usize,
    pub king: usize,
    pub basis: Vec<usize>,
    open: Vec<F>,
    /// `(total - 1) x total`: values at points `total + 1 ..= 2 total - 1` from values at `1 ..= total`.
    lmat: Vec<F>,
}

impl Level {
    pub fn products(&self) -> usize {
        2 * self.total - 2
    }
}

/// Everything public about one packed key-generation session.
pub struct Packed {
    pub ell: usize,
    pub ell_s: usize,
    /// Keys asked for, and keys generated (a multiple of `ell`).
    pub keys: usize,
    pub chunks: usize,
    pub rhos: Vec<[u8; 32]>,
    /// Are most dealt shares defined by a seed (D1')?
    pub prf: bool,
    /// The corrupt bound of this session, the privacy of its sharings (`max(t, ell - 1)`), and the
    /// privacy of stored shares.
    pub t: usize,
    pub tau: usize,
    pub f: usize,
    pub d: usize,
    pub dc: usize,
    pub ds: usize,
    pub mem: Vec<Pid>,
    idx: BTreeMap<Pid, usize>,
    pub alpha: Vec<F>,
    pub beta: Vec<F>,
    /// `m x ell`: evaluation at member `j` of the unit interpolant of slot `u` (width `ell`).
    pub e: Vec<F>,
    /// `m x ell_s`: the same for the stored width.
    pub e_s: Vec<F>,
    /// The vanishing polynomial of the `ell` slots at every member.
    pub z: Vec<F>,
    pub rows: usize,
    pub collectors: Vec<Collector>,
    /// Per row: its collector and its position among that collector's rows.
    pub row_home: Vec<(u32, u32)>,
    /// Tiles per chunk and in all.
    pub tpc: usize,
    pub tiles: usize,
    pub tkings: Vec<TileKing>,
    pub tile_home: Vec<(u32, u32)>,
    pub levels: Vec<Level>,
    pub open_king: usize,
    /// Members (by index) that this session's opening does not rely on: in an earlier opening
    /// they took part and then sent it to the chain ([`crate::FaultRecord::benched`]).
    pub benched: BTreeSet<usize>,
    pub fams: Vec<Family>,
    matrices: Vec<Matrix>,
    pub0: Mutex<Option<(Hash, Arc<Pub0>)>>,
}

/// Challenges drawn from coin 0.
pub struct Pub0 {
    /// One weight per row for the square relation.
    pub gamma: Vec<Ext>,
    /// Four weights per row for the public data `U, C`.
    pub g: Vec<Ext>,
    /// Storage step: one weight per tile, per row of a tile, per column of a tile.
    pub tau: Vec<Ext>,
    pub theta: Vec<Ext>,
    pub psi: Vec<Ext>,
    /// One weight per row of `t̂` for the fingerprint.
    pub eta: Vec<Ext>,
    /// One weight per sharing of the randomness behind `z`.
    pub zeta: Vec<Ext>,
    /// One weight per degree-`D` double-sharing element of the square check.
    pub delta: Vec<Ext>,
}

fn rotate(start: usize, len: usize, m: usize) -> Vec<usize> {
    (0..len).map(|i| (start + i) % m).collect()
}

/// Number of compression levels and arity for `rows` relations.
fn gs_shape(rows: usize) -> Vec<(usize, usize, usize, usize)> {
    let levels = if rows < 1000 { 2 } else { 3 };
    let mut k = (rows as f64).powf(1.0 / levels as f64).ceil() as usize;
    while k.pow(levels as u32) < rows {
        k += 1;
    }
    let k = k.max(2);
    let mut out = Vec::new();
    let mut n_in = rows;
    for _ in 0..levels - 1 {
        let size = n_in.div_ceil(k);
        out.push((n_in, k, k, size));
        n_in = size;
    }
    // Last level: every pair is a group of its own, and one random pair is added.
    out.push((n_in, n_in, n_in + 1, 1));
    out
}

impl Packed {
    /// `members` are the active validators, `t` the bound on corrupt ones among them, `f` the
    /// privacy of stored shares. `prf = None` picks the cheaper dealing. `rotation` fixes which
    /// members are collectors and kings (otherwise it follows from the session identifier).
    #[allow(clippy::too_many_arguments)]
    pub fn new(session: &Hash, ell: usize, ell_s: usize, rhos: &[[u8; 32]], members: &[Pid], points: &BTreeMap<Pid, F>, t: usize, f: usize, prf: Option<bool>, rotation: Option<usize>) -> Self {
        let m = members.len();
        let keys = rhos.len();
        let chunks = keys.div_ceil(ell);
        let mut rhos = rhos.to_vec();
        for i in keys..chunks * ell {
            rhos.push(sha3_256(&[b"pqtr/mpc/v2/pk-filler-rho", session, &(i as u64).to_le_bytes()]));
        }
        let tau = t.max(ell - 1);
        let (d, dc, ds) = (tau + ell - 1, tau + 2 * ell - 2, f + ell_s - 1);
        assert!(ell >= 2 && COEF % ell == 0 && COEF % ell_s == 0 && ell_s <= ell, "widths must divide 768");
        assert!(2 * d + 1 <= m && dc <= m - t - 1 && ds <= m - t - 1, "degrees must be fixed by the honest shares");
        let alpha: Vec<F> = members.iter().map(|p| points[p]).collect();
        let beta = slot_points(ell);
        assert!(alpha.iter().all(|a| !beta.contains(a)), "slot points and member points must differ");
        let e = interpolate(&beta, &alpha);
        let e_s = interpolate(&beta[..ell_s], &alpha);
        let z = alpha.iter().map(|&a| beta.iter().fold(F(1), |acc, &b| acc * (a - b))).collect();
        let base = rotation.unwrap_or_else(|| u64::from_le_bytes(session[..8].try_into().unwrap()) as usize % m);
        let all: Vec<usize> = (0..m).collect();
        let pts = |g: &[usize]| -> Vec<F> { g.iter().map(|&j| alpha[j]).collect() };

        // Rows and collectors.
        let rows = chunks * ROWS_PER_CHUNK;
        let nc = (rows / (m - t)).clamp(1, MAX_KINGS.min(m));
        let mut collectors: Vec<Collector> = (0..nc)
            .map(|ci| {
                let king = (base + ci) % m;
                let basis = rotate(king, 2 * d + 1, m);
                let open = interpolate(&pts(&basis), &beta);
                Collector { king, basis, rows: Vec::new(), main: Vec::new(), spare: Vec::new(), open }
            })
            .collect();
        let mut row_home = Vec::with_capacity(rows);
        for row in 0..rows {
            let ci = row * nc / rows;
            let c = &mut collectors[ci];
            row_home.push((ci as u32, c.rows.len() as u32));
            if row % ROWS_PER_CHUNK < BITS { c.main.push(c.rows.len()) } else { c.spare.push(c.rows.len()) }
            c.rows.push(row);
        }

        // Tiles of the storage step and their kings.
        let tpc = COEF / ell_s;
        let tiles = chunks * tpc;
        let nk = tiles.min(MAX_KINGS).min(m);
        let mut tkings: Vec<TileKing> = (0..nk)
            .map(|i| {
                let king = (base + nc + i) % m;
                let basis = rotate(king, dc + 1, m);
                let open = interpolate(&pts(&basis), &beta);
                TileKing { king, basis, tiles: Vec::new(), open }
            })
            .collect();
        let mut tile_home = Vec::with_capacity(tiles);
        for tile in 0..tiles {
            let ki = tile * nk / tiles;
            tile_home.push((ki as u32, tkings[ki].tiles.len() as u32));
            tkings[ki].tiles.push(tile);
        }

        // Compression levels of the square check.
        let levels: Vec<Level> = gs_shape(rows)
            .into_iter()
            .enumerate()
            .map(|(l, (n_in, groups, total, size))| {
                assert!(2 * total < crate::field::Q as usize);
                let king = (base + nc + nk + l) % m;
                let basis = rotate(king, 2 * d + 1, m);
                let open = interpolate(&pts(&basis), &beta);
                let from: Vec<F> = (1..=total).map(|i| F(i as u16)).collect();
                let to: Vec<F> = (total + 1..2 * total).map(|i| F(i as u16)).collect();
                Level { n_in, groups, total, size, king, basis, open, lmat: interpolate(&from, &to) }
            })
            .collect();
        let open_king = (base + nc + nk + levels.len()) % m;

        // Dealt families.
        let free_start = base;
        let mut classes: BTreeMap<(Vec<usize>, usize, usize, usize), Arc<Class>> = BTreeMap::new();
        let mut class = |group: &[usize], degree: usize, fixed: usize, slots: usize| -> Arc<Class> {
            classes
                .entry((group.to_vec(), degree, fixed, slots))
                .or_insert_with(|| {
                    let n_free = degree + 1 - fixed;
                    assert!(n_free <= group.len());
                    // The free members are a window of the group; the window moves with the session.
                    let start = free_start % group.len();
                    let free: Vec<usize> = (0..n_free).map(|i| group[(start + i) % group.len()]).collect();
                    let explicit: Vec<usize> = group.iter().copied().filter(|j| !free.contains(j)).collect();
                    let mut def: Vec<F> = beta[..fixed].to_vec();
                    def.extend(pts(&free));
                    let mut role = vec![0u8; m];
                    free.iter().for_each(|&j| role[j] = 1);
                    explicit.iter().for_each(|&j| role[j] = 2);
                    Arc::new(Class { group: group.to_vec(), degree, fixed, table: interpolate(&def, &pts(&explicit)), slot_table: interpolate(&def, &beta[..slots]), free, explicit, role })
                })
                .clone()
        };
        let free_comp = |c: Arc<Class>| Comp { class: c, link: Vec::new() };
        let mut shapes: Vec<(Vec<Comp>, usize)> = Vec::new();
        // FX: bit candidates, and the two sharings of the random pair of the square check.
        shapes.push((vec![free_comp(class(&all, d, 0, 0))], rows + 2 * EXT_DEG));
        // FTILE: per tile, `ell_s` rows at `Dc`, the same rows at `D`, the `ell` columns at `Ds`.
        let mut tile = Vec::new();
        for _ in 0..ell_s {
            tile.push(free_comp(class(&all, dc, 0, ell)));
        }
        for r in 0..ell_s {
            tile.push(Comp { class: class(&all, d, ell, 0), link: (0..ell).map(|v| (r, v)).collect() });
        }
        for k in 0..ell {
            tile.push(Comp { class: class(&all, ds, ell_s, 0), link: (0..ell_s).map(|v| (v, k)).collect() });
        }
        shapes.push((tile, tiles + EXT_DEG));
        // FTM: re-randomisers of `t̂` (multiplied by Z when used).
        shapes.push((vec![free_comp(class(&all, dc - ell, 0, 0))], chunks * COEF));
        // FFP: the blind of the fingerprint.
        shapes.push((vec![free_comp(class(&all, dc, 0, 0))], EXT_DEG));
        // FZ: per key, the sharings of the randomness `r` behind `z`, then the blind of their
        // degree check. They are not packed: each has degree `f` and one secret, at 0, whatever
        // the privacy of this session, because they are stored as they are, at the privacy `f`
        // of stored shares. The anchors bind them at release like the blocks.
        shapes.push((vec![free_comp(class(&all, f, 0, 0))], chunks * ell * crate::release::Z_ELEMS + EXT_DEG));
        // FANCHOR: per requested key, the mask sharing of its anchor (`crate::anchor`): one element
        // of the challenge field, uniform of the stored degree. The anchor check of the key is
        // its check: the fingerprints are the stored shares' combination blinded by it.
        shapes.push((vec![free_comp(class(&all, ds, 0, 0))], keys * EXT_DEG));
        // FMASK: square masks on each collector's basis (multiplied by Z when used).
        for c in &collectors {
            shapes.push((vec![free_comp(class(&c.basis, 2 * d - ell, 0, 0))], c.rows.len()));
        }
        // Double sharings per level: the same slots at degree `D` (all) and `2D` (the king's basis),
        // plus `EXT_DEG` fresh degree-`D` sharings on level 0 to blind `phi_dbl`, and one trailing
        // family of `EXT_DEG` degree-`f` sharings to blind the unique-decoding `MulReturn` check.
        for (li, lv) in levels.iter().enumerate() {
            let extra = if li == 0 { EXT_DEG } else { 0 };
            let comps = vec![free_comp(class(&all, d, 0, ell)), Comp { class: class(&lv.basis, 2 * d, ell, 0), link: (0..ell).map(|v| (0, v)).collect() }];
            shapes.push((comps, EXT_DEG * lv.products() + extra));
        }
        shapes.push((vec![free_comp(class(&all, f, 0, 0))], EXT_DEG));
        let fams: Vec<Family> = shapes
            .into_iter()
            .enumerate()
            .map(|(fi, (comps, count))| {
                // With few objects only `t + count` members deal (one object each).
                let nd = m.min(t + count);
                let dealers = rotate((base + fi) % m, nd, m);
                let k = nd - t;
                let mut dealer_pos = vec![None; m];
                dealers.iter().enumerate().for_each(|(i, &j)| dealer_pos[j] = Some(i));
                let mut n_explicit = vec![0; m];
                let mut n_free = vec![0; m];
                for c in &comps {
                    c.class.free.iter().for_each(|&j| n_free[j] += 1);
                    c.class.explicit.iter().for_each(|&j| n_explicit[j] += 1);
                }
                Family { comps, count, per: count.div_ceil(k), k, vmat: vandermonde_extractor(k, nd), dealers, dealer_pos, n_explicit, n_free }
            })
            .collect();
        let matrices = rhos.iter().map(|r| Matrix::expand(*r)).collect();
        let mut pk = Self { ell, ell_s, keys, chunks, rhos, prf: false, t, tau, f, d, dc, ds, mem: members.to_vec(), idx: members.iter().enumerate().map(|(i, &p)| (p, i)).collect(), alpha, beta, e, e_s, z, rows, collectors, row_home, tpc, tiles, tkings, tile_home, levels, open_king, benched: BTreeSet::new(), fams, matrices, pub0: Mutex::new(None) };
        pk.prf = prf.unwrap_or_else(|| {
            let cost = |pk: &Packed| -> usize { (0..m).map(|i| (0..m).filter(|&j| j != i).map(|j| pk.deal_len(i, j)).sum::<usize>()).sum() };
            let plain = cost(&pk);
            pk.prf = true;
            cost(&pk) < plain
        });
        pk
    }

    pub fn m(&self) -> usize {
        self.mem.len()
    }

    /// Bench the members `who`: the opening does not rely on them. Their coin and their
    /// confirmation are not asked for, and none of them is the king (the next member in order
    /// that is not benched takes its place). A benched member takes part by posting its opening
    /// on the chain in `OSend`, where everyone checks it against the member's commitment and
    /// fingerprint ([`Packed::opening_is_authentic`]); an authentic one counts towards
    /// [`Packed::opening_quorum`] like a member that confirms, and a benched member that posts
    /// nothing is missing and holds nobody up.
    pub(crate) fn bench(&mut self, who: &BTreeSet<Pid>) {
        self.benched = who.iter().filter_map(|p| self.index_of(*p)).collect();
        let m = self.m();
        if let Some(king) = (0..m).map(|i| (self.open_king + i) % m).find(|j| !self.benched.contains(j)) {
            self.open_king = king;
        }
    }

    pub fn index_of(&self, p: Pid) -> Option<usize> {
        self.idx.get(&p).copied()
    }

    /// The collector of `row` (participant) and the row's position among that collector's main rows.
    pub fn collector_of(&self, row: usize) -> (Pid, usize) {
        let (ci, pos) = self.row_home[row];
        let c = &self.collectors[ci as usize];
        (self.mem[c.king], c.main.iter().position(|&x| x == pos as usize).unwrap_or(usize::MAX))
    }

    pub fn schedule(&self) -> Vec<Round> {
        let mut s = vec![Round::Deal, Round::Square, Round::Announce, Round::Roots, Round::TSend, Round::TReturn, Round::Commit, Round::Coin(0)];
        for l in 0..self.levels.len() as u8 {
            s.extend([Round::MulSend(l), Round::MulReturn(l), Round::Coin(l + 1)]);
        }
        s.push(Round::Check);
        s
    }

    /// The coin drawn after the opening king has posted.
    pub fn claim_coin(&self) -> u8 {
        self.levels.len() as u8 + 1
    }

    pub fn output_rounds(&self) -> [Round; 4] {
        [Round::OSend, Round::KingPost, Round::Coin(self.claim_coin()), Round::Claim]
    }

    fn fam_dbl(&self, level: usize) -> usize {
        FMASK + self.collectors.len() + level
    }

    fn fam_mr_blind(&self) -> usize {
        FMASK + self.collectors.len() + self.levels.len()
    }

    fn total_dbl_elems(&self) -> usize {
        self.levels.iter().map(|lv| lv.products() * EXT_DEG).sum()
    }

    fn total_mr_elems(&self) -> usize {
        self.total_dbl_elems()
    }

    /// Does dealer `i` send member `j` a stream seed?
    fn sends_seed(&self, i: usize, j: usize) -> bool {
        self.prf && self.fams.iter().any(|fam| fam.dealer_pos[i].is_some() && fam.n_free[j] > 0)
    }

    /// Length of the deal message from member `i` to member `j` (a public function of the plan).
    pub fn deal_len(&self, i: usize, j: usize) -> usize {
        let shares: usize = self
            .fams
            .iter()
            .filter(|fam| fam.dealer_pos[i].is_some())
            .map(|fam| fam.per * (fam.n_explicit[j] + if self.prf { 0 } else { fam.n_free[j] }))
            .sum();
        shares + if self.sends_seed(i, j) { SEED_LEN } else { 0 }
    }

    /// Position in the deal message from member `i` to member `j` of `j`'s share of component
    /// `comp` of `i`'s object number `obj` of family `fam`; `None` if that share is not sent (it
    /// comes from the stream, or `j` holds none).
    #[cfg(test)]
    pub(crate) fn deal_offset(&self, i: usize, j: usize, fam: usize, obj: usize, comp: usize) -> Option<usize> {
        let mut off = if self.sends_seed(i, j) { SEED_LEN } else { 0 };
        for (fi, family) in self.fams.iter().enumerate() {
            if family.dealer_pos[i].is_none() {
                continue;
            }
            for o in 0..family.per {
                for (q, c) in family.comps.iter().enumerate() {
                    let sent = c.class.role[j] == 2 || (c.class.role[j] == 1 && !self.prf);
                    if (fi, o, q) == (fam, obj, comp) {
                        return sent.then_some(off);
                    }
                    off += usize::from(sent);
                }
            }
        }
        None
    }

    /// Field elements sent in the deal round (to other members), by what they are for: seeds,
    /// bit candidates, storage triples, re-randomisers of `t̂`, the fingerprint blind, the
    /// randomness behind `z`, square masks, and the double sharings of the square check. It is the sum of `deal_len` for this
    /// layout; which members get seeds, and so the first entry, moves a little with the session.
    pub fn deal_breakdown(&self) -> [(&'static str, usize); 9] {
        let m = self.m();
        let fam_elements = |fam: &Family| -> usize {
            let per_recipient: usize = (0..m).map(|j| fam.n_explicit[j] + if self.prf { 0 } else { fam.n_free[j] }).sum();
            // Each dealer sends to every member but itself.
            let own: usize = fam.dealers.iter().map(|&i| fam.n_explicit[i] + if self.prf { 0 } else { fam.n_free[i] }).sum();
            fam.per * (fam.dealers.len() * per_recipient - own)
        };
        let seeds = (0..m).map(|i| (0..m).filter(|&j| j != i && self.sends_seed(i, j)).count()).sum::<usize>() * SEED_LEN;
        let nc = self.collectors.len();
        [
            ("seeds", seeds),
            ("bit candidates", fam_elements(&self.fams[FX])),
            ("storage triples", fam_elements(&self.fams[FTILE])),
            ("re-randomisers", fam_elements(&self.fams[FTM])),
            ("fingerprint blind", fam_elements(&self.fams[FFP])),
            ("randomness of z", fam_elements(&self.fams[FZ])),
            ("anchor masks", fam_elements(&self.fams[FANCHOR])),
            ("square masks", self.fams[FMASK..FMASK + nc].iter().map(fam_elements).sum()),
            ("double sharings", self.fams[FMASK + nc..].iter().map(fam_elements).sum()),
        ]
    }

    pub(crate) fn pub0(&self, coin: &Hash) -> Arc<Pub0> {
        let mut guard = self.pub0.lock().unwrap();
        if let Some((c, p)) = guard.as_ref()
            && c == coin
        {
            return p.clone();
        }
        let s = |tag: &[u8], n: usize| Ext::sample_shake(tag, &[coin], n);
        let p = Arc::new(Pub0 {
            gamma: s(b"pqtr/mpc/v2/pk-gamma", self.rows),
            g: s(b"pqtr/mpc/v2/pk-uc", 4 * self.rows),
            tau: s(b"pqtr/mpc/v2/pk-tau", self.tiles),
            theta: s(b"pqtr/mpc/v2/pk-theta", self.ell_s),
            psi: s(b"pqtr/mpc/v2/pk-psi", self.ell),
            eta: s(b"pqtr/mpc/v2/pk-eta", self.chunks * COEF),
            zeta: s(b"pqtr/mpc/v2/pk-zeta", self.chunks * self.ell * crate::release::Z_ELEMS),
            delta: s(b"pqtr/mpc/v2/pk-delta", self.total_dbl_elems()),
        });
        *guard = Some((*coin, p.clone()));
        p
    }

    /// Challenges of the claim check, from the coin drawn after the king's post.
    pub(crate) fn eta2(&self, coin: &Hash) -> Vec<Ext> {
        Ext::sample_shake(b"pqtr/mpc/v2/pk-claim", &[coin], self.chunks * COEF)
    }

    fn is_spare(row: usize) -> bool {
        row % ROWS_PER_CHUNK >= BITS
    }

    /// Does the honest program of `from` send `to` a point-to-point message in `round` of the
    /// abortable phase? (What a recipient may complain about on the chain.)
    pub fn expects(&self, round: Round, from: Pid, to: Pid) -> bool {
        let (Some(i), Some(j)) = (self.index_of(from), self.index_of(to)) else { return false };
        let to_king = |king: usize, basis: &[usize]| king == j && basis.contains(&i);
        match round {
            Round::Deal => self.deal_len(i, j) > 0,
            Round::Square => self.collectors.iter().any(|c| to_king(c.king, &c.basis)),
            Round::Roots => self.collectors.iter().any(|c| c.king == i),
            Round::TSend => self.tkings.iter().any(|k| to_king(k.king, &k.basis)),
            Round::TReturn => self.tkings.iter().any(|k| k.king == i),
            Round::MulSend(l) => self.levels.get(l as usize).is_some_and(|lv| to_king(lv.king, &lv.basis)),
            Round::MulReturn(l) => self.levels.get(l as usize).is_some_and(|lv| lv.king == i),
            _ => false,
        }
    }

    /// The length of the message that [`Packed::expects`] says `from` sends `to` in `round`, or
    /// of a member's opening to the king (`None`: there is no such message). These are the
    /// lengths the steps of the program ask for when they read.
    pub fn body_len(&self, round: Round, from: Pid, to: Pid) -> Option<usize> {
        let (i, j) = (self.index_of(from)?, self.index_of(to)?);
        if round == Round::OSend {
            return (j == self.open_king && !self.benched.contains(&i)).then_some(SEED_LEN + EXT_DEG + self.chunks * COEF);
        }
        if !self.expects(round, from, to) {
            return None;
        }
        Some(match round {
            Round::Deal => self.deal_len(i, j),
            Round::Square => self.collectors.iter().find(|c| c.king == j)?.rows.len(),
            Round::Roots => 2 * self.collectors.iter().find(|c| c.king == i)?.main.len(),
            Round::TSend => self.tkings.iter().find(|k| k.king == j)?.tiles.len() * self.ell_s,
            Round::TReturn => self.tkings.iter().find(|k| k.king == i)?.tiles.len() * (self.ell_s + self.ell),
            Round::MulSend(l) | Round::MulReturn(l) => self.levels.get(l as usize)?.products() * EXT_DEG,
            _ => return None,
        })
    }

    /// The members that take part in the opening: those that posted a round root in `OSend`,
    /// but for the benched ones. A member sends its opening, and so posts that root, only once it
    /// has erased, and the round is over before the king posts. A member that finality reached
    /// later than `Δ` is not among them, and neither is one that stays silent; the two cannot be
    /// told apart.
    pub fn ready(&self, chain: &Chain) -> Vec<usize> {
        (0..self.m()).filter(|&j| !self.benched.contains(&j) && matches!(chain.get(Round::OSend, self.mem[j]), Some(PostBody::Root { .. }))).collect()
    }

    /// The members that took no part in the opening: those that are not benched and posted no
    /// round root in `OSend`, and the benched ones that posted nothing there.
    pub fn not_ready(&self, chain: &Chain) -> BTreeSet<Pid> {
        let ready = self.ready(chain);
        (0..self.m()).filter(|j| !ready.contains(j) && !(self.benched.contains(j) && chain.posted(Round::OSend, self.mem[*j]))).map(|j| self.mem[j]).collect()
    }

    /// The benched members whose opening is on the chain in `OSend` and authentic, with it.
    pub fn chain_opened<'c>(&self, plan: &Plan, chain: &'c Chain) -> Vec<(usize, &'c Vec<F>)> {
        self.benched
            .iter()
            .filter_map(|&j| match chain.get(Round::OSend, self.mem[j]) {
                Some(PostBody::Fields(body)) if self.opening_is_authentic(plan, chain, j, body) => Some((j, body)),
                _ => None,
            })
            .collect()
    }

    /// How many members have to take part in an opening for the king's claim to be taken:
    /// `t + Dc + 1`. The claim is checked against a polynomial of degree `Dc` through the
    /// confirmations, and what fixes that polynomial is `Dc + 1` true points. A confirmation of
    /// a corrupt member is whatever suits it, and up to `t` of those that take part are
    /// corrupt, **however many honest members are late**: with `t + Dc + 1` taking part,
    /// `Dc + 1` confirmations are honest whatever the network did. (An authentic opening on the
    /// chain is a true point whoever posted it.) With fewer, the honest confirmations could
    /// be `Dc` or fewer, and the corrupt members could fit theirs to a public key of the king's
    /// making; that was so under the rule before this one (at most `t` members missing) as soon
    /// as more honest members were late than the round bound allows.
    pub fn opening_quorum(&self) -> usize {
        self.t + self.dc + 1
    }

    /// Do enough members take part in the opening for a claim to be taken, and enough of them
    /// with a coin for the claim check: `opening_quorum` in all, and more than `t` that are not
    /// benched (their commit-reveal makes the coin, and one of them has to be honest)? A
    /// function of the round `OSend`, so it is known before the king posts; if not, the opening
    /// goes to the chain at once and the rounds of the claim are closed empty.
    pub fn enough_take_part(&self, plan: &Plan, chain: &Chain) -> bool {
        let ready = self.ready(chain).len();
        ready > self.t && ready + self.chain_opened(plan, chain).len() >= self.opening_quorum()
    }

    /// Would the three openings of the square check show an unblinded value? The last level of
    /// the compression folds its pairs together with one random pair, at the point after
    /// theirs, by Lagrange weights at the level's challenge `r`. If `r` is one of the points of
    /// the real pairs (a base-field element `1..total`; probability below `total / 3329^13`),
    /// the weight of the random pair is zero and the folded pair that everyone opens in the
    /// check round is one of the real ones: a public combination of the bit candidates. Such a
    /// session opens nothing and is run again, with nobody to blame (Goyal and Song 2020,
    /// Protocol 5, has the same abort). `false` while that level's coin is not on the chain.
    pub fn fold_exposes(&self, plan: &Plan, chain: &Chain) -> bool {
        let last = self.levels.len();
        let Some(level) = self.levels.last() else { return false };
        public_coin(plan, chain, last as u8).is_ok_and(|coin| exposing_challenge(level.total, fold_challenge(&coin)))
    }

    /// The coin of the claim check: commit-reveal over the members that take part in the opening.
    /// That set is fixed before the king posts, and every one of them has to reveal, so nobody
    /// can choose among several coins by choosing who reveals.
    pub fn claim_coin_value(&self, plan: &Plan, chain: &Chain) -> Result<Hash, CoinFault> {
        coin_among(plan, chain, self.claim_coin(), self.ready(chain).into_iter().map(|j| self.mem[j]))
    }
}

/// What the opening gave: the slot values of every row of `t̂`; the members the chain shows to have
/// posted something wrong in the opening; and the members that posted nothing where a post was
/// due. The last is no evidence of a deviation: a member that finality reached late looks the same.
pub struct Opened {
    pub rows: Vec<F>,
    pub slashed: BTreeSet<Pid>,
    pub absent: BTreeSet<Pid>,
    /// The members that sent this opening to the chain: of `slashed` and `absent`, those that
    /// had taken part in it (their wrong or missing post did), and, if too few took part for a
    /// claim to be taken, those that stayed out.
    pub benched: BTreeSet<Pid>,
}

// ---------------------------------------------------------------------------------------------
// Coins
// ---------------------------------------------------------------------------------------------

pub fn coin_commitment(session: &Hash, me: Pid, index: u8, coin: &[u8; 32]) -> Hash {
    sha3_256(&[b"pqtr/mpc/v2/pk-coin", session, &(me as u64).to_le_bytes(), &[index], coin])
}

/// Coin `index` from commit-reveal over all participants. `Err` lists the parties whose opening is
/// missing or does not match their commitment.
pub fn public_coin(plan: &Plan, chain: &Chain, index: u8) -> Result<Hash, CoinFault> {
    coin_among(plan, chain, index, plan.participants().into_iter())
}

/// Coin `index` from the commitments and reveals of `parties`.
fn coin_among(plan: &Plan, chain: &Chain, index: u8, parties: impl Iterator<Item = Pid>) -> Result<Hash, CoinFault> {
    let mut bad = CoinFault::default();
    let mut transcript = Vec::new();
    for p in parties {
        let commitment = match chain.get(Round::Commit, p) {
            Some(PostBody::Commits(c)) => c.get(1 + index as usize).copied(),
            _ => None,
        };
        match (commitment, chain.get(Round::Coin(index), p)) {
            (Some(c), Some(PostBody::Reveal(r))) if coin_commitment(&plan.session, p, index, r) == c => transcript.extend_from_slice(r),
            (committed, _) => bad.file(chain, p, committed.is_some(), Round::Coin(index)),
        }
    }
    if bad.is_empty() { Ok(sha3_256(&[b"pqtr/mpc/v2/pk-coins", &plan.session, &[index], &transcript])) } else { Err(bad) }
}

// ---------------------------------------------------------------------------------------------
// What collectors announce
// ---------------------------------------------------------------------------------------------

/// The public outcome of the squaring step, read from the collectors' posts.
pub struct Announced {
    /// A collector's post is missing or malformed.
    pub missing: bool,
    /// Dead slots of main rows (by global row).
    pub dead: BTreeMap<usize, Vec<usize>>,
    /// Squares of the spare rows: `chunks x SPARES x ell`.
    pub spare_y: Vec<F>,
    /// Per main row with dead slots: `(slot, spare row, 1 / sqrt(y) of that spare slot)`.
    pub patches: BTreeMap<usize, Vec<(usize, usize, F)>>,
    /// Some column has more dead slots than live spares (probability `2^-167` per column).
    pub insufficient: bool,
}

fn digits(v: usize) -> [F; 2] {
    let q = crate::field::Q as usize;
    [F((v / q) as u16), F((v % q) as u16)]
}

fn undigits(hi: F, lo: F) -> usize {
    hi.0 as usize * crate::field::Q as usize + lo.0 as usize
}

impl Packed {
    /// A collector's post: the number of dead slots among its main rows, each as (position among
    /// its main rows, slot) in ascending order, then the squares of its spare rows.
    fn encode_announce(&self, c: &Collector, y: &[F]) -> Vec<F> {
        let ell = self.ell;
        let mut marks = Vec::new();
        for (mi, &pos) in c.main.iter().enumerate() {
            for u in 0..ell {
                if y[pos * ell + u] == F(0) {
                    marks.extend(digits(mi));
                    marks.push(F(u as u16));
                }
            }
        }
        let mut out = digits(marks.len() / 3).to_vec();
        out.extend(marks);
        for &pos in &c.spare {
            out.extend_from_slice(&y[pos * ell..(pos + 1) * ell]);
        }
        out
    }

    #[allow(clippy::type_complexity)]
    fn decode_announce(&self, c: &Collector, v: &[F]) -> Option<(Vec<(usize, usize)>, Vec<F>)> {
        let ell = self.ell;
        let count = undigits(*v.first()?, *v.get(1)?);
        if count > c.main.len() * ell || v.len() != 2 + 3 * count + c.spare.len() * ell {
            return None;
        }
        let mut marks = Vec::with_capacity(count);
        for t in v[2..2 + 3 * count].chunks_exact(3) {
            let mark = (undigits(t[0], t[1]), t[2].0 as usize);
            if mark.0 >= c.main.len() || mark.1 >= ell || marks.last().is_some_and(|last| *last >= mark) {
                return None;
            }
            marks.push(mark);
        }
        Some((marks, v[2 + 3 * count..].to_vec()))
    }

    pub fn announced(&self, chain: &Chain) -> Announced {
        let ell = self.ell;
        let mut out = Announced { missing: false, dead: BTreeMap::new(), spare_y: vec![F(1); self.chunks * SPARES * ell], patches: BTreeMap::new(), insufficient: false };
        for c in &self.collectors {
            let decoded = match chain.get(Round::Announce, self.mem[c.king]) {
                Some(PostBody::Fields(v)) => self.decode_announce(c, v),
                _ => None,
            };
            let Some((marks, ys)) = decoded else {
                out.missing = true;
                continue;
            };
            for (mi, u) in marks {
                out.dead.entry(c.rows[c.main[mi]]).or_default().push(u);
            }
            for (si, &pos) in c.spare.iter().enumerate() {
                let row = c.rows[pos];
                let at = (row / ROWS_PER_CHUNK * SPARES + row % ROWS_PER_CHUNK - BITS) * ell;
                out.spare_y[at..at + ell].copy_from_slice(&ys[si * ell..(si + 1) * ell]);
            }
        }
        // Column `u` of chunk `c`: its dead positions, in order, take its live spares, in order.
        let mut next = vec![0usize; self.chunks * ell];
        for (&row, slots) in &out.dead {
            let chunk = row / ROWS_PER_CHUNK;
            for &u in slots {
                let cursor = &mut next[chunk * ell + u];
                let found = (*cursor..SPARES).find_map(|s| crate::canonical_root_inv(out.spare_y[(chunk * SPARES + s) * ell + u]).map(|inv| (s, inv)));
                match found {
                    Some((s, inv)) => {
                        *cursor = s + 1;
                        out.patches.entry(row).or_default().push((u, chunk * ROWS_PER_CHUNK + BITS + s, inv));
                    }
                    None => {
                        *cursor = SPARES;
                        out.insufficient = true;
                    }
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// A member's state
// ---------------------------------------------------------------------------------------------

/// What a member keeps after the erasure step.
#[derive(Clone, Default)]
pub struct Kept {
    /// What it stores per requested key: its shares of the `768 / ell_s` blocks, then its shares
    /// of the randomness behind `z`.
    pub stored: Vec<F>,
    /// Its committed opening: salt, blind share, shares of the rows of `t̂`. Needed until the public
    /// keys are fixed; everything in it is opened to the king anyway.
    pub opening: Vec<F>,
    /// The coin it committed to for the claim check.
    pub claim_coin: [u8; 32],
    /// Per requested key, what it opens the anchor of its stored share with.
    pub openings: Vec<crate::anchor::Opening>,
}

#[derive(Default)]
pub struct PkState {
    /// Extracted shares: per family, per component, one per object.
    pub ext: Vec<Vec<Vec<F>>>,
    /// As a collector: slot values of the squares of its rows.
    coll_y: Vec<F>,
    /// Evaluations of `U` and `C` per row (spare rows: `C` from the posted squares).
    pub u: Vec<F>,
    pub c: Vec<F>,
    /// Shares of the NTT-domain rows of `ŝ` and `ê` (degree `Dc`).
    pub s_hat: Vec<F>,
    pub e_hat: Vec<F>,
    /// As a king of the storage step: the opened tiles.
    tiles_open: Vec<F>,
    pub s_red: Vec<F>,
    pub stored: Vec<F>,
    pub t_hat: Vec<F>,
    pub salt: Vec<F>,
    pub fp_blind: Ext,
    /// From the commit round to the check round: what the anchors of the stored shares are
    /// opened with (then moved into what is kept).
    pub anchor: Vec<crate::anchor::Opening>,
    /// Square check: the pairs entering the current level, their claimed sum, and this member's
    /// masked local products of the level.
    ga: Vec<Ext>,
    gb: Vec<Ext>,
    gz: Ext,
    gs_level: usize,
    /// As a king of a level: the opened products.
    mul_open: Vec<Ext>,
    /// Received `MulReturn` shares across levels, checked at degree `f` in `Round::Check`.
    mul_recv: Vec<F>,
    /// Honest-committer pre-coin linear commitment state from `Round::Commit` to `Round::Check`.
    precoin: Option<crate::ligero::PrecoinState>,
    pub kept: Option<Kept>,
}

impl PkState {
    pub fn rows_held(&self) -> usize {
        self.ext.iter().flatten().map(Vec::len).sum::<usize>() + self.u.len() + self.c.len() + self.s_hat.len() + self.e_hat.len() + self.s_red.len() + self.stored.len() + self.t_hat.len() + self.ga.len() + self.gb.len() + self.mul_recv.len()
    }

    /// Wipe everything but what is kept. Every vector and value of the state is overwritten
    /// before it is dropped: the extracted shares, the rows, the opened tiles, and the state of
    /// the square check (`ga`, `gb`, `gz` are weighted and folded shares of the bit candidates,
    /// `mul_open` a king's opened products, `fp_blind` the blind of the fingerprint).
    pub fn erase(&mut self) {
        let kept = self.kept.take();
        for v in self.ext.iter_mut().flatten() {
            v.zeroize();
        }
        for v in [&mut self.coll_y, &mut self.u, &mut self.c, &mut self.s_hat, &mut self.e_hat, &mut self.tiles_open, &mut self.s_red, &mut self.stored, &mut self.t_hat, &mut self.salt, &mut self.mul_recv] {
            v.zeroize();
        }
        for v in [&mut self.ga, &mut self.gb, &mut self.mul_open] {
            v.zeroize();
        }
        if let Some(mut pc) = self.precoin.take() {
            pc.wipe();
        }
        self.gz.zeroize();
        self.fp_blind.zeroize();
        self.anchor.clear();
        *self = Self { kept, ..Self::default() };
    }

}

fn ext_of(limbs: &[F]) -> Ext {
    let mut e = Ext::ZERO;
    e.0.copy_from_slice(&limbs[..EXT_DEG]);
    e
}

/// Values that are either base-field or extension-field elements (the second factor of the
/// square relation is a base-field share at the first level).
trait Lin: Copy {
    fn comb(weights: &[F], v: &[Self], t: usize, size: usize) -> Self;
    fn mul_ext(self, a: Ext) -> Ext;
}

impl Lin for F {
    fn comb(weights: &[F], v: &[F], t: usize, size: usize) -> F {
        let mut acc = 0u64;
        for (i, w) in weights.iter().enumerate() {
            if let Some(x) = v.get(i * size + t) {
                acc += w.0 as u64 * x.0 as u64;
            }
        }
        F::reduce_u64(acc)
    }
    fn mul_ext(self, a: Ext) -> Ext {
        a.scale(self)
    }
}

impl Lin for Ext {
    fn comb(weights: &[F], v: &[Ext], t: usize, size: usize) -> Ext {
        let mut acc = [0u64; EXT_DEG];
        for (i, w) in weights.iter().enumerate() {
            if let Some(x) = v.get(i * size + t) {
                for (a, limb) in acc.iter_mut().zip(&x.0) {
                    *a += w.0 as u64 * limb.0 as u64;
                }
            }
        }
        Ext(acc.map(F::reduce_u64))
    }
    fn mul_ext(self, a: Ext) -> Ext {
        self * a
    }
}

/// The challenge at which a level of the square check is folded.
pub(crate) fn fold_challenge(coin: &Hash) -> Ext {
    Ext::sample_shake(b"pqtr/mpc/v2/pk-fold", &[coin], 1)[0]
}

/// The Lagrange basis on the points `1 ..= n`, evaluated at `r`.
/// Is `r` one of the points `1..total` of a level's real groups, at which the random pair of
/// the last level (at point `total`) gets weight zero?
pub(crate) fn exposing_challenge(total: usize, r: Ext) -> bool {
    (1..total).any(|i| r == Ext::from_base(F(i as u16)))
}

pub(crate) fn lagrange_at(n: usize, r: Ext) -> Vec<Ext> {
    let pts: Vec<F> = (1..=n).map(|i| F(i as u16)).collect();
    let w = crate::sharing::weights(&pts);
    let diff: Vec<Ext> = pts.iter().map(|&p| r - Ext::from_base(p)).collect();
    let mut out = vec![Ext::ONE; n];
    let mut acc = Ext::ONE;
    for i in 0..n {
        out[i] = acc;
        acc = acc * diff[i];
    }
    acc = Ext::ONE;
    for i in (0..n).rev() {
        out[i] = (out[i] * acc).scale(w[i]);
        acc = acc * diff[i];
    }
    out
}

impl Level {
    /// This member's shares of the products that go through the king, in order of their points.
    fn local_products<B: Lin>(&self, a: &[Ext], b: &[B]) -> Vec<Ext> {
        let (kk, size) = (self.total, self.size);
        let mut out = Vec::with_capacity(self.products());
        for e in 1..2 * kk {
            if e == self.groups {
                continue;
            }
            let mut acc = Ext::ZERO;
            if e <= kk {
                for i in (e - 1) * size..(e * size).min(a.len()) {
                    acc = acc + b[i].mul_ext(a[i]);
                }
            } else {
                let row = &self.lmat[(e - kk - 1) * kk..(e - kk) * kk];
                for t in 0..size {
                    acc = acc + B::comb(row, b, t, size).mul_ext(Ext::comb(row, a, t, size));
                }
            }
            out.push(acc);
        }
        out
    }

    /// Fold the level at `r`: the pairs and the claim of the next level. `h` are this member's
    /// shares of the products that went through the king.
    fn fold<B: Lin>(&self, a: &[Ext], b: &[B], z: Ext, h: &[Ext], r: Ext) -> (Vec<Ext>, Vec<Ext>, Ext) {
        let (kk, size) = (self.total, self.size);
        let li = lagrange_at(kk, r);
        let lam = lagrange_at(2 * kk - 1, r);
        let mut hv = vec![Ext::ZERO; 2 * kk - 1];
        let mut it = h.iter();
        let mut partial = Ext::ZERO;
        for e in 1..2 * kk {
            if e == self.groups {
                continue;
            }
            hv[e - 1] = it.next().copied().unwrap_or(Ext::ZERO);
            if e < self.groups {
                partial = partial + hv[e - 1];
            }
        }
        hv[self.groups - 1] = z - partial;
        let z_next = hv.iter().zip(&lam).fold(Ext::ZERO, |acc, (&h, &l)| acc + h * l);
        let mut a_next = vec![Ext::ZERO; size];
        let mut b_next = vec![Ext::ZERO; size];
        for t in 0..size {
            for (i, &l) in li.iter().enumerate() {
                if let Some(&x) = a.get(i * size + t) {
                    a_next[t] = a_next[t] + x * l;
                    b_next[t] = b_next[t] + b[i * size + t].mul_ext(l);
                }
            }
        }
        (a_next, b_next, z_next)
    }
}

/// The body of a member's opening: salt, blind share, shares of `t̂`.
fn opening_body(salt: &[F], blind: Ext, t_hat: &[F]) -> Vec<F> {
    let mut v = Vec::with_capacity(SEED_LEN + EXT_DEG + t_hat.len());
    v.extend_from_slice(salt);
    v.extend_from_slice(&blind.0);
    v.extend_from_slice(t_hat);
    v
}

pub fn opening_commitment(session: &Hash, who: Pid, body: &[F]) -> Hash {
    let mut bytes = Vec::with_capacity(2 * body.len());
    for x in body {
        bytes.extend_from_slice(&x.0.to_le_bytes());
    }
    sha3_256(&[b"pqtr/mpc/v2/pk-opening", session, &(who as u64).to_le_bytes(), &bytes])
}

impl Packed {
    /// The deal messages of member `i`. Every polynomial is defined by its fixed slots and by the
    /// values of the dealer's streams to the free members of its class; with seeded dealing a
    /// free member gets the seed of its stream once and no shares.
    fn deal(&self, session: &Hash, seed: &[u8; 32], i: usize) -> Vec<(Pid, Vec<F>)> {
        let m = self.m();
        if self.fams.iter().all(|fam| fam.dealer_pos[i].is_none()) {
            return Vec::new();
        }
        let sigma: Vec<Vec<F>> = (0..m).map(|j| Tape::new(session, seed, &[b"deal-stream".as_slice(), &(j as u64).to_le_bytes()].concat()).fields(SEED_LEN)).collect();
        let mut streams: Vec<Tape> = sigma.iter().map(|s| Tape::stream(s)).collect();
        let mut bodies: Vec<Vec<F>> = (0..m).map(|j| if self.sends_seed(i, j) { sigma[j].clone() } else { Vec::new() }).collect();
        let mut def = Vec::new();
        for fam in self.fams.iter().filter(|fam| fam.dealer_pos[i].is_some()) {
            let mut slots: Vec<Vec<F>> = vec![Vec::new(); fam.comps.len()];
            for _ in 0..fam.per {
                for (q, comp) in fam.comps.iter().enumerate() {
                    let cl = &comp.class;
                    def.clear();
                    def.extend(comp.link.iter().map(|&(src, v)| slots[src][v]));
                    for &j in &cl.free {
                        let v = streams[j].field();
                        def.push(v);
                        if !self.prf {
                            bodies[j].push(v);
                        }
                    }
                    let width = cl.degree + 1;
                    if !cl.slot_table.is_empty() {
                        slots[q] = cl.slot_table.chunks_exact(width).map(|row| dot(row, &def)).collect();
                    }
                    for (row, &j) in cl.table.chunks_exact(width).zip(&cl.explicit) {
                        bodies[j].push(dot(row, &def));
                    }
                }
            }
        }
        bodies.into_iter().enumerate().filter(|(_, b)| !b.is_empty()).map(|(j, b)| (self.mem[j], b)).collect()
    }

    /// Read the deals and extract. Returns the shares and whether some deal was missing or malformed.
    fn receive_deals(&self, j: usize, inbox: &BTreeMap<Pid, Vec<F>>) -> (Vec<Vec<Vec<F>>>, bool) {
        let m = self.m();
        let mut complaint = false;
        // raw[family][component][object * dealers + dealer]
        let mut raw: Vec<Vec<Vec<F>>> = self
            .fams
            .iter()
            .map(|fam| fam.comps.iter().map(|c| if c.class.role[j] == 0 { Vec::new() } else { vec![F(0); fam.per * fam.dealers.len()] }).collect())
            .collect();
        for i in 0..m {
            let expected = self.deal_len(i, j);
            if expected == 0 {
                continue;
            }
            let Some(body) = inbox.get(&self.mem[i]).filter(|b| b.len() == expected) else {
                complaint = true;
                continue;
            };
            let mut off = 0;
            let mut stream = None;
            if self.sends_seed(i, j) {
                stream = Some(Tape::stream(&body[..SEED_LEN]));
                off = SEED_LEN;
            }
            for (fi, fam) in self.fams.iter().enumerate() {
                let Some(di) = fam.dealer_pos[i] else { continue };
                let nd = fam.dealers.len();
                for obj in 0..fam.per {
                    for (q, comp) in fam.comps.iter().enumerate() {
                        let v = match (comp.class.role[j], stream.as_mut()) {
                            (0, _) => continue,
                            (1, Some(s)) => s.field(),
                            _ => {
                                off += 1;
                                body[off - 1]
                            }
                        };
                        raw[fi][q][obj * nd + di] = v;
                    }
                }
            }
        }
        let ext = self
            .fams
            .iter()
            .zip(raw)
            .map(|(fam, comps)| {
                let nd = fam.dealers.len();
                comps
                    .into_iter()
                    .map(|col| {
                        let mut out = Vec::with_capacity(col.len() / nd * fam.k);
                        for batch in col.chunks_exact(nd) {
                            out.extend(fam.vmat.chunks_exact(nd).map(|row| dot(row, batch)));
                        }
                        out.truncate(if col.is_empty() { 0 } else { fam.count });
                        out
                    })
                    .collect()
            })
            .collect();
        (ext, complaint)
    }
}

/// One round of a member's program in a packed session.
pub(crate) fn step(party: &mut Party<'_>, pk: &Packed, round: Round, inbox: &(dyn Fn(Round) -> BTreeMap<Pid, Vec<F>> + Sync), chain: &Chain) -> Outgoing {
    let Some(me) = pk.index_of(party.me) else { return Outgoing::default() };
    if round == Round::Erase {
        // The wait Δ: on seeing the check round final and passed, erase all but what is kept.
        if party.plan.check_passed(chain) && party.pk.as_ref().is_some_and(|st| st.kept.is_some()) {
            party.erase();
        }
        return Outgoing::default();
    }
    let session = party.plan.session;
    let (ell, ell_s, m) = (pk.ell, pk.ell_s, pk.m());
    let mut p2p: Vec<(Pid, Vec<F>)> = Vec::new();
    let mut post = None;
    let mut complaint = false;
    let st = party.pk.get_or_insert_with(Default::default);
    let inv2 = F(2).inv();
    // Take the message of an expected sender; a missing or malformed one is a complaint and counts as zeros.
    let take = |inb: &mut BTreeMap<Pid, Vec<F>>, j: usize, len: usize, complaint: &mut bool| -> Vec<F> {
        match inb.remove(&pk.mem[j]) {
            Some(body) if body.len() == len => body,
            _ => {
                *complaint = true;
                vec![F(0); len]
            }
        }
    };
    let read = |round: Round, senders: &[usize], len: usize, complaint: &mut bool| -> Vec<Vec<F>> {
        let mut inb = inbox(round);
        senders.iter().map(|&j| take(&mut inb, j, len, complaint)).collect()
    };
    match round {
        Round::Deal => p2p = pk.deal(&session, &party.seed, me),
        Round::Square => {
            let (ext, bad) = pk.receive_deals(me, &inbox(Round::Deal));
            st.ext = ext;
            complaint |= bad;
            for (ci, c) in pk.collectors.iter().enumerate() {
                if !c.basis.contains(&me) {
                    continue;
                }
                let x = &st.ext[FX][0];
                let r = &st.ext[FMASK + ci][0];
                let body = c.rows.iter().zip(r).map(|(&row, &r)| x[row] * x[row] + pk.z[me] * r).collect();
                p2p.push((pk.mem[c.king], body));
            }
        }
        Round::Announce => {
            if let Some(c) = pk.collectors.iter().find(|c| c.king == me) {
                let msgs = read(Round::Square, &c.basis, c.rows.len(), &mut complaint);
                let mut y = vec![F(0); c.rows.len() * ell];
                let mut col = vec![F(0); c.basis.len()];
                for pos in 0..c.rows.len() {
                    col.iter_mut().zip(&msgs).for_each(|(v, msg)| *v = msg[pos]);
                    for (u, row) in c.open.chunks_exact(c.basis.len()).enumerate() {
                        y[pos * ell + u] = dot(row, &col);
                    }
                }
                post = Some(PostBody::Fields(pk.encode_announce(c, &y)));
                st.coll_y = y;
            }
        }
        Round::Roots => {
            if let Some(c) = pk.collectors.iter().find(|c| c.king == me) {
                // Slot values of U and C per main row: 1/c and c for the canonical root c of y,
                // both 0 on a dead slot. (A non-residue cannot come from honest senders; any fixed
                // value will do, the square check fails.)
                let mut bodies: Vec<Vec<F>> = vec![Vec::with_capacity(2 * c.main.len()); m];
                let mut uv = vec![F(0); ell];
                let mut cv = vec![F(0); ell];
                for &pos in &c.main {
                    for u in 0..ell {
                        let y = st.coll_y.get(pos * ell + u).copied().unwrap_or(F(0));
                        (uv[u], cv[u]) = if y == F(0) {
                            (F(0), F(0))
                        } else {
                            let inv = crate::canonical_root_inv(y).unwrap_or(F(1));
                            (inv, inv.inv())
                        };
                    }
                    for (j, body) in bodies.iter_mut().enumerate() {
                        let e = &pk.e[j * ell..(j + 1) * ell];
                        body.push(dot(e, &uv));
                        body.push(dot(e, &cv));
                    }
                }
                p2p = bodies.into_iter().enumerate().map(|(j, b)| (pk.mem[j], b)).collect();
            }
        }
        Round::TSend => {
            let ann = pk.announced(chain);
            complaint |= ann.missing;
            let e_me = &pk.e[me * ell..(me + 1) * ell];
            st.u = vec![F(0); pk.rows];
            st.c = vec![F(0); pk.rows];
            let mut roots = inbox(Round::Roots);
            for c in &pk.collectors {
                let body = take(&mut roots, c.king, 2 * c.main.len(), &mut complaint);
                for (mi, &pos) in c.main.iter().enumerate() {
                    st.u[c.rows[pos]] = body[2 * mi];
                    st.c[c.rows[pos]] = body[2 * mi + 1];
                }
                // Spare rows: C is the interpolant of the canonical roots of the posted squares.
                for &pos in &c.spare {
                    let row = c.rows[pos];
                    let at = (row / ROWS_PER_CHUNK * SPARES + row % ROWS_PER_CHUNK - BITS) * ell;
                    let roots: Vec<F> = ann.spare_y[at..at + ell].iter().map(|&y| if y == F(0) { F(0) } else { crate::canonical_root_inv(y).map_or(F(1), F::inv) }).collect();
                    st.c[row] = dot(e_me, &roots);
                }
            }
            let x = &st.ext[FX][0];
            let (mut s_hat, mut e_hat) = (Vec::with_capacity(pk.chunks * COEF), Vec::with_capacity(pk.chunks * COEF));
            for chunk in 0..pk.chunks {
                let bit = |b: usize| -> F {
                    let row = chunk * ROWS_PER_CHUNK + b;
                    // (U x + A) / 2, A the interpolant of the live slots; a dead slot takes the
                    // bit of its spare row, moved there by the unit interpolant of the slot.
                    let mut live = F(1);
                    let mut patch = F(0);
                    if let Some(slots) = ann.dead.get(&row) {
                        live = slots.iter().fold(live, |a, &u| a - e_me[u]);
                        for &(u, spare, root_inv) in ann.patches.get(&row).map_or(&[][..], |v| &v[..]) {
                            patch = patch + e_me[u] * (root_inv * x[spare] + F(1));
                        }
                    }
                    (st.u[row] * x[row] + live + patch) * inv2
                };
                let mut se: Vec<F> = (0..2 * COEF).map(|i| bit(4 * i) + bit(4 * i + 1) - bit(4 * i + 2) - bit(4 * i + 3)).collect();
                ring::ntt(&mut se);
                s_hat.extend_from_slice(&se[..COEF]);
                e_hat.extend_from_slice(&se[COEF..]);
            }
            for k in &pk.tkings {
                if !k.basis.contains(&me) {
                    continue;
                }
                let mut body = Vec::with_capacity(k.tiles.len() * ell_s);
                for &tile in &k.tiles {
                    let base = tile / pk.tpc * COEF + tile % pk.tpc * ell_s;
                    body.extend((0..ell_s).map(|r| s_hat[base + r] + st.ext[FTILE][r][tile]));
                }
                p2p.push((pk.mem[k.king], body));
            }
            st.s_hat = s_hat;
            st.e_hat = e_hat;
        }
        Round::TReturn => {
            if let Some(k) = pk.tkings.iter().find(|k| k.king == me) {
                let msgs = read(Round::TSend, &k.basis, k.tiles.len() * ell_s, &mut complaint);
                let mut bodies: Vec<Vec<F>> = vec![Vec::with_capacity(k.tiles.len() * (ell_s + ell)); m];
                let mut col = vec![F(0); k.basis.len()];
                let mut w = vec![F(0); ell_s * ell];
                let mut column = vec![F(0); ell_s];
                for ti in 0..k.tiles.len() {
                    for r in 0..ell_s {
                        col.iter_mut().zip(&msgs).for_each(|(v, msg)| *v = msg[ti * ell_s + r]);
                        for (u, row) in k.open.chunks_exact(k.basis.len()).enumerate() {
                            w[r * ell + u] = dot(row, &col);
                        }
                    }
                    for (j, body) in bodies.iter_mut().enumerate() {
                        // The rows again (their interpolants on the slots), then the columns.
                        let e = &pk.e[j * ell..(j + 1) * ell];
                        body.extend(w.chunks_exact(ell).map(|row| dot(e, row)));
                        let es = &pk.e_s[j * ell_s..(j + 1) * ell_s];
                        for key in 0..ell {
                            column.iter_mut().enumerate().for_each(|(r, v)| *v = w[r * ell + key]);
                            body.push(dot(es, &column));
                        }
                    }
                }
                p2p = bodies.into_iter().enumerate().map(|(j, b)| (pk.mem[j], b)).collect();
            }
        }
        Round::Commit => {
            st.s_red = vec![F(0); pk.chunks * COEF];
            st.stored = vec![F(0); pk.chunks * ell * pk.tpc];
            let mut returned = inbox(Round::TReturn);
            for k in &pk.tkings {
                let body = take(&mut returned, k.king, k.tiles.len() * (ell_s + ell), &mut complaint);
                for (ti, &tile) in k.tiles.iter().enumerate() {
                    let (chunk, tau) = (tile / pk.tpc, tile % pk.tpc);
                    let part = &body[ti * (ell_s + ell)..(ti + 1) * (ell_s + ell)];
                    for r in 0..ell_s {
                        st.s_red[chunk * COEF + tau * ell_s + r] = part[r] - st.ext[FTILE][ell_s + r][tile];
                    }
                    for key in 0..ell {
                        st.stored[(chunk * ell + key) * pk.tpc + tau] = part[ell_s + key] - st.ext[FTILE][2 * ell_s + key][tile];
                    }
                }
            }
            // t̂ = Â ∘ ŝ + ê with ŝ at degree D, then re-randomised by Z r.
            let e_me = &pk.e[me * ell..(me + 1) * ell];
            let mut t_hat = Vec::with_capacity(pk.chunks * COEF);
            let mut column = vec![F(0); ell];
            for chunk in 0..pk.chunks {
                let mats = &pk.matrices[chunk * ell..(chunk + 1) * ell];
                let mut pa = [[F(0); 256]; 9];
                for (entry, poly) in pa.iter_mut().enumerate() {
                    for (coef, v) in poly.iter_mut().enumerate() {
                        column.iter_mut().zip(mats).for_each(|(c, mat)| *c = mat.0[entry][coef]);
                        *v = dot(e_me, &column);
                    }
                }
                let s = &st.s_red[chunk * COEF..(chunk + 1) * COEF];
                let mut t: Vec<F> = (0..COEF).map(|i| st.e_hat[chunk * COEF + i] + pk.z[me] * st.ext[FTM][0][chunk * COEF + i]).collect();
                for (i, row) in t.chunks_exact_mut(256).enumerate() {
                    for (j, b) in s.chunks_exact(256).enumerate() {
                        let a = &pa[3 * i + j];
                        for k in (0..256).step_by(2) {
                            let gamma = ring::base_gamma(k / 2);
                            row[k] = row[k] + a[k] * b[k] + gamma * a[k + 1] * b[k + 1];
                            row[k + 1] = row[k + 1] + a[k] * b[k + 1] + a[k + 1] * b[k];
                        }
                    }
                }
                t_hat.extend(t);
            }
            st.t_hat = t_hat;
            st.salt = Tape::new(&session, &party.seed, b"opening-salt").fields(SEED_LEN);
            st.fp_blind = ext_of(&st.ext[FFP][0]);
            let mut commits = vec![opening_commitment(&session, party.me, &opening_body(&st.salt, st.fp_blind, &st.t_hat))];
            commits.extend((0..=pk.claim_coin()).map(|i| coin_commitment(&session, party.me, i, &coin_value(&session, &party.seed, i))));
            // The anchors of the stored shares, which are fixed now: a leaf per requested key.
            let mut tape = Tape::new(&session, &party.seed, b"anchor-salt");
            let parts: Vec<([u8; 32], Ext)> = (0..pk.keys).map(|b| (tape.bytes32(), ext_of(&st.ext[FANCHOR][0][b * EXT_DEG..]))).collect();
            let leaves = parts.iter().enumerate().map(|(b, (salt, mask))| crate::anchor::leaf(&session, party.me, b, salt, *mask, &pk.stored_share(st, b))).collect();
            let tree = pqtr_core::merkle::Tree::new(leaves).expect("at least one key");
            commits.push(tree.root());
            st.anchor = parts.into_iter().enumerate().map(|(b, (salt, mask))| crate::anchor::Opening { mask, salt, path: tree.path(b as u32).expect("a leaf per key") }).collect();
            let mut witness = pk.precoin_witness(st);
            let (precoin_root, precoin_state) = crate::ligero::PrecoinState::commit(&session, party.me, &party.seed, &witness);
            witness.zeroize();
            commits.push(precoin_root);
            st.precoin = Some(precoin_state);
            post = Some(PostBody::Commits(commits));
        }
        // The coin of the claim check belongs to the opening: only a party that has erased reveals it.
        Round::Coin(i) if i == pk.claim_coin() => {
            if party.erased && !pk.benched.contains(&me) {
                post = st.kept.as_ref().map(|k| PostBody::Reveal(k.claim_coin));
            }
        }
        Round::Coin(i) => post = Some(PostBody::Reveal(coin_value(&session, &party.seed, i))),
        Round::MulSend(l) => {
            if gs_advance(pk, st, l as usize, inbox, chain, party.plan, &mut complaint) {
                let lv = &pk.levels[l as usize];
                if lv.basis.contains(&me) {
                    let local = if l == 0 { lv.local_products(&st.ga, &st.ext[FX][0][..pk.rows]) } else { lv.local_products(&st.ga, &st.gb) };
                    let dbl = &st.ext[pk.fam_dbl(l as usize)][1];
                    let body = local.iter().enumerate().flat_map(|(e, &p)| (p + ext_of(&dbl[e * EXT_DEG..])).0).collect();
                    p2p.push((pk.mem[lv.king], body));
                }
            }
        }
        Round::MulReturn(l) => {
            let lv = &pk.levels[l as usize];
            if lv.king == me {
                let np = lv.products();
                let msgs = read(Round::MulSend(l), &lv.basis, np * EXT_DEG, &mut complaint);
                let shares: Vec<Vec<Ext>> = msgs.iter().map(|b| b.chunks_exact(EXT_DEG).map(ext_of).collect()).collect();
                let mut bodies: Vec<Vec<F>> = vec![Vec::with_capacity(np * EXT_DEG); m];
                let mut col = vec![Ext::ZERO; lv.basis.len()];
                st.mul_open.clear();
                for e in 0..np {
                    col.iter_mut().zip(&shares).for_each(|(v, s)| *v = s[e]);
                    let w: Vec<Ext> = lv.open.chunks_exact(lv.basis.len()).map(|row| dot_base_ext(row, &col)).collect();
                    for (j, body) in bodies.iter_mut().enumerate() {
                        body.extend(dot_base_ext(&pk.e[j * ell..(j + 1) * ell], &w).0);
                    }
                    st.mul_open.extend(w);
                }
                p2p = bodies.into_iter().enumerate().map(|(j, b)| (pk.mem[j], b)).collect();
            }
        }
        // Nothing is opened in a session whose last fold would show an unblinded pair.
        Round::Check if pk.fold_exposes(party.plan, chain) => {}
        Round::Check => {
            let last = pk.levels.len();
            if gs_advance(pk, st, last, inbox, chain, party.plan, &mut complaint)
                && let Ok(coin) = public_coin(party.plan, chain, 0)
            {
                let p0 = pk.pub0(&coin);
                let ann = pk.announced(chain);
                let e_me = &pk.e[me * ell..(me + 1) * ell];
                // Public data: U and C have degree < ell; on the slots U C is 1 where the row is
                // live and C is 0 where it is dead.
                let (mut p1, mut p2) = (Ext::ZERO, Ext::ZERO);
                for row in (0..pk.rows).filter(|&r| !Packed::is_spare(r)) {
                    let (u, c) = (st.u[row], st.c[row]);
                    let dead = ann.dead.get(&row).map_or(F(0), |slots| slots.iter().fold(F(0), |a, &s| a + e_me[s]));
                    let g = &p0.g[4 * row..4 * row + 4];
                    p1 = p1 + g[0].scale(u) + g[1].scale(c);
                    p2 = p2 + g[2].scale(u * c - (F(1) - dead)) + g[3].scale(c * dead);
                }
                // Storage step: the rows as sent, the rows as reduced, the stored columns, each
                // with rank-one weights per tile and blinded by a tile that nothing else uses.
                let blind = |comp: usize| -> Ext { Ext(std::array::from_fn(|limb| st.ext[FTILE][comp][pk.tiles + limb])) };
                let combine = |weights: &[Ext], value: &dyn Fn(usize, usize) -> F, blind_base: usize| -> Ext {
                    let mut acc = Ext::ZERO;
                    for (tile, &tau) in p0.tau.iter().enumerate() {
                        let inner = weights.iter().enumerate().fold(Ext::ZERO, |a, (i, w)| a + w.scale(value(tile, i)));
                        acc = acc + inner * tau;
                    }
                    weights.iter().enumerate().fold(acc, |a, (i, &w)| a + w * blind(blind_base + i))
                };
                let row_at = |tile: usize, r: usize| tile / pk.tpc * COEF + tile % pk.tpc * ell_s + r;
                let phi_in = combine(&p0.theta, &|tile, r| st.s_hat[row_at(tile, r)], 0);
                let phi_red = combine(&p0.theta, &|tile, r| st.s_red[row_at(tile, r)], ell_s);
                let phi_out = combine(&p0.psi, &|tile, key| st.stored[(tile / pk.tpc * ell + key) * pk.tpc + tile % pk.tpc], 2 * ell_s);
                // Fingerprint of the committed shares of t̂.
                let phi_fp = st.t_hat.iter().zip(&p0.eta).fold(st.fp_blind, |a, (&t, eta)| a + eta.scale(t));
                // The randomness behind `z`: a blinded combination of its sharings, to be of degree `f`.
                let zr = &st.ext[FZ][0];
                let phi_z = zr.iter().zip(&p0.zeta).fold(ext_of(&zr[p0.zeta.len()..]), |a, (&r, zeta)| a + zeta.scale(r));
                let mut values = vec![p1, p2, phi_in, phi_red, phi_out, phi_fp, st.ga[0], st.gb[0], st.gz, phi_z];
                // The anchors: per requested key, the fingerprint of the stored share it committed to.
                let len = pk.tpc + crate::release::Z_ELEMS;
                for (b, opening) in st.anchor.iter().enumerate() {
                    values.push(crate::anchor::fingerprint(&crate::anchor::rho(&coin, b, len), &pk.stored_share(st, b), opening.mask));
                }
                let proof = pk.open_precoin(party.plan, chain, party.me, st, &values);
                post = Some(PostBody::Check { values, complaint: party.complaint | complaint, proof: proof.map(Box::new) });
                // What survives the erasure step: per requested key, its blocks and its shares of `r`.
                st.kept = Some(Kept {
                    stored: (0..pk.keys).flat_map(|key| pk.stored_share(st, key)).collect(),
                    openings: std::mem::take(&mut st.anchor),
                    opening: opening_body(&st.salt, st.fp_blind, &st.t_hat),
                    claim_coin: coin_value(&session, &party.seed, pk.claim_coin()),
                });
            }
        }
        // Nothing of the opening leaves a party that has not erased.
        Round::OSend | Round::KingPost | Round::Claim | Round::ChainOpen if !party.erased => {}
        // A benched member posts its opening on the chain, where everyone checks it; its coin
        // and its confirmation are not asked for.
        Round::OSend if pk.benched.contains(&me) => post = st.kept.as_ref().map(|k| PostBody::Fields(k.opening.clone())),
        Round::Claim if pk.benched.contains(&me) => {}
        // Its opening is on the chain already if it posted it in `OSend`.
        Round::ChainOpen if pk.benched.contains(&me) && chain.posted(Round::OSend, party.me) => {}
        Round::OSend => {
            if let Some(k) = &st.kept {
                p2p.push((pk.mem[pk.open_king], k.opening.clone()));
            }
        }
        Round::KingPost => {
            if pk.open_king == me {
                // The openings sent to the king, and those the benched members posted.
                let msgs = inbox(Round::OSend);
                let sent = |j: usize| if pk.benched.contains(&j) { chain.get(Round::OSend, pk.mem[j]).and_then(|post| if let PostBody::Fields(b) = post { Some(b) } else { None }) } else { msgs.get(&pk.mem[j]) };
                let valid: Vec<(usize, &Vec<F>)> = (0..m).filter_map(|j| sent(j).filter(|b| pk.opening_is_authentic(party.plan, chain, j, b)).map(|b| (j, b))).take(pk.dc + 1).collect();
                if let Some(t) = pk.interpolate_openings(&valid) {
                    post = Some(PostBody::Fields(t));
                }
            }
        }
        Round::Claim => {
            if let (Some(k), Ok(coin)) = (&st.kept, pk.claim_coin_value(party.plan, chain)) {
                let eta = pk.eta2(&coin);
                let chi = k.opening[SEED_LEN + EXT_DEG..].iter().zip(&eta).fold(Ext::ZERO, |a, (&t, e)| a + e.scale(t));
                post = Some(PostBody::Check { values: vec![chi], complaint: false, proof: None });
            }
        }
        Round::ChainOpen => post = st.kept.as_ref().map(|k| PostBody::Fields(k.opening.clone())),
        _ => {}
    }
    party.complaint |= complaint;
    Outgoing { p2p, post, ..Outgoing::default() }
}

fn coin_value(session: &Hash, seed: &[u8; 32], index: u8) -> [u8; 32] {
    Tape::new(session, seed, &[b"pk-coin".as_slice(), &[index]].concat()).bytes32()
}

/// Bring the square check to the start of level `level` (or, for `level = levels`, to its three
/// final openings): set up the pairs from coin 0, or fold the level before with its coin. Returns
/// false if a coin it needs is not on the chain.
#[allow(clippy::too_many_arguments)]
fn gs_advance(pk: &Packed, st: &mut PkState, level: usize, inbox: &(dyn Fn(Round) -> BTreeMap<Pid, Vec<F>> + Sync), chain: &Chain, plan: &Plan, complaint: &mut bool) -> bool {
    if level == 0 {
        let Ok(coin) = public_coin(plan, chain, 0) else { return false };
        let p0 = pk.pub0(&coin);
        let x = &st.ext[FX][0];
        // Claim: sum of gamma x^2 equals sum of gamma C^2 on every slot. The right-hand side is a
        // public polynomial of degree 2 ell - 2 <= D, of which each member holds one evaluation.
        st.ga = p0.gamma.iter().zip(x).map(|(g, &x)| g.scale(x)).collect();
        st.gz = p0.gamma.iter().zip(&st.c).fold(Ext::ZERO, |a, (g, &c)| a + g.scale(c * c));
        st.gs_level = 0;
        return true;
    }
    if st.gs_level + 1 != level || st.ga.is_empty() {
        return st.gs_level == level && !st.ga.is_empty();
    }
    let Ok(coin) = public_coin(plan, chain, level as u8) else { return false };
    let r = fold_challenge(&coin);
    let lv = &pk.levels[level - 1];
    // Shares of the reduced products: what the king returned minus the degree-D half of the double sharing.
    let np = lv.products();
    let body = match inbox(Round::MulReturn(level as u8 - 1)).remove(&pk.mem[lv.king]) {
        Some(b) if b.len() == np * EXT_DEG => b,
        _ => {
            *complaint = true;
            vec![F(0); np * EXT_DEG]
        }
    };
    st.mul_recv.extend_from_slice(&body);
    let dbl = &st.ext[pk.fam_dbl(level - 1)][0];
    let h: Vec<Ext> = (0..np).map(|e| ext_of(&body[e * EXT_DEG..]) - ext_of(&dbl[e * EXT_DEG..])).collect();
    let (a, b, z) = if level == 1 { lv.fold(&st.ga, &st.ext[FX][0][..pk.rows], st.gz, &h, r) } else { lv.fold(&st.ga, &st.gb, st.gz, &h, r) };
    (st.ga, st.gb, st.gz) = (a, b, z);
    st.gs_level = level;
    // The last level also takes the random pair, as one more group.
    if level + 1 == pk.levels.len() {
        let x = &st.ext[FX][0];
        st.ga.push(ext_of(&x[pk.rows..]));
        st.gb.push(ext_of(&x[pk.rows + EXT_DEG..]));
    }
    true
}

// ---------------------------------------------------------------------------------------------
// What everyone computes from the chain
// ---------------------------------------------------------------------------------------------

/// The one way a posted polynomial is read: if the values `ys` at the member points `xs` lie on
/// one polynomial of degree at most `d`, its values at `targets`. `d` must not exceed
/// `honest`, the degree that the honest members' shares alone determine (`members - t - 1`);
/// anything above that is not evidence and is refused here.
pub fn opened(xs: &[F], ys: &[Ext], d: usize, honest: usize, targets: &[F]) -> Option<Vec<Ext>> {
    assert!(d <= honest, "a polynomial of degree {d} > {honest} is not fixed by the honest shares");
    if xs.len() < d + 1 || ys.len() != xs.len() {
        return None;
    }
    let mut all = targets.to_vec();
    all.extend_from_slice(&xs[d + 1..]);
    let m = interpolate(&xs[..d + 1], &all);
    let mut out = Vec::with_capacity(targets.len());
    for (i, row) in m.chunks_exact(d + 1).enumerate() {
        let v = dot_base_ext(row, &ys[..d + 1]);
        if i < targets.len() {
            out.push(v);
        } else if v != ys[d + 1 + i - targets.len()] {
            return None;
        }
    }
    Some(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackedCheck {
    /// `U` or `C` is not of degree `< ell`.
    RootDegree,
    /// `U C` is not the row's live mask on the slots, or `C` is not zero on a dead slot.
    RootProduct,
    /// Some `x^2` is not `C^2`, or a sharing of the square check is not of degree `D`.
    Squares,
    /// The reduced rows or the stored blocks are not the checked rows, or not of their degree.
    Storage,
    /// The committed shares of `t̂` do not lie on one polynomial of degree `Dc`.
    Fingerprint,
    /// Some sharing of the randomness behind `z` is not of degree `f`.
    Randomness,
    /// A validator's check values do not open its pre-coin linear commitment (`Round::Commit`).
    PrecoinBinding,
}

/// The ten posted values per member, the fingerprint of each key's anchor, and each member's
/// pre-coin linear commitment opening, checked.
pub fn check_values(plan: &Plan, pk: &Packed, chain: &Chain) -> Result<(), crate::protocol::CheckFailure> {
    use crate::protocol::CheckFailure;
    let mut cols: Vec<Vec<Ext>> = vec![Vec::with_capacity(pk.m()); 10 + pk.keys];
    let mut proofs: Vec<(&[Ext], &crate::ligero::PrecoinOpening)> = Vec::with_capacity(pk.m());
    for &p in &pk.mem {
        match chain.get(Round::Check, p) {
            Some(PostBody::Check { complaint: true, .. }) => return Err(CheckFailure::Complaint(p)),
            Some(PostBody::Check { values, proof: Some(pr), .. }) if values.len() == 10 + pk.keys => {
                cols.iter_mut().zip(values).for_each(|(c, &v)| c.push(v));
                proofs.push((values, pr));
            }
            _ => return Err(CheckFailure::Missing(p)),
        }
    }
    let Ok(coin) = public_coin(plan, chain, 0) else { return Err(CheckFailure::Missing(pk.mem[0])) };
    let p0 = pk.pub0(&coin);
    let honest = pk.m() - pk.t - 1;
    let open = |i: usize, d: usize, slots: usize| opened(&pk.alpha, &cols[i], d, honest, &pk.beta[..slots]);
    let fail = |c: PackedCheck| Err(CheckFailure::Packed(c));
    if open(0, pk.ell - 1, 0).is_none() {
        return fail(PackedCheck::RootDegree);
    }
    if !open(1, 2 * pk.ell - 2, pk.ell).is_some_and(|s| s.iter().all(Ext::is_zero)) {
        return fail(PackedCheck::RootProduct);
    }
    match (open(6, pk.d, pk.ell), open(7, pk.d, pk.ell), open(8, pk.d, pk.ell)) {
        (Some(a), Some(b), Some(c)) if a.iter().zip(&b).zip(&c).all(|((&a, &b), &c)| a * b == c) => {}
        _ => return fail(PackedCheck::Squares),
    }
    match (open(2, pk.dc, pk.ell), open(3, pk.d, pk.ell), open(4, pk.ds, pk.ell_s)) {
        (Some(rows), Some(reduced), Some(columns)) => {
            let by_columns = rows.iter().zip(&p0.psi).fold(Ext::ZERO, |a, (&v, &w)| a + v * w);
            let by_rows = columns.iter().zip(&p0.theta).fold(Ext::ZERO, |a, (&v, &w)| a + v * w);
            if rows != reduced || by_columns != by_rows {
                return fail(PackedCheck::Storage);
            }
        }
        _ => return fail(PackedCheck::Storage),
    }
    if open(5, pk.dc, 0).is_none() {
        return fail(PackedCheck::Fingerprint);
    }
    if open(9, pk.f, 0).is_none() {
        return fail(PackedCheck::Randomness);
    }
    // The anchors: the fingerprints of each key lie on one polynomial of the stored degree.
    for key in 0..pk.keys {
        if open(10 + key, pk.ds, 0).is_none() {
            return Err(CheckFailure::Anchor { key });
        }
    }
    // Extra degree checks (`phi_dbl` at degree D, `phi_mr` at unique-decoding degree f) and
    // honest-committer pre-coin linear commitment verification for every member.
    if proofs.iter().any(|(_, pr)| pr.extra.len() != 2) {
        return fail(PackedCheck::PrecoinBinding);
    }
    let dbl_col: Vec<Ext> = proofs.iter().map(|(_, pr)| pr.extra[0]).collect();
    let mr_col: Vec<Ext> = proofs.iter().map(|(_, pr)| pr.extra[1]).collect();
    if opened(&pk.alpha, &dbl_col, pk.d, honest, &[]).is_none() {
        return fail(PackedCheck::Squares);
    }
    if opened(&pk.alpha, &mr_col, pk.f, honest, &[]).is_none() {
        return fail(PackedCheck::Squares);
    }
    let Some(coins) = pk.all_check_coins(plan, chain) else {
        return fail(PackedCheck::PrecoinBinding);
    };
    let transcript = pk.precoin_transcript(&plan.session, &coins);
    for (&who, (values, pr)) in pk.mem.iter().zip(&proofs) {
        let Some(root) = pk.precoin_root(chain, who) else {
            return fail(PackedCheck::PrecoinBinding);
        };
        let bound = pk.bound_check_slice(values, pr.extra[0]);
        let rho = crate::ligero::binding_weights(&plan.session, who, &root, &transcript, &bound);
        let target = bound.iter().zip(&rho).fold(Ext::ZERO, |a, (&v, &r)| a + v * r);
        let coeffs = pk.precoin_coeffs(&coins, &rho);
        if !crate::ligero::verify_opening(
            &plan.session,
            who,
            &root,
            &transcript,
            &bound,
            target,
            &coeffs,
            pr,
        ) {
            return fail(PackedCheck::PrecoinBinding);
        }
    }
    Ok(())
}

impl Packed {
    /// A member's stored share of requested key `key`: its shares of the key's blocks, then of
    /// the randomness behind `z`. What it keeps, anchors and releases.
    pub(crate) fn stored_share(&self, st: &PkState, key: usize) -> Vec<F> {
        let z = crate::release::Z_ELEMS;
        st.stored[key * self.tpc..(key + 1) * self.tpc].iter().chain(&st.ext[FZ][0][key * z..(key + 1) * z]).copied().collect()
    }

    /// The anchors of the requested keys of a session whose checks passed, from the chain: each
    /// member's root (the last of its commitments) and fingerprint (its check values after the
    /// first ten).
    pub(crate) fn anchors(&self, plan: &Plan, chain: &Chain, coin: Hash) -> Vec<crate::anchor::KeyAnchor> {
        let n = plan.points.len();
        (0..self.keys)
            .map(|b| crate::anchor::KeyAnchor {
                header: crate::anchor::AnchorHeader { session: plan.session, coin, key: b as u32, keys: self.keys as u32, n: n as u32, offset: Vec::new() },
                records: (0..n)
                    .map(|p| {
                        self.index_of(p)?;
                        let root = match chain.get(Round::Commit, p) {
                            Some(PostBody::Commits(c)) if c.len() == self.claim_coin() as usize + 4 => c[self.claim_coin() as usize + 2],
                            _ => return None,
                        };
                        match chain.get(Round::Check, p) {
                            Some(PostBody::Check { values, .. }) => values.get(10 + b).map(|&fp| (root, fp)),
                            _ => None,
                        }
                    })
                    .collect(),
            })
            .collect()
    }

    /// Is `body` the opening member `j` committed to, with the shares that its posted fingerprint
    /// (a point of a polynomial that the check found to be of degree `Dc`) speaks for?
    pub fn opening_is_authentic(&self, plan: &Plan, chain: &Chain, j: usize, body: &[F]) -> bool {
        let who = self.mem[j];
        if body.len() != SEED_LEN + EXT_DEG + self.chunks * COEF || body.iter().any(|x| x.0 >= crate::field::Q) {
            return false;
        }
        let committed = matches!(chain.get(Round::Commit, who), Some(PostBody::Commits(c)) if c.first() == Some(&opening_commitment(&plan.session, who, body)));
        let (Some(PostBody::Check { values, .. }), Ok(coin)) = (chain.get(Round::Check, who), public_coin(plan, chain, 0)) else { return false };
        let p0 = self.pub0(&coin);
        let fp = body[SEED_LEN + EXT_DEG..].iter().zip(&p0.eta).fold(ext_of(&body[SEED_LEN..]), |a, (&t, eta)| a + eta.scale(t));
        committed && values.get(5) == Some(&fp)
    }

    /// The slot values of every row of `t̂` (row-major) from `Dc + 1` openings.
    fn interpolate_openings(&self, openings: &[(usize, &Vec<F>)]) -> Option<Vec<F>> {
        if openings.len() < self.dc + 1 {
            return None;
        }
        let pts: Vec<F> = openings.iter().map(|&(j, _)| self.alpha[j]).collect();
        let mat = interpolate(&pts, &self.beta);
        let rows = self.chunks * COEF;
        let mut out = Vec::with_capacity(rows * self.ell);
        let mut col = vec![F(0); openings.len()];
        for r in 0..rows {
            col.iter_mut().zip(openings).for_each(|(v, (_, b))| *v = b[SEED_LEN + EXT_DEG + r]);
            out.extend(mat.chunks_exact(openings.len()).map(|row| dot(row, &col)));
        }
        Some(out)
    }

    /// The king's posted `t̂`, if the opening confirmed it: enough members take part
    /// ([`Packed::enough_take_part`]: `t + Dc + 1`, counting the benched members whose authentic
    /// opening is on the chain), all coins of the claim check are revealed, the confirmations
    /// of the members that take part and the values that the openings on the chain give lie on
    /// one polynomial of degree `Dc`, and its slot values equal the same combination of the
    /// posted rows.
    ///
    /// At least `Dc + 1` of those points are true (an authentic opening, or the confirmation of
    /// an honest member), whoever is late, so the polynomial is the one the committed shares
    /// define and a claim that is not `t̂` passes only with the probability of the check. The
    /// integrity of the public key does not rest on a round bound. What rests on it is the
    /// price: with more than `m - t - Dc - 1` members missing (one of ten at the smallest
    /// widths, eleven of a hundred at the default ones) the opening goes to the chain, and no
    /// rule can spare that while the claim has to be safe: to everyone else, that many silent
    /// corrupt members look the same as that many honest members that are late while `t`
    /// corrupt ones confirm, and there the claim must not be taken.
    pub fn claim_accepted(&self, plan: &Plan, chain: &Chain) -> Option<Vec<F>> {
        let rows = self.chunks * COEF;
        if !chain.is_final(Round::Claim) || !self.enough_take_part(plan, chain) {
            return None;
        }
        let ready = self.ready(chain);
        let on_chain = self.chain_opened(plan, chain);
        let Some(PostBody::Fields(claim)) = chain.get(Round::KingPost, self.mem[self.open_king]) else { return None };
        if claim.len() != rows * self.ell {
            return None;
        }
        let coin = self.claim_coin_value(plan, chain).ok()?;
        let eta = self.eta2(&coin);
        let mut posts = Vec::with_capacity(ready.len() + on_chain.len());
        for &j in &ready {
            match chain.get(Round::Claim, self.mem[j]) {
                Some(PostBody::Check { values, .. }) if values.len() == 1 => posts.push(values[0]),
                _ => return None,
            }
        }
        // What a benched member would confirm follows from its opening on the chain.
        posts.extend(on_chain.iter().map(|(_, body)| body[SEED_LEN + EXT_DEG..].iter().zip(&eta).fold(Ext::ZERO, |a, (&t, e)| a + e.scale(t))));
        let xs: Vec<F> = ready.iter().copied().chain(on_chain.iter().map(|&(j, _)| j)).map(|j| self.alpha[j]).collect();
        let slots = opened(&xs, &posts, self.dc, self.m() - self.t - 1, &self.beta)?;
        let want = |u: usize| claim.chunks_exact(self.ell).zip(&eta).fold(Ext::ZERO, |a, (row, e)| a + e.scale(row[u]));
        (0..self.ell).all(|u| slots[u] == want(u)).then(|| claim.clone())
    }

    /// The fallback: `t̂` from the openings posted on the chain (in `ChainOpen`; a benched
    /// member's opening of `OSend` is read where it is). `None` on a chain in which the round
    /// `ChainOpen` is not final.
    ///
    /// Slashed is who the chain shows to have posted something wrong: an opening that is not the
    /// committed one, a coin reveal that does not open its commitment, a claim-check value that
    /// its own opening does not give, a king's post that is not `t̂`. Absent is who posted nothing
    /// where a post was due: no part in the opening, no opening here, no coin reveal, no
    /// claim-check value, no king's post. The king, the coin and the confirmations are judged
    /// only if those rounds were run ([`Packed::enough_take_part`]).
    ///
    /// Benched for later openings ([`Opened::benched`]): the members that took part and then
    /// posted something wrong or nothing, and, if the opening went to the chain because too few
    /// took part, the members that stayed out of it.
    pub fn chain_open(&self, plan: &Plan, chain: &Chain) -> Option<Opened> {
        if !chain.is_final(Round::ChainOpen) {
            return None;
        }
        let mut slashed = BTreeSet::new();
        let mut absent = self.not_ready(chain);
        let mut valid: Vec<(usize, &Vec<F>)> = Vec::new();
        for (j, &p) in self.mem.iter().enumerate() {
            let posted_in = if self.benched.contains(&j) && chain.posted(Round::OSend, p) { Round::OSend } else { Round::ChainOpen };
            match chain.get(posted_in, p) {
                Some(PostBody::Fields(body)) if self.opening_is_authentic(plan, chain, j, body) => valid.push((j, body)),
                _ if chain.posted(posted_in, p) => {
                    slashed.insert(p);
                }
                _ => {
                    absent.insert(p);
                }
            }
        }
        let t_hat = self.interpolate_openings(&valid[..valid.len().min(self.dc + 1)])?;
        let enough = self.enough_take_part(plan, chain);
        let took_part: BTreeSet<Pid> = self.ready(chain).into_iter().map(|j| self.mem[j]).collect();
        if !enough {
            // The rounds of the claim were not run. Whoever stayed out of the opening sent it
            // to the chain.
            absent.retain(|p| !slashed.contains(p));
            let mut benched: BTreeSet<Pid> = slashed.union(&absent).filter(|p| took_part.contains(p)).copied().collect();
            benched.extend((0..self.m()).filter(|j| !self.benched.contains(j)).map(|j| self.mem[j]).filter(|p| !took_part.contains(p)));
            return Some(Opened { rows: t_hat, slashed, absent, benched });
        }
        match self.claim_coin_value(plan, chain) {
            Err(bad) => {
                slashed.extend(bad.wrong);
                absent.extend(bad.missing);
            }
            Ok(coin) => {
                let eta = self.eta2(&coin);
                let ready = self.ready(chain);
                for &(j, body) in valid.iter().filter(|(j, _)| ready.contains(j)) {
                    let chi = body[SEED_LEN + EXT_DEG..].iter().zip(&eta).fold(Ext::ZERO, |a, (&t, e)| a + e.scale(t));
                    match chain.get(Round::Claim, self.mem[j]) {
                        Some(PostBody::Check { values, .. }) if values[..] == [chi] => {}
                        _ if chain.posted(Round::Claim, self.mem[j]) => {
                            slashed.insert(self.mem[j]);
                        }
                        _ => {
                            absent.insert(self.mem[j]);
                        }
                    }
                }
            }
        }
        let king = self.mem[self.open_king];
        match chain.get(Round::KingPost, king) {
            Some(PostBody::Fields(claim)) if *claim == t_hat => {}
            _ if chain.posted(Round::KingPost, king) => {
                slashed.insert(king);
            }
            _ => {
                absent.insert(king);
            }
        }
        absent.retain(|p| !slashed.contains(p));
        let benched = slashed.union(&absent).filter(|p| took_part.contains(p)).copied().collect();
        Some(Opened { rows: t_hat, slashed, absent, benched })
    }

    /// Per requested key: its 768 coefficients of `t̂`, from the row-major slot values.
    pub fn keys_t_hat(&self, rows: &[F]) -> Vec<F> {
        let mut out = Vec::with_capacity(self.keys * COEF);
        for key in 0..self.keys {
            let (chunk, u) = (key / self.ell, key % self.ell);
            out.extend((0..COEF).map(|i| rows[(chunk * COEF + i) * self.ell + u]));
        }
        out
    }

    /// Number of base-field check inputs committed in `Round::Commit` before `Coin(0)`.
    pub fn precoin_witness_len(&self) -> usize {
        let z = crate::release::Z_ELEMS;
        let cc = self.chunks * COEF;
        cc // s_hat
            + cc // s_red
            + self.chunks * self.ell * self.tpc // stored
            + (2 * self.ell_s + self.ell) * EXT_DEG // FTILE check blinds
            + cc // t_hat
            + EXT_DEG // fp_blind
            + (self.rows + 2 * EXT_DEG) // FX (bit candidates + random pair)
            + (self.chunks * self.ell * z + EXT_DEG) // FZ
            + self.keys * EXT_DEG // FANCHOR masks
            + (self.total_dbl_elems() + EXT_DEG) // degree-D double sharings + blind
    }

    pub(crate) fn precoin_witness(&self, st: &PkState) -> Vec<F> {
        let mut w = Vec::with_capacity(self.precoin_witness_len());
        w.extend_from_slice(&st.s_hat);
        w.extend_from_slice(&st.s_red);
        w.extend_from_slice(&st.stored);
        for comp in 0..(2 * self.ell_s + self.ell) {
            for limb in 0..EXT_DEG {
                w.push(st.ext[FTILE][comp][self.tiles + limb]);
            }
        }
        w.extend_from_slice(&st.t_hat);
        w.extend_from_slice(&st.fp_blind.0);
        w.extend_from_slice(&st.ext[FX][0]);
        w.extend_from_slice(&st.ext[FZ][0]);
        w.extend_from_slice(&st.ext[FANCHOR][0]);
        for l in 0..self.levels.len() {
            let n = self.levels[l].products() * EXT_DEG;
            w.extend_from_slice(&st.ext[self.fam_dbl(l)][0][..n]);
        }
        let n0 = self.levels[0].products() * EXT_DEG;
        w.extend_from_slice(&st.ext[self.fam_dbl(0)][0][n0..n0 + EXT_DEG]);
        debug_assert_eq!(w.len(), self.precoin_witness_len());
        w
    }

    pub(crate) fn precoin_root(&self, chain: &Chain, p: Pid) -> Option<Hash> {
        match chain.get(Round::Commit, p) {
            Some(PostBody::Commits(c)) if c.len() == self.claim_coin() as usize + 4 => {
                c.get(self.claim_coin() as usize + 3).copied()
            }
            _ => None,
        }
    }

    pub(crate) fn all_check_coins(&self, plan: &Plan, chain: &Chain) -> Option<Vec<Hash>> {
        (0..=self.levels.len() as u8)
            .map(|i| public_coin(plan, chain, i).ok())
            .collect()
    }

    pub(crate) fn precoin_transcript(&self, session: &Hash, coins: &[Hash]) -> Hash {
        let mut raw = Vec::with_capacity(32 * coins.len());
        for c in coins {
            raw.extend_from_slice(c);
        }
        sha3_256(&[b"pqtr/mpc/v2/pk-precoin-coins", session, &raw])
    }

    pub(crate) fn bound_check_slice(&self, values: &[Ext], phi_dbl: Ext) -> Vec<Ext> {
        let mut out = Vec::with_capacity(8 + self.keys);
        out.extend_from_slice(&values[2..8]); // phi_in, phi_red, phi_out, phi_fp, ga[0], gb[0]
        out.push(values[9]); // phi_z
        out.extend_from_slice(&values[10..10 + self.keys]); // anchors
        out.push(phi_dbl);
        out
    }

    /// Public `K`-linear coefficients mapping `precoin_witness` to `sum_i rho[i] * bound[i]`.
    pub(crate) fn precoin_coeffs(&self, coins: &[Hash], rho: &[Ext]) -> Vec<Ext> {
        let basis_mul = |w: Ext, limb: usize| -> Ext {
            let mut b = [F(0); EXT_DEG];
            b[limb] = F(1);
            w * Ext(b)
        };
        let p0 = self.pub0(&coins[0]);
        let z_elems = crate::release::Z_ELEMS;
        let cc = self.chunks * COEF;
        let stored_len = self.chunks * self.ell * self.tpc;
        let ftile_len = (2 * self.ell_s + self.ell) * EXT_DEG;
        let fx_len = self.rows + 2 * EXT_DEG;
        let fz_len = self.chunks * self.ell * z_elems + EXT_DEG;
        let anchor_len = self.keys * EXT_DEG;

        let off_s_hat = 0;
        let off_s_red = off_s_hat + cc;
        let off_stored = off_s_red + cc;
        let off_ftile = off_stored + stored_len;
        let off_t_hat = off_ftile + ftile_len;
        let off_fp = off_t_hat + cc;
        let off_fx = off_fp + EXT_DEG;
        let off_fz = off_fx + fx_len;
        let off_anchor = off_fz + fz_len;
        let off_dbl = off_anchor + anchor_len;

        let mut coeffs = vec![Ext::ZERO; self.precoin_witness_len()];
        let row_at = |tile: usize, r: usize| tile / self.tpc * COEF + tile % self.tpc * self.ell_s + r;

        // [0..3] phi_in, phi_red, phi_out + FTILE blinds
        for (tile, &tau) in p0.tau.iter().enumerate() {
            let r0 = rho[0] * tau;
            let r1 = rho[1] * tau;
            for (r, &th) in p0.theta.iter().enumerate() {
                let idx = row_at(tile, r);
                coeffs[off_s_hat + idx] = coeffs[off_s_hat + idx] + r0 * th;
                coeffs[off_s_red + idx] = coeffs[off_s_red + idx] + r1 * th;
            }
            let r2 = rho[2] * tau;
            for (key, &ps) in p0.psi.iter().enumerate() {
                let idx = (tile / self.tpc * self.ell + key) * self.tpc + tile % self.tpc;
                coeffs[off_stored + idx] = coeffs[off_stored + idx] + r2 * ps;
            }
        }
        for (r, &th) in p0.theta.iter().enumerate() {
            let w0 = rho[0] * th;
            let w1 = rho[1] * th;
            for limb in 0..EXT_DEG {
                coeffs[off_ftile + r * EXT_DEG + limb] = basis_mul(w0, limb);
                coeffs[off_ftile + (self.ell_s + r) * EXT_DEG + limb] = basis_mul(w1, limb);
            }
        }
        for (key, &ps) in p0.psi.iter().enumerate() {
            let w2 = rho[2] * ps;
            for limb in 0..EXT_DEG {
                coeffs[off_ftile + (2 * self.ell_s + key) * EXT_DEG + limb] = basis_mul(w2, limb);
            }
        }

        // [3] phi_fp
        for (i, &eta) in p0.eta.iter().enumerate() {
            coeffs[off_t_hat + i] = rho[3] * eta;
        }
        for limb in 0..EXT_DEG {
            coeffs[off_fp + limb] = basis_mul(rho[3], limb);
        }

        // [4..6] st.ga[0] and st.gb[0] backward through the compression levels
        let mut wa = vec![rho[4]];
        let mut wb = vec![rho[5]];
        for level in (1..=self.levels.len()).rev() {
            let lv = &self.levels[level - 1];
            let r = fold_challenge(&coins[level]);
            let li = lagrange_at(lv.total, r);
            let mut prev_a = vec![Ext::ZERO; lv.total * lv.size];
            let mut prev_b = vec![Ext::ZERO; lv.total * lv.size];
            for t in 0..lv.size {
                for (i, &l) in li.iter().enumerate() {
                    prev_a[i * lv.size + t] = wa[t] * l;
                    prev_b[i * lv.size + t] = wb[t] * l;
                }
            }
            if level == self.levels.len() {
                let w_ra = prev_a[lv.n_in];
                let w_rb = prev_b[lv.n_in];
                for limb in 0..EXT_DEG {
                    coeffs[off_fx + self.rows + limb] = basis_mul(w_ra, limb);
                    coeffs[off_fx + self.rows + EXT_DEG + limb] = basis_mul(w_rb, limb);
                }
            }
            prev_a.truncate(lv.n_in);
            prev_b.truncate(lv.n_in);
            wa = prev_a;
            wb = prev_b;
        }
        for row in 0..self.rows {
            coeffs[off_fx + row] = wa[row] * p0.gamma[row] + wb[row];
        }

        // [6] phi_z
        for (i, &zeta) in p0.zeta.iter().enumerate() {
            coeffs[off_fz + i] = rho[6] * zeta;
        }
        for limb in 0..EXT_DEG {
            coeffs[off_fz + p0.zeta.len() + limb] = basis_mul(rho[6], limb);
        }

        // [7 .. 7 + keys] anchors
        let share_len = self.tpc + z_elems;
        for key in 0..self.keys {
            let rk = rho[7 + key];
            let arho = crate::anchor::rho(&coins[0], key, share_len);
            for t in 0..self.tpc {
                let idx = off_stored + key * self.tpc + t;
                coeffs[idx] = coeffs[idx] + rk * arho[t];
            }
            for z in 0..z_elems {
                let idx = off_fz + key * z_elems + z;
                coeffs[idx] = coeffs[idx] + rk * arho[self.tpc + z];
            }
            for limb in 0..EXT_DEG {
                coeffs[off_anchor + key * EXT_DEG + limb] = basis_mul(rk, limb);
            }
        }

        // [7 + keys] phi_dbl
        let rdbl = rho[7 + self.keys];
        for (i, &d) in p0.delta.iter().enumerate() {
            coeffs[off_dbl + i] = rdbl * d;
        }
        for limb in 0..EXT_DEG {
            coeffs[off_dbl + p0.delta.len() + limb] = basis_mul(rdbl, limb);
        }

        coeffs
    }

    pub(crate) fn open_precoin(
        &self,
        plan: &Plan,
        chain: &Chain,
        who: Pid,
        st: &PkState,
        values: &[Ext],
    ) -> Option<crate::ligero::PrecoinOpening> {
        let pc = st.precoin.as_ref()?;
        let coins = self.all_check_coins(plan, chain)?;
        let p0 = self.pub0(&coins[0]);
        let n0 = self.levels[0].products() * EXT_DEG;
        let blind_dbl = ext_of(&st.ext[self.fam_dbl(0)][0][n0..n0 + EXT_DEG]);
        let mut phi_dbl = blind_dbl;
        let mut cursor = 0;
        for l in 0..self.levels.len() {
            let n = self.levels[l].products() * EXT_DEG;
            for &v in &st.ext[self.fam_dbl(l)][0][..n] {
                phi_dbl = phi_dbl + p0.delta[cursor].scale(v);
                cursor += 1;
            }
        }
        let last_coin = *coins.last()?;
        let zeta_mr = Ext::sample_shake(b"pqtr/mpc/v2/pk-mr", &[&last_coin], self.total_mr_elems());
        let blind_mr = ext_of(&st.ext[self.fam_mr_blind()][0]);
        let phi_mr = st
            .mul_recv
            .iter()
            .zip(&zeta_mr)
            .fold(blind_mr, |a, (&v, z)| a + z.scale(v));

        let transcript = self.precoin_transcript(&plan.session, &coins);
        let bound = self.bound_check_slice(values, phi_dbl);
        let rho = crate::ligero::binding_weights(&plan.session, who, &pc.root(), &transcript, &bound);
        let coeffs = self.precoin_coeffs(&coins, &rho);
        if cfg!(debug_assertions) {
            let witness = self.precoin_witness(st);
            let target = bound.iter().zip(&rho).fold(Ext::ZERO, |a, (&v, &r)| a + v * r);
            let dot_val = witness
                .iter()
                .zip(&coeffs)
                .fold(Ext::ZERO, |a, (&w, &c)| a + c.scale(w));
            debug_assert_eq!(dot_val, target, "precoin linear map mismatch");
        }
        let mut opening = pc.open(&plan.session, who, &transcript, &bound, &coeffs);
        opening.extra = vec![phi_dbl, phi_mr];
        Some(opening)
    }
}
