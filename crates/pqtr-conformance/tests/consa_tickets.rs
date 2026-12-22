//! The member's tree and the ticket space of pqtr-sched against GGM.thy and Tickets.thy:
//! what `Master::puncture_prefix` keeps against `punct`, which positions a punctured master
//! still derives against `diverge`, `tickets::position` against `bitsof`, and
//! `tickets::cover` against `cover`.
mod consa_util;
use consa_util::read_vectors;
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_sched::conformance::{
    TAG_BITS, WIDE, ggm_child, master_node, puncture_prefix, tag_position, ticket_position,
};
use pqtr_sched::{Error, Kind, Master, Slot, Span, Tag, cover};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const NEEDS: &[&str] = &["ggm_punct", "ggm_diverge", "ticket_bits", "ticket_cover"];

type Pos = [u8; WIDE];

fn bit(p: &Pos, i: usize) -> u8 {
    (p[i / 8] >> (7 - i % 8)) & 1
}
fn bits_of(p: &Pos, n: usize) -> Vec<u8> {
    (0..n).map(|i| bit(p, i)).collect()
}
fn pos_of(bits: &[u8]) -> Pos {
    let mut p = [0u8; WIDE];
    for (i, &b) in bits.iter().enumerate() {
        p[i / 8] |= b << (7 - i % 8);
    }
    p
}
fn random_bits(rng: &mut Rng, n: usize) -> Vec<u8> {
    (0..n).map(|_| rng.coin() as u8).collect()
}
/// One to forty random bits.
fn tail(rng: &mut Rng) -> Vec<u8> {
    let n = 1 + rng.below(40) as usize;
    random_bits(rng, n)
}

/// The stored nodes of a master: (prefix length, prefix, value), in stored order.
fn stored(m: &Master) -> Vec<(usize, Pos, [u8; 32])> {
    let raw = m.export();
    assert_eq!(raw.len() % (2 + WIDE + 32), 0);
    raw.chunks(2 + WIDE + 32)
        .map(|c| {
            let bits = u16::from_le_bytes([c[0], c[1]]) as usize;
            (
                bits,
                c[2..2 + WIDE].try_into().unwrap(),
                c[2 + WIDE..].try_into().unwrap(),
            )
        })
        .collect()
}

fn walk(secret: &[u8; 32], path: &[u8]) -> [u8; 32] {
    path.iter().fold(*secret, |v, &b| ggm_child(&v, b))
}

fn model_punct(r: &mut Runner, path: &[u8]) -> Vec<Vec<u8>> {
    read_vectors(&r.call(Req::new("ggm_punct").list(path).as_str()))
        .iter()
        .map(|p| p.iter().map(|&b| b as u8).collect())
        .collect()
}

/// A fresh master punctured at a prefix holds the nodes of `punct`, in its order: the same
/// positions, and at each the value the code's own walk from the secret reaches.
#[test]
fn puncture_keeps_the_co_path() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x99a_0001);
    for case in 0..60 {
        let n = match case {
            0 => 0,
            1 => 1,
            2 => TAG_BITS,
            3 => TAG_BITS - 32,
            4 => 128,
            5 => 8 * WIDE,
            _ => rng.below(8 * WIDE as u64 + 1) as usize,
        };
        let path = random_bits(&mut rng, n);
        let secret: [u8; 32] = std::array::from_fn(|_| rng.next() as u8);
        let mut m = Master::from_secret(Zeroizing::new(secret));
        puncture_prefix(&mut m, &pos_of(&path), n);
        let kept = stored(&m);
        let model = model_punct(&mut r, &path);
        assert_eq!(kept.len(), model.len(), "case {case}");
        for ((bits, prefix, value), want) in kept.iter().zip(&model) {
            assert_eq!(bits_of(prefix, *bits), *want, "case {case}");
            assert_eq!(
                *prefix,
                pos_of(want),
                "case {case}: bits past the prefix are zero"
            );
            assert_eq!(*value, walk(&secret, want), "case {case}");
        }
        // Control: the model at a path with one bit changed keeps another list.
        if n > 0 {
            let mut other = path.clone();
            other[rng.below(n as u64) as usize] ^= 1;
            let moved = model_punct(&mut r, &other);
            assert!(
                kept.iter()
                    .zip(&moved)
                    .any(|((b, p, _), w)| bits_of(p, *b) != *w),
                "control {case}"
            );
        }
    }
    // The public punctures are prefixes of the tag's position.
    let tag = Tag::new(
        Kind::Aggregate,
        Slot {
            chain_id: 7,
            epoch: 3,
            round: 11,
            outcome: 5,
        },
    );
    let secret = [9u8; 32];
    for (depth, f) in [
        (
            TAG_BITS,
            (|m: &mut Master, t: Tag| m.puncture(t)) as fn(&mut Master, Tag),
        ),
        (TAG_BITS - 32, |m, t| m.puncture_lane(t)),
    ] {
        let mut m = Master::from_secret(Zeroizing::new(secret));
        f(&mut m, tag);
        let path = bits_of(&tag_position(tag), depth);
        let kept: Vec<Vec<u8>> = stored(&m).iter().map(|(b, p, _)| bits_of(p, *b)).collect();
        assert_eq!(kept, model_punct(&mut r, &path));
    }
}

/// After puncturing at q, the master derives the node at p exactly when `diverge q p`, and
/// then it is the node of the unpunctured tree.
#[test]
fn punctured_master_derives_what_diverges() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x99a_0002);
    let (mut yes, mut no) = (0, 0);
    for _ in 0..40 {
        let n = 1 + rng.below(200) as usize;
        let q = random_bits(&mut rng, n);
        let secret: [u8; 32] = std::array::from_fn(|_| rng.next() as u8);
        let mut m = Master::from_secret(Zeroizing::new(secret));
        puncture_prefix(&mut m, &pos_of(&q), n);
        for kind in 0..8 {
            let mut p = q.clone();
            match kind {
                // the punctured position, a prefix of it, an extension of it
                0 => {}
                1 => p.truncate(rng.below(n as u64) as usize),
                2 => p.extend(tail(&mut rng)),
                // leaving it at one depth, shorter, longer or of the same length
                _ => {
                    let at = rng.below(n as u64) as usize;
                    p[at] ^= 1;
                    match kind {
                        3 => p.truncate(at + 1),
                        4 => p.extend(tail(&mut rng)),
                        5 => p.truncate(at + 1 + rng.below((n - at) as u64) as usize),
                        _ => {}
                    }
                }
            }
            let got = master_node(&m, &pos_of(&p), p.len());
            let diverges = r.ints(Req::new("ggm_diverge").list(&q).list(&p).as_str())[0] == 1;
            assert_eq!(got.is_ok(), diverges, "q {q:?} p {p:?}");
            match got {
                Ok(v) => {
                    assert_eq!(v, walk(&secret, &p));
                    yes += 1;
                }
                Err(e) => {
                    assert_eq!(e, Error::Punctured);
                    no += 1;
                }
            }
        }
    }
    assert!(yes > 100 && no > 80, "{yes} {no}");
}

/// A ticket's position below its tag is the tag's position and then `bitsof depth index`.
#[test]
fn ticket_positions_are_the_index_bits() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x99a_0003);
    let tag = Tag::new(
        Kind::Aggregate,
        Slot {
            chain_id: 7,
            epoch: 3,
            round: 11,
            outcome: 5,
        },
    );
    let base = tag_position(tag);
    for case in 0..200 {
        let depth = match case {
            0 => 0,
            1 => 20,
            2 => 32,
            _ => rng.below(21) as u8,
        };
        let index = if depth == 0 {
            0
        } else {
            (rng.next() as u32) >> (32 - depth as u32)
        };
        let p = ticket_position(tag, depth, index);
        assert_eq!(bits_of(&p, TAG_BITS), bits_of(&base, TAG_BITS));
        let model = r.ints(Req::new("ticket_bits").tok(depth).tok(index).as_str());
        let model: Vec<u8> = model[1..].iter().map(|&b| b as u8).collect();
        assert_eq!(
            bits_of(&p, TAG_BITS + depth as usize)[TAG_BITS..],
            model[..],
            "depth {depth} index {index}"
        );
        assert!((TAG_BITS + depth as usize..8 * WIDE).all(|i| bit(&p, i) == 0));
        // Control: another index of the same depth has other bits.
        if depth > 0 {
            let other = r.ints(Req::new("ticket_bits").tok(depth).tok(index ^ 1).as_str());
            assert_ne!(
                other[1..].iter().map(|&b| b as u8).collect::<Vec<_>>(),
                model
            );
        }
    }
}

fn span_path(s: &Span) -> Vec<u8> {
    (0..s.depth)
        .map(|i| ((s.index >> (s.depth - 1 - i)) & 1) as u8)
        .collect()
}

fn check_cover(r: &mut Runner, bits: u8, included: &[u32]) -> Vec<Vec<u8>> {
    let code: Vec<Vec<u8>> = cover(bits, included)
        .unwrap()
        .iter()
        .map(span_path)
        .collect();
    let set: BTreeSet<u32> = included.iter().copied().collect();
    let model = read_vectors(&r.call(Req::new("ticket_cover").tok(bits).list(&set).as_str()));
    let model: Vec<Vec<u8>> = model
        .iter()
        .map(|p| p.iter().map(|&b| b as u8).collect())
        .collect();
    assert_eq!(code, model, "bits {bits} included {included:?}");
    code
}

/// `cover` is the model's cover: every included set of a space of depth up to 3, and sampled
/// sets up to depth 10, with repeats and any order in the list.
#[test]
fn covers_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x99a_0004);
    for bits in 0..=3u8 {
        for mask in 0u32..1 << (1u32 << bits) {
            let set: Vec<u32> = (0..1u32 << bits).filter(|j| mask >> j & 1 == 1).collect();
            check_cover(&mut r, bits, &set);
        }
    }
    for case in 0..300 {
        let bits = 4 + rng.below(7) as u8;
        let size = 1u32 << bits;
        // Dense sets have large blocks; a full set and one with a single hole are the edges.
        let mut set: Vec<u32> = match case % 5 {
            0 => (0..size).collect(),
            1 => {
                let hole = rng.below(size as u64) as u32;
                (0..size).filter(|&j| j != hole).collect()
            }
            2 => (0..size).filter(|_| rng.below(8) != 0).collect(),
            3 => {
                let (a, b) = (rng.below(size as u64) as u32, rng.below(size as u64) as u32);
                (a.min(b)..a.max(b)).collect()
            }
            _ => (0..size).filter(|_| rng.coin()).collect(),
        };
        let extra: Vec<u32> = set.iter().copied().filter(|_| rng.below(4) == 0).collect();
        set.extend(extra);
        rng.shuffle(&mut set);
        let code = check_cover(&mut r, bits, &set);
        // Control: with one ticket's membership changed the model's cover is another.
        let flip = rng.below(size as u64) as u32;
        let other: BTreeSet<u32> = if set.contains(&flip) {
            set.iter().copied().filter(|&j| j != flip).collect()
        } else {
            set.iter().copied().chain([flip]).collect()
        };
        let model = read_vectors(&r.call(Req::new("ticket_cover").tok(bits).list(&other).as_str()));
        let model: Vec<Vec<u8>> = model
            .iter()
            .map(|p| p.iter().map(|&b| b as u8).collect())
            .collect();
        assert_ne!(code, model, "control: bits {bits}");
    }
    // The code's limits: a ticket outside the space, a space deeper than 20 bits.
    assert_eq!(cover(3, &[8]).err(), Some(Error::InvalidAccess));
    assert_eq!(cover(21, &[0]).err(), Some(Error::InvalidAccess));
}
