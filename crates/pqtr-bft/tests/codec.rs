//! The byte form of everything the nodes of adversarial runs send and store.
mod common;
use common::*;
use pqtr_bft::chain::Decided;
use pqtr_bft::codec::{CodecError, decode, encode};
use pqtr_bft::machine::{Control, Kind};
use pqtr_bft::msg::*;
use pqtr_bft::sim::Rng;

/// Messages of a run with an equivocator, a second round, a member that
/// catches up and a RATIFY with an extension.
fn messages() -> (Vec<Msg>, Vec<Decided>, Vec<Control>) {
    let mut sim = idle(4, |c| c.max_items = 4);
    let mut rng = Rng(3);
    sim.start();
    sim.corrupt(3);
    for _ in 0..200 {
        misbehave(&mut sim, &mut rng);
    }
    sim.run(&mut rng, 5, 100_000, |s| {
        s.honest().all(|(_, n)| n.chain().height() >= 6)
    })
    .expect("progress");
    let mut all: Vec<Msg> = sim.log.iter().map(|(_, m)| m.clone()).collect();
    let (_, node) = sim.honest().next().unwrap();
    all.extend((1..=6).filter_map(|h| node.commit(h)));
    all.push(Msg::App {
        from: 2,
        bytes: vec![1, 2, 3],
    });
    if let Some(Msg::Ratify(r)) = all.iter().find(|m| matches!(m, Msg::Ratify(_))).cloned() {
        let ext = Extension {
            root: Some([4; 32]),
            data: vec![9; 40],
        };
        all.push(Msg::Ratify(Ratify { ext, ..r }));
    }
    // A block proposed again, with the prevotes that justify it.
    let again = all.iter().find_map(|m| match m {
        Msg::Proposal(p) if p.valid_round.is_none() => Some(p.clone()),
        _ => None,
    });
    let polka = all.iter().filter_map(|m| match m {
        Msg::Vote(v) if v.kind == Kind::Prevote => Some(v.clone()),
        _ => None,
    });
    let polka = polka.take(3).collect();
    let p = Proposal {
        valid_round: Some(1),
        round: 2,
        polka,
        ..again.unwrap()
    };
    all.push(Msg::Proposal(p));
    let decided = (1..=6)
        .map(|h| node.chain().at(h).unwrap().clone())
        .collect();
    let controls = sim.honest().map(|(_, n)| n.control().clone()).collect();
    (all, decided, controls)
}

fn kind(m: &Msg) -> usize {
    match m {
        Msg::Proposal(p) if p.valid_round.is_some() => 5,
        Msg::Proposal(_) => 0,
        Msg::Vote(_) => 1,
        Msg::Ratify(_) => 2,
        Msg::Commit { .. } => 3,
        Msg::App { .. } => 4,
    }
}

#[test]
fn messages_and_storage_survive_the_wire() {
    let (all, decided, controls) = messages();
    for k in 0..6 {
        assert!(all.iter().any(|m| kind(m) == k), "no message of kind {k}");
    }
    for m in &all {
        let bytes = encode(m);
        let back: Msg = decode(&bytes).unwrap();
        assert_eq!(format!("{back:?}"), format!("{m:?}"));
        assert_eq!(encode(&back), bytes);
        assert_eq!(m.wire_len(), bytes.len());
    }
    for d in &decided {
        let back: Decided = decode(&encode(d)).unwrap();
        assert_eq!(
            (back.block, back.commit),
            (d.block.clone(), d.commit.clone())
        );
    }
    for c in &controls {
        assert_eq!(decode::<Control>(&encode(c)).as_ref(), Ok(c));
    }
}

#[test]
fn a_decoder_takes_nothing_else() {
    let (all, ..) = messages();
    let mut rng = Rng(7);
    for k in 0..6 {
        let m = all
            .iter()
            .filter(|m| kind(m) == k)
            .min_by_key(|m| m.wire_len())
            .unwrap();
        let bytes = encode(m);
        let fails = |b: &[u8]| decode::<Msg>(b).err();
        for cut in (0..bytes.len()).step_by(1 + bytes.len() / 500) {
            assert_eq!(fails(&bytes[..cut]), Some(CodecError::Short));
        }
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(fails(&long), Some(CodecError::Long));
        // What decodes after a change is what those bytes encode.
        for _ in 0..2000 {
            let mut bad = bytes.clone();
            for _ in 0..=rng.below(3) {
                let at = rng.below(bad.len().min(400));
                bad[at] = rng.draw() as u8;
            }
            if let Ok(m) = decode::<Msg>(&bad) {
                assert_eq!(encode(&m), bad);
            }
        }
    }
    // Lengths that the input cannot hold.
    let app = |n: u32| [&[4u8][..], &0u32.to_le_bytes(), &n.to_le_bytes(), &[0; 8]].concat();
    assert!(decode::<Msg>(&app(8)).is_ok());
    assert_eq!(decode::<Msg>(&app(9)).err(), Some(CodecError::Short));
    assert_eq!(decode::<Msg>(&app(u32::MAX)).err(), Some(CodecError::Short));
    assert_eq!(decode::<Msg>(&[5]).err(), Some(CodecError::Tag));
}
