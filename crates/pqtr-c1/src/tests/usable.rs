//! `docs/c1/v2/usable.md` §4, the implementer's list, in its order. Test names are the list's.

use crate::dem::{self, DemError};

// ------------------------------------------------------------------ item 1: the DEM

/// Seal and open, at the lengths of a key, a pad share and an envelope; the empty message.
#[test]
fn c1u_dem_roundtrip() {
    let key = [7u8; 32];
    for len in [0usize, 1, 32, 135, 136, 137, 4096 * 8, 100_000] {
        let m: Vec<u8> = (0..len).map(|i| (i * 31 % 256) as u8).collect();
        let body = dem::seal(&key, b"ctx", &m);
        assert_eq!(body.len(), len + dem::OVERHEAD);
        assert_eq!(dem::open(&key, b"ctx", &body).unwrap(), m);
        if len > 0 {
            // The pad hides the message.
            assert_ne!(&body[32..32 + len], &m[..]);
        }
    }
}

/// One byte flipped in κ, in c or in τ, another key, or another context: refused, at the check
/// that sees it first.
#[test]
fn c1u_dem_rejects_tag_and_key_commitment() {
    let key = [9u8; 32];
    let m = b"a pad share of one attempt".to_vec();
    let body = dem::seal(&key, b"ctx", &m);
    for at in 0..body.len() {
        let mut bad = body.clone();
        bad[at] ^= 0x01;
        let want = if at < 32 {
            DemError::KeyCommitment
        } else {
            DemError::Tag
        };
        assert_eq!(dem::open(&key, b"ctx", &bad), Err(want), "byte {at}");
    }
    let mut other = key;
    other[0] ^= 1;
    assert_eq!(
        dem::open(&other, b"ctx", &body),
        Err(DemError::KeyCommitment)
    );
    assert_eq!(dem::open(&key, b"ctX", &body), Err(DemError::Tag));
    assert_eq!(dem::open(&key, b"ctx", &body[..63]), Err(DemError::Short));
    assert_eq!(dem::key_commitment(&key).as_slice(), &body[..32]);
}

/// Fixed vectors computed by `scripts/dem_vectors.py` with Python's SHAKE256 from the
/// description, not from this code.
#[test]
fn c1u_dem_vectors() {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let cases: [([u8; 32], &[u8], Vec<u8>, &str); 3] = [
        (
            [0; 32],
            b"",
            Vec::new(),
            "5f4a13c7624f8c7deb6bb7f9010c2ba57ee0283c17767febc64efa2fdfdbcd8c1c397bc241282379b70f4b0c13349f1b2dba95d7be85825df5c55e19f721ba47",
        ),
        (
            core::array::from_fn(|i| i as u8),
            b"ctx",
            b"hello".to_vec(),
            "d89402bfb351396ba372ef6dfc61986a4703139b824f179fa6433ae7f312f7bc96db0b21c662c7077a588b0b280f7fa2161d3d84daf19d294f41e409585a577400a29dfc9f",
        ),
        (
            [0xa5; 32],
            b"c1a/envelope",
            (0..300).map(|i| (i % 251) as u8).collect(),
            "56cb35b86e96d01931dd0025f307a24490dab7392cacea9c3ff96ee7ba2e2a71e53029b646f45ef3e1223a0e2fe35dbd738895b93d9798ccd30da49880ff263661a34996f9fafd65ce2293c5e4acc87422336fe33b61fd8035250fd9fb56ace034665e2785d46d3ec4e4698efa5fbbce30da142697ddec9d3c870b16200d9e0bd54fb409fbaa03893f9bc95191b40cee2fc261263c13e493c4c8b8a85a1772d79f7a2d69692ce796a8ea6c5ed93ffde126398d6253a8dc5d147ce5b5f47423c05e59249560775555c9d93a4d8aacc75f59bd9340c8b0c96cd3010d7221174b01b49d2aeb13b7987a718450d3d2f3c2d9d1a56749e6de53e268c71e31344906e907132f1650b59d18595772d46de1ec3b9e627fdc2ddb646f09f8fa17ee46272c72df6ec50cd27ab88790e98233572c5d1ac6060cb9f54c2f050a9cc369ce08417e415dda33b06de63ddc4ff8ecc95a3b6ac18002a615478c5da2a2905a01112e6fd6e72901159dd284aea8b9",
        ),
    ];
    for (key, ctx, m, want) in cases {
        let body = dem::seal(&key, ctx, &m);
        assert_eq!(body, hex(want));
        assert_eq!(dem::open(&key, ctx, &body).unwrap(), m);
    }
}

// ------------------------------------------------------------------ item 2: E1

use super::support::*;
use crate::dealing::{self, DealingSpec};
use crate::gauss::ShakeRng;
use crate::sim::{DealingDelays, Sim};
use crate::validator::NetMsg;
use pqtr_core::keccak;

/// After round 1 a dealer holds its signed header and the n committed envelopes and nothing
/// from which the dealing follows: no secret, no plaintext opening, no randomness. Checked by
/// trying: every long-lived value in what a corruption hands over (`corruption_view`), used as
/// the seed of the dealing the way the code before E1 used its long-term seed, gives another
/// dealing (another root), and the secrets of the kept dealing are not in the view.
///
/// What remains until item 3 (E2): the view holds the pairwise keys, under which the kept
/// envelopes open; the last assertion shows it, and item 3's
/// `c1a_dealer_after_window_cannot_open_its_envelopes` removes it.
#[test]
fn c1a_dealer_state_after_round1_has_no_dealing() {
    let mut sim = boot(toy(4, 1), &[], &[], b"e1-view");
    let spec = DealingSpec::prep(&sim.setup, 1);
    let j = spec.dealers[0];
    let dealt = sim.validators[j].deal_round1(&spec);
    let root = dealt.header.body.proof.root;
    drop(dealt);
    let view = sim.validators[j].corruption_view();
    let copy = view.dealt.get(&1).expect("the dealer keeps its dealing");
    assert_eq!(copy.header.body.proof.root, root);
    assert_eq!(copy.envelopes.len(), sim.setup.n);
    // A second round 1 for the session gives the kept header, not a second dealing.
    let again = sim.validators[j].deal_round1(&spec);
    assert_eq!(again.header.body.proof.root, root);
    assert!(again.openings.is_empty());
    // Every value of the view, as a seed in the derivation before E1.
    let mut candidates: Vec<[u8; 32]> = vec![view.decode_salt];
    candidates.extend(view.pair_out.iter().copied());
    candidates.extend(view.pair_in.iter().copied());
    for seed in candidates {
        let dseed = keccak(&[b"c1v2/deal-seed", &seed, &spec.session.bytes()]);
        let mut rng = ShakeRng::from_parts(&[b"c1v2/dealing", &dseed]);
        let secrets = dealing::sample_secrets(&spec, &sim.shamir, &mut rng);
        let keys = crate::msg::trusted_setup(sim.setup.n, &[0; 32]).1;
        let d = dealing::deal(&spec, &sim.shamir, &keys[j], &secrets, None, &mut rng);
        assert_ne!(
            d.header.body.proof.root, root,
            "a seed in the view gives the dealing"
        );
    }
    // The pairwise key still opens the kept envelope for receiver i (E2 is item 3).
    let i = (j + 1) % sim.setup.n;
    assert!(
        matches!(
            dealing::receive(
                &spec,
                &sim.shamir,
                &sim.roster,
                sim.validators[i].keys(),
                &copy.header,
                Some(&copy.envelopes[i])
            ),
            dealing::Received::Accepted(_)
        ),
        "until E2 the kept envelopes open under the long-lived pairwise keys"
    );
}

/// A dealer asked for an envelope again (Rule 7) sends the committed one, byte for byte, from
/// the copy it kept since round 1: it cannot make the dealing again.
#[test]
fn c1a_resend_is_the_committed_ciphertext() {
    let mut sim = Sim::new(toy(7, 2), &[5, 6], b"e1-resend");
    sim.record_events = true;
    sim.corrupt_filter = Some(Box::new(|_, m: NetMsg| match m {
        NetMsg::Pre(_) | NetMsg::Echo(_) | NetMsg::Rel(_) => vec![],
        other => vec![other],
    }));
    sim.run_dkg();
    sim.dealing_delays = DealingDelays {
        envelopes: [(4, 2)].into(),
        complaints: [(2, 4)].into(),
        ..Default::default()
    };
    sim.run_prep(4);
    sim.dealing_delays = DealingDelays::default();
    assert!(sim.validators[2].pool_state(4).is_none());
    let kept = sim.validators[4].corruption_view().dealt[&4].envelopes[2].clone();
    let ctx = crate::codec::Ctx::new(&sim.setup, &sim.roster);
    let kept_bytes = crate::codec::encode(&ctx, &kept);
    sim.start_consensus(4, 4);
    sim.run(10_000_000);
    let resent: Vec<_> = sim
        .events
        .iter()
        .filter_map(|e| match e {
            crate::sim::Event::Deliver {
                from: 4,
                to: 2,
                msg: NetMsg::Envelope(env),
            } => Some(env.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(resent.len(), 1, "one envelope sent again");
    assert_eq!(crate::codec::encode(&ctx, &*resent[0]), kept_bytes);
    assert!(
        sim.validators[2]
            .trace
            .contains(&crate::validator::Trace::PoolCompleted { pool: 4 })
    );
    assert_released(&sim, 4);
    // The pool is consumed: the dealer no longer keeps the dealing, nor its record.
    assert!(!sim.validators[4].corruption_view().dealt.contains_key(&4));
    assert!(
        !crate::store::Store::keys(&sim.stores[4])
            .unwrap()
            .contains(&crate::store::Key::Dealt(4))
    );
}
