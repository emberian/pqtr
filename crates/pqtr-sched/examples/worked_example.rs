//! The worked example of "Threshold Release Without a Ceremony" and three small costs that no
//! other program here prints: two of three guardians and three of four validators, really
//! encrypted and opened; the encapsulations inside the re-encryption check at n = 100; the
//! resolution of one ticketed instance.
//!
//!     cargo run --release -p pqtr-sched --example worked_example
use pqtr_sched::*;
use std::time::Instant;

fn members(slot: Slot, n: u32) -> Vec<(Master, Epoch)> {
    (0..n)
        .map(|id| {
            let m = Master::generate().unwrap();
            let e = m.commit(id, &[slot.into()]).unwrap();
            (m, e)
        })
        .collect()
}

fn keys(slot: Slot, of: &[(Master, Epoch)]) -> Vec<(Commitment, PublishedKey)> {
    of.iter()
        .map(|(_, e)| (e.commitment(), e.publish(slot.into()).unwrap()))
        .collect()
}

fn main() {
    let guardians = Slot {
        chain_id: 2,
        epoch: 0,
        round: 0,
        outcome: 0,
    };
    let validators = Slot {
        chain_id: 1,
        epoch: 0,
        round: 100,
        outcome: 0,
    };
    let (g, v) = (members(guardians, 3), members(validators, 4));
    let access = Access::new(
        vec![
            Roster::new(guardians, &keys(guardians, &g)).unwrap(),
            Roster::new(validators, &keys(validators, &v)).unwrap(),
        ],
        &Formula::all(vec![Formula::roster(0, 2, 3), Formula::roster(1, 3, 4)]),
    )
    .unwrap();
    let bid = [42u8; 32];
    let ct = access.encrypt(b"auction", &bid).unwrap();
    let release = |slot: Slot, m: &(Master, Epoch)| m.0.release(&m.1, slot.into()).unwrap();
    let mut releases: Vec<Release> = g[..2].iter().map(|m| release(guardians, m)).collect();
    releases.extend(v[..3].iter().map(|m| release(validators, m)));
    assert_eq!(access.decrypt(b"auction", &ct, &releases).unwrap(), bid);
    assert!(access.decrypt(b"auction", &ct, &releases[1..]).is_err());
    println!(
        "2 of 3 guardians and 3 of 4 validators: {} encrypted shares, {} B beside the plaintext",
        access.wraps(),
        ct.len() - bid.len()
    );

    // One encapsulation per leaf is what the re-encryption check adds to decryption.
    let pair = libcrux_ml_kem::mlkem768::generate_key_pair([7; 64]);
    let reps = 20_000u32;
    let t = Instant::now();
    for i in 0..reps {
        let mut coins = [0u8; 32];
        coins[..4].copy_from_slice(&i.to_le_bytes());
        std::hint::black_box(libcrux_ml_kem::mlkem768::encapsulate(pair.public_key(), coins));
    }
    let one = t.elapsed().as_secs_f64() / f64::from(reps);
    let t = Instant::now();
    for i in 0..reps {
        let mut seed = [0u8; 64];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        std::hint::black_box(libcrux_ml_kem::mlkem768::generate_key_pair(seed));
    }
    let gen_ = t.elapsed().as_secs_f64() / f64::from(reps);
    println!(
        "one encapsulation: {:.1} us, 100 of them {:.2} ms; one key generation: {:.1} us",
        1e6 * one,
        1e5 * one,
        1e6 * gen_
    );
    println!(
        "public keys of 10,000 tags: {} B",
        10_000 * pair.public_key().as_ref().len()
    );
}
