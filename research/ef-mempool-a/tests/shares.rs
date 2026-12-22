//! Committed slot keys opened by a pad per ciphertext: the pad is bound to
//! the block, the index and the ticket that the member reads from its
//! chain.
use ef_mempool_a::chain::context;
use ef_mempool_a::shares::{self, Error, HEAD, KEM, PadRelease, WRAP};
use ef_mempool_a::slot::Member;
use pqtr_core::Hash;

const BITS: u8 = 2;
const M: u32 = 7;
const T: usize = 5;

fn members() -> Vec<Member> {
    (0..M)
        .map(|id| Member::new(id, 10..11, BITS).unwrap())
        .collect()
}

fn keys(members: &[Member], slot: u64, index: u32) -> Vec<[u8; 1184]> {
    members
        .iter()
        .map(|m| m.key(slot, index).unwrap().key)
        .collect()
}

fn pads(members: &[Member], label: Hash, ct: &[u8]) -> Vec<PadRelease> {
    members
        .iter()
        .enumerate()
        .map(|(i, m)| m.pad(10, 0, i, label, ct).unwrap())
        .collect()
}

fn pairs(releases: &[PadRelease]) -> Vec<(usize, [u8; 32])> {
    releases.iter().map(|r| (r.position, r.pad)).collect()
}

#[test]
fn t_pads_open_and_a_wrong_pad_names_its_member() {
    let ms = members();
    let k = keys(&ms, 10, 0);
    let label = context(&[1; 32], 0, &[2; 32]);
    let ct = shares::seal(&label, T, &k, b"transfer 1").unwrap();
    assert_eq!(ct.len(), HEAD + WRAP * 7 + 10 + 48);
    let mut releases = pads(&ms, label, &ct);
    let opened = shares::open(&label, T, &k, &ct, &pairs(&releases[2..])).unwrap();
    assert_eq!(opened.plaintext, b"transfer 1");
    assert_eq!(
        shares::open(&label, T, &k, &ct, &pairs(&releases[3..])).err(),
        Some(Error::Insufficient)
    );
    // Member 3 signs a pad that is not its pad. The opening skips it, and
    // once the ciphertext is open the signed pad is evidence.
    let honest = releases[3].clone();
    releases[3] = ms[3].sign_pad(3, label, [9; 32]);
    let opened = shares::open(&label, T, &k, &ct, &pairs(&releases)).unwrap();
    assert_eq!(opened.plaintext, b"transfer 1");
    assert!(releases[3].wrong(&ms[3].verify, &label, &opened));
    assert!(!releases[3].wrong(&ms[4].verify, &label, &opened));
    assert!(!honest.wrong(&ms[3].verify, &label, &opened));
    assert!(honest.verify(&ms[3].verify));
    // A second wrong pad leaves five good ones; a third leaves four.
    let mut bad = pairs(&releases);
    bad[0].1 = [7; 32];
    assert!(shares::open(&label, T, &k, &ct, &bad).is_ok());
    bad[1].1 = [7; 32];
    assert_eq!(
        shares::open(&label, T, &k, &ct, &bad).err(),
        Some(Error::Insufficient)
    );
    // A changed byte anywhere is another ciphertext.
    for at in [HEAD + 5, HEAD + KEM + 3, ct.len() - 1] {
        let mut changed = ct.clone();
        changed[at] ^= 1;
        assert!(shares::open(&label, T, &k, &changed, &pairs(&releases)).is_err());
    }
}

#[test]
fn a_pad_for_one_block_opens_nothing_sealed_for_its_twin() {
    let mut ms = members();
    let k = keys(&ms, 10, 0);
    // Two blocks of slot 10. The victim's ticket is at index 0 of the
    // first, the attacker's at index 0 of the second: the same keys.
    let victim = context(&[1; 32], 0, &[2; 32]);
    let attacker = context(&[3; 32], 0, &[4; 32]);
    let ct = shares::seal(&victim, T, &k, b"transfer 1").unwrap();
    let truth = pads(&ms, victim, &ct);

    // The second block wins. Members answer for the attacker's ticket only,
    // with the label they read from their own chain.
    // (1) The victim's ciphertext, copied whole: refused.
    for (i, m) in ms.iter().enumerate() {
        assert_eq!(
            m.pad(10, 0, i, attacker, &ct).err(),
            Some(Error::WrongLabel)
        );
    }
    // (2) A ciphertext under the attacker's label that carries the victim's
    // ML-KEM ciphertexts. Every member decapsulates the victim's own
    // ciphertext with the key the victim sealed to, and signs the result.
    let mut graft = shares::seal(&attacker, T, &k, b"x").unwrap();
    for i in 0..ms.len() {
        let at = HEAD + WRAP * i;
        graft[at..at + KEM].copy_from_slice(&ct[at..at + KEM]);
    }
    let answers = pads(&ms, attacker, &graft);
    for (a, t) in answers.iter().zip(&truth) {
        assert_ne!(a.pad, t.pad);
    }
    assert_eq!(
        shares::open(&victim, T, &k, &ct, &pairs(&answers)).err(),
        Some(Error::Insufficient)
    );
    // The graft itself is no encryption of anything.
    assert!(shares::open(&attacker, T, &k, &graft, &pairs(&answers)).is_err());

    // The members erase the slot. All seven states together derive no key
    // of it, so the victim's ciphertext has no opener left.
    for m in &mut ms {
        m.void(10);
    }
    for (i, m) in ms.iter().enumerate() {
        assert_eq!(m.pad(10, 0, i, victim, &ct).err(), Some(Error::Key));
    }
    // What the victim would have needed: its own five pads.
    assert_eq!(
        shares::open(&victim, T, &k, &ct, &pairs(&truth[..5])).map(|o| o.plaintext),
        Ok(b"transfer 1".to_vec())
    );
}
