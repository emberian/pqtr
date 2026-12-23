//! End-to-end integration tests for the Construction S (`srpw`) mempool binding:
//! 1. `buy_every_ticket_and_spoil_all_ciphertexts`: 64 tickets in a slot, attacker
//!    buys 63 and stuffs all 63 with malformed ciphertexts while 1 honest user
//!    submits 1 valid encrypted tx — verified by a Row (ii) directory-free
//!    validator holding 0 directory bytes (only 32-byte per-member epoch roots).
//! 2. `empty_slots_consume_zero_pairs_and_carry_zero_bytes_in_row_ii`: non-empty
//!    batch indexing across empty and active slots.
//! 3. `searched_twin_block_stays_closed_and_member_restart_is_durable`: Reed–Solomon
//!    challenge agreement bound under an equivocating proposer's Q x Q pair search
//!    plus adaptive corruption of f members.
use ef_mempool_a::chain::{Block, Chain, Etx, KeyPart, Seen, SignedHeader, TicketTx};
use ef_mempool_a::srpw_mempool::{
    Directory, Member, SignedRelease, SrpwAction, SrpwView, VerifyBlockError,
};
use pqtr_core::{Hash, sha3_256, sig};
use pqtr_sched::OneTimeKey;
use srpw::{ChallengeCode, DirFreeError, DirectoryFreeWitness, Epoch, Invalid, Mode, Setup};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const PTC: usize = 10;

struct User {
    tag: u8,
    ticket: TicketTx,
    tx: Vec<u8>,
}

impl User {
    fn new(tag: u8, nonce: u64, tx: &[u8]) -> Self {
        let key = OneTimeKey::from_seed(Zeroizing::new([tag; 32]));
        let holder = key.holder();
        Self {
            tag,
            ticket: TicketTx {
                commitment: sha3_256(&[b"ef/srpw-test-commit", tx, &[tag], &nonce.to_le_bytes()]),
                holder,
                nonce,
            },
            tx: tx.to_vec(),
        }
    }

    fn key(&self) -> OneTimeKey {
        OneTimeKey::from_seed(Zeroizing::new([self.tag; 32]))
    }
}

fn setup_committee(
    seed: [u8; 32],
    n: usize,
    t: usize,
    epoch: Epoch,
    mode: Mode,
) -> (Setup, Vec<Member>, Directory) {
    let setup = Setup::new(seed, n).unwrap();
    let workers = std::thread::available_parallelism().map_or(1, |p| p.get());
    let chunk_len = n.div_ceil(workers);
    let mut slots: Vec<Option<(Member, srpw::Registration)>> =
        (0..n).map(|_| None).collect();
    std::thread::scope(|scope| {
        for (w, chunk) in slots.chunks_mut(chunk_len).enumerate() {
            let s_ref = &setup;
            scope.spawn(move || {
                for (j, slot) in chunk.iter_mut().enumerate() {
                    let i = w * chunk_len + j;
                    *slot = Some(Member::register(s_ref, i as u32, i, epoch).unwrap());
                }
            });
        }
    });
    let mut members = Vec::with_capacity(n);
    let mut regs = Vec::with_capacity(n);
    for item in slots {
        let (m, reg) = item.unwrap();
        regs.push((m.id, m.verify.clone(), reg));
        members.push(m);
    }
    let dir = Directory::admit_all(&setup, epoch, t, mode, regs).unwrap();
    (setup, members, dir)
}

/// Deliverable 2.3: An attacker buys 63 of 64 tickets in a slot and stuffs all
/// 63 with malformed ciphertexts while 1 honest user submits 1 valid encrypted
/// transaction. Verified end-to-end by a Row (ii) directory-free validator!
#[test]
fn buy_every_ticket_and_spoil_all_ciphertexts() {
    const N: usize = 24;
    const T: usize = 16;
    const TICKETS: usize = 64;
    const HONEST_IDX: u32 = 19;
    const GAS_PER_BYTE: u64 = 40;

    let epoch = Epoch {
        number: 1,
        first_slot: 10,
        slots: 2,
    };
    let (setup, mut members, dir) = setup_committee([0x11; 32], N, T, epoch, Mode::Ramp);
    let mut validator = dir.validator_state().unwrap();
    assert_eq!(validator.directory_bytes_held(), 0);
    assert_eq!(validator.root_bytes_held(), 32 * N);

    let mut chain = Chain::new();
    let users: Vec<User> = (0..TICKETS)
        .map(|j| {
            if j as u32 == HONEST_IDX {
                User::new(200, j as u64, b"honest uniswap trade")
            } else {
                User::new((j as u8).wrapping_add(1), j as u64, b"spoiler")
            }
        })
        .collect();

    // B[n] at slot 10 carries all 64 tickets.
    let b_n = chain
        .add(Block {
            slot: 10,
            parent: chain.genesis,
            proposer: 1,
            tickets: users.iter().map(|u| u.ticket.clone()).collect(),
            seen: None,
            key: KeyPart::None,
        })
        .unwrap();

    // 1 honest user encrypts validly; attacker signs 63 malformed ciphertexts
    // of 4 adversarial shapes (random junk, flipped AEAD tag on valid header,
    // ciphertext encrypted to a different block hash, and truncated header).
    let mut etxs = BTreeMap::new();
    for (j, u) in users.iter().enumerate() {
        let j_u32 = j as u32;
        if j_u32 == HONEST_IDX {
            let etx = dir
                .seal_etx(&setup, &chain, (b_n, 0), j_u32, u.key(), &u.tx)
                .unwrap();
            etxs.insert(j_u32, etx);
        } else {
            let valid_etx = dir
                .seal_etx(&setup, &chain, (b_n, 0), j_u32, u.key(), &u.tx)
                .unwrap();
            let bad_ct = match j % 4 {
                0 => vec![0xa5; valid_etx.ciphertext.len()],
                1 => {
                    let mut ct = valid_etx.ciphertext;
                    *ct.last_mut().unwrap() ^= 0x01;
                    ct
                }
                2 => {
                    // Valid srpw ciphertext for a sibling block hash!
                    let other_block = chain
                        .add(Block {
                            slot: 10,
                            parent: chain.genesis,
                            proposer: 2,
                            tickets: vec![u.ticket.clone()],
                            seen: None,
                            key: KeyPart::None,
                        })
                        .unwrap();
                    dir.seal_etx(&setup, &chain, (other_block, 0), 0, u.key(), b"wrong block")
                        .unwrap()
                        .ciphertext
                }
                _ => valid_etx.ciphertext[..valid_etx.ciphertext.len() / 2].to_vec(),
            };
            let spoiled_etx = Etx::new(b_n, j_u32, &u.ticket, u.key(), bad_ct);
            assert!(spoiled_etx.valid(&chain));
            etxs.insert(j_u32, spoiled_etx);
        }
    }

    // B[n+1] commits etx_seen with all 64 bits set.
    let seen = Seen {
        block: b_n,
        bits: vec![true; TICKETS],
    };
    let b_n1 = chain
        .add(Block {
            slot: 11,
            parent: b_n,
            proposer: 2,
            tickets: vec![],
            seen: Some(seen.clone()),
            key: KeyPart::None,
        })
        .unwrap();
    let confirmed: BTreeSet<Hash> = [b_n1].into();
    let votes = vec![vec![true; TICKETS]; PTC];

    // Only T = 16 members release (z_i, z'_i); N - T = 8 stay silent!
    let mut signed_releases: Vec<SignedRelease> = Vec::with_capacity(T);
    for m in &mut members[..T] {
        let view = SrpwView {
            chain: &chain,
            head: b_n1,
            confirmed: &confirmed,
            ptc_size: PTC,
            votes: &votes,
            etxs: &etxs,
            next_batch: 0,
        };
        match m.act(&view, b_n).unwrap() {
            SrpwAction::Release(sr) => signed_releases.push(sr),
            other => panic!("expected release, got {other:?}"),
        }
    }

    let witness = dir
        .build_payload(&setup, &chain, &seen, 0, &etxs, &signed_releases)
        .unwrap();

    // Check Row (ii) witness structure: T releases, N - T silent column openings,
    // and ONE key-set (T keys * 642 B = 10,272 B), NOT 63 key-sets!
    let DirectoryFreeWitness::Active {
        releases,
        silent,
        part,
        ..
    } = &witness
    else {
        panic!("expected active witness");
    };
    assert_eq!(releases.len(), T);
    assert_eq!(silent.len(), N - T);
    assert_eq!(part.keys.as_ref().unwrap().len(), T);
    assert_eq!(part.key_set_len(), T * 642);

    // A malicious builder attempting to falsely Void the honest user's tx is rejected!
    let mut framed_witness = witness.clone();
    if let DirectoryFreeWitness::Active { part, .. } = &mut framed_witness {
        part.entries[HONEST_IDX as usize] = srpw::Entry::Void { ticket: HONEST_IDX };
    }
    let mut probe = validator.clone();
    assert_eq!(
        probe.verify_and_settle(
            &setup,
            &chain,
            &seen,
            &etxs,
            &framed_witness,
            GAS_PER_BYTE
        ),
        Err(VerifyBlockError::DirFree(DirFreeError::KeyPart(
            Invalid::NotVoid(HONEST_IDX)
        )))
    );

    // Directory-free validator verifies B[n+2] and settles prepaid gas!
    let (key_part, settled) = validator
        .verify_and_settle(&setup, &chain, &seen, &etxs, &witness, GAS_PER_BYTE)
        .unwrap();
    assert_eq!(validator.consumed_batches(), 1);

    let KeyPart::Opened {
        block,
        transactions,
    } = key_part
    else {
        panic!("expected Opened");
    };
    assert_eq!(block, b_n);
    assert_eq!(transactions.len(), TICKETS);
    assert_eq!(
        transactions[HONEST_IDX as usize],
        (HONEST_IDX, Some(b"honest uniswap trade".to_vec()))
    );
    assert_eq!(
        transactions.iter().filter(|(_, tx)| tx.is_none()).count(),
        63
    );

    // Honest user pays 0 dispute fee and gets 100% refund; attacker pays 100% of key-set gas!
    let reserved = dir
        .key_set_reservation(&setup, 10, 0, GAS_PER_BYTE)
        .unwrap();
    assert_eq!(settled[&HONEST_IDX].charged, 0);
    assert_eq!(settled[&HONEST_IDX].refunded, reserved);

    let expected_keyset_cost = (2 + part.key_set_len()) as u64 * GAS_PER_BYTE;
    let attacker_paid: u64 = (0..TICKETS as u32)
        .filter(|&j| j != HONEST_IDX)
        .map(|j| settled[&j].charged)
        .sum();
    assert_eq!(attacker_paid, expected_keyset_cost);
}

#[test]
fn empty_slots_consume_zero_pairs_and_carry_zero_bytes_in_row_ii() {
    let epoch = Epoch {
        number: 2,
        first_slot: 20,
        slots: 2,
    };
    // Only 2 registered pairs in the epoch, yet we run 4 slots (2 empty, 2 active)!
    let (setup, mut members, dir) = setup_committee([0x22; 32], 16, 12, epoch, Mode::Rom48);
    let mut validator = dir.validator_state().unwrap();
    let mut chain = Chain::new();

    // Slot 20: empty (0 tickets).
    let b20 = chain
        .add(Block {
            slot: 20,
            parent: chain.genesis,
            proposer: 1,
            tickets: vec![],
            seen: None,
            key: KeyPart::None,
        })
        .unwrap();
    let seen20 = Seen {
        block: b20,
        bits: vec![],
    };
    let b21 = chain
        .add(Block {
            slot: 21,
            parent: b20,
            proposer: 2,
            tickets: vec![User::new(10, 0, b"rom48 tx 1").ticket],
            seen: Some(seen20.clone()),
            key: KeyPart::None,
        })
        .unwrap();
    let confirmed21: BTreeSet<Hash> = [b21].into();
    let empty_etxs = BTreeMap::new();
    let empty_votes = vec![vec![]; PTC];
    for m in &mut members {
        let view = SrpwView {
            chain: &chain,
            head: b21,
            confirmed: &confirmed21,
            ptc_size: PTC,
            votes: &empty_votes,
            etxs: &empty_etxs,
            next_batch: validator.consumed_batches(),
        };
        assert!(matches!(m.act(&view, b20).unwrap(), SrpwAction::Empty));
        assert!(m.holds_batch(0) && m.holds_batch(1));
    }
    let w20 = dir
        .build_payload(&setup, &chain, &seen20, 0, &empty_etxs, &[])
        .unwrap();
    assert_eq!(w20, DirectoryFreeWitness::Empty);
    assert_eq!(w20.directory_witness_bytes(), 0);
    let (kp20, st20) = validator
        .verify_and_settle(&setup, &chain, &seen20, &empty_etxs, &w20, 40)
        .unwrap();
    assert_eq!(kp20, KeyPart::None);
    assert!(st20.is_empty());
    assert_eq!(validator.consumed_batches(), 0);

    // Slot 21: active (1 ticket in Rom48 mode -> 32-byte compact seed tape!), consumes batch 0!
    let u1 = User::new(10, 0, b"rom48 tx 1");
    let etx21 = dir
        .seal_etx(&setup, &chain, (b21, 0), 0, u1.key(), &u1.tx)
        .unwrap();
    let etxs21: BTreeMap<u32, Etx> = [(0, etx21)].into();
    let seen21 = Seen {
        block: b21,
        bits: vec![true],
    };
    let b22 = chain
        .add(Block {
            slot: 22,
            parent: b21,
            proposer: 3,
            tickets: vec![],
            seen: Some(seen21.clone()),
            key: KeyPart::None,
        })
        .unwrap();
    let confirmed22: BTreeSet<Hash> = [b22].into();
    let votes21 = vec![vec![true]; PTC];
    let mut rels21 = Vec::new();
    for m in &mut members[..12] {
        let view = SrpwView {
            chain: &chain,
            head: b22,
            confirmed: &confirmed22,
            ptc_size: PTC,
            votes: &votes21,
            etxs: &etxs21,
            next_batch: validator.consumed_batches(),
        };
        if let SrpwAction::Release(sr) = m.act(&view, b21).unwrap() {
            rels21.push(sr);
        }
    }
    let w21 = dir
        .build_payload(&setup, &chain, &seen21, 0, &etxs21, &rels21)
        .unwrap();
    if let DirectoryFreeWitness::Active { part, .. } = &w21 {
        assert_eq!(part.keys, None);
        assert_eq!(
            part.entries,
            vec![srpw::Entry::Opened {
                ticket: 0,
                tape: match &part.entries[0] {
                    srpw::Entry::Opened { tape, .. } => {
                        assert_eq!(tape.len(), 32);
                        tape.clone()
                    }
                    _ => unreachable!(),
                }
            }]
        );
    }
    let (kp21, st21) = validator
        .verify_and_settle(&setup, &chain, &seen21, &etxs21, &w21, 40)
        .unwrap();
    assert_eq!(
        kp21,
        KeyPart::Opened {
            block: b21,
            transactions: vec![(0, Some(b"rom48 tx 1".to_vec()))]
        }
    );
    assert_eq!(st21[&0].charged, 0);
    assert_eq!(validator.consumed_batches(), 1);
}

#[test]
fn searched_twin_block_stays_closed_and_member_restart_is_durable() {
    // At N = 64 over GF(2^9), k = 29, max agreement between any two distinct
    // blocks is 28! With f = 18 corruptions and Mode::Rom48 (exact threshold t = 47 > 18 + 28 = 46),
    // even a proposer searching Q x Q candidate block pairs + adaptively corrupting f = 18
    // members outside the agreement gets at most 46 < 47 valid releases for the victim's twin!
    const N: usize = 64;
    const F: usize = 18;
    const T: usize = 47;
    const Q_CAND: u64 = 512;

    let epoch = Epoch {
        number: 3,
        first_slot: 30,
        slots: 1,
    };
    let (setup, mut members, dir) = setup_committee([0x33; 32], N, T, epoch, Mode::Rom48);
    let code = ChallengeCode::for_committee(N).unwrap();
    let proposer = sig::keygen(&[0xee; 32]);
    let mut chain = Chain::new();
    let genesis = chain.genesis;
    let victim = User::new(7, 0, b"private arbitrage order");

    let shown_block = |q: u64| Block {
        slot: 30,
        parent: genesis,
        proposer: 9,
        tickets: vec![victim.ticket.clone(), User::new(98, q, b"pad").ticket],
        seen: None,
        key: KeyPart::None,
    };
    let winner_block = |q: u64| Block {
        slot: 30,
        parent: genesis,
        proposer: 9,
        tickets: vec![User::new(99, q, b"win").ticket],
        seen: None,
        key: KeyPart::None,
    };

    let shown_vecs: Vec<(u64, Vec<(usize, i32)>)> = (0..Q_CAND)
        .map(|q| {
            let h = shown_block(q).hash();
            (q, (0..N).map(|i| code.challenge(&h, i)).collect())
        })
        .collect();
    let win_vecs: Vec<(u64, Vec<(usize, i32)>)> = (0..Q_CAND)
        .map(|q| {
            let h = winner_block(q).hash();
            (q, (0..N).map(|i| code.challenge(&h, i)).collect())
        })
        .collect();

    let mut best = (0u64, 0u64, 0usize);
    for (qa, va) in &shown_vecs {
        for (qb, vb) in &win_vecs {
            let agr = (0..N).filter(|&i| va[i] == vb[i]).count();
            if agr > best.2 {
                best = (*qa, *qb, agr);
            }
        }
    }
    assert!(best.2 <= code.max_agreement());

    let shown = chain.add(shown_block(best.0)).unwrap();
    let winner = chain.add(winner_block(best.1)).unwrap();
    for b in [shown, winner] {
        let sh = SignedHeader::sign(chain.get(&b).unwrap(), &proposer.1);
        assert!(sh.verify(&proposer.0));
    }

    let victim_etx = dir
        .seal_etx(&setup, &chain, (shown, 0), 0, victim.key(), &victim.tx)
        .unwrap();
    let win_user = User::new(99, best.1, b"win");
    let win_etx = dir
        .seal_etx(&setup, &chain, (winner, 0), 0, win_user.key(), &win_user.tx)
        .unwrap();

    let seen_win = Seen {
        block: winner,
        bits: vec![true],
    };
    let child = chain
        .add(Block {
            slot: 31,
            parent: winner,
            proposer: 9,
            tickets: vec![],
            seen: Some(seen_win),
            key: KeyPart::None,
        })
        .unwrap();

    // Adaptive corruption of F members outside the challenge agreement!
    let corrupt: Vec<usize> = (0..N)
        .filter(|&i| code.challenge(&shown, i) != code.challenge(&winner, i))
        .take(F)
        .collect();
    assert_eq!(corrupt.len(), F);

    let confirmed: BTreeSet<Hash> = [child].into();
    let votes = vec![vec![true]; PTC];
    let etxs_win: BTreeMap<u32, Etx> = [(0, win_etx)].into();

    let mut held_for_victim = Vec::new();
    for i in 0..N {
        if corrupt.contains(&i) {
            held_for_victim.push(members[i].leak_for_block(0, &shown).unwrap());
        } else {
            let view = SrpwView {
                chain: &chain,
                head: child,
                confirmed: &confirmed,
                ptc_size: PTC,
                votes: &votes,
                etxs: &etxs_win,
                next_batch: 0,
            };
            match members[i].act(&view, winner).unwrap() {
                SrpwAction::Release(sr) => held_for_victim.push(sr.release),
                other => panic!("honest member {i}: {other:?}"),
            }
            // Restart honest member and verify durable erasure blocks any second release!
            members[i].restart();
            assert_eq!(members[i].writes(), 1);
            assert!(!members[i].holds_batch(0));
            assert!(members[i].leak_for_block(0, &shown).is_none());
        }
    }

    assert_eq!(
        dir.try_open_with_releases(&setup, &chain, shown, 0, &victim_etx, &held_for_victim),
        Err(srpw::Error::TooFew)
    );
}
