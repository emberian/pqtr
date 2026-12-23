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
//! 4. `rom_compact_opens_under_both_validators_with_a_key_set_or_a_proof`: the compact
//!    adaptive-opening mode end to end, its sizes, and `B[n+2]` read by a validator
//!    that holds the directory.
//! 5. `a_late_bitfield_voids_and_refunds_so_a_reader_of_the_plaintext_cannot_front_run`:
//!    two forks of one ticket block; on the one whose next block skipped slots nothing
//!    of the ticket block executes and nothing is charged.
//! 6. `after_a_rejected_payload_the_next_one_executes_both_batches_first`: the two
//!    batches in order before ordinary transactions, and refusals that cannot be shown
//!    again one block later.
use ef_mempool_a::chain::{Block, Chain, Etx, KeyPart, Seen, SignedHeader, TicketTx};
use ef_mempool_a::srpw_mempool::{
    Directory, DirectoryValidator, Member, SignedRelease, SrpwAction, SrpwView, VerifyBlockError,
};
use ef_mempool_a::srpw_rules::{
    BoundRefusal, Ledger, OrderError, Payload, Step, Succession, due, succession,
};
use pqtr_core::{Hash, sha3_256, sig};
use pqtr_sched::{OneTimeKey, OneTimeSignature};
use srpw::{
    ChallengeCode, DirFreeError, DirectoryFreeWitness, Epoch, Invalid, Mode, ProofPolicy, Setup,
    SuccinctError, TicketVerdict, VoidProof,
};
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
    let mut slots: Vec<Option<(Member, srpw::Registration)>> = (0..n).map(|_| None).collect();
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
            b_n1,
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
        .verify_and_settle(&setup, &chain, b_n1, &seen, &etxs, &witness, GAS_PER_BYTE)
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
        .verify_and_settle(&setup, &chain, b21, &seen20, &empty_etxs, &w20, 40)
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
        .verify_and_settle(&setup, &chain, b22, &seen21, &etxs21, &w21, 40)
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

const GAS: u64 = 40;

fn block(slot: u64, parent: Hash, tickets: &[&User], seen: Option<Seen>) -> Block {
    Block {
        slot,
        parent,
        proposer: slot as u32,
        tickets: tickets.iter().map(|u| u.ticket.clone()).collect(),
        seen,
        key: KeyPart::None,
    }
}

/// The releases of `who` for `block`, each of whom must release.
#[allow(clippy::too_many_arguments)]
fn release(
    members: &mut [Member],
    who: std::ops::Range<usize>,
    chain: &Chain,
    head: Hash,
    confirmed: &BTreeSet<Hash>,
    etxs: &BTreeMap<u32, Etx>,
    next_batch: usize,
    block: Hash,
) -> Vec<SignedRelease> {
    let tickets = chain.get(&block).unwrap().tickets.len();
    let votes = vec![vec![true; tickets]; PTC];
    who.map(|i| {
        let view = SrpwView {
            chain,
            head,
            confirmed,
            ptc_size: PTC,
            votes: &votes,
            etxs,
            next_batch,
        };
        match members[i].act(&view, block).unwrap() {
            SrpwAction::Release(sr) => sr,
            other => panic!("member {i}: {other:?}"),
        }
    })
    .collect()
}

/// `Mode::RomCompact` end to end, with the sizes of the brief, under a validator that
/// holds only the roots and under one that holds the directory; the latter takes
/// nothing, a key set or a succinct proof for the void tickets, and all agree.
#[test]
fn rom_compact_opens_under_both_validators_with_a_key_set_or_a_proof() {
    const N: usize = 24;
    const T: usize = 16;
    let mode = Mode::RomCompact;

    // Sizes at the reference committee: 3,536 bytes over the plaintext, 608 of one-time
    // signature, 4,144 in all, and a 32-byte tape per opened ticket in B[n+2].
    let at_128 = Setup::new([0x44; 32], 128).unwrap();
    assert_eq!(at_128.ciphertext_overhead(mode), 3_536);
    assert_eq!(OneTimeSignature::LEN, 608);
    assert_eq!(
        at_128.ciphertext_overhead(mode) + OneTimeSignature::LEN,
        4_144
    );
    assert_eq!(at_128.ciphertext_overhead(Mode::Rom48), 8_240);

    let epoch = Epoch {
        number: 4,
        first_slot: 10,
        slots: 1,
    };
    let (setup, mut members, dir) = setup_committee([0x45; 32], N, T, epoch, mode);
    let mut chain = Chain::new();
    let users: Vec<User> = (0..6)
        .map(|j| User::new(60 + j as u8, j as u64, format!("compact tx {j}").as_bytes()))
        .collect();
    let refs: Vec<&User> = users.iter().collect();
    let b0 = chain.add(block(10, chain.genesis, &refs, None)).unwrap();
    let other = chain
        .add(Block {
            proposer: 77,
            ..block(10, chain.genesis, &refs[4..5], None)
        })
        .unwrap();

    // Tickets 0, 2 and 5 are honest; 1 has a flipped tag, 3 is cut short, 4 is sealed to
    // a sibling block.
    let mut etxs = BTreeMap::new();
    for (j, u) in users.iter().enumerate() {
        let good = dir
            .seal_etx(&setup, &chain, (b0, 0), j as u32, u.key(), &u.tx)
            .unwrap();
        assert_eq!(
            good.ciphertext.len(),
            setup.ciphertext_overhead(mode) + 32 + u.tx.len()
        );
        let ct = match j {
            1 => {
                let mut ct = good.ciphertext;
                *ct.last_mut().unwrap() ^= 1;
                ct
            }
            3 => good.ciphertext[..good.ciphertext.len() / 2].to_vec(),
            4 => {
                dir.seal_etx(&setup, &chain, (other, 0), 0, u.key(), &u.tx)
                    .unwrap()
                    .ciphertext
            }
            _ => good.ciphertext,
        };
        etxs.insert(j as u32, Etx::new(b0, j as u32, &u.ticket, u.key(), ct));
    }
    let seen = Seen {
        block: b0,
        bits: vec![true; 6],
    };
    let b1 = chain.add(block(11, b0, &[], Some(seen.clone()))).unwrap();
    // A sibling bitfield that sees only the honest tickets.
    let seen_honest = Seen {
        block: b0,
        bits: vec![true, false, true, false, false, true],
    };
    let b1_honest = chain
        .add(Block {
            proposer: 78,
            ..block(11, b0, &[], Some(seen_honest.clone()))
        })
        .unwrap();
    let confirmed: BTreeSet<Hash> = [b1].into();
    let rels = release(&mut members, 0..T, &chain, b1, &confirmed, &etxs, 0, b0);

    let expected: Vec<(u32, Option<Vec<u8>>)> = (0u32..6)
        .map(|j| {
            (
                j,
                [0, 2, 5].contains(&j).then(|| users[j as usize].tx.clone()),
            )
        })
        .collect();

    // Row (ii): roots only.
    let mut roots_only = dir.validator_state().unwrap();
    let witness = dir
        .build_payload(&setup, &chain, &seen, 0, &etxs, &rels)
        .unwrap();
    let DirectoryFreeWitness::Active { part, .. } = &witness else {
        panic!("expected an active witness");
    };
    for e in &part.entries {
        if let srpw::Entry::Opened { tape, .. } = e {
            assert_eq!(tape.len(), 32);
        }
    }
    let (kp, _) = roots_only
        .verify_and_settle(&setup, &chain, b1, &seen, &etxs, &witness, GAS)
        .unwrap();
    assert_eq!(
        kp,
        KeyPart::Opened {
            block: b0,
            transactions: expected.clone()
        }
    );

    // Row (i): the directory, and a key set (the shorter one at this size).
    let by_keys = dir
        .open_block(
            &setup,
            &chain,
            &seen,
            0,
            &etxs,
            &rels,
            ProofPolicy::Smallest,
        )
        .unwrap()
        .unwrap();
    assert!(matches!(by_keys.proof, VoidProof::KeySet(ref k) if k.len() == T));
    assert_eq!(by_keys.proof.wire_len(), 2 + T * 642);
    assert_eq!(by_keys.verdict_bytes(), 3 * 33 + 3);
    let mut holder = DirectoryValidator::new(&dir);
    let reserved = holder.reserved_gas_per_ticket(GAS);
    let (txs, settled) = holder
        .verify_and_settle(&setup, &chain, b1, &seen, &etxs, Some(&by_keys), GAS)
        .unwrap();
    assert_eq!(txs, expected);
    assert_eq!(holder.consumed_batches(), 1);
    for j in [0u32, 2, 5] {
        assert_eq!((settled[&j].charged, settled[&j].refunded), (0, reserved));
    }
    let paid: u64 = [1u32, 3, 4].iter().map(|j| settled[j].charged).sum();
    assert_eq!(paid, by_keys.proof.wire_len() as u64 * GAS);

    // The same block under a succinct proof: over the reserved bytes at this committee
    // size, and accepted with the same transactions by a chain that reserves for it.
    let by_proof = dir
        .open_block(
            &setup,
            &chain,
            &seen,
            0,
            &etxs,
            &rels,
            ProofPolicy::Succinct,
        )
        .unwrap()
        .unwrap();
    assert_eq!(by_proof.statement, by_keys.statement);
    let proof_bytes = by_proof.proof.wire_len();
    assert!(matches!(by_proof.proof, VoidProof::Succinct(_)) && proof_bytes > 2 + T * 642);
    assert_eq!(
        DirectoryValidator::new(&dir).verify_and_settle(
            &setup,
            &chain,
            b1,
            &seen,
            &etxs,
            Some(&by_proof),
            GAS
        ),
        Err(VerifyBlockError::EvidenceOverCap {
            bytes: proof_bytes,
            cap: 2 + T * 642
        })
    );
    let mut roomy = DirectoryValidator::new(&dir).with_evidence_cap(proof_bytes);
    let (txs, settled) = roomy
        .verify_and_settle(&setup, &chain, b1, &seen, &etxs, Some(&by_proof), GAS)
        .unwrap();
    assert_eq!(txs, expected);
    let paid: u64 = [1u32, 3, 4].iter().map(|j| settled[j].charged).sum();
    assert_eq!(paid, proof_bytes as u64 * GAS);
    assert_eq!(settled[&0].charged, 0);

    // A builder cannot pass the honest ticket 2 off as void, under either justification,
    // nor present the opening as another batch's, nor leave the void tickets unjustified.
    let mut framed = by_keys.clone();
    framed.statement.verdicts[2] = TicketVerdict::Void {
        ct_digest: by_keys.statement.verdicts[2].ct_digest(),
        mode,
    };
    assert_eq!(
        DirectoryValidator::new(&dir).verify_and_settle(
            &setup,
            &chain,
            b1,
            &seen,
            &etxs,
            Some(&framed),
            GAS
        ),
        Err(VerifyBlockError::Opening(SuccinctError::FalseVoid(2)))
    );
    let mut framed = by_proof.clone();
    framed.statement.verdicts[2] = TicketVerdict::Void {
        ct_digest: by_proof.statement.verdicts[2].ct_digest(),
        mode,
    };
    assert!(matches!(
        DirectoryValidator::new(&dir)
            .with_evidence_cap(proof_bytes)
            .verify_and_settle(&setup, &chain, b1, &seen, &etxs, Some(&framed), GAS),
        Err(VerifyBlockError::Opening(_))
    ));
    let mut moved = by_keys.clone();
    moved.statement.slot += 1;
    assert_eq!(
        DirectoryValidator::new(&dir).verify_and_settle(
            &setup,
            &chain,
            b1,
            &seen,
            &etxs,
            Some(&moved),
            GAS
        ),
        Err(VerifyBlockError::Statement)
    );
    let mut bare = by_keys.clone();
    bare.proof = VoidProof::None;
    assert_eq!(
        DirectoryValidator::new(&dir).verify_and_settle(
            &setup,
            &chain,
            b1,
            &seen,
            &etxs,
            Some(&bare),
            GAS
        ),
        Err(VerifyBlockError::Opening(SuccinctError::MissingVoidProof(
            1
        )))
    );

    // On the fork whose bitfield sees only the honest tickets, B[n+2] carries three
    // tapes and no key at all, and a key set there is refused.
    let honest_etxs: BTreeMap<u32, Etx> = etxs
        .iter()
        .filter(|(j, _)| [0, 2, 5].contains(*j))
        .map(|(j, e)| (*j, e.clone()))
        .collect();
    let clean = dir
        .open_block(
            &setup,
            &chain,
            &seen_honest,
            0,
            &honest_etxs,
            &rels,
            ProofPolicy::Smallest,
        )
        .unwrap()
        .unwrap();
    assert_eq!(clean.proof, VoidProof::None);
    assert_eq!((clean.proof.wire_len(), clean.verdict_bytes()), (0, 99));
    let (txs, settled) = DirectoryValidator::new(&dir)
        .verify_and_settle(
            &setup,
            &chain,
            b1_honest,
            &seen_honest,
            &honest_etxs,
            Some(&clean),
            GAS,
        )
        .unwrap();
    assert_eq!(txs.len(), 3);
    assert!(txs.iter().all(|(_, tx)| tx.is_some()));
    assert!(
        settled
            .values()
            .all(|s| s.charged == 0 && s.refunded == reserved)
    );
    let mut padded = clean.clone();
    padded.proof = by_keys.proof.clone();
    assert_eq!(
        DirectoryValidator::new(&dir).verify_and_settle(
            &setup,
            &chain,
            b1_honest,
            &seen_honest,
            &honest_etxs,
            Some(&padded),
            GAS
        ),
        Err(VerifyBlockError::Opening(
            SuccinctError::VoidProofWithoutVoid
        ))
    );
}

/// The post's fourth reorganisation case. Members release for B_0 on the fork where B_1
/// came in the next slot. The proposer of a later slot, who has read the plaintext, builds
/// B_1' on B_0 one slot late with the same bitfield and its own transaction in front. On
/// that fork the tickets of B_0 are void: the opening that verifies on the first fork is
/// refused, no batch of B_0 is due, every reservation comes back whole, the members there
/// erase the batch without releasing, and the fork's next ticket block opens as usual.
#[test]
fn a_late_bitfield_voids_and_refunds_so_a_reader_of_the_plaintext_cannot_front_run() {
    const N: usize = 24;
    const T: usize = 16;
    let mode = Mode::RomCompact;
    let epoch = Epoch {
        number: 5,
        first_slot: 10,
        slots: 4,
    };
    let (setup, mut members, dir) = setup_committee([0x46; 32], N, T, epoch, mode);
    let mut chain = Chain::new();
    let victim = User::new(81, 0, b"buy 100 ETH at market");
    let bystander = User::new(82, 1, b"transfer");
    let b0 = chain
        .add(block(10, chain.genesis, &[&victim, &bystander], None))
        .unwrap();
    let etxs: BTreeMap<u32, Etx> = [(0u32, &victim), (1, &bystander)]
        .into_iter()
        .map(|(j, u)| {
            (
                j,
                dir.seal_etx(&setup, &chain, (b0, 0), j, u.key(), &u.tx)
                    .unwrap(),
            )
        })
        .collect();
    let seen = Seen {
        block: b0,
        bits: vec![true, true],
    };

    // Fork A: the bitfield in the next slot. Sixteen members release, the batch opens.
    let b1 = chain.add(block(11, b0, &[], Some(seen.clone()))).unwrap();
    assert_eq!(
        succession(&chain, b1, b0),
        Some(Succession::Adjacent { child: b1 })
    );
    let confirmed_a: BTreeSet<Hash> = [b1].into();
    let rels = release(&mut members, 0..T, &chain, b1, &confirmed_a, &etxs, 0, b0);
    let opening = dir
        .open_block(
            &setup,
            &chain,
            &seen,
            0,
            &etxs,
            &rels,
            ProofPolicy::Smallest,
        )
        .unwrap()
        .unwrap();
    assert_eq!(opening.proof, VoidProof::None);
    let witness = dir
        .build_payload(&setup, &chain, &seen, 0, &etxs, &rels)
        .unwrap();
    let mut on_a = DirectoryValidator::new(&dir);
    let reserved = on_a.reserved_gas_per_ticket(GAS);
    let (txs, _) = on_a
        .verify_and_settle(&setup, &chain, b1, &seen, &etxs, Some(&opening), GAS)
        .unwrap();
    assert_eq!(txs[0], (0, Some(victim.tx.clone())));

    // The releases are public, so the proposer of slot 13 reads the victim's order.
    let leaked: Vec<srpw::FullRelease> = rels.iter().map(|sr| sr.release.clone()).collect();
    assert_eq!(
        dir.try_open_with_releases(&setup, &chain, b0, 0, &etxs[&0], &leaked),
        Ok(victim.tx.clone())
    );

    // Fork B: B_1' on B_0 at slot 12, the same bitfield, slot 11 missed. It carries a
    // ticket of its own, so that the fork can be seen to go on.
    let later = User::new(83, 2, b"fork B order");
    let b1_late = chain
        .add(block(12, b0, &[&later], Some(seen.clone())))
        .unwrap();
    assert_eq!(
        succession(&chain, b1_late, b0),
        Some(Succession::VoidRefunded { child: b1_late })
    );
    // The opening and the witness that verify on fork A are refused here for the late
    // slot alone: they are the same bytes for the same bitfield.
    let mut on_b = DirectoryValidator::new(&dir);
    assert_eq!(
        on_b.verify_and_settle(&setup, &chain, b1_late, &seen, &etxs, Some(&opening), GAS),
        Err(VerifyBlockError::NotAdjacent)
    );
    let mut roots_on_b = dir.validator_state().unwrap();
    assert_eq!(
        roots_on_b.verify_and_settle(&setup, &chain, b1_late, &seen, &etxs, &witness, GAS),
        Err(VerifyBlockError::NotAdjacent)
    );
    assert!(
        dir.validator_state()
            .unwrap()
            .verify_and_settle(&setup, &chain, b1, &seen, &etxs, &witness, GAS)
            .is_ok()
    );

    // No batch of B_0 is due on fork B: a payload that executes it is refused, and the
    // proposer's own transaction runs with nothing of B_0 behind it.
    let late_seen = Seen {
        block: b1_late,
        bits: vec![true],
    };
    let c1 = chain
        .add(block(13, b1_late, &[], Some(late_seen.clone())))
        .unwrap();
    let mut ledger = Ledger::default();
    assert_eq!(due(&chain, &ledger, b1_late), Vec::<Hash>::new());
    let front_run = Payload {
        steps: vec![
            Step::Ordinary(b"buy ahead of the victim".to_vec()),
            Step::Batch {
                block: b0,
                transactions: txs.clone(),
            },
        ],
    };
    let openings: BTreeMap<Hash, _> = [(b0, opening.clone())].into();
    let all_etxs: BTreeMap<Hash, BTreeMap<u32, Etx>> = [(b0, etxs.clone())].into();
    assert_eq!(
        on_b.accept_payload(
            &setup,
            &chain,
            &mut ledger,
            c1,
            &front_run,
            &openings,
            &all_etxs,
            GAS
        ),
        Err(VerifyBlockError::Order(OrderError::NotDue(b0)))
    );
    let alone = Payload {
        steps: vec![Step::Ordinary(b"buy ahead of the victim".to_vec())],
    };
    assert_eq!(
        on_b.accept_payload(
            &setup,
            &chain,
            &mut ledger,
            c1,
            &alone,
            &openings,
            &all_etxs,
            GAS
        ),
        Ok(BTreeMap::new())
    );

    // Every ticket of B_0 is refunded in full on fork B and nothing is charged; the batch
    // is spent, and both kinds of validator agree.
    for refunds in [
        on_b.void_refund(&chain, b1_late, b0, GAS).unwrap(),
        roots_on_b.void_refund(&chain, b1_late, b0, GAS).unwrap(),
    ] {
        assert_eq!(refunds.len(), 2);
        assert!(
            refunds
                .values()
                .all(|s| s.charged == 0 && s.refunded == reserved)
        );
    }
    assert_eq!(
        (on_b.consumed_batches(), roots_on_b.consumed_batches()),
        (1, 1)
    );
    // A refund is not on offer where the bitfield came in time.
    assert_eq!(
        on_a.void_refund(&chain, b1, b0, GAS),
        Err(VerifyBlockError::Chain)
    );

    // The eight members that had not released follow fork B: none releases for B_0, and
    // each erases the batch, so its pair can never answer another block.
    let confirmed_b: BTreeSet<Hash> = [b1_late, c1].into();
    let votes = vec![vec![true, true]; PTC];
    for m in &mut members[T..] {
        // An unconfirmed late block erases nothing.
        let unconfirmed = SrpwView {
            chain: &chain,
            head: b1_late,
            confirmed: &confirmed_a,
            ptc_size: PTC,
            votes: &votes,
            etxs: &etxs,
            next_batch: 0,
        };
        assert!(matches!(
            m.act(&unconfirmed, b0).unwrap(),
            SrpwAction::Refuse(BoundRefusal { anchor, .. }) if anchor == b1_late
        ));
        assert!(m.holds_batch(0));
        let view = SrpwView {
            confirmed: &confirmed_b,
            ..unconfirmed
        };
        assert!(matches!(
            m.act(&view, b0).unwrap(),
            SrpwAction::VoidRefunded
        ));
        assert!(!m.holds_batch(0) && m.holds_batch(1));
        assert_eq!(m.writes(), 1);
        assert!(m.leak_for_block(0, &b1_late).is_none());
    }

    // Fork B goes on: the ticket of B_1' uses batch 1 and opens.
    let late_etxs: BTreeMap<u32, Etx> = [(
        0u32,
        dir.seal_etx(&setup, &chain, (b1_late, 1), 0, later.key(), &later.tx)
            .unwrap(),
    )]
    .into();
    let late_rels = release(
        &mut members,
        4..4 + T,
        &chain,
        c1,
        &confirmed_b,
        &late_etxs,
        1,
        b1_late,
    );
    let late_opening = dir
        .open_block(
            &setup,
            &chain,
            &late_seen,
            1,
            &late_etxs,
            &late_rels,
            ProofPolicy::Smallest,
        )
        .unwrap()
        .unwrap();
    let (late_txs, _) = on_b
        .verify_and_settle(
            &setup,
            &chain,
            c1,
            &late_seen,
            &late_etxs,
            Some(&late_opening),
            GAS,
        )
        .unwrap();
    assert_eq!(late_txs, vec![(0, Some(later.tx.clone()))]);
    assert_eq!(on_b.consumed_batches(), 2);
}

/// B_{-1}, B_0 and B_1 in consecutive slots. The beacon part of B_1 is confirmed and its
/// payload, which was to execute the batch of B_{-1}, is rejected. Members still release
/// for B_0, and the payload of the next block, two slots later, executes the batch of
/// B_{-1} and then the batch of B_0 before anything else. In a second telling, members
/// first refuse B_0 at B_1; that refusal is good for the block built on B_1 and for no
/// later one.
#[test]
fn after_a_rejected_payload_the_next_one_executes_both_batches_first() {
    const N: usize = 24;
    const T: usize = 16;
    let mode = Mode::RomCompact;
    let epoch = Epoch {
        number: 6,
        first_slot: 9,
        slots: 2,
    };
    let (setup, mut members, dir) = setup_committee([0x47; 32], N, T, epoch, mode);
    let mut chain = Chain::new();
    let a = User::new(91, 0, b"order of slot 9");
    let b = User::new(92, 1, b"order of slot 10");
    let one = |bits: Hash| Seen {
        block: bits,
        bits: vec![true],
    };
    let bm1 = chain.add(block(9, chain.genesis, &[&a], None)).unwrap();
    let b0 = chain.add(block(10, bm1, &[&b], Some(one(bm1)))).unwrap();
    let b1 = chain.add(block(11, b0, &[], Some(one(b0)))).unwrap();
    let etxs_a: BTreeMap<u32, Etx> = [(
        0u32,
        dir.seal_etx(&setup, &chain, (bm1, 0), 0, a.key(), &a.tx)
            .unwrap(),
    )]
    .into();
    let etxs_b: BTreeMap<u32, Etx> = [(
        0u32,
        dir.seal_etx(&setup, &chain, (b0, 1), 0, b.key(), &b.tx)
            .unwrap(),
    )]
    .into();
    let all_etxs: BTreeMap<Hash, BTreeMap<u32, Etx>> =
        [(bm1, etxs_a.clone()), (b0, etxs_b.clone())].into();

    // B_0 is confirmed: releases for B_{-1}. The payload of B_0 had nothing due.
    let mut ledger = Ledger::default();
    let mut validator = DirectoryValidator::new(&dir);
    assert_eq!(
        validator.accept_payload(
            &setup,
            &chain,
            &mut ledger,
            b0,
            &Payload::default(),
            &BTreeMap::new(),
            &all_etxs,
            GAS
        ),
        Ok(BTreeMap::new())
    );
    let rels_a = release(
        &mut members,
        0..T,
        &chain,
        b0,
        &[b0].into(),
        &etxs_a,
        0,
        bm1,
    );
    let open_a = dir
        .open_block(
            &setup,
            &chain,
            &one(bm1),
            0,
            &etxs_a,
            &rels_a,
            ProofPolicy::Smallest,
        )
        .unwrap()
        .unwrap();
    assert_eq!(due(&chain, &ledger, b0), vec![bm1]);

    // The payload of B_1 is rejected; its beacon part, with the bitfield for B_0, stands.
    chain.rejected.insert(b1);
    assert_eq!(due(&chain, &ledger, b1), vec![bm1, b0]);
    let batch_a = Step::Batch {
        block: bm1,
        transactions: vec![(0, Some(a.tx.clone()))],
    };
    let batch_b = Step::Batch {
        block: b0,
        transactions: vec![(0, Some(b.tx.clone()))],
    };
    let ordinary = Step::Ordinary(b"an ordinary swap".to_vec());
    let b2 = chain.add(block(13, b1, &[], None)).unwrap();

    // Second telling first, on copies: nine members (more than N - T = 8) do not hold
    // B_1 as confirmed and refuse B_0 at B_1.
    {
        let mut ledger = ledger.clone();
        let mut validator = DirectoryValidator::new(&dir);
        validator
            .accept_payload(
                &setup,
                &chain,
                &mut ledger,
                b0,
                &Payload::default(),
                &BTreeMap::new(),
                &all_etxs,
                GAS,
            )
            .unwrap();
        let votes = vec![vec![true]; PTC];
        let unconfirmed: BTreeSet<Hash> = [b0].into();
        let refusals: Vec<BoundRefusal> = members[..9]
            .iter_mut()
            .map(|m| {
                let view = SrpwView {
                    chain: &chain,
                    head: b1,
                    confirmed: &unconfirmed,
                    ptc_size: PTC,
                    votes: &votes,
                    etxs: &etxs_b,
                    next_batch: 1,
                };
                match m.act(&view, b0).unwrap() {
                    SrpwAction::Refuse(r) => r,
                    other => panic!("{other:?}"),
                }
            })
            .collect();
        assert!(refusals.iter().all(|r| r.anchor == b1 && r.block == b0));
        let refuse = Step::Refused {
            block: b0,
            refusals: refusals.clone(),
        };
        let openings: BTreeMap<Hash, _> = [(bm1, open_a.clone())].into();
        // The block built on B_1 executes the batch of B_{-1} and carries the refusal.
        let with_refusal = Payload {
            steps: vec![batch_a.clone(), refuse.clone(), ordinary.clone()],
        };
        validator
            .accept_payload(
                &setup,
                &chain,
                &mut ledger,
                b2,
                &with_refusal,
                &openings,
                &all_etxs,
                GAS,
            )
            .unwrap();
        assert_eq!(due(&chain, &ledger, b2), vec![b0]);
        // One block later the same refusals are shown again, to keep B_0 closed.
        let b3 = chain.add(block(14, b2, &[], None)).unwrap();
        let replay = Payload {
            steps: vec![refuse, ordinary.clone()],
        };
        assert_eq!(
            validator.accept_payload(
                &setup,
                &chain,
                &mut ledger,
                b3,
                &replay,
                &openings,
                &all_etxs,
                GAS
            ),
            Err(VerifyBlockError::Order(OrderError::StaleRefusal {
                block: b0,
                member: refusals[0].member
            }))
        );
        assert!(
            validator
                .accept_payload(
                    &setup,
                    &chain,
                    &mut ledger,
                    b3,
                    &Payload {
                        steps: vec![ordinary.clone()]
                    },
                    &openings,
                    &all_etxs,
                    GAS
                )
                .is_err()
        );
    }

    // First telling: B_1 is confirmed for the members, who release for B_0.
    let rels_b = release(&mut members, 0..T, &chain, b1, &[b1].into(), &etxs_b, 1, b0);
    let open_b = dir
        .open_block(
            &setup,
            &chain,
            &one(b0),
            1,
            &etxs_b,
            &rels_b,
            ProofPolicy::Smallest,
        )
        .unwrap()
        .unwrap();
    let openings: BTreeMap<Hash, _> = [(bm1, open_a.clone()), (b0, open_b.clone())].into();
    let try_payload = |steps: Vec<Step>, openings: &BTreeMap<Hash, _>| {
        let mut ledger = ledger.clone();
        let mut v = DirectoryValidator::new(&dir);
        v.accept_payload(
            &setup,
            &chain,
            &mut ledger,
            b0,
            &Payload::default(),
            &BTreeMap::new(),
            &all_etxs,
            GAS,
        )
        .unwrap();
        let out = v.accept_payload(
            &setup,
            &chain,
            &mut ledger,
            b2,
            &Payload { steps },
            openings,
            &all_etxs,
            GAS,
        );
        (out, v.consumed_batches())
    };
    // An ordinary transaction ahead of either batch, the batches out of order, one of
    // them missing, a batch with other transactions, a batch with no opening: refused,
    // and no batch is spent.
    for (steps, want) in [
        (
            vec![ordinary.clone(), batch_a.clone(), batch_b.clone()],
            VerifyBlockError::Order(OrderError::Missing(bm1)),
        ),
        (
            vec![batch_a.clone(), ordinary.clone(), batch_b.clone()],
            VerifyBlockError::Order(OrderError::Missing(b0)),
        ),
        (
            vec![batch_b.clone(), batch_a.clone()],
            VerifyBlockError::Order(OrderError::NotDue(b0)),
        ),
        (
            vec![batch_b.clone(), ordinary.clone()],
            VerifyBlockError::Order(OrderError::NotDue(b0)),
        ),
        (
            vec![batch_a.clone()],
            VerifyBlockError::Order(OrderError::Missing(b0)),
        ),
        (
            vec![
                batch_a.clone(),
                Step::Batch {
                    block: b0,
                    transactions: vec![(0, Some(b"another order".to_vec()))],
                },
            ],
            VerifyBlockError::Batch(b0),
        ),
    ] {
        assert_eq!(try_payload(steps, &openings), (Err(want), 0));
    }
    let only_a: BTreeMap<Hash, _> = [(bm1, open_a.clone())].into();
    assert_eq!(
        try_payload(vec![batch_a.clone(), batch_b.clone()], &only_a),
        (Err(VerifyBlockError::Statement), 0)
    );

    // Both batches, oldest first, then the ordinary transaction.
    let good = Payload {
        steps: vec![batch_a, batch_b, ordinary],
    };
    let settlements = validator
        .accept_payload(
            &setup,
            &chain,
            &mut ledger,
            b2,
            &good,
            &openings,
            &all_etxs,
            GAS,
        )
        .unwrap();
    assert_eq!(
        settlements.keys().copied().collect::<BTreeSet<_>>(),
        [bm1, b0].into()
    );
    assert!(settlements.values().all(|s| s[&0].charged == 0));
    assert_eq!(validator.consumed_batches(), 2);
    assert_eq!(due(&chain, &ledger, b2), Vec::<Hash>::new());
}
