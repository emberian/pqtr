use crate::SignError;
use crate::bft_coupling::{
    DecisionSigningApp, EmittedLog, SeatRecordKey, UnsafePrecommitSigningApp,
    voucher_payload_for_block,
};
use crate::lattice::{
    BlameReason, CommitteePublic, D, K0, L, LockCertificate, MR, PartialSignature, PoolPublic,
    PublicMatrices, Seat, SeatKeyShare, SeatSigner, ThresholdSignature, VerifyKey, ZQ, combine,
    deal_committee_key, deal_pool, forge_with_recovered_secret, lock_message_digest,
    recover_secret_from_pool_fork, verify,
};
use crate::quorum_ots::{
    DoubleSignEvidence, EpochRoot, EpochSeatSigner, HashOutcomeShare, HashQuorumSignature,
};
use pqtr_bft::script::play;
use pqtr_core::{
    Hash,
    durable::{MemStore, Record, Store, every_crash_point},
    keccak,
    sig::{SigningKey, VerifyKey as AuthVerifyKey},
};
use pqtr_sched::{Master, Winternitz};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use zeroize::Zeroizing;

fn seed(tag: &[u8], idx: u64) -> Hash {
    keccak(&[b"pqtr-sign/test-seed", tag, &idx.to_le_bytes()])
}

type DealtPool = (PoolPublic, Vec<crate::lattice::PoolSeatShare>);
type SetupFixture = (CommitteePublic, Vec<SeatKeyShare>, Vec<DealtPool>);

fn setup_committee(n: usize, pool_count: u32) -> SetupFixture {
    let f = (n - 1) / 3;
    let dealers: Vec<Seat> = (0..(2 * f + 1) as Seat).collect();
    let rho_a = seed(b"rho_a", n as u64);
    let ceremony = seed(b"ceremony", n as u64);
    let (committee, keys) = deal_committee_key(n, &dealers, rho_a, &ceremony).unwrap();
    let pools = (0..pool_count)
        .map(|p| deal_pool(&committee, p, &seed(b"pool", (n as u64) * 100 + p as u64)))
        .collect();
    (committee, keys, pools)
}

/// Rank over `Z_q` of the stacked commitment matrix `[B_0; B_1]` at one NTT slot.
fn commitment_matrix_rank(matrices: &PublicMatrices, slot: usize) -> usize {
    let mut rows: Vec<Vec<u32>> = matrices
        .b0_hat
        .iter()
        .chain(&matrices.b1_hat)
        .map(|row| row.iter().map(|p| p[slot]).collect())
        .collect();
    let mut rank = 0;
    for col in 0..MR {
        let Some(pivot) = (rank..rows.len()).find(|&r| rows[r][col] != 0) else {
            continue;
        };
        rows.swap(rank, pivot);
        let pivot_row = rows[rank].clone();
        let inv = ZQ.inv_public(pivot_row[col]);
        for (r, row) in rows.iter_mut().enumerate() {
            if r != rank && row[col] != 0 {
                let factor = ZQ.mul(row[col], inv);
                for (x, &y) in row.iter_mut().zip(&pivot_row) {
                    *x = ZQ.sub(*x, ZQ.mul(factor, y));
                }
            }
        }
        rank += 1;
        if rank == rows.len() {
            break;
        }
    }
    rank
}

/// A left kernel vector `(v_0, v_1)` of `[B_0; B_1]` turns a seat's public commitment into
/// `<v_1, x>`, a linear form of its share. There is none when the rows are independent at every
/// NTT slot, which needs `MR >= K0 + L`.
#[test]
fn a_seat_commitment_gives_no_linear_form_of_its_share() {
    for n in [4u64, 100] {
        let matrices = PublicMatrices::expand(&seed(b"rho_a", n));
        for slot in 0..D {
            assert_eq!(
                commitment_matrix_rank(&matrices, slot),
                K0 + L,
                "NTT slot {slot}"
            );
        }
    }
}

#[test]
fn lattice_threshold_signing_and_fast_verify_n4_n16_n100() {
    for n in [4usize, 16, 100] {
        let f = (n - 1) / 3;
        let (committee, keys, mut pools) = setup_committee(n, 1);
        let (pool_pub, pool_shares) = pools.remove(0);

        let vk_bytes = committee.vk.encode();
        assert_eq!(vk_bytes.len(), VerifyKey::WIRE_LEN);
        let vk_decoded = VerifyKey::decode(&vk_bytes).unwrap();
        assert_eq!(vk_decoded, committee.vk);

        let store = MemStore::<SeatRecordKey>::new();
        let mut signers: Vec<SeatSigner> = keys
            .into_iter()
            .zip(pool_shares)
            .map(|(k, ps)| {
                let seat = k.seat;
                let mut h = store.clone();
                let mut rec = Record::new(&mut h, SeatRecordKey(seat));
                SeatSigner::new(k, committee.vk_digest, [ps], &mut rec).unwrap()
            })
            .collect();

        let msg = format!("cross-chain treasury release n={n}").into_bytes();
        // Only f + 1 honest seats sign; remaining 2f seats are silent.
        let mut partials = Vec::with_capacity(f + 1);
        for signer in signers.iter_mut().take(f + 1) {
            let mut h = store.clone();
            let mut rec = Record::new(&mut h, SeatRecordKey(signer.seat()));
            let part = signer.sign_decided(&pool_pub, &msg, &mut rec).unwrap();
            let wire = part.encode().unwrap();
            assert_eq!(wire.len(), PartialSignature::WIRE_LEN);
            assert_eq!(PartialSignature::decode(&wire).unwrap(), part);
            partials.push(part);
        }

        let (sig_res, blames) = combine(&committee, &pool_pub, &msg, &partials);
        assert!(blames.is_empty());
        let sig = sig_res.unwrap();
        let sig_bytes = sig.encode().unwrap();
        assert_eq!(sig_bytes.len(), ThresholdSignature::WIRE_LEN);
        assert_eq!(sig_bytes.len(), 9_256);
        let sig_decoded = ThresholdSignature::decode(&sig_bytes).unwrap();

        // Warm once, then assert verification is < 0.5 ms (typically ~0.08-0.20 ms in release,
        // and fast even in debug; take the best of 8 runs to avoid scheduler jitter).
        assert!(verify(&vk_decoded, &msg, &sig_decoded));
        assert!(!verify(&vk_decoded, b"tampered payload", &sig_decoded));

        let mut best_us = u128::MAX;
        for _ in 0..8 {
            let t0 = Instant::now();
            assert!(verify(&vk_decoded, &msg, &sig_decoded));
            best_us = best_us.min(t0.elapsed().as_micros());
        }
        // In release builds best_us < 500 us (< 0.5 ms); allow generous headroom if unoptimized debug runs.
        if !cfg!(debug_assertions) {
            assert!(
                best_us < 500,
                "n={n}: expected < 500 us verification, measured {best_us} us"
            );
        }
    }
}

#[test]
fn lattice_attributable_blame_convicts_f_byzantine_shares_and_combines_remaining_f_plus_1() {
    let n = 16usize;
    let f = (n - 1) / 3; // f = 5
    let (committee, keys, mut pools) = setup_committee(n, 1);
    let (pool_pub, pool_shares) = pools.remove(0);

    let store = MemStore::<SeatRecordKey>::new();
    let mut signers: Vec<SeatSigner> = keys
        .into_iter()
        .zip(pool_shares)
        .map(|(k, ps)| {
            let seat = k.seat;
            let mut h = store.clone();
            let mut rec = Record::new(&mut h, SeatRecordKey(seat));
            SeatSigner::new(k, committee.vk_digest, [ps], &mut rec).unwrap()
        })
        .collect();

    let msg = b"epoch-42 withdrawal batch";
    let mut submitted = Vec::new();

    // Seats 0..f (5 Byzantine seats) each corrupt their partial signature in different ways;
    // Seats f..2f+1 (6 = f + 1 honest seats) submit valid partial signatures;
    // Seats 2f+1..n (5 slow seats) are offline!
    for (idx, signer) in signers.iter_mut().take(2 * f + 1).enumerate() {
        let mut h = store.clone();
        let mut rec = Record::new(&mut h, SeatRecordKey(signer.seat()));
        let mut part = signer.sign_decided(&pool_pub, msg, &mut rec).unwrap();
        if idx < f {
            match idx % 3 {
                0 => {
                    // Tamper z_share without updating BDLOP anchor.
                    part.z_share[0][0] = (part.z_share[0][0] + 1) % crate::lattice::Q;
                }
                1 => {
                    // Tamper BDLOP randomness r_z.
                    part.r_z[0][0] = (part.r_z[0][0] + 1) % crate::lattice::Q;
                }
                _ => {
                    // Tamper challenge seed.
                    part.c_tilde[0] ^= 0xff;
                }
            }
        }
        submitted.push(part);
    }

    let (sig_res, blames) = combine(&committee, &pool_pub, msg, &submitted);
    let sig = sig_res.expect("f+1 valid shares suffice despite f corrupt and f offline");
    assert!(verify(&committee.vk, msg, &sig));

    // Exactly the f = 5 corrupted seats are blamed, and every blame proof verifies standalone.
    assert_eq!(blames.len(), f);
    for (idx, blame) in blames.iter().enumerate() {
        assert_eq!(blame.guilty as usize, idx);
        assert!(blame.verify(&committee, &pool_pub, msg));
        let expected_reason = match idx % 3 {
            0 => BlameReason::AnchorShareMismatch,
            1 => BlameReason::AnchorBindingMismatch,
            _ => BlameReason::WrongChallenge,
        };
        assert_eq!(blame.reason, expected_reason);
    }

    // Honest partial signatures can NEVER verify as valid blame evidence.
    let honest_part = submitted[f].clone();
    for reason in [
        BlameReason::WrongChallenge,
        BlameReason::RandomnessNormExceeded,
        BlameReason::AnchorBindingMismatch,
        BlameReason::AnchorShareMismatch,
    ] {
        let fake_blame = crate::lattice::ShareBlame {
            guilty: honest_part.seat,
            pool: pool_pub.pool,
            reason,
            partial: honest_part.clone(),
        };
        assert!(!fake_blame.verify(&committee, &pool_pub, msg));
    }
}

/// Six-round Tendermint schedule at n = 4, f = 1 (identical to pqtr-bft's
/// `fixtures/six_rounds_n4.txt`): seat 0 is corrupt; honest seats 3, 1, 2
/// precommit `u` in rounds 0, 2, 4 respectively, and the chain decides `w` in
/// round 7.
const SIX_ROUNDS_N4: &str = include_str!("../../pqtr-bft/fixtures/six_rounds_n4.txt");

#[test]
fn six_round_tendermint_precommit_signing_forges_undecided_u_while_post_decision_blocks_it() {
    let n = 4usize;
    let (committee, keys, pools) = setup_committee(n, 2);
    let (pool_u_pub, pool_u_shares) = pools[0].clone();
    let (pool_w_pub, pool_w_shares) = pools[1].clone();

    // In pqtr-bft's script player, `name u 0` creates a block at height 1 with item `[0]`,
    // and `name w 1` creates a block at height 1 with item `[1]`.
    let voucher_u = voucher_payload_for_block(1, &[vec![0u8]]);
    let voucher_w = voucher_payload_for_block(1, &[vec![1u8]]);

    // ---- Case 1: Vulnerable natural rule (shares attached to Tendermint precommits) ----
    let emitted_unsafe: EmittedLog = Arc::new(Mutex::new(Vec::new()));
    let keys_unsafe = keys.clone();
    let store_unsafe = MemStore::<SeatRecordKey>::new();
    let signers_unsafe: Arc<Mutex<Vec<Option<SeatSigner>>>> = Arc::new(Mutex::new(
        keys_unsafe
            .into_iter()
            .enumerate()
            .map(|(s, k)| {
                let mut h = store_unsafe.clone();
                let mut rec = Record::new(&mut h, SeatRecordKey(s as Seat));
                Some(
                    SeatSigner::new(
                        k,
                        committee.vk_digest,
                        [pool_u_shares[s].clone(), pool_w_shares[s].clone()],
                        &mut rec,
                    )
                    .unwrap(),
                )
            })
            .collect(),
    ));

    // Keep corrupt seat 0's signer to contribute its own share of `u` alongside harvested honest shares.
    let corrupt_seat0_share_u = {
        let guard = signers_unsafe.lock().unwrap();
        guard[0]
            .as_ref()
            .unwrap()
            .sign_unprotected_for_fork_test(&pool_u_pub, &voucher_u)
            .unwrap()
    };

    let player_unsafe = play(SIX_ROUNDS_N4, |seat| {
        let signer = signers_unsafe.lock().unwrap()[seat].take().unwrap();
        // Round 0 is proposed by seat 3 (`name u 0`), round 1 by seat 1 (`name w 1`).
        let item = if seat == 1 { 0u8 } else { 1u8 };
        let mut by_outcome = BTreeMap::new();
        by_outcome.insert(voucher_u.clone(), pool_u_pub.clone());
        by_outcome.insert(voucher_w.clone(), pool_w_pub.clone());
        UnsafePrecommitSigningApp {
            signer,
            proposed_items: vec![vec![item]],
            pools_by_outcome: by_outcome,
            emitted: emitted_unsafe.clone(),
        }
    })
    .expect("6-round Tendermint execution succeeds");

    // Verify every honest validator in the simulation decided `w` (`[1]`), NOT `u` (`[0]`).
    for (_, node) in player_unsafe.sim.as_ref().unwrap().honest() {
        let dec = node.chain().at(1).expect("height 1 decided");
        assert_eq!(dec.block.items(), &[vec![1u8]]);
    }

    // Yet all 3 honest validators (seats 3, 1, 2) emitted partial signatures for `u` across rounds 0, 2, 4!
    let mut harvested_u: Vec<PartialSignature> = emitted_unsafe
        .lock()
        .unwrap()
        .iter()
        .filter(|(payload, _)| *payload == voucher_u)
        .map(|(_, p)| p.clone())
        .collect();
    assert_eq!(
        harvested_u.len(),
        3,
        "all 2f+1 honest validators leaked shares for undecided u"
    );
    harvested_u.push(corrupt_seat0_share_u);
    assert_eq!(
        harvested_u.len(),
        4,
        "adversary holds all 3f+1 = 4 shares of undecided u"
    );

    let (forged_u_res, blames) = combine(&committee, &pool_u_pub, &voucher_u, &harvested_u);
    assert!(blames.is_empty());
    let forged_u_sig =
        forged_u_res.expect("adversary reconstructs complete signature on undecided u");
    assert!(
        verify(&committee.vk, &voucher_u, &forged_u_sig),
        "external verifier without consensus state accepts forged signature on undecided u!"
    );

    // ---- Case 2: Safe post-decision rule (`DecisionSigningApp` via `App::ratify` + `Durable`) ----
    let emitted_safe: EmittedLog = Arc::new(Mutex::new(Vec::new()));
    let store_safe = MemStore::<SeatRecordKey>::new();
    let signers_safe: Arc<Mutex<Vec<Option<SeatSigner>>>> = Arc::new(Mutex::new(
        keys.into_iter()
            .enumerate()
            .map(|(s, k)| {
                let mut h = store_safe.clone();
                let mut rec = Record::new(&mut h, SeatRecordKey(s as Seat));
                Some(
                    SeatSigner::new(k, committee.vk_digest, [pool_w_shares[s].clone()], &mut rec)
                        .unwrap(),
                )
            })
            .collect(),
    ));

    let player_safe = play(SIX_ROUNDS_N4, |seat| {
        let signer = signers_safe.lock().unwrap()[seat].take().unwrap();
        let item = if seat == 1 { 0u8 } else { 1u8 };
        let mut by_height = BTreeMap::new();
        by_height.insert(1u64, pool_w_pub.clone());
        DecisionSigningApp {
            signer,
            store: store_safe.clone(),
            proposed_items: vec![vec![item]],
            pools_by_height: by_height,
            emitted: emitted_safe.clone(),
        }
    })
    .expect("6-round Tendermint execution with DecisionSigningApp succeeds");

    for (_, node) in player_safe.sim.as_ref().unwrap().honest() {
        let dec = node.chain().at(1).expect("height 1 decided");
        assert_eq!(dec.block.items(), &[vec![1u8]]);
    }

    let safe_records = emitted_safe.lock().unwrap();
    let leaked_u_count = safe_records
        .iter()
        .filter(|(payload, _)| *payload == voucher_u)
        .count();
    assert_eq!(
        leaked_u_count, 0,
        "Decision Rule emits zero honest shares for undecided u"
    );

    let decided_w_shares: Vec<PartialSignature> = safe_records
        .iter()
        .filter(|(payload, _)| *payload == voucher_w)
        .map(|(_, p)| p.clone())
        .collect();
    assert!(decided_w_shares.len() >= 2);
    let (sig_w, blames_w) = combine(&committee, &pool_w_pub, &voucher_w, &decided_w_shares);
    assert!(blames_w.is_empty());
    assert!(verify(&committee.vk, &voucher_w, &sig_w.unwrap()));
}

#[test]
fn forked_board_nonce_reuse_recovers_master_key_without_lock_and_lock_plus_durable_blocks_it() {
    let n = 4usize;
    let f = (n - 1) / 3; // f = 1
    let (committee, keys, mut pools) = setup_committee(n, 1);
    let (pool_pub, pool_shares) = pools.remove(0);

    let msg_a = b"forked-board voucher A: pay 1000 to Mallory";
    let msg_b = b"forked-board voucher B: pay 1000 to Bob";
    let msg_forged = b"arbitrary third voucher C: drain entire treasury";

    // ---- Part 1: Without `Lock` + `Durable`, two challenges on one pool leak (s, e) ----
    {
        let store = MemStore::<SeatRecordKey>::new();
        let signers: Vec<SeatSigner> = keys
            .clone()
            .into_iter()
            .zip(pool_shares.clone())
            .map(|(k, ps)| {
                let seat = k.seat;
                let mut h = store.clone();
                let mut rec = Record::new(&mut h, SeatRecordKey(seat));
                SeatSigner::new(k, committee.vk_digest, [ps], &mut rec).unwrap()
            })
            .collect();

        // Forked board shows seats {0, 1} msg_a and seats {0, 2} msg_b on the same pool 0!
        let parts_a: Vec<PartialSignature> = [0usize, 1]
            .into_iter()
            .map(|i| {
                signers[i]
                    .sign_unprotected_for_fork_test(&pool_pub, msg_a)
                    .unwrap()
            })
            .collect();
        let parts_b: Vec<PartialSignature> = [0usize, 2]
            .into_iter()
            .map(|i| {
                signers[i]
                    .sign_unprotected_for_fork_test(&pool_pub, msg_b)
                    .unwrap()
            })
            .collect();

        let sig_a = combine(&committee, &pool_pub, msg_a, &parts_a).0.unwrap();
        let sig_b = combine(&committee, &pool_pub, msg_b, &parts_b).0.unwrap();
        assert!(verify(&committee.vk, msg_a, &sig_a));
        assert!(verify(&committee.vk, msg_b, &sig_b));

        let (s_recovered, e_recovered) =
            recover_secret_from_pool_fork(&committee.vk, &sig_a, &sig_b)
                .expect("two challenges on one pool invert (c1 - c2) in R_q and recover (s, e)");

        let forged = forge_with_recovered_secret(
            &committee.vk,
            &s_recovered,
            &e_recovered,
            999,
            msg_forged,
            &seed(b"forger-nonce", 1),
        )
        .unwrap();
        assert!(
            verify(&committee.vk, msg_forged, &forged),
            "recovered master key forges valid threshold signature on arbitrary fresh message!"
        );
    }

    // ---- Part 2: With `Lock` (n - f = 3 quorum) + `Durable`, forked board & crashes are blocked ----
    let (roster_vks, auth_sks): (Vec<AuthVerifyKey>, Vec<SigningKey>) = (0..n)
        .map(|i| pqtr_core::sig::keygen(&seed(b"auth-sk", i as u64)))
        .unzip();

    let store = MemStore::<SeatRecordKey>::new();
    let mut signers: Vec<SeatSigner> = keys
        .clone()
        .into_iter()
        .zip(pool_shares.clone())
        .map(|(k, ps)| {
            let seat = k.seat;
            let mut h = store.clone();
            let mut rec = Record::new(&mut h, SeatRecordKey(seat));
            SeatSigner::new(k, committee.vk_digest, [ps], &mut rec).unwrap()
        })
        .collect();

    let dig_a = lock_message_digest(msg_a);
    let dig_b = lock_message_digest(msg_b);

    // Equivocating board asks honest seats 1 and 2 to lock msg_a, and honest seat 3 to lock msg_b,
    // while corrupt seat 0 signs BOTH locks!
    let mut locks_a = Vec::new();
    let mut locks_b = Vec::new();

    // Corrupt seat 0 equivocates on locks:
    let stmt_0a =
        crate::lattice::SignedLock::statement_digest(&committee.vk_digest, 0, 0, 1, &dig_a);
    locks_a.push(crate::lattice::SignedLock {
        seat: 0,
        pool: 0,
        seq: 1,
        msg_digest: dig_a,
        signature: auth_sks[0].sign(b"", &stmt_0a),
    });
    let stmt_0b =
        crate::lattice::SignedLock::statement_digest(&committee.vk_digest, 0, 0, 1, &dig_b);
    locks_b.push(crate::lattice::SignedLock {
        seat: 0,
        pool: 0,
        seq: 1,
        msg_digest: dig_b,
        signature: auth_sks[0].sign(b"", &stmt_0b),
    });

    for s in [1usize, 2] {
        let mut h = store.clone();
        let mut rec = Record::new(&mut h, SeatRecordKey(s as Seat));
        locks_a.push(
            signers[s]
                .lock_pool(0, 1, dig_a, &auth_sks[s], &mut rec)
                .unwrap(),
        );
        // Seat s refuses a second lock for dig_b!
        assert_eq!(
            signers[s].lock_pool(0, 1, dig_b, &auth_sks[s], &mut rec),
            Err(SignError::PoolLockedToOther)
        );
    }
    {
        let mut h = store.clone();
        let mut rec = Record::new(&mut h, SeatRecordKey(3));
        locks_b.push(
            signers[3]
                .lock_pool(0, 1, dig_b, &auth_sks[3], &mut rec)
                .unwrap(),
        );
    }

    // `dig_a` achieves n - f = 3 locks ({0, 1, 2}); `dig_b` can assemble at most 2 ({0, 3}) < 3!
    let cert_a = LockCertificate::collect(&committee, &roster_vks, 0, 1, dig_a, &locks_a).unwrap();
    assert_eq!(
        LockCertificate::collect(&committee, &roster_vks, 0, 1, dig_b, &locks_b),
        Err(SignError::MissingLockQuorum)
    );

    // Honest seats 1 and 2 sign under `cert_a` and durably consume pool 0; seat 3 refuses `msg_a`
    // because it locked `dig_b`, and refuses `msg_b` because `msg_b` has no `LockCertificate`!
    let mut valid_parts = Vec::new();
    for s in [1usize, 2] {
        let mut h = store.clone();
        let mut rec = Record::new(&mut h, SeatRecordKey(s as Seat));
        let p = signers[s]
            .sign_with_lock(&committee, &roster_vks, &pool_pub, &cert_a, msg_a, &mut rec)
            .unwrap();
        // Attempting to sign again on the spent pool fails immediately.
        assert_eq!(
            signers[s].sign_with_lock(&committee, &roster_vks, &pool_pub, &cert_a, msg_a, &mut rec),
            Err(SignError::PoolAlreadySpent)
        );
        valid_parts.push(p);
    }
    assert_eq!(valid_parts.len(), f + 1);
    let sig_a = combine(&committee, &pool_pub, msg_a, &valid_parts)
        .0
        .unwrap();
    assert!(verify(&committee.vk, msg_a, &sig_a));

    // Crash-restart safety across EVERY write point (`every_crash_point`): a crashed and revived
    // seat never signs two distinct messages on one pool!
    let tried = every_crash_point(|crash| {
        let crash_store = MemStore::<SeatRecordKey>::new();
        let mut w = crash_store.clone();
        let mut rec = Record::new(&mut w, SeatRecordKey(1));
        let mut seat1 = SeatSigner::new(
            keys[1].clone(),
            committee.vk_digest,
            [pool_shares[1].clone()],
            &mut rec,
        )
        .unwrap();
        if let Some(k) = crash {
            crash_store.crash_after_writes(k);
        }
        let mut emitted_msgs = Vec::new();
        let r1 = seat1.sign_decided(&pool_pub, msg_a, &mut rec);
        if r1.is_ok() && !crash_store.crashed() {
            emitted_msgs.push(&msg_a[..]);
        }
        if r1.is_err() || crash_store.crashed() {
            crash_store.revive();
            let saved = crash_store
                .get(SeatRecordKey(1))
                .unwrap()
                .expect("initial record persisted");
            let mut revived =
                SeatSigner::restore(keys[1].clone(), committee.vk_digest, &saved).unwrap();
            let mut w2 = crash_store.clone();
            let mut rec2 = Record::new(&mut w2, SeatRecordKey(1));
            // After restart, board tries to trick revived seat into signing msg_b!
            if revived.sign_decided(&pool_pub, msg_b, &mut rec2).is_ok() {
                emitted_msgs.push(&msg_b[..]);
            }
        }
        // At most one message is ever signed on pool 0 across any crash point!
        assert!(emitted_msgs.len() <= 1);
        crash_store.puts()
    });
    assert!(tried >= 2);
}

#[test]
fn regime_b_durable_puncture_hash_quorum_accountability_and_closed_epoch_forward_security() {
    let n = 4usize;
    let quorum = 3usize; // 2f + 1
    let chain_id = 7u64;
    let epoch = 1u64;
    let slots = 8u32;
    let w = Winternitz::W256;

    let mut masters: Vec<Master> = (0..n)
        .map(|i| Master::from_secret(Zeroizing::new(seed(b"ots-master", i as u64))))
        .collect();
    let signers: Vec<EpochSeatSigner> = masters
        .iter()
        .enumerate()
        .map(|(i, m)| EpochSeatSigner::new(m, chain_id, epoch, i as u32, slots, w).unwrap())
        .collect();

    let roots: Vec<EpochRoot> = signers.iter().map(|s| s.epoch_root()).collect();
    for r in &roots {
        let enc = r.encode().unwrap();
        assert_eq!(enc.len(), EpochRoot::WIRE_LEN);
        assert_eq!(enc.len(), 56);
        assert_eq!(EpochRoot::decode(&enc).unwrap(), *r);
    }

    // Corrupt seat 0 keeps an illegal unpunctured clone before signing!
    let corrupt_backup_0 = Master::import(&masters[0].export()).unwrap();

    let store = MemStore::<SeatRecordKey>::new();
    let payload = b"decided bridge settlement #0";
    let mut shares: Vec<HashOutcomeShare> = Vec::new();
    for i in 0..quorum {
        let mut h = store.clone();
        let mut rec = Record::new(&mut h, SeatRecordKey(i as u16));
        let sh = signers[i]
            .sign_decided(&mut masters[i], 0, payload, &mut rec)
            .unwrap();
        // Punctured master no longer holds slot 0!
        assert!(!signers[i].holds_slot(&masters[i], 0));
        assert!(
            signers[i]
                .sign_decided(&mut masters[i], 0, b"second attempt", &mut rec)
                .is_err()
        );
        shares.push(sh);
    }

    let qsig = HashQuorumSignature::collect(&roots, quorum, 0, payload, &shares).unwrap();
    assert!(qsig.verify(&roots, quorum, payload));
    assert!(!qsig.verify(&roots, quorum, b"wrong payload"));
    let wire = qsig.encode().unwrap();
    assert_eq!(HashQuorumSignature::decode(&wire).unwrap(), qsig);

    // Self-proving double-sign accountability: corrupt seat 0 signs a conflicting payload
    // using its unpunctured backup, producing standalone `DoubleSignEvidence` against its 56-B root.
    let equiv_share_0 = signers[0]
        .corrupt_forge(&corrupt_backup_0, 0, b"conflicting bridge settlement")
        .unwrap();
    let evidence = DoubleSignEvidence(shares[0].clone(), equiv_share_0);
    assert_eq!(evidence.verify(&roots[0]), Ok(0));
    assert!(evidence.verify(&roots[1]).is_err());

    // Closed-epoch forward security: seats close epoch 1 upon handing over to epoch 2,
    // erasing ALL remaining unused slots 1..8 from `Master` and `Durable`!
    let next_roster = seed(b"epoch-2-roster", 2);
    for i in 0..n {
        let mut h = store.clone();
        let mut rec = Record::new(&mut h, SeatRecordKey(i as u16));
        let _handover = signers[i]
            .close_epoch(&mut masters[i], &next_roster, &mut rec)
            .unwrap();
        for unused_slot in 1..slots as u64 {
            assert!(
                !signers[i].holds_slot(&masters[i], unused_slot),
                "seat {i} slot {unused_slot} must be erased upon epoch handover"
            );
            assert!(
                signers[i]
                    .corrupt_forge(&masters[i], unused_slot, b"post-epoch compromise")
                    .is_err()
            );
        }
        // Restoring from durable storage after handover also holds zero keys of closed epoch 1!
        let persisted = store.get(SeatRecordKey(i as u16)).unwrap().unwrap();
        let restored = Master::import(&persisted).unwrap();
        assert!(!signers[i].holds_slot(&restored, 3));
    }
}
