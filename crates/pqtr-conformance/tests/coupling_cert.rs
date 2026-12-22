//! Commit certificates against the model's decision guard.
//!
//! The model has no certificate. A party decides v of round r when the precommits sent hold
//! 2f+1 senders for (r, v) (`Decide` in `tstep`, Tendermint_Model.thy). The runner asks
//! `tstep` for that in the state whose precommits are the given votes (`cert_decides`). The
//! votes given are the certificate's votes that are precommits of its height with a valid
//! signature.
//!
//! Compared: `pqtr_tske::bft::Cert::verify` and `decides`, `pqtr_mpc::bft::CommitCertificate::
//! verify` and the release vote that is signed only under a valid one
//! (`SignedReleaseVote::sign_after_decision`). A certificate the code accepts is a quorum of
//! the model; a certificate made of valid votes of distinct seats for its own round and block
//! is accepted exactly when the model has a quorum. The code refuses a certificate that
//! holds a quorum and one vote that does not belong (another round or block, a repeated seat,
//! a bad signature); the model, which counts senders in a set, has nothing to refuse.
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_core::{Hash, Slot, keccak};
use pqtr_mpc::bft::{CommitCertificate, CommitVote, SignedReleaseVote, ValidatorRoster};
use pqtr_mpc::release::Share;
use pqtr_tske::bft::{Block, Cert, Chain, Vote, VoteKind};
use pqtr_tske::params::Seat;
use std::sync::Arc;

const NEEDS: &[&str] = &["cert_decides"];

/// Does the model decide (round, value) on exactly these precommits (seat, round, value)?
fn model(r: &mut Runner, f: usize, votes: &[(u64, u64, u64)], round: u64, value: u64) -> bool {
    let rows = votes.iter().map(|(p, r, v)| format!("{p} {r} {v}"));
    r.ints(
        Req::new("cert_decides")
            .tok(f)
            .list(rows)
            .tok(round)
            .tok(value)
            .as_str(),
    )[0] == 1
}

/// What a certificate under test is made of.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Flaw {
    None,
    /// One vote appears twice.
    Repeated,
    /// One extra vote of another round, block, kind or height, or under another seat's key.
    OtherRound,
    OtherBlock,
    Prevote,
    OtherHeight,
    BadSignature,
}

const FLAWS: [Flaw; 7] = [
    Flaw::None,
    Flaw::Repeated,
    Flaw::OtherRound,
    Flaw::OtherBlock,
    Flaw::Prevote,
    Flaw::OtherHeight,
    Flaw::BadSignature,
];

#[test]
fn tske_certificates() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xce27);
    let (mut accepted, mut refused_with_quorum, mut refused) = (0, 0, 0);
    for n in [4usize, 7] {
        let f = (n - 1) / 3;
        let (roster, keys) = pqtr_tske::sim::roster(format!("conf-cert-{n}").as_bytes(), n);
        let chain = Arc::new(Chain {
            chain_id: 9,
            roster,
        });
        let block = |nonce: u64| Block {
            chain_id: 9,
            height: 5,
            parent: [1; 32],
            outcome: 0,
            carried: vec![],
            nonce,
        };
        let (b, other) = (block(1), block(2));
        let id = |h: &Hash| if *h == b.hash() { 1 } else { 2 };
        let sign = |seat: usize, key: usize, kind, height, round, hash| {
            Vote::sign(9, &keys[key], seat as Seat, kind, height, round, Some(hash))
        };
        for case in 0..(if n == 4 { 60 } else { 40 }) {
            // The boundary first: one below the quorum, the quorum, one above, then anything.
            let signers = match case % 4 {
                0 => 2 * f,
                1 => 2 * f + 1,
                2 => (2 * f + 2).min(n),
                _ => rng.below(n as u64 + 1) as usize,
            };
            let flaw = FLAWS[(case / 4) % FLAWS.len()];
            let round = rng.below(3) as u32;
            let seats = rng.subset(n, signers);
            let mut votes: Vec<Vote> = seats
                .iter()
                .map(|&s| sign(s, s, VoteKind::Precommit, 5, round, b.hash()))
                .collect();
            let extra = rng.below(n as u64) as usize;
            match flaw {
                Flaw::None => {}
                Flaw::Repeated if !votes.is_empty() => votes.push(votes[0].clone()),
                Flaw::Repeated => {}
                Flaw::OtherRound => votes.push(sign(
                    extra,
                    extra,
                    VoteKind::Precommit,
                    5,
                    round + 1,
                    b.hash(),
                )),
                Flaw::OtherBlock => votes.push(sign(
                    extra,
                    extra,
                    VoteKind::Precommit,
                    5,
                    round,
                    other.hash(),
                )),
                Flaw::Prevote => {
                    votes.push(sign(extra, extra, VoteKind::Prevote, 5, round, b.hash()))
                }
                Flaw::OtherHeight => {
                    votes.push(sign(extra, extra, VoteKind::Precommit, 6, round, b.hash()))
                }
                Flaw::BadSignature => votes.push(sign(
                    extra,
                    (extra + 1) % n,
                    VoteKind::Precommit,
                    5,
                    round,
                    b.hash(),
                )),
            }
            rng.shuffle(&mut votes);
            let cert = Cert {
                height: 5,
                round,
                block: b.hash(),
                votes,
            };
            // The model's view of the same votes.
            let sent: Vec<(u64, u64, u64)> = cert
                .votes
                .iter()
                .filter(|v| {
                    v.kind == VoteKind::Precommit && v.height == cert.height && v.verify(&chain)
                })
                .map(|v| (v.seat as u64, v.round as u64, id(&v.block.unwrap())))
                .collect();
            let quorum = model(&mut r, f, &sent, round as u64, 1);
            let code = cert.verify(&chain);
            let clean = flaw == Flaw::None || (flaw == Flaw::Repeated && signers == 0);
            assert_eq!(
                quorum,
                signers >= 2 * f + 1,
                "n = {n}, {signers} signers, {flaw:?}"
            );
            assert!(
                !code || quorum,
                "the code accepts a certificate without a quorum: n = {n}, {signers} signers, {flaw:?}"
            );
            if clean {
                assert_eq!(code, quorum, "n = {n}, {signers} signers");
            } else {
                assert!(
                    !code,
                    "a certificate with a vote that does not belong is refused: {flaw:?}"
                );
            }
            // `decides` is `verify` for the certificate's own block and for no other.
            assert_eq!(cert.decides(&chain, &b), code);
            assert!(!cert.decides(&chain, &other));
            // The model does not decide another round or value on these votes, unless the
            // flaw put a quorum there (it adds one vote, so it cannot).
            assert!(
                !model(&mut r, f, &sent, round as u64 + 1, 1)
                    && !model(&mut r, f, &sent, round as u64, 2)
            );
            match (code, quorum) {
                (true, _) => accepted += 1,
                (false, true) => refused_with_quorum += 1,
                (false, false) => refused += 1,
            }
        }
    }
    assert!(
        accepted > 10 && refused_with_quorum > 10 && refused > 10,
        "{accepted} {refused_with_quorum} {refused}"
    );
}

#[test]
fn mpc_certificates_and_the_release_vote() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xce28);
    let (mut accepted, mut refused_with_quorum, mut refused) = (0, 0, 0);
    for n in [4usize, 7, 10] {
        let f = (n - 1) / 3;
        assert_eq!(CommitCertificate::quorum_size(n), 2 * f + 1);
        let (roster, signers) =
            ValidatorRoster::generate_deterministic(n, format!("conf-cert-{n}").as_bytes());
        let slot = Slot {
            chain_id: 9,
            epoch: 1,
            round: 5,
            outcome: 0,
        };
        let other_slot = Slot { outcome: 1, ..slot };
        let (b, other): (Hash, Hash) = (keccak(&[b"block"]), keccak(&[b"other"]));
        for case in 0..28 {
            let count = match case % 4 {
                0 => 2 * f,
                1 => 2 * f + 1,
                2 => (2 * f + 2).min(n),
                _ => rng.below(n as u64 + 1) as usize,
            };
            let flaw = FLAWS[(case / 4) % FLAWS.len()];
            let round = rng.below(3) as u32;
            let seats = rng.subset(n, count);
            let mut commits: Vec<CommitVote> = seats
                .iter()
                .map(|&s| CommitVote::sign(&signers[s], round, slot, b))
                .collect();
            let extra = rng.below(n as u64) as usize;
            match flaw {
                Flaw::None | Flaw::Prevote => {}
                Flaw::Repeated if !commits.is_empty() => commits.push(commits[0].clone()),
                Flaw::Repeated => {}
                Flaw::OtherRound => {
                    commits.push(CommitVote::sign(&signers[extra], round + 1, slot, b))
                }
                Flaw::OtherBlock => {
                    commits.push(CommitVote::sign(&signers[extra], round, slot, other))
                }
                Flaw::OtherHeight => {
                    commits.push(CommitVote::sign(&signers[extra], round, other_slot, b))
                }
                Flaw::BadSignature => {
                    let mut v = CommitVote::sign(&signers[(extra + 1) % n], round, slot, b);
                    v.validator = extra as u32;
                    commits.push(v);
                }
            }
            rng.shuffle(&mut commits);
            let cert = CommitCertificate {
                consensus_round: round,
                decided_slot: slot,
                finalized_block_hash: b,
                commits,
            };
            // A value of the model is a slot and a block: 1 for the certificate's own.
            let sent: Vec<(u64, u64, u64)> = cert
                .commits
                .iter()
                .filter(|v| v.verify_signature(&roster))
                .map(|v| {
                    let own = v.decided_slot == slot && v.finalized_block_hash == b;
                    (
                        v.validator as u64,
                        v.consensus_round as u64,
                        if own { 1 } else { 2 },
                    )
                })
                .collect();
            let quorum = model(&mut r, f, &sent, round as u64, 1);
            let code = cert.verify(&roster, n);
            let clean = matches!(flaw, Flaw::None | Flaw::Prevote)
                || (flaw == Flaw::Repeated && count == 0);
            assert_eq!(
                quorum,
                count >= 2 * f + 1,
                "n = {n}, {count} signers, {flaw:?}"
            );
            assert!(
                !code || quorum,
                "the code accepts a certificate without a quorum: n = {n}, {count} signers, {flaw:?}"
            );
            if clean {
                assert_eq!(code, quorum, "n = {n}, {count} signers");
            } else {
                assert!(
                    !code,
                    "a certificate with a vote that does not belong is refused: {flaw:?}"
                );
            }
            // Rule (a) at the signer: a release vote exists exactly under a valid certificate.
            let share = Share::from_raw(0, vec![]);
            let vote =
                SignedReleaseVote::sign_after_decision(&signers[0], &roster, n, &cert, &share);
            assert_eq!(vote.is_some(), code);
            if let Some(v) = vote {
                assert_eq!(
                    (v.slot, v.finalized_block_hash, v.cert_digest),
                    (slot, b, cert.digest())
                );
            }
            match (code, quorum) {
                (true, _) => accepted += 1,
                (false, true) => refused_with_quorum += 1,
                (false, false) => refused += 1,
            }
        }
    }
    assert!(
        accepted > 10 && refused_with_quorum > 10 && refused > 10,
        "{accepted} {refused_with_quorum} {refused}"
    );
}
