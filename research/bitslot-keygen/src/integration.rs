use super::*;
use libcrux_ml_kem::mlkem768 as kem;
use std::time::Instant;

fn check(out: &Output) {
    let n = out.n;
    let k = Params::new(n).k();
    let ids: Vec<_> = (0..n).collect();
    let all = out.release(&ids).unwrap();
    assert_eq!(out.release(&ids[..k]).unwrap(), all);
    assert_eq!(out.release(&ids[n - k..]).unwrap(), all);
    assert_eq!(out.release(&ids[..k - 1]), Err(Error::TooFew));
    let sk = kem::MlKem768PrivateKey::from(all);
    for _ in 0..3 {
        let (ct, ss) = Output::encapsulate(out.ek).unwrap();
        let ct = kem::MlKem768Ciphertext::from(ct);
        assert!(kem::validate_private_key(&sk, &ct));
        assert_eq!(kem::decapsulate(&sk, &ct), ss);
    }
}

fn honest(n: usize) {
    let start = Instant::now();
    let out = generate(n, local_chain).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(out.bytes, honest_bytes(n));
    eprintln!(
        "n=2000 {:?} {:?}",
        honest_bytes(2000),
        shared_bytes(2000, 1)
    );
    assert!(out.rejected.is_empty() && out.blamed.is_empty());
    check(&out);
    eprintln!(
        "n={n} keygen={elapsed:?} checks={:?} bytes={:?}",
        start.elapsed() - elapsed,
        out.bytes
    );
}

#[test]
fn bitslot_honest_16() {
    honest(16)
}
#[test]
fn bitslot_honest_100() {
    honest(100)
}
#[test]
fn bitslot_dispute() {
    use Fault::*;
    let out = faulty(
        16,
        1,
        &[
            NonBit(3),
            FalseTagComplaint(1, 0),
            ForgeTagComplaint(2, 5),
            Wrong(0),
            CommittedWrong(15),
            Forged(4),
            Wrong(9),
            CommittedWrong(5),
        ],
    )
    .unwrap()
    .pop()
    .unwrap();
    assert_eq!(out.rejected, [3]);
    assert_eq!(out.blamed, [0, 5, 9, 15]);
    check(&out);
}
#[test]
fn bitslot_projection_complaint() {
    assert!(matches!(
        faulty(16, 1, &[Fault::BadTag(8)]),
        Err(Error::BadProjection(8))
    ));
}

#[test]
fn bitslot_coin_order() {
    use Stage::*;
    let stages = [Bits, Quotient, Answers, Qualified, CommittedT];
    let mut seen = vec![];
    let result = generate(16, |req| {
        assert_eq!(req.stage, stages[seen.len()]);
        assert_eq!(req.finalized, 1 + seen.len() as u64 * 2);
        assert!(!seen.contains(&req.checkpoint));
        seen.push(req.checkpoint);
        if req.stage == Qualified {
            Coin {
                known_at: 0,
                value: [0; 32],
            }
        } else {
            local_chain(req)
        }
    });
    assert!(matches!(result, Err(Error::EarlyCoin(Qualified))));
    assert_eq!(seen.len(), 4);
    let result = generate(16, |req| Coin {
        known_at: req.finalized + 1,
        value: [1; 32],
    });
    assert!(matches!(result, Err(Error::EarlyCoin(Quotient))));
}

#[test]
fn bitslot_quorum() {
    let faults: Vec<_> = (0..6).map(Fault::NonBit).collect();
    assert!(matches!(faulty(16, 1, &faults), Err(Error::TooFew)));
}

#[test]
fn bitslot_release_checks() {
    use pqtr_mpc::field::F;
    let mut out = Output {
        ek: [0; 1184],
        n: 16,
        shares: (0..16).map(|v| (v, vec![F(0); 768])).collect(),
        bytes: honest_bytes(16),
        blamed: vec![],
        rejected: vec![],
    };
    let ids: Vec<_> = (0..16).collect();
    assert!(out.release(&ids).is_ok());
    assert!(matches!(out.release(&ids[..10]), Err(Error::TooFew)));
    assert!(matches!(out.release(&[3, 3]), Err(Error::Inconsistent)));
    assert!(matches!(out.release(&[16]), Err(Error::Inconsistent)));
    out.shares.get_mut(&15).unwrap()[0] = F(1);
    assert!(out.release(&ids).is_err());
    out.shares.get_mut(&15).unwrap().pop();
    assert!(matches!(out.release(&[15]), Err(Error::Inconsistent)));
    let mut e = [F(0); 768];
    e[17] = F(5);
    pqtr_mpc::ring::ntt(&mut e);
    pqtr_mpc::ring::encode(&e, &mut out.ek[..1152]);
    assert!(out.release(&ids[..11]).is_err());
    out.ek.fill(255);
    assert!(out.release(&ids[..11]).is_err());
    assert!(Output::encapsulate(out.ek).is_none());
}

#[test]
fn bitslot_batch_dispute() {
    let mut phases = vec![];
    let provider = |req: Request| {
        phases.push(req.stage);
        local_chain(req)
    };
    let outputs = run(16, 8, provider, &[&[Fault::CommittedWrong(7)]])
        .sessions
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(
        phases,
        [
            Stage::Bits,
            Stage::Quotient,
            Stage::Answers,
            Stage::Qualified,
            Stage::CommittedT
        ]
    );
    assert_eq!(outputs.len(), 8);
    for out in &outputs {
        assert_eq!(out.blamed, [7]);
        check(out);
    }
}

fn sweep(n: usize, keys: usize, sessions: usize) {
    let start = Instant::now();
    let run = generate_sessions(n, keys, sessions, local_chain);
    let elapsed = start.elapsed();
    assert_eq!(run.sessions.len(), sessions);
    assert_eq!(run.shared, shared_bytes(n, keys));
    let own = batch_bytes(n, keys);
    let mut seen = std::collections::BTreeSet::new();
    for outputs in &run.sessions {
        let outputs = outputs.as_ref().unwrap();
        assert_eq!(outputs.len(), keys);
        for out in outputs {
            assert_eq!(out.bytes, own);
            assert!(out.blamed.is_empty() && out.rejected.is_empty());
            assert!(seen.insert(out.ek));
            check(out);
        }
    }
    let total = keys * sessions;
    let carried = sessions * (own.posted + own.private) + run.shared.posted + run.shared.private;
    let signed = carried + run.shared.signatures();
    eprintln!(
        "n={n} keys={keys} sessions={sessions} own={own:?} {:?} signatures={} \
         B/key: signed={:.2} carried={:.2} generation={elapsed:?} checks={:?}",
        run.shared,
        run.shared.signatures(),
        signed as f64 / total as f64,
        carried as f64 / total as f64,
        start.elapsed() - elapsed
    );
    // The same heights with nothing in the RATIFYs.
    let idle = wire::Net::new(n);
    for _ in 0..run.shared.rounds {
        wire::block(&idle, wire::close(&idle));
    }
    let (with, without) = (run.consensus, idle.traffic());
    // Votes carry no root; how many arrive before the run stops varies.
    let sum = |t: Traffic| t.blocks + t.ratifies;
    eprintln!(
        "consensus: with roots {with:?} without {without:?} roots={} per statement={:.1} B/key={:.2}",
        sum(with) - sum(without),
        (sum(with) - sum(without)) as f64 / run.shared.statements as f64,
        (sum(with) - sum(without)) as f64 / total as f64,
    );
}

#[test]
#[ignore = "explicit serial bandwidth sweep"]
fn bitslot_measure() {
    for n in [16, 100] {
        for keys in [1, 8, 96] {
            sweep(n, keys, 1);
        }
    }
}

#[test]
#[ignore = "explicit serial bandwidth sweep"]
fn bitslot_measure_sessions() {
    let pick = |name: &str, or| std::env::var(name).map_or(or, |v| v.parse().unwrap());
    let (n, keys) = (pick("BITSLOT_N", 16), pick("BITSLOT_KEYS", 96));
    for sessions in [2, 4, 8] {
        if sessions <= pick("BITSLOT_SESSIONS", 8) {
            sweep(n, keys, sessions);
        }
    }
}

#[test]
fn bitslot_sessions_share_statements() {
    // One statement per validator per round, however many sessions: what
    // the sessions share does not grow with their number.
    for (keys, sessions, statements) in [(1, 1, 7), (1, 3, 7), (8, 1, 9), (8, 3, 9)] {
        sweep(16, keys, sessions);
        assert_eq!(shared_bytes(16, keys).statements, 16 * statements);
    }
}

#[test]
fn bitslot_sessions_fail_apart() {
    use Fault::*;
    // Three sessions on one chain: a clean one, one with a lost packet, a
    // false complaint and a wrong committed share, and one that ends for
    // lack of dealers. Each is judged from its own messages alone.
    let none: &[Fault] = &[];
    let mixed = [
        Lost(3, 4, Kind::Bits),
        FalseComplaint(9, 10),
        CommittedWrong(7),
    ];
    let few: Vec<_> = (0..6).map(NonBit).collect();
    let run = run(16, 8, local_chain, &[none, &mixed, &few]);
    let mut sessions = run.sessions.into_iter();
    let clean = sessions.next().unwrap().unwrap();
    assert!(
        clean
            .iter()
            .all(|out| out.blamed.is_empty() && out.rejected.is_empty())
    );
    assert_eq!(clean[0].bytes, batch_bytes(16, 8));
    clean.iter().for_each(check);
    let mixed = sessions.next().unwrap().unwrap();
    assert!(
        mixed
            .iter()
            .all(|out| out.blamed == [7] && out.rejected.is_empty())
    );
    mixed.iter().for_each(check);
    assert!(matches!(sessions.next().unwrap(), Err(Error::TooFew)));
    // The request, the repair, the complaint and the replay are statements
    // of rounds in which honest sessions send nothing.
    let honest = shared_bytes(16, 8);
    assert!(run.shared.statements > honest.statements);
    assert!(run.shared.rounds >= honest.rounds);
}

#[test]
fn bitslot_unsigned_validator_is_silent_in_every_session() {
    for keys in [1, 8] {
        let net = wire::Net::new(16);
        net.mute(7);
        let run = run_on(&net, keys, local_chain, &[&[], &[]]);
        // Fifteen validators have statements. Nothing 7 sent is read: it is
        // no dealer, its opening counts for nothing, and nobody is blamed.
        assert_eq!(run.shared.statements % 15, 0);
        for outputs in run.sessions {
            let outputs = outputs.unwrap();
            assert_eq!(outputs.len(), keys);
            for out in &outputs {
                assert_eq!(out.rejected, [7]);
                assert!(out.blamed.is_empty());
                check(out);
            }
        }
    }
}

#[test]
fn bitslot_stripe_replay() {
    for (fault, expected) in [
        (Fault::BadClaim(1), vec![1]),
        (Fault::BadConfirm(15), vec![15]),
        (Fault::Forged(2), vec![]),
    ] {
        let outputs = faulty(16, 8, &[fault]).unwrap();
        assert!(outputs[0].bytes.posted > batch_bytes(16, 8).posted);
        for out in &outputs {
            assert_eq!(out.blamed, expected);
            check(out);
        }
    }
}

#[test]
fn bitslot_round_without_statement() {
    use Fault::Unsigned;
    use Kind::*;
    // A validator whose statement of one round has no valid signature sent
    // nothing in that round, and is blamed for nothing it sent in it.
    for keys in [1, 8] {
        let dealt = [
            Unsigned(2, Bits),
            Unsigned(4, Quotient),
            Unsigned(6, Answers),
        ];
        for out in faulty(16, keys, &dealt).unwrap() {
            assert_eq!(out.rejected, [2, 4, 6]);
            assert!(out.blamed.is_empty());
            check(&out);
        }
        for out in faulty(16, keys, &[Unsigned(8, Combined)]).unwrap() {
            assert_eq!((&out.rejected[..], &out.blamed[..]), (&[8][..], &[][..]));
            check(&out);
        }
        // A commitment or an opening nobody can read leaves fifteen.
        let opened = if keys == 1 { Open } else { Slice };
        for kind in [Commit, opened] {
            let sets = [
                vec![Unsigned(9, kind)],
                vec![Unsigned(9, kind), Fault::Wrong(9)],
                vec![Unsigned(9, kind), Fault::CommittedWrong(9)],
            ];
            for faults in &sets {
                for out in faulty(16, keys, faults).unwrap() {
                    assert!(out.rejected.is_empty() && out.blamed.is_empty());
                    check(&out);
                }
            }
        }
        assert!(matches!(
            faulty(16, keys, &[Unsigned(10, Projection)]),
            Err(Error::BadProjection(10))
        ));
    }
    // With stripes: an unreadable claim or confirmation sends everyone back
    // to the openings, and a false one that nobody can read names nobody.
    let honest = batch_bytes(16, 8).posted;
    for faults in [
        &[Unsigned(1, Claim)][..],
        &[Unsigned(1, Claim), Fault::BadClaim(1)],
        &[Unsigned(15, Confirm)],
        &[Unsigned(15, Confirm), Fault::BadConfirm(15)],
    ] {
        let outputs = faulty(16, 8, faults).unwrap();
        assert!(outputs[0].bytes.posted > honest);
        for out in &outputs {
            assert!(out.rejected.is_empty() && out.blamed.is_empty());
            check(out);
        }
    }
    // One statement covers the round in every session: the validator is
    // silent in the session beside it too.
    let run = run(16, 1, local_chain, &[&[Unsigned(5, Answers)], &[]]);
    for outputs in run.sessions {
        assert_eq!(outputs.unwrap()[0].rejected, [5]);
    }
}
