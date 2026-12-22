use super::*;
use libcrux_ml_kem::mlkem768 as kem;
use std::time::Instant;

fn check(out: &Output) {
    let n = out.shares.len();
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
    eprintln!("n=2000 {:?}", honest_bytes(2000));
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
    let out = run(
        16,
        local_chain,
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
    .unwrap();
    assert_eq!(out.rejected, [3]);
    assert_eq!(out.blamed, [0, 5, 9, 15]);
    check(&out);
}
#[test]
fn bitslot_projection_complaint() {
    assert!(matches!(
        run(16, local_chain, &[Fault::BadTag(8)]),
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
    assert!(matches!(run(16, local_chain, &faults), Err(Error::TooFew)));
}

#[test]
fn bitslot_release_checks() {
    use pqtr_mpc::field::F;
    let mut out = Output {
        ek: [0; 1184],
        shares: vec![vec![F(0); 768]; 16],
        bytes: honest_bytes(16),
        blamed: vec![],
        rejected: vec![],
    };
    let ids: Vec<_> = (0..16).collect();
    assert!(out.release(&ids).is_ok());
    assert!(matches!(out.release(&ids[..10]), Err(Error::TooFew)));
    assert!(matches!(out.release(&[3, 3]), Err(Error::Inconsistent)));
    assert!(matches!(out.release(&[16]), Err(Error::Inconsistent)));
    out.shares[15][0] = F(1);
    assert!(out.release(&ids).is_err());
    out.shares[15].pop();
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
    let outputs = session(
        16,
        8,
        |req| {
            phases.push(req.stage);
            local_chain(req)
        },
        &[Fault::CommittedWrong(7)],
    )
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

#[test]
#[ignore = "explicit serial bandwidth sweep"]
fn bitslot_measure() {
    for n in [16, 100] {
        for keys in [1, 8, 96] {
            let start = Instant::now();
            let outputs = generate_batch(n, keys, local_chain).unwrap();
            let elapsed = start.elapsed();
            assert_eq!(outputs.len(), keys);
            let mut seen = std::collections::BTreeSet::new();
            for out in &outputs {
                assert_eq!(out.bytes, batch_bytes(n, keys));
                assert!(out.blamed.is_empty() && out.rejected.is_empty());
                assert!(seen.insert(out.ek));
                check(out);
            }
            let b = outputs[0].bytes;
            eprintln!(
                "n={n} keys={keys} {b:?} B/key={:.2} generation={elapsed:?} checks={:?}",
                (b.private + b.posted) as f64 / keys as f64,
                start.elapsed() - elapsed
            );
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
        let outputs = session(16, 8, local_chain, &[fault]).unwrap();
        assert!(outputs[0].bytes.posted > batch_bytes(16, 8).posted);
        for out in &outputs {
            assert_eq!(out.blamed, expected);
            check(out);
        }
    }
}
