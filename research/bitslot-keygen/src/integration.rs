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
