//! One validator of a session, as a program on `pqtr_net`: the same rounds
//! as the simulation, with this validator's secrets and no one else's.
use crate::{Coin, Error, Output, Request, session, wire::Board, wire::fresh};
use pqtr_core::keccak;
use pqtr_mpc::field::F;
use pqtr_net::{
    committee::{Committee, hex, unhex},
    rounds::{Party, Rounds},
};
use serde::Serialize;

/// What a validator's report says of the session. The share is there so
/// that a run can be checked; a validator that means it keeps it.
#[derive(Serialize)]
pub struct Outcome {
    pub error: Option<String>,
    pub rejected: Vec<usize>,
    pub blamed: Vec<usize>,
    /// Bodies per receiver, as [crate::batch_bytes] counts them.
    pub posted: usize,
    pub private: usize,
    /// The first key and this validator's share of it.
    pub ek: String,
    pub share: String,
    /// Digest of all keys of the session.
    pub keys: String,
}

/// The session's coins, from the chain: see [Party::coin].
fn provider(party: Party) -> impl FnMut(Request) -> Coin {
    move |req| {
        let ended = party.round().saturating_sub(1);
        let coin = party.coin(ended).unwrap_or_default();
        Coin {
            known_at: req.finalized + 1,
            value: keccak(&[b"bitslot/chain-coin", &coin, &[req.stage as u8]]),
        }
    }
}

/// This validator's part in one session of `keys` keys.
pub async fn take_part(party: Party, keys: usize) -> Result<Vec<Output>, Error> {
    let everybody: Vec<[u8; 32]> =
        party.with_roots(|r| r.keys().iter().map(|k| keccak(&[&k.bytes()])).collect());
    let name = keccak(&[b"bitslot/session", &everybody.concat()]);
    let board = Board::party(party.clone(), name);
    session(board, keys, provider(party), &[]).await
}

fn outcome(seat: usize, result: Result<Vec<Output>, Error>) -> Outcome {
    let mut o = Outcome {
        error: None,
        rejected: vec![],
        blamed: vec![],
        posted: 0,
        private: 0,
        ek: String::new(),
        share: String::new(),
        keys: String::new(),
    };
    match result {
        Err(e) => o.error = Some(format!("{e:?}")),
        Ok(all) => {
            let digest: Vec<[u8; 32]> = all.iter().map(|x| keccak(&[&x.ek])).collect();
            o.keys = hex(&keccak(&[&digest.concat()]));
            if let Some(x) = all.first() {
                o.rejected = x.rejected.clone();
                o.blamed = x.blamed.clone();
                (o.posted, o.private) = (x.bytes.posted, x.bytes.private);
                o.ek = hex(&x.ek);
                let share = x.shares.get(&seat).map_or(&[][..], |s| s);
                o.share = hex(&share
                    .iter()
                    .flat_map(|x| x.0.to_le_bytes())
                    .collect::<Vec<_>>());
            }
        }
    }
    o
}

/// The program of a committee file with `{"bitslot": {"keys": K}}`.
pub fn program(c: &Committee, seat: u32) -> Result<Rounds<Outcome>, String> {
    let keys = c.protocol.get("bitslot").and_then(|b| b.get("keys"));
    let keys = keys.and_then(serde_json::Value::as_u64);
    let keys = keys.ok_or("the protocol is not a bit-slot session")? as usize;
    if !(11..=3328).contains(&c.n()) || !(1..=96).contains(&keys) {
        return Err("11 to 3328 validators and 1 to 96 keys".into());
    }
    let party = Party::new(seat, c.keys()?, Box::new(fresh));
    let task = take_part(party.clone(), keys);
    Ok(Rounds::new(party, async move {
        outcome(seat as usize, task.await)
    }))
}

/// Do these validators' outcomes, by seat, hold one working key? Returns
/// how many shares were used.
pub fn check(n: usize, all: &[(usize, serde_json::Value)]) -> Result<usize, String> {
    let text = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
    let first = all.first().ok_or("no outcome")?;
    let mut shares = std::collections::BTreeMap::new();
    for (seat, o) in all {
        if text(o, "keys") != text(&first.1, "keys") || text(o, "ek") != text(&first.1, "ek") {
            return Err(format!("seat {seat} has other keys"));
        }
        let bytes = unhex(&text(o, "share")).ok_or("a share is not hex")?;
        let pair = |b: &[u8]| F(u16::from_le_bytes([b[0], b[1]]));
        shares.insert(*seat, bytes.chunks_exact(2).map(pair).collect());
    }
    let ek = unhex(&text(&first.1, "ek")).and_then(|b| b.try_into().ok());
    let out = Output {
        ek: ek.ok_or("not a key")?,
        rejected: vec![],
        blamed: vec![],
        bytes: crate::Bytes {
            posted: 0,
            private: 0,
        },
        n,
        shares,
    };
    use libcrux_ml_kem::mlkem768 as kem;
    let seats: Vec<usize> = all.iter().map(|x| x.0).collect();
    // Every share is on the one polynomial: `release` checks the rest too.
    let dk = out.release(&seats).map_err(|e| format!("{e:?}"))?;
    let (ct, ss) = Output::encapsulate(out.ek).ok_or("the key does not validate")?;
    let (sk, ct) = (
        kem::MlKem768PrivateKey::from(dk),
        kem::MlKem768Ciphertext::from(ct),
    );
    if kem::decapsulate(&sk, &ct) != ss {
        return Err("decapsulation gives another secret".into());
    }
    Ok(seats.len())
}
