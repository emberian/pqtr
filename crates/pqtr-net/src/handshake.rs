//! How two validators agree on a session key: an ephemeral ML-KEM-768 key
//! exchange that both sign with their identity keys.
//!
//! ```text
//! dialer   -> listener   Hello:   magic, seats, nonce, ephemeral ek
//! listener -> dialer     Accept:  nonce, ciphertext, signature(transcript)
//! dialer   -> listener   Confirm: signature(transcript)
//! ```
//!
//! The transcript holds the network identifier, both seats and every byte
//! of Hello and Accept before the signature. The two signatures have
//! different contexts, and neither context is one that consensus signs
//! under. Each direction has its own key, and a connection has new keys.
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash, keccak,
    sig::{SIG_LEN, SigningKey, VerifyKey},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"pqtrnet1";
const ACCEPT: &[u8] = b"pqtr/net/v1/accept";
const CONFIRM: &[u8] = b"pqtr/net/v1/confirm";
const EK: usize = 1184;
const CT: usize = 1088;

pub const HELLO_LEN: usize = 8 + 4 + 4 + 32 + EK;
pub const ACCEPT_LEN: usize = 32 + CT + SIG_LEN;
pub const CONFIRM_LEN: usize = SIG_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Magic,
    /// Not addressed to this validator, or from a seat that may not dial it.
    Seat,
    Kem,
    Signature,
}

/// Who this end is.
#[derive(Clone, Copy)]
pub struct Me<'a> {
    pub network: &'a Hash,
    pub seat: u32,
    pub key: &'a SigningKey,
}

/// The keys of an established connection.
pub struct Keys {
    pub send: Zeroizing<Hash>,
    pub receive: Zeroizing<Hash>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("the system's random source");
    b
}

fn transcript(network: &Hash, hello: &[u8], accept: &[u8]) -> Hash {
    keccak(&[b"pqtr/net/v1/transcript", network, hello, accept])
}

fn keys(secret: &[u8], transcript: &Hash, dialer: bool) -> Keys {
    let of = |label: &[u8]| Zeroizing::new(keccak(&[label, secret, transcript]));
    let (up, down) = (
        of(b"pqtr/net/v1/dialer-key"),
        of(b"pqtr/net/v1/listener-key"),
    );
    let (send, receive) = if dialer { (up, down) } else { (down, up) };
    Keys { send, receive }
}

/// The dialer between its Hello and the Accept.
pub struct Dialing {
    hello: Vec<u8>,
    secret: kem::MlKem768PrivateKey,
}

pub fn dial(me: Me, to: u32) -> (Vec<u8>, Dialing) {
    let (secret, public) = kem::generate_key_pair(random()).into_parts();
    let hello = [
        &MAGIC[..],
        &me.seat.to_le_bytes(),
        &to.to_le_bytes(),
        &random::<32>(),
        public.as_ref(),
    ]
    .concat();
    let state = Dialing {
        hello: hello.clone(),
        secret,
    };
    (hello, state)
}

impl Dialing {
    /// Check the listener's answer; returns the Confirm and the keys.
    pub fn accepted(
        self,
        me: Me,
        peer: &VerifyKey,
        accept: &[u8; ACCEPT_LEN],
    ) -> Result<(Vec<u8>, Keys), Error> {
        let (body, sig) = accept.split_at(32 + CT);
        let t = transcript(me.network, &self.hello, body);
        if !peer.verify(ACCEPT, &t, sig) {
            return Err(Error::Signature);
        }
        let ct: [u8; CT] = body[32..].try_into().map_err(|_| Error::Kem)?;
        let secret = Zeroizing::new(kem::decapsulate(&self.secret, &ct.into()));
        Ok((me.key.sign(CONFIRM, &t), keys(&secret[..], &t, true)))
    }
}

/// The listener between its Accept and the Confirm.
pub struct Accepting {
    pub peer: u32,
    transcript: Hash,
    keys: Keys,
}

/// Could these first bytes begin a Hello?
pub fn plausible(first: &[u8]) -> bool {
    first.iter().zip(MAGIC).all(|(a, b)| a == b)
}

/// Answer a Hello. `may_dial` says which seats this validator accepts.
/// Nothing in a Hello is authenticated, so the peer is not known until the
/// Confirm.
pub fn accept(
    me: Me,
    hello: &[u8; HELLO_LEN],
    may_dial: impl Fn(u32) -> bool,
) -> Result<(Vec<u8>, Accepting), Error> {
    if !plausible(hello) {
        return Err(Error::Magic);
    }
    let seat =
        |at: usize| u32::from_le_bytes([hello[at], hello[at + 1], hello[at + 2], hello[at + 3]]);
    let peer = seat(8);
    if seat(12) != me.seat || !may_dial(peer) {
        return Err(Error::Seat);
    }
    let ek: [u8; EK] = hello[48..].try_into().map_err(|_| Error::Kem)?;
    let ek = kem::MlKem768PublicKey::from(ek);
    if !kem::validate_public_key(&ek) {
        return Err(Error::Kem);
    }
    let (ct, secret) = kem::encapsulate(&ek, random());
    let secret = Zeroizing::new(secret);
    let mut out = [&random::<32>()[..], ct.as_ref()].concat();
    let t = transcript(me.network, hello, &out);
    out.extend(me.key.sign(ACCEPT, &t));
    let state = Accepting {
        peer,
        transcript: t,
        keys: keys(&secret[..], &t, false),
    };
    Ok((out, state))
}

impl Accepting {
    pub fn confirmed(self, peer: &VerifyKey, confirm: &[u8; CONFIRM_LEN]) -> Result<Keys, Error> {
        if !peer.verify(CONFIRM, &self.transcript, confirm) {
            return Err(Error::Signature);
        }
        Ok(self.keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtr_core::sig::keygen;

    #[test]
    fn both_ends_agree_and_every_byte_counts() {
        let net = [9; 32];
        let ((pa, sa), (pb, sb)) = (keygen(&[1; 32]), keygen(&[2; 32]));
        let a = Me {
            network: &net,
            seat: 0,
            key: &sa,
        };
        let b = Me {
            network: &net,
            seat: 1,
            key: &sb,
        };
        let (hello, da) = dial(b, 0);
        let h: [u8; HELLO_LEN] = hello.clone().try_into().unwrap();
        let (acc, db) = accept(a, &h, |p| p == 1).unwrap();
        let acc: [u8; ACCEPT_LEN] = acc.try_into().unwrap();
        let (confirm, kb) = da.accepted(b, &pa, &acc).unwrap();
        let confirm: [u8; CONFIRM_LEN] = confirm.try_into().unwrap();
        let ka = db.confirmed(&pb, &confirm).unwrap();
        assert_eq!((*ka.send, *ka.receive), (*kb.receive, *kb.send));
        assert_ne!(*ka.send, *ka.receive);

        // Another seat, another addressee, another network, another key.
        assert_eq!(accept(a, &h, |_| false).err(), Some(Error::Seat));
        assert_eq!(accept(b, &h, |_| true).err(), Some(Error::Seat));
        let mut bad = h;
        bad[0] ^= 1;
        assert_eq!(accept(a, &bad, |_| true).err(), Some(Error::Magic));
        let other = Me {
            network: &[8; 32],
            ..a
        };
        let (hello, d) = dial(b, 0);
        let (acc, _) = accept(other, &hello.try_into().unwrap(), |_| true).unwrap();
        let acc = acc.try_into().unwrap();
        assert_eq!(d.accepted(b, &pa, &acc).err(), Some(Error::Signature));
        // A changed Hello or Accept, wherever it is changed.
        for at in [16, 60, HELLO_LEN - 1] {
            let (hello, d) = dial(b, 0);
            let mut seen: [u8; HELLO_LEN] = hello.try_into().unwrap();
            seen[at] ^= 1;
            if let Ok((acc, _)) = accept(a, &seen, |_| true) {
                let acc = acc.try_into().unwrap();
                assert_eq!(d.accepted(b, &pa, &acc).err(), Some(Error::Signature));
            }
        }
        for at in [0, 40, ACCEPT_LEN - 1] {
            let (hello, d) = dial(b, 0);
            let (acc, _) = accept(a, &hello.try_into().unwrap(), |_| true).unwrap();
            let mut acc: [u8; ACCEPT_LEN] = acc.try_into().unwrap();
            acc[at] ^= 1;
            assert_eq!(d.accepted(b, &pa, &acc).err(), Some(Error::Signature));
        }
        // The dialer's signature is by the seat it named, on this transcript.
        let (hello, _) = dial(b, 0);
        let (_, l) = accept(a, &hello.try_into().unwrap(), |_| true).unwrap();
        assert_eq!(l.confirmed(&pb, &confirm).err(), Some(Error::Signature));
    }
}
