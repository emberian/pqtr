//! Canonical public encodings, commitments and one-time body encryption.
#![deny(unsafe_code)]
pub mod auth;
pub mod body;
pub mod durable;
pub mod merkle;
pub mod shake_lanes;
pub mod sig;

use sha3::{
    Digest, Keccak256, Sha3_256, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

pub type Hash = [u8; 32];

/// Hash the concatenation. Callers supply unambiguous field boundaries.
pub fn keccak(parts: &[&[u8]]) -> Hash {
    let mut h = Keccak256::default();
    for p in parts {
        Update::update(&mut h, p);
    }
    h.finalize().into()
}

pub fn sha3_256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha3_256::default();
    for p in parts {
        Update::update(&mut h, p);
    }
    h.finalize().into()
}

/// Streaming input avoids assembling an extra copy of secret buffers.
pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    pub chain_id: u64,
    pub epoch: u64,
    pub round: u64,
    pub outcome: u32,
}

/// Consume one fixed-size field. On truncation the cursor stays put.
pub fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (field, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(*field)
}

impl Slot {
    const TAG: &'static [u8; 12] = b"pqtr/v1/slot";
    pub const LEN: usize = 40;

    pub fn encode(self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..12].copy_from_slice(Self::TAG);
        out[12..20].copy_from_slice(&self.chain_id.to_le_bytes());
        out[20..28].copy_from_slice(&self.epoch.to_le_bytes());
        out[28..36].copy_from_slice(&self.round.to_le_bytes());
        out[36..].copy_from_slice(&self.outcome.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::LEN {
            return None;
        }
        let mut b = bytes.strip_prefix(Self::TAG)?;
        Some(Self {
            chain_id: u64::from_le_bytes(take(&mut b)?),
            epoch: u64::from_le_bytes(take(&mut b)?),
            round: u64::from_le_bytes(take(&mut b)?),
            outcome: u32::from_le_bytes(take(&mut b)?),
        })
    }
}

#[test]
fn canonical() {
    let slot = Slot {
        chain_id: 1,
        epoch: 2,
        round: u64::MAX,
        outcome: 0x12345678,
    };
    let mut bytes = slot.encode();
    assert_eq!(&bytes[36..], &[0x78, 0x56, 0x34, 0x12]);
    assert_eq!(Slot::decode(&bytes), Some(slot));
    bytes[0] ^= 1;
    assert_eq!(Slot::decode(&bytes), None);
    assert_eq!(
        keccak(&[]),
        [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70
        ]
    );
}
