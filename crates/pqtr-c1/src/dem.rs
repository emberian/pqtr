//! The hash-based DEM of `docs/c1/v2/usable.md` §1.4.1, for one-time keys.
//!
//! `Seal(K, ctx, m) = (κ, c, τ)` with
//! - `κ = H("c1u/dem-kc", K)`, a commitment to the key;
//! - `c = m ⊕ XOF("c1u/dem-pad", K, ctx)`;
//! - `τ = H("c1u/dem-tag", K, ctx, c)`.
//!
//! `Open` checks κ, then τ, then removes the pad. H and XOF are SHAKE256; H gives 32 bytes, so the
//! overhead is 64 bytes. Every input is absorbed with its length first (an unsigned 64-bit
//! little-endian count, then the bytes), the label too, so distinct input lists give distinct
//! hashes. A key must be used for one message only: two messages under one key and one context
//! share a pad.

use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Bytes a sealed body has beyond its message.
pub const OVERHEAD: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DemError {
    /// Shorter than the overhead.
    Short,
    /// κ is not the commitment to this key.
    KeyCommitment,
    /// τ does not authenticate the body under this key and context.
    Tag,
}

fn shake(parts: &[&[u8]]) -> <Shake256 as ExtendableOutput>::Reader {
    let mut h = Shake256::default();
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize_xof()
}

fn h32(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake(parts).read(&mut out);
    out
}

/// κ for a key.
pub fn key_commitment(key: &[u8; 32]) -> [u8; 32] {
    h32(&[b"c1u/dem-kc", key])
}

fn pad(key: &[u8; 32], ctx: &[u8], data: &mut [u8]) {
    let mut reader = shake(&[b"c1u/dem-pad", key, ctx]);
    let mut block = [0u8; 136];
    for chunk in data.chunks_mut(block.len()) {
        reader.read(&mut block[..chunk.len()]);
        for (d, p) in chunk.iter_mut().zip(&block) {
            *d ^= p;
        }
    }
    block.zeroize();
}

/// `κ ‖ c ‖ τ`.
pub fn seal(key: &[u8; 32], ctx: &[u8], m: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(m.len() + OVERHEAD);
    out.extend_from_slice(&key_commitment(key));
    out.extend_from_slice(m);
    pad(key, ctx, &mut out[32..]);
    let tag = h32(&[b"c1u/dem-tag", key, ctx, &out[32..]]);
    out.extend_from_slice(&tag);
    out
}

/// The message of a sealed body, if κ is this key's commitment and τ checks.
pub fn open(key: &[u8; 32], ctx: &[u8], body: &[u8]) -> Result<Vec<u8>, DemError> {
    if body.len() < OVERHEAD {
        return Err(DemError::Short);
    }
    let (kc, rest) = body.split_at(32);
    let (c, tag) = rest.split_at(rest.len() - 32);
    if !bool::from(kc.ct_eq(&key_commitment(key))) {
        return Err(DemError::KeyCommitment);
    }
    if !bool::from(tag.ct_eq(&h32(&[b"c1u/dem-tag", key, ctx, c]))) {
        return Err(DemError::Tag);
    }
    let mut m = c.to_vec();
    pad(key, ctx, &mut m);
    Ok(m)
}
