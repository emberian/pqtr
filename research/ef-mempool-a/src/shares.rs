//! The committed keys of `slot`, opened by a pad per ciphertext.
//!
//! A member that publishes a ticket's seed opens every ciphertext sealed to
//! that ticket's key, on every fork. Here the seed stays with the member.
//! For each seen ticket the member decapsulates its own wrap of the one
//! encrypted transaction on record and publishes the 32-byte pad
//! X(shared secret, header, position). The header holds a label that the
//! member computes from its own chain: the ticket block's hash, the index
//! and the ticket. A wrap copied into a ciphertext for another block, index
//! or ticket yields a pad for another header, which opens nothing of the
//! ciphertext it was copied from.
//!
//! This is the partial decryption of a threshold scheme by replication:
//! each member acts alone on the ciphertext, its key and public data, and
//! anyone combines t pads. It needs IND-CCA security of ML-KEM, because a
//! member decapsulates what a sender chose. For the same reason the keys
//! are those of a sealed lane ([crate::slot::Member::sealed]): the member's
//! leaf commits the keys and no function of a seed, where the leaf of a
//! released lane commits a hash of each seed. A pad is not secret from the
//! sender, so it names a member only under that member's signature.
//!
//! The envelope here is a toy of its own (bytewise Shamir over GF(2^8), at
//! most 255 members). In `pqtr-sched`'s envelope the same pad already
//! exists as X(`pqtr/v2/wrap` || ss || h || l); what that crate lacks is
//! the opening by pads.
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash, body, sha3_256, shake256,
    sig::{SigningKey, VerifyKey},
};
use zeroize::Zeroizing;

pub type Pad = [u8; 32];
type Key = [u8; 1184];

const MAGIC: &[u8] = b"ef/share/v0";
/// Length of the header: magic, label, t, n, digest of the keys.
pub const HEAD: usize = MAGIC.len() + 32 + 2 + 2 + 32;
pub const KEM: usize = 1088;
/// One member's part: its ML-KEM ciphertext, its masked share, and the
/// hash of its pad.
pub const WRAP: usize = KEM + 32 + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    /// The ciphertext is for another block, index or ticket than the one
    /// the member reads from its chain.
    WrongLabel,
    /// Fewer than t pads match the ciphertext's pad hashes.
    Insufficient,
    /// The ciphertext is not the one encryption of the key its pads give.
    Inconsistent,
    Body,
    Random,
    Key,
}

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    while b != 0 {
        if b & 1 == 1 {
            p ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn inv(a: u8) -> u8 {
    // a^254 in GF(2^8).
    let mut r = 1;
    let mut base = a;
    let mut e = 254u8;
    while e != 0 {
        if e & 1 == 1 {
            r = mul(r, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    r
}

fn header(label: &Hash, t: usize, keys: &[Key]) -> Vec<u8> {
    let mut all = Vec::with_capacity(32 * keys.len());
    for k in keys {
        all.extend(sha3_256(&[k]));
    }
    let mut h = MAGIC.to_vec();
    h.extend(label);
    h.extend((t as u16).to_le_bytes());
    h.extend((keys.len() as u16).to_le_bytes());
    h.extend(sha3_256(&[&all]));
    h
}

fn x(parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    shake256(parts, &mut *out);
    out
}

fn pad_of(ss: &[u8; 32], head: &[u8], position: usize) -> Zeroizing<Pad> {
    x(&[b"ef/pad", ss, head, &(position as u32).to_le_bytes()])
}

fn pad_hash(pad: &Pad, head: &[u8], position: usize) -> Hash {
    sha3_256(&[b"ef/pad-hash", pad, head, &(position as u32).to_le_bytes()])
}

/// Everything after K is a function of K and the header, so that an
/// opener can rebuild the ciphertext and compare.
fn seal_with(
    k: &[u8; 32],
    label: &Hash,
    t: usize,
    keys: &[Key],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let n = keys.len();
    if t == 0 || t > n || n > 255 {
        return Err(Error::Encoding);
    }
    let head = header(label, t, keys);
    let mut coefficients = Zeroizing::new(vec![0u8; 32 * (t - 1)]);
    shake256(&[b"ef/coefficients", k, &head], &mut coefficients[..]);
    let mut out = head.clone();
    for (i, key) in keys.iter().enumerate() {
        let at = (i + 1) as u8;
        let mut share = Zeroizing::new(*k);
        let mut power = at;
        for c in coefficients.chunks(32) {
            for (s, c) in share.iter_mut().zip(c) {
                *s ^= mul(*c, power);
            }
            power = mul(power, at);
        }
        let coins = x(&[b"ef/coins", k, &head, &(i as u32).to_le_bytes()]);
        let ek = kem::MlKem768PublicKey::from(*key);
        if !kem::validate_public_key(&ek) {
            return Err(Error::Key);
        }
        let (ct, ss) = kem::encapsulate(&ek, *coins);
        let ss = Zeroizing::new(ss);
        let pad = pad_of(&ss, &head, i);
        out.extend(ct.as_ref());
        out.extend(share.iter().zip(pad.iter()).map(|(s, p)| s ^ p));
        out.extend(pad_hash(&pad, &head, i));
    }
    let body_key = x(&[b"ef/body", k, &head]);
    let sealed = body::seal(&body_key, &out, plaintext).map_err(|_| Error::Body)?;
    out.extend(sealed);
    Ok(out)
}

/// Seal to t of the members' keys for one ticket under a label.
pub fn seal(label: &Hash, t: usize, keys: &[Key], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *k).map_err(|_| Error::Random)?;
    seal_with(&k, label, t, keys, plaintext)
}

fn wrap(ciphertext: &[u8], position: usize) -> Option<&[u8]> {
    let n = usize::from(u16::from_le_bytes(
        ciphertext.get(HEAD - 34..HEAD - 32)?.try_into().ok()?,
    ));
    if position >= n {
        return None;
    }
    ciphertext.get(HEAD + WRAP * position..HEAD + WRAP * (position + 1))
}

/// A member's part: decapsulate its own wrap and return the pad. The
/// member passes the label it computed from its own chain and refuses a
/// ciphertext that carries another.
pub fn partial(
    seed: &[u8; 64],
    position: usize,
    label: &Hash,
    ciphertext: &[u8],
) -> Result<Zeroizing<Pad>, Error> {
    let head = ciphertext.get(..HEAD).ok_or(Error::Encoding)?;
    if !head.starts_with(MAGIC) {
        return Err(Error::Encoding);
    }
    if head[MAGIC.len()..MAGIC.len() + 32] != *label {
        return Err(Error::WrongLabel);
    }
    let w = wrap(ciphertext, position).ok_or(Error::Encoding)?;
    let ct = kem::MlKem768Ciphertext::try_from(&w[..KEM]).map_err(|_| Error::Encoding)?;
    let pair = kem::generate_key_pair(*seed);
    let ss = Zeroizing::new(kem::decapsulate(pair.private_key(), &ct));
    Ok(pad_of(&ss, head, position))
}

/// What opening gives: the plaintext, and every member's correct pad, so
/// that a signed pad can be judged.
pub struct Opened {
    pub plaintext: Vec<u8>,
    pub pads: Vec<Pad>,
}

/// Open with pads from any members. A pad counts if it matches the
/// ciphertext's hash for its position; t of them give K; the ciphertext
/// must then be the one encryption under K, byte for byte.
pub fn open(
    label: &Hash,
    t: usize,
    keys: &[Key],
    ciphertext: &[u8],
    pads: &[(usize, Pad)],
) -> Result<Opened, Error> {
    let head = header(label, t, keys);
    let n = keys.len();
    if ciphertext.len() < HEAD + WRAP * n || ciphertext[..MAGIC.len()] != *MAGIC {
        return Err(Error::Encoding);
    }
    if ciphertext[..HEAD] != head[..] {
        return Err(Error::WrongLabel);
    }
    let mut points: Vec<(u8, [u8; 32])> = Vec::new();
    for &(i, pad) in pads {
        let Some(w) = wrap(ciphertext, i) else {
            continue;
        };
        if pad_hash(&pad, &head, i) != w[KEM + 32..] || points.iter().any(|p| p.0 == (i + 1) as u8)
        {
            continue;
        }
        let mut share = [0u8; 32];
        for (s, (m, p)) in share.iter_mut().zip(w[KEM..KEM + 32].iter().zip(pad)) {
            *s = m ^ p;
        }
        points.push(((i + 1) as u8, share));
        if points.len() == t {
            break;
        }
    }
    if points.len() < t {
        return Err(Error::Insufficient);
    }
    // Lagrange interpolation at zero.
    let mut k = Zeroizing::new([0u8; 32]);
    for (a, (xa, share)) in points.iter().enumerate() {
        let mut weight = 1u8;
        for (b, (xb, _)) in points.iter().enumerate() {
            if a != b {
                weight = mul(weight, mul(*xb, inv(xa ^ xb)));
            }
        }
        for (k, s) in k.iter_mut().zip(share) {
            *k ^= mul(*s, weight);
        }
    }
    let body_at = HEAD + WRAP * n;
    let body_key = x(&[b"ef/body", &*k, &head]);
    let plaintext = body::open(&body_key, &ciphertext[..body_at], &ciphertext[body_at..])
        .map_err(|_| Error::Inconsistent)?;
    let again = seal_with(&k, label, t, keys, &plaintext)?;
    if again != ciphertext {
        return Err(Error::Inconsistent);
    }
    // With K known every member's pad is public.
    let pads = (0..n)
        .map(|i| {
            let coins = x(&[b"ef/coins", &*k, &head, &(i as u32).to_le_bytes()]);
            let (_, ss) = kem::encapsulate(&kem::MlKem768PublicKey::from(keys[i]), *coins);
            *pad_of(&ss, &head, i)
        })
        .collect();
    Ok(Opened { plaintext, pads })
}

/// A member's signed pad for one ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PadRelease {
    pub member: u32,
    pub position: usize,
    pub label: Hash,
    pub pad: Pad,
    pub signature: Vec<u8>,
}

const PAD: &[u8] = b"ef/pad-release";

impl PadRelease {
    fn digest(member: u32, position: usize, label: &Hash, pad: &Pad) -> Hash {
        sha3_256(&[
            PAD,
            &member.to_le_bytes(),
            &(position as u32).to_le_bytes(),
            label,
            pad,
        ])
    }
    pub fn sign(member: u32, position: usize, label: Hash, pad: Pad, key: &SigningKey) -> Self {
        Self {
            member,
            position,
            label,
            pad,
            signature: key.sign(PAD, &Self::digest(member, position, &label, &pad)),
        }
    }
    pub fn verify(&self, key: &VerifyKey) -> bool {
        key.verify(
            PAD,
            &Self::digest(self.member, self.position, &self.label, &self.pad),
            &self.signature,
        )
    }
    /// Evidence, once the ciphertext is open: the member signed a pad for
    /// this ciphertext that is not its pad.
    pub fn wrong(&self, key: &VerifyKey, label: &Hash, opened: &Opened) -> bool {
        self.verify(key)
            && self.label == *label
            && opened
                .pads
                .get(self.position)
                .is_some_and(|p| *p != self.pad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_inverse() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1);
        }
    }

    /// A sender that gives one member a share off the polynomial, under a
    /// body that authenticates: openers that use that member's pad and
    /// openers that do not must get the same answer, and it is an error.
    #[test]
    fn a_sender_cannot_split_openers() {
        let seeds: Vec<[u8; 64]> = (0..5u8).map(|i| [i + 1; 64]).collect();
        let keys: Vec<Key> = seeds
            .iter()
            .map(|s| *kem::generate_key_pair(*s).pk())
            .collect();
        let (label, k, t) = ([4u8; 32], [5u8; 32], 3);
        let honest = seal_with(&k, &label, t, &keys, b"pay").unwrap();
        let pads: Vec<(usize, Pad)> = seeds
            .iter()
            .enumerate()
            .map(|(i, s)| (i, *partial(s, i, &label, &honest).unwrap()))
            .collect();
        assert_eq!(
            open(&label, t, &keys, &honest, &pads).unwrap().plaintext,
            b"pay"
        );

        // Change member 4's masked share and seal the body again over it.
        let body_at = HEAD + WRAP * keys.len();
        let mut bad = honest[..body_at].to_vec();
        bad[HEAD + WRAP * 4 + KEM] ^= 1;
        let body_key = x(&[b"ef/body", &k, &honest[..HEAD]]);
        let body = body::seal(&body_key, &bad, b"pay").unwrap();
        bad.extend(body);
        // The pads are unchanged: the pad hashes still match.
        assert_eq!(
            open(&label, t, &keys, &bad, &pads[..3]).err(),
            Some(Error::Inconsistent)
        );
        assert_eq!(
            open(&label, t, &keys, &bad, &pads[2..]).err(),
            Some(Error::Inconsistent)
        );
    }
}
