//! Signed messages, the validator roster and per-validator key material.
//!
//! Every protocol message is a [`Signed<T>`]: a body, the signer's index and an ML-DSA-65
//! signature (`pqtr_core::sig`) over a domain-separated digest of the body and the signer.
//! Blame is derived only from such messages.

use pqtr_core::{Hash, keccak, sig};
use sha3::{Digest, Keccak256};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Incremental keccak with unambiguous framing: every variable-length field is length-prefixed.
pub struct Hasher(Keccak256);

impl Hasher {
    pub fn new(tag: &'static [u8]) -> Self {
        let mut h = Keccak256::default();
        Digest::update(&mut h, (tag.len() as u32).to_le_bytes());
        Digest::update(&mut h, tag);
        Self(h)
    }

    pub fn bytes(mut self, b: &[u8]) -> Self {
        Digest::update(&mut self.0, (b.len() as u64).to_le_bytes());
        Digest::update(&mut self.0, b);
        self
    }

    pub fn hash(mut self, h: &Hash) -> Self {
        Digest::update(&mut self.0, h);
        self
    }

    pub fn u64(mut self, v: u64) -> Self {
        Digest::update(&mut self.0, v.to_le_bytes());
        self
    }

    pub fn u64s(mut self, vals: &[u64]) -> Self {
        Digest::update(&mut self.0, (vals.len() as u64).to_le_bytes());
        let mut buf = [0u8; 8 * 512];
        for chunk in vals.chunks(512) {
            for (i, v) in chunk.iter().enumerate() {
                buf[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
            }
            Digest::update(&mut self.0, &buf[..8 * chunk.len()]);
        }
        self
    }

    pub fn finish(self) -> Hash {
        self.0.finalize().into()
    }
}

/// Counters for the measurements in `docs/reports/pqtr-c1-v2.md`.
pub static SIGN_CALLS: AtomicU64 = AtomicU64::new(0);
/// Signature verifications requested by validators.
pub static VERIFY_CALLS: AtomicU64 = AtomicU64::new(0);
/// Signature verifications actually computed (the result is memoised per message object).
pub static VERIFY_COMPUTED: AtomicU64 = AtomicU64::new(0);

pub struct Roster {
    pub vks: Vec<sig::VerifyKey>,
    /// Hash of all verification keys; identifies the roster.
    pub id: Hash,
}

impl Roster {
    pub fn new(vks: Vec<sig::VerifyKey>) -> Self {
        let mut h = Hasher::new(b"c1v2/roster").u64(vks.len() as u64);
        for vk in &vks {
            h = h.bytes(&vk.bytes());
        }
        Self {
            id: h.finish(),
            vks,
        }
    }

    pub fn n(&self) -> usize {
        self.vks.len()
    }
}

/// A body that can be signed: a context string and a digest binding every field.
pub trait Signable {
    const CTX: &'static [u8];
    fn body_digest(&self) -> Hash;
}

pub struct Signed<T> {
    pub body: T,
    pub signer: usize,
    pub sig: Vec<u8>,
    digest: OnceLock<Hash>,
    verified: OnceLock<(Hash, bool)>,
}

impl<T: Clone> Clone for Signed<T> {
    fn clone(&self) -> Self {
        Self::from_parts(self.body.clone(), self.signer, self.sig.clone())
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Signed<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Signed {{ signer: {}, body: {:?} }}",
            self.signer, self.body
        )
    }
}

impl<T> Signed<T> {
    /// Assemble a message from parts. The signature is not checked here.
    pub fn from_parts(body: T, signer: usize, sig: Vec<u8>) -> Self {
        Self {
            body,
            signer,
            sig,
            digest: OnceLock::new(),
            verified: OnceLock::new(),
        }
    }
}

impl<T: Signable> Signed<T> {
    pub fn sign(body: T, signer: usize, sk: &sig::SigningKey) -> Self {
        let digest = signing_digest(&body, signer);
        SIGN_CALLS.fetch_add(1, Ordering::Relaxed);
        let sig = sk.sign(T::CTX, &digest);
        let out = Self::from_parts(body, signer, sig);
        let _ = out.digest.set(digest);
        out
    }

    /// The signed digest: context, signer and body.
    pub fn digest(&self) -> Hash {
        *self
            .digest
            .get_or_init(|| signing_digest(&self.body, self.signer))
    }

    pub fn verify(&self, roster: &Roster) -> bool {
        VERIFY_CALLS.fetch_add(1, Ordering::Relaxed);
        if let Some((id, ok)) = self.verified.get() {
            if *id == roster.id {
                return *ok;
            }
        }
        let ok = self.signer < roster.n() && {
            VERIFY_COMPUTED.fetch_add(1, Ordering::Relaxed);
            roster.vks[self.signer].verify(T::CTX, &self.digest(), &self.sig)
        };
        let _ = self.verified.set((roster.id, ok));
        ok
    }
}

fn signing_digest<T: Signable>(body: &T, signer: usize) -> Hash {
    keccak(&[
        b"c1v2/signed",
        T::CTX,
        &(signer as u32).to_le_bytes(),
        &body.body_digest(),
    ])
}

/// Context of the signature a validator makes over a pairwise key it hands out.
pub const PAIR_KEY_CTX: &[u8] = b"c1v2/pair-key";

/// What `from` signs at setup when it gives `to` the key `K_{from -> to}`.
pub fn pair_key_digest(from: usize, to: usize, key: &[u8; 32]) -> Hash {
    keccak(&[
        PAIR_KEY_CTX,
        &(from as u32).to_le_bytes(),
        &(to as u32).to_le_bytes(),
        key,
    ])
}

/// Setup data of one validator `i`: for each `j`, the signature `j` made at setup over
/// `(j, i, K_{j -> i})` (ENP24 §5, "signed pairwise keys"). A complaint that reveals
/// `K_{j -> i}` carries it, which binds `j` to the key. The signatures are materialised on first
/// use; the value is the one `j` produced at setup.
pub struct PairSigs(Box<dyn Fn(usize) -> Vec<u8> + Send + Sync>);

impl PairSigs {
    /// The signature of `from` over `(from, self, K_{from -> self})`.
    pub fn from_dealer(&self, from: usize) -> Vec<u8> {
        (self.0)(from)
    }
}

/// One validator's long-term keys.
pub struct ValidatorKeys {
    pub index: usize,
    pub sig_sk: sig::SigningKey,
    /// `pair_out[j] = K_{index -> j}`: the key this validator uses to send to `j`.
    pub pair_out: Vec<[u8; 32]>,
    /// `pair_in[j] = K_{j -> index}`.
    pub pair_in: Vec<[u8; 32]>,
    /// The signature of each `j` over `pair_in[j]`.
    pub pair_in_sig: PairSigs,
}

fn setup_sig_seed(seed: &[u8; 32], i: usize) -> [u8; 32] {
    keccak(&[b"c1v2/setup/sig", seed, &(i as u32).to_le_bytes()])
}

fn setup_pair_key(seed: &[u8; 32], from: usize, to: usize) -> [u8; 32] {
    keccak(&[
        b"c1v2/setup/pair",
        seed,
        &(from as u32).to_le_bytes(),
        &(to as u32).to_le_bytes(),
    ])
}

/// The setup ENP24 §5 assumes: a signature key per validator and pairwise symmetric keys, each
/// signed by the validator that sends under it. In a deployment `K_{i -> j}` is chosen by `i`
/// and sent to `j` under a KEM with `i`'s signature; here it is derived from `seed` and handed
/// to both ends. Each returned [`ValidatorKeys`] goes to one validator.
pub fn trusted_setup(n: usize, seed: &[u8; 32]) -> (Roster, Vec<ValidatorKeys>) {
    let seed = *seed;
    let mut vks = Vec::with_capacity(n);
    let mut keys = Vec::with_capacity(n);
    for i in 0..n {
        let (vk, sk) = sig::keygen(&setup_sig_seed(&seed, i));
        vks.push(vk);
        keys.push(ValidatorKeys {
            index: i,
            sig_sk: sk,
            pair_out: (0..n).map(|j| setup_pair_key(&seed, i, j)).collect(),
            pair_in: (0..n).map(|j| setup_pair_key(&seed, j, i)).collect(),
            pair_in_sig: PairSigs(Box::new(move |from: usize| {
                let (_, sk_from) = sig::keygen(&setup_sig_seed(&seed, from));
                let key = setup_pair_key(&seed, from, i);
                sk_from.sign(PAIR_KEY_CTX, &pair_key_digest(from, i, &key))
            })),
        });
    }
    (Roster::new(vks), keys)
}

/// What [`trusted_setup`] gives one validator, in a form that can be written to a file and
/// handed to that validator alone: its signing seed, its pairwise keys, and the setup signature
/// of each other validator over the key it sends under. The keys are those of
/// [`trusted_setup`] with the same seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatSecrets {
    pub index: usize,
    pub sig_seed: [u8; 32],
    pub pair_out: Vec<[u8; 32]>,
    pub pair_in: Vec<[u8; 32]>,
    pub pair_in_sig: Vec<Vec<u8>>,
}

impl SeatSecrets {
    /// Validator `i`'s part of the setup from `seed`.
    pub fn derive(n: usize, seed: &[u8; 32], i: usize) -> Self {
        Self {
            index: i,
            sig_seed: setup_sig_seed(seed, i),
            pair_out: (0..n).map(|j| setup_pair_key(seed, i, j)).collect(),
            pair_in: (0..n).map(|j| setup_pair_key(seed, j, i)).collect(),
            pair_in_sig: (0..n)
                .map(|from| {
                    let (_, sk_from) = sig::keygen(&setup_sig_seed(seed, from));
                    let key = setup_pair_key(seed, from, i);
                    sk_from.sign(PAIR_KEY_CTX, &pair_key_digest(from, i, &key))
                })
                .collect(),
        }
    }

    /// The verification keys of every validator, from the same seed: the roster.
    pub fn roster(n: usize, seed: &[u8; 32]) -> Roster {
        Roster::new(
            (0..n)
                .map(|i| sig::keygen(&setup_sig_seed(seed, i)).0)
                .collect(),
        )
    }

    pub fn keys(&self) -> ValidatorKeys {
        let sigs = self.pair_in_sig.clone();
        ValidatorKeys {
            index: self.index,
            sig_sk: sig::keygen(&self.sig_seed).1,
            pair_out: self.pair_out.clone(),
            pair_in: self.pair_in.clone(),
            pair_in_sig: PairSigs(Box::new(move |from: usize| sigs[from].clone())),
        }
    }
}
