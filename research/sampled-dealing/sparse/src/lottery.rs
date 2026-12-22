//! The private lottery: the authenticated many-time indexed VRF of Esgin et al. (eprint
//! 2022/993, Sec. 3.2), from hashes only.
//!
//! - Key generation: a forward-secure generator `G` yields one secret `x_{i,0}` per index `i`
//!   (one index per dealing batch); `x_{i,j+1} = H(x_{i,j})`; the leaf of index `i` is
//!   `H(x_{i,t-1}, pk_i)` with `pk_i` a one-time signature key; the public key is the Merkle root.
//! - Evaluation at `(i, j)` on input `mu`: `y = H^{t-1-j}(x_{i,0})`, value `v = H(y, mu)`,
//!   proof `(y, pk_i, path_i)`.
//! - Verification: `v = H(y, mu)`, then `H^j(y)` and `pk_i` hash to a leaf that opens at `i`.
//!
//! The paper instantiates the signature with Falcon. Here it is a Winternitz one-time signature
//! (w = 16, 67 chains of 32 bytes), so that the lottery, the signature and its forward security
//! rest on the hash alone: the key of index `i` signs once and its seed is gone when the
//! generator steps.
use pqtr_core::{
    Hash, keccak,
    merkle::{Path, Tree},
};

fn h(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let mut all: Vec<&[u8]> = vec![b"pqtr/sparse/ivrf/", tag, b"/"];
    all.extend_from_slice(parts);
    keccak(&all)
}

/// One step of the paper's `H` on a chain value.
fn step(x: &Hash) -> Hash {
    h(b"chain", &[x])
}

const W_CHAINS: usize = 67;
const W_MAX: u8 = 15;

fn wots_chain(pk_seed: &Hash, chain: usize, from: u8, to: u8, mut x: Hash) -> Hash {
    for s in from..to {
        x = h(b"wots", &[pk_seed, &[chain as u8, s], &x]);
    }
    x
}

fn wots_digits(digest: &Hash) -> [u8; W_CHAINS] {
    let mut d = [0u8; W_CHAINS];
    let mut sum = 0u32;
    for (i, b) in digest.iter().enumerate() {
        d[2 * i] = b >> 4;
        d[2 * i + 1] = b & 15;
        sum += (W_MAX - d[2 * i]) as u32 + (W_MAX - d[2 * i + 1]) as u32;
    }
    // The checksum is at most 64 * 15 = 960 < 16^3.
    d[64] = (sum >> 8) as u8;
    d[65] = ((sum >> 4) & 15) as u8;
    d[66] = (sum & 15) as u8;
    d
}

fn wots_secret(sk_seed: &Hash, chain: usize) -> Hash {
    h(b"wots-sk", &[sk_seed, &[chain as u8]])
}

fn wots_public(sk_seed: &Hash, pk_seed: &Hash) -> Hash {
    let tops: Vec<Hash> = (0..W_CHAINS)
        .map(|c| wots_chain(pk_seed, c, 0, W_MAX, wots_secret(sk_seed, c)))
        .collect();
    h(b"wots-pk", &[pk_seed, tops.as_flattened()])
}

/// A one-time signature: 67 chain values, 2,144 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimeSig(pub Vec<Hash>);

pub const ONE_TIME_SIG_BYTES: usize = W_CHAINS * 32;

fn wots_sign(sk_seed: &Hash, pk_seed: &Hash, digest: &Hash) -> OneTimeSig {
    let d = wots_digits(digest);
    OneTimeSig(
        (0..W_CHAINS)
            .map(|c| wots_chain(pk_seed, c, 0, d[c], wots_secret(sk_seed, c)))
            .collect(),
    )
}

fn wots_recover(pk_seed: &Hash, digest: &Hash, sig: &OneTimeSig) -> Option<Hash> {
    if sig.0.len() != W_CHAINS {
        return None;
    }
    let d = wots_digits(digest);
    let tops: Vec<Hash> = (0..W_CHAINS)
        .map(|c| wots_chain(pk_seed, c, d[c], W_MAX, sig.0[c]))
        .collect();
    Some(h(b"wots-pk", &[pk_seed, tops.as_flattened()]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Indices per key (a power of two): the key's lifetime in batches.
    pub indices: u32,
    /// Iterations per index (the paper's `t`): how many lottery draws one index supports.
    pub iterations: u8,
}

/// What a validator registers on the chain, before any beacon value its key will be used with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub root: Hash,
    pub params: Params,
}

/// The evolving secret. `state` is the generator state for `index`; earlier states are gone.
pub struct SecretKey {
    params: Params,
    index: u32,
    state: Hash,
    /// Public: the leaf hashes. Kept to produce authentication paths.
    tree: Tree,
}

fn g_next(state: &Hash) -> Hash {
    h(b"g-next", &[state])
}

/// Per-index secrets from the generator state: the chain start, the signature seed, and the
/// public seed of the signature's hash chains.
fn per_index(state: &Hash) -> (Hash, Hash, Hash) {
    (
        h(b"x0", &[state]),
        h(b"sig-seed", &[state]),
        h(b"sig-pub", &[h(b"sig-seed", &[state]).as_slice()]),
    )
}

fn leaf(x_last: &Hash, sig_pk: &Hash) -> Hash {
    h(b"leaf", &[x_last, sig_pk])
}

fn chain_to(x0: &Hash, steps: u8) -> Hash {
    (0..steps).fold(*x0, |x, _| step(&x))
}

/// The lottery ticket of one validator for one `(index, iteration)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub index: u32,
    pub iteration: u8,
    /// `H^{t-1-j}(x_{i,0})`.
    pub y: Hash,
    /// Hash of the one-time verification key bound in the leaf, and its public chain seed.
    pub sig_pk: Hash,
    pub sig_seed: Hash,
    pub path: Path,
}

impl Ticket {
    /// Wire bytes: indices, `y`, the two signature-key hashes and the authentication path.
    pub fn bytes(&self) -> usize {
        4 + 1 + 32 + 64 + 4 + 32 * self.path.siblings.len()
    }

    /// The VRF value on `mu`.
    pub fn value(&self, mu: &[u8]) -> Hash {
        h(b"value", &[&self.y, mu])
    }
}

/// Does `value` win a lottery in which each ticket wins with probability `numerator / denominator`?
pub fn wins(value: &Hash, numerator: u64, denominator: u64) -> bool {
    let v = u64::from_le_bytes(value[..8].try_into().unwrap());
    (v as u128) * (denominator as u128) < (numerator as u128) << 64
}

pub fn keygen(seed: Hash, params: Params) -> (PublicKey, SecretKey) {
    assert!(params.indices.is_power_of_two() && params.iterations >= 1);
    let mut state = seed;
    let mut leaves = Vec::with_capacity(params.indices as usize);
    for _ in 0..params.indices {
        let (x0, sig_sk, sig_pub) = per_index(&state);
        leaves.push(leaf(
            &chain_to(&x0, params.iterations - 1),
            &wots_public(&sig_sk, &sig_pub),
        ));
        state = g_next(&state);
    }
    let tree = Tree::new(leaves).expect("at least one index");
    (
        PublicKey {
            root: tree.root(),
            params,
        },
        SecretKey {
            params,
            index: 0,
            state: seed,
            tree,
        },
    )
}

impl SecretKey {
    /// Step the generator to `index`, erasing the states of all earlier indices.
    pub fn update_to(&mut self, index: u32) {
        assert!(
            index >= self.index && index < self.params.indices,
            "the key only moves forward"
        );
        while self.index < index {
            self.state = g_next(&self.state);
            self.index += 1;
        }
    }

    /// The ticket for the current index and `iteration`. The value on `mu` is `ticket.value(mu)`.
    pub fn evaluate(&self, iteration: u8) -> Ticket {
        assert!(iteration < self.params.iterations);
        let (x0, sig_sk, sig_pub) = per_index(&self.state);
        Ticket {
            index: self.index,
            iteration,
            y: chain_to(&x0, self.params.iterations - 1 - iteration),
            sig_pk: wots_public(&sig_sk, &sig_pub),
            sig_seed: sig_pub,
            path: self.tree.path(self.index).expect("index in range"),
        }
    }

    /// Sign `digest` with the current index's one-time key. Call once per index, then
    /// [`SecretKey::update_to`] the next index: the signing seed goes with the generator state.
    pub fn sign(&self, digest: &Hash) -> OneTimeSig {
        let (_, sig_sk, sig_pub) = per_index(&self.state);
        wots_sign(&sig_sk, &sig_pub, digest)
    }
}

impl PublicKey {
    /// Is `ticket` this key's unique ticket for its `(index, iteration)`?
    pub fn verify_ticket(&self, ticket: &Ticket) -> bool {
        ticket.index < self.params.indices
            && ticket.iteration < self.params.iterations
            && ticket.path.index == ticket.index
            && ticket.path.verify(
                &self.root,
                self.params.indices,
                leaf(&chain_to(&ticket.y, ticket.iteration), &ticket.sig_pk),
            )
    }

    /// Is `sig` a signature on `digest` under the one-time key bound to `ticket`'s index?
    /// The ticket must have passed [`PublicKey::verify_ticket`].
    pub fn verify_signature(&self, ticket: &Ticket, digest: &Hash, sig: &OneTimeSig) -> bool {
        wots_recover(&ticket.sig_seed, digest, sig) == Some(ticket.sig_pk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Params = Params {
        indices: 16,
        iterations: 3,
    };

    #[test]
    fn ivrf_evaluates_verifies_and_is_unique_per_index() {
        let (pk, mut sk) = keygen([7; 32], P);
        let (other, _) = keygen([8; 32], P);
        for index in [0u32, 1, 5, 15] {
            sk.update_to(index);
            for iteration in 0..P.iterations {
                let t = sk.evaluate(iteration);
                assert!(pk.verify_ticket(&t));
                assert!(!other.verify_ticket(&t));
                // Uniqueness: any change to what the value is computed from breaks the opening.
                let mut bad = t.clone();
                bad.y[0] ^= 1;
                assert!(!pk.verify_ticket(&bad));
                let mut bad = t.clone();
                bad.index ^= 1;
                assert!(!pk.verify_ticket(&bad));
                let mut bad = t.clone();
                bad.iteration = (iteration + 1) % P.iterations;
                assert!(!pk.verify_ticket(&bad));
                assert_ne!(t.value(b"beacon-a"), t.value(b"beacon-b"));
            }
            // Later iterations reveal earlier chain values, never the reverse: y_j = H(y_{j+1}).
            assert_eq!(step(&sk.evaluate(1).y), sk.evaluate(0).y);
        }
    }

    #[test]
    fn ivrf_one_time_signature_binds_the_index_and_the_message() {
        let (pk, mut sk) = keygen([9; 32], P);
        sk.update_to(3);
        let t = sk.evaluate(0);
        let d = keccak(&[b"dealing root"]);
        let sig = sk.sign(&d);
        assert_eq!(sig.0.len() * 32, ONE_TIME_SIG_BYTES);
        assert!(pk.verify_ticket(&t) && pk.verify_signature(&t, &d, &sig));
        assert!(!pk.verify_signature(&t, &keccak(&[b"another root"]), &sig));
        let mut bad = sig.clone();
        bad.0[10][0] ^= 1;
        assert!(!pk.verify_signature(&t, &d, &bad));
        // The key of another index does not verify it.
        sk.update_to(4);
        let t4 = sk.evaluate(0);
        assert!(pk.verify_ticket(&t4) && !pk.verify_signature(&t4, &d, &sig));
    }

    #[test]
    fn ivrf_key_update_erases_earlier_indices() {
        let (_, mut sk) = keygen([3; 32], P);
        let s0 = sk.state;
        sk.update_to(2);
        assert_eq!(sk.state, g_next(&g_next(&s0)));
        assert_ne!(sk.state, s0);
        let r = std::panic::catch_unwind(move || sk.update_to(1));
        assert!(r.is_err());
    }

    #[test]
    fn ivrf_lottery_rate_matches_the_threshold() {
        // 4,000 tickets at probability 400 / 4,000: the count is Binomial(4000, 0.1), mean 400,
        // standard deviation 19. Fixed seeds, so this is a regression on the threshold arithmetic.
        let p = Params {
            indices: 1,
            iterations: 1,
        };
        let mut winners = 0;
        for v in 0..4000u32 {
            let (_, sk) = keygen(keccak(&[b"rate", &v.to_le_bytes()]), p);
            winners += wins(&sk.evaluate(0).value(b"beacon"), 400, 4000) as usize;
        }
        assert!(
            (400 - 6 * 19..=400 + 6 * 19).contains(&winners),
            "{winners}"
        );
        assert!(wins(&[0; 32], 1, 4000) && !wins(&[0xff; 32], 3999, 4000));
    }
}
