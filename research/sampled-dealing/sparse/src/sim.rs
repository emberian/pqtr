//! Harness: a validator set with registered lottery keys, one batch's lottery, and the winners'
//! dealings and posts.
use crate::{
    dealing::{DealPost, DealerPlan, Dealing, Lottery, Setup, Vid, accepted, deal},
    field::Fe,
    lottery::{Params, PublicKey, SecretKey, keygen},
};
use pqtr_core::{Hash, keccak};
use std::collections::BTreeMap;

pub struct World<E: Fe> {
    pub setup: Setup<E>,
    pub registry: Vec<PublicKey>,
    secrets: Vec<SecretKey>,
    pub lottery: Lottery,
}

fn seed(tag: &[u8], session: &Hash, v: Vid) -> Hash {
    keccak(&[b"sparse/sim", tag, session, &(v as u32).to_le_bytes()])
}

impl<E: Fe> World<E> {
    /// `n` validators register lottery keys with `indices` batches of life; then a beacon value
    /// fixes the lottery of batch `index`, in which each validator wins with probability
    /// `expected / n`.
    pub fn new(
        tag: &[u8],
        n: usize,
        chunks: usize,
        reps: usize,
        expected: u64,
        indices: u32,
        index: u32,
    ) -> Self {
        let session = keccak(&[b"sparse/session", tag, &(n as u32).to_le_bytes()]);
        let setup = Setup::new(session, n, chunks, reps);
        let params = Params {
            indices,
            iterations: 1,
        };
        let keys = setup.par(n, |v| {
            let (pk, mut sk) = keygen(seed(b"lottery", &session, v), params);
            sk.update_to(index);
            (pk, sk)
        });
        let (registry, secrets) = keys.into_iter().unzip();
        let beacon = keccak(&[b"sparse/beacon", &session]);
        Self {
            setup,
            registry,
            secrets,
            lottery: Lottery {
                beacon,
                index,
                expected,
                n: n as u64,
            },
        }
    }

    /// The validators holding a winning ticket, ascending. Only each validator knows its own.
    pub fn winners(&self) -> Vec<Vid> {
        let input = self.lottery.input(&self.setup.session);
        (0..self.setup.n)
            .filter(|&v| {
                crate::lottery::wins(
                    &self.secrets[v].evaluate(0).value(&input),
                    self.lottery.expected,
                    self.lottery.n,
                )
            })
            .collect()
    }

    /// Every listed validator deals (by `plans`, honest if absent) and posts. Returns the
    /// dealings the chain accepts, ascending by dealer, and the bytes of all posts.
    pub fn deal(
        &self,
        dealers: &[Vid],
        plans: &BTreeMap<Vid, DealerPlan>,
    ) -> (Vec<Dealing>, usize) {
        let made = self.setup.par(dealers.len(), |k| {
            let d = dealers[k];
            let dealing = deal(
                &self.setup,
                d,
                &seed(b"dealer", &self.setup.session, d),
                plans.get(&d).unwrap_or(&DealerPlan::Honest),
            );
            let post = DealPost::new(&self.setup.session, d, &self.secrets[d], dealing.root);
            (dealing, post)
        });
        let (dealings, posts): (Vec<Dealing>, Vec<DealPost>) = made.into_iter().unzip();
        let bytes = posts.iter().map(|p| p.bytes()).sum();
        let ok: Vec<usize> = accepted(&self.setup.session, &self.registry, &self.lottery, &posts)
            .into_iter()
            .map(|(_, k)| k)
            .collect();
        let mut keep: Vec<Option<Dealing>> = dealings.into_iter().map(Some).collect();
        let mut out: Vec<Dealing> = ok.into_iter().map(|k| keep[k].take().unwrap()).collect();
        out.sort_by_key(|d| d.dealer);
        (out, bytes)
    }

    /// A post for `dealer` (whether or not it holds a winning ticket), for acceptance tests.
    pub fn post(&self, dealer: Vid, root: Hash) -> DealPost {
        DealPost::new(&self.setup.session, dealer, &self.secrets[dealer], root)
    }

    /// The check coin: any value fixed after all roots are on the chain.
    pub fn coin(&self, dealings: &[Dealing]) -> Hash {
        let roots: Vec<u8> = dealings.iter().flat_map(|d| d.root).collect();
        keccak(&[b"sparse/coin", &self.setup.session, &roots])
    }
}
