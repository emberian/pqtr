# c1-nonce-matrix

## What it is

A prototype of C1'' (C1 double prime), a variant of the release path of `crates/pqtr-c1`. C1 is
threshold identity-based release: a sender encrypts to one committee key and an identity (for
example a block that does not exist yet), and the validators release the key of the identity the
chain decides. In C1 v2 a validator sends two messages after the decision. C1'' asks whether one
message can do for an arbitrary identity.

Its shape follows the nonce matrix of the Ringtail threshold signature. For each pool the
committee deals one wide pair of masks and a few narrow pairs (5, 6 or 10 in the variants here)
and certifies their syndromes W at dealing time. For a decided identity everyone hashes (pool,
identity, W) to a short vector u and a public element x_id, and each validator sends one value,
its share of the wide mask plus the u-weighted narrow shares plus the challenge times its share of
the master secret. A combiner decodes the shares and completes the identity key.

The parties are n validators (a pool is dealt by a committee of 2f + 1 of them), a sender who
holds the master public key and the identity, and a combiner. Only the release path is built. A
separate workspace: nothing in `crates/` depends on it, and it changes nothing in `pqtr-c1`.

## What it backs

- Report: `research/c1-nonce-matrix/REPORT.md`.
- Paper: `papers/lattice-tibe/main.tex`, section "Variants": row 4 of the table of variants and
  the paragraph "C1'': a matrix of nonces"; also the paragraph "Message-independent first rounds"
  in "Related work". `papers/lattice-tibe/OUTLINE-NOTES.md` names this report (as `NM`) as the
  source.

It uses `pqtr-c1` (ring, Gaussian sampler, Shamir and Reed-Solomon code, V3S dealing, the
identity-based encryption and `KeyValid`) and `pqtr-core` (`Hash`, the signature length)
(`Cargo.toml`, `src/lib.rs`).

## What is real and what is assumed

Real (computed and checked by this code):

- A pool is dealt with `pqtr-c1`'s V3S proofs and envelopes, and every receiver checks every
  dealing with `pqtr_c1::dealing::receive` (`run_dealing` in `src/lib.rs`).
- W is certified as the value at 0 of the one polynomial of degree at most f on which at least
  2f + 1 broadcast shares lie, with `pqtr-c1`'s decoder (`certify_w`).
- u and x_id are discrete Gaussians drawn from SHAKE256 of (pool, identity, digest of W); a draw
  of u over the spectral cap is hashed again (`derive`).
- The one release message, and a combiner that decodes it against wrong and missing shares. The
  combined key passes `pqtr-c1`'s `KeyValid` and decrypts a ciphertext made by `pqtr-c1`'s
  encryption from the master public key and the identity alone
  (test `c1nm_one_message_release_decrypts_despite_f_wrong_shares` at toy size; REPORT.md §0 item
  1 for the run at the full parameter set with n = 100, 17 wrong and 16 missing shares).
- The relation of every released key with the certified syndromes
  (test `c1nm_released_key_satisfies_the_public_relation_with_w`).
- An attack: d + 2 identities released on one pool with d narrow pairs give the master secret s
  by linear algebra (`fork_recover_s`; test
  `c1nm_d_bar_plus_two_releases_on_one_pool_give_s_by_linear_algebra`; REPORT.md §6).
- Message sizes and decryption noise at the full parameter set are measured by `c1nm_measure`;
  the outputs are in `out/` (REPORT.md §5.2).

Assumed, simulated or left out:

- The master key comes from one trusted sampler that also deals its shares
  (`trusted_master_key`). The distributed key generation of `pqtr-c1` is not run (REPORT.md §1,
  "Not built").
- Every dealer is honest in every run, and Prep has no complaints; `run_dealing` panics if a
  dealing is not accepted. `add_dealing_at_width` adds a dealing "without proofs", as a stand-in
  for dealings that pass V3S at a multiple of the honest norm, for measurement only
  (`src/lib.rs`; REPORT.md §5.2).
- The new messages (syndrome shares, the release message) are not signed. Their signatures are
  counted in the byte figures (REPORT.md §1).
- No consensus and no network: a decision is an argument and a broadcast is a vector.
- There is no security proof. REPORT.md §3 gives a simulator sketch that needs two trapdoors, and
  names what is open: the reduction needs one hint per hash query, not per release (§4.1); the
  challenge of every candidate identity is public before the decision, so a proposer can search
  for a favourable one, which costs about 2.7 bits of mask or a release budget of 2^30.5 instead
  of 2^36 (§4.2); the width of the gadget sampler (§4.3).
- The simulator was run only at toy size (degree 16) in SageMath, with a reduced lattice basis in
  place of each trapdoor. The report says this "is not evidence of indistinguishability" (§3.3).
- The parameters come from the formulas in `scripts/params.py`. No lattice estimator was run
  (REPORT.md §5.1).
- Several identities on one pool: below d + 2 there is no proof. `scripts/forks.py` gives crude
  estimates, some below 128 bits, and calls itself "a first look, not a security claim"
  (REPORT.md §6).
- The cap on u is tested in floating point (`joint_spectral_sq`). The prototype does not treat
  validators that disagree on a draw at the edge of the cap.
- No constant-time code and no erasure are claimed.

## Whether it describes the current scheme

No. It is a variant of C1 that `crates/pqtr-c1` does not implement, and its master key is not
generated by the committee. It reaches `pqtr-c1` through a path dependency, so it builds against
whatever `pqtr-c1` is in the tree; the figures in REPORT.md §5.2 were taken against `pqtr-c1` at
commit `4f280da`, and the report records no later run.

## How to run

From the repository root:

```sh
cargo test --manifest-path research/c1-nonce-matrix/Cargo.toml --release --lib -- c1nm
```

Four tests, all at toy size (ring degree 256, n = 7, f = 2); none is marked `#[ignore]`. The full
parameter set is run only by the binary `c1nm_measure`:

```sh
cd research/c1-nonce-matrix && sh scripts/measure_all.sh
```

That builds the binary with `--offline` and prints six runs to standard output, each after a line
`==== <name>`; the saved copies are `out/measure-*.out`. One run directly:

```sh
cargo run --manifest-path research/c1-nonce-matrix/Cargo.toml --release --bin c1nm_measure -- \
    --params r4096 --n 100 --f 33 --variant g5 --threads 4 --v2-prep
```

It prints, as `name = value` lines, the header and envelope bytes of a dealing, dealing and
checking times, the sizes of the syndrome share and of the release message, the times to certify,
derive, release and combine, the key norm and decryption noise, and whether d + 1 and d + 2
identities on the pool give s.

The scripts, run from the crate directory: `python3 -I scripts/params.py` (parameters and byte
counts, `out/params.out`), `python3 -I scripts/forks.py` (fork estimates, `out/forks.out`),
`sage -python scripts/sim_toy.py 200` (the toy simulator; needs SageMath; `out/sim_toy.out`).

There are no examples. No mutation list.
