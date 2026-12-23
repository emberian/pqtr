# Deposit description

**Title.** Stock ML-KEM Keys Without a Dealer
**Subtitle.** Exact Shamir-shared FIPS 203 key generation, anchored release, and linear 2f-private Module-LWE fast paths
**Author.** Ember Arlynx
**Series and version.** Draft: Release 1 (v0.1.0), 23 December 2026
**Type.** Preprint, with a companion archive

## Abstract

A BFT committee of n = 3f+1 validators can generate post-quantum threshold decryption keys for future outcomes with constant-size ciphertexts and release a key once consensus decides its outcome. We derive the two protocols that sit on opposite sides of Shamir's multiplication barrier. At Shamir degree f, validators sample shared quadratic-residue bits to generate exact FIPS 203 ML-KEM-768 key pairs (1,088 B ciphertexts) with an algebraic implicit-rejection secret within 2^-148 of uniform, identifiable abort via sealed on-chain ML-KEM-768 relays, an assembled degree-f square-check blind defeating post-coin corruption, interleaved Reed-Solomon pre-coin check binding across packed degrees (554-612 B/key at n=100), and pre-coin salted anchor fingerprints releasing keys in 11.9 ms at n=2,000. Raising collusion resistance to 2f forbids multiplication at n = 3f+1 and forces linear dealing of Module-LWE contributions whose post-commitment signs pass a common random projection test; a proved shifted Euclidean lower-tail lemma carries up to n = 2,016 validators at rank 4 (2,808 B ciphertexts) and n = 2,457 at rank 5 (>= 152.1 quantum Core-SVP bits, 3,448 B ciphertexts), while a per-round hash layer attaches shares directly to Tendermint precommits at zero extra rounds. Adaptive simulations, active late-corruption bounds, and consensus compositions for both regimes are machine-checked in Isabelle/CryptHOL, and we prove quantum random-oracle reductions on paper.

## Keywords

ML-KEM; FIPS 203; Module-LWE; Hint-MLWE; distributed key generation; threshold cryptography; secret sharing; packed secret sharing; identifiable abort; adaptive corruption; quantum random-oracle model; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (doi:10.5281/zenodo.25568603; when a validator may publish its share; the Tendermint release game)
- Threshold Release Without a Ceremony (doi:10.5281/zenodo.25568605; committed ML-KEM key schedules without joint key generation)

## Licence

The earlier preprint (v0.3.0, doi:10.5281/zenodo.25318967) prints no licence line, so the licence of the paper is to be chosen at the deposit. The software in the archive is under the GNU General Public License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the LaTeX source and the compiled PDF
- `isabelle/`: the Isabelle2026/CryptHOL theories (including `Assembled_Blind.thy` in `MPC_Active` and the `TSKE_*` sessions), the session `ROOT` file, and the build record
- `code/`: `crates/pqtr-mpc`, `crates/pqtr-tske`, and `crates/pqtr-conformance`, with unit, fuzz, mutation, and SML conformance tests, parameter and projection-lemma scripts, lattice-estimator specifications, and saved measurement outputs
- `code/crates/pqtr-sparse`: sparse dealing for committees above n = 2,000 (sortition dealer cohorts with anonymous one-time tickets, Bluestein multipoint evaluation over GF(3329^2), an executable dealing session with pre-coin binding, a low-degree test and Vandermonde extraction, and the cost model of Appendix B.2); `code/docs/threshold-mlkem-checks/sparse_kem.py` and `sparse_kem.out`: the cohort sizes and modelled bytes of Table 11; `evidence/panzk/lean/PanZk/Bushel/SparseDealing.lean`: the Lean 4 module with `anonymous_sortition_128bit_survivor_bound` and `rank_closed_cut_128bit_survivor`
- `evidence/`: the technical re-evaluation notes and internal audit reports
- `reports/`: internal review reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- Packed ML-KEM active security is machine-checked component by component (including `precoin_bound_check_late_sound_3329` and `ligero_honest_committer_subset_sound` in `Assembled_Blind.thy`), not yet assembled into one single 34-round CryptHOL game.
- In unpacked ML-KEM, `assembled_blind_late_sound_3329` and `asm_blind_freedom_uniform` are machine-checked in `Assembled_Blind.thy`, while the composed active game still fixes its deviating set before each attempt and `AnchorEntry::admits` and `SealedRelay` are proved on paper.
- Both Rust crates execute all validators in one process without network sockets or constant-time side-channel review beyond field arithmetic; compiler stack copies outside explicit `zeroize` calls are not tracked.
- Synchrony, round finality, and the erasure wait `Delta` are assumptions; in `pqtr-tske`, late private deals answered on the public board become visible, making timely private delivery a secrecy assumption against 2f coalitions.
- `pqtr-tske` collusion security rests on Hint-MLWE for centered-binomial secrets with 512 projection hints (128.8 classical / 116.9 quantum Core-SVP bits at rank 4; 167.7 classical / 152.1 quantum Core-SVP bits at rank 5) and an unpredictable Phase-4 beacon `b_2` against QROM matrix grinding; enabling `RoundBook::layer` precommit release lowers collusion resistance from 2f to f.
- Generated ML-KEM-768 keys have the exact FIPS 203 distribution of `s` and `e` and valid implicit-rejection randomness `z`, but are not produced by a single module's NIST-approved seed DRBG.
- Base packed key-generation traffic at n = 2,000 (943 B/key) was measured before the 34 `r`-rows and leaf salts were added; Ligero pre-coin binding overhead (56.7 B/key at 1,536 keys) and anchored release latency (11.9 ms with 666 wrong votes) are measured on the current code.
- Sparse dealing above n = 2,000 (`crates/pqtr-sparse`) is outside the Isabelle sessions and is not composed with the 34-round packed session. The crate runs the dealing step only (sortition, dealing, pre-coin binding, low-degree test, extraction), in one process and at n <= 256; the later rounds of key generation are not carried to the extension field, and a rejected session does not identify who caused it. Its bytes per key at larger n (1,425 B per validator at n = 100,000 against 51.6 kB for all-validator dealing over the same field) are a cost model, not a run. Secrecy against adaptive corruption assumes a ticket shuffle whose order no party knows and delivery of dealings that hides the dealer; both are interfaces of the crate. The bound on corrupt sortition winners is a binomial tail computed in floating point. The Lean 4 module `PanZk.Bushel.SparseDealing` checks a weaker counting fact (of all sets of 81 seats, at most a 2^-128 fraction lie inside f corrupt ones) and nothing about the extraction or the extension-field evaluator. Below n of about 2,000 sparse dealing does not pay (factor 2.0 at n = 2,000, 1.0 at n = 100).
- No external peer review or production security audit has taken place.
