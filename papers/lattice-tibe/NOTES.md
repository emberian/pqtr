# Notes for "One Master Key for Every Future Block"

Working notes, not part of the paper. "Old draft" is `old/main-2026-12-22.tex`, the text of 22 December written before the echo, the dealing
proof with masked combinations and the pool assignment by the chain (17 pages). The paper is `main.tex` with
`appendix.tex`. Sources, in this repository: `docs/c1/v2/` (`theorem.md`, `docs/c1/v2/spec.md`, `params.md` section 7,
`small-dealing-proof.md`, `consistency-liveness.md`, and the two referee reports
`docs/c1/v2/REFEREE.md` and `docs/c1/v2/small-dealing-proof/REFEREE.md`),
`docs/reports/pqtr-c1-v2.md`, `crates/pqtr-c1`. In the workshop repository: the Isabelle session `C1_Release`
(`docs/papers/consensus-release/isabelle/c1/`, with `lattice/`) and the reports `report-isa-c1.md`,
`report-isa-c1-2.md`, `report-isa-c1-3.md` of the CryptHOL lane. Numbers: `docs/lattice-tibe-checks/` (see
section 4).

## 1. How each statement of the paper was checked

Read as statements in the theory files for this rewrite (not rebuilt):

| Paper | Theorem, file |
|---|---|
| Section 2, (M1), (M2), key relation, first block, decryption noise | `key_relation`, `first_block_recovered`, `two_releases_give_trapdoor`, `known_pool_gives_trapdoor`, `dec_noise` (`C1_Algebra`) |
| Result 1, machine-checked part; Appendix A.4 | `pool_view_from_aggregates`, `pool_view_depends_on_aggregates` (`C1_Shamir_Sim`); `masks_close`, `core_hyb4` and locale `c1_core` (`C1_Hybrid`); `wide_hyb4`, `g5_is_hint_game`, `hyb5` (`C1_Hint_Hop`); `hyb6` (`C1_Challenge_Hop`); `rounds_ntru`, `wide_hstar_ntru`, `g5_hstar_ntru` (`C1_NTRU_Hop`); `scheme_to_hyb6`, `scheme_to_hyb6_rlwe`, locale `c1_hint_hard` (`C1_Secrecy`); `guess_advantage` (`C1_Guess`); `preimage_target_from_hints` (`C1_Algebra`) |
| Result 2, Theorem A.5 | locales `consensus`, `c1_pool`, the event type and every theorem named in A.5 (`C1_Pool`); `c1_pool_tendermint`, `c1_pool_decide_oracle`, `c1_pool_profiles`, `release_reachable` (`C1_Instances`) |
| Result 4, Section 6, Appendix A.7 | `certified_is_honest`, `honest_is_certified`, `certificate_unique`, `off_polynomial_is_corrupt`, `inconsistent_shares_two_certificates`, `degree_2f_second_certificate`, `quorum_intersection_gen` (`C1_Quorum`); `decode_comb_exact`, `decode_comb_honest`, `decode_comb_complete` (`C1_Decoder`); `decode_comb_wrong_prob` (`C1_Decoder_Prob`) |
| Result 7 (ii), identities | `star_relation`, `two_openings_kernel` (`C1_Algebra`) |
| Section 6.1, "Committees above n = 2000"; limitation in Section 7; status table of Appendix A, cohort row | `rank_closed_cut_128bit_survivor`, `anonymous_sortition_128bit_survivor_bound`, `sparse_sum_exchangeable` (Lean 4, module `PanZk.Bushel.SparseDealing`, file `panzk/lean/PanZk/Bushel/SparseDealing.lean` of the workshop repository; statements read on 23 December, no `sorry` in the file). What is not mechanized (that the lowest-ranked seats are a uniform set independent of the final corrupt set) is as section 5.3 of `crates/pqtr-sparse/HANDOFF-SPARSE.md` states it |

Read in the documents for this rewrite: `theorem.md` in full (game, lemmas, bound, proof, order of key generation,
status table); `docs/c1/v2/spec.md` in full; `params.md` section 7; `docs/c1/v2/REFEREE.md` sections 0, 7 to 10; `small-dealing-proof.md`
sections 0, 2.4 to 2.7 and 10; `docs/c1/v2/small-dealing-proof/REFEREE.md` sections 0 to 2, 7 to 10; `consistency-liveness.md` sections 0,
1.4, 1.5, 1.7 and 2.4 to 2.10; the report, sections 0, 4 and 7 to 13; the crate's README; `params.rs` constants.

Taken from those documents and not re-derived: every lemma of `theorem.md` section 2 and the proofs of Theorems
R and K1; the estimate of 2^112 operations (the dealing-proof referee's, marked there as inferred); the 88 % of
trapdoor candidates within 1.24 sqrt(q); that degree 2048 gives less than 90 Core-SVP bits (`params.md` section
2; 88.5 and 81.5 in `ESTIMATES.md`). Proposition A.10 (affine) was re-derived line by line for this rewrite;
Proposition A.11 follows `theorem.md` section 8, which no referee read.

## 2. Where the old draft and a source disagree, or where the paper says something the old one did not

1. **The scheme described is the code as it now is**: public seeds in place of committed salts; the dealing proof
   with masked combinations; pools made by numbered sessions and assigned by the chain; the echo; three bounds in
   the validity check; the key recorded on chain. The old draft has two messages after the decision, one pool
   per height, and a per-validator release counter.
2. **The bound** is that of `theorem.md` section 3, not the old draft's: the factor Q_id multiplies only the
   challenge terms; one RLWE sample at width sigma_0; a consistency term and a decoder term in the setup error.
3. **Slack of the shortness proof**: 11.05 and 12.46 (the detection lemma), not 15.6 and 20.4 (Jeudy and Sanders,
   with a chi-square model). The reference to Jeudy and Sanders is gone with the lemma.
4. **Decryption failure** is a proved bound (2^-142.5, 2^-177.0), not a margin extrapolated from a measured
   variance. The measured margins of the old draft are not in the paper.
5. **Hardness figures**: the short-kernel-vector row is 298.3 / 276.2 at the code's bound (the old draft's 308.7 /
   287.0 was run one bit low), and the n = 2000 column is from estimator runs. The Core-SVP column is the lowest
   over the attacks (221.6 and 204.7 at n = 100, by the dual-hybrid attack), where the old draft printed the primal
   figures (222.8, 207.3) and gave the difference in a clause.
6. **Sizes and times** are of the scheme as built, measured for this rewrite (section 4). The posted key is
   48,643 bytes and its transaction 48,717; the old draft's 49,155 was an earlier format. Release now has three
   messages: 34,691 + 3,427 + 65,923 = 104,041 bytes with the 4-byte signer index of a signed message; the old
   draft's 34,687 and 65,911 were body plus signature.
7. **"All valid keys agree on accept or reject"** is stated as false for the earlier check and as what the three
   bounds and the recorded key give now. The explicit key of `consistency-liveness.md` Proposition K3 (b) was run
   on a degree-256 model, not on the Rust code; the paper says "constructs", not "we ran".
8. **Result 2 and the pool map.** `C1_Pool` has the pool of a height as an injective function. With assignment by
   the chain a height can have two pools. The paper says so under "does not cover" and in Appendix A.10.
9. **The symbol L** is the number of committed coordinates of a dealing (the documents write M, which the paper
   uses for the bound on c_0). The session round length is R_s in Appendix A.10 (R is the challenge matrix).
10. **The scheme has no name in the paper.** The documents and the theories call it C1.
11. **Names of the variants** (C1', C1'', C1-S, C1-R, construction S) are not used; Appendix B.6 describes them.

## 3. True, in the old draft, and not in the paper

Each is in the old draft at the place given.

- **Sizes and estimates of the variants** (old section 8, Table 5): the nonce-matrix variant's 50.5 MiB, 18.2 MiB,
  34.5 kB and 70.3 kB were measured with the earlier dealing proof and are not current; the silent-setup
  constructions' 6.1 kB, 350 kB and 420 kB are estimates of reference models. Appendix B.6 keeps what each variant
  buys and what broke; the figures are in `research/c1-nonce-matrix`, `research/tprf-ibe`, `research/silent-tibe`
  and `research/ef-beyond`.
- **The analogue of silent threshold signatures** and the three-way trade for silent setup (old section 8, last two
  paragraphs): constructions without proofs, one sentence in B.6.
- **The table against the companion routes** (old section 9, Table 6): the companion papers' byte counts are
  theirs to state and have changed since; B.7 keeps the argument.
- **"What would change the picture"** (old section 11): "smaller proofs" is now the scheme. The estimates for
  fewer dealings, a smaller ring and a trapdoor-independent sampler had no script; B.6 names the three ideas.
- **The drand documentation's statement** that no quantum-resistant replacement is known; Herold's post carries
  the motivation.
- **The earlier syndrome-on-the-vote design** and its three faults (old section 3), and the replay of the
  first-t-values attack on the public key (old 2.2): histories of earlier versions that are not one of the three
  rules.
- **Measured worst-case noise margins**, the flat-vector dealer at 5.25 times the honest norm, the NTRU basis
  generated at degree 4096 with Gram-Schmidt norm 1.196 sqrt(q).
- **Carriage on vote extensions** (old 2.4): with the echo the pipelined carriage has a third standalone message
  and was not analysed with a second pool.
- **References not carried over**: Jeudy and Sanders; Hwang et al.; Genise et al.; Zhu and Tessaro; Hall-Andersen
  et al.; Garg et al. on silent threshold encryption and signatures; mmCipher; Praxis; Boneh, Chen and Datta;
  Colin de Verdiere et al.; the drand and CometBFT documentation.

## 4. Numbers

Every number of the paper is printed by `docs/lattice-tibe-checks/numbers.py` (output
`docs/lattice-tibe-checks/numbers.out`), which reads
the constants of `crates/pqtr-c1/src/params.rs` and the saved measurements beside it, or is in one of the saved
outputs named there: `bench-n100.out` (one run of `c1v2_bench` at n = 100 on a shared machine), `prof-pool.out`
(the profiler of `crates/pqtr-bench` on reserved cores), `docs/c1/v2/small-dealing-proof/bounds.out` (sizes by formula at n = 2000 and
with the earlier proof), `docs/c1/v2/scripts/bound_terms.out` (Table 3), `detection.out` (slack), `out/decfail.txt`
(decryption failure), the estimator runs (the `.jsonl` files that `OUTLINE-NOTES.md` lists; Table 6 gives the
lowest estimate over the attacks, which in the Core-SVP model is the dual-hybrid one for the two RLWE rows).

Committees above n = 2000. The 470.5 MiB per seat is the paper's own figure (the cost table of Section 6.1, exact
formula). The cohort is the first table of section 5.4 of `crates/pqtr-sparse/HANDOFF-SPARSE.md`, printed by
`crates/pqtr-sparse/examples/sparse_bench.rs` from `cohort_params` (`crates/pqtr-sparse/src/sortition.rs`): floor
81, cap 674 and 390.1 expected at n = 100,000; floor 78, cap 598 and 357.9 expected at n = 2000; 2,888.5 expected
at n = 100,000 when tickets may not reach the validators before the vote (`cohort_params_censored_leader`). The
voting rule is `RankedCut` and `TicketView` of the same file. The crate's pool (`crates/pqtr-sparse/src/pool.rs`)
is a Module-LWE signing pool; the paper says that no pool of this paper is dealt by a cohort. What the crate
assumes (the ticket shuffle, delivery that hides the dealer, dissemination of tickets) is `crates/pqtr-sparse/README.md`,
"Assumed or modelled", and section 5.5 of the handoff.

## 5. Sentences that depend on work in flight

- "The pool of a height is an injective function of the height" (Result 2, A.10): true of `C1_Pool` as committed;
  it changes if the theory is restated for assignment by the chain.
- "109 single-line mutations": the list at the crate's current commit.
- The tests of the assignment rules "run seven validators at ring degree 256".
- The cohort sizes are those the benchmark of `crates/pqtr-sparse` printed from the working tree of 23 December;
  it saves no output file. To be run again at the commit archived.

## 6. References

Checked for this paper against a local copy (first two pages: every title word and every author's surname): the
21 entries with an ePrint number, in the ePrint mirror. Opened in the paper library: Buchman, Kwon and Milosevic;
Albrecht, Player and Scott; the Anthropic manuscript; the CIRG statement (its sentence on 2^1000 operations);
Herold's post (its sentence on threshold IBE), in the workshop repository. Quoted figures checked at the source:
16.02 MB for three parties in Garg et al. (ePrint 2026/1300). No local copy, taken from the companion paper's
bibliography: Basin, Lochbihler and Sefidgar (CryptHOL); Shamir; FIPS 204. Entries are cited as ePrints; venues
are not given. `refs.bib` keeps the entries that only the old draft cites.
