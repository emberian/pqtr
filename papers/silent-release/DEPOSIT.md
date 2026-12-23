# Deposit description

**Title.** Threshold Release Without a Ceremony
**Subtitle.** Committed ML-KEM key schedules, and their secrecy when corruption follows the ciphertext
**Author.** Ember Arlynx
**Series and version.** Draft: Release 1 (v0.1.0), 23 December 2026
**Type.** Preprint, with a companion archive

## Abstract

Threshold encryption to a committee normally begins with an interactive distributed key generation that fixes the committee and its access structure. We study threshold release with no joint setup. Each member independently derives ML-KEM-768 key pairs for future events from a 32-byte master secret and publishes one 56-byte Merkle commitment; a sender shares a message key along any monotone threshold formula over members and events, and each member releases an event by publishing a verifiable 64-byte seed and puncturing its tree. We prove in Isabelle/CryptHOL that all decryptors obtain the same result even on malicious ciphertexts, and establish selective-opening confidentiality under adaptive corruption after a challenge ciphertext (for a fixed policy or policy family), extending the bound on paper to the quantum random-oracle model via adaptive reprogramming and semi-classical one-way-to-hiding directly to K-PKE IND-CPA. With per-ticket keys, omitted transactions remain confidential. Applied to Ethereum's encrypted-mempool architecture, Reed-Solomon code-indexed schedules close same-slot proposer twin-block equivocation under unmodified FIPS 203 ML-KEM and collision resistance. Because interactive possession-voted private delivery forces t + f <= t_h <= n - f and thus caps option-free thresholds at t <= n - 2f, we pair committed schedules with a compact common-matrix Module-LWE tier (Construction S) reaching full t = 2f+1 with zero time-locks and zero stake: at n = 128 its ciphertexts are 2.61 kB for a static release schedule and 3.54 kB under adaptive corruption after the ciphertext in the random-oracle model, with >= 119-bit one-release sibling security. A spoiled slot is settled by one prepaid keyset or, for large committees, by a succinct re-encryption proof (532-589 kB against an 877 kB keyset at n = 2,048); the range tests, challenge-agreement bound and adaptive hybrid step of Construction S are machine-checked in Lean 4.

## Keywords

threshold encryption; silent setup; ML-KEM; Module-LWE; share-and-encrypt; selective opening; adaptive corruption; reconciliation; forward secrecy; puncturable key derivation; encrypted mempool; pending transaction privacy; interleaved Reed-Solomon proof; Isabelle/HOL; CryptHOL; Lean 4; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (doi:10.5281/zenodo.25568603; the release rule)
- Stock ML-KEM Keys Without a Dealer (doi:10.5281/zenodo.25568610; one shared ML-KEM key per event)
- One Master Key for Every Future Block (doi:10.5281/zenodo.25568614; a lattice threshold identity-based scheme; cited for its ciphertext size)
- Shuffling Shamir Shares with Public Matchings (doi:10.5281/zenodo.25568669; cited for a robust mint)

## Licence

Text: Creative Commons Attribution 4.0 International. The software in the archive is under the GNU General Public
License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the source and the PDF
- `isabelle/`: the theories, the session file and the build record
- `code/`: the Rust library and the mempool prototype with their tests, mutation runners and measurement programs; the Construction S prototype (`research/srpw`), with the 10-byte adaptive wrap (`src/adaptive.rs`), the succinct proof for voided tickets (`src/succinct.rs`) and its soundness report; the scripts for the arithmetic in the text; saved outputs beside each program
- `evidence/panzk/lean/PanZk/Bushel/`: the Lean 4 modules `ConstructionS.lean` and `SuccinctOpening.lean` with the theorems of Result 7 (no `sorry`; they are part of a larger Lean project and are archived as source, without its build)
- `reports/`: the reports and audits that the paper draws on
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- In stock ML-KEM schedules (Construction A), public ciphertexts grow by 1,120 bytes per committee member; possession-voted private delivery reduces public ciphertexts to 4.3 kB at n = 128 at the cost of capping option-free thresholds at t <= n - 2f, while Construction S reaches 2.61 kB (ramp) and 3.54 kB (adaptive-ROM) at t = 2f+1 under Module-LWE with hints rather than FIPS 203 ML-KEM.
- The Isabelle/CryptHOL proofs (`Consensus_Release_A`) are in the classical random-oracle model for an abstract KEM; the QROM reduction to K-PKE IND-CPA, the Reed-Solomon `CodeIndex` twin-block reduction (resting on the argued per-(key, position) policy bound), the t <= n - 2f possession-voting bound, and Construction S's Ligero registration soundness are proved on paper. The Lean 4 theorems for Construction S (`PanZk.Bushel.ConstructionS`, `PanZk.Bushel.SuccinctOpening`) are algebraic lemmas about definitions written in Lean: they are not a security proof and are not linked to the Rust code (for the 10-byte wrap, that a valid ciphertext is never voided is proved from the reconciliation noise bound alone); Lemma CSR, the spectral bound behind the 10-byte wrap and the soundness of the succinct proof are proved on paper.
- In Construction S, 4-byte ramp wraps reduce to Module-LWE via `Lemma CSR` under a static release schedule; adaptive post-ciphertext openings without binomial guessing loss use the 10-byte ROM wrap mode (random-oracle model, additive n * q_H * 2^-128), which hides the key from t - 8 shares rather than t - 1; adaptive selective opening for 4-byte ramp wraps without that loss remains open, and Construction S has no bound against quantum random-oracle queries.
- The succinct proof for voided tickets is not zero-knowledge and is shorter than the keyset it replaces only for large committees and few voided tickets (532-589 kB against 877 kB at n = 2,048 for one ticket; 184-191 kB against 55.2 kB at n = 128). It serves validators that hold the pair directory: one without it needs all n Merkle-opened columns to check the proof and saves nothing. Its sizes and times are of single runs with a multi-threaded prover on a laptop with other work running; a size varies by about 1% with the transcript.
- Under corruption after the ciphertext in Isabelle, the mechanized statements fix the policy or a one-shape family before key generation, and for several ciphertexts allow corruption only after the last one.
- That a verified release yields the committed key or is evidence against its member is argued in the text; the machine-checked result is the converse (an honest member cannot be framed).
- Every claim about events that did not occur is about members that erased; erasure is tested for freed memory only.
- Senders need the keys (or Construction S column pairs), and who serves them is open; validators in Construction S can verify openings in 348.0 kB per active slot at n = 128 (0 B on empty slots) without holding the 1.02 MB directory.
- Summed release, recipient mode, pads and private delivery need IND-CCA security (whose QROM bound carries an explicit K-PKE injectivity hypothesis); pads and private delivery have no security theorem.
- Times are from one machine: isolated Zen 5 core at 4.0 GHz for the schedule library, and single-thread runs for the mempool and `srpw` prototypes, except the succinct proof (above).
- No external review has taken place.
