# Deposit description

**Title.** Threshold Release Without a Ceremony
**Subtitle.** Committed ML-KEM key schedules, and their secrecy when corruption follows the ciphertext
**Author.** Ember Arlynx
**Series and version.** Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

Threshold encryption to a committee normally begins with an interactive distributed key generation that fixes the committee and its access structure. We study threshold release with no joint setup. Each member independently derives ML-KEM-768 key pairs for future events from a 32-byte master secret and publishes one 56-byte Merkle commitment; a sender shares a message key along any monotone threshold formula over members and events, and each member releases an event by publishing a verifiable 64-byte seed and puncturing its tree. We prove in Isabelle/CryptHOL that all decryptors obtain the same result even on malicious ciphertexts, and establish selective-opening confidentiality under adaptive corruption after a challenge ciphertext (for a fixed policy or policy family), extending the bound on paper to the quantum random-oracle model via adaptive reprogramming and semi-classical one-way-to-hiding directly to K-PKE IND-CPA. With per-ticket keys, omitted transactions remain confidential. Applied to Ethereum's encrypted-mempool architecture, Reed-Solomon code-indexed schedules close same-slot proposer twin-block equivocation under unmodified FIPS 203 ML-KEM and collision resistance. Because interactive possession-voted private delivery forces t + f <= t_h <= n - f and thus caps option-free thresholds at t <= n - 2f, we pair committed schedules with a compact common-matrix Module-LWE tier (Construction S: 2.61 kB ramp and 8.24 kB adaptive-ROM ciphertexts at n = 128, >= 119-bit one-release sibling security) reaching full t = 2f+1 with zero time-locks, zero stake, and a prepaid one-keyset-per-slot dispute bound.

## Keywords

threshold encryption; silent setup; ML-KEM; share-and-encrypt; selective opening; adaptive corruption; forward secrecy; puncturable key derivation; encrypted mempool; pending transaction privacy; Isabelle/HOL; CryptHOL; machine-checked proof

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
- `code/`: the Rust library and the mempool prototype with their tests, mutation runners and measurement programs; the scripts for the arithmetic in the text; saved outputs beside each program
- `reports/`: the reports and audits that the paper draws on
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- In stock ML-KEM schedules (Construction A), public ciphertexts grow by 1,120 bytes per committee member; possession-voted private delivery reduces public ciphertexts to 4.3 kB at n = 128 at the cost of capping option-free thresholds at t <= n - 2f, while Construction S reaches 2.61 kB (ramp) and 8.24 kB (adaptive-ROM) at t = 2f+1 under Module-LWE with hints rather than FIPS 203 ML-KEM.
- The Isabelle/CryptHOL proofs (`Consensus_Release_A`) are in the classical random-oracle model for an abstract KEM; the QROM reduction to K-PKE IND-CPA, the Reed-Solomon `CodeIndex` twin-block reduction (resting on the argued per-(key, position) policy bound), the t <= n - 2f possession-voting bound, and Construction S's Ligero registration soundness are proved on paper.
- In Construction S, 4-byte ramp wraps reduce to Module-LWE via `Lemma CSR` under a static release schedule; adaptive post-ciphertext openings without binomial guessing loss use the 48-byte ROM wrap mode (loss n * q_H), while loss-free adaptive selective opening for 4-byte ramp wraps remains open.
- Under corruption after the ciphertext in Isabelle, the mechanized statements fix the policy or a one-shape family before key generation, and for several ciphertexts allow corruption only after the last one.
- That a verified release yields the committed key or is evidence against its member is argued in the text; the machine-checked result is the converse (an honest member cannot be framed).
- Every claim about events that did not occur is about members that erased; erasure is tested for freed memory only.
- Senders need the keys (or Construction S column pairs), and who serves them is open; validators in Construction S can verify openings in 348.0 kB per active slot at n = 128 (0 B on empty slots) without holding the 1.02 MB directory.
- Summed release, recipient mode, pads and private delivery need IND-CCA security (whose QROM bound carries an explicit K-PKE injectivity hypothesis); pads and private delivery have no security theorem.
- Times are from one machine: isolated Zen 5 core at 4.0 GHz for the schedule library, and single-thread runs for the mempool and `srpw` prototypes.
- No external review has taken place.
