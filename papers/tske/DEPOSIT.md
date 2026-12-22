# Deposit description

**Title.** Slot Keys That 2f Validators Cannot Read
**Subtitle.** Linear key generation for Module-LWE slot keys at Shamir degree 2f
**Author.** Ember Arlynx
**Series and version.** Dregg Winter Workshop, Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

We consider a BFT blockchain whose n = 3f+1 validators hold a threshold decryption key for each future outcome and release it once that outcome is decided. If keys are shared at Shamir degree f, any f+1 validators can decrypt undetectably. We present a lattice-based scheme with reconstruction threshold 2f+1, so that decrypting requires as many validators as deciding a block. Key generation has no dealer and is linear: every validator deals a short secret, and the Module-LWE secret key is a signed sum of the contributions. Because up to f contributions are adversarial, the signs are chosen after all contributions are committed, using a common random projection that lets every party test the norm of the signed sum. We prove a tail bound for this projection, with an arbitrary shift and explicit constants in the Euclidean norm, which keeps the key within the decryption noise budget of a 20-bit modulus for up to 2,016 validators; bounding each dealer separately supports 105. We machine-check in Isabelle/CryptHOL a reduction from the security of key generation composed with release after decision to Module-LWE and Hint-MLWE in the random-oracle model, against f adaptively corrupted validators, with erasures, and f further honest-but-curious ones.

## Keywords

distributed key generation; threshold decryption; Module-LWE; Hint-MLWE; high threshold; random projection; BFT consensus; adaptive corruption; Fujisaki-Okamoto transform; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (the release rule)
- Stock ML-KEM Keys Without a Dealer (key generation at degree f with the standard key distribution)
- Threshold Release Without a Ceremony (release with no shared key)

## Licence

The earlier preprint (v0.3.0, doi:10.5281/zenodo.25318967) prints no licence line, so the licence of the paper is to be
chosen at the deposit. The software in the archive is under the GNU General Public License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the source and the PDF
- `isabelle/`: the theories, the session file and the build record
- `code/`: the Rust crate with its tests, measurement outputs and mutation runner; the scripts for the parameters, for the constants of the lemma and for the tables of measurements, with their saved outputs; the lattice-estimator instances and results
- `reports/`: internal review reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- The title's 2f is f adaptive corruptions and f honest-but-curious validators fixed in advance, for release after the decision. With the per-round layer, which attaches the share to the precommit, the collusion threshold is f.
- The assumption is Hint-MLWE for binomial secrets with 512 hints, estimated at 128.8 Core-SVP bits when the matrix can be chosen; no estimate treats the projections as hints, and the known reduction to Module-LWE is for Gaussian secrets.
- The projection lemma is proved on paper, with two constants computed in double precision, and has had no reader outside the project.
- Synchrony is a secrecy assumption: a late private message is published on the board.
- Release at degree 2f needs all 2f + 1 honest validators when f are silent; corrupt dealers can cause up to f/2 batches to be abandoned.
- The machine-checked end-to-end statement has one honest dealer per slot, instances over GF(3329) only, and a classical random oracle; the binding of a dealer and the second iteration are argued on paper.
- Senders do not run FIPS 203; a ciphertext is 2,808 bytes. There are no wire decoders, no resharing and no stake weighting.
- Times are single runs on one core; the second iteration at n = 2000 has two runs that disagree (0.21 and 0.92 s).
- No external review has taken place.
