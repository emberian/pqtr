# Deposit description

**Title.** Stock ML-KEM Keys Without a Dealer
**Subtitle.** Honest-majority generation of Shamir-shared FIPS 203 key pairs: exact key distribution, blame by replay, and packing across keys
**Author.** Ember Arlynx
**Series and version.** Dregg Winter Workshop, Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

A committee of n = 3f+1 validators can hold ML-KEM-768 decapsulation keys in secret-shared form, so that senders use the encapsulation of FIPS 203 unchanged and the committee releases a key by publishing shares. We present a dealer-free protocol that generates such key pairs. The secret and error vectors are computed from shared random bits and distributed exactly as in the standard, and the implicit-rejection value is derived from shared randomness without a hash function, within statistical distance 2^-148 of uniform. Every check precedes the opening of the public key. An aborted session is replayed publicly, which excludes a validator that is corrupt or late and penalizes no honest validator. We prove security with identifiable abort against an adversary that adaptively corrupts up to f validators, assuming erasures: for M keys and κ aborts per key its advantage is at most M times the IND-CCA advantage against the KEM plus 2M(κ+1)/3329^13. The proof is machine-checked in Isabelle/CryptHOL for a model of the protocol in which the deviating validators are fixed before each attempt. At n = 100 a validator sends 27.5 kB per key, and 4.6 kB in a variant that packs sharings across keys, for which only partial results are machine-checked.

## Keywords

ML-KEM; FIPS 203; distributed key generation; threshold cryptography; secret sharing; identifiable abort; adaptive corruption; packed secret sharing; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (when a validator may publish its share; the release game)

## Licence

The earlier preprint (v0.3.0, doi:10.5281/zenodo.25318967) prints no licence line, so the licence of the paper is to be
chosen at the deposit. The software in the archive is under the GNU General Public License, version 3 (`LICENSE`).

## Contents of the archive

- `paper/`: the source and the PDF
- `isabelle/`: the theories, the session file and the build record
- `code/`: the key-generation and release implementation with its tests and its measurement program, the conformance tests, the saved measurements, the script for the numbers in the text with its saved output
- `evidence/`: the reports that the notes cite
- `reports/`: internal review reports
- `reproduce.sh`: every rerun by name; `SHA256SUMS`

## Known limitations of this draft

- The figures for the packed protocol (4.6 kB per key, release shares of 195 bytes) are for a protocol whose security is not stated by one theorem; its machine-checked results are separate statements.
- The active-security bound is machine-checked for a deviating set fixed before each attempt. For a validator corrupted between the coin and the check posts the bound is larger and is proved on paper only.
- The theorems are about models written from the implementation. Conformance tests bind the field arithmetic, the key bits, the value z and the release function with one key per sharing; nothing binds the session models, the blame rules or the packed protocol.
- The KEM in the bounds is abstract and is not linked to FIPS 203 or to its mechanized security proof.
- The pairwise masks and the dealing from seeds rest on a pseudorandomness assumption that is argued and not in the models.
- The implementation runs all validators in one process; the wait before the opening, the finality of rounds and synchrony are assumptions.
- The keys are private against f validators only; a mode with privacy 2f is a plan.
- The keys are valid ML-KEM-768 keys but not the output of an approved key-generation procedure.
- Key generation at n = 2000 was measured once, before part of the protocol was added; times are single runs on a loaded machine.
- Two of the cited theories are not yet in the committed proof tree or in an archived build record (`OUTLINE-NOTES.md`, pending item 1).
- No external review has taken place.
