# Deposit description

**Title.** Threshold Release Without a Ceremony
**Subtitle.** Committed ML-KEM key schedules, and their secrecy when corruption follows the ciphertext
**Author.** Ember Arlynx
**Series and version.** Dregg Winter Workshop, Preprint v0.1.0, December 2026
**Type.** Preprint, with a companion archive

## Abstract

Threshold encryption to a committee normally begins with a distributed key generation that fixes the committee and its access structure. We study a construction with no joint setup. Each member independently derives one ML-KEM-768 key pair per named future event from a 32-byte master secret and publishes a Merkle commitment to these keys. A sender chooses a monotone formula of threshold gates over members and events, secret-shares a message key along it, and encapsulates one share to each selected key. To release an event's key, a member publishes a 64-byte seed, publicly verifiable against the commitment. We prove in Isabelle/CryptHOL that all decryptors of a ciphertext, even a maliciously formed one, obtain the same result, and that the scheme is confidential in the random-oracle model under the IND-CPA security of the KEM, also under adaptive corruption after publication of one challenge ciphertext, for a policy fixed before key generation or chosen from a fixed family. With one key per reserved ticket, transactions that a block omits stay confidential. As an encrypted mempool for Ethereum, the scheme meets every requirement stated by Herold except bandwidth: a ciphertext grows by 1,120 bytes per committee member. The mempool flow has no security proof.

## Keywords

threshold encryption; silent setup; ML-KEM; share-and-encrypt; selective opening; adaptive corruption; forward secrecy; puncturable key derivation; encrypted mempool; pending transaction privacy; Isabelle/HOL; CryptHOL; machine-checked proof

## Companion papers cited

- When May a Validator Release Its Share? (the release rule)
- Stock ML-KEM Keys Without a Dealer (one shared ML-KEM key per event)
- One Master Key for Every Future Block (a lattice threshold identity-based scheme; cited for its ciphertext size)
- Shuffling Shamir Shares with Public Matchings (cited for a robust mint)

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

- A ciphertext grows by 1,120 bytes per committee member; the bandwidth requirement of the mempool proposal is met only with private key delivery, about which nothing is proved.
- The secrecy proofs are in the classical random-oracle model and for an abstract KEM, not linked to a formalization of ML-KEM.
- Under corruption after the ciphertext, the machine-checked statements are for a policy fixed before the keys or chosen from a fixed family; for several ciphertexts they allow corruption only after the last one. The bound for any policy chosen after the keys is argued, not proved.
- That a verified release yields the committed key or is evidence against its member is argued in the text; the machine-checked result is the converse (an honest member cannot be framed).
- The random-oracle technique that makes the encrypted shares non-committing is cited through works that state the implication to receiver selective opening, not at its original source.
- Every claim about events that did not occur is about members that erased; erasure is tested for freed memory only.
- Senders need the keys, and who serves them is open. A commitment supplied by an untrusted party proves nothing about who controls it.
- Summed release, release to a recipient, pads and private delivery need IND-CCA security; pads and private delivery have no statement.
- No countermeasure against two blocks in one slot has a proof; the prototype has no fork choice, and private delivery was not run on a network.
- The projection of 0.60 MB per slot needs a protocol in which every member votes in every slot; for Ethereum as specified the figure is 0.81 MB.
- Times are from one run on one machine. Those of the library were taken on an isolated core held at 4.0 GHz; those of the mempool prototype have no record of the machine's state.
- No external review has taken place.
