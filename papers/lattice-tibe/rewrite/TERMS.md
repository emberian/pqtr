# Terms of "One Master Key for Every Future Block"

A working note beside the paper, not part of it. It lists the coined or idiosyncratic terms of the old draft and of
the project's documents, with what the paper uses. Theory names and code identifiers in typewriter keep their
spelling (`unique_w`, `two_releases_unreachable`, `C1_Pool`).

Sources for usage: Bendlin, Krehbiel, Peikert (ePrint 2013/419): perturbation, offline and online phase, syndrome.
Espitau, Niot, Prest (ePrint 2024/959): dealer, complaint, qualified, verifiable short secret sharing. Boudgoust
et al. (ePrint 2026/021): identity, key extraction, mask. Buchman, Kwon, Milosevic (arXiv 1807.04938): decide,
round, validator. Bracha's reliable broadcast: echo.

## Headings

| Old draft | Paper |
|---|---|
| The scheme (2) | 2 Key extraction with a shared trapdoor; 3 The scheme |
| When a validator may release (3) | part of Section 3 ("Extraction") |
| The committee-size finding (5) | 4 Three design rules under an adversarial schedule; 4.1 An honest dealer in every pool |
| Why the cost is structural (7) | 8 Limits of exact linear release |
| Against the routes that are not identity-based (9) | B.7 Comparison with keys per outcome |
| What would change the picture (11) | none; three ideas named in B.6 |
| What is not established (12) | 11 Limitations |
| What the theorems do not cover (4.5) | the "does not cover" part of each result |

## Terms

| Documents, old draft | Paper | Usage |
|---|---|---|
| C1, C1 v2, Profile R | "the scheme" | no name is needed |
| release (of a key), Rel, RelMsg, zeta | key extraction, key share | IBE: key extraction; "release" stays in the title and for the property |
| Pre, PreMsg, omega | syndrome share | syndrome: Bendlin et al. |
| W-certificate | certificate (of w) | |
| Prep, Prep session | dealing session of a pool | |
| DKG | key generation; "distributed key generation" at first use | |
| V3S, proof of shortness | "the proof" of a dealing, "dealing proof"; "proof of shortness" for the cited one | Espitau et al. |
| envelope | ciphertext (from a dealer to a validator) | |
| Missing and Open complaints | a complaint about a missing ciphertext; a complaint that opens a ciphertext | |
| KeyValid | "valid" key, validity check | |
| Done, posted key | the key recorded on chain | |
| chain rules, Rules 1 to 8 | pool assignment by the chain | |
| A7, A8, LV | the two schedules of Section 6, described | |
| State D, State E | not used: the paper describes the scheme as built | |
| release-set oblivious | "does not depend on which other validators answer" | Bendlin et al.: noninteractive |
| slot-bound mode | "an identity that is a function of the height alone" | |
| the adversary "steers" c_0 | "chooses", "selects" | |
| seal, open (a ciphertext) | encrypt, decrypt | |
| blame, attribution | evidence against a signer; accountability | |
| hint budget, release counter | release budget | defined in Section 2 |

## Coined terms that stay, each defined at first use

- **pool**: the degree-f sharing of the mask of one key, dealt before the identity is known. Bendlin et al. call
  the corresponding object a perturbation; a pool also has the identity block and comes with proofs.
- **mask**, **syndrome**, **challenge**, **response**: the three steps of the key equation, in the vocabulary of
  identification schemes and of Bendlin et al.
- **echo**: a signed digest of the certified value; the word of reliable broadcast.
- **release budget**: the number of keys that may be extracted under one master key.
- **masked combinations**, **norm vector**, **projected combinations**: the three parts of the dealing proof.
- **qualified dealer**: standard in distributed key generation.

## Not changed

The title and the subtitle.
