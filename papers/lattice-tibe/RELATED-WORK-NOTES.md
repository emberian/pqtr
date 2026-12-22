# Related work and novelty notes: "One Master Key for Every Future Block" (C1)

Literature lane, 22 December 2026. A working note, not part of the paper. Nothing in `main.tex` was changed.

Tags. **[READ §]** I opened the source for this note and read the named part. **[READ-L1]**, **[READ-L22]** the
workshop lanes `lanes/L1-trapdoor-ibe/report.md` and `lanes/L22-beyond-c1/report.md` read it, with the sections they
name; I did not reread. Sources are the local ePrint mirror and `~/paperbin`. Search coverage: the mirror's title
index through ePrint 2026/3410 for threshold with lattice, LWE, GPV, Falcon, Raccoon, ML-DSA, NTRU, Gaussian or
trapdoor; threshold or distributed with IBE, identity-based, preimage or trapdoor; batched IBE; silent and
registered encryption; lattice DKG. The draft's own notes say "related work is thin" and that L16 was not read;
L1 is the lane that did the survey, and three of the works it read are absent from the draft.

## 1. Closest works

1. **Albrecht, Lai, Lapiha, Woo, "Partial Lattice Trapdoors: How to Split Lattice Trapdoors, Literally",
   ePrint 2025/367 (paperbin).** [READ abstract, §1 first page; READ-L1 §2.6, §2.7, §6.1, §6.4, Fig. 8.] "Can we
   distribute lattice trapdoor algorithms non-interactively?" Each party holds a partial trapdoor for a lower-rank
   sublattice and locally samples a short sublattice vector; enough of them combine to a short preimage; "this
   process can be repeated an unbounded polynomial number of times"; "a wide range of lattice-trapdoor-based
   primitives can be thresholdised non-interactively", with a GPV-style threshold IBE as the worked example.
   From L1: one message per releaser, no dealt per-identity randomness, but key generation takes the set of
   co-releasers as input, two sets for one identity are outside the security experiment, security is
   "highly-selective", indistinguishability needs a superpolynomial modulus, setup is trusted, the ciphertext is
   linear and the public key quadratic in the threshold, and there are no concrete parameters.
   **The draft does not cite it. It is the published scheme in which a committee produces a randomized short
   preimage with no shared randomness per identity, so it bears directly on the abstract's structural sentence.**
2. **Cheng, Datta, "Adaptively Secure Batched IBE from LWE", ePrint 2026/2919 (16 Nov 2026).** [READ abstract,
   §1 through "Our Results"; READ-L1 intro.] Besides the batched IBE: "a generic transformation from any adaptively
   secure BIBE scheme to a threshold one using threshold fully homomorphic encryption [BGG+18]. Batch-key generation
   takes, for the first time in lattice-based constructions, one round after a trusted setup", stated as the answer
   to their Open Problem 2 ("one-round threshold key generation after setup ... without increasing ciphertext size
   or requiring offline preprocessing"). Asymptotic; LWE with superpolynomial modulus-to-noise ratio in the plain
   model; static corruptions; trusted setup. **A one-message lattice threshold IBE key generation without offline
   preprocessing exists in the literature; the draft does not cite it.** The underlying route is
   **Boneh et al., "Threshold Cryptosystems From Threshold Fully Homomorphic Encryption", ePrint 2017/956**
   [READ abstract, §1 first page], which lists "threshold (H)IBE key generation" among the tasks of a universal
   thresholdizer. The draft already cites this paper (`boneh2017threshold`), only for large-modulus smudging in
   §7.2 and not as a threshold IBE.
3. **Bendlin, Krehbiel, Peikert, "How to Share a Lattice Trapdoor", ePrint 2013/419.** [READ abstract, §1 overview,
   §3 offline phase by search; READ-L1 §1, §3.] Threshold trapdoor generation and Gaussian sampling, "exactly ...
   the public parameter generation and private key extraction operations ... for the GPV IBE", statistically UC
   secure against adaptive corruptions with optimal thresholds. Sampling is "noninteractive ..., assuming either a
   trusted setup phase ... or a sufficient amount of interactive but offline precomputation": the offline phase
   "chooses one or more Gaussian perturbation vectors p (one for each future call to the online step)" and each
   online call consumes "a fresh perturbation". They call sampling without trusted setup and with cheaper offline
   work "an interesting open problem". **This is the draft's architecture (a pool of shared Gaussian masks dealt
   before the identity, one per key) and its cost statement, in 2013.** The draft gives it one clause. From L1:
   storage of n·q·B shares for B samples with q = poly(n), because there is one precomputed sample per coset value.
4. **Boudgoust, del Pino, Lapiha, Prest, ePrint 2026/021; Lapiha, Prest, ePrint 2025/1958.** [READ-L1 in detail.]
   The draft's base scheme and its predecessor. The draft's description matches L1's reading (trusted dealer, three
   rounds with an agreed active set, selective identity, static corruption, robust sets up to 32 parties,
   ciphertexts under 30 KiB and of 450 KiB).
5. **Boneh, Laufer, Tas, "Threshold Batch Identity-based Encryption without Epochs", ePrint 2025/1254.**
   [READ-L1 §2.3, §5–§7.] A two-round threshold Gaussian preimage sampler whose first round "does not depend on the
   identity but needs sid and act"; dealer; LWE with superpolynomial flooding for indistinguishability; asymptotic.
   The draft's sentence is accurate.
6. **Garg et al., "Thresholdizing Standardized FALCON Signatures", ePrint 2026/1300.** [READ abstract, §1 through
   contributions, §6 evaluation by search.] Threshold GPV preimage sampling for unmodified Falcon by running the
   Klein sampler inside MPC. Falcon-512, three parties with an honest majority: 3.45 s and 16.02 MB per signature
   amortized, 4,643 rounds; four parties with all-but-one corruption: 162.51 MB. Key generation is "modeled as a
   trusted setup". The exact-sampler route costs megabytes per preimage at three parties, which is the comparison
   point for the draft's 19.4 MiB per validator per key at n = 100. Not cited.
7. **Jiang, Wee, Zhu, "Oriole", ePrint 2026/793.** [READ abstract, §1 first page; READ-L1 §1–2, Fig. 1, Fig. 12.]
   Adaptively secure threshold hash-and-sign-style lattice signature, "two rounds, of which only the second is
   message-dependent"; from L1, 214 KB per signer and 160 KB signatures at N = 1024, ideal DKG, and a salt derived
   from the first-round transcript, so a signature on a slot is not an identity key for a fixed target. The draft
   lists it as "verified locally and not cited"; it should be cited beside Ringtail as the state of the art for
   message-independent first rounds.
8. **Gur et al., "Olingo", ePrint 2025/1789; Borin et al., "Hermine", ePrint 2026/419.** [READ abstracts.]
   Olingo: threshold Raccoon with DKG and identifiable abort, up to 1,024 parties, 852 KB of signing communication
   per party with LaBRADOR proofs, 76 KB in an optimistic mode. Hermine: FROST-like features for N ≤ 64 from an
   "everywhere-short secret sharing". These are the lattice committee protocols with a DKG and blame that exist at
   scale; both are signatures. Not cited.
9. **Agrawal, Stehlé, Yadav, "Round-Optimal Lattice-Based Threshold Signatures, Revisited", ePrint 2022/634.**
   [READ abstract.] One-round threshold signatures from threshold FHE with flooding reduced "from 2^Ω(λ) down to
   √Q" by Rényi divergence. The √Q release budget of the draft's §7.1 item 2 has this as its signature-side
   precedent.
10. **Silent setup from lattices: Champion, Wu, Yamada, ePrint 2026/1716; Xuan et al., ePrint 2026/3379;
    Goyal, Yadugiri, ePrint 2026/1609; Afshar, Goyal, Yadugiri, ePrint 2026/1547.** [READ abstracts.] Threshold
    encryption with silent setup from decomposed or succinct LWE, ciphertexts Õ(T) per bit, or τ^6 to τ^16 times
    poly(λ). None is identity-based, and I saw no concrete parameters in the parts read. The draft cites the first
    two; the other two are the same line.
11. Could not open: **Li, Sun, Zeng, Xiao, "Tiercel: Three-Party Threshold Falcon with Distributed Key Generation
    and Key Derivation", ePrint 2026/3449** (in the index, not in the mirror yet). By its title it has what item 6
    leaves open, a DKG for a GPV-type trapdoor at three parties. Fetch before deposit.

## 2. Novelty verdict per contribution

| Contribution | Verdict | Basis |
|---|---|---|
| (i) A dealer-free lattice threshold IBE for n = 3f + 1 that survives f Byzantine validators, with release-set-oblivious, decodable shares and evidence | **New.** Every lattice threshold IBE found assumes a trusted dealer or trusted setup (items 1–5), and the concrete ones need an agreed active set (items 4, 5). Bendlin et al. have dealer-free offline precomputation in principle, robust and oblivious to the set, with no concrete instantiation and q = poly(n) storage per coset value. | items 1–5 |
| (ii) Security argument with a machine-checked part | **New** as to mechanization: no machine-checked statement about any lattice threshold scheme was found. | title search |
| (iii) f + 1 dealers are not enough under partial synchrony | A finding about the draft's own first implementation. I did not survey the DKG literature on qualified-set size; the draft should not present the rule itself as new without that. | not assessed |
| (iv) Measured cost | **New**: no other lattice threshold IBE has an implementation at n = 100 or measured dealing. Comparison points now available: item 6 (16 MB per Falcon preimage at three parties), item 8 (76 to 852 KB per signer at up to 1,024 parties, signatures). | items 6, 8 |
| (v) "The cost is structural": masks must be fresh, wide, unknown and committed | **Known as an architecture, new as an argument.** Bendlin et al. built exactly this (one shared perturbation per sample, dealt offline) and named cheaper precomputation as open. What is ours is the attempt to show it cannot be removed. | item 3 |
| (v) Proposition "exact shares are affine" | **New in what I read.** A statement of this kind is natural folklore for linear secret sharing; I found it nowhere in the lattice threshold papers above and did not search the secret-sharing literature. | |
| (v) Proposition "one-message barrier" | **New**, and correctly scoped in the body as a barrier to one proof technique. | |
| Abstract: "a committee can produce a randomized short preimage only from shared randomness that is fresh for each identity" | **Contradicted as worded**; see §3. | items 1, 2 |

## 3. Claims that prior work contradicts or already contains

- **Abstract, last sentence, and §1 "the reasons it is expensive apply to every scheme of its family".** As a
  statement about *all* committee preimage sampling it is false: partial trapdoors (item 1) sample locally with no
  shared randomness, and the threshold-FHE route (item 2) has one round and no offline preprocessing. The body of
  §7 is narrower and survives: its "three ways out" are growing state (pools; Bendlin et al.), a state that is not
  one Shamir sharing, and inexact shares. But it places only "replicated keys, at a cost exponential in f" in the
  second and only large-modulus smudging in the third. Partial trapdoors belong in the second at polynomial cost
  (ciphertext linear, public key quadratic in the threshold, set-dependent keys); the threshold-FHE route belongs in
  the third. The abstract should carry the scope that §7 has: *exact, robust, linear, set-oblivious release at a
  polynomial modulus*.
- **§7.3, "Three designs escape it".** Add the two above as designs outside the proposition's hypothesis (release
  is not linear with public coefficients in Shamir shares), with what each pays.
- **Related work: "Bendlin, Krehbiel and Peikert share a trapdoor and sample Gaussians in a threshold manner with an
  offline phase."** True and too thin: their offline phase is the draft's pool, per sample, and they prove adaptive
  UC security with robustness, which the draft does not have. The comparison should say what C1 adds (concrete
  parameters at a polynomial modulus that does not enumerate cosets, a dealing protocol with proofs of shortness,
  measurements) and what it lacks relative to them (adaptive corruption).
- **"None is identity-based" (silent setup).** Holds for what I read.
- **Introduction: "no known threshold IBE meets the requirements, post-quantum security in particular" (Herold).**
  Consistent with items 1–5: each fails on trusted setup, on set agreement, or on concrete size.

## 4. Corrections to how the paper describes others' work

- **C1.** Cite Albrecht et al. 2025/367, Cheng–Datta 2026/2919 (with Boneh et al. 2017/956, already in `refs.bib`), Garg et al. 2026/1300,
  Oriole 2026/793 and Olingo 2025/1789. The first two are needed for correctness of the structural claim, the rest
  for the "threshold GPV and Falcon work after 2013" gap that the draft's notes name.
- **C2.** "Hall-Andersen, Simkin and Wagner study one-shot adaptive security" undersells it: their scheme is a
  silent threshold encryption from black-box public-key encryption with a Kyber instantiation and concrete sizes
  (about 430 kB of overhead at t ≤ n/3; see the notes in `papers/silent-release/`). It is the one silent
  post-quantum scheme with numbers, and it is not lattice-specific.
- **C3.** "Lattice constructions of silent threshold encryption exist [CWY, LiSTEn]; we found no concrete parameter
  sets in them." I read abstracts only and can neither confirm nor refute for the full texts.
- **C4.** Venues are still unverified by me as well; the entries below are ePrint entries.

## 5. BibTeX (new entries)

```bibtex
@misc{agrawal2022round,
  author = {Shweta Agrawal and Damien Stehle and Anshu Yadav},
  title = {Round-Optimal Lattice-Based Threshold Signatures, Revisited},
  howpublished = {Cryptology ePrint Archive, Paper 2022/634},
  year = {2022},
  url = {https://eprint.iacr.org/2022/634}
}
@misc{gur2025olingo,
  author = {Kamil Doruk Gur and Patrick Hough and Jonathan Katz and Caroline Sandsbråten and Tjerand Silde},
  title = {Olingo: Threshold Lattice Signatures with DKG and Identifiable Abort},
  howpublished = {Cryptology ePrint Archive, Paper 2025/1789},
  year = {2025},
  url = {https://eprint.iacr.org/2025/1789}
}
@misc{albrecht2025partial,
  author = {Martin R. Albrecht and Russell W. F. Lai and Oleksandra Lapiha and Ivy K. Y. Woo},
  title = {Partial Lattice Trapdoors: How to Split Lattice Trapdoors, Literally},
  howpublished = {Cryptology ePrint Archive, Paper 2025/367},
  year = {2025},
  url = {https://eprint.iacr.org/2025/367}
}
@misc{garg2026thresholdizing,
  author = {Radhika Garg and Daniel Escudero and Antigoni Polychroniadou and Akira Takahashi and Xiao Wang},
  title = {Thresholdizing Standardized FALCON Signatures},
  howpublished = {Cryptology ePrint Archive, Paper 2026/1300},
  year = {2026},
  url = {https://eprint.iacr.org/2026/1300}
}
@misc{afshar2026silent,
  author = {Abtin Afshar and Rishab Goyal and Saikumar Yadugiri},
  title = {Silent Distributed Cryptography for DNFs and Threshold Policies from Lattices},
  howpublished = {Cryptology ePrint Archive, Paper 2026/1547},
  year = {2026},
  url = {https://eprint.iacr.org/2026/1547}
}
@misc{goyal2026distributed,
  author = {Rishab Goyal and Saikumar Yadugiri},
  title = {Distributed Monotone Policy Encryption with Stronger Security for DNFs and Threshold Policies from Lattices},
  howpublished = {Cryptology ePrint Archive, Paper 2026/1609},
  year = {2026},
  url = {https://eprint.iacr.org/2026/1609}
}
@misc{cheng2026adaptively,
  author = {Jiaqi Cheng and Pratish Datta},
  title = {Adaptively Secure Batched IBE from LWE},
  howpublished = {Cryptology ePrint Archive, Paper 2026/2919},
  year = {2026},
  url = {https://eprint.iacr.org/2026/2919}
}
@misc{borin2026hermine,
  author = {Giacomo Borin and Sofía Celi and Rafael del Pino and Thomas Espitau and Shuichi Katsumata and Guilhem Niot and Thomas Prest and Kaoru Takemure},
  title = {Hermine: An Efficient Lattice-based FROST-like Threshold Signature},
  howpublished = {Cryptology ePrint Archive, Paper 2026/419},
  year = {2026},
  url = {https://eprint.iacr.org/2026/419}
}
@misc{jiang2026oriole,
  author = {Kaijie Jiang and Hoeteck Wee and Chenzhi Zhu},
  title = {Oriole: Adaptively Secure Partially Non-Interactive Threshold Signatures from Lattices},
  howpublished = {Cryptology ePrint Archive, Paper 2026/793},
  year = {2026},
  url = {https://eprint.iacr.org/2026/793}
}
```
