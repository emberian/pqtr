# Related work and novelty notes: "Stock ML-KEM Keys Without a Dealer"

Literature lane, 22 December 2026. A working note, not part of the paper. Nothing in `main.tex` was changed.

How to read the tags. **[READ §]** I opened the source for this note and read the named part. **[READ-L9]** the earlier lane
`dregg-winter-workshop/docs/papers/consensus-release/lanes/L9-mlkem-dkg/report.md` read it; I did not reread it.
Sources are the local ePrint mirror (`~/archive/IACR-eprint-mirror/YEAR/NUMBER.pdf`) and `~/paperbin` unless a URL is given.
Search coverage: every title in the mirror's index through ePrint 2026/3410 (22 December) matched against
Kyber/ML-KEM/FIPS 203 with threshold/distributed/MPC/DKG/dealer terms, and against threshold ML-DSA, lattice DKG and
identifiable abort; one web search for dealerless ML-KEM key generation. Venues below are given only where the PDF states them.

## 1. Closest works

1. **Bienstock, de Castro, Polychroniadou, Shah, Takahashi, "Quorus 2.0", ePrint 2026/3044 (25 Nov 2026).**
   [READ abstract, §2.4, §8.1 with Tables 8 and 9, App. E functionality `F_KeyGen`, protocol overview and Theorem 4.]
   Threshold ML-DSA for any n with t < n/2 malicious corruptions and selective abort, all arithmetic modulo ML-DSA's q.
   Its key generation has no dealer and outputs a stock FIPS 204 key whose (s, e) is distributed exactly as the
   functionality samples it: shared bits by the random-square method ("open a², fix a public square root u, set
   [b] = (1 − [a]/u)/2", attributed to [DFK+06]), a rejection circuit because 2η + 1 is not a power of two, then
   t = A[s] + [e] opened. 15 rounds; 2.9 MB sent per party for one ML-DSA-65 key at n = 127 over a WAN (Table 9).
   The functionality has a "KeyBoundary" after which "no replacement of t is allowed", and aborts are per recipient.
   **This is the same technique applied to the sibling standard, one month earlier, and the paper does not cite it.**
   Differences: FIPS 204 not FIPS 203 (no CBD; a rejection step instead); t < n/2 with selective abort and no
   identification, against our f < n/3 with blame and a completing opening; one key per run, no packing across keys;
   a real WAN measurement, where ours is a single-process simulation; a paper proof of perfect realization in a
   batch-multiplication hybrid, where ours has Isabelle statements with narrower scope.
2. **Li, Liu, Wang, Yang, Yu, Zhang, "Triptych", ePrint 2026/3084.** [READ §5.1 only.] Threshold ML-DSA whose key
   generation "samples s and e from bounded edaBits" with rejection validity bits and opens t: a second dealer-free
   generation of a stock FIPS 204 key, by a mixed arithmetic/Boolean backend. Cite with Quorus 2.0.
3. **Rotaru, Smart, Tanguy, Vercauteren, Wood, "Actively Secure Setup for SPDZ", ePrint 2019/1300.** [READ-L9 in full.]
   Exact BGV keys by dishonest-majority MPC with square-root bits. Already cited and described correctly as far as L9
   read it. I did not check the paper's sentences about the attack on the daBit check and the revision; the
   J. Cryptology correction notice is still unread.
4. **Bootland et al., "Threshold (fully) homomorphic encryption", ePrint 2025/699.** [READ-L9 §§1–2.3, 7.1.5, 9.6.14.]
   Robust t < n/3 generation of exact BGV/BFV/TFHE keys. Already cited as the closest system. Its ancestor
   **Dahl et al., "Noah's Ark", ePrint 2023/815** [READ App. D] already states the plan in two paragraphs: multi-key
   combination gives "different underlying noise distributions to that which would arise from a trusted third party",
   so generate shared random bits in MPC (Fig. 23: open a + a², solve) and then "almost all the operations needed to
   perform a threshold key generation are linear operations". Worth one clause beside Bootland et al.
5. **Ta, Liu, Chau, Wang, ePrint 2026/2220.** [READ-L9 §§1–7, App. C–D.] Dealer-shared ML-KEM key, semi-honest
   decapsulation in MPC, 217 rounds for ML-KEM-768. Already cited; description matches.
6. **Sedghighadikolaei, Hoang, Yavuz, "Ladon", IEEE S&P 2027 (paperbin).** [READ abstract, §1, §1.1, §4.1, App. on
   preprocessing.] A threshold KEM "functionally equivalent to ML-KEM" for a KMS committee: a fully trusted deployment
   authority runs key generation and deals shares (Algorithm 1), the committee does the linear decryption step with
   passive or active dishonest-majority security, and a TEE finishes the Fujisaki–Okamoto steps. Its parameters are its
   own (public key 5.66 KB, ciphertext 5.97 KB at 128 bits), so senders do not run stock FIPS 203.
   **It is in `refs.bib` (`sedghighadikolaei2027ladon`) and is not cited in the text.** It belongs in "Threshold ML-KEM"
   next to Ta et al.: second threshold ML-KEM-family work, also with a dealer.
7. **Ishai, Ostrovsky, Zikas, "Secure Multi-Party Computation with Identifiable Abort", CRYPTO 2014, ePrint 2015/325.**
   [READ §5 around Definition 9.] For a phase with no private inputs: "we can have every party commit to its random
   tape, and then [if the protocol] aborts then the parties open the commitments to their random tapes and use these
   tapes to detect" the cheater; the property needed is named **P-verifiability**. This is blame by replay. The paper
   cites this work only for "identifiable abort in general needs heavier tools" and then presents replay as its own
   observation; the cited paper contains the observation.
8. **Baum, Orsini, Scholl, Soria-Vazquez, "Efficient Constant-Round MPC with Identifiable Abort and Public
   Verifiability", ePrint 2020/767.** [READ §1.2 "Identifiable preprocessing phase" and "Achieving public
   verifiability".] Restates the IOZ idea ("everyone simply opens their randomness, which is safe as the preprocessing
   phase is independent of the parties' inputs"), and fixes its simulation problem "by ensuring that an abort is only
   possible in Π_Prep before the ideal functionality F_Prep has delivered outputs to the honest parties". It also
   defines **public detectability**: "an external verifier, who is given the random tapes of all parties in the
   protocol and all broadcast messages, can detect whether any cheating occurred and identify a corrupted party".
   Both of the paper's design rules (every abortable check precedes the output; a public resolver replays seeds and
   signed messages) are here by name. **Baum, Melissaris, Rachuri, Scholl, ePrint 2023/1548** [READ §1 pp. 3–4]
   summarizes the same history and the adaptive-security obstacle to simulating opened tapes.
9. **Hough, Nguyen, Sandsbråten, Silde, "Distributed Key Generation for NTRU", ePrint 2026/1854.** [READ abstract,
   §1.] Its introduction gives the state of the art the paper should agree with: for LWE keys "distributed key
   generation is by now well understood ... a long line of work covers the passive, covert, and active settings",
   citing among others Rotaru et al.; generic MPC is called "already expensive" for a linear key relation.
10. **Min, Hanrot, Park, Passelègue, Stehlé, ePrint 2025/2057.** [READ abstract, §1 first page.] Exact sparse-ternary
    CKKS keys by evaluating the sampler homomorphically under a first, dense threshold key; 2 to 4 rounds, up to
    1,024 parties. Same aim (the key a trusted party would make), different tool. Not cited.
11. **Escudero, Goyal, Polychroniadou, Song, "TurboPack", ePrint 2022/1316.** [READ abstract, §1.1–§2.5 by search.]
    Packed honest-majority MPC that "allow[s] for a maximal honest majority adversary" (n = 2t + 1, k = (n + 3)/4
    slots, degree-(n − k) sharings), with active security *with abort*; it states that "degree-(n − k) packed Shamir
    sharing is not robust". See correction C3.
12. Read and not relevant enough to cite: Kim, Lee, Park, Kim, ePrint 2024/1311 [READ abstract, §1] (a DDH-based
    dynamic threshold KEM that encrypts one share per recipient; not lattice); the TORTL preview write-up for NIST's
    threshold call (csrc.nist.gov, TORTL-PW03, 19 Oct 2026) [READ title page, abstract] (a two-round dealerless
    module-lattice DKG with replicated sharing aimed at threshold ML-DSA; no ML-KEM); Celi et al., ePrint 2026/013
    [READ App. D.1] (threshold ML-DSA DKG for N ≤ 6 by replicated sharing, one hashed secret per subset).

## 2. Novelty verdict per contribution

| Contribution | Verdict | Basis |
|---|---|---|
| (i) Dealer-free protocol for stock FIPS 203 keys | **New in this setting.** The technique (shared bits by squaring, then linear maps) is known: Rotaru et al., Noah's Ark App. D, Bootland et al., and for a NIST standard Quorus 2.0 (FIPS 204). No earlier work generates FIPS 203 keys this way; the search above found none. The sentence "To our knowledge there is no earlier dealer-free generation of exact FIPS 203 keys" stands. | items 1–5 |
| (i) "every check that can abort precedes the first visible share of the public key" | **Known as a design rule** (Baum et al. 2020/767: abort only before the functionality delivers outputs; Quorus 2.0's key boundary). New only as applied here. | items 1, 8 |
| (ii) Blame by replay | **Known** as a technique: IOZ14 P-verifiability; public form in Baum et al. 2020/767. What is ours: its use for a key generation, the chain-answered missing message so that "no abort is free", and the machine-checked no-honest-blame statement. | items 7, 8 |
| (iii) Packing across keys, release shares of 144 and 9 bytes, list decoding with the public key as selector | **New in this setting.** I found no packed sharing of lattice keys across keys, and no release by list decoding against a public key. I did not survey the coding literature for "decode with a hash of the secret as side information"; that idea is old in general and the claim should stay scoped to this use. | title search; item 11 |
| (iv) Machine-checked statements | **New.** No machine-checked statement about any lattice key generation protocol was found. Not searched outside ePrint. | title search |
| (v) Record of what broke | A report, not a priority claim. | |
| (vi) Two routes to privacy 2f | Prototypes; no claim to assess. | |

## 3. Claims that prior work contradicts or already contains

- **§1, "This paper does it for ML-KEM-768 among the validators of a BFT chain"** is accurate, but the introduction and
  related work give the impression that exact keys for a NIST standard by honest-majority MPC is untried. Quorus 2.0
  did it for ML-DSA at up to 127 parties in November 2026. The related-work paragraph should name it and state the
  differences in item 1.
- **Related work, last sentence of "Honest-majority computation": "Identifiable abort in general needs heavier
  tools [IOZ14]. Here the absence of private inputs makes a public replay possible."** The cited paper makes the same
  observation for input-independent phases and names the property. Reword to credit it: replay is the IOZ14 technique
  for a phase without private inputs, with the public-verifier form of Baum et al. 2020/767.
- Nothing found contradicts the cost figures or the exactness claim.

## 4. Corrections to how the paper describes others' work

- **C1.** Ladon is in the bibliography and absent from the text. Add it (item 6).
- **C2.** Attribution of the square-root bit. The paper credits Damgård et al. 2013 (`damgard2013practical`).
  Quorus 2.0 credits [DFK+06] (Damgård, Fitzi, Kiltz, Nielsen, Toft, TCC 2006) and Rotaru et al. credit the 2013
  paper as "standard" [READ-L9]. I did not open either original. Before deposit, open DFK+06 and cite whichever states
  the method first.
- **C3.** "The packed protocol follows the structure of packed honest-majority protocols ..., with the difference
  that at n = 3f + 1 and privacy f it has no slack in the degree." TurboPack also runs with no slack between the
  corruption bound and the honest majority, and says so in its abstract; what it gives up is robustness (security
  with abort). The accurate difference is that ours must keep identification and a completing opening at degree
  at most 2f, where TurboPack accepts abort.
- **C4.** The Rotaru et al. sentences on the attack and the revised check were not verified by this lane or by L9.

## 5. Not read

Damgård–Nielsen 2007, Beerliová-Trubíniová–Hirt 2006/2008, Hirt–Maurer–Przydatek 2000, Chida et al. 2018,
Goyal–Song 2020, SuperPack, Kraitsberg et al. 2018/1034, Alborch et al. 2021/1694, Lapiha–Prest, Boudgoust et al.
2026/021, ENP24, Yang et al. 2025/1946, the EasyCrypt and Isabelle Kyber papers: cited by the paper, not opened by me
for this paper (several are read for the companion notes on TSKE and lattice-tibe).

## 6. BibTeX (new entries; ePrint metadata from the mirror's index)

```bibtex
@misc{ishai2015secure,
  author = {Yuval Ishai and Rafail Ostrovsky and Vassilis Zikas},
  title = {Secure Multi-Party Computation with Identifiable Abort},
  howpublished = {Cryptology ePrint Archive, Paper 2015/325},
  year = {2015},
  url = {https://eprint.iacr.org/2015/325}
}
@misc{baum2020efficient,
  author = {Carsten Baum and Emmanuela Orsini and Peter Scholl and Eduardo Soria-Vazquez},
  title = {Efficient Constant-Round MPC with Identifiable Abort and Public Verifiability},
  howpublished = {Cryptology ePrint Archive, Paper 2020/767},
  year = {2020},
  url = {https://eprint.iacr.org/2020/767}
}
@misc{escudero2022turbopack,
  author = {Daniel Escudero and Vipul Goyal and Antigoni Polychroniadou and Yifan Song},
  title = {TurboPack: Honest Majority MPC with Constant Online Communication},
  howpublished = {Cryptology ePrint Archive, Paper 2022/1316},
  year = {2022},
  url = {https://eprint.iacr.org/2022/1316}
}
@misc{baum2023cheater,
  author = {Carsten Baum and Nikolas Melissaris and Rahul Rachuri and Peter Scholl},
  title = {Cheater Identification on a Budget: MPC with Identifiable Abort from Pairwise MACs},
  howpublished = {Cryptology ePrint Archive, Paper 2023/1548},
  year = {2023},
  url = {https://eprint.iacr.org/2023/1548}
}
@misc{dahl2023noah,
  author = {Morten Dahl and Daniel Demmler and Sarah El Kazdadi and Arthur Meyre and Jean-Baptiste Orfila and Dragos Rotaru and Nigel P. Smart and Samuel Tap and Michael Walter},
  title = {Noah's Ark: Efficient Threshold-FHE Using Noise Flooding},
  howpublished = {Cryptology ePrint Archive, Paper 2023/815},
  year = {2023},
  url = {https://eprint.iacr.org/2023/815}
}
@misc{min2025distributed,
  author = {Seonhong Min and Guillaume Hanrot and Jai Hyun Park and Alain Passelègue and Damien Stehlé},
  title = {Distributed Key Generation for Efficient Threshold-CKKS},
  howpublished = {Cryptology ePrint Archive, Paper 2025/2057},
  year = {2025},
  url = {https://eprint.iacr.org/2025/2057}
}
@misc{hough2026distributed,
  author = {Patrick Hough and Jérôme Nguyen and Caroline Sandsbråten and Tjerand Silde},
  title = {Distributed Key Generation for NTRU},
  howpublished = {Cryptology ePrint Archive, Paper 2026/1854},
  year = {2026},
  url = {https://eprint.iacr.org/2026/1854}
}
@misc{bienstock2026quorus,
  author = {Alexander Bienstock and Leo de Castro and Antigoni Polychroniadou and Akash Shah and Akira Takahashi},
  title = {Quorus 2.0: Practical and Scalable Threshold Signature Scheme for NIST-Standardized ML-DSA},
  howpublished = {Cryptology ePrint Archive, Paper 2026/3044},
  year = {2026},
  url = {https://eprint.iacr.org/2026/3044}
}
@misc{li2026triptych,
  author = {Fangke Li and Hanlin Liu and Xiao Wang and Kang Yang and Yu Yu and Wenhao Zhang},
  title = {Triptych: Scalable Threshold ML-DSA with Low Online Communication},
  howpublished = {Cryptology ePrint Archive, Paper 2026/3084},
  year = {2026},
  url = {https://eprint.iacr.org/2026/3084}
}

```
