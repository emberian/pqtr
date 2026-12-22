# Prior art for the "no earlier machine-checked proof" statements

Literature search, 22 December 2026, for three papers: `consensus-release/` (paper 1), `silent-release/` (paper 3) and
`tske/` (paper 6). A working note. No paper was edited.

**Tags.** [ABS] abstract read; [PART] the named part read; [GREP] full text searched for the named terms and the hits
read; [TITLE] title only, said so that nobody cites it from here; [WEB] a web page read through a fetched summary with
quotations. "mirror" is the local IACR ePrint mirror, "paperbin" the local library.

**What the search consisted of.**
- The mirror's title index (28,284 records through 2026/3434) for: machine-checked, mechanized, formally verified,
  EasyCrypt, CryptHOL, SSProve, Coq, Isabelle, Lean, CryptoVerif, qRHL, each crossed with threshold, secret sharing,
  distributed key generation, multiparty, KEM, Kyber, Fujisaki, consensus, Tendermint, HotStuff, Byzantine, voting.
- The systematization of formal verification of consensus in paperbin (Bondarev, Ziborov, Yanovich, arXiv 2608.21935).
- Five web searches; the Isabelle Archive of Formal Proofs, cryptography topic page (titles); two project pages.
- Full texts of two EasyCrypt voting papers through a full-text index (Scry).
- **Not done or failed:** semantic search (not permitted by the key); Kagi (rate-limited); Semantic Scholar (down).
  Lexical search of arXiv abstracts returned almost nothing for these terms, so it adds no evidence. **Not searched:**
  proceedings of CPP, ITP and CSF as such; symbolic-model tools (Tamarin, ProVerif, Squirrel) for threshold protocols;
  code repositories that have no paper; the Archive of Formal Proofs outside one topic page. Nobody was asked.

---

## 1. Threshold or committee release with a mechanized security proof

**The statement** (`silent-release/main.tex`, contributions): "We know of no earlier machine-checked proof for a
threshold encryption scheme without joint setup."

### What exists

1. **J. D. Duarte, "A Note on the Unforgeability Hierarchy of Non-Interactive Threshold Signatures, with a Mechanisation
   in EasyCrypt", ePrint 2026/2955.** [ABS] "We give machine-checked proofs in EasyCrypt of the revised hierarchy [of
   Bellare et al.], of the loose implication from TS-UF-0 to TS-UF-1, and of the attacks behind the separations."
   Threshold *signatures*, relations among notions, no scheme proved.
2. **Wuyunsiqin, P. Chaidos, P. Farshim, D. Firsov, J. Liu et al., "Every Draw Counts: Implementing and Formally
   Verifying Modular, Adaptively Secure Stake-Based Threshold Multisignatures", ePrint 2026/3186.** [ABS; GREP
   EasyCrypt, mechaniz] "We mechanize in EasyCrypt the probability bounds for all four parts of the modular STMS
   theorem ..., the random-oracle hash theorem, both lottery theorems, and all eight parts of the Schnorr multisignature
   theorem. The proofs cover adaptive corruption". A threshold *signature-like* primitive with an adaptive adversary,
   machine-checked. The nearest work to papers 1 and 6 in kind (threshold, adaptive, mechanized), and none of the three
   papers cites it. It is weeks old.
3. **K. Eldefrawy, V. Pereira, "A High-Assurance Evaluator for Machine-Checked Secure Multiparty Computation", ePrint
   2019/922.** [ABS] "We formalize in EasyCrypt ... several abstract and reusable variations of secret sharing and of
   (P)MPC protocols building on them", for "a mobile adversary that controls a changing set of parties (but only up to
   t at any instant)". Secret sharing with a threshold and a moving corruption set, machine-checked. No encryption
   scheme and no release condition.
4. **V. Cortier, C. C. Drăgan, F. Dupressoir, B. Schmidt, P.-Y. Strub, "Machine-Checked Proofs of Privacy for
   Electronic Voting Protocols" (S&P 2017, doi 10.1109/sp.2017.28), and V. Cortier, C. C. Drăgan, F. Dupressoir,
   B. Warinschi, "Machine-Checked Proofs for Electronic Voting: Privacy and Verifiability for Belenios" (CSF 2018,
   doi 10.1109/csf.2018.00029).** [GREP threshold, trustee,
   in both full texts] EasyCrypt proofs of ballot privacy for Helios variants and Belenios. The 2018 text does not
   contain the words "threshold" or "trustee"; the 2017 text has "threshold" only for a counting method. So the tally key
   is not shared among trustees in these mechanized proofs, although the deployed systems use threshold decryption.
5. **T. Haines, R. Goré, J. Stodart, "Machine-checking the universal verifiability of ElectionGuard", ePrint
   2020/1477.** [ABS] "a machine-checked proof of the verifiability guarantees of the transcripts produced according to
   the ElectionGuard specification". Verifiability of an ElGamal tally with sigma protocols; not secrecy against a
   coalition below a threshold.
6. **Frameworks with multiparty case studies and no threshold encryption that I found:** G. Morrisett et al., "IPDL",
   ePrint 2021/147 [ABS]; R. Canetti, A. Stoughton, M. Varia, "EasyUC", ePrint 2019/582 [TITLE]; Almeida et al.,
   "Machine-checked ZKP for NP-relations: ... MPC-in-the-Head", ePrint 2021/1149 [TITLE; a search summary says it
   instantiates with Shamir sharing and BGW]; the Archive of Formal Proofs cryptography topic page [WEB, titles] has
   CryptHOL, game-based cryptography, constructive cryptography, sigma protocols and commitments, Kyber, polynomial
   commitments, and no entry on threshold schemes or secret sharing by title.

### Verdict

**Supported, and it can be said without the qualifier.** I found no machine-checked security proof of any threshold
*encryption* or threshold *decryption* scheme, with or without joint setup. What exists is mechanized secret sharing
and proactive MPC (2019), ballot privacy with an unshared tally key (2017, 2018), and, from late 2026, threshold
signatures in EasyCrypt (items 1 and 2). The sentence should name item 2 as the nearest mechanized threshold work with
adaptive corruption, and should give the scope of the search, since a proof living only in a repository would not have
been found. **New, as far as this search shows; the search was not exhaustive in the ways listed above.**

---

## 2. Mechanized Tendermint or HotStuff safety, and adaptive corruption

**The statements** (`consensus-release/main.tex`, "Mechanized proofs" and "What is new"): fork accountability of
Tendermint is proved in Ivy; agreement and termination in TLA+ and Lean 4; "Our models add adaptive corruption, locking
over the validators still honest, CometBFT's lock rule and the composition with a cryptographic game"; new are
"machine-checked statements of both rules, composed with a cryptographic game".

### What exists

1. **Galois (G. Losa), "Formally Verifying the Tendermint Blockchain Protocol", 20 July 2021.** [WEB] The property is
   fork accountability: "at least a third of the participants have misbehaved and can be identified with irrefutable
   evidence", proved "in a model of the system that we wrote in the Ivy language", "regardless of the number of nodes or
   the number of rounds"; a separate TLA+ formalization by Informal Systems is model-checked with Apalache "for a fixed
   number of nodes and rounds". The page does not say whether the faulty set is fixed. The paper's citation is accurate.
2. **hvanz, `consensus-proofs` repository.** [WEB, front page only] "machine-checked proofs of agreement (safety) and
   termination (liveness) of three consensus protocols", Tendermint, Simplex and Fast Tendermint, in TLA+ with TLAPS and
   in Lean 4. The front page does not state the fault model, and mentions neither voting power nor CometBFT nor a
   cryptographic game. The paper's citation is accurate; that its faulty set is static was **not verified** here.
3. **M. A. Alturki, J. Chen, V. Luchangco, B. Moore, K. Palmskog, L. Peña, G. Roşu, "Towards a Verified Model of the
   Algorand Consensus Protocol in Coq", arXiv 1907.05523v2.** [PART model and assumptions] "The adversary can corrupt
   any user and control and coordinate corrupted users' actions"; the user state has "the Boolean indicating whether a
   user is corrupt"; asynchronous safety is proved under the assumption that any two quorums of a committee share an
   honest user. So a machine-checked safety proof of a Byzantine agreement protocol in which corruption is part of the
   state exists since 2019, for Algorand. It has no locking property over the validators that are still honest and no
   cryptographic game.
4. **H. Carr, C. Jenkins, M. Moir, V. Cacciari Miraldo, L. Silva, "Towards Formal Verification of HotStuff-based
   Byzantine Fault Tolerant Consensus in Agda", arXiv 2203.14711v2.** [ABS; GREP adaptive, corrupt: no hits] "formal,
   machine-checked proofs of their core correctness (safety) property" for an abstract model of HotStuff / LibraBFT,
   with "assumptions about the behavior of honest peers". No corruption during the run.
5. **S. E. Thomsen, B. Spitters, "Formalizing Nakamoto-Style Proof of Stake", ePrint 2020/917.** [ABS; GREP corrupt]
   Coq; "a static set of corrupted parties".
6. **Bondarev, Ziborov, Yanovich, "Systematization of Knowledge: Formal Verification of Consensus Protocols", arXiv
   2608.21935** (paperbin). [GREP Tendermint, adaptive, Coq, Agda, Isabelle; Table 1] Lists for Tendermint a process
   algebra analysis and TLA+ model checking, for HotStuff TLA+ and Ivy/TLAPS (Jehl) and Agda (Carr et al.), for PBFT
   Velisarios in Coq, and others. The text has no occurrence of "adaptive" with corruption or adversary. It lists neither
   item 1 nor item 2.
7. For the cryptographic side with adaptive corruption, machine-checked: item 1.2 above (EasyCrypt, 2026).

### Verdict

- **The citations in the paragraph are accurate.**
- **"Our models add adaptive corruption": true relative to the two Tendermint developments cited, with one thing
  unverified** (the fault model of item 2, which its front page does not state). The paragraph should add the Algorand
  model (item 3) as the earlier mechanized agreement proof with corruption in the state, so that "adaptive corruption"
  is not read as new for mechanized Byzantine agreement in general. **New in this setting** (Tendermint and CometBFT).
- **"machine-checked statements of both rules, composed with a cryptographic game": new, as far as this search shows.**
  I found no mechanized development that joins a model of a BFT protocol to a game-based cryptographic bound. Velisarios,
  Bythos, LiDO and the Stellar proofs were not opened; by the systematization's table they prove safety or liveness of
  protocols and nothing cryptographic.

---

## 3. Mechanized Fujisaki–Okamoto and ML-KEM proofs

**The statements.** Paper 1: "The IND-CCA security of ML-KEM is machine-checked in EasyCrypt. Our bounds end at an
abstract KEM and are not connected to that proof." Paper 6: "ML-KEM's IND-CCA security is machine-checked in EasyCrypt
and parts of Kyber in Isabelle. We know of no machine-checked Fujisaki–Okamoto proof in Isabelle to build on."

### What exists

1. **J. B. Almeida et al., "Formally verifying Kyber Episode V: Machine-checked IND-CCA security and correctness of
   ML-KEM in EasyCrypt", ePrint 2024/843 (CRYPTO 2024 by the papers' bibliography).** [ABS] The proof "is machine-checked
   in EasyCrypt and it includes: 1) ... correctness (decryption failure probability) and IND-CPA security of the Kyber
   base public-key encryption scheme ...; 2) A formalization of the relevant variant of the Fujisaki-Okamoto transform
   in the Random Oracle Model (ROM), which follows closely (but not exactly) Hofheinz, Hövelmanns and Kiltz ...; 3) A
   proof that the IND-CCA security of the ML-KEM specification ... follows". Classical random-oracle model.
2. **D. Unruh, "Post-Quantum Verification of Fujisaki-Okamoto", ePrint 2020/962.** [ABS; PART §1, §2.4] "a
   computer-verified formalization of the post-quantum security proof of the Fujisaki-Okamoto transform (as analyzed by
   Hövelmanns, Kiltz, Schäge, and Unruh, PKC 2020)", "done in quantum relational Hoare logic and checked in the
   qrhl-tool". The tool "embeds the theorem prover Isabelle/HOL, and all reasoning in the ambient logic is done by
   Isabelle/HOL"; "3455 lines of proof in qRHL and 1727 lines of proof in Isabelle/HOL". So a machine-checked
   Fujisaki–Okamoto proof that runs on Isabelle exists since 2020, in the quantum random-oracle model. It is not in
   CryptHOL: the games are qRHL programs, and only the side conditions are Isabelle theories.
3. **K. Kreuzer, "Verification of Correctness and Security Properties for CRYSTALS-KYBER", ePrint 2023/087 (CSF 2024,
   doi 10.1109/csf61375.2024.00016).** [ABS; PART introduction] Isabelle, on CryptHOL: "the verification of its
   δ-correctness and indistinguishability under chosen plaintext attack (IND-CPA) security proof" for the Kyber
   public-key encryption scheme. On the transform: the correctness notion "fails to comply with the necessary conditions
   for a Fujisaki-Okamoto (FO) transform along the lines of [HHK] (and its formalization by Unruh)", and "A
   formalization of the FO variant is out of scope for this work." Kreuzer's "Verification of the (1−δ)-Correctness
   Proof of CRYSTALS-KYBER with Number Theoretic Transform", ePrint 2023/027 [TITLE].
4. **M. Barbosa, M. J. Kannwischer, T. Lim et al., "Formally Verified Correctness Bounds for Lattice-Based
   Cryptography", ePrint 2025/1562.** [ABS] Formal verification of "statistical probabilistic bounds for incorrect
   decryption", for the scheme under ML-KEM and for FrodoKEM.
5. **Archive of Formal Proofs** [WEB, titles only]: "CRYSTALS-Kyber_Security" (Kreuzer, 2023), "The Oneway to Hiding
   Theorem" (Kreuzer, Unruh, 2025), "Compressed Oracles" (Unruh, 2025). By their titles the last two are ingredients of
   quantum random-oracle proofs in plain Isabelle. I did not open them.
6. **Not opened:** A. Hülsing, M. Meijers, P.-Y. Strub, "Formal Verification of Saber's Public-Key Encryption Scheme in
   EasyCrypt", ePrint 2022/351 [TITLE]; "Formally verifying Kyber Episode IV: Implementation Correctness", ePrint
   2023/215 [TITLE].

### Verdict

- **Paper 1's sentence: accurate.**
- **Paper 6, "parts of Kyber in Isabelle": accurate**, and it can be made exact: correctness and IND-CPA of the
  encryption scheme, with the transform out of scope by the author's own words.
- **Paper 6, "We know of no machine-checked Fujisaki–Okamoto proof in Isabelle to build on": known otherwise, as
  worded.** Unruh's 2020 proof is machine-checked and runs on Isabelle/HOL. What is true, and what the sentence means, is
  that there is none in CryptHOL: Kreuzer says so for her development, and the Archive's topic page has none by title.
  Suggested wording: "A Fujisaki–Okamoto proof is machine-checked in EasyCrypt for ML-KEM and, in the quantum
  random-oracle model, in the qrhl-tool on Isabelle/HOL (Unruh 2020). We know of none in CryptHOL to build on."
- **Could not determine:** whether a CryptHOL Fujisaki–Okamoto development exists outside the Archive of Formal Proofs,
  for instance in a thesis or repository.

---

## 4. Lines for the three papers

- **Paper 3:** keep the sentence; it may drop "without joint setup" or keep it as the cautious form. Add 2026/3186 and
  2019/922 to the related work on mechanized proofs.
- **Paper 1:** add Alturki et al. (Algorand in Coq, corruption in the state) and 2026/3186 next to the Tendermint
  developments; keep "to our knowledge" on the composition with a cryptographic game.
- **Paper 6:** reword the Fujisaki–Okamoto sentence as above and cite Unruh 2020.
