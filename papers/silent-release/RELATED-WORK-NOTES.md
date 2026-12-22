# Related work and novelty notes: "Threshold Release Without a Ceremony"

Literature lane, 22 December 2026. A working note, not part of the paper. Nothing in `main.tex` was changed.

Tags. **[READ §]** I opened the source for this note and read the named part. **[VIA x]** known to me only through
source x; not opened. Sources are the local ePrint mirror and `~/paperbin` unless a URL is given. Search coverage:
the mirror's title index through ePrint 2026/3410 for silent, registration-based and registered encryption, batched
threshold encryption, mempool, timed-release, selective opening, non-committing, puncturable and forward-secure
encryption, ad hoc and dynamic threshold encryption. Earlier lanes used and not repeated: `pqtr/research/silent-tibe`,
`ef-beyond`, `ef-mempool-a` and the workshop lanes L2, L16, L22, which read most lattice silent-threshold papers by
abstract only.

## 1. Closest works

1. **Rivest, Shamir, Wagner, "Time-lock puzzles and timed-release Crypto", MIT LCS report, revised 10 March 1996**
   (people.csail.mit.edu/rivest/pubs/RSW96.pdf). [READ §3 "Using trusted agents" in full.] Independent agents each
   publish one signed secret per time period; "anyone can set himself up in business as a trusted agent, without
   requiring coordination between himself and other agents"; the *user* "picks some number d of agents" and "may pick
   a threshold", splits the key by "some standard secret-sharing scheme", and has each share encrypted under the
   secret that its agent "will reveal at future time t"; an agent's storage is "fixed and bounded, independent of the
   number of timed-release user secrets". One released secret per agent and period serves every ciphertext.
   **This is the paper's design thirty years earlier, and the paper does not cite it.** Differences: RSW's secrets are
   symmetric, so the sender must ask each agent for an encryption (interactive; ours is public-key and the member
   never sees a ciphertext); the secrets form a one-way chain in which a later secret gives all earlier ones (ours is
   a tree in which events are independent and losing branches are erased); periods, not consensus outcomes; RSW
   state that the scheme "is not verifiable"; no commitment to the schedule, no evidence, no proofs.
2. **Reyzin, Smith, Yakoubov, "Turning HATE Into LOVE", ePrint 2018/997.** [READ abstract, table of contents,
   §"share-and-encrypt" around Construction 1 and Theorem 1 by search.] Defines ad hoc threshold encryption (any
   sender picks recipients with independently generated keys and a threshold) and names the one-ciphertext-per-member
   scheme: "Construction 1: Share-and-Encrypt Ad Hoc Threshold Encryption", proved "(n, t)-statically secure"
   (Theorem 1, App. D). The paper calls this "the trivial threshold scheme" without a reference; it has a name, a
   definition and a static proof here.
3. **Hall-Andersen, Simkin, Wagner, "Silent Threshold Encryption with One-Shot Adaptive Security", ePrint 2025/1384.**
   [READ abstract, §1, §1.1, the technical overview on committee sampling, robustness and hybrid encryption, Fig. 3,
   Remark 3, §"Efficiency" with Table 2.] Black-box in a public-key encryption scheme with anonymous ciphertexts:
   the sender samples a committee of m = poly(κ, 1/ε) members, shares to it by "the naive approach", and hides who
   is in it. Soft threshold; ciphertext overhead independent of n; verifiable shares by a tag h_i = H(r_i ‖ s_i) in
   the ciphertext; one-shot adaptive security in the random-oracle model, and "we currently cannot prove full adaptive
   security" (Remark 3). Post-quantum instantiation with Kyber512 and an isogeny key exchange: m = 500 entries of 860
   bytes at t ≤ n/3, that is about 430 kB of overhead for any n (Table 2: 1.431 MB for a 1 MB plaintext).
   Already cited, and the paper's description is accurate. Two things are missing: (a) the number. Our 1,120 bytes
   per member is smaller below n ≈ 384 and larger above it; (b) their release is a partial decryption per ciphertext,
   which the notes say was dropped for want of a rereading: it is correct (Fig. 3, `PartDec(dk_i, id_i, ctxt)`).
4. **Champion, Wu, Yamada, "Silent Threshold Encryption from Lattices", ePrint 2026/1716.** [READ abstract, first
   paragraph of §1.] States the baseline in its introduction: "there is a trivial construction where each member of
   the decryption committee holds an (independent) public/secret key-pair and the ciphertext simply consists of
   vanilla encryptions of a T-out-of-N Shamir secret sharing". Ciphertext Õ(T) + poly(λ, log N) per bit from
   decomposed LWE in the random-oracle model; no concrete sizes in the parts I read.
5. **Goyal, Yadugiri, "Distributed Monotone Policy Encryption with Stronger Security ...", ePrint 2026/1609;
   Afshar, Goyal, Yadugiri, ePrint 2026/372 and 2026/1547.** [READ abstracts; §1 first page of 2026/372 and
   2026/1609.] Distributed monotone-policy encryption: "each user sample[s] and publish[es] its own key, after which
   anyone can encrypt to a list of published keys under a monotone access policy"; "what makes the primitive
   non-trivial is compactness". DNFs with poly(λ, log N) ciphertexts; thresholds with τ^6·poly(λ) (τ^2 with a CRS),
   τ = min(t², N − t), from decomposed or succinct LWE. **The paper's "sender picks any formula of threshold gates
   over members ... across committees that never interacted" is this primitive without compactness, and the paper
   does not name it.** Waters and Wu, ePrint 2025/1547 [READ abstract] do monotone Boolean formulas from pairings in
   the plain model with 4 group elements.
6. **Xuan et al., "LiSTEn", ePrint 2026/3379.** [READ abstract.] Lattice silent threshold encryption with static
   security in the programmable random-oracle model and ciphertexts O(τ_max^{11+θ}·poly(λ, log N_max)). Abstract only;
   I did not look for concrete parameters, so the paper's "we know of no concrete parameters for that line of work"
   is unverified for this one.
7. **Choudhuri, Garg, Piet, Policharla, "Mempool Privacy via Batched Threshold Encryption", ePrint 2024/669;
   Bormet et al., "BEAST-MEV", ePrint 2025/1419 (CCS 2026 per its first page).** [READ abstracts; 2024/669 §1 by
   search.] Batched threshold encryption decrypts a block of B ciphertexts with O(n) communication "without
   compromising the privacy of transactions that have not yet been confirmed", and names the flaw of epoch keys:
   ciphertexts "that are not included/withheld lose privacy". BEAST-MEV adds silent setup, with pairings.
   **This is the problem that ticketed lanes solve, and the standard solution to it. The paper cites TrX and Ferveo
   for mempools and does not cite batched threshold encryption at all.** Differences to state: ours is post-quantum
   and needs no setup; our release is a cover of tree nodes whose size depends on how the decided tickets fall in the
   tree, where theirs is constant per member; ours needs a reserved, funded ticket before sealing, theirs does not.
8. **Passerat-Palmbach, "SoK: Encrypted Mempools Through the MEV Lens", ePrint 2026/1643.** [READ §2.6.] "A
   construction combining silent setup, batched decryption, collision-free encoding, and post-quantum security under
   standard assumptions does not exist in the current literature to the best of our knowledge." It treats
   Hall-Andersen et al. as the post-quantum silent-setup route and Boneh–Laufer–Tas as the post-quantum batching
   route. A citable statement of the gap the mempool section addresses.
9. **Hazay, Patra, Warinschi, ePrint 2015/860; Bellare, Dowsley, Waters, Yilek, ePrint 2011/581; Yang et al.,
   ePrint 2020/1080; Pan, Zeng, ePrint 2023/1682; Jaeger, Tyagi, ePrint 2020/765.** [READ abstracts and
   introductions' first pages; Jaeger–Tyagi §3 definition and App. B.] The receiver side of selective opening is our
   late-corruption game: many receivers, the adversary sees ciphertexts and then opens decryption keys.
   Bellare et al. give "the first examples of IND-CPA encryption schemes that are not secure under SOA ... for
   receiver corruptions where decryption keys are revealed"; Hazay et al. build receiver security from
   non-committing encryption variants; Yang et al. treat several challenge ciphertexts per receiver; Pan and Zeng
   prove Fujisaki–Okamoto KEMs secure when "an adversary can additionally corrupt some users' secret keys" in the
   *quantum* random-oracle model, and say adaptive reprogramming "can be easily achieved by the classical ROM, but is
   very hard to achieve in the QROM". Jaeger and Tyagi's framework is for **symmetric** encryption and pseudorandom
   functions in the random-oracle or ideal-cipher model, not for KEMs; their App. B credits the standard-model
   impossibility to "the ideas of Nielsen" (Nielsen, CRYPTO 2002 [VIA Jaeger–Tyagi and Hazay et al.; not opened]).
10. **Canetti, Halevi, Katz, "A Forward-Secure Public-Key Encryption Scheme", ePrint 2003/083.** [READ §3.2.] "One
    trivial solution is to generate N independent public-/private-key pairs ... The drawback of this trivial solution
    is an N-fold increase in the sizes of the public and secret keys". A committed schedule is this scheme with the
    secret keys derived from one seed and the public key compressed to a Merkle root, at the price that a sender
    fetches a key and a path.
11. **Rabin, Thorpe, "Time-Lapse Cryptography", Harvard TR-22-06, 2006 (paperbin).** [READ abstract.] A service of
    several parties publishes a public key for a future time and later its private key, with Pedersen key generation
    and ElGamal. Key-per-time release by a committee, with a ceremony per key. Cited by the companion paper, not here.
12. **Sui Seal design document** (docs.sui.io/sui-stack/seal/design, fetched 22 Dec 2026 through a summarizing
    fetcher, so the quotations are the tool's extraction). "Users can choose any combination of one or more key
    servers and use their master public keys to encrypt data", t-out-of-n, each server independent or itself a
    committee, Boneh–Franklin on BLS12-381, keys "returned directly to the caller", and "post-quantum primitives are
    planned to be added in the future". The deployed system closest in trust shape: sender-chosen servers and
    threshold, no joint setup. It releases to one requester under a policy; ours releases publicly on an event.
13. Also opened: Kim, Lee, Park, Kim, ePrint 2024/1311 [READ abstract, §1] (dynamic threshold KEM: shares encrypted
    to each recipient's key with a proof, DDH); Campanelli et al., "Encryption to the Future", ePrint 2021/1423
    [READ abstract] (encrypting to future lottery-selected committees; far-future implies witness encryption);
    Herold's post [READ the copy in the L1 lane, requirement sentences by search].

## 2. Novelty verdict per contribution

| Contribution | Verdict | Basis |
|---|---|---|
| (i) Committed key schedules: per-event ML-KEM keys from a punctured tree under one Merkle root; seed release that is checked with hashing and is evidence; re-encryption so openers agree | **New in this setting.** Each ingredient is known: share-and-encrypt (item 2, and named "trivial" in item 4), sender-chosen thresholds over uncoordinated agents that publish one secret per period (item 1), one key pair per period as the trivial forward-secure scheme (item 10), punctured GGM trees (already cited). I found no earlier scheme that commits a schedule of post-quantum KEM keys per consensus outcome and releases seeds, and none with agreement against a malicious sender by re-encryption. | items 1, 2, 4, 10 |
| "Sender picks any formula ... across committees that never interacted" | **Known as a primitive** (distributed monotone-policy encryption, item 5; ad hoc threshold encryption, item 2). Ours is the non-compact, post-quantum-from-a-standard-KEM point of it. | items 2, 5 |
| (ii) Machine-checked agreement, secrecy, forward security, evidence | **New.** No machine-checked proof of any silent or ad hoc threshold encryption was found. | title search |
| (ii) Secrecy under corruption after the ciphertext (Theorem "late corruption") | **New as a statement, by a known technique.** Masking with a random-oracle value of the shared secret is the classical route to non-committing encryption. Reyzin et al. prove share-and-encrypt statically; Hall-Andersen et al. prove one-shot adaptive security for a sampled committee and state they cannot prove the full notion. A fully adaptive bound for the exact-threshold scheme with a loss linear in the leaves is not in what I read. | items 2, 3, 9 |
| (iii) Ticketed lanes | **New in this setting**, for a known problem. The problem and its usual answer are batched threshold encryption (item 7); a key per ticket with cover release and one-time-signature spending is a different, post-quantum answer with a release that is not constant-size. | item 7 |
| (iv) Mapping onto Herold's sketch and measuring the bandwidth gap; five ways to bind to one of two blocks | **New.** Consistent with the SoK's statement of the gap (item 8). | item 8 |
| (v) What broke (shared randomness, summed release) | Reports. I did not survey attacks on randomness reuse in multi-recipient lattice KEMs beyond what the paper cites. | |

## 3. Claims that prior work contradicts or already contains

- **§1: "This is the trivial threshold scheme ... It is usually mentioned as the baseline that a real scheme should
  beat. This paper takes it seriously."** True of the silent-threshold literature (item 4 says exactly this), but the
  scheme was taken seriously before: Reyzin et al. define and prove it, Hall-Andersen et al. build on it with
  black-box public-key encryption, and Rivest et al. describe the release-a-secret-per-period form. The sentence
  needs these three references or it reads as a priority claim over them.
- **§1: "three properties come with it that schemes with a shared key do not have. Setup is silent."** The silent
  schemes of items 3–6 and BEAST-MEV also have silent setup with compact ciphertexts; the contrast that holds is
  with *deployed* and *post-quantum concrete* schemes.
- **Abstract and requirement table: "post-quantum".** The late-corruption theorem is in the classical random-oracle
  model. Pan and Zeng (item 9) show that key-opening security in the quantum random-oracle model needs a separate
  reprogramming argument. The paper's limits section should say that the adaptive statement is not a QROM statement.
- **Comparison with Hall-Andersen et al.** The paper compares on design ("exact-threshold end of that design
  space") and gives no size. Their post-quantum ciphertext overhead is about 430 kB for any n at t ≤ n/3; ours is
  1,120·n bytes. The mempool section's bandwidth discussion should carry that crossover (n ≈ 384), with the caveats
  that theirs is a soft threshold over a sampled committee, uses an isogeny key exchange besides Kyber, and
  releases per ciphertext.
- Nothing I read contradicts the theorems.

## 4. Corrections to how the paper describes others' work

- **C1.** The pending list names "Hazay–Patra–Warinschi 2015/860, Bellare–Dowsley–Waters–Yilek 2011/581,
  Jaeger–Tyagi 2020/765" as selective-opening and adaptive-compromise work "for KEMs". Jaeger–Tyagi is about
  symmetric encryption and PRFs. For KEMs with key opening in the (quantum) random-oracle model the reference is
  Pan–Zeng 2023/1682. For several ciphertexts per receiver, Yang et al. 2020/1080.
- **C2.** "The selective-opening question does not arise for the KEM itself. A wrap masks its share with a hash of
  the shared secret, so a wrap does not commit to its share." Correct, and it is the standard argument; attach
  Nielsen 2002 (after opening it) and Hazay et al.
- **C3.** "Encrypted mempools. ... deployed and proposed designs use pairing-based threshold or identity-based
  encryption [Ferveo, TrX, FairyRing]." Add batched threshold encryption (2024/669), BEAST-MEV and the SoK.
- **C4.** "Lattice threshold schemes ... we know of no published post-quantum one with silent setup" (of threshold
  IBE). I found none either; the silent lattice schemes of items 4–6 are threshold encryption, not identity-based.
- **C5.** The earlier Ethereum proposal that the post refers to remains unread by this lane as well.

## 5. BibTeX (new entries)

```bibtex
@techreport{rivest1996timelock,
  author = {Ronald L. Rivest and Adi Shamir and David A. Wagner},
  title = {Time-lock puzzles and timed-release Crypto},
  institution = {MIT Laboratory for Computer Science},
  year = {1996},
  note = {Revised March 10, 1996},
  url = {https://people.csail.mit.edu/rivest/pubs/RSW96.pdf}
}
@techreport{rabin2006timelapse,
  author = {Michael O. Rabin and Christopher Thorpe},
  title = {Time-Lapse Cryptography},
  institution = {Harvard University},
  number = {TR-22-06},
  year = {2006}
}
@misc{mysten2026seal,
  author = {{Mysten Labs}},
  title = {Seal: Design},
  howpublished = {\url{https://docs.sui.io/sui-stack/seal/design}},
  note = {Accessed 22 December 2026},
  year = {2026}
}
@misc{canetti2003forward,
  author = {Ran Canetti and Shai Halevi and Jonathan Katz},
  title = {A Forward-Secure Public-Key Encryption Scheme},
  howpublished = {Cryptology ePrint Archive, Paper 2003/083},
  year = {2003},
  url = {https://eprint.iacr.org/2003/083}
}
@misc{bellare2011standard,
  author = {Mihir Bellare and Rafael Dowsley and Brent Waters and Scott Yilek},
  title = {Standard Security Does Not Imply Security Against Selective-Opening},
  howpublished = {Cryptology ePrint Archive, Paper 2011/581},
  year = {2011},
  url = {https://eprint.iacr.org/2011/581}
}
@misc{hazay2015selective,
  author = {Carmit Hazay and Arpita Patra and Bogdan Warinschi},
  title = {Selective Opening Security for Receivers},
  howpublished = {Cryptology ePrint Archive, Paper 2015/860},
  year = {2015},
  url = {https://eprint.iacr.org/2015/860}
}
@misc{reyzin2018turning,
  author = {Leonid Reyzin and Adam Smith and Sophia Yakoubov},
  title = {Turning HATE Into LOVE: Compact Homomorphic Ad Hoc Threshold Encryption for Scalable MPC},
  howpublished = {Cryptology ePrint Archive, Paper 2018/997},
  year = {2018},
  url = {https://eprint.iacr.org/2018/997}
}
@misc{yang2020possibility,
  author = {Rupeng Yang and Junzuo Lai and Zhengan Huang and Man Ho Au and Qiuliang Xu and Willy Susilo},
  title = {Possibility and Impossibility Results for Receiver Selective Opening Secure PKE in the Multi-Challenge Setting},
  howpublished = {Cryptology ePrint Archive, Paper 2020/1080},
  year = {2020},
  url = {https://eprint.iacr.org/2020/1080}
}
@misc{jaeger2020handling,
  author = {Joseph Jaeger and Nirvan Tyagi},
  title = {Handling Adaptive Compromise for Practical Encryption Schemes},
  howpublished = {Cryptology ePrint Archive, Paper 2020/765},
  year = {2020},
  url = {https://eprint.iacr.org/2020/765}
}
@misc{campanelli2021encryption,
  author = {Matteo Campanelli and Bernardo David and Hamidreza Khoshakhlagh and Anders Konring and Jesper Buus Nielsen},
  title = {Encryption to the Future: A Paradigm for Sending Secret Messages to Future (Anonymous) Committees},
  howpublished = {Cryptology ePrint Archive, Paper 2021/1423},
  year = {2021},
  url = {https://eprint.iacr.org/2021/1423}
}
@misc{pan2023selective,
  author = {Jiaxin Pan and Runzhi Zeng},
  title = {Selective Opening Security in the Quantum Random Oracle Model, Revisited},
  howpublished = {Cryptology ePrint Archive, Paper 2023/1682},
  year = {2023},
  url = {https://eprint.iacr.org/2023/1682}
}
@misc{kim2024dynamic,
  author = {Joon Sik Kim and Kwangsu Lee and Jong Hwan Park and Hyoseung Kim},
  title = {Dynamic Threshold Key Encapsulation with a Transparent Setup},
  howpublished = {Cryptology ePrint Archive, Paper 2024/1311},
  year = {2024},
  url = {https://eprint.iacr.org/2024/1311}
}
@misc{choudhuri2024mempool,
  author = {Arka Rai Choudhuri and Sanjam Garg and Julien Piet and Guru-Vamsi Policharla},
  title = {Mempool Privacy via Batched Threshold Encryption: Attacks and Defenses},
  howpublished = {Cryptology ePrint Archive, Paper 2024/669},
  year = {2024},
  url = {https://eprint.iacr.org/2024/669}
}
@misc{bormet2025beast,
  author = {Jan Bormet and Arka Rai Choudhuri and Sebastian Faust and Sanjam Garg and Hussien Othman and Guru-Vamsi Policharla and Ziyan Qu and Mingyuan Wang},
  title = {BEAST-MEV: Batched Threshold Encryption with Silent Setup for MEV prevention},
  howpublished = {Cryptology ePrint Archive, Paper 2025/1419},
  year = {2025},
  url = {https://eprint.iacr.org/2025/1419}
}
@misc{waters2025silent,
  author = {Brent Waters and David J. Wu},
  title = {Silent Threshold Cryptography from Pairings: Expressive Policies in the Plain Model},
  howpublished = {Cryptology ePrint Archive, Paper 2025/1547},
  year = {2025},
  url = {https://eprint.iacr.org/2025/1547}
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
@misc{passerat-palmbach2026sok,
  author = {Jonathan Passerat-Palmbach},
  title = {SoK: Encrypted Mempools Through the MEV Lens},
  howpublished = {Cryptology ePrint Archive, Paper 2026/1643},
  year = {2026},
  url = {https://eprint.iacr.org/2026/1643}
}
@misc{xuan2026listen,
  author = {Jiahao Xuan and Amin Sakzad and Ron Steinfeld and Muhammed F. Esgin},
  title = {LiSTEn: Lattice-Based Silent Threshold Encryption from Programmable Secret Sharing},
  howpublished = {Cryptology ePrint Archive, Paper 2026/3379},
  year = {2026},
  url = {https://eprint.iacr.org/2026/3379}
}
@misc{afshar2026distributed,
  author = {Abtin Afshar and Rishab Goyal and Saikumar Yadugiri},
  title = {Distributed Monotone-Policy Encryption with Silent Setup from Lattices},
  howpublished = {Cryptology ePrint Archive, Paper 2026/372},
  year = {2026},
  url = {https://eprint.iacr.org/2026/372}
}
```
