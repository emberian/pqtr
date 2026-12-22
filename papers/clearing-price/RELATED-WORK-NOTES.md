# Related work and novelty notes: "A Clearing Price Without a Book"

Literature lane, 22 December 2026. A working note, not part of the paper. Nothing in `main.tex` was changed.

Tags. **[READ §]** I opened the source for this note and read the named part. **[VIA x]** known to me only through
source x. Sources are the local ePrint mirror and `~/paperbin` unless a URL is given. Search coverage: the mirror's
title index through ePrint 2026/3410 for auction, dark pool, order book, exchange, trading, clearing, matching; the
paperbin; and the survey of item 2, which covers 22 protocol families and which I used as the map.

## 0. Pending item 8, settled

**Bogetoft et al., ePrint 2008/068** [READ §2, §3 with Fig. 3, §5]. Three statements, all in the source:
- §3: "it is secure to make the comparison results public: we want j0 to be public anyway ... Finally j0 is made
  public, as well as x_{i,j0}, y_{i,j0} for all i, i.e., the quantity each bidder said he would buy or sell at the
  market clearing price."
- Fig. 3, the ideal functionality: "On input Compare(A, B), F sends 1 to **all servers** if ..." and "On input
  Open(A), F sends the number stored in register A to **all servers**." There is no output to anyone else.
- §5: "the market clearing price was securely computed, as well as the quantity each bidder would buy/sell at that
  price."

So both readings are right about different things. The protocol *opens* each bidder's quantity at the price, and
the paper's prose calls that "made public"; the functionality delivers every opening to the three servers
(Danisco, the growers' association DKS, and the SIMAP researchers), and the ePrint does not say that anything was
published beyond them. The accurate sentence is: *the three computing parties, one of them the only buyer of beets,
learned every bidder's quantity at the clearing price.* The bidder count (1229, §5), the 4000 prices (§5), three
servers, passive security with an honest majority of servers, and the choice not to protect against cheating
bidders ("the risk of bidders cheating in this way was too small to motivate the extra cost", §3) are as the paper
says. Venue: Jutla's reference list gives "Financial Cryptography and Data Security, 13th International
Conference" (FC 2009) [VIA ePrint 2015/550 references]; I did not open the proceedings.

## 1. Closest works

1. **Chiang, David, Gama, Lebeda, "Correlated-Output Differential Privacy and Applications to Dark Pools",
   AFT 2023, ePrint 2023/943.** [READ abstract, §4.2 in full, proof of Theorem 15.] A double auction over a
   discrete price range whose outputs are "(1) a public clearing price ... from an input differentially private
   exponential mechanism, and (2) private trade outputs to each of the n clients". Orders are unit orders with one
   willingness bit per price; the trusted curator is emulated by honest-majority MPC; a liquidity provider absorbs
   the imbalance that randomized outcomes create. **This is a published double auction in which the only public
   market output is the price and every fill goes privately to its owner.** The paper cites it and describes only
   its differential-privacy motive. Differences: their price is sampled, not the equilibrium price; fills are
   randomized and need a liquidity provider; nothing is said about volume or order count being hidden as a goal,
   because noise covers it; no robustness to wrong shares; no analysis of what an exact price reveals.
2. **Arote, Saiz, Kiffer, "SoK: Privacy-Preserving Order Matching", arXiv:2610.12535 (paperbin).** [READ abstract,
   §1 first page, §6 "output" analysis with the notes to Table 6, and the appendix profiles of UpendStock,
   BlockAuction, MPCJoins, KickBucket, Corr-DP.] Its finding on outputs: "even when orders stay hidden during
   computation, the output is usually opened for execution: 15 protocols deliver it at least partly in plaintext";
   "COMMON and Corr-DP reveal clearing prices". Among its 22 families none publishes an exact clearing price alone.
   It is the survey the related-work section should lean on.
3. **Jutla, "Upending Stock-Market Structure Using Secure Multi-Party Computation", ePrint 2015/550; Jutla and
   Mishra, ePrint 2022/451.** [READ abstracts, §1, the ideal functionality and Remarks 2–4 of 2015/550; §1 of
   2022/451.] Periodic clearing-price double auctions by MPC. The functionality outputs the order counts, the
   clearing price and the filled orders with allotments. **Remark 2: "A more advanced mechanism will only reveal the
   clearing price and the volume of trade"**, with fills sent encrypted to brokers. Remark 4 warns that revealing
   the rationing fraction "does reveal to traders the remaining (possibly large) buy order" and "may leak the signal
   of informed traders". The 2022 version argues that "both price and volume are revealed which is important for
   making markets". Price-and-volume-only is therefore proposed in 2015; hiding the volume as well is not.
4. **Bogetoft et al., ePrint 2008/068.** See §0. Our search is theirs, including the reason the signs may be opened.
5. **Cartlidge, Smart, Talibi Alaoui, "MPC Joins the Dark Side", ePrint 2018/1045.** [READ §1, §2.2 related work,
   start of §3 by search.] Continuous double auction, periodic auction "that maximises volume traded" and volume
   match under 2- or 3-party MPC; inputs are masked by "a shared random value" opened to the trader. Per item 2,
   its periodic auction opens "the matched owners and quantities, then the clearing price" to the servers [VIA item
   2]. **Cartlidge et al., ePrint 2020/662** [READ abstract, §1] emulates Turquoise Plato Uncross (volume match at
   a reference price, no price formation). **da Gama et al., ePrint 2021/1549 and 2022/923** [READ abstracts;
   2022/923 §2.1 in full] do volume matching with up to 100 parties; no price formation.
6. **Budish, Cramton, Shim, "The High-Frequency Trading Arms Race", September 2013 draft (conference.nber.org,
   now in paperbin).** [READ §7.1.] Frequent batch auctions are "uniform-price sealed-bid double auctions", and
   "the exchange announces the aggregate supply and demand functions at the conclusion of each batch interval",
   likened to publishing the order book. This is the disclosure the abstract's first sentence argues against, from
   the paper that made batch auctions a standard proposal. Cite the QJE 2015 version after checking that the
   passage survived.
7. **Penumbra protocol specification, "Swap"** (protocol.penumbra.zone/main/dex/swap.html, fetched 22 Dec 2026
   through a summarizing fetcher). "Penumbra V1 provides swaps wherein the user publicly burns their input assets,
   and privately mints the output assets"; "validators sum the amounts of all swaps in the batch"; sealed-bid batch
   swaps with threshold encryption are "a future upgrade"; a batch with one swap gets "no protection". The deployed
   batch exchange closest to ours publishes each input amount, and its design target publishes batch totals.
8. **Garreta et al., "COMMON: Order Book with Privacy", ePrint 2023/1868.** [READ abstract, §1.1 by search.]
   Shielded order book where batched orders are aggregated homomorphically and a decryption committee opens the
   aggregated amounts, then clears. Publishes aggregates.
9. **Baum, David, Frederiksen, "P2DEX", ePrint 2021/283.** [READ by search only.] Outsourced MPC matching across
   ledgers with identifiable cheating; "all parties learn matching orders". **Polychroniadou, Chan, Agrawal,
   arXiv:2502.13415 (paperbin)** [READ abstract]: a single auctioneer, volume revealed "once all of it has been
   matched"; cites Asharov et al. (AAMAS 2020) for matching under fully homomorphic encryption.
10. **Arote et al., "Privacy Gaps in the Renegade Decentralized Dark Pool", arXiv:2609.27100 (paperbin).** [READ
    abstract.] "MPC-with-abort ensures correctness but not fairness: a party may learn the match result and abort
    without penalty", and repeated selective aborts reconstruct order history. Relevant to §7.1 (the value of
    walking away). **Ferreira, arXiv:2609.27402 (paperbin)** [READ abstract]: use MPC "strictly as an
    information-restriction tool" and bound what an abort reveals; same stance as the paper's opening rule, for
    single-sided revenue-optimal auctions.
11. Opened and set aside: Aly and Van Vyve, ePrint 2017/439 [READ abstract] (MPC for multi-market electricity
    auctions; the paper states which sorting results leak); Lazzaretti et al., ePrint 2024/1750 and Wang and Yaish,
    ePrint 2026/1580 [READ abstracts] (mechanism design, no privacy protocol); Américo et al., ePrint 2023/971
    [READ abstract] (a leakage framework for equities trading schedules).

Not opened, though on the paper's pending list: FuturesMEX, Zahedani et al., Cartlidge et al. FC 2022,
Constantinides–Cartlidge (Block Auction), Asharov et al., Prime Match (ePrint 2023/400). FuturesMEX and Block
Auction are described in item 2 (order book displayed; matched orders published to everyone).

## 2. Novelty verdict per contribution

| Contribution | Verdict | Basis |
|---|---|---|
| (i) Price by bisection with public signs | **Known** (Bogetoft et al. §3, same argument). The paper already says "Our search is theirs". | item 4 |
| (i) Public output is the exact price, the order count and the blank tickets: not volume, sides, or whether anything traded | **New in this setting.** Price and volume only is proposed by Jutla (Remark 2). A price-only public output with private fills exists in Chiang et al., with a randomized price. I found no protocol that publishes the exact uniform clearing price and hides the traded volume and the existence of a trade. Scope of the search: items 1–11 and the 22 families of the survey. | items 1–3 |
| (i) Orders as differences to preprocessed random orders, so that no posted string is malformed | **New in what I read.** Masking an input by a preprocessed shared random value is standard (Cartlidge et al. 2018/1045; HoneyBadgerMPC as cited). Making the mask a whole well-formed order, so that no validity proof is needed, is not in any auction paper above. A rotated random one-hot vector is also how table-lookup MPC works (one-time truth tables and its descendants); I did not survey that literature and the paper should before claiming the device. | item 5 |
| (i) Each fill under the owner's pad; tie by ticket; openings that survive f wrong or missing posts | **New in this setting** as a combination; each part is standard technique. Earlier MPC auctions open fills to the servers (items 4, 5) or publish them (item 3 main variant). | items 3–5 |
| (ii) Simulation statement | The paper's own; nothing to compare beyond item 1's Theorem 15, which is a differential-privacy statement. | |
| (iii) What the price says (with a buyer present and no bid above any ask, it is the highest bid; it does not say whether there was a trade) | **New as a stated result** in what I read. Jutla's Remark 4 and Jutla–Mishra discuss what price, volume and rationing fractions leak to informed traders, informally and for another price rule. | item 3 |
| (iv), (v) Costs | Measurements and models; no claim to assess. | |

**On a priority claim.** The paper says it makes none. One is defensible if worded narrowly: *to our knowledge the
first clearing of a batch double auction whose only public outputs are the exact uniform price and the order
count.* It must be accompanied by Chiang et al. (price-only, randomized) and Jutla's Remark 2 (price and volume).

## 3. Claims that prior work contradicts or already contains

- **§1: "If it publishes each trader's quantity at the clearing price, as a deployed secure auction did".** See §0.
  The source's functionality opens to the servers. Replace "publishes" by "opens to the computing parties".
- **Abstract, first sentence: "A batch auction that publishes one price still discloses its whole book if the price
  is computed from published totals."** Budish et al. propose exactly that publication (item 6), and Penumbra's
  design target and COMMON publish batch totals (items 7, 8). Naming them turns the sentence from a hypothetical
  into a statement about the standard design.
- **Related work: "We make no claim to be the first to release only a price."** Consistent with item 1, which should
  be named as the reason.
- Nothing I read contradicts the protocol or the leak theorem.

## 4. Corrections to how the paper describes others' work

- **C1.** Bogetoft et al.: "They then made public each bidder's quantity at the clearing price" → opened to the
  three servers (§0).
- **C2.** Chiang et al.: add that their double auction publishes only a (sampled) clearing price and returns
  outcomes privately; "we release exact outputs" then reads as the real difference.
- **C3.** Polychroniadou et al.: "They describe earlier systems that match under threshold homomorphic encryption."
  The abstract says "fully homomorphic encryption (Asharov et al., AAMAS 2020)"; I did not read far enough to
  confirm "threshold".
- **C4.** `refs.bib` entries `bogetoft2008live`, `dehoogh2015certificate`, `boneh2019fully`, `makri2021rabbit`,
  `lu2019honeybadger` have no authors. Bogetoft et al.'s author list is in the entry below.

## 5. BibTeX (new or completed entries)

```bibtex
@misc{arote2026sok,
  author = {Prerna Arote and Adrian Saiz and Lucianna Kiffer},
  title = {{SoK}: Privacy-Preserving Order Matching},
  howpublished = {arXiv:2610.12535},
  year = {2026}
}
@misc{arote2026renegade,
  author = {Prerna Arote and Adrian Saiz and Oriol Saguillo and Lucianna Kiffer},
  title = {Cryptographic Security Is Not Enough: Privacy Gaps in the {Renegade} Decentralized Dark Pool},
  howpublished = {arXiv:2609.27100},
  year = {2026}
}
@misc{ferreira2026credible,
  author = {Matheus V. X. Ferreira},
  title = {Credible Auctions via {MPC} Gadgets: Bounding Information Leakage Under Abort},
  howpublished = {arXiv:2609.27402},
  year = {2026}
}
@unpublished{budish2013hft,
  author = {Eric Budish and Peter Cramton and John Shim},
  title = {The High-Frequency Trading Arms Race: Frequent Batch Auctions as a Market Design Response},
  note = {Working paper, 17 September 2013; published in the Quarterly Journal of Economics 130(4), 2015 (published version not opened)},
  year = {2013},
  url = {https://conference.nber.org/conf_papers/f69665.pdf}
}
@misc{penumbra2026swap,
  author = {{Penumbra}},
  title = {The {Penumbra} Protocol: Swap},
  howpublished = {\url{https://protocol.penumbra.zone/main/dex/swap.html}},
  note = {Accessed 22 December 2026},
  year = {2026}
}
@misc{bogetoft2008multiparty,
  author = {Peter Bogetoft and Dan Lund Christensen and Ivan Damgard and Martin Geisler and Thomas Jakobsen and Mikkel Krøigaard and Janus Dam Nielsen and Jesper Buus Nielsen and Kurt Nielsen and Jakob Pagter and Michael Schwartzbach and Tomas Toft},
  title = {Multiparty Computation Goes Live},
  howpublished = {Cryptology ePrint Archive, Paper 2008/068},
  year = {2008},
  url = {https://eprint.iacr.org/2008/068}
}
@misc{jutla2015upending,
  author = {Charanjit S.  Jutla},
  title = {Upending Stock Market Structure Using Secure Multi-Party Computation},
  howpublished = {Cryptology ePrint Archive, Paper 2015/550},
  year = {2015},
  url = {https://eprint.iacr.org/2015/550}
}
@misc{aly2017practically,
  author = {Abdelrahaman Aly and Mathieu Van Vyve},
  title = {Practically Efficient Secure Single-Commodity Multi-Market Auctions},
  howpublished = {Cryptology ePrint Archive, Paper 2017/439},
  year = {2017},
  url = {https://eprint.iacr.org/2017/439}
}
@misc{cartlidge2018mpc,
  author = {John Cartlidge and Nigel P.  Smart and Younes Talibi Alaoui},
  title = {MPC Joins the Dark Side},
  howpublished = {Cryptology ePrint Archive, Paper 2018/1045},
  year = {2018},
  url = {https://eprint.iacr.org/2018/1045}
}
@misc{cartlidge2020multi,
  author = {John Cartlidge and Nigel P.  Smart and Younes Talibi Alaoui},
  title = {Multi-Party Computation Mechanism for Anonymous Equity Block Trading: A Secure Implementation of Turquoise Plato Uncross},
  howpublished = {Cryptology ePrint Archive, Paper 2020/662},
  year = {2020},
  url = {https://eprint.iacr.org/2020/662}
}
@misc{gama2021kicking,
  author = {Mariana Botelho da Gama and John Cartlidge and Antigoni Polychroniadou and Nigel P.  Smart and Younes Talibi Alaoui},
  title = {Kicking-the-Bucket: Fast Privacy-Preserving Trading Using Buckets},
  howpublished = {Cryptology ePrint Archive, Paper 2021/1549},
  year = {2021},
  url = {https://eprint.iacr.org/2021/1549}
}
@misc{baum2021p,
  author = {Carsten Baum and Bernardo David and Tore Frederiksen},
  title = {P2DEX: Privacy-Preserving Decentralized Cryptocurrency Exchange},
  howpublished = {Cryptology ePrint Archive, Paper 2021/283},
  year = {2021},
  url = {https://eprint.iacr.org/2021/283}
}
@misc{jutla2022improved,
  author = {Charanjit S.  Jutla and Barry Mishra},
  title = {Improved Stock Market Structure Using Cryptography},
  howpublished = {Cryptology ePrint Archive, Paper 2022/451},
  year = {2022},
  url = {https://eprint.iacr.org/2022/451}
}
@misc{gama2022all,
  author = {Mariana Botelho da Gama and John Cartlidge and Nigel P. Smart and Younes Talibi Alaoui},
  title = {All for one and one for all:  Fully decentralised privacy-preserving dark pool trading using multi-party computation},
  howpublished = {Cryptology ePrint Archive, Paper 2022/923},
  year = {2022},
  url = {https://eprint.iacr.org/2022/923}
}
@misc{garreta2023common,
  author = {Albert Garreta and Adam Gągol and Aikaterini-Panagiota Stouka and Damian Straszak and Michal Zajac},
  title = {COMMON: Order Book with Privacy},
  howpublished = {Cryptology ePrint Archive, Paper 2023/1868},
  year = {2023},
  url = {https://eprint.iacr.org/2023/1868}
}
@misc{chiang2023correlated,
  author = {James Hsin-yu Chiang and Bernardo David and Mariana Gama and Christian Janos Lebeda},
  title = {Correlated-Output Differential Privacy and Applications to Dark Pools},
  howpublished = {Cryptology ePrint Archive, Paper 2023/943},
  year = {2023},
  url = {https://eprint.iacr.org/2023/943}
}
```
