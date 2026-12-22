# Terms of "Threshold Release Without a Ceremony" (the rewrite)

A working note beside the paper, not part of it. It lists every coined or idiosyncratic term and every slogan heading
of the rewrite as it stood on 22 December, with what replaces it and where the replacement is used in the literature.
Theory names and code identifiers in typewriter font keep their spelling (`Construction_A`, `Route_M_Code`,
`sealed_lane`, `cov_lane`, `resolved_forward_secure`).

Sources for usage. Reyzin, Smith, Yakoubov, "Turning HATE into LOVE" (share-and-encrypt: encrypted shares, static
corruption). Garg et al., "Threshold encryption with silent setup", and Hall-Andersen, Simkin, Wagner (silent setup,
committee, partial decryption, reconstruction). Bellare, Hofheinz, Yilek and Hazay, Patra, Warinschi (selective
opening: the adversary "opens" keys; receiver selective opening; non-committing encryption). Boneh, Waters and Kiayias
et al. (punctured and constrained pseudorandom functions; puncturing; a cover of a set of leaves by subtree roots,
which is also the subset-cover term of broadcast encryption). Canetti, Halevi, Katz (forward security). Choudhuri et
al. (pending transaction privacy, batch). Herold's post (ticket, the blocks, the seen bitfield, threshold committee).
Buchman, Kwon, Milosevic (decide, commit, instance of consensus).

## Headings

| Was | Is |
|---|---|
| 1 The problem | 1 Introduction |
| 2 The scheme | 2 The construction |
| 3 What each step is for | 3 Design rationale |
| 4 Secrecy when corruption follows the ciphertext | 4 Secrecy under adaptive corruption after the ciphertext |
| 5 Tickets | 5 Per-ticket keys and omitted transactions |
| 6 An encrypted mempool for Ethereum | unchanged |
| 7 What is proved | 7 Formal results |
| 8 Related work | unchanged |
| 9 Limits | 9 Limitations |
| paragraphs Commit, Seal, Release, Open, Resolve | Key schedule and commitment, Encryption, Release, Decryption, Decisions and puncturing |
| A schedule under one root | A key schedule under one Merkle root |
| Coins from K, and re-encryption | Derandomized encryption and the re-encryption check |
| One leaf for member, event, seed and key | Accountability of releases |
| A tree that can be punctured | Forward secrecy by puncturing |
| One KEM ciphertext per member | The cost of one KEM ciphertext per member |
| What the adversary may open | Adversary and admissible corruptions |
| Why IND-CPA suffices here | Non-committing encrypted shares |
| Corruption and the tree | Corruption of tree nodes |
| What one key per event gives away | Omitted transactions under one key per event |
| One holder per ticket | Exclusive reservation of a ticket |
| The problem as posed; The mapping; Which requirements are met | Herold's proposal; Instantiation; Requirements |
| Moving the bytes: private key delivery | Private key delivery |
| Two blocks in one slot | Equivocating proposers |
| When a member may release | Release timing |
| One secret per period, without coordination | Timed release by independent agents |
| Corruption after the ciphertext (related work) | Selective opening |
| Transactions that a block left out | Pending transaction privacy |
| What is new | Novelty |
| Silent is not offline | Key distribution |
| Records are assumed authentic | Authenticity of commitments |
| Release timing and private decryption | Release timing and collusion |
| What the secrecy proofs are about | Scope of the secrecy proofs |
| Keys that decapsulate | Keys that decapsulate before release |
| B.1: Four rules, three of which were missing at first; What remains by design; Outside the statements | Four rules and the attacks that motivate them; Remaining limitations; Not covered by the statements |
| B.2 Release to a recipient, and branches; Branch sealing | Release to a recipient, and one payload per outcome; Encryption per outcome |
| B.4: Costs elsewhere; Receipts; Rows | Other costs; Grant certificates; Key rows |
| B.5: Failures that are told apart; Per slot; What is not established for private delivery | Attributing a failed decryption; Bandwidth per slot; Open questions for private delivery |
| Result titles: openers agree; an excluded ticket stays sealed | consistent decryption; confidentiality of an excluded ticket |

## Terms

| Was | Is | Usage |
|---|---|---|
| ceremony (requirement "No ceremony") | "silent setup": no distributed key generation or other joint setup among the members. The title's word is explained by this sentence in the introduction | Garg et al.; Hall-Andersen et al.; the abstract's "no joint setup" |
| seal, sealed to, stays sealed | encrypt, encrypted to, remains confidential | ordinary usage |
| open a bid, the body, K; opener; "Open" | decrypt, recover K; decryptor; "Decryption" | ordinary usage. "Opened" atoms of the secrecy games stay: that is the selective-opening term (Bellare et al.; Hazay et al.), and it is defined in Section 4. "Opening" a Merkle leaf or a shared value stays as the standard term |
| wrap | encrypted share | Reyzin et al. (share-and-encrypt) |
| roster | committee (a list of members with one tag, chosen by the sender) | the abstract; Hall-Andersen et al. |
| lane | instance (the set of tags that differ only in the outcome, of which at most one occurs) | an instance of consensus decides one value: Tendermint, Paxos literature. The locale "instances" of the Isabelle development are called interpretations |
| resolve a lane, resolver, resolution | an instance is decided; decision source; decision | Tendermint ("decide") |
| master | master secret | the abstract |
| schedule | key schedule | the subtitle and the abstract |
| record (56 bytes) | commitment | the abstract's "Merkle commitment to the key schedule" |
| convict a member | be evidence against a member; attribute | accountability literature ("evidence of misbehaviour") |
| duplicate slot (evidence kind) | duplicate leaf | avoids the clash with Ethereum slots |
| cell | submission | ordinary usage |
| receipt | grant certificate | quorum certificate |
| freeze height | cutoff height | ordinary usage |
| signed holding; holding rule | possession statement; possession threshold | ordinary usage |
| bindings (for two blocks in one slot) | countermeasures | ordinary usage |
| branch, branch sealing, a branch that lost | outcome, encryption per outcome, an outcome that was not decided | |
| test (a distinguisher) | distinguisher | ordinary usage; "test" now means a software test only |
| late corruption | corruption after the ciphertext; adaptive corruption | the abstract |
| the price is size; the scheme pays | the cost is ciphertext size; the construction uses | |
| heavy node (figure) | the node drawn with a thick border | |
| a tag "names" an event; the adversary "names" a ticket | identifies; chooses | |
| spoiled share | malformed share | |
| the envelope (Section 7) | the decryption procedure | |
| "silent is not offline", "erasure is a property of memory, not of the data structure", "a released key names nobody" | stated literally | STYLE: no aphorisms |

## Coined terms that stay, each defined at first use

- **tag**, **atom**, **policy**: a 41-byte identifier of an event; a pair of a member and a tag; a monotone formula of
  threshold gates over atoms. "Atom" is the usual word for the variables of a monotone formula.
- **release**: the message by which a member publishes a seed. Timed-release encryption has the word (Rivest, Shamir,
  Wagner; Rabin and Thorpe).
- **pad**: the one-time mask of an encrypted share.
- **ticket**: Herold's term for a reserved position in a block; **ticketed tag**, **holder**, **grant**,
  **acknowledger** are defined in Section 5 on top of it.
- **cover**: the smallest set of tree nodes whose leaves are exactly a given set. It is the subset-cover notion of
  broadcast encryption; no local copy of that paper was at hand, so the text defines the term and cites nothing for it.
- **key schedule**, **decision source**, **possession statement**, **delivery**, **row**, **mint**: names of objects
  of the construction, each defined where it is introduced. "Mint" is the e-cash term.
- **the tree's terms**: a shorthand for a sum of advantages, defined in Result 3.

## Not changed

The title. Its word "ceremony" is now explained in the first section. The subtitle has no coined term.
