# Sparse one-shot dealing

2026-12-21. Prototype lane, part 2 of `research/sampled-dealing`. Nothing here is audited or proved.

**Tags.**
- `[READ file, lines a–b of N]`: I read those lines in this lane.
- `[RAN x]`: output of a command or script in this directory; the saved output is named.
- `[INFERRED]`: my reasoning or arithmetic, checked by nobody.

NR is the negatives-revisited report (§4, §8.2). L14 is the beyond-n² lane report and its `cost_beyond_n2.py`. "Flat" means every validator deals, as `crates/pqtr-mpc` does today.

**Symbols.** n validators, f = ⌊(n−1)/3⌋ corrupt. g dealers per batch (expected, when a lottery picks them). t_D bounds the corrupt dealers except with probability 2⁻⁴⁰. A run of g dealings yields g − t_D sharings by extraction.

---

## 0. Verdict

1. **The dealing layer works without the dealer.** Each dealer speaks once: sealed shares to every validator, one Merkle root on the chain under its lottery ticket and a one-time signature. Every fault a dealer can commit is then decided from the chain and from keys that recipients reveal. No dealer is replayed. Built in `src/dealing.rs`; run at n = 2,000 and n = 4,000 with a real lottery draw of about 400 dealers `[RAN results/real_size.out]`.
2. **Bytes: it pays under packing and not in the protocol as built.**
   - In L14's packed model, sparse dealing is level with flat at n = 2,000 and ahead beyond: 562 B against 726 B per validator per key at n = 4,000, 250 against 920 at 10⁴, 74 against 7,514 at 10⁵ (private lottery, expected 400 dealers, day-sized batch) `[RAN model/cost.out §4]`.
   - If the corrupt winners of the lottery stay silent, which nobody can see, the yield falls and those figures become 904 (n = 2,000), 1,021, 449 and 105. Flat is then cheaper up to somewhere between n = 4,000 and 10⁴. An expected 800 dealers halves that damage (678, 743, 341, 102).
   - In the unpacked protocol that `crates/pqtr-mpc` implements, sparse dealing costs about a quarter more per key at large batches (26.9 kB against 21.9 kB at n = 2,000, 1,536 keys). It deals 2.1 elements per extracted sharing where flat deals 1.5, and the square shares and the public-key opening are unchanged `[RAN cost.out §3]`.
3. **The control fails as written.** Bytes per validator per key rise from n = 2,000 to n = 4,000 by 3.2 % (public seats) or 4.5 % (private lottery) in the packed model, and double in the unpacked protocol. The cause is the share field: GF(3329) has 3,328 nonzero points, so n = 4,000 needs GF(3329²) and every share doubles. On either side of that step the sparse figures do not rise (§5.3).
4. **The lottery is built and is not the open problem.** The indexed VRF of eprint 2022/993 is in `src/lottery.rs`, with a hash-based one-time signature in place of the paper's Falcon. A ticket is 681 B at 2¹⁸ indices; with the signature a dealer's chain post is 2.9 kB `[RAN results/lottery_bench.out]`.
5. **A private lottery's random dealer count breaks nothing here. It costs yield** (§6). Privacy needs one inequality, corrupt dealings ≤ t_D, and t_D is set from the corrupt winners' upper tail alone. This differs from the attestation case in `thresholds-and-overlap.md` §4.5, where honest seats count against safety.
6. **Which adversary** (§7). The private lottery keeps privacy against an adaptive adversary with erasures, and against one that corrupts a dealer on sight and removes its message; the second can stop about 11 runs in total at n = 2,000. Public sortition and a roster certified ahead give no privacy against any adaptive adversary with a budget above 200 corruptions. The two-stage lottery of eprint 2026/919 gets its smaller t_D by assuming every honest winner's post is counted, which puts privacy on a delivery assumption.

Three corrections to NR §8.2 `[RAN cost.out §1]`:
- t_D = 202 of 400 was a binomial with 400 trials. Exactly: 194–202 for 400 public seats without replacement (n = 2,000 to 10⁵), and 210–222 for a private lottery with an expected 400 winners.
- "198 outputs per 400 dealings" is 178–190 with the private lottery when every winner posts, and 45–57 when the corrupt winners do not.
- "Flat or better from n ≈ 2,000" holds only if all winners post. NR's sparse column also left the per-link cost at L14's 32 B; a sealed, Merkle-pathed message costs 404 B (n = 2,000) to 436 B (n = 4,000) per link per batch as built.

---

## 1. What the built protocol does, and what sparse dealing replaces

`crates/pqtr-mpc` `[READ src/protocol.rs, lines 1–1428 of 1,534, working tree; src/sharing.rs, lines 1–110 of 283; src/ext.rs, lines 1–24 and 195–245 of 351; src/lib.rs, 285 of 285; src/pool.rs, lines 1–60 of 265; docs/reports/pqtr-mpc-fix.md, 203 of 203; docs/reports/pqtr-mpc-improve.md, lines 1–200 of 340; docs/mpc-design-alternatives.md, lines 1–70 of 129]`:

| Step | As built | All-to-all? |
|---|---|---|
| Deal | every active validator sends every other its evaluations of random degree-f polynomials (and 22 rows of zero-secret degree-2f ones); each recipient applies a k × m Vandermonde matrix, k = m − (corrupt bound) | yes: n(n−1) messages per session, each with a Merkle path under a signed round root |
| Pair seeds | a 22-element seed per unordered pair rides in the deal | yes: n(n−1)/2 per session |
| Square | 2f+1 basis members send λ·x² plus a pairwise mask to each row's collector; collectors rotate over all members | (2f+1)·n messages per session |
| Announce | each collector posts y = x(0)² | chain |
| Coin | every party commits and reveals 32 bytes | chain, 2n posts |
| Check | every party posts three GF(3329¹¹) values: blinded random combinations of its extracted rows (degree ≤ f), of the zero rows (degree ≤ 2f, zero at 0) and of x² − y | chain, n posts |
| Dispute | on any failure the batch is discarded, every party publishes seed, inbox and outbox, and everyone replays everyone | chain |
| Open | every party posts 768 t̂ coefficients per key; Reed–Solomon decoded | chain, n posts per key |

The crate is unpacked and caps n at 3,328 (`Params::new`). Packing is not built; `pqtr-mpc-improve.md` §5.1 lists three mechanisms it still needs.

Sparse dealing replaces the Deal row and the dealers' part of the Dispute row. What it does to the other rows is in §8.

---

## 2. The protocol

`[RAN src/dealing.rs, src/lottery.rs]` unless marked.

**Per epoch.**
- Every validator registers a lottery key: the root of a Merkle tree with one leaf per batch index (32 B). Registration precedes every beacon value the key will meet.
- Every ordered pair (dealer, recipient) has a key per batch, and both members are bound to a commitment to it (the dealer's "key book"). **This setup is a stand-in in the prototype**: the harness derives pair keys from one value and builds the book for the batch in hand. §9 says what a real setup needs.

**Per batch.**
1. A beacon value fixes the lottery input. Validator v holds the ticket (y, authentication path) for this batch's index; it wins if H(y, input) is below a threshold set for an expected g winners.
2. A winner deals. For each recipient it evaluates `chunks` random degree-f polynomials and `reps` blinds, seals the evaluations under the pair key (commitment to the key, ChaCha20-Poly1305: `pqtr_core::body`), and builds a Merkle tree over the n sealed bodies. It posts (ticket, root, one-time signature on the root) and sends each recipient its body and path. Before the first byte leaves it erases the polynomials, the batch's pair keys and the one-time signing seed. What it still holds is the sealed bodies, which anyone may see.
3. The chain's posting window closes. The accepted dealings are the first post of each validator that carries that validator's valid winning ticket for this index and a valid signature (`dealing::accepted`).
4. Complaints (§3), then the degree check with coins from a beacon value fixed after the window (§3), then extraction.
5. Extraction: with m dealings left and t the bound on corrupt ones among them, every recipient applies the (m − t) × m matrix M[r][j] = (j+1)ʳ over GF(3329) to its column of shares, chunk by chunk.

**Why that matrix.** Any m − t columns of a Vandermonde matrix on distinct points are independent, so the honest dealers' columns have full row rank and the outputs are uniform whatever the corrupt dealers chose, including after seeing honest roots. Its entries lie in GF(3329), so one extraction step is a multiplication by a 12-bit scalar in either share field, and rank does not change in the extension. It needs m ≤ 3,328 dealers, which is no constraint at g ≈ 400.
- `[RAN test extraction_hides_outputs_from_t_d_dealers_exact_rank]` At 400 dealers, 202 corrupt, 198 outputs: for six corrupt sets the honest columns have rank 198, and rank 197 once one more dealer is corrupt. At 8 dealers and 3 corrupt: all 256 corrupt sets.
- `[RAN test extraction_with_recipient_shares_joint_rank_exhaustive]` n = 7, f = 2, five dealers, t_D = 2: for every choice of corrupt dealers and corrupt recipients, the three output secrets are linearly independent of everything the adversary holds of the honest dealings. With three corrupt dealers exactly one combination of the outputs is determined.
- `[RAN test check_values_reveal_nothing_about_dealt_secrets_exact_rank]` One honest dealer, n = 7, f = 2: given f recipients' shares of everything and every recipient's posted check value, the dealt secrets are still independent of the view. Without the blind one combination of them is fixed. For several dealers and repetitions the same holds by one blind per dealer per repetition `[INFERRED]`.

**Field for n = 4,000.** GF(3329²) = GF(3329)[u]/(u² − 3); 3 is a non-residue `[RAN test three_is_a_non_residue]`. It has 11,082,240 nonzero points. Shares are 24 bits. Secrets that must be ML-KEM coefficients stay in GF(3329) by the argument L14 §1.3 gives for square-root bits; I did not re-run that. Mixed points (polynomials over GF(3329), some validators at extension points) do not work: an extension-point share is two equations over GF(3329), so f such holders see 2f equations on f randomizers `[INFERRED]`.

---

## 3. The dealing checks for a sampled dealer set, and attribution

A dealer's commitment is its transcript. Opening it needs only what recipients hold.

| Fault | How it is found | Who is named, from what |
|---|---|---|
| A recipient's body is missing or does not open under the root | the recipient complains; the committed body and its path are posted by the dealer or by anyone who holds it | the dealer, if the body never appears (`Unavailable`); nobody, if it does |
| The committed body is not a well-formed payload under the committed pair key (garbage, wrong key, non-canonical field elements) | the recipient reveals that one pair key; everyone opens the committed body | the dealer (`BadBody`) if it does not open; the recipient (`FalseComplaint`) if it does |
| A dealt polynomial has degree above f | degree check, below | the dealer (`Undecodable`) |
| One recipient's committed share is off its polynomial | degree check; the position is located by decoding; that recipient reveals the pair key | the dealer (`OffPolynomial`) if the committed share gives the value the recipient posted; the recipient (`LiedInCheck`) if not |
| A recipient posts a wrong check value, or values that do not add up, or nothing | the same decoding, or a sum test | the recipient |

**The degree check.**
- Coins after commitments: per dealer and repetition, coefficients γ are hashed from a beacon value later than every root, the session, the dealer and its root.
- Each recipient i posts, for each of `reps` repetitions, V_i = Σ_dealers (blind_d(x_i) + Σ_c γ_{d,c} · share_{d,c}(x_i)). That is one post of 18–19 B per validator per batch.
- Pass: for every repetition the posted values lie on one polynomial of degree ≤ f. Honest recipients are at least 2f + 1 and alone determine it, so corrupt recipients cannot repair a failure.
- Soundness `[INFERRED]`: if some committed sharing, restricted to honest recipients, is not of degree ≤ f, each repetition passes with probability at most 1/|E|. `reps` is 11 over GF(3329) and 6 over GF(3329²): 2⁻¹²⁸·⁷ and 2⁻¹⁴⁰. `pqtr-mpc` gets the same bound from one GF(3329¹¹) value.
- `[RAN test cancelling_errors_are_caught_by_the_random_coefficients]` Two sharings with opposite degree-(f+1) terms, which a plain sum would pass, are caught.

**On failure: escalate once.** Every recipient posts its `reps` values per dealer. Then, per dealer:
- if a recipient's per-dealer values do not sum to what it posted before, it is named;
- the dealer's vector is tested against the code, and if it fails, Reed–Solomon decoded (Berlekamp–Massey on syndromes, `src/code.rs`). At most f recipients are corrupt and the radius is f, so an honest dealer's vector always decodes and its off positions are all corrupt recipients;
- each off position is settled by that recipient revealing the pair key. A recipient that refuses is named; an honest one can always comply, since it would have complained earlier if its body did not open `[INFERRED; the refusal case is not in the code]`;
- a vector beyond the radius convicts the dealer.

**Which faults leave the bound.** A fault proved by an opened commitment (bad body, off-polynomial share, undecodable dealing) shows the dealer was corrupt when it dealt, so it leaves both the dealer set and t_D, and the yield is unchanged. An unanswered complaint drops the dealing and leaves t_D where it was: against an adversary that removes messages the silent dealer may have been honest. `Unavailability::CostsYieldOnly` is that rule; `CountsAsCorrupt` is sound only under synchrony with static corruption `[INFERRED]`.

**Differences from the built check** `[INFERRED]`.
- It is applied to each dealer's dealt sharings before extraction, not to extracted rows, so that a failure points at a dealer without a replay. The price is `reps` blind sharings per dealer in place of 11 extracted rows per session: 6.6 kB per validator per batch at g = 400.
- The coin is a chain beacon value. No party commits or reveals a coin.
- The dealer-side replay is gone. A replay of the recipients' later rounds (square shares) is still possible, because a discarded batch can be opened completely: recipients reveal the batch's pair keys and every dealing is then determined by its commitment.

**The zero-secret degree-2f blind of the square check** cannot be dealt and checked this way: at degree 2f the code has redundancy f and decoding locates only f/2 errors. Built from degree-f sharings instead, o(X) = Σ_{j=1..f} Xʲ·a_j(X) has degree ≤ 2f, vanishes at 0, and keeps f degrees of freedom on the honest recipients' values given the f corrupt shares of every a_j, which is all a blind of that shape can have `[RAN test degree_2f_zero_blind_from_degree_f_rows_exact_rank]`. A two-sharing shortcut (X·a + X^f·b) keeps only two, and the same test shows it. Cost: f extracted sharings per blind element, charged in §5.

**Complaint limits** `[INFERRED, not built]`. A "missing" complaint is not provable either way. Under synchrony a recipient that complains about more than t_D dealers is lying, and a dealer that more than f recipients complain about is corrupt. That bounds the bodies a griefing coalition can force onto the chain at f·t_D per batch.

---

## 4. Tests

All `[RAN]`. Fast suite: `cargo test --offline -p sparse` from `research/sampled-dealing`: 22 passed, 3 ignored (`results/tests.out`). Real sizes: `cargo test --offline --release -p sparse -- --ignored --nocapture --test-threads=1 real_size`: 3 passed (`results/real_size.out`).

| Test | What it shows |
|---|---|
| `honest_run_extracts_degree_f_sharings` | both fields; nothing dropped or named; every extracted row is a degree-f sharing; the extracted secrets are distinct |
| `wrong_degree_dealer_is_named_from_public_data` | a degree-(f+1) sharing, in a chunk or in a blind, convicts exactly that dealer; a proven fault leaves the bound, so the yield is unchanged |
| `bad_share_dealer_is_named_from_public_data` | off-polynomial committed share; garbage body; body under the wrong key; non-canonical payload; body withheld and never produced: each names exactly the dealer. A withheld body that is produced on complaint names nobody and the recipient gets its share |
| `lying_recipients_are_named_and_cannot_drop_an_honest_dealer` | f = 4 recipients deviating in four ways: each is named, no dealer is dropped, the yield is unchanged |
| `mixed_deviations_blame_only_the_deviators` | 40 deterministic trials with up to t_D deviating dealers and up to f deviating recipients at once: no honest dealer dropped, no honest recipient named, every deviation either caught or confined to a named recipient, every honest recipient holds consistent rows |
| `only_first_signed_winning_posts_count` | a loser's post, a forged root, a ticket under another name, a second post, a ticket for another index: none counts |
| `extraction_…exact_rank`, `…joint_rank_exhaustive`, `check_values_reveal_nothing_…`, `degree_2f_zero_blind_…` | §2, §3 |
| `ivrf_*` (4), `code_checks_and_locates_errors`, field and tail tests | the lottery of eprint 2022/993, the decoder, GF(3329²), exact binomial and hypergeometric tails |
| `real_size_n2000_lottery_faults_named` | n = 2,000, GF(3329): 414 winners of an expected 400, t_D = 210; four bad dealers (wrong degree, off share, garbage body, withheld body) and two lying recipients, each named; 1,624 sharings extracted; checks and extraction 3–11 s on 8 threads of a shared machine |
| `real_size_n4000_lottery_faults_named` | n = 4,000, GF(3329²): 400 winners, t_D = 217; the same six faults named; 1,456 sharings extracted; 9–12 s |
| `real_size_bytes_per_validator_do_not_rise_with_n` | §5.3 |

**Mutations** `[RAN results/mutations.out]`. Each change was applied alone to `src/dealing.rs` and the fast suite run:

| Mutation | Failing tests |
|---|---|
| degree check skipped | 4 |
| lottery win not checked | `only_first_signed_winning_posts_count` |
| one-time signature not checked | `only_first_signed_winning_posts_count` |
| off position blamed on the recipient without opening | `bad_share…`, `mixed…` |
| off position blamed on the dealer without opening | `lying_recipients…`, `mixed…` |
| a false bad-body complaint drops the dealer | `lying_recipients…`, `mixed…` |
| unanswered complaint ignored | `bad_share…`, `mixed…` |
| blinds left out of the check | `wrong_degree…`, `mixed…` |
| check coefficients all one | none at first; `cancelling_errors…` was added and catches it |
| an unavailable dealer always counted as corrupt | `bad_share…` |

Not mutated: `src/lottery.rs`, `src/code.rs`.

---

## 5. Costs

`[RAN model/cost.py → model/cost.out]`. Metric: bytes sent, averaged per validator, per key, which is the metric of `docs/MPC_BENCH.md`. Chain downloads are in §8.

**What is measured and what is not.**
- The unpacked payload model reproduces all eight rows of `docs/MPC_BENCH.txt` to within 0.07 %.
- The sparse dealing terms reproduce the crate's byte counters at n = 2,000 and 4,000 to three decimals (cost.out §7).
- The flat design's per-message Merkle paths and signed round roots are read from the working tree of `protocol.rs` (`msg_wire_bytes`, `PostBody::Root`), which another lane is changing. They are not in the measured figures.
- Everything packed is L14's model with its unmeasured constants (active factor 2, 12 rounds, 32 B link header), reproduced here to within 1 % of L14's and NR's printed numbers.

### 5.1 Unpacked, as built

Per validator per key. Dealers by private lottery, expected 400, all winners posting.

| n | keys per session | flat: payload | flat: with paths and roots | sparse | sparse, corrupt winners silent |
|---|---|---|---|---|---|
| 2,000 | 8 | 25.7 kB | 174.9 kB | 60.9 kB | 78.0 kB |
| 2,000 | 64 | 21.7 kB | 40.3 kB | 31.0 kB | 53.9 kB |
| 2,000 | 1,536 | 21.1 kB | 21.9 kB | 26.9 kB | 50.6 kB |
| 4,000 | 8 | 52.9 kB | 377.1 kB | 94.5 kB | 151.4 kB |
| 4,000 | 64 | 43.6 kB | 84.1 kB | 59.9 kB | 117.9 kB |
| 4,000 | 1,536 | 42.3 kB | 44.0 kB | 55.1 kB | 113.3 kB |
| 10⁵ | 1,536 | 43.6 kB | 103.1 kB | 57.1 kB | 126.5 kB |

- On payload alone flat is cheaper at every batch size.
- Sparse is cheaper only against the built protocol's per-session link costs (each validator sends n deal messages with a Merkle path each): up to about 128 keys per session at n = 2,000–4,000, 512 at 10⁴, 4,096 at 10⁵. `mpc-design-alternatives.md` §3 proposes removing those paths from the honest path of the flat design; if that is built, the unpacked case for sparse dealing in bytes is gone.
- What sparse dealing gives the unpacked protocol is not bytes. Each validator hears dealings from g parties and not from n; dealers hold nothing; the dealer side of the dispute needs no replay.

### 5.2 Packed (L14's model), 7,200 keys per batch

| n | share bits | flat | sparse as in NR | sparse, exact public seats, L14's 32 B per link | sparse, private lottery, per-link cost as built | the same, corrupt winners silent |
|---|---|---|---|---|---|---|
| 100 | 12 | 8,205 B | pointless: 400 dealers would be everyone | | | |
| 2,000 | 12 | 553 B | 509 B | 494 B | 538 B | 904 B |
| 4,000 | 24 | 726 B | 523 B | 509 B | 562 B | 1,021 B |
| 10⁴ | 24 | 920 B | 220 B | 210 B | 250 B | 449 B |
| 10⁵ | 24 | 7,514 B | 48 B | 40 B | 74 B | 105 B |

Expected number of dealers, private lottery, all posting / corrupt winners silent:

| n | flat | g = 200 | 400 | 800 | 1,600 |
|---|---|---|---|---|---|
| 2,000 | 553 | 618 / 3,430 | 538 / 904 | 518 / 678 | 535 / 603 |
| 4,000 | 726 | 643 / 5,147 | 562 / 1,021 | 542 / 743 | 567 / 669 |
| 10⁴ | 920 | 276 / 4,118 | 250 / 449 | 261 / 341 | 308 / 334 |
| 10⁵ | 7,514 | 65 / 1,548 | 74 / 105 | 105 / 102 | 172 / 139 |

- **g ≈ 800 is the better default than 400.** It costs a few percent when everyone posts and removes most of the silence penalty.
- The flat design does not have a silent column: a validator that does not deal is seen not to and leaves the bound.
- Smaller batches favour sparse more, because flat's per-batch n² terms are spread over fewer keys: at 1,536 keys, 625 B against 1,025 B at n = 2,000 and 656 against 1,806 at n = 4,000.
- These figures keep L14's active factor 2 on the dealing payload. The built check costs only the blinds and the per-link overhead, both already counted; without the factor, g = 800 gives 387 B (n = 2,000) and 403 B (n = 4,000) when all post.

### 5.3 The control

*Bytes per validator per key do not rise from n = 2,000 to n = 4,000.*

| | n = 2,000 | n = 4,000 | |
|---|---|---|---|
| packed, flat | 553 B | 726 B | +31 % |
| packed, sparse, public seats | 494 B | 509 B | **+3.2 %, fails** |
| packed, sparse, private lottery | 538 B | 562 B | **+4.5 %, fails** |
| unpacked, sparse, 1,536 keys | 26.9 kB | 55.1 kB | **×2.05, fails** |
| unpacked, flat, 1,536 keys | 21.9 kB | 44.0 kB | ×2.01 |

`[RAN cost.out §6]`

- The cause is one step: shares are 12 bits while the evaluation points fit in GF(3329) (n ≤ 3,328 unpacked; n ≤ 2,851 packed, where slots need points too) and 24 bits beyond.
- On each side of the step the packed sparse figures fall as n grows: 538 → 397 from n = 2,000 to 2,800; 743 → 562 → 297 → 250 from 2,900 to 4,000, 8,000, 10⁴. In 24-bit shares they are back below the n = 2,000 figure from n = 4,220. These are asserted in `cost.py`, together with sparse(4,000) ≤ 1.05 · sparse(2,000) and flat(4,000) > 1.25 · flat(2,000).
- Unpacked at equal share width, what still rises with n is small and bounded: t_D (210 → 217, limit 222 as n grows), one Merkle level per message, and the f extracted sharings per element of the square-check blind. With t_D held at its limit, `cost.py` asserts that dealing bytes per validator per key are equal at n = 2,000, 4,000 and 8,000.
- **Measured in the crate** `[RAN results/real_size.out, test real_size_bytes_per_validator_do_not_rise_with_n]`, 400 dealers, 198 outputs per chunk, 8 chunks, bytes per validator per extracted sharing:

| | sealed shares | Merkle paths | dealer posts | check posts | total |
|---|---|---|---|---|---|
| n = 2,000, GF(3329) | 19.444 | 89.899 | 0.289 | 0.011 | 109.643 |
| n = 2,000, GF(3329²) | 22.727 | 89.899 | 0.289 | 0.012 | 112.927 |
| n = 4,000, GF(3329²) | 22.727 | 97.980 | 0.144 | 0.012 | 120.863 |

  In one field the sealed shares cost each validator exactly the same at both sizes. The 7.9 B difference is one more Merkle level on each of 400 messages, spread over 1,584 sharings; a real batch has thousands of chunks, and the path term goes to zero per sharing. At 8 chunks the per-message overhead dominates everything, which is why this table is not a per-key cost.

So the claim that survives is narrower than the control: per-validator bytes are flat or falling in n within a share field, and the step at 3,328 is paid once, by flat and sparse alike.

### 5.4 One dealer set per batch, or a fresh set per run

`[RAN cost.out §3, §4; INFERRED for exposure]`

| | one set per batch | fresh set per run |
|---|---|---|
| packed, n = 2,000 / 4,000, per validator per key | 538 B / 562 B | 41.8 kB / 24.1 kB |
| why | one seal, one path, one post per dealer per batch | the 3 B share of each run carries its own 48 B seal, its path and its post |
| a bad sample (2⁻⁴⁰) exposes | the whole batch | one run; but a batch has 972–1,831 runs, so the batch's failure probability is 2⁻²⁹ to 2⁻³⁰ unless t_D is raised |
| adaptive adversary | sees each dealer once, after its message | the same |
| a briber buys | t_D + 1 dealers for all keys of the batch | t_D + 1 dealers per run |
| dealer's upload | n bodies: about 13 MB per dealer at n = 4,000 packed; 621 MB unpacked at 1,536 keys | small |

One set per batch is the only affordable choice, and it is also better on the union bound. Its two costs are the value at risk in one sample, and the length of the one message: erasure has to be complete before the first byte leaves, because the first recipient or the chain post identifies the dealer while the upload is still running. The sealed bodies are safe to hold and to relay; they could travel by gossip.

---

## 6. The sample, exactly

`[RAN cost.out §1]`

| n | public sortition, 400 seats: t_D, outputs | private lottery, expected 400: t_D | outputs, all post | outputs, corrupt silent | P[a run yields nothing], corrupt silent |
|---|---|---|---|---|---|
| 2,000 | 194, 206 | 210 | 190 | 57 | 2⁻¹⁴·⁷ |
| 4,000 | 198, 202 | 217 | 183 | 50 | 2⁻¹⁰·⁸ |
| 10⁴ | 200, 200 | 220 | 180 | 47 | 2⁻⁹·⁴ |
| 10⁵ | 202, 198 | 222 | 178 | 45 | 2⁻⁸·⁵ |

With an expected 800: t_D = 357–389, 411–443 outputs when all post, 144–177 under silence, and a run yields nothing with probability 2⁻⁷⁸ (n = 2,000) to 2⁻³⁵ (10⁵).

**Do random seat counts break anything?** No `[INFERRED]`.
- In attestation two certificates need honest + 2·corrupt ≥ 2T seats, so a random number of honest seats moves the safety margin. Here no threshold is compared with the number of dealers. Privacy is "at most t_D of the accepted dealings were made by corrupt validators", and the count of corrupt winners is Bin(f, g/n) whatever the honest count is.
- Which dealings count is one set for everyone, fixed by the chain, with one post per validator. There is nothing to split.
- An adversary that delays or censors honest dealers' posts lowers the yield and cannot touch privacy, because t_D is an absolute number and not a fraction of what arrived.
- What is lost is yield, in three ways: t_D is 16–20 larger than for exact seats; the yield of a run is random; and silent corrupt winners are invisible, so they stay in the bound. A run that yields nothing is public and is simply run again; the adversary learned f shares of sharings that are then discarded.

**A repair I rejected.** Bounding the corrupt posters by (posts seen) − (2⁻⁴⁰ lower quantile of honest winners) triples the yield under silence (169 outputs in place of 57 at n = 2,000). It makes privacy depend on every honest winner's post being counted in time.

**Degradation of the sample.** With t_D = 210 at n = 2,000, log₂ P[more than t_D corrupt winners] is −96 at φ = 0.25, −40 at 1/3, −17 at 0.40, −7 at 0.45 `[RAN, inline; the tail function of cost.py]`. For a static adversary this is never the binding failure, since the degree-f sharing is already open at φ > 1/3.

**What exceeding t_D gives** `[INFERRED]`. Each dealing known beyond t_D fixes one linear relation among a chunk's outputs. In key generation the squares y = x² are public, so each x is known up to sign, and one relation over GF(3329) is worth up to 11.7 bits of that chunk's sign bits, in every chunk of the batch. It is a break, not a nibble.

---

## 7. The lottery, and which adversary each selection method survives

### 7.1 What is built

`[READ eprint 2022/993, lines 468–560, 580–900, 1067–1100, 1200–1260, 1340–1470 of 1,831 of the extracted text]`; `[RAN src/lottery.rs, results/lottery_bench.out]`.

- The paper's construction (Sec. 3.1–3.2): per index i a secret x_{i,0} from a forward-secure generator, a chain x_{i,j+1} = H(x_{i,j}), a leaf H(x_{i,t−1}, pk_i) binding a signature key, a Merkle root as public key. Evaluation at (i, j) on input μ returns v = H(y, μ) with y = H^{t−1−j}(x_{i,0}) and the proof (y, pk_i, path). Its security statements: uniqueness from collision resistance (Thm 5.1), pseudorandomness for indices not yet queried (Thm 5.2), forward-secure unforgeability (Thm 5.3), and unbiasability when the input is random after the key is fixed (Thm 5.4).
- The paper registers the root d rounds before the epoch and allows one root per account per epoch (its Sec. 1.2 and footnote 6). It assumes no corruption within a round and offers N·t leaves if that is too strong.
- Built here: that scheme with Keccak-256, and a Winternitz one-time signature (w = 16, 67 chains) where the paper uses Falcon, so that everything rests on the hash. `SecretKey::update_to` steps the generator and the earlier state is gone.

| | measured here | paper, Table 1–2 |
|---|---|---|
| ticket (y, indices, two key hashes, path) at 2¹⁸ indices | 681 B | 608 B (y and path) |
| ticket + one-time signature | 2,825 B | about 2.1–2.2 kB with Falcon-512 |
| key generation | 450–860 µs per index: 141 s for 2¹⁸ indices, 1.3 h for 2²³, one thread | 19.4 min and 10.4 h |
| of which the lottery itself | 3 hashes per index: 0.4 s for 2¹⁸ | |
| evaluate and sign | 0.6–1.3 ms | 4.6 ms |
| verify ticket and signature | 0.2–0.4 ms | 0.05–0.09 ms |

Times are from a machine that other builds were using, with a Keccak at 495 ns per short hash; treat them as upper bounds. Key generation is almost all one-time signature keys (about 1,085 hashes per index).

The one-time key is what makes "speaks once" hold after the message is sent: a dealer corrupted between sending and finality has no key left that signs a second root for that index `[INFERRED]`.

### 7.2 Four ways to choose dealers, four adversaries

The job is one-shot dealing. "Privacy" is: at most t_D accepted dealings are known to the adversary. All `[INFERRED]` except where a source is named.

| | static, φ = 1/3 | adaptive with erasures: corrupts a dealer once its message is out | corrupts on sight and removes the message | a briber who pays winners |
|---|---|---|---|---|
| **Public balanced sortition** (exactly g seats, a function of the beacon) | holds; t_D = 194–202; fixed yield; no tickets | **fails**: the seats are known before they deal, and 195–203 corruptions among them are within a budget of f | fails | the briber knows whom to pay before they deal: t_D + 1 − (corrupt seats) ≈ 62 named sellers per batch |
| **iVRF private lottery**, t_D from the corrupt winners' tail | holds; t_D = 210–222; random yield | **holds**: a winner is unknown until its one message is out and then holds nothing | privacy holds; yield falls by one per corruption spent; stopping a run takes 57 removals at n = 2,000, g = 400 (177 at g = 800), so a budget of f stops about 11 runs (3) in total; a removed dealing cannot be replaced by another under the same ticket | winners can prove their win to a buyer before dealing, and selling leaves no trace: about 78 sellers per batch beyond a static third |
| **Two-stage lottery** (eprint 2026/919: private tickets for a pre-committee of expected α·g who post at once, then a later beacon value keeps exactly g) | holds; t_D = 194–202 and exact count; α·g dealings are sent for g that count | holds as for the private lottery, since members post with their draw | **privacy rests on delivery**: its bound is on the corrupt share of those who posted. Removing, delaying or censoring honest posts raises that share. With the absolute bound instead it is safe and has no advantage left | as the private lottery |
| **Roster certified one step ahead** (winners announce, a body certifies the roster, then they deal) | holds if the certifier includes every announcement | **fails**: the roster is public before the dealing | fails | as public sortition; and the certifier can skew the roster by omission |

Notes.
- *Two-stage, in numbers* `[RAN cost.out §1]`. The paper's analysis takes the kept set as a uniform sample of all parties, "assuming no aborts" `[READ eprint 2026/919, lines 119–185, 513–640 of 2,358]`. To be sure that g = 400 post when the corrupt abstain needs α = 2 (2⁻⁴⁶ at n = 2,000, 2⁻³⁷ at 4,000); α = 1.5 fails half the time. At α = 2 it sends 3.9 elements per validator per output, fixed. The plain lottery with the same expected 800 posts sends 1.8 when all post and 3.0–3.4 under silence. So the second stage buys a predictable yield, not a better one.
- *Bribery in context.* The dealer sample is a second way in beside the sharing itself. At a full static third the sharing needs one more seller and the sample 78, so the sample is not the weak point. Below φ ≈ 0.285 the sample is the cheaper target: at φ = 0.20, 131 sellers among about 320 honest winners against 267 for the sharing (n = 2,000, g = 400). A larger g raises the cut.
- *Erasure* means: dealing coins, polynomials, plaintext payloads, the batch's outgoing pair keys, the one-time signing seed. The prototype drops them but does not zeroize memory.
- *Mobile adversaries* (a budget that refreshes) are not analysed.

### 7.3 What the beacon must guarantee

`[INFERRED; Thm 5.4 of eprint 2022/993 for the first item]`

1. **Lottery input: unpredictable when lottery keys are registered.** A validator that can predict the input can choose a key that wins. Registration must precede the input by more than the beacon's prediction window.
2. **Grinding by the last revealer.** If the adversary can choose among 2ᵇ inputs, the tail must hold at 2⁻⁽⁴⁰⁺ᵇ⁾. That is cheap: t_D goes 210 → 221 → 230 → 247 for b = 0, 10, 20, 40 at n = 2,000 (217 → 228 → 239 → 258 at 4,000) `[RAN cost.out §1]`. Sizing for 20 bits of grinding costs about a tenth of the yield. The commit-reveal bootstrap in `crates/pqtr-mpc/src/beacon.rs` is biasable by withholding, by its own documentation, so some such margin is needed with it.
3. **No need for the input to be hidden long.** Once it is public each validator knows only its own ticket. The time from input to posts is the window in which blind corruption happens, and blind corruption is what Bin(f, g/n) already counts, by a stopping argument: the adversary opens at most f tickets and each is a winner with probability g/n.
4. **Check coin: fixed after the posting window closes.** Unpredictable before every root is on the chain. Grinding costs b bits of 128.
5. **Second-stage value** (two-stage only): unpredictable when pre-committee members post.

### 7.4 What the chain must record

`[INFERRED]`

1. Per epoch: each validator's lottery root and parameters, one per validator, before the first beacon value used with it; the pair-key commitments.
2. Per batch: the session identifier; the lottery input and index; the expected g and n; the posting window; t_D as a fixed function of (n, f, g) and the security level.
3. Dealer posts: (validator, ticket, root, one-time signature). The first post of each validator inside the window counts if valid. The set is closed by the chain at the end of the window; no other body decides it.
4. The check coin's source: a named later beacon value.
5. Complaints and their answers, key reveals, check values, and on failure the per-dealer values, each inside its window.

The dropped dealers, the named recipients, the remaining bound and so the extraction matrix are then functions of the chain, the same for every validator.

---

## 8. What is still n² after dealing goes sparse

`[RAN cost.out §5 for sizes; INFERRED for the remedies; none of the remedies is built]`. Bytes per validator per session, unpacked protocol, n = 4,000.

| Term | flat | sparse | Can it go sparse? |
|---|---|---|---|
| deal messages (paths, seals) | 1.55 MB | 174 kB | done: g senders |
| pairwise mask seeds for the squares | 66 kB | 0 | yes: derive them from the epoch's pair keys |
| square messages to collectors (paths) | 1.03 MB | 78 kB | yes: a public set of about 400 collectors per session. They see only masked shares and hold nothing; a wrong announcement fails the square check. The square shares themselves are 2f + 1 elements per row and stay: 6.1 kB per key at 12 bits |
| coin | 64 B sent, 256 kB down | 0 | yes: the chain beacon |
| check values | 103 B sent, 412 kB down | 38 B sent, 152 kB down | no: every honest share must be covered. It is n small posts per session, not per key |
| public-key opening | 2.3 kB sent and **9.2 MB down, per key** | the same | not by sampling dealers. See below |

The public-key opening is the largest n² term left and it is per key: every validator posts 768 coefficients and every validator reads all of them. Under the "bytes sent" metric it is invisible. A remedy in the spirit of NR's checkable claims: a few dozen any-trust collectors each decode and post the key, and the full opening is the fallback when they disagree `[INFERRED, not designed]`.

Also still linear in n per validator per epoch: the pair-key setup, one handshake per pair (6 MB at n = 4,000, 167 MB at 10⁵).

---

## 9. Open, stand-ins, not done

**Stand-ins in the prototype.**
1. **Pair keys and their commitments.** The harness derives every pair key from one session value, and `public_opening` reads the key from the harness where a recipient would reveal it. A real setup needs, per ordered pair and batch, a key the dealer can no longer derive after dealing, with a commitment both members accepted. One design `[INFERRED, not built]`: a forward hash chain per ordered pair from a KEM-established root; the dealer's key book is a Merkle tree over n subtrees of N batch commitments; each recipient recomputes its own subtree root and acknowledges it. Work: about 2·n·N hashes per validator per epoch (33 million at n = 4,000 and 4,096 batches). A reverse chain is cheaper and wrong: revealing one batch's key would open earlier batches of that pair.
2. **An alternative transport that reuses `pqtr-sched`** `[INFERRED, not built]`: each validator commits a schedule of one ML-KEM key per batch (`Master::commit`), dealers encapsulate to it, and a recipient settles a dispute by releasing that batch's seed (`Release`, `FraudProof`). It needs no pairwise setup and costs 1,088 B per dealer per recipient per batch (610 kB against 174 kB at n = 4,000). Its dispute is coarse: releasing the seed opens that recipient's shares of every dealing in the batch, so one bad body forces the batch to be discarded and re-run without the dealer. That is the identifiable-abort shape `pqtr-mpc` already has.
3. **The chain, the beacon and the complaint windows** are function arguments. Nothing is networked.
4. **Signatures.** Dealers sign with the one-time key in their lottery leaf. Recipients' check posts are taken as authenticated by the chain.

**Open.**
- Adaptive security is argued in §7, not proved, and only for the dealing. `pqtr-mpc`'s later rounds are proved for nothing adaptive (L14 §0 item 5 says the same of its own stack).
- Packing. Every packed number is a model of a protocol that is not built. The packed zero-slot square masks would be dealt by the sampled dealers at degree 2D; they cannot be checked by an opening (`pqtr-mpc-improve.md` §5.1) and, as there, an error in them shows up in the square check.
- Whether named recipients (liars) should lose their rows, as the prototype has it, or keep them and be slashed. It changes the committee the next round sees.
- The escalation posts n·g values (29 MB at n = 4,000). Each corrupt recipient can force it once before it is named. A cheaper localisation that keeps attribution is not designed.
- The yield under silence. I found no sound way to see silent winners; §6 says why the obvious one is unsafe.
- No integration with `crates/pqtr-mpc`. The `sparse` crate reuses `pqtr_mpc::field::F`, `pqtr_core::merkle`, `pqtr_core::body` and hashes, and touches nothing under `crates/`.

**Not done.**
- No run above 8 chunks at real size; a real batch has thousands. Byte counts are exact arithmetic in the chunk count and the model reproduces them; times would scale linearly.
- No measurement of a dealer's own time. In the harness a dealing of 14–19 polynomials to 4,000 recipients is Horner evaluation of degree 1,333, not an FFT.
- No test with more than t_D corrupt dealers (that is a privacy failure by assumption, shown only by the rank tests).

---

## 10. What I read

- `crates/pqtr-mpc`: `protocol.rs` lines 1–1,428 of 1,534 (working tree, with another lane's uncommitted changes); `lib.rs` all 285; `field.rs` all 120; `ring.rs` all 167; `sharing.rs` 1–110 of 283; `ext.rs` 1–24 and 195–245 of 351; `pool.rs` 1–60 of 265.
- `docs/reports/pqtr-mpc-fix.md` all 203; `docs/reports/pqtr-mpc-improve.md` 1–200 of 340; `docs/mpc-design-alternatives.md` 1–70 of 129; `docs/MPC_BENCH.md` all 36 and `MPC_BENCH.txt`.
- L14 report lines 1–140 of 469 and all 170 lines of `cost_beyond_n2.py`; NR all 406 lines and its `model.py`; `thresholds-and-overlap.md` all 530 lines; `committees.md` §2–3 and D3.
- eprint 2022/993: extents in §7.1. Not read: the proofs of Thms 5.1–5.3 beyond their statements, App. A.
- eprint 2026/919: lines 119–185 and 513–640 of 2,358 (the two-stage sortition, its integration and the start of its analysis). Not read: its tail bounds (negative association), the time-lock puzzles, the proofs.
- No web search was needed.

## Files

- `PART2.md`: this file.
- `src/field.rs` (GF(3329²), packing, rank), `src/code.rs` (Reed–Solomon test and decoder), `src/lottery.rs` (iVRF and one-time signature), `src/dealing.rs` (dealing, acceptance, complaints, check, attribution, extraction), `src/stats.rs` (exact tails), `src/sim.rs` (harness), `src/tests.rs`.
- `examples/lottery_bench.rs` → `results/lottery_bench.out`.
- `model/cost.py` → `model/cost.out` (run with `python3 -I`).
- `results/tests.out`, `results/real_size.out`, `results/mutations.out`.
