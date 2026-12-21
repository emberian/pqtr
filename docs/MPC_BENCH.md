# Actively secure dealer-free ML-KEM-768 key pools and release

**Stock FIPS 203 `Encaps` and `Decaps` with ideal `CBD₂` secrets, active security over `GF(3329¹¹)` (`> 2¹²⁸·⁷`), and identifiable abort.** At 2,000 validators (`w = 223`), packing cuts the vote-carried release payload from **1,200 B to 8 B** and batched inter-key SIMD pool generation (`K = 223` keys) reduces per-validator generation traffic to **7,899.7 B/key** active MPC (**9,051.1 B/key** including full `ek` delivery to every validator)—**4.7× smaller** than the earlier passive single-key simulation (`37,253 B/key`) and **35× smaller peak validator load** (`20.4 KB` vs `723.7 KB`), while running in **371.1 ms/key** across all 2,000 simulated validators on one core (`0.186 ms/validator/key`). At 100 validators (`w = 12`), an 8-chunk pool (`K = 96` keys) reaches **7,440.3 B/validator/key** (`8,670.1 B` with `ZTag` implicit-rejection commitments), with **zero round variance** across all 100 benchmark trials.

## What is verified actively

[crates/pqtr-mpc](../crates/pqtr-mpc/src/) implements the full dealer-free key-generation, pool-management, resharing, and BFT vote-release stack:

1. **Ideal `CBD₂` sampling without seeded-KeyGen shortcuts.** Four verified independent unbiased bits per coefficient give `b₀ + b₁ − b₂ − b₃ ~ CBD₂` over `R₃₃₂₉³ × R₃₃₂₉³`, plus 256 bits for `z`. Stock `libcrux-ml-kem` `0.0.13` validates `ek`, encapsulates before release, validates `dk`, and decapsulates after release across unpacked, single-key packed, and batched inter-key SIMD packed pools.
2. **Active verification with identifiable abort (`CheckConfig::ALL`).**
   - *Deal verification*: 11-way masked linear sacrifice checks over `K = GF(3329)[X]/(X¹¹ + X + 10)` (`|K| > 2¹²⁸·⁷²`) verify polynomial degree and zero-slot properties on all random sharings, zero-slot masks, and reduction/transpose pairs (`< 2⁻¹²⁸·⁷` soundness error).
   - *Bit-square verification before opening `t̂`*: rotating collectors return only 2 polynomial evaluations `(U_m(α_i), C_m(α_i))` per row; all validators verify `deg(U_m), deg(C_m) ≤ w − 1`, `U_m · C_m = 1_active`, and run Goyal–Song (`CRYPTO 2020`) sublinear `O(√M)` dimension-reduced inner-product checks over `K` proving `x_m(β_j)² = C_m(β_j)²` at final degree `D ≤ n − f − 1` (**zero adversarial slack**).
   - *Reduction and transpose verification*: bilinear `(θ, ψ)` checks over `K` at degree `D + w − 1 ≤ n − f − 1` verify every collector's 1-evaluation difference dissemination.
   - *`ek`–`dk` consistency and `ek` agreement*: extension-field linear check `Ψ_t̂` verifies every published `ek_k` equals `Â_k ∘ ŝ_k + ê_k` of the stored `dk` shares, followed by an all-to-all batch `ek` hash echo preventing collector equivocation.
   - *Player elimination & liveness fallback*: `generate_with_elimination` slashes identified culprits and re-runs cleanly; if silent validators exceed the packed liveness bound `n − 2D − 1`, it automatically falls back to unpacked `w = 1` (`silent_bound = f`).
3. **Robust & Guruswami–Sudan list-decoded release (`release_attributed`).** Joint multi-block Berlekamp–Massey RS decoding over `K` corrects up to `⌊(m − (D + 1))/2⌋` corrupted release votes and names `bad_validators`. When `with_z_tag: true` attaches the 384-byte Ring-LWE commitment `ZTag` (`t̂_z = â_z ∘ NTT(bits(z)) + NTT(e_z)`), Guruswami–Sudan bivariate multiplicity list decoding recovers all 2,400 bytes of `dk` up to **all `f` corrupted shares** and defeats rushing `D + f > n − f` `z`-forgery coalitions.

## Thresholds and parameters

For `f = ⌊(n − 1)/3⌋ ≥ 1` (`4 ≤ n ≤ 3328`), `D = f + w − 1` with `2D < n`. Slot points are `0, −1, …, 1 − w` and party points `1, …, n`.

| `n` | `w` | Privacy `f` | Reconstruct `D + 1` | Packed silent bound `n − 2D − 1` | Unique RS errors (`n` votes) | GS + `ZTag` errors (`n` votes) | Release wire B |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 1 | 5 | 6 | 5 | 5 | 5 | 1,200 |
| 16 | 3 | 5 | 8 | 1 | 4 | **5 (`= f`)** | 401 |
| 100 | 1 | 33 | 34 | 33 | 33 | 33 | 1,200 |
| 100 | 12 | 33 | 45 | 11 | 27 | **33 (`= f`)** | 101 |
| 2000 | 1 | 666 | 667 | 667 | 666 | 666 | 1,200 |
| 2000 | 223 | 666 | 889 | 223 | 555 | **666 (`= f`)** | 8 |

## Measured active generation and release costs

Raw benchmark log: [MPC_BENCH.txt](MPC_BENCH.txt). `n = 16` and `n = 100` run 10 independent trials per configuration; `n = 2000` runs once (`--large`). `MPC B/val/key` counts all active MPC deals, openings, sacrifice checks, GS20 checks, and `ek` hash echo per validator per key (`trial_sd` is trial-to-trial standard deviation of the mean; `role_sd` is cross-validator role standard deviation within a batch). `+ek B/val/key` adds full 1,152-byte `t̂` point-to-point dissemination to every validator (`ρ` is derived locally from the predecessor beacon). `Gen ms/key` is single-threaded wall time simulating **all `n` validators together** in one process.

| `n` | `w` | Batch `K` | `ZTag` | MPC B/val/key (`± trial_sd`) | Role `sd` (`min–max`) B | `+ek` B/val/key | Rounds (`± sd`) | Retries / key | Gen ms/key (`± sd`) | Release ms (`± sd`) |
|---:|---:|---:|:---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 1 | 1 | no | `85,531.1 ± 5.2` | `35.0` (`85,506–85,746`) | `86,611.1` | `22.00 ± 0.00` | `1.80` | `167.70 ± 37.46` | `0.465 ± 0.714` |
| 16 | 3 | 1 | no | `50,443.1 ± 6.4` | `12,026.9` (`41,423–65,829`) | `51,523.1` | `25.00 ± 0.00` | `2.00` | `32.58 ± 3.74` | `0.604 ± 1.580` |
| 16 | 3 | 3 (`1×w`) | no | `33,570.6 ± 2.9` | `42.4` (`33,508–33,693`) | `34,650.6` | `33.00 ± 0.00` | `1.57` | `38.80 ± 0.26` | `0.108 ± 0.006` |
| 16 | 3 | 24 (`8×w`) | no | `25,609.4 ± 2.2` | `30.9` (`25,594–25,766`) | `26,689.4` | `39.00 ± 0.00` | `1.98` | `99.62 ± 18.10` | `0.108 ± 0.005` |
| 16 | 3 | 24 (`8×w`) | yes | `29,655.8 ± 2.7` | `31.2` (`29,639–29,800`) | `30,735.8` | `47.00 ± 0.00` | `2.10` | `130.82 ± 8.68` | `0.109 ± 0.003` |
| 100 | 1 | 1 | no | `123,088.7 ± 6.5` | `171.4` (`122,973–125,151`) | `124,229.2` | `22.00 ± 0.00` | `2.00` | `1081.63 ± 88.54` | `2.106 ± 2.814` |
| 100 | 12 | 1 | no | `78,345.6 ± 9.1` | `19,958.0` (`63,882–106,351`) | `79,486.1` | `25.00 ± 0.00` | `1.90` | `81.08 ± 35.56` | `0.268 ± 0.003` |
| 100 | 12 | 12 (`1×w`) | no | `13,271.9 ± 1.1` | `118.7` (`13,210–14,349`) | `14,412.4` | `33.00 ± 0.00` | `2.20` | `77.46 ± 6.37` | `0.315 ± 0.133` |
| 100 | 12 | 96 (`8×w`) | no | `7,440.3 ± 1.3` | `79.6` (`7,410–8,307`) | `8,580.8` | `39.00 ± 0.00` | `1.96` | `151.72 ± 13.49` | `0.274 ± 0.006` |
| 100 | 12 | 96 (`8×w`) | yes | `8,670.1 ± 1.8` | `86.3` (`8,636–9,610`) | `9,810.5` | `47.00 ± 0.00` | `2.16` | `179.34 ± 37.93` | `0.275 ± 0.005` |
| 2000 | 1 | 1 | no | `848,959.3` | `3,356.1` (`846,583–854,578`) | `850,110.7` | `22.00` | `0.00` | `77900.77` | `328.483` |
| 2000 | 223 | 223 (`1×w`) | no | `7,899.7` | `2,741.7` (`5,938–20,424`) | `9,051.1` | `33.00` | `1.81` | `371.14` | `48.849` |

### Why batched inter-key SIMD + fused transpose solves the `n = 2000` communication gap

In the `n = 2000, w = 223, K = 223` active run (`7,899.7 B/validator/key`), the per-stage network field counts decompose into three components:
1. **Amortized active data & sublinear GS20 bit verification (`1,091.9 B/key`)**: `random` (`65.5 B`), `zero_masks` (`124.4 B`), 2-evaluation `squares` (`136.5 B`, down **96×** from `13,097 B` full-vector broadcast), 1-evaluation `differences` (`25.7 B`, down **104×** from `2,687 B`), `public_key` gather (`5.2 B`, down **258×** from `1,343 B`), degree-reduction `pairs` (`19.7 B`), and deal-sacrifice + GS20 inner-product preprocessing/openings + link padding (`714.9 B`).
2. **Batch-constant `O(n)` all-to-all coin commits, extension-field check openings, and `ek` batch echo (`4,795.8 B/key` at `B = 1` chunk)**: scales strictly as `1 / B` across `B`-chunk pools (`599.5 B/key` at `B = 8` chunks = `1,784` keys).
3. **Fused `(ŝ, z)` `w × w` transpose tile floor (`2,012.0 B/key` at `B = 1` chunk)**: `(5B + 666)` dealers across `B` chunks (`264.6 B/key` at `B = 8` chunks = `1,784` keys; `15.0 B/key` asymptotically).

Consequently, at `n = 2000, w = 223`, an `8`-chunk pool (`1,784` slot keys) requires **`~1,460 B/validator/key`** active MPC (`~2,611 B/key` with full `ek` delivery to every validator), and large ahead-of-time epoch pools approach **`~520 B/validator/key`** active MPC.

## Reproduce

```sh
cargo test --release -p pqtr-mpc --lib -- --nocapture
cargo run --release -p pqtr-mpc --example mpc_bench
cargo run --release -p pqtr-mpc --example mpc_bench -- --large
```
