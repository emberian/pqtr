# C1 Parameter Selection and `malb/lattice-estimator` Verification

## 1. Methodology and Baseline Calibration

All parameter sets are evaluated over the $512$-th cyclotomic quotient ring $R_q = \mathbb{Z}_q[X]/(X^d + 1)$ with $d = 256$ and NTT-friendly prime modulus $q \equiv 1 \pmod{512}$ ($q < 2^{62}$, admitting exact 64-bit / 128-bit constant-time Barrett and negacyclic NTT arithmetic with primitive $512$-th root of unity $\psi \in \mathbb{Z}_q^\times$, $\psi^{256} \equiv -1 \pmod q$).

Concrete lattice hardness is evaluated with `malb/lattice-estimator` (`MATZOV` reduction cost model under GSA shape, taking the minimum of `primal_usvp`, `primal_bdd`, `dual`, and `dual_hybrid` on all LWE reductions and `SIS.lattice` on MSIS). As a baseline calibration check, running `amber_sec.py` from Boudgoust–del Pino–Lapiha–Prest (`PKC 2026`, ePrint 2026/021) reproduces Table 1 Rows 1 and 2 identically:

- **2026/021 Row 1** (`IA=False`, $N=64, T=32, Q=2^{46}, q=2^{50}, D=2048, \beta=2^{41}, \sigma_s=64, \sigma_p=2^{35}, \sigma_{p'}=2^{27}, \sigma_r=1$, bit-drops $(24, 29, 10, 42)$): `ek_bitsec = 128`, `ct_bitsec = 133`, `ek = 6,688 B`, `ct = 28,544 B`, `noise_oo = 2^{47.91}` (`-0.09` bits vs $q/4$).
**Provenance (2026-12-21).** The figures in this file were first computed with `malb/lattice-estimator` running on a hand-written substitute for `sage.all`, and `amber_sec.py` was run with its `LWE.estimate` replaced by four attacks, for Table 1 rows 1 and 2 only. They have since been reproduced on SageMath 10.9 on 2026-12-21; the scripts and the results are in `docs/c1/scripts/` (`ESTIMATES.md` §1–§2).

- **2026/021 Row 2** (`IA=True`, $N=32, T=19, Q=2^{24}, q=2^{50}, D=2048, \beta=2^{37}, \sigma_s=32, \sigma_p=2^{29}, \sigma_{p'}=2^{27}, \sigma_r=1$, bit-drops $(18, 24, 8, 40)$): `ek_bitsec = 130`, `ct_bitsec = 133`, `ek = 8,224 B`, `ct = 30,368 B`, `noise_oo = 2^{47.52}` (`-0.48` bits vs $q/4$).

---

## 2. Three Structural Findings from `malb/lattice-estimator` on Module C1

1. **Bit-dropping and seed compression cut `mpk` by $\approx 50\%$ vs naive module sizing:**
   In rank-$k$ module ROHIBE over $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$, $\hat{B} \in R_q^{k \times k}$ has $k^2$ ring elements (so $A \tilde{s} = \beta I_k$ spans all $k$ coordinates of $t_{\text{pub}} - w_{\mathsf{id}} \in R_q^k$), while $\hat{A}$ and $t_{\text{pub}}$ compress to two 32-byte seeds (`64 B`). Dropping $\nu_b$ low bits of $\hat{B}$ reduces `mpk` at $k = 8, \lceil \log_2 q \rceil = 53, \nu_b = 23$ from $122\text{ KB}$ down to **$61,504\text{ B}$ ($60.1\text{ KiB}$)** while preserving the **exact** verification identity $F_{\mathsf{id}} \bar{z} \equiv t_{\text{pub}} \pmod q$ via algebraic first-block recovery ([`definitions_and_games.md`](definitions_and_games.md) §2.7). Furthermore, omitting $z_{0,i}$ when `VerParity` is not required reduces each release share by $1/3$ (from $3 k d \lceil\log_2 q\rceil$ bits to $2 k d \lceil\log_2 q\rceil$ bits).

2. **Why $k = 8$ ($kd = 2048$) works under `2026/021` conventions (`K8_TIGHT_128`) but crosses below 128 bits under strict provable smoothing + active V3S slack:**
   - Under `2026/021`'s `amber_sec.py` conventions (`kappa = 40` correctness failure $2^{-40}$, omitting the proof-artefact factor $2$ in $1/\sigma_0^2$, allowing sub-smoothing $\sigma_0 < \sqrt{2}\eta_\varepsilon(\mathbb{Z}^d)$, and exact-norm dealing without V3S slack), **$k = 8$ (`kd = 2048`) at 53-bit prime $q$ (`K8_TIGHT_128`)** achieves `ek_bitsec = 129.3`, `ct_bitsec = 128.3`, `msis_bitsec = 160.2`, and `-0.36` bits noise margin.
   - However, enforcing **all** conditions of Theorem 1 simultaneously—(a) retaining the factor $2$ in $1/\sigma_0^2$, (b) requiring **provable discrete Gaussian smoothing** $\sigma_0 \ge \sqrt{2}\,\eta_{2^{-128}}(\mathbb{Z}^{256}) \approx 3.10$, (c) adversarial FO failure $\le 2^{-128}$ ($\kappa = 128$), (d) V3S projection leakage $\sigma_{\text{deal}} / \sigma' = \sqrt{2.5}$ (`ENP24` Thm. 3 with $\sigma_y = 2\sqrt{B_R}\sigma_{\text{deal}}$), and (e) worst-case collinear sum of $f$ malicious V3S-slack dealers ($\gamma_{\text{V3S}} = 8$) alongside $1$ honest `Prep` dealer—pushes $q$ to $56\text{–}61$ bits. At $k = 8$ ($kd = 2048$), increasing $q$ above $2^{55}$ causes `ct_bitsec >= 128` and `noise_total < q/4` to have empty intersection (`ct_bitsec = 126.9` at $\sigma_r = 2.5$ while `margin = +1.27` bits; this configuration is not in `c1_params.py` and could not be rerun, `docs/c1/scripts/ESTIMATES.md` §9 item 7).
   - Raising module rank over the **same ring $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$** to **$k = 9$ (`kd = 2304`, `K9_PROVABLE_TIGHT_128`)** for exact-norm dealing or **$k = 10$ (`kd = 2560`, `K10_ACTIVE_V3S_128` and `K10_ACTIVE_V3S_N2000`)** for worst-case active V3S dealing restores **135–146 bits** of LWE security and **167–172 bits** of MSIS security while keeping $q < 2^{62}$ inside native 64-bit integer NTT arithmetic.

3. **Dense-secret ModNTRU (`[I_k | H_2(id)]`) is $7.8\text{–}8.3$ bits below the NTRU fatigue point:**
   In Theorem 1 (`Hyb_3`), the simulated identity blocks $[I_k \mid H_2(\mathsf{id})]$ use dense Falcon/ModNTRU trapdoors of GS-norm $1.17\sqrt{q}$ (`secret width` $\sigma_{\text{ntru}} = 1.17 \sqrt{q / (2kd)}$). The Ducas–van Woerden overstretched-NTRU fatigue modulus is $q_{\text{fatigue}} \approx 0.004\, \sigma_{\text{ntru}}^2 (kd)^{2.484}$; across $kd \in \{2048, 2304, 2560\}$, $q / q_{\text{fatigue}} \in [2^{-8.3}, 2^{-7.8}] \ll 1$, so dense-sublattice attacks do not apply. On SageMath 10.9 both `NTRU.primal_usvp` and the dense-sublattice attack `NTRU.primal_dsd` return ∞ (`docs/c1/scripts/ESTIMATES.md` §7; the earlier run on the substitute for Sage crashed in the dense-sublattice estimate, so that check had not been run before). Note also that the real DKG master public key $\hat{B}_{\text{full}} = \beta I_k - (\hat{A} S + S')$ is an inhomogeneous **MLWE** sample, not an NTRU quotient.

---

## 3. Verified C1 Parameter Profiles

All four profiles are exposed as compile-time-verified presets in [`crates/pqtr-c1/src/params.rs`](../../crates/pqtr-c1/src/params.rs):

| Parameter / Metric | `K8_TIGHT_128` | `K9_PROVABLE_TIGHT_128` | `K10_ACTIVE_V3S_128` | `K10_ACTIVE_V3S_N2000` |
|---|---|---|---|---|
| Target $(n, t, f)$ | $(100, 67, 33)$ | $(100, 67, 33)$ | $(100, 67, 33)$ | $(2000, 1334, 666)$ |
| Dealing model | Exact-norm (`2026/021` conv.) | Exact-norm (strict Thm. 1) | Active V3S ($\gamma_{\text{V3S}}=8$) | Active V3S ($\gamma_{\text{V3S}}=8$) |
| Ring degree $d$, rank $k$ ($D = kd$) | $256, \; 8 \; (2048)$ | $256, \; 9 \; (2304)$ | $256, \; 10 \; (2560)$ | $256, \; 10 \; (2560)$ |
| Prime $q \equiv 1 \pmod{4096}$ | `0x1ffffffffe1001` ($53\text{b}$) | `0xfffffffffba001` ($56\text{b}$) | `0x1ffffffffffed001` ($61\text{b}$) | `0x3fffffffffff0001` ($62\text{b}$) |
| Primitive $512$-th root $\psi \bmod q$ | `1127293743770373` | `9694209717969882` | `2218765806715868784` | `3117707069289357666` |

The primes are the largest primes $\equiv 1 \pmod{4096}$ of their sizes, and each $\psi$ is a primitive 512th root of unity modulo the prime in its column [RAN Miller–Rabin and $\psi^{256} \equiv -1$, 2026-12-21]. `c1_params.py` instead derives the largest primes $\equiv 1 \pmod{512}$ (for example `0x1ffffffffffe01` in place of `0x1ffffffffe1001`); this changes no estimate (`docs/c1/scripts/ESTIMATES.md` §9 item 6). The degree-256 ring needs only $q \equiv 1 \pmod{512}$. These presets were in `params.rs` until the v2 rewrite (commit `1c6e3e8`).
| Plover radix $\beta$ ($M_{\text{decomp}}$) | $2^{42} \; (1024)$ | $2^{44} \; (2048)$ | $2^{49} \; (2048)$ | $2^{50} \; (2048)$ |
| Release budget $Q$ per $\mathsf{mpk}$ | $2^{46}$ | $2^{46}$ | $2^{46}$ | $2^{38}$ ($\approx 8{,}700\text{ yr}$ @ $1\text{/s}$) |
| $(\sigma_{s,\text{deal}}, \sigma_{p,\text{deal}}, \sigma_{p',\text{deal}})$ | $(8, \; 2^{37}, \; 2^{29})$ | $(4, \; 1.35 \cdot 2^{39}, \; 2^{31})$ | $(4, \; 1.1 \cdot 2^{40}, \; 2^{34})$ | $(2, \; 1.1 \cdot 2^{36}, \; 1.25 \cdot 2^{34})$ |
| Encryption Gaussian width $\sigma_r$ | $1.5$ | $1.25$ | $0.85$ | $1.0$ |
| Bit-dropping $(\nu_b, \nu_{u_1}, \nu_{u_2}, \nu_v)$ | $(23, 28, 10, 42)$ | $(24, 30, 10, 44)$ | $(24, 31, 6, 45)$ | $(24, 31, 3, 45)$ |
| Reduced Hint-MLWE $\sigma_0$ ($\ge 3.10$?) | $1.73$ (amber conv.) | $3.28$ (**Yes**) | $3.32$ (**Yes**) | $3.25$ (**Yes**) |
| **`ek_bitsec`** (col $d=256$ / mat $D$) | **129.3** / 121.7 | **143.4** / **134.9** | **146.1** / **137.8** | **143.3** / **135.2** |
| **`ct_bitsec`** (`malb/lattice-estimator`) | **128.3** (`bdd`) | **135.8** (`bdd`) | **136.3** (`bdd`) | **135.0** (`bdd`) |
| **`msis_bitsec`** ($2 B_z < q$) | **160.2** | **172.3** | **168.8** | **167.7** |
| Correctness failure target $2^{-\kappa}$ | $2^{-40}$ | $2^{-128}$ | $2^{-128}$ | $2^{-128}$ |
| Decryption noise vs $q/4$ (margin) | $2^{50.64} < 2^{51}$ (`-0.36b`) | $2^{53.74} < 2^{54}$ (`-0.26b`) | $2^{58.68} < 2^{59}$ (`-0.32b`) | $2^{59.67} < 2^{60}$ (`-0.33b`) |
| Master public key $\mathsf{mpk}$ | **61,504 B** (60.1 KiB) | **83,008 B** (81.1 KiB) | **118,464 B** (115.7 KiB) | **121,664 B** (118.8 KiB) |
| Ciphertext KEM header (+ 48 B AEAD) | **31,328 B** (30.6 KiB) | **37,248 B** (36.4 KiB) | **47,232 B** (46.1 KiB) | **49,184 B** (48.0 KiB) |
| Pre-finality (`Prevote` + `Precommit`) | **32 B + 13,568 B** | **32 B + 16,128 B** | **32 B + 19,520 B** | **32 B + 19,840 B** |
| Release share (`VerParity` / compact) | **40,704 B** / 27,136 B | **48,384 B** / 32,256 B | **58,560 B** / 39,040 B | **59,520 B** / 39,680 B |
