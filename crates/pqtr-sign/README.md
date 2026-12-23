# `pqtr-sign`

Post-quantum committee signing on BFT consensus outcomes in two complementary regimes:

1. **Regime A (`lattice`) — Compact Module-LWE 1-post-decision-message threshold signatures:**
   - Master verification key `vk = (rho_a, b = A s + e mod q)` over `R_q = Z_q[X]/(X^256 + 1)` (`q = 268,369,921`, module shape `(k, l) = (6, 6)`), dealt by a `2f + 1` qualified committee at Shamir degree `f` among `n = 3f + 1` seats with no per-dealer `A s_j + e_j` published (enabling `Lemma X` erasure-free adaptive corruption security).
   - Pre-dealt signing pools committing `w = A p + p' mod q` together with summed per-seat BDLOP commitments so corrupted partial signatures are individually attributable (`ShareBlame`).
   - Exact integer cyclotomic-trace spectral-norm challenge cap (`d * ||(c c*)^4||_2^2 <= tau_sq^8`), durable pre-sign `Lock(pool, seq, msg_digest)` quorums on untrusted boards, and `pqtr_core::durable::Durable` single-use pool consumption before partial signatures leave.
   - Reconstructs a standalone `9,256`-byte signature `(pool, ctr, c_tilde, z, z')` from any `f + 1` valid partial signatures, independent of `n`, verifying in `< 0.5 ms` even at `n = 2,000`.

2. **Regime B (`quorum_ots`) — Setup-free durable-puncture hash quorum signatures:**
   - Zero DKG and zero lattice assumptions: each seat commits one `56`-byte `EpochRoot` over `pqtr-sched` WOTS+C one-time signing leaves in a puncturable GGM tree (`Master`), signing decided outcomes under `Rule P` (puncture and `Durable::persist` before send), with self-proving double-sign evidence and closed-epoch forward security on handover.
