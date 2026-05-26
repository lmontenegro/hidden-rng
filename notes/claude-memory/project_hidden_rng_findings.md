---
name: project-hidden-rng-findings
description: "Hidden RNG headline empirical findings — PQC null, classical bias detection, D5 universal attack"
metadata: 
  node_type: memory
  type: project
  originSessionId: 1b67d180-17ec-4de7-904f-d361ce668dca
---

**Headline findings from Phases 1–4 (laptop):**

- **PQC null confirmed.** Across ML-KEM-768, ML-DSA-65, Falcon-512,
  SLH-DSA-SHAKE-128s, the sources `prng_short_seed`, `prng_biased`,
  `prng_fixed` are **indistinguishable** from `urandom` / `qrng` by:
    - D1 chi-square with algorithm-aware features (NTT coeffs / s1+s2 nibbles)
    - D2 pairwise Hamming distance (~0.5 baseline for all sources)
    - D4 Random Forest classifier (per-source AUC ≈ 0.59–0.61 — chance level)
  Only `prng_stuck` (degenerate collapse) is detectable.
- **Classical detection works — but only for bias.**
    - RSA-2048 D4 AUC on `prng_biased` = **0.99**
    - ECDH-P256, ECDSA-secp256k1 D4 AUC on `prng_biased` = **0.82–0.83**
- **D5 seed enumeration is the universal attack vector.** Log-linear cost
  scaling with slope ≈ log10(2) ≈ 0.301 (r² > 0.97) across 5 algorithms.
  ML-KEM-768 32-bit seed recoverable in **5.8 h** on a laptop; ECDH-P256
  80.7 days; Falcon-512 ~10 years; SLH-DSA ~94 days.

**Why:** These results form the paper's core narrative — PQC blocks
output-side detection, but D5-seed-enumeration recovers degraded keys
directly, so output-side certification is insufficient.

**How to apply:** When a new D1/D4 result claims "DETECTED" on an
algorithm, **always** check whether the same signal appears on
`urandom` / `qrng`. If yes, it's a structural encoding artifact, not an
entropy detector — the summary-table figure already flags those as
"structural*". See [[feedback-hidden-rng-workflow]].
