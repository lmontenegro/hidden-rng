# Security-margin reduction — summary

## Experiment A (ECDSA secp192r1)

secp192r1 provides a pre-attack security level of **96 bits** (half of
log₂ n, n being the curve order of 192 bits). Each ECDSA signature with b-bit
MSB-fixed nonces leaks b bits of information about the private key. The HNP is
information-theoretically solvable once b·N ≥ 192; LLL/BKZ turn that leakage
into a recovered key whenever the lattice gap is large enough.

| Bias b | Signatures N | Success rate | b·N | Effective security (bits) |
|-------:|-------------:|-------------:|----:|--------------------------:|
|    4 |        300 |        60% | 1200 |                      0 |
|    4 |        500 |        35% | 2000 |                     96 |
|    6 |        80 |        100% | 480 |                      0 |
|    6 |        500 |        100% | 3000 |                      0 |
|    8 |        80 |        100% | 640 |                      0 |
|    2 |        500 |        0% | 1000 |                     96 |
| QRNG |       1000 |        0% |   ∞ |                     96 |

Interpretation: **6 bits of MSB bias fully breaks secp192r1 with as few as 80
signatures** on a laptop (LLL only, < 0.5 s median). With QRNG-sourced nonces
the attack never succeeds in the campaign (0 / 60 reps across N ∈ {200, 500,
1000}); the full 96-bit margin is preserved.

## Experiment B (ML-KEM-768 / ML-DSA-87)

Coefficient-space tests (chi², autocorrelation) and the RF distinguisher
**cannot separate the entropy sources** (AUC ∈ [0.499, 0.508]; accuracy = 0.20
vs chance 0.20 for 5 balanced classes). The surviving attack vector is seed
predictability: if the attacker can enumerate the seed feed to SHAKE /
rejection sampling, the whole keypair is reconstructible.

| Algorithm | Source | Nominal (bits) | Effective (bits) | Δ (bits) |
|-----------|--------|---------------:|-----------------:|---------:|
| ML-DSA-87 | qrng | 256 | 256 | 0 |
| ML-DSA-87 | urandom | 256 | 256 | 0 |
| ML-DSA-87 | prng_biased | 256 | 254.15 | 1.85 |
| ML-DSA-87 | prng_short_seed | 256 | 64.0 | 192.0 |
| ML-DSA-87 | prng_fixed | 256 | 0.0 | 256.0 |
| ML-KEM-768 | qrng | 192 | 192 | 0 |
| ML-KEM-768 | urandom | 192 | 192 | 0 |
| ML-KEM-768 | prng_biased | 192 | 192 | 0 |
| ML-KEM-768 | prng_short_seed | 192 | 64.0 | 128.0 |
| ML-KEM-768 | prng_fixed | 192 | 0.0 | 192.0 |

Interpretation: a **64-bit-seed PRNG removes 128 bits** of ML-KEM-768 security
and **192 bits** of ML-DSA-87 security, even though the resulting keypair
coefficients look statistically identical to the QRNG ones. A **fixed-seed
PRNG removes the entire security level**. Per-bit biased entropy fed through a
256-bit seed is essentially harmless (≈ 254 bits effective), which matches the
null result in Experiment B for that source. The central paper message is
therefore: **coefficient-space tests do not surface these failures — the
certificate must live at the source, not at the output**.

### Empirical validation of the `H_inf(seed)` bound (Phase 6.1)

Theoretical `S_eff = min(S_nominal, H_inf(seed))` verified end-to-end by
running the seed-enumeration attack against `ShortSeedAESCTR`-fed ML-KEM-768
keygen on an Apple M4 Pro (8 P-cores), 3 reps per size. Cost model fit:
`log10(wall_time_s) = 0.300 × seed_bits + c`, 95 % bootstrap CI [0.280,
0.305], R² = 0.999 — statistically indistinguishable from the information-
theoretic slope log₁₀(2) ≈ 0.301 that the bound predicts.

| seed_bits | Measured / extrapolated | Regime |
|-----------|-------------------------|--------|
| 20        | ~2.5 s                  | measured (smoke) |
| 22        | ~10 s                   | measured |
| 24        | ~45 s                   | measured |
| 28        | ~12 min                 | measured |
| 32        | ~3.1 h                  | measured (overnight on a single laptop) |
| 40        | ~33 days                | Debian 2008 / Android 2013 territory |
| 48        | ~22 years               | cluster or cloud |
| 56        | ~5 500 years            | classically infeasible |
| 64        | ~1.4×10⁶ years          | classically infeasible |

Grover halves the effective bits for a fault-tolerant quantum attacker: a
64-bit seed becomes 2³² Grover queries — below every NIST PQC security-level
floor (Level 1 = 2⁶⁴, Level 3 = 2⁹⁶, Level 5 = 2¹²⁸). A 64-bit DRBG seed
feeding ML-KEM-768 (claimed Level 3) or ML-DSA-87 (Level 5) therefore
collapses to *effective Level 0* under the adversary the PQC specifications
are defined against.

Source data: `results/experiment_b/seed_enumeration.{jsonl,csv}`,
`results/experiment_b/seed_enumeration_fit.json`. Figure:
`paper/figures/exp_b_seed_enumeration.{pdf,png}`.
