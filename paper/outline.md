# Paper outline — entropy-matters

- **Working title**: *When Entropy Fails: Empirical Bounds on Nonce-Bias Attacks and Blind Spots of Coefficient-Space Distinguishers for Post-Quantum Keygen*
- **Target venues**: USENIX Security, ACM CCS, or IACR ePrint (for the extended version)
- **Companion output**: SeQure white paper (Spanish, shorter, industry-focused)
- **Reproducibility**: public repo (`entropy-matters`) with QRNG cache, campaign CSVs, notebooks

---

## Abstract (draft)

Modern cryptography is specified under the assumption that the implementation
has access to a uniformly random bit source. In practice, entropy is supplied
by algorithmic RNGs whose quality can degrade silently. We quantify the impact
of this degradation on two deployed primitives. First, we replay the
Boneh–Venkatesan HNP attack against ECDSA on secp192r1 across 480 runs and
show that 6 bits of MSB nonce bias recover the private key from 80 signatures
in under half a second on a laptop (LLL only). A 60-run QRNG control,
generated from a self-certifying quantum source (SeQRNG), recovers no keys
even with N = 1000 signatures and BKZ block size 20. Second, we generate
10 000 keypairs of ML-KEM-768 and ML-DSA-87 under five entropy regimes — QRNG,
`/dev/urandom`, a short (64-bit) AES-CTR seed, a per-bit biased PRNG, and a
fixed-seed PRNG — and train a random-forest distinguisher on coefficient
features. The distinguisher is indistinguishable from chance (AUC ∈
[0.499, 0.508] one-vs-rest; accuracy 0.20 vs a 5-class chance of 0.20), chi²
p-values on pooled coefficients are consistent with uniformity for every
source, and autocorrelation up to lag 10 never exceeds 3.4 × 10⁻³. The two
results together substantiate the central claim: **coefficient-space tests on
PQC keys are blind to seed-predictability failures that remove up to all 192
bits of claimed ML-KEM-768 security**. Empirical security-margin reductions
are tabulated for both primitives. We argue that the cryptographic community
should require *source-level* entropy certification for PQC deployments, since
the post-keygen distribution carries no signal.

---

## 1. Introduction

- Motivation: entropy is the silent assumption of every key-generation and
  signing operation; failures are invisible in normal operation.
- Gap: ECDSA nonce-bias attacks have a mature lattice literature, but no one
  has empirically measured how PQC keygen responds to degraded entropy of the
  kinds a real RNG can produce (biased, short-seeded, stuck).
- Contributions:
  1. A reproducible empirical sweep of the HNP attack on secp192r1 over bias
     × N × 20 repetitions, including a QRNG negative control.
  2. A 100 000-keypair campaign on ML-KEM-768 and ML-DSA-87 with five entropy
     sources and a coefficient-space RF distinguisher.
  3. A closed-form security-margin model tying nominal bits to effective
     bits for each source (Table 2).
  4. Evidence that coefficient-space tests do not detect seed-predictability
     failures and an argument for source-level entropy certification.
- Roadmap.

## 2. Background

### 2.1 Hidden Number Problem for ECDSA

- Boneh–Venkatesan formulation; embedding of (m+2)-dim lattice.
- LLL → BKZ reduction; relation between bias bits, N, and lattice gap.
- Summary of prior attacks (Minerva 2019, Brumley et al., Ryan 2023).

### 2.2 ML-KEM / ML-DSA key generation

- ML-KEM-768: CBD sampler over SHAKE128 output, NTT representation in dk_PKE.
- ML-DSA-87: ExpandS with rejection sampling over SHAKE256; s1||s2 in {−η..η}.
- Why one would expect coefficient-level artifacts under degraded entropy and
  why we do not observe them (Section 6).

### 2.3 Entropy metrics

- Shannon and min-entropy; chi² goodness-of-fit; autocorrelation.
- SeQRNG self-certification primer (ETY / VIS / G2C triple, Bell-test based).

## 3. Threat model

- Pre-attack: attacker observes signatures or public keys, does not control the
  RNG.
- Post-compromise: attacker knows the PRNG seed distribution (e.g., a 64-bit
  seed space) or the seed itself (fixed-seed case).
- Out of scope: side channels, fault injection, supply-chain substitution of
  the algorithm implementation.

## 4. Experimental setup

- Hardware: 1 laptop, CPU only, ≤ 16 GB RAM. No GPU, no server-class compute.
- Software stack: Python 3.13, `fpylll 0.6.4` (LLL + BKZ), `liboqs 0.15.0` +
  `oqs-python 0.14.0` compiled from source, `scikit-learn 1.8`.
- Entropy sources (Exp B): `qrng` (SeQRNG REST API), `urandom`,
  `prng_short_seed` (AES-CTR, 64-bit seed), `prng_biased` (Bernoulli per-bit,
  p(0) = 0.55), `prng_fixed` (constant seed).
- Reproducibility: each run logs its full seed; QRNG bytes are cached offline
  (1 MB of prefetched entropy covered the whole Exp B campaign).

## 5. Experiment A — ECDSA nonce-bias attack

### 5.1 Protocol
- Curve secp192r1; 480 runs across bias ∈ {2, 4, 6, 8} × N ∈ {80..500} × 20
  reps. 60 control runs with QRNG nonces.
- BKZ block size capped at 20 to keep runtimes tractable on the laptop.

### 5.2 Results (Fig. 2, Table 1)
- bias = 8, N = 80 → 100 % recovery, median 0.35 s (LLL only).
- bias = 6, N = 80 → 100 % recovery, median 0.37 s.
- bias = 4, N ∈ [80..500] → 10 %..60 % (peaks at N = 300 with BKZ@20).
- bias = 2 → 0 % across the campaign (BKZ@20 is below threshold; would need
  block 25+).
- QRNG → 0 % across {200, 500, 1000}.

### 5.3 Effective security (Sec. 7)
- 6 bits bias × 80 signatures = 480 bits leaked, 2.5× log₂ n; margin drops
  from 96 to 0 bits (Table 2).

## 6. Experiment B — PQC coefficient-space distinguisher

### 6.1 Protocol
- 5 sources × 10 000 keypairs × {ML-KEM-768, ML-DSA-87} = 100 000 keypairs.
- Per keypair: extract NTT coefficients (ML-KEM) or s1||s2 symbols (ML-DSA)
  straight from the secret key; discard sk after extraction.
- Features (26 / 15): moments, histogram, autocorrelation at lags {1,2,3,5,7,10}.
- Classifier: `RandomForestClassifier(n_estimators=200)`, 70/30 stratified
  split, 5-fold CV; one-vs-rest ROC per source.

### 6.2 Results (Fig. 3, Fig. 4)
- Chi² pooled p-values: every cell is compatible with uniformity (only
  `ML-KEM-768 + prng_fixed` is borderline at p = 0.043; still not significant
  after multiple-comparison correction).
- Autocorrelation lag 1..10: ≤ 3.4 × 10⁻³ everywhere.
- RF distinguisher: accuracy 0.2028 / 0.2034 vs chance 0.20; AUC ∈ [0.499,
  0.508]; feature importances are near-uniform across the 26/15 inputs.

### 6.3 Interpretation
- liboqs' sampling pipelines (CBD + NTT for ML-KEM; ExpandS + rejection
  sampling for ML-DSA) act as cryptographic extractors: a 256-bit input seed
  is absorbed by SHAKE and the downstream output is indistinguishable from
  uniform even when the seed itself is fixed.
- Therefore coefficient-space tests are a type-II failure: they report "OK"
  on the most catastrophic entropy regime we can build (fixed seed → single
  reachable keypair).

## 7. Security-margin reduction

- Table 2 (from `paper/security_margin.md`):
  - Exp A: 6–8 bits of bias erase the full 96-bit margin at secp192r1.
  - Exp B: a 64-bit-seed PRNG removes 128 bits of ML-KEM-768 security and 192
    of ML-DSA-87, while being invisible to every coefficient-space test we
    ran. A fixed-seed PRNG removes the entire claimed level.
- Per-bit biased PRNGs with a 256-bit seed retain ≈ 254 bits after SHAKE,
  which matches the null coefficient-space result and explains why that
  threat model is the weakest of the three degraded regimes.

## 8. Discussion

- Why source certification matters more than output testing for PQC.
- The asymmetry with ECDSA: classical algebraic key-recovery attacks surface
  entropy failures; lattice-based PQC hides them behind an extractor.
- Practical recommendation: QRNG / certified source at the point of entropy
  generation, with a published certification budget per keypair.
- Limitations: secp192r1 vs secp256k1 (BKZ cost), BKZ block cap 20 in the
  campaign, RF on coefficient-only features (no timing / signature features).

## 9. Related work

- Minerva (2019); Brumley et al.; Ryan (2023) on ECDSA HNP.
- Quside/ICFO 2025 TLS-PQC QRNG integration paper.
- UC3M 2024 OpenSSL QRNG evaluation.
- Bernstein & Lange on randomness failures in deployed crypto.

## 10. Conclusion

- The quantitative result is stark: **an invisible 64-bit-seed PRNG removes
  128 bits of ML-KEM-768 security**, and **a 6-bit nonce bias removes all 96
  bits** of secp192r1 security. Coefficient-space tests never see the first
  failure, so the certificate must live at the source. Self-certifying QRNGs
  are one instantiation of that requirement; future work should formalize
  others.

---

## Figure / table inventory (for reviewer)

| # | File | Panel |
|---|------|-------|
| 1 | `paper/figures/paper_hero.pdf` | Two-panel headline: Exp A bars (bias → recovery) | Exp B AUCs (≈ 0.5) |
| 2 | `paper/figures/exp_a_heatmap.pdf` | Success rate over bias × N |
| 3 | `paper/figures/exp_a_threshold.pdf` | Min signatures needed for ≥ 50 / 80 / 100 % recovery |
| 4 | `paper/figures/exp_a_qrng_vs_biased.pdf` | QRNG control vs biased arms |
| 5 | `paper/figures/exp_b_mlkem_hist.pdf` | ML-KEM-768 NTT coefficient histograms per source |
| 6 | `paper/figures/exp_b_mldsa_hist.pdf` | ML-DSA-87 s1||s2 symbol frequencies per source |
| 7 | `paper/figures/exp_b_chi2_pvalues.pdf` | Chi² p-values per (algo, source) |
| 8 | `paper/figures/exp_b_mlkem768_roc.pdf` | ML-KEM-768 one-vs-rest ROC |
| 9 | `paper/figures/exp_b_mlkem768_confusion.pdf` | RF confusion matrix, row-normalized |
| 10 | `paper/figures/exp_b_mlkem768_feature_importance.pdf` | Top RF features |
| 11 | `paper/figures/exp_b_mldsa87_roc.pdf` | ML-DSA-87 one-vs-rest ROC |
| 12 | `paper/figures/exp_b_mldsa87_confusion.pdf` | RF confusion matrix, row-normalized |
| 13 | `paper/figures/exp_b_mldsa87_feature_importance.pdf` | Top RF features |

| Table | Source |
|-------|--------|
| 1 | `results/experiment_a/summary.csv` — Exp A campaign rollup |
| 2 | `paper/security_margin.md` — effective security per source / algorithm |
| 3 | `results/experiment_b/summary.csv` — Exp B chi² / autocorr / CV accuracy per cell |

---

## Open tasks before camera-ready

- [ ] Extend Exp A to secp256k1 with BKZ block 25+ on a c5.xlarge (deferred
      from the laptop campaign).
- [ ] Add a seed-enumeration attack demo for `prng_short_seed` to make the
      Exp B point concrete end-to-end (brute-force the 2⁶⁴ space with a
      reduced-round test).
- [ ] Optional: replay Exp B with a fault-injection-style degraded QRNG
      (simulated stuck bits) to probe the boundary of the SHAKE extractor.
