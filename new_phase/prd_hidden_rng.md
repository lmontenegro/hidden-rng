# The Hidden RNG

## Entropy Failure Detectability Across Classical and Post-Quantum Cryptography

### Product Requirements Document — Research Paper

**Version 0.1 | Working Draft**

**SeQure Quantum Technology**

**Status:** Internal working document
**Audience:** Research team, Claude Code implementation
**Goal:** Academic journal submission

*This document is confidential. Do not distribute.*

---

## Contents

1. [Thesis and Motivation](#1-thesis-and-motivation)
2. [Scope and Non-Goals](#2-scope-and-non-goals)
   - 2.1 [In Scope](#21-in-scope)
   - 2.2 [Not in Scope](#22-not-in-scope)
3. [Algorithm Coverage](#3-algorithm-coverage)
4. [Entropy Failure Taxonomy](#4-entropy-failure-taxonomy)
   - 4.1 [Entropy Corpus Pre-Generation](#41-entropy-corpus-pre-generation)
   - 4.2 [Randomness Test Batteries (External, Research Team)](#42-randomness-test-batteries-external-research-team)
5. [Detection Methods](#5-detection-methods)
   - 5.1 [D1 — Per-Key Coefficient / Field Statistics](#51-d1--per-key-coefficient--field-statistics)
   - 5.2 [D2 — Cross-Key Population Analysis](#52-d2--cross-key-population-analysis)
   - 5.3 [D3 — Per-Operation Leakage (Signatures Only)](#53-d3--per-operation-leakage-signatures-only)
   - 5.4 [D4 — Machine Learning Distinguisher](#54-d4--machine-learning-distinguisher)
   - 5.5 [D5 — Seed Enumeration Attack](#55-d5--seed-enumeration-attack)
6. [Experimental Design](#6-experimental-design)
   - 6.1 [Sample Sizes](#61-sample-sizes)
   - 6.2 [Algorithm Parameters](#62-algorithm-parameters)
   - 6.3 [Implementation Stack](#63-implementation-stack)
   - 6.4 [Compute Requirements](#64-compute-requirements)
7. [Expected Results and Narrative Structure](#7-expected-results-and-narrative-structure)
8. [Central Claim](#8-central-claim)
9. [What to Discard from the Existing White Paper](#9-what-to-discard-from-the-existing-white-paper)
10. [What to Keep from the Existing White Paper](#10-what-to-keep-from-the-existing-white-paper)
11. [Target Venues](#11-target-venues)
12. [Open Questions Before Starting](#12-open-questions-before-starting)
13. [Claude Code Implementation Instructions](#13-claude-code-implementation-instructions)
    - 13.1 [Project Structure](#131-project-structure)
    - 13.2 [Module 0: Entropy Sources (src/entropy/sources.py)](#132-module-0-entropy-sources-srcentropysourcespy)
    - 13.3 [Module 0b: Entropy Corpus Generation (src/entropy/generate_corpus.py)](#133-module-0b-entropy-corpus-generation-srcentropygenerate_corpuspy)
    - 13.4 [Module 1: NIST SP 800-22 Testing (src/entropy/nist_test.py)](#134-module-1-nist-sp-800-22-testing-srcentropynist_testpy)
    - 13.5 [Module 2: RSA Key Generation (src/classical/rsa_keygen.py)](#135-module-2-rsa-key-generation-srcclassicalrsa_keygenpy)
    - 13.6 [Module 3: ECDSA Key Generation and Signatures (src/classical/ecdsa_keygen.py)](#136-module-3-ecdsa-key-generation-and-signatures-srcclassicalecdsa_keygenpy)
    - 13.7 [Module 4: Static ECDH Key Generation (src/classical/ecdh_keygen.py)](#137-module-4-static-ecdh-key-generation-srcclassicalecdh_keygenpy)
    - 13.8 [Module 5: DSA Key Generation and Signatures (src/classical/dsa_keygen.py)](#138-module-5-dsa-key-generation-and-signatures-srcclassicaldsa_keygenpy)
    - 13.9 [Module 6: PQC Key Generation (src/pqc/pqc_keygen.py)](#139-module-6-pqc-key-generation-srcpqcpqc_keygenpy)
    - 13.10 [Module 7: Per-Key Statistics — D1 (src/detection/per_key_stats.py)](#1310-module-7-per-key-statistics--d1-srcdetectionper_key_statspy)
    - 13.11 [Module 8: Cross-Key Population Analysis — D2 (src/detection/cross_key.py)](#1311-module-8-cross-key-population-analysis--d2-srcdetectioncross_keypy)
    - 13.12 [Module 9: HNP Lattice Attack — D3 (src/attacks/hnp_attack.py)](#1312-module-9-hnp-lattice-attack--d3-srcattackshnp_attackpy)
    - 13.13 [Module 10: RSA and PQC Seed Enumeration — D5 (src/attacks/seed_enum.py)](#1313-module-10-rsa-and-pqc-seed-enumeration--d5-srcattacksseed_enumpy)
    - 13.14 [Module 11: Machine Learning Distinguisher — D4 (src/detection/ml_classifier.py)](#1314-module-11-machine-learning-distinguisher--d4-srcdetectionml_classifierpy)
    - 13.15 [Module 12: Results Aggregation and Figure Generation](#1315-module-12-results-aggregation-and-figure-generation)
    - 13.16 [Module 13: Campaign Runner (scripts/run_all.sh)](#1316-module-13-campaign-runner-scriptsrun_allsh)
    - 13.17 [Dependency Installation (scripts/install.sh)](#1317-dependency-installation-scriptsinstallsh)
14. [Success Criteria](#14-success-criteria)

---

## 1 Thesis and Motivation

Modern cryptographic security proofs assume access to a high-entropy random source. When that assumption fails, the mathematical hardness of the underlying problem is preserved, but the key space actually sampled becomes small and enumerable. The central question this paper answers empirically is:

> *Given a realistic entropy failure, where in the cryptographic pipeline does the failure become observable — and does the answer change under the post-quantum migration?*

The post-quantum migration driven by NIST's August 2024 finalized standards (FIPS 203, 204, 205) is replacing RSA and ECC with ML-KEM and ML-DSA across the full stack. Every call site that previously generated an ECDSA key or an RSA modulus will, eventually, call an ML-KEM or ML-DSA equivalent. Each of those call sites consumes an entropy seed.

The central claim of this paper is the following:

> For many current standard signature and key-exchange algorithms, entropy failures propagate into observable structure in public output — in individual key statistics, in cross-key population structure, or in per-operation values — providing at least a post-hoc detection channel. For NIST-standardized post-quantum algorithms, cryptographic extraction in the key generation path eliminates all of these channels. The RNG becomes the sole audit point, and output-side certification is provably insufficient.

This has a direct practical implication. For classical algorithms, entropy failures eventually produce detectable artifacts in public cryptographic material, enabling forensic discovery even after the fact. The Heninger et al. 2012 batch-GCD analysis of millions of real-world RSA keys recovered private keys from embedded devices with weak boot-time entropy; blockchain researchers discovered biased ECDSA nonces in Bitcoin wallets by scanning the public ledger for repeated r values. These are not operational monitoring practices — they are academic post-mortems on public data — but they demonstrate that a forensic channel exists in principle for classical algorithms. For NIST post-quantum algorithms, cryptographic extraction in the key generation path eliminates even this forensic channel by construction. A key generated from a 64-bit seed is indistinguishable from a key generated from a certified quantum source by any output-side test we can construct, yet is recoverable in hours by seed enumeration. The post-quantum migration does not introduce new vulnerabilities, but it closes the forensic channels that have historically made entropy failures discoverable.

## 2 Scope and Non-Goals

### 2.1 In Scope

- Empirical detectability analysis across a defined set of classical and PQC algorithms.
- A unified entropy failure taxonomy applied consistently across all algorithms.
- Per-key statistical tests, cross-key statistical tests, and per-operation tests where applicable.
- Pre-generation and archival of a 500 MB entropy corpus per source, used as a fixed bitstream for all experiments and made available for external validation.
- A battery of randomness tests (NIST SP 800-22, Diehard, TestU01 BigCrush) applied to the raw entropy bitstreams — not to cryptographic keys — to demonstrate that broken sources pass standard RNG tests at the bitstream level. Running the test batteries on the pre-generated corpus is outside the Claude Code scope; corpus generation is in scope.
- A seed-enumeration attack demonstration for PQC algorithms and static ECDH.
- A formal statement of the detectability asymmetry.

### 2.2 Not in Scope

- Novel cryptanalytic attacks on any algorithm.
- Side-channel or timing attacks.
- Network-level entropy failures (VM snapshot reuse, boot-time entropy starvation), these are covered by the examples of weak prng data in the study.
- Key management or protocol design recommendations beyond what the experiments directly support.
- A comparison of QRNG vs. classical HRNG as entropy sources (this is a separate product question).

## 3 Algorithm Coverage

Table 1 defines the full experimental scope. The organizing principle is the path from entropy to public output: does entropy feed directly into algebraically structured public output, or does it first pass through a cryptographic extractor?

**Table 1: Algorithm coverage, entropy path, and expected detectability.**

| Algorithm | Type | Entropy path | Expected detectability | Detection channel |
|---|---|---|---|---|
| RSA-2048 | Classical KEM/sig | Random → prime search → n=pq | ✓ | Cross-key GCD on key population |
| ECDSA (secp256k1) | Classical sig | Random → nonce k → (r, s) | ✓ | Per-operation HNP / lattice on signatures |
| Static ECDH (P-256) | Classical KE | Random → scalar → point | Limited | Population distance analysis |
| DSA-2048 | Classical sig | Random → nonce k → (r, s) | ✓ | Per-operation HNP (same as ECDSA) |
| ML-KEM-768 | PQC KEM | Random → SHAKE → sampler → poly | None expected | Null result |
| ML-DSA-65 | PQC sig | Random → SHAKE → sampler → poly | None expected | Null result |
| SLH-DSA-128s | PQC sig | Random → PRF tree → key | None expected | Null result |
| Falcon-512 | PQC sig | Random → Gaussian sampler → NTRU | Unknown | Open question |

> **Note on Falcon-512.** Falcon's Gaussian sampler over an NTRU lattice is structurally different from SHAKE-based expansion. Whether seed-space compression leaves a detectable footprint in Falcon keys is a genuinely open question. This must be treated as an open question and reported honestly regardless of the outcome.

## 4 Entropy Failure Taxonomy

The same six entropy sources are applied uniformly across all algorithms. This is the key methodological decision: one failure taxonomy, tested everywhere, enabling direct cross-algorithm comparison.

**Table 2: Entropy sources, effective seed entropy, and real-world analogs.**

| Source ID | Description | Seed entropy (bits) | Real-world analog |
|---|---|---|---|
| `qrng` | Certified quantum source (SeQRNG) | 256 | Gold standard / positive control |
| `urandom` | OS RNG (/dev/urandom) | 256 | Well-configured server |
| `prng_short_seed` | AES-CTR, 64-bit seed | 64 | Embedded device, never-reseeded DRBG |
| `prng_biased` | Bernoulli p(0)=0.55 | ≈254 | Weak hardware noise source |
| `prng_fixed` | AES-CTR, seed=42, serial slices | 128 (joint: ≈0) | Factory-hardcoded seed, IoT supply chain |
| `prng_stuck` | Constant output | 0 | Theoretical anchor / completely broken |

The `prng_short_seed` and `prng_fixed` cases are the most important and most realistic. `prng_fixed` models a device shipping with a hardcoded DRBG seed: each key generation call draws a fresh consecutive slice of the AES-CTR stream, so individual keys are distinct and pass all statistical tests, but the entire key population is jointly compressible to a single 128-bit value. `prng_stuck` serves as a sanity-check anchor; it should fail NIST SP 800-22 tests, confirming the test apparatus is functioning.

### 4.1 Entropy Corpus Pre-Generation

Before any cryptographic experiment runs, a fixed entropy corpus is generated from each of the six sources and stored on disk. All subsequent modules draw from these files rather than calling the live source. This design has three benefits: reproducibility (every experiment uses the same bits), independence from API availability (the QRNG source need only be online once), and external verifiability (any reviewer can run their own test battery on the archived files).

**Corpus specification:**

- **Volume:** 500 MB (exactly 500 × 2²⁰ bytes) per source.
- **Format:** Raw binary, one file per source, named `corpus/{source_id}.bin`.
- **Metadata sidecar:** A JSON file `corpus/{source_id}.meta.json` recording: source ID, generation timestamp, software version, seed value (for `prng_short_seed`, recorded for reproducibility), SHA-256 hash of the binary file.
- **Total storage:** 6 × 500 MB = 3 GB.

**Generation instructions for Claude Code (Module 0b, `src/entropy/generate_corpus.py`):**

1. Instantiate each entropy source class from `sources.py`.
2. Write bytes in chunks of 1 MB to avoid memory pressure.
3. After writing, compute and verify the SHA-256 hash.
4. Write the metadata sidecar.
5. Log progress to stdout: bytes written, estimated time remaining.
6. For `QRNGSource`: rate-limit to the API's maximum throughput; expect generation to take several minutes. Log any API errors and retry with exponential backoff (max 5 retries).
7. For `StuckPRNG`: generation is trivial but include it for completeness of the corpus.

> **Scope boundary.** Running the randomness test batteries (NIST SP 800-22, Diehard, TestU01 BigCrush) on the corpus is outside the Claude Code scope. These tools are run externally by the research team on the generated `.bin` files. Claude Code is responsible only for generating and verifying the corpus.

### 4.2 Randomness Test Batteries (External, Research Team)

The following test batteries are applied by the research team to the pre-generated corpus files. They are documented here for completeness of the research design; they do not appear in the Claude Code implementation.

**Table 3: Randomness test batteries applied to the entropy corpus.**

| Battery | Tool | Data needed | Purpose |
|---|---|---|---|
| NIST SP 800-22 | NIST STS or `nistrng` | ≥10 MB | Standard regulatory battery |
| Diehard | `dieharder` | ≥12 MB | Classical battery, sensitive to different defects |
| TestU01 BigCrush | TestU01 (C library) | ≥200 MB | Most stringent available battery |

**Expected outcomes:**

- `prng_stuck`: fails all three batteries (sanity check on the apparatus).
- `prng_short_seed`, `prng_biased`, `prng_fixed`: expected to pass all three batteries. This is the key result at the bitstream layer: a broken entropy source is statistically indistinguishable from a good one, at the raw bit level.
- `urandom`, `qrng`: pass all three batteries.

This result, combined with the key-level null results from D1–D4, forms a complete chain of evidence: the broken source passes every standard randomness test at the bitstream layer and every statistical test at the key layer, yet the resulting keys are recoverable in hours by seed enumeration. The RNG is the only audit point at which the failure is observable.

## 5 Detection Methods

Five detection methods are applied uniformly across all algorithms and entropy sources. The goal is to give each algorithm the best possible chance of detection, so that null results are credible.

### 5.1 D1 — Per-Key Coefficient / Field Statistics

Chi-square goodness-of-fit of the key material against the theoretically expected distribution. Autocorrelation at lags {1, 2, 3, 5, 7, 10}.

- **RSA:** Distribution of prime candidates, bit-length of factors, LSB distribution of p and q.
- **ECDSA / ECDH:** Distribution of private scalar bytes.
- **DSA:** Distribution of private exponent bytes.
- **ML-KEM:** NTT coefficient distribution (12-bit, 768 per key).
- **ML-DSA:** s1/s2 symbol distribution (3-bit, 3840 per key).
- **SLH-DSA / Falcon:** Secret key byte distribution.

### 5.2 D2 — Cross-Key Population Analysis

- **RSA (primary):** Pairwise GCD on the full key population per entropy source. This is the Heninger et al. attack. Under `prng_fixed`, keys sharing a seed orbit should share prime factors.
- **ECC:** Pairwise Euclidean distance between public key points. Population clustering analysis.
- **PQC:** Pairwise Hamming distance on public key bytes. Population histogram.

### 5.3 D3 — Per-Operation Leakage (Signatures Only)

Applied to ECDSA, DSA. Collect N signatures per key and apply the HNP lattice attack. This is the realistic version of Experiment A from the existing white paper: the nonce generator is replaced with the short-seeded or fixed-seed PRNG, and the question is whether the induced nonce correlation makes the HNP tractable.

Parameters: N ∈ {200, 300, 500, 1000}, 50 independent keys per entropy source, lattice reduction via LLL then BKZ at block sizes {20, 25, 30}. Curve: secp256k1 (production standard, replacing the secp192r1 used in the white paper).

### 5.4 D4 — Machine Learning Distinguisher

Random Forest classifier (200 trees, 70/30 stratified split, 5-fold CV, one-vs-rest AUC) applied uniformly across all algorithms. Feature extraction adapted per algorithm as in D1. A production distinguisher is considered useful at AUC ≥ 0.8; chance is 1/6 ≈ 0.167 on six balanced classes.

### 5.5 D5 — Seed Enumeration Attack

For all PQC algorithms and for static ECDH: given the public key of a keypair generated from a secret short seed, enumerate all 2^seed_bits candidates, re-run key generation per candidate, and match on the public key. Demonstrated at seed_bits ∈ {20, 24, 28, 32}, extrapolated via log-linear fit.

This proves that the absence of detectable output structure does not imply security. The attack surface is the seed space, not the algorithm.

## 6 Experimental Design

### 6.1 Sample Sizes

**Table 4: Sample sizes per experimental component.**

| Component | N per cell | Notes |
|---|---|---|
| Statistical tests D1, D4 (all algorithms) | 10,000 keypairs | Per (algorithm, source) cell |
| Cross-key GCD, D2 (RSA) | 10,000 keypairs | Per source |
| Per-operation D3 (ECDSA, DSA) | 500 sigs / key, 50 keys | Per (source, N) cell |
| Seed enumeration D5 | 20 trials per seed size | Per algorithm |
| NIST SP 800-22 | 10⁷ bits | Per source |

### 6.2 Algorithm Parameters

- **RSA:** 2048-bit modulus (production standard).
- **ECDSA / ECDH:** secp256k1. This is the Bitcoin-relevant production curve and directly addresses the secp192r1 limitation of the existing white paper.
- **DSA:** 2048-bit / 256-bit (FIPS 186-4).
- **ML-KEM:** 768 (NIST Level 3, 192-bit security).
- **ML-DSA:** 65 (NIST Level 3, for symmetry with ML-KEM-768).
- **SLH-DSA:** SHAKE-128s.
- **Falcon:** 512.

### 6.3 Implementation Stack

- **Classical algorithms:** Python `cryptography` library with a custom RNG callback replacing the entropy source, verified via monkey-patching of the `os.urandom` call path.
- **PQC algorithms:** liboqs 0.15.0 with `OQS_randombytes_custom_algorithm` callback, as in existing Experiment B.
- **Lattice attacks:** fpylll 0.6.4 extended to secp256k1 dimensions.
- **ML:** scikit-learn, RandomForest 200 trees, same pipeline as existing Experiment B.
- **RSA GCD:** Custom batched GCD via `gmpy2`.
- **NIST SP 800-22:** `nistrng` Python package or NIST STS binary.

> **Critical requirement.** For each library, the RNG injection point must be verified to intercept all entropy draws made during key generation, not just the top-level seed. For liboqs this is confirmed via `OQS_randombytes_custom_algorithm`. For the Python `cryptography` library, the injection must be verified by comparing key populations across sources. If clean injection is not possible for a given algorithm, that algorithm must be dropped rather than producing misleading results.

### 6.4 Compute Requirements

secp256k1 HNP attacks at production key size require BKZ block sizes of 25–30 and server-class compute. Estimated requirement: a 32-core / 64 GB RAM cloud instance running for 48–72 hours for the full D3 campaign. All other experiments run on a single laptop.

## 7 Expected Results and Narrative Structure

The paper is organized around the following sequence of results, each building on the last.

**Result 1: RSA — cross-key detection works.**
Under `prng_fixed` and `prng_short_seed`, pairwise GCD on the RSA key population recovers shared prime factors. Per-key statistics are clean. The detection channel is cross-key, not per-key. RSA passes SP 800-22 and per-key tests but fails the population test.

**Result 2: ECDSA — per-operation detection works.**
Under `prng_short_seed` and `prng_fixed`, signatures generated with the short-seeded nonce generator show exploitable HNP structure. The lattice attack recovers the private key from a realistic signature count. Per-key statistics on public keys alone are clean. ECDSA passes SP 800-22, passes per-key tests, but the signature stream breaks under lattice attack.

**Result 3: Static ECDH — neither channel works well.**
Per-key statistics are clean. Cross-key population analysis shows limited signal. Seed enumeration recovers keys but leaves no detectable footprint. Static ECDH is a transitional case: it lacks the per-operation nonce leakage of ECDSA and behaves more like PQC in terms of output detectability.

**Result 4: ML-KEM, ML-DSA, SLH-DSA — all channels fail.**
Replicates and extends existing Experiment B to two additional algorithms and the full entropy source taxonomy. Coefficient statistics, population analysis, and ML distinguisher all return null results across the full failure gradient. Seed enumeration recovers keys efficiently.

**Result 5: Falcon — open question resolved.**
If Falcon leaks detectable structure due to its Gaussian sampler, report and analyze. If it does not, the general claim is strengthened. Either outcome is a contribution.

**Result 6: Seed enumeration is the universal attack vector.**
For all algorithms under `prng_short_seed` and `prng_fixed`, seed enumeration recovers keys regardless of whether output-side tests detect anything. The RNG is the attack surface in every case. Classical crypto gave defenders a detection channel; the post-quantum migration closes it.

**Result 7: NIST SP 800-22 fails to detect broken sources.**
`prng_short_seed` and `prng_fixed` pass the full SP 800-22 battery. This extends the output-side insufficiency argument from the key layer back to the raw entropy layer.

## 8 Central Claim

The paper's contribution as it should appear in an abstract:

> We demonstrate empirically that the NIST post-quantum migration changes the detectability of entropy failures in cryptographic key generation. For classical algorithms, entropy failures propagate into observable structure: RSA key populations with correlated seeds share prime factors recoverable by GCD; ECDSA nonce generators with compressed seed spaces leak private keys through the Hidden Number Problem. For ML-KEM, ML-DSA, and SLH-DSA, cryptographic extraction in the key generation path eliminates all of these channels. A key generated from a 64-bit seed is indistinguishable from a key generated from a certified quantum source by any coefficient-space, population-level, or machine-learning test we could construct, yet is recoverable in hours by seed enumeration. The post-quantum migration does not introduce new vulnerabilities, but it silences the detection channels that classical deployments relied on. The RNG becomes the sole audit point, and output-side certification is provably insufficient.

## 9 What to Discard from the Existing White Paper

- **Forced MSB-zeroing Experiment A.** Replace entirely with the realistic HNP experiment (D3) described above.
- **QRNG vs. PRNG framing.** The paper is about entropy quality and detectability, not quantum vs. classical randomness sources. SeQRNG appears only as the positive control.
- **"For the CISO" callout boxes.** Not appropriate for academic submission.
- **Grover paragraph in its current form.** Drop or rewrite with careful treatment of circuit complexity vs. query complexity.
- **secp192r1 results.** Replace with secp256k1.

## 10 What to Keep from the Existing White Paper

- Full Experiment B dataset and analysis, extended to ML-DSA-65, SLH-DSA, Falcon.
- SHAKE input-layer analysis (Section 3.6 of white paper). Condense but keep: rules out the SHAKE-artifact objection.
- Seed enumeration attack and log-linear fit, extended to longer demonstrated range.
- Extended null result across seed sizes 16–128 bits.

## 11 Target Venues

**Table 5: Target venues in approximate order of fit.**

| Venue | Rationale |
|---|---|
| USENIX Security | Strong empirical security work, practical implications valued |
| IEEE S&P | Systems security, broad algorithm coverage fits scope |
| ACM CCS | Cryptographic engineering, industry-relevant |
| CHES | If implementation angle emphasized |
| IEEE TIFS (journal) | Good fit for extended empirical work |
| TCHES (journal) | If hardware/embedded angle added |

The paper is not primarily a theory paper. Pure crypto venues (Crypto, Eurocrypt) are a poor fit.

## 12 Open Questions Before Starting

1. **RNG injection verification.** Confirm clean interception for each library before generating any data.
2. **Literature search.** Verify that output-invisibility of seed compression in lattice PQC has not been formally argued (it follows from SHAKE's extractor property and may exist as a theorem). Also check whether the ECDH null result has been previously observed.
3. **Falcon decision.** Decide early whether to include Falcon. If the Gaussian sampler question is too uncertain or the implementation cost too high, drop it rather than leaving an unresolved open question.
4. **secp256k1 compute budget.** Confirm server access for BKZ-25/30 lattice reduction before committing to secp256k1 HNP campaign.

## 13 Claude Code Implementation Instructions

This section provides fully explicit construction instructions for Claude Code to implement all experiments. Each module is self-contained. The overall project structure is defined first, followed by per-module instructions.

### 13.1 Project Structure

```
hidden-rng/
  corpus/                          # Pre-generated entropy (500 MB per source, 3 GB total)
    qrng.bin                       # Raw binary bitstream
    urandom.bin
    prng_short_seed.bin
    prng_biased.bin
    prng_fixed.bin
    prng_stuck.bin
    *.meta.json                    # SHA-256, timestamp, seed value, version
  src/
    entropy/
      sources.py                   # All 6 entropy source classes
      generate_corpus.py           # Corpus generation and verification (Module 0b)
    classical/
      rsa_keygen.py                # RSA key generation with injected entropy
      ecdsa_keygen.py              # ECDSA key generation + signature collection
      ecdh_keygen.py               # Static ECDH key generation
      dsa_keygen.py                # DSA key generation + signature collection
    pqc/
      pqc_keygen.py                # liboqs keygen for ML-KEM, ML-DSA, SLH-DSA, Falcon
    attacks/
      hnp_attack.py                # HNP lattice attack (secp256k1)
      rsa_gcd.py                   # Batched GCD attack on RSA populations
      seed_enum.py                 # Seed enumeration attack for PQC and ECDH
    detection/
      per_key_stats.py             # D1: chi-square, autocorrelation per algorithm
      cross_key.py                 # D2: pairwise distance / GCD analysis
      ml_classifier.py             # D4: Random Forest distinguisher
    results/
      make_figures.py              # Figure generation
      (JSON/CSV output, one file per campaign)
  notebooks/
    (Reproducibility notebooks, one per section)
  scripts/
    run_all.sh                     # Full campaign runner
    install.sh                     # Dependency installer
  paper/
    (LaTeX source)
```

### 13.2 Module 0: Entropy Sources (`src/entropy/sources.py`)

Implement a base class `EntropySource` with a single method `get_bytes(n: int) -> bytes`. Implement the following six subclasses:

**QRNGSource**
Pull from the SeQRNG REST API. Endpoint: `GET /api/v1/random?length={n}`. Pre-fetch 10 MB on construction and serve from a local buffer, refilling when the buffer drops below 1 MB. If the API is unavailable, raise a clear exception rather than falling back silently.

**UrandomSource**
Wrap `os.urandom(n)`.

**ShortSeedPRNG**
AES-CTR mode using Python's `cryptography` library. On construction, draw 8 bytes from `os.urandom` (64-bit seed), expand to a 32-byte AES key by hashing with SHA-256, initialize a stateful AES-CTR counter at zero, and serve bytes sequentially. The seed value must be logged to the results file for reproducibility.

**BiasedPRNG**
Generate bytes by drawing bits independently with P(bit = 0) = 0.55 using `numpy.random.Generator` with a fixed seed. Pack bits into bytes.

**FixedSeedPRNG**
AES-CTR with a hardcoded 128-bit key (integer value 42, zero-padded to 16 bytes). Serve bytes sequentially from the stream. Each call advances the counter; the stream is never reset between keypair generations. This ensures individual keypairs are distinct while the population is jointly compressible to the seed.

**StuckPRNG**
Return `bytes([0xAB] * n)` always.

Write a verification test: generate 1000 bytes from each source and confirm that `FixedSeedPRNG` produces identical output across two fresh instances (same seed, same counter start), and that `ShortSeedPRNG` produces different output across two instances (different random seeds).

### 13.3 Module 0b: Entropy Corpus Generation (`src/entropy/generate_corpus.py`)

This module is the first thing Claude Code runs. It generates 500 MB of raw binary data from each of the six entropy sources and stores them under `corpus/`. All subsequent modules consume these files; they do not call the live entropy sources directly.

1. Accept command-line arguments: `--size_mb` (default 500), `--source` or `--all_sources`, `--output_dir` (default `corpus/`).
2. For each requested source:
   1. Instantiate the source class from `sources.py`.
   2. Open `corpus/{source_id}.bin` for writing.
   3. Write in chunks of exactly 1 MB (1,048,576 bytes) to avoid memory pressure. Log progress to stdout every 50 MB.
   4. After writing all bytes, compute SHA-256 of the file using `hashlib` in streaming mode (do not load the full 500 MB into memory).
   5. Write `corpus/{source_id}.meta.json` containing:
      - `source_id`: string
      - `size_bytes`: integer
      - `sha256`: hex string
      - `generated_at`: ISO-8601 timestamp
      - `python_version`: string
      - `sources_module_version`: SHA-256 of `sources.py`
      - `seed_value`: for `ShortSeedPRNG` only, the 64-bit seed as an integer; `null` for all other sources
3. After all sources are written, print a summary table: source, file size, SHA-256 (first 16 hex chars), generation time.
4. **QRNG-specific handling:** The SeQRNG API may have rate limits. Implement chunked fetching with a configurable delay between requests (`--qrng_delay_ms`, default 100). On HTTP error, retry with exponential backoff (base 2s, max 5 retries, jitter). Log total API calls and wall time.
5. **Corpus reader utility:** Implement a helper function `corpus_reader(source_id, offset, n_bytes)` that opens the binary file, seeks to `offset`, and reads `n_bytes`. All key generation modules use this function rather than calling sources directly, advancing the offset as bytes are consumed. This ensures the same bits are never used twice across different experiments.

> **Offset tracking.** Each key generation module must track and persist the byte offset into its corpus file so that re-running a module does not reuse previously consumed bytes. Store the current offset in `corpus/{source_id}.offset.json`, updated after each module completes.

### 13.4 Module 1: NIST SP 800-22 Testing (`src/entropy/nist_test.py`)

1. Install `nistrng` via pip.
2. For each of the six entropy sources, generate exactly 10⁷ bits (1,250,000 bytes).
3. Run the full `nistrng` test battery. The battery includes: Frequency, Block Frequency, Runs, Longest Run, Binary Matrix Rank, Spectral (DFT), Non-Overlapping Template, Overlapping Template, Universal, Linear Complexity, Serial, Approximate Entropy, Cumulative Sums, Random Excursions, Random Excursions Variant.
4. Save results as a JSON file: per-source, per-test pass/fail and p-value.
5. Produce a summary table (LaTeX format) for inclusion in the paper.
6. Expected: `prng_stuck` fails multiple tests. All other sources pass. This is a sanity check on the apparatus.

### 13.5 Module 2: RSA Key Generation (`src/classical/rsa_keygen.py`)

1. Use the Python `cryptography` library.
2. Implement RNG injection by monkeypatching `cryptography.hazmat.primitives.asymmetric.rsa`'s call to `os.urandom` via a context manager that replaces `os.urandom` with the active entropy source for the duration of key generation. Verify injection is working by confirming that `StuckPRNG` causes key generation to produce deterministic output or raise a detectable error.
3. Generate 10,000 RSA-2048 keypairs per entropy source (6 sources, 60,000 total keypairs).
4. For each keypair, extract and store: public modulus `n` (hex string), public exponent `e`, bit length of `p`, bit length of `q`, LSB of `p`, LSB of `q`.
5. Save as JSON: `results/rsa_{source}_10k.json`.
6. Runtime estimate: approximately 2–4 hours for the full RSA campaign on a modern laptop. Parallelize across sources using `multiprocessing`.

### 13.6 Module 3: ECDSA Key Generation and Signatures (`src/classical/ecdsa_keygen.py`)

1. Use the Python `cryptography` library, curve secp256k1.
2. Implement RNG injection as in Module 2.
3. **Keypair campaign:** Generate 10,000 keypairs per entropy source. Store public key x and y coordinates as integers.
4. **Signature campaign:** For each of the 6 entropy sources and for N ∈ {200, 300, 500, 1000}:
   - Generate 50 independent private keys (using `urandom` for the private key scalar — the entropy source under test governs the nonce, not the key).
   - For each key, generate N signatures over random 32-byte messages. Each nonce draw uses the active entropy source.
   - Store: private key (for ground truth), list of (r, s, h) tuples.
5. Save keypair data as `results/ecdsa_keys_{source}.json`. Save signature data as `results/ecdsa_sigs_{source}_N{n}.json`.

> **Important.** In the signature campaign the private key is generated from `urandom` (strong entropy). Only the per-signature nonce is drawn from the entropy source under test. This correctly models the realistic failure scenario: a device with a good long-term key but a degraded nonce generator.

### 13.7 Module 4: Static ECDH Key Generation (`src/classical/ecdh_keygen.py`)

1. Use the Python `cryptography` library, curve P-256 (secp256r1).
2. Implement RNG injection as in Module 2.
3. Generate 10,000 static ECDH keypairs per entropy source.
4. Store public key x, y coordinates as integers.
5. Save as `results/ecdh_keys_{source}.json`.

### 13.8 Module 5: DSA Key Generation and Signatures (`src/classical/dsa_keygen.py`)

Structurally identical to Module 3 but using DSA-2048/256 (FIPS 186-4). Include only if DSA produces materially different results from ECDSA. If the HNP attack results are qualitatively the same, DSA may be presented as a brief confirmatory result rather than a full section.

### 13.9 Module 6: PQC Key Generation (`src/pqc/pqc_keygen.py`)

1. Use liboqs 0.15.0 via `oqs-python`.
2. Implement entropy injection via `OQS_randombytes_custom_algorithm(callback)`. The callback must be set before each key generation call and must draw from the active entropy source.
3. Algorithms: ML-KEM-768, ML-DSA-65, SPHINCS+-SHAKE-128s (SLH-DSA), Falcon-512.
4. Generate 10,000 keypairs per (algorithm, source) cell. Total: 4 × 6 × 10,000 = 240,000 keypairs.
5. Feature extraction per algorithm:
   - **ML-KEM-768:** NTT coefficients (12-bit integers, 768 per key).
   - **ML-DSA-65:** s1/s2 symbols (3-bit integers).
   - **SLH-DSA:** raw secret key bytes.
   - **Falcon-512:** secret key polynomial coefficients.
6. Save as `results/pqc_{alg}_{source}_10k.json`. Include: raw public key (hex), extracted features (list of ints), source ID, seed value (for `ShortSeedPRNG`).

### 13.10 Module 7: Per-Key Statistics — D1 (`src/detection/per_key_stats.py`)

For each (algorithm, source) cell:

1. **Chi-square goodness-of-fit.** Pool all features from the 10,000 keypairs. Compare observed frequency distribution to the theoretically expected distribution for that algorithm:
   - ML-KEM NTT coefficients: uniform on [0, 3328) after Barrett reduction.
   - ML-DSA symbols: centered binomial, η = 4.
   - RSA prime bytes: approximately uniform (after primality filtering).
   - ECC scalar bytes: approximately uniform on [1, n − 1].
   
   Use `scipy`'s `chisquare`. Apply Bonferroni correction for multiple comparisons across cells. Report p-value per cell.

2. **Autocorrelation.** Compute autocorrelation of the pooled feature sequence at lags {1, 2, 3, 5, 7, 10}. Report max |ρ| per cell.

3. Save results as `results/d1_stats_{alg}_{source}.json`.

### 13.11 Module 8: Cross-Key Population Analysis — D2 (`src/detection/cross_key.py`)

#### 13.11.1 RSA GCD Attack

1. Load the 10,000 RSA moduli per entropy source.
2. Implement batched GCD using the product-tree algorithm (Bach and Shallit / Bernstein batch GCD). Use `gmpy2.mpz` for arbitrary precision. The product-tree approach runs in O(n log² n) rather than O(n²).
3. For each source, report: number of pairs sharing a factor, list of recovered prime factors.
4. Under `prng_fixed`, expect a significant fraction of key pairs to share factors (keys generated from overlapping seed orbits). Under `urandom` and `qrng`, expect zero collisions.

#### 13.11.2 ECC / PQC Population Distance

1. For ECDH and ECDSA public keys: compute pairwise Euclidean distance between (x, y) coordinates in the affine representation. Sample 1,000 pairs randomly (full pairwise on 10k is 5 × 10⁷ pairs, expensive). Plot the distance histogram per source.
2. For PQC public keys: compute pairwise Hamming distance on the raw public key bytes. Sample 1,000 pairs randomly. Report mean and standard deviation per source. Expected mean is near 0.5 for all sources (random baseline).

### 13.12 Module 9: HNP Lattice Attack — D3 (`src/attacks/hnp_attack.py`)

This module implements the Hidden Number Problem attack on ECDSA and DSA using secp256k1. This requires `fpylll` and significant compute for production key sizes.

1. **Input:** A list of (r, s, h) triples from Module 3, a candidate private key (for success verification), and the number of signatures N.
2. **Attack construction (Boneh-Venkatesan embedding):**
   - For each signature, compute tᵢ = rᵢsᵢ⁻¹ mod n and uᵢ = −hᵢsᵢ⁻¹ mod n.
   - If the nonce kᵢ is drawn from a short-seeded generator, consecutive nonces are correlated: they are consecutive outputs of the same AES-CTR stream. The nonces are not biased in the MSB sense, but they lie in a low-dimensional subspace of Zₙ. The lattice construction must capture this: build the Boneh-Venkatesan lattice of dimension N + 2 as in the standard HNP construction, but note that the attack here is not exploiting bit-level bias but seed correlation. This may require a modified lattice construction that exploits the AES-CTR structure. **This is the technically open part of D3: if standard HNP fails because there is no bit-level bias, the signature campaign still provides a null result that is itself informative.**
   - Apply LLL reduction first. If LLL fails to recover the key, apply BKZ at block sizes {20, 25, 30} sequentially.
   - Report success/failure per trial. Success: recovered vector contains the private key.
3. **Repetitions:** 20 trials per (source, N) cell.
4. Save results as `results/hnp_{source}_N{n}.json`.

> **Technical note.** The standard HNP attack exploits known partial information about the nonce (e.g., MSB bits fixed to zero). With a short-seeded AES-CTR nonce generator, there is no bit-level bias — the nonces look uniform locally. The attack vector is the small seed space, which means the attacker can enumerate seeds and regenerate nonces, then match signatures. This is effectively a seed-enumeration attack on the nonce generator, not a classical HNP attack. The correct framing for ECDSA under `prng_short_seed` may therefore be D5 (seed enumeration) rather than D3 (HNP lattice). Implement both and report whichever succeeds. This distinction is itself a result: it clarifies whether seed-space attacks on ECDSA operate through the same channel as the PQC attack or a different one.

### 13.13 Module 10: RSA and PQC Seed Enumeration — D5 (`src/attacks/seed_enum.py`)

1. **Target algorithms:** ML-KEM-768, ML-DSA-65, SLH-DSA, Falcon-512, static ECDH (P-256), RSA-2048.
2. **Protocol:**
   - For each target algorithm and seed size s ∈ {20, 24, 28, 32} bits:
     1. Draw a secret seed of s bits from `os.urandom`.
     2. Generate a keypair using that seed (`ShortSeedPRNG` initialized with the s-bit seed).
     3. Record the public key.
     4. Enumerate all 2ˢ candidate seeds, regenerate the keypair for each, and match on the public key.
     5. Record wall time and the recovered seed.
   - Run 20 independent trials per (algorithm, seed size) cell.
   - Measure key generations per second: record total keypairs generated and total wall time.
3. **Log-linear fit:** Fit log₁₀(time) = a · seed_bits + b using `scipy` `linregress`. Report slope, intercept, 95% CI. Compare slope to theoretical prediction log₁₀(2) ≈ 0.301.
4. **Extrapolation table:** Extrapolate to seed sizes {40, 48, 64} bits. Report mean estimated time and 95% CI from the fit. Label each row with a real-world incident analog where applicable (Debian 2008: ≈15 bits; Android 2013: ≈32 bits).
5. Save as `results/seed_enum_{alg}_{seed_bits}.json`.

### 13.14 Module 11: Machine Learning Distinguisher — D4 (`src/detection/ml_classifier.py`)

1. **Feature extraction** (per algorithm, reuse from Module 6 / 7):
   - Moments: mean, variance, skewness, kurtosis of the coefficient / byte distribution.
   - Histogram bins: 16 equal-width bins over the coefficient range.
   - Autocorrelation: lags {1, 2, 3, 5, 7, 10}.
   - Total feature vector length: 26 (ML-KEM), 15 (ML-DSA), adapt similarly for other algorithms.
2. **Classifier:**
   - `sklearn.ensemble.RandomForestClassifier(n_estimators=200, random_state=42)`.
   - Labels: one per entropy source (6-class problem).
   - Train/test split: 70/30 stratified.
   - 5-fold cross-validation on the training set.
   - One-vs-rest ROC curve and AUC per source.
3. **Reporting:**
   - Overall accuracy (chance = 1/6 ≈ 0.167).
   - AUC per source (useful threshold: ≥ 0.8).
   - Feature importance: bar chart of the top 10 features.
4. Run the classifier separately per algorithm. Save as `results/d4_classifier_{alg}.json`.

### 13.15 Module 12: Results Aggregation and Figure Generation

Produce the following figures in both PDF (for LaTeX) and PNG (for presentations). Use `matplotlib` with a consistent style file.

1. **Randomness battery summary table.** Rows: entropy sources. Columns: NIST SP 800-22, Diehard, TestU01 BigCrush (pass/fail per battery, with selected p-values). Green = pass, red = fail. This table demonstrates that bitstream-level testing cannot distinguish broken from good sources.

2. **RSA GCD collision count.** Bar chart: number of shared-factor pairs per source.

3. **HNP attack success heatmap.** Rows: entropy source. Columns: N. Color: success rate (0–1). One panel per curve (ECDSA secp256k1, DSA).

4. **ML classifier ROC curves.** One subplot per algorithm. All six sources overlaid. Include the chance diagonal.

5. **Chi-square p-value bar chart.** Per (algorithm, source). Reference lines at α = 0.05 and α = 0.01. Replicate style of Figure 3 of the white paper, extended to all algorithms.

6. **Seed enumeration log-linear plot.** x-axis: seed bits. y-axis: log₁₀(wall time / seconds). One line per algorithm. Include the theoretical slope reference line.

7. **Detection channel summary table.** Rows: algorithms. Columns: D1 (per-key), D2 (cross-key), D3 (per-op), D4 (ML), D5 (seed enum). Cells: detected / not detected / N/A. This is the paper's central summary figure.

### 13.16 Module 13: Campaign Runner (`scripts/run_all.sh`)

```bash
#!/usr/bin/env bash
set -euo pipefail

# 0. Generate and verify 500 MB entropy corpus for all 6 sources
# (run once; subsequent steps read from corpus/*.bin)
python src/entropy/generate_corpus.py --size_mb 500 --all_sources

# NOTE: Randomness test batteries (NIST SP 800-22, Diehard, TestU01 BigCrush)
# are run by the research team externally on the corpus/*.bin files.
# This script does not invoke them.

# 1. Key generation campaigns (read entropy from corpus, parallelized by source)
python src/classical/rsa_keygen.py --n_keys 10000 --all_sources
python src/classical/ecdsa_keygen.py --n_keys 10000 --all_sources \
    --sigs 500 --n_sigkeys 50
python src/classical/ecdh_keygen.py --n_keys 10000 --all_sources
python src/classical/dsa_keygen.py --n_keys 10000 --all_sources \
    --sigs 500 --n_sigkeys 50
python src/pqc/pqc_keygen.py --n_keys 10000 --all_sources \
    --algs mlkem768 mldsa65 slhdsa128s falcon512

# 2. Detection methods
python src/detection/per_key_stats.py --all_algs --all_sources    # D1
python src/detection/cross_key.py --all_algs --all_sources        # D2
python src/attacks/hnp_attack.py --ecdsa --dsa                     # D3
python src/detection/ml_classifier.py --all_algs                   # D4
python src/attacks/seed_enum.py --all_algs                         # D5

# 3. Figure generation
python src/results/make_figures.py
```

### 13.17 Dependency Installation (`scripts/install.sh`)

```bash
#!/usr/bin/env bash
pip install cryptography oqs numpy scipy \
    scikit-learn matplotlib gmpy2 fpylll
# liboqs must be compiled from source with custom RNG callback:
# git clone https://github.com/open-quantum-safe/liboqs
# cmake -DOQS_USE_OPENSSL=ON -DBUILD_SHARED_LIBS=ON ..
# make -j$(nproc) && make install
# pip install oqs
#
# Randomness test batteries are run externally on corpus/*.bin:
# NIST SP 800-22: https://csrc.nist.gov/projects/random-bit-generation/sts-testing
# Diehard: apt install dieharder
# TestU01: http://simul.iro.umontreal.ca/testu01/tu01.html
```

## 14 Success Criteria

The paper is ready for submission when:

- 500 MB entropy corpus generated and SHA-256 verified for all six sources. Metadata sidecars present and complete.
- Randomness test batteries (run externally) confirm `prng_stuck` fails and all other sources pass NIST SP 800-22, Diehard, and TestU01 BigCrush.
- RSA GCD attack shows shared factors under `prng_fixed` and `prng_short_seed`, and zero collisions under `urandom`.
- ECDSA signature campaign produces a clear result (attack success or principled null) for each entropy source.
- ML-KEM, ML-DSA, SLH-DSA all return classifier AUC ∈ [0.49, 0.52] and chi-square p-values above α = 0.05 (after correction) for all non-stuck sources.
- Seed enumeration reproduces the log-linear fit with slope ≈ 0.301 ± 0.03 for at least three algorithms.
- Falcon result is resolved one way or the other with a clear explanation.
- The anomalous b=4, N=500 result from the existing white paper is resolved (more repetitions or an explanation).
- All code and data are available for reproduction.
