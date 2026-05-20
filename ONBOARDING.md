# Onboarding — Hidden RNG project (continuing on a fresh machine)

You are picking up the *Hidden RNG* research project mid-flight. This guide
contains everything a new Claude session needs to be useful from message one.

## Project at a glance

**Paper:** *"The Hidden RNG: Entropy Failure Detectability Across Classical
and Post-Quantum Cryptography"* by Lucho / SeQure. Targets USENIX Security,
IEEE S&P, or ACM CCS.

**PRD:** `new_phase/prd_hidden_rng.md` (the load-bearing spec — read first).

**Central claim:** PQC keygen's SHAKE / AES-CTR expansion eliminates the
output-side detection channels that classical algorithms provide for entropy
failures. RNG becomes the sole audit point. Yet entropy-degraded PQC keys
remain recoverable by direct seed enumeration — output-side certification is
provably insufficient.

## Phases 1–4 status (already done on laptop)

| Phase | Module(s) | State |
|---|---|---|
| 1 — Corpus | `hidden-rng/src/entropy/sources.py`, `generate_corpus.py` | 24 GB corpus generated, SHA-256 verified |
| 2 — Keygen | `hidden-rng/src/{classical,pqc}/*` | 65 production cells, 1.7 GB JSONL |
| 3 — Detection | `hidden-rng/src/detection/*`, `attacks/*` | D1, D2, D4, D5 outputs in `results/detection/` |
| 4 — Figures + followups | `hidden-rng/src/results/make_figures.py`, `attacks/multi_device_rsa.py` | 5 paper figures in `hidden-rng/paper/figures/` |

## Key decisions and pivots from PRD literal text

PRD §6.3 explicitly anticipates that named libraries may not allow clean
injection. Three documented pivots, all empirically verified by
`verify_injection_via_fixed()` tests:

1. **RSA**: PRD says `cryptography` lib + monkeypatch `os.urandom`. Empirically
   this is bypassed by OpenSSL's C-level RAND_bytes (`bytes_consumed = 0` for
   both stuck keygens; keys differ). **Pivoted to pycryptodome's
   `RSA.generate(randfunc=...)`** — clean Python-level injection verified.
2. **ECDSA / ECDH**: Same OpenSSL bypass issue. **Pivoted to pure-Python
   `ecdsa` library** which accepts `entropy=` callable on both
   `SigningKey.generate` and `sign`.
3. **PQC**: PRD spec works as-written via liboqs's
   `OQS_randombytes_custom_algorithm` — true C-level injection.

Other notable decisions:
- ML-DSA-65 s1/s2 secret coefficients are **uniform** on `[-η, η]` per FIPS
  204 §4.1, **not centered binomial** (centered binomial is ML-KEM's noise
  sampler). Caught this bug during D1 implementation.
- Multi-device RSA "Heninger" wrapper as currently built only produces
  birthday-paradox full-key collisions (111 / 6 / 1 / 0 at s=12/16/20/24,
  N=1000). The true Heninger 2012 shared-prime mechanism needs a two-phase
  boot-entropy starvation wrapper (deferred).

## Key empirical findings

- **PQC null confirmed.** Across all 4 PQC algorithms (ML-KEM-768, ML-DSA-65,
  Falcon-512, SLH-DSA-SHAKE-128s), `prng_short_seed`, `prng_biased`,
  `prng_fixed` are **indistinguishable** from urandom/qrng by:
    - D1 chi-square with algorithm-aware features (NTT coeffs / s1+s2 nibbles)
    - D2 pairwise Hamming distance (~0.5 baseline for all sources)
    - D4 Random Forest classifier (per-source AUC ≈ 0.59–0.61, chance level)
  Only `prng_stuck` (degenerate collapse) is detectable.
- **Classical detection works for bias** but only there:
    - RSA-2048 D4 AUC on `prng_biased` = **0.99**
    - ECDH-P256, ECDSA-secp256k1 D4 AUC on `prng_biased` = **0.82–0.83**
- **D5 seed enumeration is the universal attack vector.** Log-linear cost
  scaling with slope ≈ log10(2) ≈ 0.301 (r² > 0.97) across 5 algorithms;
  ML-KEM-768 32-bit seed recoverable in **5.8 hours** on a laptop. ECDH-P256:
  80.7 days. Falcon-512: 10 years. SLH-DSA: 94 days.

## Deferred work — this is what cloud / future sessions should pick up

1. **D3 HNP lattice attack on ECDSA secp256k1.** PRD §6.4 calls for
   32-core / 64 GB / 48–72 hours. Inputs are the existing
   `hidden-rng/results/ecdsa_sigs_*.jsonl` files (315 MB total — rsync these
   to the cloud VM rather than transferring the 24 GB corpus). Use fpylll for
   LLL → BKZ-{20,25,30}. PRD §13.12 itself flags that the standard HNP
   attack may not apply to short-seeded AES-CTR nonces (no MSB bias) and may
   collapse to D5 seed enumeration on the nonce generator — report whichever
   succeeds.
2. **Falcon-512 algorithm-aware D1 extractor.** Currently shows up as
   "structural*" in the summary table because raw bytes of Falcon's SK aren't
   uniform by design. Need to parse variable-length Huffman SK encoding for
   the polynomial coefficients. Laptop-doable.
3. **Two-phase boot-entropy RSA wrapper** for replicating Heninger 2012's
   actual shared-prime mechanism. Needs (boot-entropy → first prime) +
   (reseed → second prime) split.
4. **LaTeX paper writeup.** Figures are ready; PRD §11 lists target venues.

## Repo and data layout

```
entropy-matters/                           ← git repo root (in git: yes)
  hidden-rng/                              ← new-phase project root
    src/entropy/                           sources.py, generate_corpus.py
    src/classical/                         rng_injection, rsa, ecdsa, ecdh
    src/pqc/pqc_keygen.py                  ML-KEM, ML-DSA, Falcon, SLH-DSA
    src/detection/                         features, per_key_stats, cross_key, ml_classifier
    src/attacks/                           seed_enum, multi_device_rsa
    src/results/make_figures.py            Module 12 figure generator
    scripts/run_production.sh              full pipeline orchestrator (resumable)
    corpus/                                24 GB, GITIGNORED — regenerate via generate_corpus.py
      *.meta.json                          SHA-256 sidecars (committed)
    results/                               1.7 GB production keygen JSONL, GITIGNORED
      detection/                           D1/D2/D4/D5 aggregate JSON (committed)
      multi_device_rsa/                    4 cells × N=1000 (committed)
    paper/figures/                         5 paper figures, PDF + PNG (committed)
    tests/test_sources.py                  pytest verification
  new_phase/prd_hidden_rng.md              PRD (load-bearing)
  src/, results/, paper/                   LEGACY Exp A/B (reference only — do not extend)
```

## Cloud VM continuation — D3 HNP lattice attack

```bash
# 1. Clone
git clone git@github.com:lmontenegro/hidden-rng.git entropy-matters
cd entropy-matters

# 2. Python + deps
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install fpylll                         # heavy — needed for D3

# 3. Transfer the ECDSA signature data from the laptop (NOT the corpus):
#    rsync -avh --progress laptop:.../hidden-rng/results/ecdsa_sigs_*.jsonl \
#          hidden-rng/results/
#    Total: ~315 MB. Skip the 24 GB corpus — D3 doesn't need it.

# 4. Run D3 (TODO — module to be written; not yet in the repo)
#    The attack reads ecdsa_sigs_{source}_N{N}.jsonl, constructs the
#    Boneh-Venkatesan HNP lattice from N (r, s, h) triples, runs LLL then
#    BKZ at block sizes {20, 25, 30}, reports per-trial success vs source.
```

## How to be helpful from message one in a new session

- Treat `hidden-rng/` as the active project. The parent `src/experiment_a/`
  and `src/experiment_b/` are reference-only legacy.
- Always run a `verify_injection_via_fixed()` test against `prng_fixed`
  corpus before generating any new production data — PRD §6.3 gate.
- When D1 shows "DETECTED" on an algorithm, check whether the signal also
  appears on `urandom` / `qrng`. If yes, it's structural (encoding artifact),
  not an entropy detector. The summary table figure already flags this.
- D3 HNP is the biggest open item. PRD §13.12 notes uncertainty about
  whether standard HNP applies to short-seeded AES-CTR nonces — be prepared
  to pivot to D5-on-nonce-generator if standard HNP fails.

## Pointers to detailed memory

The original laptop session has detailed memory at
`~/.claude/projects/-Users-luis-Dev-entropy-matters/memory/`:
- `user_role.md`, `project_entropy_matters.md`, `project_expb_vulnerability_work.md`,
  `project_hidden_rng_phase.md`, `project_injection_strategy.md`,
  `project_detection_headlines.md`, `project_artifacts_inventory.md`.
That memory is local to the laptop's `~/.claude` and does not transfer with
the git repo. This onboarding doc condenses what's load-bearing.
