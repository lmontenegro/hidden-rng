# Methodology walkthrough — entropy-matters

A narrative, step-by-step tour of what was built, how, and what the actual
code looks like at each decision point. Intended as companion reading for
anyone reviewing the paper, reproducing the results, or onboarding to the
codebase.

If you want the business framing, read `paper/explicacion.md`. If you want
the formal arguments, read `paper/usenix/main.pdf` or `paper/whitepaper_sequre/whitepaper.pdf`.
This document sits between the two: prose but grounded in code.

---

## Table of contents

1. [Project goal and shape](#1-project-goal-and-shape)
2. [Phase 0 — Entropy sources](#2-phase-0--entropy-sources)
3. [Phases 1–2 — Experiment A (ECDSA HNP)](#3-phases-12--experiment-a-ecdsa-hnp)
4. [Phases 3–4 — Experiment B (ML-KEM / ML-DSA)](#4-phases-34--experiment-b-ml-kem--ml-dsa)
5. [Phase 5 — Paper prep](#5-phase-5--paper-prep)
6. [How to reproduce everything](#6-how-to-reproduce-everything)

---

## 1. Project goal and shape

The question the project set out to answer: **how much security is lost
when the entropy feeding deployed cryptography degrades**, measured on
two algorithm families — classical ECDSA and the NIST post-quantum
primitives ML-KEM-768 and ML-DSA-87 — and under a common entropy harness
that lets us swap the underlying RNG in a single line.

The shape of the repo reflects that:

```
entropy-matters/
  src/
    entropy/        # RNG implementations (QRNG client + PRNG failure modes)
    experiment_a/   # ECDSA + Hidden Number Problem attack
    experiment_b/   # liboqs keygen + coefficient analysis + distinguisher
    common/         # shared stats + plotting
  results/          # per-campaign JSONL + CSV + NPZ outputs
  paper/            # white paper, USENIX, ACM CCS, figures, walkthrough
  notebooks/        # reproducibility notebooks (load results, redo figures)
  scripts/          # install liboqs, fetch QRNG dataset, compute margins
  config/experiments.yaml   # single source of truth for campaign params
```

All campaign parameters live in `config/experiments.yaml` (see
Section 6). Nothing in this project is curve-secret, algorithm-secret, or
GPU-bound: it runs end-to-end on a laptop.

---

## 2. Phase 0 — Entropy sources

### Goal

Build a common abstraction so that every downstream experiment can draw
bytes from any of five regimes by changing a single object. The five
regimes (`src/entropy/biased_rng.py`, `src/entropy/seqrng_client.py`):

| Name | What it models |
|---|---|
| `qrng` | Self-certifying quantum source (SeQRNG REST API), cached locally |
| `urandom` | OS RNG baseline |
| `prng_short_seed` | AES-CTR seeded with only 64 bits of real entropy |
| `prng_biased` | Per-bit Bernoulli with $p(0) = 0.55$ |
| `prng_fixed` | A single constant seed — every call produces the same stream |

### How it was done

Every source implements a one-method interface:

```python
class EntropySource:
    name: str
    def read(self, n: int) -> bytes: ...
```

Nothing else. Downstream code never knows whether it is pulling from a
quantum source or a pathological fixed-seed PRNG.

The QRNG side wraps the SeQRNG REST API. A dotenv-loaded token auths,
and a `CachedQRNGSource` lets us pre-fetch ~1 MB of bytes once and read
them offline for the rest of the campaign. That cache is what every
QRNG-labelled cell in the paper was driven by:

```python
# src/entropy/seqrng_client.py (excerpt)
def _post_get_data(cfg: SeQRNGConfig, package_size: int, package_total: int):
    body = {"output_type": "base64", "package_size": package_size,
            "package_total": package_total}
    r = requests.post(f"{cfg.endpoint}/api/v1/get_data",
                      headers={"Authorization": f"Bearer {cfg.token}"},
                      json=body, verify=cfg.verify_ssl, timeout=cfg.timeout)
    r.raise_for_status()
    return r.json()  # contains base64-encoded payload + quality metrics
```

The biased-RNG side is where the Experiment A failure-mode model lives.
The key class is `MSBFixedNonceRNG`: it produces uniformly-random bytes
and then forces the top `bias_bits` to zero within each aligned word:

```python
# src/entropy/biased_rng.py (the failure-mode model for Exp A)
class MSBFixedNonceRNG(EntropySource):
    def __init__(self, bias_bits: int, word_bytes: int, seed=None):
        self.bias_bits = bias_bits      # MSBs to force to 0
        self.word_bytes = word_bytes    # 24 for secp192r1, 32 for secp256k1
        self._rng = np.random.default_rng(seed)

    def read(self, n: int) -> bytes:
        words = self._rng.bytes(n)
        buf = bytearray(words)
        full_zero_bytes, remainder_bits = divmod(self.bias_bits, 8)
        for offset in range(0, n, self.word_bytes):
            for j in range(full_zero_bytes):
                buf[offset + j] = 0
            if remainder_bits:
                mask = 0xFF >> remainder_bits
                buf[offset + full_zero_bytes] &= mask
        return bytes(buf)
```

**This is the class that models an RNG failure** — a source that silently
emits nonces whose MSBs are predictable. It is *not* a general-purpose
PRNG; it is a calibrated simulation of a specific bug. See
`paper/usenix/sections/05_experiment_a.tex` §5.1 (Scope of the
comparison) for why that distinction matters.

The other PRNG failures look like this:

```python
class ShortSeedAESCTR(_AESCTRKeystream):
    """AES-CTR whose effective seed space is 2**seed_bits."""
    def __init__(self, seed_bits: int = 64, seed=None):
        if seed is None: seed = secrets.randbits(seed_bits)
        seed &= (1 << seed_bits) - 1
        key = hashlib.sha256(seed.to_bytes((seed_bits+7)//8, "big")).digest()[:16]
        super().__init__(key, name=f"aes_ctr_short_seed_{seed_bits}b")

class BiasedBitPRNG(EntropySource):
    def __init__(self, p0: float = 0.55, seed=None):
        self.p0 = p0
        self._rng = np.random.default_rng(seed)
    def read(self, n: int) -> bytes:
        bits = (self._rng.random(n * 8) >= self.p0).astype(np.uint8)
        return np.packbits(bits).tobytes()

class FixedSeedAESCTR(_AESCTRKeystream):
    """Same seed every time — worst-case catastrophic failure."""
    def __init__(self, seed: int = 42):
        key = hashlib.sha256(seed.to_bytes(16, "big")).digest()[:16]
        super().__init__(key, name=f"aes_ctr_fixed_seed_{seed}")
```

### Verification

Before trusting any of this, we pushed each source through
`src/entropy/analyzer.py` (Shannon, min-entropy, chi², monobit). The
baseline results on 100 kB samples:

| Source | Shannon (bit/byte) | Min-entropy | Chi² p | Monobit |
|---|---|---|---|---|
| urandom | 7.998 | 7.81 | 0.36 | 0.5000 |
| prng_short_seed | 7.998 | 7.79 | 0.46 | 0.5008 |
| prng_biased | 7.941 | 6.88 | **0.00** | 0.450 |
| prng_fixed | 7.998 | 7.82 | 0.65 | 0.5003 |
| qrng (cache) | 7.99984 | — | 0.82 | 0.49986 |

Reproducible in `notebooks/01_entropy_quality.ipynb`. Observation: the
biased source is the only one that visibly fails byte-level chi², yet it
turns out to be the least dangerous of the three PRNG degradations for
the downstream PQC experiment (Section 4). That counter-intuitive fact
is one of the paper's punchlines.

---

## 3. Phases 1–2 — Experiment A (ECDSA HNP)

### Goal

Measure how ECDSA key recovery via the Hidden Number Problem (HNP)
scales as a function of (a) how many MSBs of each nonce leak to the
attacker and (b) how many signatures the attacker sees. Compare against
a positive-control arm where the nonce has no MSB leakage at all.

### How it was done

**Signer** (`src/experiment_a/ecdsa_signer.py`). A thin wrapper around
the `ecdsa` library that takes an `EntropySource` for nonce generation:

```python
class ECDSASigner:
    def __init__(self, curve_name="secp256k1", entropy=None, private_key=None,
                 keygen_entropy=None):
        self.curve = get_curve(curve_name)
        self.n = self.curve.generator.order()
        self.word_bytes = curve_word_bytes(self.curve)
        self.entropy = entropy or URandomSource()
        if private_key is None:
            private_key = _draw_scalar(keygen_entropy or URandomSource(),
                                        self.n, self.word_bytes)
        self.private_key = private_key
        self.public_key_point = private_key * self.curve.generator

    def _draw_nonce(self) -> int:
        while True:
            k = int.from_bytes(self.entropy.read(self.word_bytes), "big")
            if 1 <= k < self.n:
                return k

    def sign(self, msg: bytes) -> Signature:
        n = self.n
        h = hash_msg_to_int(msg, n)
        while True:
            k = self._draw_nonce()
            r = (k * self.curve.generator).x() % n
            if r == 0: continue
            s = (inverse_mod(k, n) * (h + r * self.private_key)) % n
            if s == 0: continue
            return Signature(r=r, s=s, h=h, k=k, msg=msg)
```

The biased-arm signer is constructed as `ECDSASigner(curve_name="secp192r1",
entropy=MSBFixedNonceRNG(bias_bits=b, word_bytes=24, seed=...))`. The
QRNG-arm signer swaps in `CachedQRNGSource(...)` for the `entropy`
argument. Nothing else changes.

**Attack** (`src/experiment_a/hnp_attack.py`). The embedding lattice
construction follows Boneh–Venkatesan:

```python
def _build_lattice(ts, us, n, bias_bits):
    m = len(ts)
    K = 1 << bias_bits        # 2^b; scales the nonce leakage
    dim = m + 2
    B = IntegerMatrix(dim, dim)
    for i in range(m):
        B[i, i] = K * n       # the n*I_m block, scaled
    for i in range(m):
        B[m, i]     = (K * ts[i]) % (K * n)
        B[m + 1, i] = (K * us[i]) % (K * n)
    B[m, m]         = 1
    B[m + 1, m + 1] = n
    return B

def hnp_attack_msb(signatures, n, bias_bits, public_key_point, generator,
                   bkz_block_sizes=(20, 25, 30)):
    ts, us = [], []
    for sig in signatures:
        s_inv = pow(sig.s, -1, n)
        ts.append((sig.r * s_inv) % n)
        us.append((sig.h * s_inv) % n)
    B = _build_lattice(ts, us, n, bias_bits)

    LLL.reduction(B)                                 # polynomial-time pass
    if (key := _scan_for_key(B, n, pk_point, G)): return Success(key)
    for block in bkz_block_sizes:                    # escalate if needed
        if block >= B.nrows: break
        BKZ.reduction(B, BKZ.Param(block_size=block))
        if (key := _scan_for_key(B, n, pk_point, G)): return Success(key)
    return Failure()
```

The scan checks each row of the reduced basis against the public key
— a successful row yields a candidate private scalar whose product with
the generator matches the public-key point.

**Runner** (`src/experiment_a/runner.py`). Iterates every campaign cell
deterministically — the seed of each run is derived from
`(arm, bias_bits, n_sigs, rep)` so the whole campaign is reproducible:

```python
def run_one_cell(arm, bias_bits, n_sigs, rep, curve_name="secp192r1"):
    tag = f"{arm}|b={bias_bits}|N={n_sigs}|rep={rep}"
    seed_bytes = hashlib.sha256(tag.encode()).digest()
    priv_seed = int.from_bytes(seed_bytes[:16], "big")
    nonce_seed = int.from_bytes(seed_bytes[16:], "big")

    if arm == "biased":
        entropy = MSBFixedNonceRNG(bias_bits, word_bytes=24, seed=nonce_seed)
    else:  # qrng
        entropy = CachedQRNGSource.from_cache(cache_dir, offset=...)
    signer = ECDSASigner("secp192r1", entropy=entropy,
                         private_key=priv_seed % (curve.n - 1) + 1)

    messages = [f"{tag}|msg={i}".encode() for i in range(n_sigs)]
    sigs = signer.sign_many(messages)
    result = hnp_attack_msb(sigs, signer.n, bias_bits,
                            signer.public_key_point, signer.generator,
                            bkz_block_sizes=(20,))
    return result
```

### Campaign parameters

From `config/experiments.yaml`:

```yaml
experiment_a:
  curves:
    validation: "SECP192r1"   # what was actually run (secp256k1 needs a server)
  bias_levels: [2, 4, 6, 8]
  signature_counts: [80, 100, 150, 200, 300, 500]
  repetitions: 20
  bkz_block_size: 20          # capped for laptop-tractability
  qrng_signature_counts: [200, 500, 1000]
  qrng_repetitions: 20
```

Total: $4 \times 6 \times 20 = 480$ biased runs plus $3 \times 20 = 60$
QRNG runs = **540 independent attack attempts**, ~50 minutes wall-clock
on the laptop.

### Verification

`results/experiment_a/summary.csv` is the pivoted output. Selected rows:

| arm | bias_bits | n_sigs | success_rate | med. LLL (s) | med. total (s) |
|---|---|---|---|---|---|
| biased | 6 | 80 | **100%** | 0.35 | 0.37 |
| biased | 6 | 500 | 100% | 11.80 | 11.89 |
| biased | 4 | 300 | 60% | 3.75 | 31.01 |
| biased | 4 | 500 | 35% | 9.74 | 83.58 |
| biased | 2 | 500 | 0% | 9.81 | 101.44 |
| qrng | 1000 | 0% | 36.30 | 356.22 |

The headline: **6 bits of forced MSB recovers the secp192r1 private key
from 80 signatures in 0.35 s**, and the QRNG arm never succeeds under
the same attack budget. The interpretation to avoid misreading that
result is in `paper/usenix/sections/05_experiment_a.tex` §5.1: the
biased arm forces the failure; an honest AES-CTR source with no forced
bits would match the QRNG's 0% success, because the attack is about the
bits that leak, not about the technology of the generator.

---

## 4. Phases 3–4 — Experiment B (ML-KEM / ML-DSA)

### Goal

Answer the auditability question for post-quantum key generation: **does
degraded entropy leave a detectable signature in the coefficients of a
generated ML-KEM or ML-DSA keypair?** Five entropy sources, two
algorithms, 10K keypairs per cell, statistical tests plus a supervised
distinguisher.

### How it was done

**Custom RNG injection into liboqs** (`src/experiment_b/pqc_keygen.py`).
liboqs exposes `OQS_randombytes_custom_algorithm(cb)` so that every
byte consumed by keygen comes from `cb`. We bridge Python to that via
`ctypes`:

```python
_RANDOMBYTES_CB = ct.CFUNCTYPE(None, ct.POINTER(ct.c_uint8), ct.c_size_t)

def _randombytes_trampoline(buf, n):
    """C-callable. MUST NOT let Python exceptions escape."""
    ctx = _active  # the EntropyContext for the current use_entropy() block
    try:
        data = ctx.source.read(int(n))
        ct.memmove(buf, data, n)
        ctx.bytes_consumed += n
        ctx.calls += 1
    except BaseException as exc:
        ctx.error = exc
        for i in range(n):
            buf[i] = 0

@contextmanager
def use_entropy(source: EntropySource) -> Iterator[EntropyContext]:
    _install_callback_once()
    oqs.native().OQS_randombytes_custom_algorithm(_callback_ref)
    ctx = EntropyContext(source=source)
    global _active; _active = ctx
    try: yield ctx
    finally: _active = None; _switch_to_system()
```

Usage is a one-liner:

```python
with use_entropy(BiasedBitPRNG(p0=0.55)) as ctx:
    pk, sk = kem_keypair("ML-KEM-768")
    print(ctx.bytes_consumed)   # 64 bytes per ML-KEM keygen
```

**Coefficient extraction** (`src/experiment_b/coeff_analyzer.py`).
The secret keys are bit-packed according to FIPS 203 / 204. We unpack
them directly:

```python
# ML-KEM-768: dk_PKE is ByteEncode_12(ŝ) over 3 length-256 NTT polys.
MLKEM768_Q = 3329
MLKEM768_DK_PKE_BYTES = 12 * 3 * 256 // 8  # = 1152

def mlkem768_ntt_coeffs(sk: bytes) -> np.ndarray:
    dk_pke = sk[:MLKEM768_DK_PKE_BYTES]
    return _unpack_bits(dk_pke, bits_per_value=12, n_values=768)  # in [0, q-1]

# ML-DSA-87: s1 || s2 is 7+8=15 polynomials of 256 coeffs in {-2,..,2}.
MLDSA87_ETA = 2

def mldsa87_s1s2_coeffs(sk: bytes) -> np.ndarray:
    start = 32 + 32 + 64               # ρ || K || tr
    s1s2 = sk[start : start + 15 * 96]
    raw = _unpack_bits(s1s2, bits_per_value=3, n_values=3840)
    return MLDSA87_ETA - raw           # encoding: stored = η - c
```

768 coefficients per ML-KEM keypair × 10K keypairs = 7.68 M samples per
source; 3840 coefficients per ML-DSA keypair × 10K = 38.4 M samples per
source.

**Features + classifier** (`src/experiment_b/distinguisher.py`). One
feature vector per keypair; train a Random Forest to guess the source:

```python
_MLKEM_EDGES   = np.linspace(0, MLKEM768_Q, 17)              # 16 bins
_AUTOCORR_LAGS = (1, 2, 3, 5, 7, 10)

def extract_features_mlkem(coeffs: np.ndarray) -> np.ndarray:
    m, v, s, k = _moments(coeffs)
    hist, _ = np.histogram(coeffs, bins=_MLKEM_EDGES)
    hist = hist / coeffs.size
    ac = _autocorr(coeffs, _AUTOCORR_LAGS)
    return np.concatenate([[m, v, s, k], hist, ac])  # 4 + 16 + 6 = 26 features

def train_distinguisher(X, y, n_estimators=200, test_size=0.3, cv=5):
    clf = RandomForestClassifier(n_estimators=n_estimators, random_state=0)
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=test_size,
                                               stratify=y, random_state=0)
    clf.fit(X_tr, y_tr)
    y_pred = clf.predict(X_te)
    cv_scores = cross_val_score(clf, X, y, cv=StratifiedKFold(cv))
    # plus per-class accuracy, one-vs-rest ROC, Gini importances...
```

**Runner** (`src/experiment_b/runner.py`) iterates
5 sources × 2 algorithms × 10 000 keypairs, computes per-keypair
features on the fly, discards the secret key after extraction, and pools
coefficients for the chi² test. Total wall time: 148.5 s.

### Verification

`results/experiment_b/summary.csv` + `distinguisher/{ML-KEM-768,ML-DSA-87}.json`:

| algorithm | source | χ² p | autocorr lag-1 |
|---|---|---|---|
| ML-KEM-768 | qrng | 0.839 | −0.0013 |
| ML-KEM-768 | urandom | 0.331 | −0.0005 |
| ML-KEM-768 | prng_short_seed | 0.618 | −0.0034 |
| ML-KEM-768 | prng_biased | 0.805 | −0.0003 |
| ML-KEM-768 | prng_fixed | 0.043 | −0.0028 |
| ML-DSA-87 | qrng | 0.459 | 0.0003 |
| ML-DSA-87 | prng_fixed | 0.956 | 0.0008 |

Distinguisher performance:

| metric | ML-KEM-768 | ML-DSA-87 | chance |
|---|---|---|---|
| test accuracy | 0.2028 | 0.2034 | 0.20 |
| 5-fold CV mean | 0.1994 | 0.2022 | 0.20 |
| AUC (max over sources) | 0.508 | 0.507 | 0.5 |

**This is the null result that drives the paper's strongest claim:**
nothing in the pooled coefficients or per-keypair features separates the
five sources, even though one of them (`prng_fixed`) literally produces
the same keypair every time. Auditing PQC keys for entropy quality, by
the tools a legitimate auditor has access to, does not work. See
`paper/usenix/sections/06_experiment_b.tex`.

---

## 5. Phase 5 — Paper prep

### Figures

All publication figures live in `paper/figures/` at 300 DPI, PDF + PNG.
Generated by two modules (`src/common/plotting.py` for Experiment A and
`src/common/plotting_b.py` for Experiment B) that use a shared
`use_paper_style()` helper with paper-grade matplotlib rcParams.

The `plot_paper_hero()` function in `src/common/plotting.py` produces
the two-panel headline figure: bars for Exp A (bias → recovery rate) and
bars for Exp B (AUCs near 0.5). That single image is the paper's central
argument in pictorial form.

### Security margin calculation

`scripts/security_margin.py` reads the campaign summaries and emits:

1. `results/experiment_a/security_margin.csv`
2. `results/experiment_b/security_margin.csv`
3. `paper/security_margin.md` (human-readable)

The model is explicit:

```python
# Exp A: classical security = half of log2(curve order) = 96 bits on secp192r1.
#   If the campaign recovered the key in ≥50% of reps, effective security = 0.

# Exp B: coefficient-space tests carry no source signal (see § 4),
#   so the surviving bound is the seed min-entropy.
def seed_entropy_bits(source):
    if source in ("qrng", "urandom"):        return 256.0
    if source == "prng_short_seed":          return 64.0       # AES-CTR 64-bit seed
    if source == "prng_biased":              return 256.0 * H2(0.55)  # ≈ 254.2
    if source == "prng_fixed":               return 0.0
```

Output (full table in `paper/security_margin.md`):

| algo | source | nominal (bits) | effective (bits) | Δ |
|---|---|---|---|---|
| ML-KEM-768 | qrng | 192 | 192 | 0 |
| ML-KEM-768 | prng_short_seed | 192 | **64** | **128** |
| ML-KEM-768 | prng_fixed | 192 | **0** | **192** |
| ML-DSA-87 | prng_short_seed | 256 | **64** | **192** |
| ML-DSA-87 | prng_fixed | 256 | **0** | **256** |

### Papers written

Four documents in `paper/`:

| Audience | Path | Pages |
|---|---|---|
| SeQure customers (CISO + architect) | `whitepaper_sequre/whitepaper.pdf` | 18 |
| USENIX Security | `usenix/main.pdf` | 12 |
| ACM CCS | `acm_ccs/main.pdf` | 10 |
| Accessible explainer | `explicacion.md` | n/a |

The `_v2` directories were a clean-room iteration after the
methodological scoping clarification in Experiment A (see §3 in this
document); the `v1` directories are preserved for historical reference.

---

## 6. How to reproduce everything

From a clean checkout, on a laptop with Python 3.13 and Homebrew:

```bash
# Base tooling
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# liboqs + oqs-python from source (installs into build_deps/install/)
brew install cmake ninja
bash scripts/install_liboqs.sh

# SeQRNG entropy: pre-fetch 1 MB (the campaign budget)
export SEQRNG_TOKEN=...                       # from .env or secrets manager
python -m src.entropy.seqrng_client --prefetch --size 1048576

# Experiment A — full campaign (~50 min on laptop)
python -m src.experiment_a.runner

# Experiment B — full campaign (~2.5 min on laptop)
python -m src.experiment_b.runner

# Re-render figures + security-margin tables
python -m src.common.plotting --summary results/experiment_a/summary.json \
                              --figures-dir paper/figures --prefix exp_a
python -m src.common.plotting_b --results-dir results/experiment_b \
                                --figures-dir paper/figures --prefix exp_b
python scripts/security_margin.py

# Compile the papers
(cd paper/whitepaper_sequre && make)
(cd paper/usenix && make)
(cd paper/acm_ccs && make)

# Smoke test
python -m pytest tests/ -v        # 47 tests, all green
```

A faster sanity path for reviewers is to open the three notebooks:

```
notebooks/01_entropy_quality.ipynb  — entropy source stats
notebooks/02_ecdsa_attack.ipynb     — includes a live attack in 0.33 s
notebooks/03_pqc_sensitivity.ipynb  — reproduces Table 2 from the paper
```

Everything after `config/experiments.yaml` is deterministic: the same
config + same QRNG cache reproduces the same campaign bit-for-bit. The
cache is the only piece that needs network access on first run; after
prefetch, the whole thing is offline.

---

## Appendix: file map

| Concern | File |
|---|---|
| QRNG API client + cache | `src/entropy/seqrng_client.py` |
| PRNG failure-mode sources | `src/entropy/biased_rng.py` |
| Entropy quality stats | `src/entropy/analyzer.py` |
| ECDSA signer (entropy pluggable) | `src/experiment_a/ecdsa_signer.py` |
| HNP lattice attack | `src/experiment_a/hnp_attack.py` |
| Exp A campaign orchestrator | `src/experiment_a/runner.py` |
| liboqs custom RNG bridge | `src/experiment_b/pqc_keygen.py` |
| Coefficient unpackers (FIPS 203/204) | `src/experiment_b/coeff_analyzer.py` |
| Random Forest distinguisher | `src/experiment_b/distinguisher.py` |
| Exp B campaign orchestrator | `src/experiment_b/runner.py` |
| Paper-style plotting (Exp A) | `src/common/plotting.py` |
| Paper-style plotting (Exp B) | `src/common/plotting_b.py` |
| Security-margin calc | `scripts/security_margin.py` |
| Campaign parameters | `config/experiments.yaml` |
