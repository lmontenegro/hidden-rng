# Hidden RNG — Entropy Failure Detectability across Classical and PQC

Research project for the paper *"The Hidden RNG: Entropy Failure Detectability
Across Classical and Post-Quantum Cryptography"*. Supersedes the original
`entropy-matters` Exp A/B work in the parent directory. PRD lives at
[`../new_phase/prd_hidden_rng.md`](../new_phase/prd_hidden_rng.md).

## What's in the repo

| Path | What | In git? |
|---|---|---|
| `src/entropy/sources.py` | 6 entropy sources (qrng, urandom, prng_*) | yes |
| `src/entropy/generate_corpus.py` | Pre-generated corpus writer | yes |
| `src/classical/` | RSA (pycryptodome), ECDSA/ECDH (ecdsa lib) | yes |
| `src/pqc/pqc_keygen.py` | ML-KEM-768, ML-DSA-65, Falcon-512, SLH-DSA via liboqs | yes |
| `src/detection/` | D1 chi-square, D2 cross-key, D4 ML classifier | yes |
| `src/attacks/` | D5 seed enumeration, multi-device RSA | yes |
| `src/results/make_figures.py` | Module 12 figures | yes |
| `scripts/run_production.sh` | Full pipeline orchestrator | yes |
| `tests/` | pytest verification | yes |
| `corpus/*.bin` | 24 GB entropy corpus (4 GB × 6 sources) | **NO — regenerate** |
| `corpus/*.meta.json` | SHA-256 sidecars to verify regeneration | yes |
| `results/{rsa,ecdsa,ecdh,pqc}_*.jsonl` | 65 production cells, 1.7 GB | **NO — regenerate** |
| `results/detection/*.json` | D1/D2/D4/D5 aggregate outputs | yes |
| `results/multi_device_rsa/` | Heninger-style sweep | yes |
| `paper/figures/*.{pdf,png}` | 5 paper figures | yes |

## Reproducing on a fresh machine

```bash
# 1. Clone
git clone <remote-url> entropy-matters
cd entropy-matters

# 2. Python venv at the repo root (parent of hidden-rng/)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt          # picks up cryptography, gmpy2, etc.

# 3. SeQRNG token
cp .env.example .env
# Edit .env — set SEQRNG_TOKEN=<your token>

# 4. Regenerate the corpus (~5 hr for QRNG; others <2 min each)
cd hidden-rng
python -m src.entropy.generate_corpus --all_sources --size_mb 4096

# 5. Verify the SHA-256 sums against the committed metadata sidecars
python -c "
import hashlib, json
from pathlib import Path
for s in ('qrng','urandom','prng_short_seed','prng_biased','prng_fixed','prng_stuck'):
    meta = json.loads(Path(f'corpus/{s}.meta.json').read_text())
    h = hashlib.sha256()
    with open(f'corpus/{s}.bin','rb') as f:
        for chunk in iter(lambda: f.read(1<<20), b''):
            h.update(chunk)
    print(f'{s}:', 'OK' if h.hexdigest()==meta['sha256'] else 'MISMATCH — regenerate failed')
"
# NOTE: hashes WILL differ from the committed sidecars because each source
# uses fresh randomness (os.urandom-seeded PRNGs, live QRNG). The sidecars
# are illustrative — what matters is your machine's hashes are self-consistent
# after generation. Only prng_stuck should match exactly across machines
# (it's deterministic).

# 6. Run the full production pipeline (~3.5 hr; resumable)
bash scripts/run_production.sh

# 7. Detection layer (minutes total)
python -m src.detection.per_key_stats --all --aware --results_dir results \
    --output results/detection/d1_all_aware.json
python -m src.detection.cross_key --all --results_dir results \
    --output results/detection/d2_all.json
python -m src.detection.ml_classifier --all_algos \
    --output results/detection/d4_all.json
for alg in ML-KEM-768 ML-DSA-65 ECDH-P256; do
    python -m src.attacks.seed_enum --sweep --algorithm "$alg" \
        --n_trials 3 --s_values 12 14 16 18 20 \
        --output results/detection/d5_${alg}_sweep.json
done
for s in 12 16 20 24; do
    python -m src.attacks.multi_device_rsa --s $s --n_devices 1000
done

# 8. Regenerate the figures
python -m src.results.make_figures
```

## Key findings (see [`results/detection/`](results/detection))

- **PQC null result confirmed.** ML-KEM-768, ML-DSA-65, Falcon-512, SLH-DSA all
  return chance-level D4 AUC (≈ 0.60) on `prng_short_seed`, `prng_biased`,
  `prng_fixed`. D1 with algorithm-aware extractors (NTT coeffs for ML-KEM,
  s1/s2 nibbles for ML-DSA) returns null on all non-stuck sources.
- **Classical detection still works for bias.** RSA-2048 D4 AUC = 0.99 on
  prng_biased; ECDH/ECDSA D4 AUC = 0.82-0.83.
- **D5 seed enumeration is the universal attack.** Log-linear cost scaling
  (slope ≈ log10(2) ≈ 0.301) across 5 algorithms; ML-KEM-768 32-bit seed
  recoverable in 5.8 hr.

## Deferred / cloud work

- **D3 HNP lattice attack** on secp256k1 — PRD §6.4 cloud (32-core / 64 GB / 48–72 h).
- **Falcon-aware D1 extractor** — variable-length Huffman SK encoding (laptop, small task).
- **Two-phase boot-entropy RSA wrapper** — for true Heninger shared-prime mechanism.

See `~/.claude/projects/-Users-luis-Dev-entropy-matters/memory/` for full
session memory across phases.
