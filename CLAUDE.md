# CLAUDE.md — entropy-matters

## Project overview
Research project demonstrating that entropy quality has measurable, quantifiable impact on cryptographic algorithm security. Two experiments comparing QRNG (SeQRNG) entropy vs degraded PRNG entropy:
- **Experiment A**: ECDSA nonce bias → private key recovery via lattice attack (HNP)
- **Experiment B**: ML-KEM-768 / ML-DSA-87 coefficient distribution analysis with degraded entropy

## Goal
Produce publishable results + figures showing QRNG entropy prevents attacks that succeed with biased/weak entropy.

# Package Manager
- Always use pnpm, never npm or yarn.
- Use `pnpm install`, `pnpm add`, `pnpm run`, etc.
- The lockfile is pnpm-lock.yaml — never generate or modify package-lock.json.

## Key constraints
- **No GPU required** — all computation is CPU-only
- **16GB RAM max** — lattice dimensions stay ≤500, BKZ block ≤30
- **SeQRNG API** accessible via HTTPS REST (token in env var `SEQRNG_TOKEN`, endpoint in `config/seqrng.yaml`)
- **liboqs** compiled from source with custom RNG hook for entropy injection

## Architecture
- `src/entropy/` — entropy sources (SeQRNG client, biased PRNG, analyzer)
- `src/experiment_a/` — ECDSA nonce bias attack (fpylll lattice)
- `src/experiment_b/` — PQC keygen + statistical analysis (liboqs)
- `src/common/` — shared stats and plotting
- `results/` — JSON/CSV output per experiment
- `notebooks/` — Jupyter for exploration and visualization
- `paper/figures/` — publication-quality plots

## Commands
```bash
# Install Python deps
pip install -r requirements.txt

# Build liboqs + oqs-python from source
bash scripts/install_liboqs.sh

# Pre-fetch QRNG entropy dataset
python -m src.entropy.seqrng_client --prefetch

# Run Experiment A
python -m src.experiment_a.runner

# Run Experiment B
python -m src.experiment_b.runner

# Quick test (validates setup)
python -m pytest tests/ -v
```

## Development workflow
- Phase-by-phase execution (see plan.md)
- After each phase: verify outputs before proceeding
- All experiment parameters in `config/experiments.yaml`
- Never hardcode SeQRNG token — always from env var

## Key technical notes
- **fpylll**: LLL first, then BKZ with increasing block size if needed
- **liboqs custom RNG**: use `OQS_randombytes_custom_algorithm()` or pre-generated random file approach
- **Reproducibility**: all random seeds logged, QRNG data cached locally
- **Plotting**: matplotlib with `paper` style, no interactive backends needed
