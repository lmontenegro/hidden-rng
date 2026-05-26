---
name: reference-hidden-rng-layout
description: "Hidden RNG repo and data layout, plus cloud-VM bootstrap commands for D3"
metadata: 
  node_type: memory
  type: reference
  originSessionId: 1b67d180-17ec-4de7-904f-d361ce668dca
---

Repo: `git@github.com:lmontenegro/hidden-rng.git`, clones to
`entropy-matters/` (git repo root).

```
entropy-matters/
  hidden-rng/                              ← active project root
    src/entropy/                           sources.py, generate_corpus.py
    src/classical/                         rng_injection, rsa, ecdsa, ecdh
    src/pqc/pqc_keygen.py                  ML-KEM, ML-DSA, Falcon, SLH-DSA
    src/detection/                         features, per_key_stats, cross_key, ml_classifier
    src/attacks/                           seed_enum, multi_device_rsa
    src/results/make_figures.py            Module 12 figure generator
    scripts/run_production.sh              full pipeline orchestrator (resumable)
    corpus/                                24 GB, gitignored — regenerate via generate_corpus.py
      *.meta.json                          SHA-256 sidecars (committed)
    results/                               1.7 GB production keygen JSONL, gitignored
      detection/                           D1/D2/D4/D5 aggregate JSON (committed)
      multi_device_rsa/                    4 cells × N=1000 (committed)
    paper/figures/                         5 paper figures, PDF + PNG (committed)
    tests/test_sources.py                  pytest verification
  new_phase/prd_hidden_rng.md              PRD (load-bearing)
  src/, results/, paper/                   LEGACY Exp A/B — do not extend
```

**Cloud VM bootstrap (D3 path):**

```bash
git clone git@github.com:lmontenegro/hidden-rng.git entropy-matters
cd entropy-matters
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install fpylll        # heavy — needed for D3
# Then rsync ~315 MB of ecdsa_sigs_*.jsonl from the laptop:
# rsync -avh --progress laptop:.../hidden-rng/results/ecdsa_sigs_*.jsonl \
#       hidden-rng/results/
```

Skip the 24 GB corpus on the cloud VM — D3 only needs the signature
files. Detailed status in [[project-hidden-rng-status]], deferred queue
in [[project-hidden-rng-deferred]].
