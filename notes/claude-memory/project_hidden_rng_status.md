---
name: project-hidden-rng-status
description: Hidden RNG project phase status as of 2026-05-20 — Phases 1–4 complete on laptop
metadata: 
  node_type: memory
  type: project
  originSessionId: 1b67d180-17ec-4de7-904f-d361ce668dca
---

Phase status as of 2026-05-20 (carried over from laptop-side onboarding doc):

| Phase | Modules | State |
|---|---|---|
| 1 — Corpus | `hidden-rng/src/entropy/{sources,generate_corpus}.py` | 24 GB corpus generated, SHA-256 verified (gitignored; regenerate from `*.meta.json` sidecars) |
| 2 — Keygen | `hidden-rng/src/{classical,pqc}/*` | 65 production cells, 1.7 GB JSONL (gitignored) |
| 3 — Detection | `hidden-rng/src/detection/*`, `attacks/*` | D1/D2/D4/D5 outputs committed in `results/detection/` |
| 4 — Figures + followups | `src/results/make_figures.py`, `attacks/multi_device_rsa.py` | 5 paper figures committed in `hidden-rng/paper/figures/` |

**Why:** All four phases completed on the laptop. This cloud session is
expected to pick up deferred work, not redo earlier phases.

**How to apply:** Don't regenerate corpus or rerun Phases 1–4 unless
asked. If a downstream step appears to need missing data, check
`*.meta.json` sidecars and committed `results/detection/` JSON first. See
[[project-hidden-rng-findings]] for headline numbers and
[[project-hidden-rng-deferred]] for the open queue.
