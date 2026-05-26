---
name: project-hidden-rng
description: "Hidden RNG project overview — central claim, PRD location, active vs legacy code paths"
metadata: 
  node_type: memory
  type: project
  originSessionId: 1b67d180-17ec-4de7-904f-d361ce668dca
---

**Hidden RNG** research project. Paper: *"The Hidden RNG: Entropy Failure
Detectability Across Classical and Post-Quantum Cryptography"*.

**Central claim:** PQC keygen's SHAKE / AES-CTR expansion eliminates the
output-side detection channels that classical algorithms provide for
entropy failures. RNG becomes the sole audit point. Yet entropy-degraded
PQC keys remain recoverable by direct seed enumeration — output-side
certification is provably insufficient.

**PRD:** `new_phase/prd_hidden_rng.md` inside the `entropy-matters` repo
(load-bearing — read before doing anything substantive).

**Active project root:** `hidden-rng/` inside the `entropy-matters` repo.

**Why:** Phases 1–4 (corpus, keygen, detection, figures) already ran on
the laptop and are committed. The cloud VM in `/home/ec2-user` was
provisioned to pick up deferred work (primarily D3 HNP — see
[[project-hidden-rng-deferred]]).

**How to apply:** Treat `hidden-rng/` as the active project. Never extend
`src/experiment_a/` or `src/experiment_b/` — reference-only legacy.
Status: [[project-hidden-rng-status]]; what's next:
[[project-hidden-rng-deferred]]; injection caveats:
[[project-hidden-rng-pivots]]; layout: [[reference-hidden-rng-layout]];
workflow gates: [[feedback-hidden-rng-workflow]].
