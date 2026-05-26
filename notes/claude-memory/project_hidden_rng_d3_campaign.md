---
name: project-hidden-rng-d3-campaign
description: "D3 HNP campaign: detached launcher + checkpointing now work (7fce1a5). STOPPED 2026-05-26 for scope rethink. REAL TIMING: N=200 ~6.7h mean/trial, all null."
metadata: 
  node_type: memory
  type: project
  originSessionId: 1b67d180-17ec-4de7-904f-d361ce668dca
---

**UPDATE 2026-05-26: STOPPED for a scope rethink, with first real timing.**
The 2026-05-25 relaunch ran ~a day on its first cell, then the user stopped
everything to reconsider scope. The detached launcher worked correctly
(killed via `kill -TERM -<pgid>` on the pidfile; parent + 20 workers all
died cleanly). Nothing to push — code was already at `origin/main` (HEAD
`7fce1a5`); only runtime artifacts remained (stale pidfile + the checkpoint).

**REAL TIMING (measured, supersedes the 2026-05-21 estimates):** smallest
cell `urandom N=200`, 18 of 20 trials completed before stop, **0 successes /
18 null** (matches PRD §13.12). wall/trial: min 1.10h · median 6.61h · max
10.99h · mean 6.73h. So one N=200 cell ≈ ~11h wall at 20-wide; N=300/500
(dim up to 502, full BKZ-{20,25,30} with no early-exit because null never
early-exits) scale steeply above that. The full 18-cell N<=500 grid is
realistically MULTI-WEEK even at 32-wide. Weigh that against a predicted-null
result before relaunching. The 18 banked null trials are preserved in
`results/detection/d3_hnp_urandom_N200.partial.jsonl` and auto-resume.

**Open speed lever (discussed, NOT yet implemented):** current `run_campaign`
uses a 20-wide pool per cell with cells SERIAL → only 20 of 32 cores busy,
plus a per-cell straggler barrier (trial times vary ~10x). Restructuring to a
single 32-wide global pool over all cell×trial units would use all cores and
drop the barrier — est. ~2-3x makespan cut, identical scientific result. Hard
floor either way = the single longest trial. The VM (32-core/64GB) is the
right machine (PRD §6.4-sized); core count is NOT the bottleneck, per-trial
BKZ latency is. User is rethinking scope as of 2026-05-26.

**Status (as of 2026-05-25 21:48 UTC): RELAUNCHED and running detached.**
The fixes the earlier note listed as "not yet coded" have since landed and
are pushed: commit `7fce1a5 "D3: make HNP cells resumable + add detached
campaign launcher"` on `main` (origin in sync). What's now in place:
- **Detached launcher** `hidden-rng/scripts/run_d3_campaign.sh` — `setsid`s
  the campaign into its own session (PPID 1), persistent log + pidfile under
  `results/detection/`. Survives SSH drop AND Claude-session teardown (the
  exact failure that killed the 2026-05-21 run). Strictly better than screen
  for this; user agreed to use it over screen on 2026-05-25.
- **Per-trial checkpointing** in `hnp_attack.py` — each finished trial is
  fsync-appended to a `d3_hnp_*.partial.jsonl` sidecar; `_load_checkpoint`
  reloads + skips them on restart; sidecar deleted once the cell's final
  JSON is written. So an interrupt no longer discards a whole cell.
- **Resume** at cell granularity (existing `d3_hnp_*.json` skipped) AND trial
  granularity (the sidecar). `--no_resume` forces full re-run.

**This relaunch (2026-05-25 21:48 UTC):** `bash scripts/run_d3_campaign.sh
--N_values 200 300 500` → **18 cells** (6 sources × N=200/300/500), capped at
N<=500 per user decision (full N=1000 would be days-to-weeks of dim-1002 BKZ
for a predicted-null result; legacy CLAUDE.md also caps dim<=500). All other
params default: n_trials=20, bias_bits=[1], BKZ-{20,25,30}, n_workers=20.
PID 248837, log `results/detection/d3_campaign_20260525T214829Z.log`,
pidfile `results/detection/d3_campaign.pid`. Monitor: `tail -f` the log;
`ls results/detection/d3_hnp_*.json | wc -l` (target 18). All 24 input
`ecdsa_sigs_*.jsonl` present; fpylll 0.6.4 in `../.venv` (venv is at the
entropy-matters repo root, NOT inside hidden-rng/). **N=1000 (6 cells)
deferred** — append later with `--N_values 1000` (resumable) once N<=500
timing is known.

--- historical record of the failed first run below ---

**Status (as of 2026-05-25, pre-relaunch): the D3 HNP campaign is NOT running
and produced no surviving outputs. It must be relaunched.** The prior
"launched and running" claim from 2026-05-21 was in-flight state that did not
hold.

Verified 2026-05-25 on this VM:
- No `hnp_attack` process running (`pgrep -af hnp_attack` → none).
- Zero `d3_hnp_*.json` files anywhere in the repo (`find . -name 'd3_hnp_*.json'`).
- Inputs intact: `results/ecdsa_sigs_*.jsonl` present; `fpylll` 0.6.4 in
  `.venv`; `results/detection/` writable (holds D1/D2/D4/D5, no D3).
- The code DID survive: committed as `8d76d6c "Add D3 HNP lattice attack
  module (PRD §13.12)"` on `main`, **unpushed** as of this date. Working
  tree clean.
- The launch log DID survive (correcting an earlier note that it was gone):
  `/tmp/claude-1000/-home-ec2-user/1b67d180-.../tasks/b6l3oh2v4.output`
  (also `bobqs04q8.output` = the pip-install bootstrap). This path is
  still session-scoped — copy it out before relying on it long-term.

**ROOT CAUSE (from the surviving log):**
1. **Killed ~11h in, with the session.** Log starts 2026-05-21 02:52:05,
   last write 13:49 (~10.95h). Only the FIRST cell (urandom N=200) was
   in progress — 18 of 20 trials reported, all `success=False`. The
   harness-tracked background task `b6l3oh2v4` was tied to session
   `1b67d180`; when that session ended the detached process died.
2. **No partial-progress write, so all ~11h was lost.** `run_campaign`
   writes output only via `_atomic_write_json(target, cell)` AFTER
   `run_cell` returns, i.e. after ALL `n_trials` of a cell finish
   (`hnp_attack.py` ~L323–364). `resume` skips whole cells with an
   existing JSON — there is NO per-trial checkpoint. First cell never
   completed → nothing written.
3. **Runtime was wildly underestimated.** Per-trial walls on the
   *smallest* cell (urandom N=200) ranged 3,895s → 39,418s (~1.1–11h
   each, run 20-wide). One cell alone exceeds a day; the 48–72h
   whole-grid budget (PRD §6.4) is off by a large factor. Likely BKZ-{20,
   25,30} escalation cost + possible worker oversubscription (20 workers
   on 32 cores if BKZ is itself threaded).

**Fixes to apply before relaunch (none coded yet):**
- Run truly detached so it survives the Claude session: `nohup`/`setsid`/
  `tmux`/systemd writing to a persistent log under the repo — NOT a
  harness background task.
- Add per-trial (or partial-cell) checkpointing to `run_cell` so an
  interruption doesn't discard the whole cell.
- Re-estimate / shrink scope: cap workers to avoid oversubscription,
  consider lower BKZ blocks or fewer trials, and reconsider whether the
  full 24-cell × N≤1000 grid is needed given PRD predicts null anyway.

**Original launch parameters (2026-05-21 02:52 UTC), for relaunch:**
- **Module:** `hidden-rng/src/attacks/hnp_attack.py`
- **Grid:** 6 sources × 4 N values × 20 trials = 24 cells / 480 trials total
- **Per trial:** LLL → BKZ-{20, 25, 30} (escalating, early-exit on success)
- **Bias hypothesis:** `bias_bits = [1]` (single, standard BV; sweep deferred)
- **Parallelism:** 20-worker process pool per cell, cells serial
- **Output:** `hidden-rng/results/detection/d3_hnp_{source}_N{N}.json`
  (gitignored dir; only committed aggregates persist)
- **Expected runtime:** 48–72 h per PRD §6.4
- **Resume:** cells with an existing output JSON are skipped on relaunch

**Expected result:** null on all 24 cells (success_rate = 0). PRD §13.12
predicts this because nonces are rejection-sampled uniformly from [1, n)
(ecdsa_keygen `_draw_scalar`) — no MSB bias for standard HNP to exploit.
A non-null on `prng_stuck` is plausible (degenerate r-collision).

**Why:** PRD §6.4 sized this VM (32-core / 64 GB) specifically for the D3
campaign. Smoke test on urandom (N=200, LLL-only, 2 trials) confirmed the
null result locally before grid launch.

**How to apply:** The campaign needs relaunching — no completed cells to
resume from. Before relaunching, confirm input signature files
(`results/ecdsa_sigs_*.jsonl`) and `fpylll` are present (see
[[reference-hidden-rng-layout]] bootstrap). Cause of the failed first run
is under investigation as of 2026-05-25; findings appended below once
known. After D3 completes, next move per [[project-hidden-rng-deferred]]
is the D5-on-nonce-generator follow-up.
