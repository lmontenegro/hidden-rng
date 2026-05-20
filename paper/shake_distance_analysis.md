# SHAKE-layer distance analysis — follow-up to Steve's question

Companion note for the Experiment B campaign. Written in response to a
methodological question from Steve about whether SHAKE adds randomness when
used as an extractor, and whether `prng_fixed` in our campaign actually
produces identical SHAKE outputs across keypairs.

Short answer: SHAKE is deterministic (it doesn't add randomness), but our
`prng_fixed` source does *not* feed identical bytes to SHAKE on each keygen
— it feeds sequential slices of a deterministic keystream, so each keygen
sees distinct inputs and produces distinct keypairs. To confirm the
theoretical claim empirically, we added a new source, `prng_stuck`, that
literally returns the same bytes on every call; with this source, SHAKE
output — and therefore the whole keypair — is bit-for-bit identical across
calls. The full sub-campaign data is in `results/experiment_b_shake/`.

---

## What was done

1. Added `StuckSource` in `src/entropy/biased_rng.py`: returns the same
   bytes on every `read(n)` call. Registered in the `build_source` factory
   as `"prng_stuck"`.
2. Extended `EntropyContext` and the `use_entropy()` context manager in
   `src/experiment_b/pqc_keygen.py` with an optional `record_bytes=True`
   flag. When set, every chunk delivered by the C callback is appended to
   `ctx.recorded`. Off by default (recording defeats streaming sources).
3. New runner `src/experiment_b/shake_distance.py` that:
   - captures the exact bytes fed to liboqs keygen for each of 500
     keypairs per (source × algorithm);
   - expands each seed in Python via `hashlib.shake_128` (for ML-KEM-768,
     which uses SHAKE128 as its internal XOF per FIPS 203 §4.1) or
     `hashlib.shake_256` (for ML-DSA-87, which uses SHAKE256 throughout per
     FIPS 204 §3.7), to 1024 bytes per seed;
   - computes pairwise Hamming-distance distributions on the raw seed
     bytes and, separately, on the SHAKE outputs;
   - saves raw seeds, SHAKE outputs, and distance distributions as NPZ,
     plus a JSON summary.
4. Plotting module `src/common/plotting_shake.py` produces overlay
   histograms of pairwise distances per source and a seed-space-collapse
   bar chart.

Total wall time on the laptop: **~1.5 seconds** for 6 sources × 2 algos
× 500 keypairs. The whole sub-campaign is cheap enough to rerun whenever
a source is added.

## Campaign parameters

| parameter | value |
|---|---|
| algorithms | ML-KEM-768, ML-DSA-87 |
| sources | qrng, urandom, prng_short_seed (64-bit), prng_biased (p₀=0.55), prng_fixed (seed=42), **prng_stuck** |
| keypairs per cell | 500 |
| bytes per keygen | 64 (ML-KEM-768), 32 (ML-DSA-87) |
| SHAKE output length | 1024 bytes per seed |
| pairs sampled per cell | up to 20 000 (subsampled from $\binom{500}{2}$ = 124 750) |

## Results

### Per-cell summary

Extracted from `results/experiment_b_shake/summary.json`:

**ML-KEM-768** (seeds = 64 bytes = 512 bits):

| source | unique seeds | mean raw-seed dist. | mean SHAKE-output dist. |
|---|---|---|---|
| qrng            | 500/500 | 0.5001 | 0.5000 |
| urandom         | 500/500 | 0.5001 | 0.5000 |
| prng_short_seed | 500/500 | 0.5002 | 0.5000 |
| prng_biased     | 500/500 | **0.4947** | 0.5000 |
| prng_fixed      | 500/500 | 0.5002 | 0.5000 |
| **prng_stuck**  | **1/500** | **0.0000** | **0.0000** |

**ML-DSA-87** (seeds = 32 bytes = 256 bits):

| source | unique seeds | mean raw-seed dist. | mean SHAKE-output dist. |
|---|---|---|---|
| qrng            | 500/500 | 0.4999 | 0.5000 |
| urandom         | 500/500 | 0.5004 | 0.5000 |
| prng_short_seed | 500/500 | 0.5001 | 0.5000 |
| prng_biased     | 500/500 | **0.4952** | 0.5000 |
| prng_fixed      | 500/500 | 0.5005 | 0.5000 |
| **prng_stuck**  | **1/500** | **0.0000** | **0.0000** |

### Three observations from the numbers

1. **Five of the six sources are indistinguishable on pairwise distance.**
   qrng, urandom, prng_short_seed, prng_biased, and prng_fixed all produce
   500/500 unique seeds whose pairwise Hamming distances cluster tightly
   around 0.5 both before and after SHAKE. The seed-space difference
   (64 bits of joint entropy vs 256 bits vs 256 bits) is *not visible* at
   this layer. This is exactly the phenomenon Experiment B's null result
   captures, now made explicit at the input-to-SHAKE layer rather than the
   output coefficient layer.

2. **`prng_stuck` collapses to the theoretical limit.** 1 unique seed, 0
   Hamming distance, identical SHAKE output, bit-for-bit identical
   keypairs across all 500 calls. This is the direct empirical
   confirmation of what Steve was asking about: if the input to SHAKE is
   the same, the output is the same, and the downstream keypair is the
   same. SHAKE does not add randomness.

3. **SHAKE absorbs `prng_biased`'s microscopic bias.** The biased-bit
   source has per-bit $p(0)=0.55$, which theoretically gives expected
   pairwise bit-distance $2p(1-p) = 0.495$. The raw-seed columns show
   exactly that — 0.4947 for ML-KEM-768, 0.4952 for ML-DSA-87, both
   within $10^{-3}$ of the prediction. But the SHAKE-output column is
   0.5000 to four decimals for both algorithms: SHAKE, on 32 and 64 bytes
   of biased but high-min-entropy input (~254 bits after Shannon
   absorption), produces output that looks uniform on pairwise test. This
   is the extractor argument working as the literature predicts.

### Figures

- `paper/figures/exp_b_shake_unique_seeds.pdf` — bar chart of unique seeds
  per source. Shows five sources at 500/500 and `prng_stuck` at 1/500.
  This is the visual that puts the experiment in one picture.
- `paper/figures/exp_b_shake_mlkem768_combined.pdf` — two-panel overlay:
  raw-seed distance distributions (left) and SHAKE-output distance
  distributions (right). `prng_biased` is visibly leftward-skewed in the
  raw panel and indistinguishable from the others in the SHAKE panel.
  The SHAKE panel's histogram is narrower than the raw panel's; that is
  an artifact of the SHAKE output being 8192 bits vs 512 bits for the raw
  seed (the central-limit-theorem variance around 0.5 shrinks with
  $1/\sqrt{L}$).
- `paper/figures/exp_b_shake_mldsa87_combined.pdf` — same structure for
  ML-DSA-87.
- `paper/figures/exp_b_shake_mlkem768_{seed,shake}.pdf` and
  `exp_b_shake_mldsa87_{seed,shake}.pdf` — single-panel versions of the
  same plots if you want to use just one side.

## What this changes in the paper

The v1/v2 paper phrasing `a fixed-seed PRNG that produces the same
keypair every time` is wrong as written. `prng_fixed` as actually
implemented in our campaign produces distinct (but jointly deterministic)
keypairs that are together a function of a 128-bit seed. The phrase
should read something like:

> a fixed-seed PRNG whose 10 000 keypairs are collectively a function
> of a single 128-bit seed — jointly compressible, but individually
> distinct

For the limit case "same keypair every time", we now have an explicit
source (`prng_stuck`) that demonstrates it, with empirical evidence. A v3
of the paper will:
* correct the `prng_fixed` phrasing in Experiment B;
* add `prng_stuck` to the source table as the limit-case anchor;
* reference the figures in this note to show the seed-space / SHAKE-layer
  view is consistent with the coefficient-space null result.

## Response-ready note for Steve

```
Subject: Re: SHAKE determinism and prng_fixed — empirical follow-up

Steve,

I ran the experiment. Results and figures are in
  results/experiment_b_shake/
  paper/figures/exp_b_shake_*
  paper/shake_distance_analysis.md
in the repo. The short version:

1. Your intuition is correct: SHAKE is deterministic. We added a new
   source `prng_stuck` that literally returns the same bytes on every
   call. With it, all 500 ML-KEM and all 500 ML-DSA keypairs are
   bit-for-bit identical. SHAKE does not add randomness — it is a
   deterministic hash function used as a randomness extractor, and the
   determinism dominates when the input has no entropy.

2. Our `prng_fixed` source does not do what the paper implied. It is
   `FixedSeedAESCTR(seed=42)`, an AES-CTR keystream; each keygen
   consumes a distinct 64- or 32-byte slice of the same deterministic
   stream. So the 500 keygens produce 500 distinct seeds with pairwise
   Hamming distances around 0.5 — indistinguishable from QRNG or
   urandom at this layer. The failure mode is joint compressibility to
   128 bits, not literal repetition. I will correct the phrasing in the
   paper (v3 is planned).

3. Distance analysis across the six sources (qrng, urandom,
   prng_short_seed, prng_biased, prng_fixed, prng_stuck) × 2 algorithms
   × 500 keypairs each produces a clean picture:

   - Five of six: ~500 unique seeds, pairwise distances 0.4947–0.5005,
     SHAKE outputs 0.5000. Indistinguishable from each other on this
     test. This reinforces the Experiment B null result one layer up:
     auditing the *input to SHAKE* is also blind to seed-space
     compression.
   - prng_biased has raw-seed mean distance exactly 2·p·(1-p) ≈ 0.495,
     as predicted. After SHAKE, 0.500 — SHAKE absorbs the bias, as the
     extractor literature predicts.
   - prng_stuck collapses to 1 unique seed, distance 0, identical
     SHAKE output, identical keypairs. Limit case.

The figures (`exp_b_shake_mlkem768_combined.pdf` and its ML-DSA sibling)
make the story visible in one picture: five sources piled on top of
each other around distance 0.5, biased slightly left in the raw panel
and snapped back to 0.5 in the SHAKE panel, and prng_stuck as an
annotated spike off the left edge.

Thanks for pushing on this — it turned into one of the cleaner
supplementary experiments in the project.

-- Lucho
```

## File map for this sub-experiment

| what | where |
|---|---|
| New source type | `src/entropy/biased_rng.py` → `StuckSource`, plus `"prng_stuck"` arm in `build_source()` |
| Byte capture | `src/experiment_b/pqc_keygen.py` → `record_bytes=True` on `use_entropy()` |
| Sub-campaign runner | `src/experiment_b/shake_distance.py` |
| Plotting | `src/common/plotting_shake.py` |
| Raw data | `results/experiment_b_shake/raw_seeds/`, `shake_outputs/` |
| Summary stats | `results/experiment_b_shake/summary.json` |
| Figures | `paper/figures/exp_b_shake_*.{pdf,png}` |
| This write-up | `paper/shake_distance_analysis.md` |

## Reproduce

```bash
# Full sub-campaign (6 sources × 2 algos × 500 keypairs, ~1.5 s):
.venv/bin/python -m src.experiment_b.shake_distance --n-keypairs 500

# Regenerate figures:
.venv/bin/python -m src.common.plotting_shake

# Smaller/faster smoke test without the QRNG (no network):
.venv/bin/python -m src.experiment_b.shake_distance --n-keypairs 50 --skip-qrng \
    --out-dir /tmp/shake_smoke
```
