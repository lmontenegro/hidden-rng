"""Module 7 — D1: per-key chi-square + autocorrelation (PRD §13.10).

For each (algorithm, source) cell:
  1. Pool the per-key feature bytes (see features.py).
  2. Chi-square goodness-of-fit against uniform[0, 256). Report p-value.
  3. Autocorrelation at lags {1, 2, 3, 5, 7, 10}. Report max |ρ|.

PRD §13.10 step 1 specifies algorithm-specific expected distributions (uniform
on [0, 3328) for ML-KEM NTT coefficients, centered binomial η=4 for ML-DSA
symbols, etc.). We currently use uniform[0, 256) on raw bytes for every
algorithm — a more conservative test that still catches gross degradation.
NTT/binomial-aware features can be added in features.py without touching this
module.

Bonferroni correction: when ``--all`` is used, the reported ``p_corrected``
field multiplies the raw p-value by the number of cells tested (capped at 1.0).
Cells with ``p_corrected < 0.05`` are flagged as detected-non-uniform.

Usage:
    cd hidden-rng
    python -m src.detection.per_key_stats --algorithm ECDSA-secp256k1 \\
        --jsonl /tmp/ecdsa_keys_urandom.jsonl --source urandom
    python -m src.detection.per_key_stats --all  --results_dir /tmp \\
        --pattern "*.jsonl"
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Optional

import numpy as np
from scipy import stats

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from src.detection.features import EXTRACTORS, pool_features, pool_features_aware  # noqa: E402

LAGS = (1, 2, 3, 5, 7, 10)
NUM_BINS = 256


def chi_square_uniform(byte_pool: np.ndarray) -> dict:
    """Chi-square goodness-of-fit against uniform[0, 256)."""
    n = byte_pool.size
    if n == 0:
        return {"n_samples": 0, "chisq_stat": None, "p_value": None, "dof": None}
    observed = np.bincount(byte_pool, minlength=NUM_BINS).astype(float)
    expected = np.full(NUM_BINS, n / NUM_BINS)
    chi2, p = stats.chisquare(observed, expected)
    return {
        "n_samples": int(n),
        "n_bins": NUM_BINS,
        "dof": NUM_BINS - 1,
        "chisq_stat": float(chi2),
        "p_value": float(p),
    }


def chi_square_against_expected(values: np.ndarray, expected_spec: tuple) -> dict:
    """Chi-square dispatched on the expected-distribution spec.

    ``expected_spec``:
      ("uniform_range", upper_exclusive)  → uniform on [0, upper_exclusive)
      ("categorical", pmf_np_array)        → discrete with given pmf on values 0..len-1

    Values outside the expected support are pooled into an "out-of-range" bin
    and reported separately, since they signal a parsing bug or an invalid
    encoding rather than a distribution defect.
    """
    n = values.size
    if n == 0:
        return {"n_samples": 0, "chisq_stat": None, "p_value": None}
    kind = expected_spec[0]
    if kind == "uniform_range":
        upper = int(expected_spec[1])
        in_range = (values >= 0) & (values < upper)
        oor = int((~in_range).sum())
        v = values[in_range].astype(np.int64)
        observed = np.bincount(v, minlength=upper).astype(float)[:upper]
        expected = np.full(upper, v.size / upper)
        chi2, p = stats.chisquare(observed, expected)
        return {
            "n_samples": int(n),
            "n_in_range": int(v.size),
            "n_out_of_range": oor,
            "range_upper_exclusive": upper,
            "n_bins": upper,
            "dof": upper - 1,
            "chisq_stat": float(chi2),
            "p_value": float(p),
        }
    if kind == "categorical":
        pmf = np.asarray(expected_spec[1], dtype=np.float64)
        upper = pmf.size  # values 0..upper-1
        in_range = (values >= 0) & (values < upper)
        oor = int((~in_range).sum())
        v = values[in_range].astype(np.int64)
        observed = np.bincount(v, minlength=upper).astype(float)[:upper]
        expected = pmf * v.size
        chi2, p = stats.chisquare(observed, expected)
        return {
            "n_samples": int(n),
            "n_in_range": int(v.size),
            "n_out_of_range": oor,
            "n_bins": upper,
            "dof": upper - 1,
            "chisq_stat": float(chi2),
            "p_value": float(p),
        }
    raise ValueError(f"unknown expected_spec kind: {kind!r}")


def autocorrelation(byte_pool: np.ndarray, lags=LAGS) -> dict:
    """Pearson autocorrelation at fixed lags; reports per-lag and max |ρ|."""
    n = byte_pool.size
    out: dict = {"lags": list(lags), "rho": {}, "max_abs_rho": None}
    if n < max(lags) + 2:
        out["note"] = f"too few samples ({n}) for max lag {max(lags)}"
        return out
    x = byte_pool.astype(np.float64)
    x -= x.mean()
    denom = (x * x).sum()
    if denom == 0:
        out["note"] = "constant input — autocorrelation undefined"
        out["rho"] = {str(k): None for k in lags}
        out["max_abs_rho"] = None
        return out
    max_abs = 0.0
    for k in lags:
        num = (x[:-k] * x[k:]).sum()
        rho = float(num / denom)
        out["rho"][str(k)] = rho
        max_abs = max(max_abs, abs(rho))
    out["max_abs_rho"] = max_abs
    return out


def analyze_cell(jsonl_path: Path, algorithm: str, source_id: str,
                 aware: bool = False) -> dict:
    """Run D1 on one cell. If ``aware`` and the algorithm has an algorithm-aware
    extractor (ML-KEM-768 NTT coeffs, ML-DSA-65 η=4 nibbles), use it and the
    matching expected distribution. Otherwise fall back to raw bytes + uniform[0,256)."""
    t0 = time.monotonic()
    if aware:
        pool, expected = pool_features_aware(jsonl_path, algorithm)
        chi = chi_square_against_expected(pool, expected)
        feature_label = ("algorithm_aware" if expected[0] != "uniform_range"
                         or expected[1] != 256 else "raw_bytes_uint8")
        expected_label = (
            f"uniform[0, {expected[1]})" if expected[0] == "uniform_range"
            else f"categorical pmf (n={len(expected[1])})"
        )
    else:
        pool = pool_features(jsonl_path, algorithm)
        chi = chi_square_uniform(pool)
        feature_label = "raw_bytes_uint8"
        expected_label = "uniform[0, 256)"
    ac = autocorrelation(pool)
    return {
        "algorithm": algorithm,
        "source_id": source_id,
        "input": str(jsonl_path),
        "feature": feature_label,
        "expected_dist": expected_label,
        "chi_square": chi,
        "autocorrelation": ac,
        "wall_seconds": round(time.monotonic() - t0, 3),
    }


_NAME_RE = re.compile(
    r"^(?P<prefix>[a-zA-Z0-9.+\-_]+?)_(?P<source>"
    r"qrng|urandom|prng_short_seed|prng_biased|prng_fixed|prng_stuck)(_.*)?\.jsonl$"
)
_PREFIX_TO_ALG = {
    "rsa": "RSA-2048",
    "rsa_smoke": "RSA-2048",
    "ecdsa_keys": "ECDSA-secp256k1",
    "ecdh_keys": "ECDH-P256",
    "pqc_ML-KEM-768": "ML-KEM-768",
    "pqc_ML-DSA-65": "ML-DSA-65",
    "pqc_Falcon-512": "Falcon-512",
    "pqc_SLH-DSA-SHAKE-128s": "SLH-DSA-SHAKE-128s",
}


def _infer_alg_source(path: Path) -> Optional[tuple[str, str]]:
    """Recover (algorithm, source_id) from one of our JSONL filename conventions."""
    m = _NAME_RE.match(path.name)
    if not m:
        return None
    prefix = m.group("prefix")
    source = m.group("source")
    algorithm = _PREFIX_TO_ALG.get(prefix)
    return (algorithm, source) if algorithm else None


def analyze_all(results_dir: Path, pattern: str = "*.jsonl", aware: bool = False) -> dict:
    """Walk a directory, run D1 on every JSONL whose filename names a known cell."""
    cells = []
    paths = sorted(results_dir.glob(pattern))
    for p in paths:
        match = _infer_alg_source(p)
        if not match:
            continue
        alg, src = match
        try:
            cells.append(analyze_cell(p, alg, src, aware=aware))
        except Exception as exc:
            cells.append({
                "algorithm": alg,
                "source_id": src,
                "input": str(p),
                "error": str(exc),
            })
    # Bonferroni correction across all valid p-values
    pvals = [c["chi_square"]["p_value"] for c in cells
             if c.get("chi_square") and c["chi_square"].get("p_value") is not None]
    m = max(len(pvals), 1)
    for c in cells:
        chi = c.get("chi_square")
        if chi and chi.get("p_value") is not None:
            chi["p_corrected_bonferroni"] = min(1.0, chi["p_value"] * m)
            chi["detected_non_uniform"] = chi["p_corrected_bonferroni"] < 0.05
    return {"n_cells": len(cells), "bonferroni_m": m, "cells": cells}


def _print_summary(report: dict) -> None:
    print(f"\n{'algorithm':<22} {'source':<18} {'samples':>10} {'chi p':>10} "
          f"{'p_bonf':>10} {'max|ρ|':>10} {'verdict':<10}")
    print("-" * 95)
    for c in report["cells"]:
        chi = c.get("chi_square") or {}
        ac = c.get("autocorrelation") or {}
        verdict = (
            "DETECTED" if chi.get("detected_non_uniform") else "uniform-ok"
        ) if chi.get("p_value") is not None else "n/a"
        p = chi.get("p_value")
        pc = chi.get("p_corrected_bonferroni")
        mr = ac.get("max_abs_rho")
        print(
            f"{c['algorithm']:<22} {c['source_id']:<18} "
            f"{chi.get('n_samples', 0):>10d} "
            f"{(f'{p:.3g}' if p is not None else 'n/a'):>10s} "
            f"{(f'{pc:.3g}' if pc is not None else 'n/a'):>10s} "
            f"{(f'{mr:+.3f}' if mr is not None else 'n/a'):>10s} "
            f"{verdict:<10s}"
        )


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="D1 — per-key chi-square + autocorrelation (PRD §13.10)")
    p.add_argument("--algorithm", choices=sorted(EXTRACTORS.keys()))
    p.add_argument("--source")
    p.add_argument("--jsonl", type=Path)
    p.add_argument("--all", action="store_true")
    p.add_argument("--results_dir", type=Path, default=Path("/tmp"))
    p.add_argument("--pattern", default="*.jsonl")
    p.add_argument("--output", type=Path)
    p.add_argument("--aware", action="store_true",
                   help="Use algorithm-aware extractors (ML-KEM NTT, ML-DSA η=4) and "
                        "matching expected distributions, not raw bytes.")
    args = p.parse_args(argv)

    if args.all:
        report = analyze_all(args.results_dir, args.pattern, aware=args.aware)
    else:
        if not (args.algorithm and args.source and args.jsonl):
            p.error("--algorithm, --source, --jsonl all required when --all is not set")
        report = {"n_cells": 1, "bonferroni_m": 1, "cells": [
            analyze_cell(args.jsonl, args.algorithm, args.source, aware=args.aware)
        ]}
        # also do bonferroni (trivial m=1)
        chi = report["cells"][0].get("chi_square")
        if chi and chi.get("p_value") is not None:
            chi["p_corrected_bonferroni"] = chi["p_value"]
            chi["detected_non_uniform"] = chi["p_value"] < 0.05

    _print_summary(report)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2))
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
