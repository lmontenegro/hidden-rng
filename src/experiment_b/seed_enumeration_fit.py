"""Phase 6.1 — log-linear fit and extrapolation over seed-enumeration sweep.

Reads ``results/experiment_b/seed_enumeration.jsonl`` (written by
``seed_enumeration_runner``) and fits ``log10(T) = a * seed_bits + b`` on two
quantities:

* **Recovery time** (``wall_time_s``): the actual time to find the secret. On
  average this is half the full-space time, but is what the attacker measures.
* **Full-space time** (``2**seed_bits / keygens_per_s``): the worst-case cost,
  used for the cleanest extrapolation because it removes the uniform-secret
  variance.

Emits ``results/experiment_b/seed_enumeration_fit.json`` with the fit
coefficients, bootstrap 95 % CIs, and extrapolated times at
``seed_bits ∈ {40, 48, 56, 64}`` for both modes.

Generates the publication figure ``paper/figures/exp_b_seed_enumeration.{pdf,png}``.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from src.common.plotting import use_paper_style  # noqa: E402

log = logging.getLogger("seed_enum_fit")

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_JSONL = _PROJECT_ROOT / "results" / "experiment_b" / "seed_enumeration.jsonl"
_DEFAULT_FIT_OUT = _PROJECT_ROOT / "results" / "experiment_b" / "seed_enumeration_fit.json"
_DEFAULT_FIG_OUT = _PROJECT_ROOT / "paper" / "figures" / "exp_b_seed_enumeration"

_EXTRAPOLATION_TARGETS = (40, 48, 56, 64)
_BOOTSTRAP_N = 2000
_RNG_SEED = 20260422


@dataclass
class FitResult:
    mode: str  # "recovery" or "fullspace"
    slope: float
    intercept: float
    slope_ci95: Tuple[float, float]
    intercept_ci95: Tuple[float, float]
    r_squared: float
    n_points: int
    extrapolation: Dict[int, Dict[str, float]]  # seed_bits → {log10_s, seconds, human}


def load_jsonl(path: Path) -> List[dict]:
    rows: List[dict] = []
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def human_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.2f} s"
    if seconds < 3600:
        return f"{seconds/60:.1f} min"
    if seconds < 86400:
        return f"{seconds/3600:.2f} h"
    if seconds < 86400 * 365:
        return f"{seconds/86400:.1f} days"
    return f"{seconds/(86400*365):.2e} years"


def _fit_one(xs: np.ndarray, ys: np.ndarray, mode: str) -> FitResult:
    """OLS fit of ys = slope*xs + intercept, with bootstrap CIs."""
    slope, intercept = np.polyfit(xs, ys, 1)
    pred = slope * xs + intercept
    ss_res = float(np.sum((ys - pred) ** 2))
    ss_tot = float(np.sum((ys - np.mean(ys)) ** 2))
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 1.0

    rng = np.random.default_rng(_RNG_SEED)
    slopes = np.empty(_BOOTSTRAP_N)
    intercepts = np.empty(_BOOTSTRAP_N)
    n = len(xs)
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", np.exceptions.RankWarning)
        for i in range(_BOOTSTRAP_N):
            idx = rng.integers(0, n, size=n)
            if len(np.unique(xs[idx])) < 2:
                slopes[i] = np.nan
                intercepts[i] = np.nan
                continue
            s, b = np.polyfit(xs[idx], ys[idx], 1)
            slopes[i] = s
            intercepts[i] = b
    slopes = slopes[~np.isnan(slopes)]
    intercepts = intercepts[~np.isnan(intercepts)]
    slope_ci = (float(np.quantile(slopes, 0.025)), float(np.quantile(slopes, 0.975)))
    intercept_ci = (float(np.quantile(intercepts, 0.025)), float(np.quantile(intercepts, 0.975)))

    extrapolation: Dict[int, Dict[str, float]] = {}
    for sb in _EXTRAPOLATION_TARGETS:
        log10_s = slope * sb + intercept
        seconds = float(10 ** log10_s)
        extrapolation[sb] = {
            "log10_seconds": float(log10_s),
            "seconds": seconds,
            "human": human_duration(seconds),
        }

    return FitResult(
        mode=mode,
        slope=float(slope),
        intercept=float(intercept),
        slope_ci95=slope_ci,
        intercept_ci95=intercept_ci,
        r_squared=float(r2),
        n_points=int(n),
        extrapolation=extrapolation,
    )


def fit_sweep(
    rows: List[dict],
    min_seed_bits: int = 20,
) -> Tuple[FitResult, FitResult, List[dict]]:
    """Two-mode fit over rows filtered to KEM + successful recoveries.

    Cells with ``seed_bits < min_seed_bits`` are excluded because Pool spawn
    overhead dominates at very small spaces, inflating per-candidate cost and
    biasing the slope below log10(2). Default 20 matches the regime where
    measured throughput stabilises above 300K keygens/s on the M4 Pro.

    Returns (recovery_fit, fullspace_fit, per_seedbits_summary).
    """
    kept = [
        r for r in rows
        if r["algorithm"].upper().startswith("ML-KEM")
        and r["recovered"]
        and r["seed_bits"] >= min_seed_bits
    ]
    if not kept:
        raise SystemExit(
            f"No recovered ML-KEM rows with seed_bits ≥ {min_seed_bits} — nothing to fit"
        )

    by_bits: Dict[int, List[dict]] = {}
    for r in kept:
        by_bits.setdefault(r["seed_bits"], []).append(r)

    summary: List[dict] = []
    for sb, rlist in sorted(by_bits.items()):
        walls = np.array([r["wall_time_s"] for r in rlist])
        throughputs = np.array([r["keygens_per_s"] for r in rlist])
        full_space_s = (1 << sb) / throughputs
        summary.append({
            "seed_bits": sb,
            "n_reps": len(rlist),
            "recovery_wall_s_median": float(np.median(walls)),
            "recovery_wall_s_min": float(np.min(walls)),
            "recovery_wall_s_max": float(np.max(walls)),
            "throughput_median": float(np.median(throughputs)),
            "fullspace_s_median": float(np.median(full_space_s)),
        })

    xs_rec = np.array([c["seed_bits"] for c in summary])
    ys_rec = np.log10(np.array([c["recovery_wall_s_median"] for c in summary]))
    ys_full = np.log10(np.array([c["fullspace_s_median"] for c in summary]))

    rec_fit = _fit_one(xs_rec, ys_rec, mode="recovery")
    full_fit = _fit_one(xs_rec, ys_full, mode="fullspace")
    return rec_fit, full_fit, summary


def save_fit(
    rec_fit: FitResult,
    full_fit: FitResult,
    per_bits: List[dict],
    out_path: Path,
) -> None:
    payload = {
        "source_jsonl": str(_DEFAULT_JSONL),
        "bootstrap_n": _BOOTSTRAP_N,
        "per_seed_bits": per_bits,
        "recovery_fit": asdict(rec_fit),
        "fullspace_fit": asdict(full_fit),
        "notes": (
            "Recovery fit = log10(median wall-time to recover secret) vs seed_bits. "
            "Full-space fit = log10(2^seed_bits / median throughput) — the worst-case "
            "enumeration cost, cleaner for extrapolation because it removes the uniform-"
            "secret variance. Expected slope ≈ log10(2) ≈ 0.301 per bit."
        ),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    log.info("wrote fit → %s", out_path)


def plot_fit(
    rec_fit: FitResult,
    full_fit: FitResult,
    per_bits: List[dict],
    rows: List[dict],
    fig_basepath: Path,
    min_seed_bits: int = 20,
) -> None:
    use_paper_style()
    fig, ax = plt.subplots(figsize=(7.0, 4.8))

    kem_rows = [
        r for r in rows
        if r["algorithm"].upper().startswith("ML-KEM")
        and r["recovered"]
        and r["seed_bits"] >= min_seed_bits
    ]
    scatter_x = np.array([r["seed_bits"] for r in kem_rows])
    scatter_y_rec = np.log10(np.array([r["wall_time_s"] for r in kem_rows]))
    scatter_y_full = np.log10(
        np.array([(1 << r["seed_bits"]) / r["keygens_per_s"] for r in kem_rows])
    )
    ax.scatter(scatter_x, scatter_y_rec, s=22, alpha=0.55,
               color="#1f77b4", label="Recovery time (per rep)")
    ax.scatter(scatter_x, scatter_y_full, s=22, alpha=0.55,
               color="#d62728", marker="^", label="Full-space cost (per rep)")

    measured_max = max(int(max(scatter_x)), 24)
    xs_plot = np.linspace(12, 68, 200)
    rec_line = rec_fit.slope * xs_plot + rec_fit.intercept
    full_line = full_fit.slope * xs_plot + full_fit.intercept
    ax.plot(xs_plot, rec_line, color="#1f77b4", lw=2.0,
            label=f"Recovery fit (slope={rec_fit.slope:.3f}, R²={rec_fit.r_squared:.3f})")
    ax.plot(xs_plot, full_line, color="#d62728", lw=2.0, ls="--",
            label=f"Full-space fit (slope={full_fit.slope:.3f}, R²={full_fit.r_squared:.3f})")

    ax.axvspan(measured_max, 68, alpha=0.08, color="gray",
               label="Extrapolation region")

    # Threshold reference lines (seconds → log10)
    thresholds = [
        (np.log10(3600), "1 h", "#888888"),
        (np.log10(86400), "1 day", "#888888"),
        (np.log10(86400 * 30), "1 month", "#888888"),
        (np.log10(86400 * 365), "1 year", "#888888"),
    ]
    for y, label, color in thresholds:
        ax.axhline(y, color=color, lw=0.7, ls=":", alpha=0.6)
        ax.text(67.5, y + 0.05, label, fontsize=8, color=color, ha="right")

    # Annotate key extrapolations: offset left so they don't collide with threshold labels
    for sb, dx, dy in ((32, -4, 1.0), (48, -4, 1.2), (64, -8, 1.2)):
        y = full_fit.slope * sb + full_fit.intercept
        ax.annotate(
            human_duration(10 ** y),
            xy=(sb, y),
            xytext=(sb + dx, y + dy),
            fontsize=8, ha="center", color="#a02020",
            arrowprops=dict(arrowstyle="->", color="#a02020", lw=0.8),
        )

    ax.set_xlabel("seed_bits (effective entropy of ShortSeedAESCTR)")
    ax.set_ylabel("log₁₀(wall-clock seconds)")
    ax.set_title("ML-KEM-768 key recovery by seed enumeration")
    ax.set_xlim(13, 67)
    ax.legend(loc="upper left", fontsize=8, framealpha=0.95)
    ax.grid(True, alpha=0.3)

    fig_basepath.parent.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        out = fig_basepath.with_suffix(f".{ext}")
        fig.savefig(out, dpi=300, bbox_inches="tight")
        log.info("wrote figure → %s", out)
    plt.close(fig)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fit + figure for seed-enumeration sweep")
    parser.add_argument("--jsonl", type=Path, default=_DEFAULT_JSONL)
    parser.add_argument("--fit-out", type=Path, default=_DEFAULT_FIT_OUT)
    parser.add_argument("--fig-out", type=Path, default=_DEFAULT_FIG_OUT,
                        help="Base path (without extension) for the figure")
    parser.add_argument("--min-seed-bits", type=int, default=20,
                        help="Exclude cells with seed_bits < this (overhead-dominated)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    rows = load_jsonl(args.jsonl)
    if not rows:
        raise SystemExit(f"No rows in {args.jsonl}")
    log.info("loaded %d rows from %s", len(rows), args.jsonl)

    rec_fit, full_fit, per_bits = fit_sweep(rows, min_seed_bits=args.min_seed_bits)
    save_fit(rec_fit, full_fit, per_bits, args.fit_out)
    plot_fit(rec_fit, full_fit, per_bits, rows, args.fig_out,
             min_seed_bits=args.min_seed_bits)

    log.info("Recovery fit:  slope=%.4f ± CI95=(%.4f, %.4f)  R²=%.4f",
             rec_fit.slope, *rec_fit.slope_ci95, rec_fit.r_squared)
    log.info("Full-space fit: slope=%.4f ± CI95=(%.4f, %.4f)  R²=%.4f",
             full_fit.slope, *full_fit.slope_ci95, full_fit.r_squared)
    log.info("Extrapolation (full-space, worst case):")
    for sb, v in full_fit.extrapolation.items():
        log.info("  seed_bits=%d → %s  (%.3e s)", sb, v["human"], v["seconds"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
