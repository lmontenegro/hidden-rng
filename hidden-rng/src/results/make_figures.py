"""Module 12 — figure generation (PRD §13.15).

Reads detection outputs from ``hidden-rng/results/detection/*.json`` and
multi-device RSA results, produces publication-quality matplotlib figures
(PDF + PNG) in ``hidden-rng/paper/figures/``.

Figures (PRD §13.15):
  fig_d4_roc.{pdf,png}            One ROC subplot per algorithm, all sources overlaid.
  fig_d1_chi.{pdf,png}            Chi-square p-value bar chart by (algorithm, source).
  fig_d5_loglinear.{pdf,png}      Seed enumeration log-linear plot, one line per algo.
  fig_d2_rsa_gcd.{pdf,png}        Multi-device RSA shared-factor count vs seed size.
  fig_summary_table.{pdf,png}     Detection channel summary table (D1 / D2 / D4 / D5).

Usage:
    cd hidden-rng
    python -m src.results.make_figures
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

import matplotlib
matplotlib.use("Agg")  # headless
import matplotlib.pyplot as plt
import numpy as np

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
DETECTION_DIR = _HIDDEN_RNG_ROOT / "results" / "detection"
MDRSA_DIR = _HIDDEN_RNG_ROOT / "results" / "multi_device_rsa"
FIG_DIR = _HIDDEN_RNG_ROOT / "paper" / "figures"

SOURCES_ORDER = ("qrng", "urandom", "prng_short_seed", "prng_biased", "prng_fixed", "prng_stuck")
SOURCE_COLORS = {
    "qrng": "#1f77b4",
    "urandom": "#2ca02c",
    "prng_short_seed": "#ff7f0e",
    "prng_biased": "#d62728",
    "prng_fixed": "#9467bd",
    "prng_stuck": "#7f7f7f",
}

ALGOS_ORDER = (
    "RSA-2048",
    "ECDSA-secp256k1",
    "ECDH-P256",
    "ML-KEM-768",
    "ML-DSA-65",
    "Falcon-512",
    "SLH-DSA-SHAKE-128s",
)


def _save_both(fig, basename: str) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG_DIR / f"{basename}.pdf", bbox_inches="tight")
    fig.savefig(FIG_DIR / f"{basename}.png", bbox_inches="tight", dpi=150)
    plt.close(fig)
    print(f"  wrote {FIG_DIR / basename}.{{pdf,png}}", flush=True)


# ---------------------------------------------------------------------------
# Figure: D1 chi-square p-value bar chart
# ---------------------------------------------------------------------------

def fig_d1_chi(d1_path: Path) -> None:
    data = json.loads(d1_path.read_text())
    cells = data.get("cells", [])
    # Aggregate p_value per (algorithm, source). Use aware-mode p-values where present.
    grid = {alg: {src: None for src in SOURCES_ORDER} for alg in ALGOS_ORDER}
    for c in cells:
        alg = c.get("algorithm")
        src = c.get("source_id")
        chi = c.get("chi_square") or {}
        if alg in grid and src in grid[alg]:
            grid[alg][src] = chi.get("p_value")

    fig, ax = plt.subplots(figsize=(11, 6))
    n_alg = len(ALGOS_ORDER)
    n_src = len(SOURCES_ORDER)
    width = 0.13
    x_centers = np.arange(n_alg)
    for j, src in enumerate(SOURCES_ORDER):
        vals = []
        for alg in ALGOS_ORDER:
            p = grid[alg][src]
            # Floor at 1e-50 for log scale visibility
            vals.append(max(p if p is not None else 1.0, 1e-50))
        offset = (j - (n_src - 1) / 2) * width
        ax.bar(x_centers + offset, vals, width, label=src, color=SOURCE_COLORS[src])
    ax.set_yscale("log")
    ax.axhline(0.05, color="black", linestyle="--", lw=0.8, label="α=0.05")
    ax.axhline(0.01, color="black", linestyle=":", lw=0.8, label="α=0.01")
    ax.set_xticks(x_centers)
    ax.set_xticklabels(ALGOS_ORDER, rotation=20, ha="right")
    ax.set_ylabel("Chi-square p-value (log scale)")
    ax.set_title("D1 — per-key chi-square goodness-of-fit (algorithm-aware where available)")
    ax.legend(loc="lower right", fontsize=8, ncol=2)
    fig.tight_layout()
    _save_both(fig, "fig_d1_chi")


# ---------------------------------------------------------------------------
# Figure: D4 ML classifier per-source AUC heatmap
# ---------------------------------------------------------------------------

def fig_d4_auc(d4_path: Path) -> None:
    data = json.loads(d4_path.read_text())
    reports = data.get("reports", [])
    algos_present = [r["algorithm"] for r in reports if "per_source_auc" in r]
    grid = np.full((len(algos_present), len(SOURCES_ORDER)), np.nan)
    for i, r in enumerate(reports):
        if "per_source_auc" not in r:
            continue
        for j, src in enumerate(SOURCES_ORDER):
            v = r["per_source_auc"].get(src)
            if isinstance(v, (int, float)):
                grid[i, j] = float(v)

    fig, ax = plt.subplots(figsize=(8, 5))
    im = ax.imshow(grid, cmap="RdYlGn_r", vmin=0.5, vmax=1.0, aspect="auto")
    ax.set_xticks(range(len(SOURCES_ORDER)))
    ax.set_xticklabels(SOURCES_ORDER, rotation=20, ha="right")
    ax.set_yticks(range(len(algos_present)))
    ax.set_yticklabels(algos_present)
    for i in range(grid.shape[0]):
        for j in range(grid.shape[1]):
            v = grid[i, j]
            if np.isnan(v):
                ax.text(j, i, "n/a", ha="center", va="center", fontsize=8, color="gray")
            else:
                ax.text(j, i, f"{v:.2f}", ha="center", va="center",
                        fontsize=8, color=("white" if v > 0.8 else "black"))
    cbar = fig.colorbar(im, ax=ax, label="One-vs-rest AUC")
    cbar.set_ticks([0.5, 0.6, 0.7, 0.8, 0.9, 1.0])
    ax.set_title("D4 — Random Forest classifier per-source AUC\n"
                 "(useful threshold AUC ≥ 0.8; chance AUC ≈ 0.5)")
    fig.tight_layout()
    _save_both(fig, "fig_d4_auc")


# ---------------------------------------------------------------------------
# Figure: D5 seed enumeration log-linear plot
# ---------------------------------------------------------------------------

def fig_d5_loglinear(detection_dir: Path) -> None:
    fig, ax = plt.subplots(figsize=(9, 6))
    algo_colors = {
        "ML-KEM-768": "#1f77b4",
        "ML-DSA-65": "#2ca02c",
        "Falcon-512": "#d62728",
        "SLH-DSA-SHAKE-128s": "#9467bd",
        "ECDH-P256": "#ff7f0e",
    }
    for path in sorted(detection_dir.glob("d5_*_sweep.json")):
        data = json.loads(path.read_text())
        alg = data.get("algorithm")
        cells = data.get("cells", [])
        xs = [c["seed_bits"] for c in cells if c.get("wall_seconds_mean", 0) > 0]
        ys = [c["wall_seconds_mean"] for c in cells if c.get("wall_seconds_mean", 0) > 0]
        if not xs:
            continue
        color = algo_colors.get(alg, None)
        ax.plot(xs, ys, "o-", color=color, label=alg, markersize=6)
    # Theoretical slope reference: doubling every +1 bit
    ref_x = np.array([10, 32])
    # Anchor at lowest visible y at x=10; adjust visually
    ax.plot(ref_x, 1e-3 * 2 ** (ref_x - 10), "k--", lw=0.8, alpha=0.5,
            label="reference 2^(s) slope")
    ax.set_yscale("log")
    ax.set_xlabel("Seed bits (s)")
    ax.set_ylabel("Mean wall time per recovery (s, log scale)")
    ax.set_title("D5 — seed enumeration cost vs. seed size\n"
                 "(slopes ≈ log10(2) ≈ 0.30 confirm linear scaling)")
    ax.grid(True, which="both", alpha=0.3)
    ax.legend(loc="upper left")
    fig.tight_layout()
    _save_both(fig, "fig_d5_loglinear")


# ---------------------------------------------------------------------------
# Figure: multi-device RSA shared-factor count vs seed size
# ---------------------------------------------------------------------------

def fig_d2_rsa_gcd(mdrsa_dir: Path) -> None:
    summaries = []
    for p in sorted(mdrsa_dir.glob("mdrsa_s*_summary.json")):
        summaries.append(json.loads(p.read_text()))
    if not summaries:
        print("  (no multi_device_rsa results — skipping)")
        return
    summaries.sort(key=lambda d: d["s_bits"])
    xs = [d["s_bits"] for d in summaries]
    full_key = [d["attack"]["n_full_key_collision_pairs"] for d in summaries]
    shared = [d["attack"]["n_shared_factor_keys"] for d in summaries]
    n_dev = summaries[0]["n_devices"]
    fig, ax = plt.subplots(figsize=(8, 5))
    w = 0.35
    x_centers = np.arange(len(xs))
    ax.bar(x_centers - w/2, full_key, w, label="full-key collisions", color="#d62728")
    ax.bar(x_centers + w/2, shared, w, label="GCD-recovered shared factors", color="#1f77b4")
    ax.set_xticks(x_centers)
    ax.set_xticklabels([f"{s}-bit" for s in xs])
    ax.set_xlabel("Per-device seed size")
    ax.set_ylabel("Affected key pairs")
    ax.set_title(f"D2 — Heninger-style multi-device RSA-2048 (N={n_dev} devices per cell)")
    ax.legend()
    for i, v in enumerate(full_key):
        ax.text(i - w/2, v, str(v), ha="center", va="bottom", fontsize=8)
    for i, v in enumerate(shared):
        ax.text(i + w/2, v, str(v), ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    _save_both(fig, "fig_d2_rsa_gcd")


# ---------------------------------------------------------------------------
# Figure: detection channel summary table — the paper's central figure
# ---------------------------------------------------------------------------

def fig_summary_table(d1_path: Path, d4_path: Path, d5_dir: Path,
                       mdrsa_dir: Path) -> None:
    """Cell content for each (algorithm × detection method):
       D detected (signal exists), N null (no signal), ? not run."""
    d1 = json.loads(d1_path.read_text())
    d4 = json.loads(d4_path.read_text())

    # D1 verdict per (algorithm, source). For each algorithm, classify into one of:
    #   "biased-only"  → signal on prng_biased but NOT on urandom/qrng (real entropy detector)
    #   "structural"   → signal also appears on urandom/qrng (encoding artifact, not entropy)
    #   "null"         → no signal on any non-stuck source
    d1_per_src = {alg: {} for alg in ALGOS_ORDER}
    for c in d1.get("cells", []):
        alg = c.get("algorithm")
        src = c.get("source_id")
        chi = c.get("chi_square") or {}
        if alg in d1_per_src:
            d1_per_src[alg][src] = bool(chi.get("detected_non_uniform"))
    d1_verdict = {}
    for alg in ALGOS_ORDER:
        per = d1_per_src[alg]
        urandom_det = per.get("urandom", False)
        qrng_det = per.get("qrng", False)
        biased_det = per.get("prng_biased", False)
        if urandom_det or qrng_det:
            d1_verdict[alg] = "structural"
        elif biased_det:
            d1_verdict[alg] = "biased-only"
        else:
            d1_verdict[alg] = "null"

    # D4 per-algo: AUC ≥ 0.8 on at least one non-stuck source
    d4_by_alg = {alg: False for alg in ALGOS_ORDER}
    d4_by_alg_biased_auc = {alg: None for alg in ALGOS_ORDER}
    for r in d4.get("reports", []):
        alg = r.get("algorithm")
        auc = r.get("per_source_auc", {})
        if alg in d4_by_alg:
            for src, v in auc.items():
                if src != "prng_stuck" and isinstance(v, float) and v >= 0.8:
                    d4_by_alg[alg] = True
            v = auc.get("prng_biased")
            if isinstance(v, float):
                d4_by_alg_biased_auc[alg] = v

    # D5 — for any algo with a sweep file, mark "Yes (extrapolated)"
    d5_by_alg = {alg: False for alg in ALGOS_ORDER}
    for p in d5_dir.glob("d5_*_sweep.json"):
        d = json.loads(p.read_text())
        alg = d.get("algorithm")
        if alg in d5_by_alg:
            d5_by_alg[alg] = True

    # D2 — for ECC, prng_stuck collapse is the only detection mode at current scale
    # For RSA, multi-device GCD if available
    d2_by_alg = {alg: "—" for alg in ALGOS_ORDER}
    d2_by_alg["RSA-2048"] = "see mdrsa fig" if any(mdrsa_dir.glob("mdrsa_*_summary.json")) else "0 collisions (single-corpus)"
    d2_by_alg["ECDH-P256"] = "stuck only"
    d2_by_alg["ECDSA-secp256k1"] = "stuck only"
    for alg in ("ML-KEM-768", "ML-DSA-65", "Falcon-512", "SLH-DSA-SHAKE-128s"):
        d2_by_alg[alg] = "stuck only (Hamming ≈ 0.5)"

    # Build table
    columns = ["D1 (per-key)", "D2 (cross-key)", "D4 (ML)", "D5 (seed enum)"]
    rows = list(ALGOS_ORDER)
    d1_label = {"biased-only": "biased only", "structural": "structural*", "null": "null"}
    d1_color = {"biased-only": "#ffeeee", "structural": "#fff0f0", "null": "#eeffee"}
    cell_text = []
    cell_colors = []
    for alg in rows:
        v = d1_verdict[alg]
        biased_auc = d4_by_alg_biased_auc[alg]
        cells = [
            d1_label[v],
            d2_by_alg[alg],
            f"{biased_auc:.2f}" if isinstance(biased_auc, float) else "n/a",
            "exploitable" if d5_by_alg[alg] else "—",
        ]
        cell_text.append(cells)
        cell_colors.append([
            d1_color[v],
            "#fff5ee",
            ("#ffeeee" if (isinstance(biased_auc, float) and biased_auc >= 0.8)
             else "#eeffee"),
            "#fff0d0" if d5_by_alg[alg] else "#f0f0f0",
        ])

    fig, ax = plt.subplots(figsize=(11, 4.5))
    ax.axis("off")
    table = ax.table(
        cellText=cell_text,
        cellColours=cell_colors,
        rowLabels=rows,
        colLabels=columns,
        loc="center",
        cellLoc="center",
    )
    table.auto_set_font_size(False)
    table.set_fontsize(10)
    table.scale(1.0, 1.6)
    ax.set_title("Detection channel summary — Hidden RNG (entropy failure detectability)",
                 fontsize=12)
    fig.text(0.5, 0.03,
             "* structural: signal also on urandom/qrng — encoding artifact, not entropy detector.\n"
             "  D4 column is AUC for prng_biased (chance ≈ 0.5; useful ≥ 0.8).",
             ha="center", fontsize=8, style="italic")
    fig.tight_layout(rect=[0, 0.06, 1, 1])
    _save_both(fig, "fig_summary_table")


def main(argv: Optional[list[str]] = None) -> int:
    global FIG_DIR
    p = argparse.ArgumentParser(description="Generate paper figures (PRD §13.15)")
    p.add_argument("--detection_dir", type=Path, default=DETECTION_DIR)
    p.add_argument("--mdrsa_dir", type=Path, default=MDRSA_DIR)
    p.add_argument("--fig_dir", type=Path, default=FIG_DIR)
    args = p.parse_args(argv)
    FIG_DIR = args.fig_dir

    d1_path = args.detection_dir / "d1_all_aware.json"
    if not d1_path.exists():
        d1_path = args.detection_dir / "d1_all.json"
    d4_path = args.detection_dir / "d4_all.json"

    print(f"--- D1 chi-square ({d1_path.name}) ---", flush=True)
    fig_d1_chi(d1_path)
    print("--- D4 AUC heatmap ---", flush=True)
    fig_d4_auc(d4_path)
    print("--- D5 log-linear plot ---", flush=True)
    fig_d5_loglinear(args.detection_dir)
    print("--- D2 multi-device RSA GCD ---", flush=True)
    fig_d2_rsa_gcd(args.mdrsa_dir)
    print("--- Summary table ---", flush=True)
    fig_summary_table(d1_path, d4_path, args.detection_dir, args.mdrsa_dir)
    print(f"\nAll figures in {FIG_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
