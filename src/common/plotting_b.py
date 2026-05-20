"""Publication-quality figures for Experiment B.

Consumes the outputs written by ``src.experiment_b.runner``:
* ``results/experiment_b/summary.json`` for per-cell rollups
* ``results/experiment_b/coeff_samples/{algo}__{source}.npz`` for plotting
* ``results/experiment_b/distinguisher/{algo}.json`` for ROC + importance

Figures produced (PDF + PNG, 300 DPI):
* ``exp_b_mlkem_hist.{pdf,png}``           — overlaid NTT-coeff histograms
* ``exp_b_mldsa_hist.{pdf,png}``           — overlaid s1||s2 symbol frequencies
* ``exp_b_chi2_pvalues.{pdf,png}``         — chi² p-values per (algo, source)
* ``exp_b_{algo}_roc.{pdf,png}``           — one-vs-rest ROC, per class
* ``exp_b_{algo}_feature_importance.pdf``  — top RF features
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Sequence

import matplotlib

matplotlib.use("Agg")  # noqa: E402

import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from src.common.plotting import use_paper_style  # reuse paper rcParams
from src.experiment_b.coeff_analyzer import MLDSA87_ETA, MLKEM768_Q

_PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Fixed color per source so figures stay consistent across the paper.
_SOURCE_COLORS: Dict[str, str] = {
    "qrng": "#276749",            # green
    "urandom": "#2b6cb0",         # blue
    "prng_short_seed": "#b7791f", # ochre
    "prng_biased": "#c53030",     # red
    "prng_fixed": "#6b46c1",      # purple
}
_SOURCE_ORDER: List[str] = ["qrng", "urandom", "prng_short_seed", "prng_biased", "prng_fixed"]


def _color(source: str) -> str:
    return _SOURCE_COLORS.get(source, "#4a5568")


def _order_sources(available: Sequence[str]) -> List[str]:
    present = set(available)
    ordered = [s for s in _SOURCE_ORDER if s in present]
    extras = sorted(present - set(ordered))
    return ordered + extras


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_summary(path: Path) -> List[dict]:
    with Path(path).open("r") as fh:
        return json.load(fh)


def load_coeff_sample(results_dir: Path, algorithm: str, source: str) -> np.ndarray:
    path = Path(results_dir) / "coeff_samples" / f"{algorithm}__{source}.npz"
    with np.load(path) as npz:
        return npz["sample"]


def load_distinguisher(results_dir: Path, algorithm: str) -> dict:
    path = Path(results_dir) / "distinguisher" / f"{algorithm}.json"
    with path.open("r") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
# Histograms
# ---------------------------------------------------------------------------

def plot_mlkem_histograms(
    results_dir: Path, out_path: Path, sources: Sequence[str], n_bins: int = 32
) -> Path:
    fig, ax = plt.subplots(figsize=(7.0, 4.2))
    edges = np.linspace(0, MLKEM768_Q, n_bins + 1)
    centers = 0.5 * (edges[:-1] + edges[1:])
    for src in sources:
        sample = load_coeff_sample(results_dir, "ML-KEM-768", src)
        if sample.size == 0:
            continue
        counts, _ = np.histogram(sample.reshape(-1), bins=edges)
        freq = counts / counts.sum()
        ax.plot(centers, freq, label=src, color=_color(src), linewidth=1.2, alpha=0.9)
    ax.axhline(1.0 / n_bins, color="#2d3748", linestyle="--", linewidth=0.8, alpha=0.7, label="Uniform[0, q−1]")
    ax.set_xlabel(f"NTT coefficient value (0..{MLKEM768_Q - 1})")
    ax.set_ylabel("Frequency")
    ax.set_title("ML-KEM-768 NTT coefficient distribution by entropy source")
    ax.legend(loc="best", fontsize=8)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def plot_mldsa_histograms(
    results_dir: Path, out_path: Path, sources: Sequence[str]
) -> Path:
    fig, ax = plt.subplots(figsize=(7.0, 4.2))
    support = np.arange(-MLDSA87_ETA, MLDSA87_ETA + 1)
    width = 0.8 / max(1, len(sources))
    for i, src in enumerate(sources):
        sample = load_coeff_sample(results_dir, "ML-DSA-87", src)
        if sample.size == 0:
            continue
        flat = sample.reshape(-1).astype(int)
        counts = np.array([(flat == v).sum() for v in support], dtype=np.float64)
        freq = counts / counts.sum() if counts.sum() > 0 else counts
        xs = support + (i - (len(sources) - 1) / 2) * width
        ax.bar(xs, freq, width=width, label=src, color=_color(src), alpha=0.9)
    ax.axhline(1.0 / support.size, color="#2d3748", linestyle="--", linewidth=0.8, alpha=0.7, label="Uniform{−2..2}")
    ax.set_xticks(support)
    ax.set_xlabel("Coefficient value")
    ax.set_ylabel("Frequency")
    ax.set_title("ML-DSA-87 s1||s2 symbol frequencies by entropy source")
    ax.legend(loc="best", fontsize=8)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


# ---------------------------------------------------------------------------
# Chi² p-values
# ---------------------------------------------------------------------------

def plot_chi2_pvalues(summary: Sequence[dict], out_path: Path) -> Path:
    algos = sorted({row["algorithm"] for row in summary})
    sources = _order_sources({row["source"] for row in summary})

    fig, ax = plt.subplots(figsize=(7.0, 4.2))
    x = np.arange(len(sources))
    width = 0.8 / max(1, len(algos))
    for i, algo in enumerate(algos):
        vals: List[float] = []
        for s in sources:
            m = [r for r in summary if r["algorithm"] == algo and r["source"] == s]
            vals.append(float(m[0]["chi_square_pvalue"]) if m else np.nan)
        xs = x + (i - (len(algos) - 1) / 2) * width
        ax.bar(xs, vals, width=width, label=algo, alpha=0.9)
    ax.axhline(0.05, color="#2d3748", linestyle="--", linewidth=0.8, label="α = 0.05")
    ax.axhline(0.01, color="#4a5568", linestyle=":",  linewidth=0.8, label="α = 0.01")
    ax.set_xticks(x)
    ax.set_xticklabels(sources, rotation=15, ha="right")
    ax.set_ylabel("Chi² p-value (pooled sample)")
    ax.set_ylim(0.0, 1.05)
    ax.set_title("Goodness-of-fit vs expected distribution")
    ax.legend(loc="best", fontsize=8)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


# ---------------------------------------------------------------------------
# Distinguisher: ROC + feature importance
# ---------------------------------------------------------------------------

def plot_roc(
    distinguisher: dict, out_path: Path, title: str = ""
) -> Path:
    fig, ax = plt.subplots(figsize=(5.5, 5.0))
    ax.plot([0, 1], [0, 1], color="#2d3748", linestyle="--", linewidth=0.8, label="Chance")
    for source, curve in distinguisher["roc_curves"].items():
        fpr = np.array(curve["fpr"])
        tpr = np.array(curve["tpr"])
        auc_val = distinguisher["roc_auc_ovr"].get(source, 0.0)
        ax.plot(fpr, tpr, color=_color(source), linewidth=1.3, label=f"{source} (AUC={auc_val:.3f})")
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title(title or f"{distinguisher['algorithm']} distinguisher (one-vs-rest)")
    ax.set_xlim(0, 1); ax.set_ylim(0, 1.02)
    ax.legend(loc="lower right", fontsize=8)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def plot_feature_importance(
    distinguisher: dict, out_path: Path, top_k: int = 15
) -> Path:
    imp = distinguisher.get("feature_importances", {})
    if not imp:
        return out_path
    items = sorted(imp.items(), key=lambda kv: kv[1], reverse=True)[:top_k]
    labels = [k for k, _ in items][::-1]
    values = [v for _, v in items][::-1]

    fig, ax = plt.subplots(figsize=(6.2, 0.3 * len(items) + 1.5))
    ax.barh(labels, values, color="#2b6cb0", alpha=0.85)
    ax.set_xlabel("Feature importance (Gini)")
    ax.set_title(f"{distinguisher['algorithm']} — top {len(items)} RF features")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


# ---------------------------------------------------------------------------
# Confusion matrix
# ---------------------------------------------------------------------------

def plot_confusion_matrix(distinguisher: dict, out_path: Path) -> Path:
    labels = distinguisher["sources"]
    cm = np.array(distinguisher["confusion_matrix"], dtype=np.int64)
    total = cm.sum(axis=1, keepdims=True)
    norm = cm / np.where(total == 0, 1, total)

    fig, ax = plt.subplots(figsize=(5.5, 4.6))
    im = ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(labels)))
    ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=20, ha="right")
    ax.set_yticklabels(labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    ax.set_title(f"{distinguisher['algorithm']} — RF confusion (row-normalized)")
    ax.grid(False)
    for i in range(len(labels)):
        for j in range(len(labels)):
            txt_color = "white" if norm[i, j] > 0.5 else "black"
            ax.text(j, i, f"{norm[i, j]:.2f}", ha="center", va="center", color=txt_color, fontsize=8)
    fig.colorbar(im, ax=ax, shrink=0.85)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def generate_all(results_dir: Path, figures_dir: Path, prefix: str = "exp_b") -> List[Path]:
    use_paper_style()
    results_dir = Path(results_dir)
    figures_dir = Path(figures_dir)
    figures_dir.mkdir(parents=True, exist_ok=True)

    summary = load_summary(results_dir / "summary.json")
    sources = _order_sources({r["source"] for r in summary})
    algos = sorted({r["algorithm"] for r in summary})

    out: List[Path] = []

    if "ML-KEM-768" in algos:
        for ext in (".pdf", ".png"):
            out.append(plot_mlkem_histograms(results_dir, figures_dir / f"{prefix}_mlkem_hist{ext}", sources))
    if "ML-DSA-87" in algos:
        for ext in (".pdf", ".png"):
            out.append(plot_mldsa_histograms(results_dir, figures_dir / f"{prefix}_mldsa_hist{ext}", sources))

    for ext in (".pdf", ".png"):
        out.append(plot_chi2_pvalues(summary, figures_dir / f"{prefix}_chi2_pvalues{ext}"))

    for algo in algos:
        try:
            dist = load_distinguisher(results_dir, algo)
        except FileNotFoundError:
            continue
        algo_slug = algo.replace("-", "").lower()
        for ext in (".pdf", ".png"):
            out.append(plot_roc(dist, figures_dir / f"{prefix}_{algo_slug}_roc{ext}"))
            out.append(plot_confusion_matrix(dist, figures_dir / f"{prefix}_{algo_slug}_confusion{ext}"))
        out.append(plot_feature_importance(dist, figures_dir / f"{prefix}_{algo_slug}_feature_importance.pdf"))
        out.append(plot_feature_importance(dist, figures_dir / f"{prefix}_{algo_slug}_feature_importance.png"))

    return out


def _cli() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Render Experiment B figures")
    parser.add_argument("--results-dir", type=Path, required=True)
    parser.add_argument("--figures-dir", type=Path, required=True)
    parser.add_argument("--prefix", type=str, default="exp_b")
    args = parser.parse_args()
    paths = generate_all(args.results_dir, args.figures_dir, prefix=args.prefix)
    for p in paths:
        print(p)
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(_cli())
