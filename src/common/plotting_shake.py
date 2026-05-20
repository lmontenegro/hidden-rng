"""Figures for the SHAKE-layer distance sub-campaign.

Consumes the outputs of ``src.experiment_b.shake_distance``:
* ``results/experiment_b_shake/raw_seeds/{algo}__{source}.npz``
* ``results/experiment_b_shake/shake_outputs/{algo}__{source}.npz``
* ``results/experiment_b_shake/summary.json``

Produces one overlay figure per algorithm showing the pairwise Hamming-
distance distribution for each entropy source, with a vertical line at the
0.5 random-baseline and ``prng_stuck`` as a collapsed spike at 0.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")  # noqa: E402

import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from src.common.plotting import use_paper_style
from src.common.plotting_b import _SOURCE_COLORS, _SOURCE_ORDER, _color

_PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Extend the palette with the new limit-case source.
_SHAKE_SOURCE_COLORS: Dict[str, str] = dict(_SOURCE_COLORS)
_SHAKE_SOURCE_COLORS.setdefault("prng_stuck", "#1a202c")  # near-black, visually distinct
_SHAKE_SOURCE_ORDER: List[str] = list(_SOURCE_ORDER) + ["prng_stuck"]


def _shake_color(source: str) -> str:
    return _SHAKE_SOURCE_COLORS.get(source, _color(source))


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def _load_dists(results_dir: Path, algo: str, source: str, which: str) -> np.ndarray:
    sub = "raw_seeds" if which == "seed" else "shake_outputs"
    path = Path(results_dir) / sub / f"{algo}__{source}.npz"
    with np.load(path) as npz:
        return npz["dists"]


def _sources_in_summary(summary: dict) -> List[str]:
    present = set(summary["sources"])
    ordered = [s for s in _SHAKE_SOURCE_ORDER if s in present]
    extras = sorted(present - set(ordered))
    return ordered + extras


# ---------------------------------------------------------------------------
# Plots
# ---------------------------------------------------------------------------

def plot_distance_overlay(
    results_dir: Path,
    algorithm: str,
    which: str,  # "seed" or "shake"
    out_path: Path,
    sources: Sequence[str],
    n_bins: int = 80,
    xlim: Tuple[float, float] = (0.35, 0.65),
) -> Path:
    """Overlay histograms of pairwise Hamming distance per source.

    ``prng_stuck`` is drawn as a spike at x=0 (outside the main xlim) with an
    in-axes annotation, so the legend still lists it.
    """
    fig, ax = plt.subplots(figsize=(7.0, 4.2))
    edges = np.linspace(xlim[0], xlim[1], n_bins + 1)

    stuck_fraction = 0.0
    for src in sources:
        dists = _load_dists(results_dir, algorithm, src, which)
        if dists.size == 0:
            continue
        if src == "prng_stuck":
            # Pairwise distances are all 0 — show as a spike in a side-axis note.
            stuck_fraction = float((dists == 0.0).mean())
            continue
        counts, _ = np.histogram(dists, bins=edges)
        freq = counts / max(1, counts.sum())
        # Use step for clarity when many sources overlap.
        ax.step(
            0.5 * (edges[:-1] + edges[1:]),
            freq,
            where="mid",
            color=_shake_color(src),
            linewidth=1.3,
            alpha=0.9,
            label=src,
        )

    ax.axvline(0.5, color="#2d3748", linestyle="--", linewidth=0.8, label="random baseline (0.5)")
    if stuck_fraction > 0:
        # A small inset note pointing to the 0-distance spike.
        ax.annotate(
            f"prng_stuck: 100% of pairs at distance 0\n(not shown; off-axis left)",
            xy=(xlim[0], ax.get_ylim()[1] * 0.95),
            xytext=(xlim[0] + 0.005, ax.get_ylim()[1] * 0.80),
            fontsize=8,
            color=_shake_color("prng_stuck"),
            arrowprops=dict(arrowstyle="->", color=_shake_color("prng_stuck"), lw=0.6),
        )

    xlabel = "Pairwise Hamming distance (fraction of bits)"
    title_which = "raw seed" if which == "seed" else "SHAKE output"
    ax.set_xlabel(xlabel)
    ax.set_ylabel("Frequency")
    ax.set_title(f"{algorithm}: pairwise distance on {title_which} bytes")
    ax.set_xlim(*xlim)
    ax.legend(loc="upper right", fontsize=8)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def plot_distance_combined(
    results_dir: Path,
    algorithm: str,
    out_path: Path,
    sources: Sequence[str],
    n_bins: int = 80,
    xlim: Tuple[float, float] = (0.35, 0.65),
) -> Path:
    """Two-panel figure: seed distances (left) and SHAKE-output distances (right)."""
    fig, (ax_s, ax_h) = plt.subplots(1, 2, figsize=(12.0, 4.2), sharey=True)
    edges = np.linspace(xlim[0], xlim[1], n_bins + 1)

    for ax, which, title_which in ((ax_s, "seed", "raw seed bytes"),
                                   (ax_h, "shake", "SHAKE-expanded output")):
        for src in sources:
            dists = _load_dists(results_dir, algorithm, src, which)
            if dists.size == 0 or src == "prng_stuck":
                continue
            counts, _ = np.histogram(dists, bins=edges)
            freq = counts / max(1, counts.sum())
            ax.step(
                0.5 * (edges[:-1] + edges[1:]),
                freq,
                where="mid",
                color=_shake_color(src),
                linewidth=1.3,
                alpha=0.9,
                label=src,
            )
        ax.axvline(0.5, color="#2d3748", linestyle="--", linewidth=0.8, label="0.5")
        ax.set_xlabel("Pairwise Hamming distance (fraction of bits)")
        ax.set_title(title_which)
        ax.set_xlim(*xlim)

    ax_s.set_ylabel("Frequency")
    ax_s.legend(loc="upper right", fontsize=8)
    fig.suptitle(f"{algorithm} --- pairwise-distance distributions across entropy sources", fontsize=11)
    fig.tight_layout(rect=(0, 0, 1, 0.96))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def plot_unique_seeds_bar(
    summary: dict,
    out_path: Path,
) -> Path:
    """Bar chart of unique-seed counts per (algo, source).

    Only ``prng_stuck`` collapses; everything else sits at 100%. This panel
    exists to make that collapse unmissable.
    """
    algos = summary["algorithms"]
    sources = summary["sources"]
    n_per_cell = summary["n_keypairs_per_cell"]
    cells = summary["cells"]

    fig, ax = plt.subplots(figsize=(7.0, 4.0))
    x = np.arange(len(sources))
    width = 0.8 / max(1, len(algos))

    for i, algo in enumerate(algos):
        vals = []
        for s in sources:
            matches = [c for c in cells if c["algorithm"] == algo and c["source"] == s]
            vals.append(matches[0]["unique_seeds"] if matches else 0)
        xs = x + (i - (len(algos) - 1) / 2) * width
        ax.bar(xs, vals, width=width, label=algo, alpha=0.9)

    ax.axhline(n_per_cell, color="#2d3748", linestyle="--", linewidth=0.8,
               label=f"n_keypairs = {n_per_cell}")
    ax.set_xticks(x)
    ax.set_xticklabels(sources, rotation=15, ha="right")
    ax.set_ylabel("Unique seeds observed (out of N)")
    ax.set_title("Seed-space collapse by source")
    ax.legend(loc="best", fontsize=8)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def generate_all(
    results_dir: Path,
    figures_dir: Path,
    prefix: str = "exp_b_shake",
) -> List[Path]:
    use_paper_style()
    results_dir = Path(results_dir)
    figures_dir = Path(figures_dir)
    figures_dir.mkdir(parents=True, exist_ok=True)

    summary = json.loads((results_dir / "summary.json").read_text())
    sources = _sources_in_summary(summary)
    out: List[Path] = []

    for algo in summary["algorithms"]:
        slug = algo.replace("-", "").lower()
        for ext in (".pdf", ".png"):
            out.append(plot_distance_combined(
                results_dir, algo, figures_dir / f"{prefix}_{slug}_combined{ext}", sources,
            ))
            out.append(plot_distance_overlay(
                results_dir, algo, "seed",
                figures_dir / f"{prefix}_{slug}_seed{ext}", sources,
            ))
            out.append(plot_distance_overlay(
                results_dir, algo, "shake",
                figures_dir / f"{prefix}_{slug}_shake{ext}", sources,
            ))

    for ext in (".pdf", ".png"):
        out.append(plot_unique_seeds_bar(summary, figures_dir / f"{prefix}_unique_seeds{ext}"))

    return out


def _cli() -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Render SHAKE-layer figures")
    parser.add_argument("--results-dir", type=Path,
                        default=_PROJECT_ROOT / "results" / "experiment_b_shake")
    parser.add_argument("--figures-dir", type=Path,
                        default=_PROJECT_ROOT / "paper" / "figures")
    parser.add_argument("--prefix", type=str, default="exp_b_shake")
    args = parser.parse_args()
    paths = generate_all(args.results_dir, args.figures_dir, prefix=args.prefix)
    for p in paths:
        print(p)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(_cli())
