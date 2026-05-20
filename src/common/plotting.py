"""Publication-quality plots for Experiment A results.

All functions accept the list of summary rows produced by
``src.experiment_a.runner.summarize`` (or an equivalent CSV/JSON), and
write a single figure per call. Styling is conservative (matplotlib
defaults with a paper-friendly rcParams override) so figures drop cleanly
into a LaTeX pipeline without interactive backends.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")  # noqa: E402 — non-interactive, required for headless CI / servers

import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402


_PAPER_RC = {
    "font.family": "serif",
    "font.size": 10,
    "axes.labelsize": 11,
    "axes.titlesize": 12,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 9,
    "figure.dpi": 120,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linewidth": 0.5,
}


def use_paper_style() -> None:
    plt.rcParams.update(_PAPER_RC)


@dataclass(frozen=True)
class SummaryRow:
    arm: str
    bias_bits: int
    n_sigs: int
    reps: int
    successes: int
    success_rate: float
    median_time_total_s: Optional[float]
    median_time_success_s: Optional[float]

    @classmethod
    def from_dict(cls, d: dict) -> "SummaryRow":
        def _f(v):
            if v in ("", None):
                return None
            return float(v)

        return cls(
            arm=str(d["arm"]),
            bias_bits=int(d["bias_bits"]),
            n_sigs=int(d["n_sigs"]),
            reps=int(d["reps"]),
            successes=int(d["successes"]),
            success_rate=float(d["success_rate"]),
            median_time_total_s=_f(d.get("median_time_total_s")),
            median_time_success_s=_f(d.get("median_time_success_s")),
        )


def load_summary(path: Path) -> List[SummaryRow]:
    path = Path(path)
    if path.suffix.lower() == ".json":
        with path.open("r") as fh:
            rows = json.load(fh)
    else:
        with path.open("r", newline="") as fh:
            rows = list(csv.DictReader(fh))
    return [SummaryRow.from_dict(r) for r in rows]


def _pivot(
    rows: Sequence[SummaryRow],
    arm: str,
) -> Tuple[List[int], List[int], np.ndarray]:
    """Return (sorted bias levels, sorted n_sigs, matrix[bias × n_sigs])."""
    filtered = [r for r in rows if r.arm == arm]
    if not filtered:
        return [], [], np.zeros((0, 0))
    bias_levels = sorted({r.bias_bits for r in filtered})
    n_sigs_levels = sorted({r.n_sigs for r in filtered})
    mat = np.full((len(bias_levels), len(n_sigs_levels)), np.nan)
    idx_b = {b: i for i, b in enumerate(bias_levels)}
    idx_n = {n: j for j, n in enumerate(n_sigs_levels)}
    for r in filtered:
        mat[idx_b[r.bias_bits], idx_n[r.n_sigs]] = r.success_rate
    return bias_levels, n_sigs_levels, mat


def plot_heatmap(
    rows: Sequence[SummaryRow],
    out_path: Path,
    arm: str = "biased",
    title: Optional[str] = None,
) -> Path:
    """Heatmap: bias_bits × n_sigs → success rate (0..1)."""
    bias_levels, n_sigs_levels, mat = _pivot(rows, arm)
    if mat.size == 0:
        raise ValueError(f"No summary rows for arm='{arm}'")

    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    im = ax.imshow(
        mat,
        aspect="auto",
        origin="lower",
        cmap="RdYlGn_r",
        vmin=0.0,
        vmax=1.0,
    )
    ax.set_xticks(range(len(n_sigs_levels)))
    ax.set_xticklabels(n_sigs_levels)
    ax.set_yticks(range(len(bias_levels)))
    ax.set_yticklabels(bias_levels)
    ax.set_xlabel("Number of signatures")
    ax.set_ylabel("MSB bias (bits known)")
    ax.set_title(title or f"HNP attack success rate ({arm})")
    ax.grid(False)

    for i in range(mat.shape[0]):
        for j in range(mat.shape[1]):
            v = mat[i, j]
            if np.isnan(v):
                continue
            color = "white" if (v < 0.25 or v > 0.75) else "black"
            ax.text(j, i, f"{v:.2f}", ha="center", va="center", color=color, fontsize=8)

    cbar = fig.colorbar(im, ax=ax, shrink=0.9)
    cbar.set_label("Success rate")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def _min_sigs_for_rate(
    rows: Sequence[SummaryRow],
    arm: str,
    threshold: float,
) -> Dict[int, Optional[int]]:
    """For each bias level, smallest n_sigs whose success rate ≥ threshold."""
    per_bias: Dict[int, List[SummaryRow]] = {}
    for r in rows:
        if r.arm != arm:
            continue
        per_bias.setdefault(r.bias_bits, []).append(r)
    out: Dict[int, Optional[int]] = {}
    for bias, runs in per_bias.items():
        runs_sorted = sorted(runs, key=lambda r: r.n_sigs)
        hit = next((r.n_sigs for r in runs_sorted if r.success_rate >= threshold), None)
        out[bias] = hit
    return out


def plot_threshold_curve(
    rows: Sequence[SummaryRow],
    out_path: Path,
    thresholds: Iterable[float] = (0.5, 0.8, 1.0),
    arm: str = "biased",
    title: Optional[str] = None,
) -> Path:
    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    bias_levels = sorted({r.bias_bits for r in rows if r.arm == arm})
    for thr in thresholds:
        mins = _min_sigs_for_rate(rows, arm, thr)
        xs = [b for b in bias_levels if mins.get(b) is not None]
        ys = [mins[b] for b in xs]
        if xs:
            ax.plot(xs, ys, marker="o", label=f"≥{int(thr * 100)}%")
    ax.set_xlabel("MSB bias (bits known)")
    ax.set_ylabel("Minimum signatures for given success rate")
    ax.set_title(title or f"Signatures needed to break ECDSA ({arm})")
    ax.legend()
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def plot_qrng_vs_biased(
    rows: Sequence[SummaryRow],
    out_path: Path,
    title: Optional[str] = None,
) -> Path:
    """Bar chart per bias level + a single QRNG bar (always 0%)."""
    biased = [r for r in rows if r.arm == "biased"]
    qrng = [r for r in rows if r.arm == "qrng"]
    per_bias: Dict[int, List[SummaryRow]] = {}
    for r in biased:
        per_bias.setdefault(r.bias_bits, []).append(r)

    labels: List[str] = []
    values: List[float] = []
    for bias in sorted(per_bias):
        best = max(per_bias[bias], key=lambda r: r.success_rate)
        labels.append(f"bias={bias}b\nN≤{best.n_sigs}")
        values.append(best.success_rate)
    if qrng:
        qrng_best = max(qrng, key=lambda r: r.success_rate)
        labels.append(f"QRNG\nN≤{qrng_best.n_sigs}")
        values.append(qrng_best.success_rate)

    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    colors = ["#c53030"] * (len(values) - (1 if qrng else 0)) + (["#276749"] if qrng else [])
    bars = ax.bar(labels, values, color=colors)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Max success rate observed")
    ax.set_title(title or "QRNG vs biased-nonce ECDSA attack")
    ax.set_axisbelow(True)
    for bar, v in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            v + 0.02,
            f"{v:.0%}",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def plot_paper_hero(
    exp_a_summary_path: Path,
    exp_b_distinguisher_dir: Path,
    out_path: Path,
) -> Path:
    """Side-by-side hero figure contrasting Exp A and Exp B.

    Left panel: ECDSA secp192r1 success rate vs MSB bias at the largest N.
    Right panel: ML-KEM-768 / ML-DSA-87 one-vs-rest AUCs per source (≈ 0.5).
    """
    rows = load_summary(exp_a_summary_path)
    biased = [r for r in rows if r.arm == "biased"]
    qrng = [r for r in rows if r.arm == "qrng"]

    bias_levels = sorted({r.bias_bits for r in biased})
    best_per_bias: Dict[int, float] = {}
    for b in bias_levels:
        best_per_bias[b] = max(r.success_rate for r in biased if r.bias_bits == b)
    qrng_rate = max((r.success_rate for r in qrng), default=0.0)

    algos: List[str] = []
    auc_rows: List[Tuple[str, Dict[str, float]]] = []
    for json_path in sorted(Path(exp_b_distinguisher_dir).glob("*.json")):
        with json_path.open("r") as fh:
            dist = json.load(fh)
        algos.append(dist["algorithm"])
        auc_rows.append((dist["algorithm"], dist["roc_auc_ovr"]))

    fig, (ax_a, ax_b) = plt.subplots(1, 2, figsize=(11.0, 4.2))

    labels_a = [f"bias={b}b" for b in bias_levels] + ["QRNG"]
    vals_a = [best_per_bias[b] for b in bias_levels] + [qrng_rate]
    colors_a = ["#c53030"] * len(bias_levels) + ["#276749"]
    bars = ax_a.bar(labels_a, vals_a, color=colors_a)
    ax_a.set_ylim(0, 1.05)
    ax_a.set_ylabel("Max key-recovery rate observed")
    ax_a.set_title("(a) Exp A — ECDSA secp192r1 HNP attack")
    for bar, v in zip(bars, vals_a):
        ax_a.text(
            bar.get_x() + bar.get_width() / 2,
            v + 0.02,
            f"{v:.0%}",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    ax_a.set_axisbelow(True)

    sources_b = sorted({s for _, auc in auc_rows for s in auc})
    x = np.arange(len(sources_b))
    width = 0.8 / max(1, len(auc_rows))
    for i, (algo, auc) in enumerate(auc_rows):
        vals = [auc.get(s, 0.5) for s in sources_b]
        xs = x + (i - (len(auc_rows) - 1) / 2) * width
        ax_b.bar(xs, vals, width=width, label=algo, alpha=0.9)
    ax_b.axhline(0.5, color="#2d3748", linestyle="--", linewidth=0.8, label="Chance (0.5)")
    ax_b.axhline(0.8, color="#c53030", linestyle=":", linewidth=0.8, label="Publishable threshold (0.8)")
    ax_b.set_xticks(x)
    ax_b.set_xticklabels(sources_b, rotation=15, ha="right")
    ax_b.set_ylim(0.40, 1.02)
    ax_b.set_ylabel("One-vs-rest AUC")
    ax_b.set_title("(b) Exp B — PQC coefficient-space distinguisher")
    ax_b.legend(loc="upper right", fontsize=8)
    ax_b.set_axisbelow(True)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    plt.close(fig)
    return out_path


def generate_all(
    summary_path: Path,
    figures_dir: Path,
    prefix: str = "exp_a",
) -> List[Path]:
    use_paper_style()
    rows = load_summary(summary_path)
    figures_dir.mkdir(parents=True, exist_ok=True)
    out: List[Path] = []
    out.append(plot_heatmap(rows, figures_dir / f"{prefix}_heatmap.pdf"))
    out.append(plot_heatmap(rows, figures_dir / f"{prefix}_heatmap.png"))
    out.append(plot_threshold_curve(rows, figures_dir / f"{prefix}_threshold.pdf"))
    out.append(plot_threshold_curve(rows, figures_dir / f"{prefix}_threshold.png"))
    out.append(plot_qrng_vs_biased(rows, figures_dir / f"{prefix}_qrng_vs_biased.pdf"))
    out.append(plot_qrng_vs_biased(rows, figures_dir / f"{prefix}_qrng_vs_biased.png"))
    return out


def _cli() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Render Experiment A figures")
    parser.add_argument(
        "--summary",
        type=Path,
        required=True,
        help="Path to summary.csv or summary.json produced by the runner",
    )
    parser.add_argument(
        "--figures-dir",
        type=Path,
        required=True,
        help="Output directory for figures",
    )
    parser.add_argument("--prefix", type=str, default="exp_a")
    args = parser.parse_args()
    paths = generate_all(args.summary, args.figures_dir, prefix=args.prefix)
    for p in paths:
        print(p)
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(_cli())
