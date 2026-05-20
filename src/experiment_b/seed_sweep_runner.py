"""Phase 6.2 — distinguisher sweep across ``seed_bits``.

For each ``seed_bits ∈ {16, 32, 48, 64, 80, 96, 128}`` (default), generate N
keypairs using a single ``ShortSeedAESCTR`` keystream and compare against a
``URandom`` baseline with a binary RandomForest distinguisher. Reports AUC
per ``(seed_bits, algorithm)``. Expected result: AUC ≈ 0.5 throughout —
reinforcing Phase 4's null in coefficient space and showing the invisibility
is **not** rescued by reducing seed entropy further.

Usage:
    .venv/bin/python -m src.experiment_b.seed_sweep_runner

Matches the Phase 4 per-cell convention (one seeded keystream × N keygens)
so the comparison stays apples-to-apples with the published null result.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence

import numpy as np
import yaml

from src.entropy.biased_rng import ShortSeedAESCTR, URandomSource
from src.experiment_b.coeff_analyzer import (
    MLDSA87_ETA,
    MLKEM768_Q,
    mldsa87_s1s2_coeffs,
    mlkem768_ntt_coeffs,
    uniform_chi2_binned,
    uniform_chi2_discrete,
)
from src.experiment_b.distinguisher import (
    extract_features_mldsa,
    extract_features_mlkem,
    train_distinguisher,
)
from src.experiment_b.pqc_keygen import kem_keypair, sig_keypair, use_entropy

log = logging.getLogger("seed_sweep_runner")

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CONFIG = _PROJECT_ROOT / "config" / "experiments.yaml"
_DEFAULT_OUT_DIR = _PROJECT_ROOT / "results" / "experiment_b" / "seed_sweep"
_ALGO_KEM = "ML-KEM-768"
_ALGO_SIG = "ML-DSA-87"


@dataclass
class SweepReport:
    algorithm: str
    seed_bits: int
    n_keypairs: int
    train_size: int
    test_size: int
    auc_ovr_short_seed: float
    auc_ovr_urandom: float
    overall_accuracy: float
    # Pooled statistical tests on the short-seed source coefficients ---
    # the same battery Steve asked to see across seed_bits, directly
    # comparable to the Phase 4 summary.csv.
    chi2_pooled_stat: float
    chi2_pooled_pvalue: float
    chi2_pooled_dof: int
    autocorr_lag1: float
    autocorr_lag10: float
    pooled_mean: float
    pooled_variance: float


def _extract_batch(
    source,
    n: int,
    algorithm: str,
):
    """Generate ``n`` keypairs under ``source`` and return (features, pooled_coeffs).

    - ``features``: ``(n, n_features)`` per-keypair feature matrix for the RF
      distinguisher.
    - ``pooled_coeffs``: ``(n * coeffs_per_key,)`` flat int array of all raw
      coefficients, used downstream for pooled chi² and autocorrelation —
      the exact statistics the Phase 4 campaign reports on its sources.
    """
    if algorithm == _ALGO_KEM:
        feats = np.empty((n, 4 + 16 + 6), dtype=np.float64)
        pooled = np.empty(n * 768, dtype=np.int16)
        with use_entropy(source):
            for i in range(n):
                _, sk = kem_keypair(_ALGO_KEM)
                coeffs = mlkem768_ntt_coeffs(sk)
                feats[i] = extract_features_mlkem(coeffs)
                pooled[i * 768:(i + 1) * 768] = coeffs.astype(np.int16)
    elif algorithm == _ALGO_SIG:
        feats = np.empty((n, 4 + 5 + 6), dtype=np.float64)
        pooled = np.empty(n * 3840, dtype=np.int8)
        with use_entropy(source):
            for i in range(n):
                _, sk = sig_keypair(_ALGO_SIG)
                coeffs = mldsa87_s1s2_coeffs(sk)
                feats[i] = extract_features_mldsa(coeffs)
                pooled[i * 3840:(i + 1) * 3840] = coeffs.astype(np.int8)
    else:
        raise ValueError(f"unsupported algorithm {algorithm}")
    return feats, pooled


def _autocorr_pooled(coeffs: np.ndarray, lag: int) -> float:
    c = coeffs.astype(np.float64)
    c = c - c.mean()
    denom = float((c * c).sum())
    if denom <= 0 or lag >= c.size:
        return 0.0
    return float((c[:-lag] * c[lag:]).sum() / denom)


def _pooled_tests(pooled: np.ndarray, algorithm: str):
    """Return (chi2_stat, chi2_pvalue, dof, mean, variance) for one cell."""
    if algorithm == _ALGO_KEM:
        rep = uniform_chi2_binned(
            pooled.astype(np.int64), low=0, high=MLKEM768_Q - 1, n_bins=16,
        )
    else:
        support = list(range(-MLDSA87_ETA, MLDSA87_ETA + 1))
        rep = uniform_chi2_discrete(pooled.astype(np.int64), support=support)
    return (
        float(rep.chi_square_stat),
        float(rep.chi_square_pvalue),
        int(rep.chi_square_dof),
        float(rep.mean),
        float(rep.variance),
    )


def run_sweep(
    seed_bits_list: Sequence[int],
    algorithms: Sequence[str],
    n_keypairs: int,
    out_dir: Path,
    random_state: int = 0,
) -> List[SweepReport]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "runs.jsonl"
    csv_path = out_dir / "summary.csv"
    jsonl_path.unlink(missing_ok=True)

    reports: List[SweepReport] = []
    t_total = time.perf_counter()

    # URandom baseline cached per algorithm: we need both the feature matrix
    # (for the RF distinguisher) and the pooled coefficients (to report the
    # baseline chi² / autocorrelation numbers that anchor the short-seed
    # cells below).
    urandom_feats: Dict[str, np.ndarray] = {}
    urandom_baseline: Dict[str, Dict[str, float]] = {}
    for algorithm in algorithms:
        log.info("[baseline] generating %d %s urandom keypairs", n_keypairs, algorithm)
        t0 = time.perf_counter()
        u_feats, u_pooled = _extract_batch(URandomSource(), n_keypairs, algorithm)
        urandom_feats[algorithm] = u_feats
        chi2_stat, chi2_p, chi2_dof, u_mean, u_var = _pooled_tests(u_pooled, algorithm)
        urandom_baseline[algorithm] = {
            "n_keypairs": n_keypairs,
            "chi2_pooled_stat": chi2_stat,
            "chi2_pooled_pvalue": chi2_p,
            "chi2_pooled_dof": chi2_dof,
            "autocorr_lag1": _autocorr_pooled(u_pooled, 1),
            "autocorr_lag10": _autocorr_pooled(u_pooled, 10),
            "pooled_mean": u_mean,
            "pooled_variance": u_var,
        }
        log.info(
            "  %s urandom baseline: chi2_p=%.4f  ac1=%+.4f  ac10=%+.4f  "
            "(gen %.1fs)",
            algorithm, chi2_p,
            urandom_baseline[algorithm]["autocorr_lag1"],
            urandom_baseline[algorithm]["autocorr_lag10"],
            time.perf_counter() - t0,
        )

    # Persist baseline separately so the per-cell CSV stays focused on the
    # short-seed arm (which is the axis that varies); the baseline is a
    # constant-per-algorithm reference.
    (out_dir / "urandom_baseline.json").write_text(
        json.dumps(urandom_baseline, indent=2, sort_keys=True)
    )

    with jsonl_path.open("w") as jsonl_fh:
        for algorithm in algorithms:
            for seed_bits in seed_bits_list:
                src_name = f"prng_short_seed_{seed_bits}b"
                log.info(
                    "[sweep] %s seed_bits=%d N=%d",
                    algorithm, seed_bits, n_keypairs,
                )
                t0 = time.perf_counter()
                short_feats, short_pooled = _extract_batch(
                    ShortSeedAESCTR(seed_bits=seed_bits), n_keypairs, algorithm,
                )
                gen_s = time.perf_counter() - t0

                feats_by_source = {
                    "urandom": urandom_feats[algorithm],
                    src_name: short_feats,
                }
                rep = train_distinguisher(
                    feats_by_source,
                    algorithm=algorithm,
                    cv_folds=0,  # binary null; 5-fold CV adds cost, not signal
                    random_state=random_state,
                )
                chi2_stat, chi2_p, chi2_dof, p_mean, p_var = _pooled_tests(
                    short_pooled, algorithm,
                )
                ac1 = _autocorr_pooled(short_pooled, 1)
                ac10 = _autocorr_pooled(short_pooled, 10)

                cell = SweepReport(
                    algorithm=algorithm,
                    seed_bits=seed_bits,
                    n_keypairs=n_keypairs,
                    train_size=rep.train_size,
                    test_size=rep.test_size,
                    auc_ovr_short_seed=rep.roc_auc_ovr.get(src_name, float("nan")),
                    auc_ovr_urandom=rep.roc_auc_ovr.get("urandom", float("nan")),
                    overall_accuracy=rep.overall_accuracy,
                    chi2_pooled_stat=chi2_stat,
                    chi2_pooled_pvalue=chi2_p,
                    chi2_pooled_dof=chi2_dof,
                    autocorr_lag1=ac1,
                    autocorr_lag10=ac10,
                    pooled_mean=p_mean,
                    pooled_variance=p_var,
                )
                reports.append(cell)
                jsonl_fh.write(json.dumps(asdict(cell)) + "\n")
                jsonl_fh.flush()
                log.info(
                    "  %s seed_bits=%d  AUC(short)=%.3f  acc=%.3f  "
                    "chi2_p=%.4f  ac1=%+.4f  ac10=%+.4f  (gen %.1fs)",
                    algorithm, seed_bits, cell.auc_ovr_short_seed,
                    cell.overall_accuracy, cell.chi2_pooled_pvalue,
                    cell.autocorr_lag1, cell.autocorr_lag10, gen_s,
                )

    _write_csv(csv_path, reports)
    log.info("sweep done in %.1fs (%d cells)", time.perf_counter() - t_total, len(reports))
    return reports


def _write_csv(path: Path, rows: Sequence[SweepReport]) -> None:
    if not rows:
        path.write_text("")
        return
    fields = list(asdict(rows[0]).keys())
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            writer.writerow(asdict(r))


def plot_sweep(reports: Sequence[SweepReport], fig_basepath: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from src.common.plotting import use_paper_style

    use_paper_style()
    fig, ax = plt.subplots(figsize=(7.0, 4.2))

    by_algo: Dict[str, List[SweepReport]] = {}
    for r in reports:
        by_algo.setdefault(r.algorithm, []).append(r)

    colors = {"ML-KEM-768": "#1f77b4", "ML-DSA-87": "#2ca02c"}
    markers = {"ML-KEM-768": "o", "ML-DSA-87": "s"}
    for algo, rows in by_algo.items():
        rows = sorted(rows, key=lambda r: r.seed_bits)
        xs = [r.seed_bits for r in rows]
        ys = [r.auc_ovr_short_seed for r in rows]
        ax.plot(xs, ys, marker=markers.get(algo, "o"),
                color=colors.get(algo, "#555"), lw=1.6, ms=7,
                label=algo)

    ax.axhline(0.5, color="#888", lw=0.9, ls="--",
               label="Chance (AUC=0.5)")
    ax.set_xlabel("seed_bits  (effective entropy of ShortSeedAESCTR)")
    ax.set_ylabel("AUC: short-seed vs URandom  (one-vs-rest)")
    ax.set_title("Coefficient-space distinguisher across seed sizes")
    ax.set_ylim(0.40, 0.65)
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper right", framealpha=0.95)

    fig_basepath.parent.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        out = fig_basepath.with_suffix(f".{ext}")
        fig.savefig(out, dpi=300, bbox_inches="tight")
    plt.close(fig)


def load_config(path: Path) -> dict:
    with path.open() as fh:
        raw = yaml.safe_load(fh)
    return raw["experiment_b"].get("seed_bits_sweep", {})


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Distinguisher seed-bits sweep (Phase 6.2)")
    parser.add_argument("--config", type=Path, default=_DEFAULT_CONFIG)
    parser.add_argument("--out-dir", type=Path, default=_DEFAULT_OUT_DIR)
    parser.add_argument("--seed-bits", type=int, nargs="+", default=None)
    parser.add_argument("--n-keypairs", type=int, default=None)
    parser.add_argument("--algorithms", nargs="+",
                        default=[_ALGO_KEM, _ALGO_SIG])
    args = parser.parse_args(argv)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(args.out_dir / "seed_sweep.log", mode="w"),
        ],
    )

    cfg = load_config(args.config)
    seed_bits_list = args.seed_bits or cfg.get("seed_bits", [16, 32, 48, 64, 80, 96, 128])
    n_keypairs = args.n_keypairs or cfg.get("n_keypairs", 2000)

    reports = run_sweep(
        seed_bits_list=seed_bits_list,
        algorithms=args.algorithms,
        n_keypairs=n_keypairs,
        out_dir=args.out_dir,
    )
    fig_out = _PROJECT_ROOT / "paper" / "figures" / "exp_b_seed_sweep_auc"
    plot_sweep(reports, fig_out)
    log.info("wrote figure → %s.{pdf,png}", fig_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
