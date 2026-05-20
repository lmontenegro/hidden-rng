"""Experiment B campaign runner.

Sweeps ``entropy_source × algorithm × keypair_index`` and records, per
(source, algorithm) cell:

* pooled coefficient statistics (chi² vs. expected distribution, KS where
  applicable, autocorrelation at lags 1..10)
* per-keypair feature matrix used to train the Phase 4 distinguisher
* byte budget consumed from the entropy source (useful for diagnosing the
  QRNG cache capacity)

The five entropy sources come from ``config/experiments.yaml``. QRNG reads
from the prefetched cache (``CachedQRNGSource``) — each algorithm run gets
its own fresh source so the cache head starts from byte 0. The biased /
short-seed / fixed-seed PRNGs use one *stateful* instance per (source,
algorithm) cell so the 10 000 keypairs form one continuous keystream; this
is faithful to the "no-reseeding" scenario in the PRD.

Output layout (under ``results/experiment_b/``):

* ``runs.jsonl``                        — one line per (source, algo)
* ``summary.json`` / ``summary.csv``    — flat per-cell rollup for plotting
* ``features/{algo}__{source}.npz``     — per-keypair feature matrix
* ``coeff_samples/{algo}__{source}.npz``— pooled coefficient sample (for plots)
* ``distinguisher/{algo}.json``         — RF distinguisher report
* ``config.json``                       — exact parameters used
* ``campaign.log``                      — human-readable log
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
import yaml

from src.entropy.base import EntropySource
from src.entropy.biased_rng import build_source
from src.entropy.seqrng_client import open_qrng_source
from src.experiment_b.coeff_analyzer import (
    MLDSA87_ETA,
    MLKEM768_Q,
    mldsa87_s1s2_coeffs,
    mlkem768_ntt_coeffs,
    uniform_chi2_binned,
    uniform_chi2_discrete,
)
from src.experiment_b.distinguisher import (
    DistinguisherReport,
    extract_features_mldsa,
    extract_features_mlkem,
    train_distinguisher,
)
from src.experiment_b.pqc_keygen import kem_keypair, sig_keypair, use_entropy

log = logging.getLogger("experiment_b.runner")

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CONFIG = _PROJECT_ROOT / "config" / "experiments.yaml"
_DEFAULT_RESULTS_DIR = _PROJECT_ROOT / "results" / "experiment_b"

# How many per-keypair coefficient vectors to keep for plotting / debug.
_COEFF_SAMPLE_CAP = 200


def _relpath(path: Path) -> str:
    """Return ``path`` relative to the project root when possible, else absolute."""
    path = Path(path).resolve()
    try:
        return str(path.relative_to(_PROJECT_ROOT))
    except ValueError:
        return str(path)


ALGO_MLKEM = "ML-KEM-768"
ALGO_MLDSA = "ML-DSA-87"


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

@dataclass
class SourceSpec:
    name: str
    kind: str                  # "qrng" | "urandom" | "prng_biased" | "prng_short_seed" | "prng_fixed"
    params: Dict = field(default_factory=dict)

    def build(self) -> EntropySource:
        if self.kind == "qrng":
            return open_qrng_source()
        spec = {"name": self.kind, **self.params}
        return build_source(spec)


@dataclass
class CampaignConfig:
    algorithms: List[str]
    sources: List[SourceSpec]
    n_keypairs: int
    train_split: float
    n_estimators: int
    cv_folds: int
    random_state: int
    chi2_alpha: float

    def to_dict(self) -> dict:
        return {
            "algorithms": self.algorithms,
            "sources": [{"name": s.name, "kind": s.kind, "params": s.params} for s in self.sources],
            "n_keypairs": self.n_keypairs,
            "train_split": self.train_split,
            "n_estimators": self.n_estimators,
            "cv_folds": self.cv_folds,
            "random_state": self.random_state,
            "chi2_alpha": self.chi2_alpha,
        }

    @classmethod
    def from_yaml(cls, path: Path, overrides: Optional[dict] = None) -> "CampaignConfig":
        with path.open("r") as fh:
            raw = yaml.safe_load(fh)
        exp = raw["experiment_b"]
        algos = [a["name"] for a in exp["algorithms"]]
        sources: List[SourceSpec] = []
        for s in exp["entropy_sources"]:
            name = s["name"]
            kind = "qrng" if name == "qrng" else name
            params = {k: v for k, v in s.items() if k not in ("name", "description")}
            sources.append(SourceSpec(name=name, kind=kind, params=params))
        cfg = cls(
            algorithms=algos,
            sources=sources,
            n_keypairs=int(exp["keypairs_per_source"]),
            train_split=float(exp["distinguisher"]["train_split"]),
            n_estimators=int(exp["distinguisher"]["n_estimators"]),
            cv_folds=int(exp["distinguisher"]["cv_folds"]),
            random_state=0,
            chi2_alpha=float(exp["statistical_tests"]["chi_squared_alpha"]),
        )
        if overrides:
            for k, v in overrides.items():
                if hasattr(cfg, k) and v is not None:
                    setattr(cfg, k, v)
        return cfg


# ---------------------------------------------------------------------------
# Per-cell execution
# ---------------------------------------------------------------------------

@dataclass
class CellResult:
    algorithm: str
    source: str
    n_keypairs: int
    n_features: int
    bytes_consumed: int
    wall_time_s: float
    # Pooled stats
    chi_square_stat: float
    chi_square_pvalue: float
    chi_square_dof: int
    mean: float
    variance: float
    autocorr_lag1: float
    autocorr_lag10: float
    # Where to find the full data
    features_path: str
    coeff_sample_path: str

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


def _autocorr_pooled(coeffs: np.ndarray, lag: int) -> float:
    c = coeffs - coeffs.mean()
    denom = float((c * c).sum())
    if denom <= 0 or lag >= c.size:
        return 0.0
    return float((c[:-lag] * c[lag:]).sum() / denom)


def _run_cell_mlkem(
    source: EntropySource,
    n: int,
) -> Tuple[np.ndarray, np.ndarray, int]:
    """Generate n ML-KEM-768 keypairs via ``source``.

    Returns (features [n, n_features], coeff_sample [cap, 768], bytes_consumed).
    Discards secret keys after coefficient extraction to keep RSS bounded.
    """
    n_feat_probe = 4 + 16 + 6  # moments + hist + autocorr
    features = np.empty((n, n_feat_probe), dtype=np.float64)
    sample_idx = np.linspace(0, n - 1, min(_COEFF_SAMPLE_CAP, n)).astype(int)
    sample_set = set(int(i) for i in sample_idx)
    samples: List[np.ndarray] = []
    bytes_consumed = 0
    with use_entropy(source) as ctx:
        for i in range(n):
            _, sk = kem_keypair(ALGO_MLKEM)
            coeffs = mlkem768_ntt_coeffs(sk)
            features[i] = extract_features_mlkem(coeffs)
            if i in sample_set:
                samples.append(coeffs.astype(np.int16))
        bytes_consumed = ctx.bytes_consumed
    return features, np.stack(samples) if samples else np.zeros((0, 768), dtype=np.int16), bytes_consumed


def _run_cell_mldsa(
    source: EntropySource,
    n: int,
) -> Tuple[np.ndarray, np.ndarray, int]:
    n_feat_probe = 4 + 5 + 6
    features = np.empty((n, n_feat_probe), dtype=np.float64)
    sample_idx = np.linspace(0, n - 1, min(_COEFF_SAMPLE_CAP, n)).astype(int)
    sample_set = set(int(i) for i in sample_idx)
    samples: List[np.ndarray] = []
    bytes_consumed = 0
    with use_entropy(source) as ctx:
        for i in range(n):
            _, sk = sig_keypair(ALGO_MLDSA)
            coeffs = mldsa87_s1s2_coeffs(sk)
            features[i] = extract_features_mldsa(coeffs)
            if i in sample_set:
                samples.append(coeffs.astype(np.int8))
        bytes_consumed = ctx.bytes_consumed
    return features, np.stack(samples) if samples else np.zeros((0, 3840), dtype=np.int8), bytes_consumed


def _pooled_coeffs_from_sample(sample: np.ndarray) -> np.ndarray:
    """Flatten the stored sample (small matrix) into a 1-D pooled vector."""
    if sample.size == 0:
        return np.zeros(0, dtype=np.int64)
    return sample.astype(np.int64).reshape(-1)


def _run_cell(
    spec: SourceSpec,
    algorithm: str,
    n: int,
    out_dir: Path,
) -> CellResult:
    t0 = time.perf_counter()
    source = spec.build()
    try:
        if algorithm == ALGO_MLKEM:
            feats, sample, nbytes = _run_cell_mlkem(source, n)
        elif algorithm == ALGO_MLDSA:
            feats, sample, nbytes = _run_cell_mldsa(source, n)
        else:
            raise ValueError(f"unknown algorithm {algorithm}")
    finally:
        close = getattr(source, "close", None)
        if callable(close):
            close()
    wall = time.perf_counter() - t0

    # Pooled statistics are computed over the *plotting sample*, not the full
    # 10 000-keypair coefficient cloud, to keep RSS bounded while still
    # exercising enough samples (e.g. 200 keys × 768 coeffs = 153 600) for a
    # powerful chi² test.
    pooled = _pooled_coeffs_from_sample(sample)
    if algorithm == ALGO_MLKEM:
        rep = uniform_chi2_binned(pooled, low=0, high=MLKEM768_Q - 1, n_bins=16)
    else:
        support = list(range(-MLDSA87_ETA, MLDSA87_ETA + 1))
        rep = uniform_chi2_discrete(pooled, support=support)

    ac1 = _autocorr_pooled(pooled.astype(np.float64), 1) if pooled.size else 0.0
    ac10 = _autocorr_pooled(pooled.astype(np.float64), 10) if pooled.size else 0.0

    (out_dir / "features").mkdir(parents=True, exist_ok=True)
    (out_dir / "coeff_samples").mkdir(parents=True, exist_ok=True)
    feat_path = out_dir / "features" / f"{algorithm}__{spec.name}.npz"
    sample_path = out_dir / "coeff_samples" / f"{algorithm}__{spec.name}.npz"
    np.savez_compressed(feat_path, features=feats)
    np.savez_compressed(sample_path, sample=sample)

    return CellResult(
        algorithm=algorithm,
        source=spec.name,
        n_keypairs=n,
        n_features=int(feats.shape[1]),
        bytes_consumed=int(nbytes),
        wall_time_s=float(wall),
        chi_square_stat=float(rep.chi_square_stat),
        chi_square_pvalue=float(rep.chi_square_pvalue),
        chi_square_dof=int(rep.chi_square_dof),
        mean=float(rep.mean),
        variance=float(rep.variance),
        autocorr_lag1=float(ac1),
        autocorr_lag10=float(ac10),
        features_path=_relpath(feat_path),
        coeff_sample_path=_relpath(sample_path),
    )


# ---------------------------------------------------------------------------
# Campaign loop
# ---------------------------------------------------------------------------

def run_campaign(cfg: CampaignConfig, out_dir: Path) -> Tuple[List[CellResult], Dict[str, DistinguisherReport]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "config.json").open("w") as fh:
        json.dump(cfg.to_dict(), fh, indent=2, sort_keys=True)

    runs_path = out_dir / "runs.jsonl"
    runs_path.unlink(missing_ok=True)
    runs_fh = runs_path.open("w")

    results: List[CellResult] = []
    features_by_algo: Dict[str, Dict[str, np.ndarray]] = {a: {} for a in cfg.algorithms}
    t_total = time.perf_counter()
    try:
        total = len(cfg.algorithms) * len(cfg.sources)
        idx = 0
        for algorithm in cfg.algorithms:
            for spec in cfg.sources:
                idx += 1
                log.info(
                    "[%d/%d] algo=%s source=%s N=%d",
                    idx, total, algorithm, spec.name, cfg.n_keypairs,
                )
                rec = _run_cell(spec, algorithm, cfg.n_keypairs, out_dir)
                results.append(rec)
                runs_fh.write(rec.to_json() + "\n")
                runs_fh.flush()
                log.info(
                    "    done in %.1fs: bytes=%d chi2_p=%.4f ac1=%+.4f",
                    rec.wall_time_s, rec.bytes_consumed, rec.chi_square_pvalue, rec.autocorr_lag1,
                )
                # Load features back for the distinguisher. Doing this here
                # rather than keeping them in RAM makes the runner survive
                # OOM-style crashes: partial progress is already on disk.
                feats = np.load(rec.features_path if Path(rec.features_path).is_absolute() else _PROJECT_ROOT / rec.features_path)["features"]
                features_by_algo[algorithm][spec.name] = feats
    finally:
        runs_fh.close()

    # Distinguisher per algorithm.
    (out_dir / "distinguisher").mkdir(parents=True, exist_ok=True)
    reports: Dict[str, DistinguisherReport] = {}
    for algorithm, per_source in features_by_algo.items():
        if len(per_source) < 2:
            continue
        log.info("training distinguisher for %s over %d sources", algorithm, len(per_source))
        rep = train_distinguisher(
            per_source,
            algorithm=algorithm,
            train_split=cfg.train_split,
            n_estimators=cfg.n_estimators,
            cv_folds=cfg.cv_folds,
            random_state=cfg.random_state,
        )
        reports[algorithm] = rep
        with (out_dir / "distinguisher" / f"{algorithm}.json").open("w") as fh:
            json.dump(rep.as_dict(), fh, indent=2, sort_keys=True)
        log.info(
            "    %s: acc=%.3f cv=%s",
            algorithm,
            rep.overall_accuracy,
            "±%.3f" % float(np.std(rep.cv_scores)) if rep.cv_scores else "n/a",
        )

    elapsed = time.perf_counter() - t_total
    log.info("campaign done in %.1fs (%d cells)", elapsed, len(results))
    return results, reports


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------

def write_summary(results: Sequence[CellResult], out_dir: Path) -> None:
    rows = [asdict(r) for r in results]
    with (out_dir / "summary.json").open("w") as fh:
        json.dump(rows, fh, indent=2, sort_keys=True)
    if not rows:
        (out_dir / "summary.csv").write_text("")
        return
    fields = list(rows[0].keys())
    with (out_dir / "summary.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for row in rows:
            w.writerow(row)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Experiment B campaign runner")
    parser.add_argument("--config", type=Path, default=_DEFAULT_CONFIG)
    parser.add_argument("--out-dir", type=Path, default=_DEFAULT_RESULTS_DIR)
    parser.add_argument("--n-keypairs", type=int, default=None, help="Override keypairs_per_source")
    parser.add_argument("--algorithms", nargs="+", default=None, help="Subset of algorithms to run")
    parser.add_argument("--sources", nargs="+", default=None, help="Subset of source names to run")
    parser.add_argument("--cv-folds", type=int, default=None, help="Override CV folds (0 to disable)")
    args = parser.parse_args(argv)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(args.out_dir / "campaign.log", mode="w"),
        ],
    )

    overrides: dict = {}
    if args.n_keypairs is not None:
        overrides["n_keypairs"] = int(args.n_keypairs)
    if args.cv_folds is not None:
        overrides["cv_folds"] = int(args.cv_folds)

    cfg = CampaignConfig.from_yaml(args.config, overrides=overrides)
    if args.algorithms:
        cfg.algorithms = list(args.algorithms)
    if args.sources:
        cfg.sources = [s for s in cfg.sources if s.name in set(args.sources)]
        if not cfg.sources:
            raise SystemExit(f"No sources matched {args.sources}")

    results, _ = run_campaign(cfg, out_dir=args.out_dir)
    write_summary(results, args.out_dir)
    log.info("wrote %s", args.out_dir / "summary.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
