"""Module 11 — D4: Random Forest distinguisher across entropy sources (PRD §13.14).

For each algorithm separately, train a 6-class classifier where the label is
the entropy source id. Per-key features (from features.py byte pool):

  - moments: mean, variance, skewness, kurtosis
  - 16-bin histogram (uint8 byte values bucketed into 16 equal-width bins)
  - autocorrelation at lags {1, 2, 3, 5, 7, 10}

Total feature vector length per key = 4 + 16 + 6 = 26.

Classifier: ``RandomForestClassifier(n_estimators=200, random_state=42)``.
Split: 70/30 stratified. 5-fold cross-validation on the training set.
One-vs-rest ROC + AUC reported per source. Overall accuracy reported against
chance = 1/6 ≈ 0.167. Production-useful threshold: AUC ≥ 0.8.

Usage:
    cd hidden-rng
    python -m src.detection.ml_classifier --algorithm RSA-2048
    python -m src.detection.ml_classifier --all_algos --output results/detection/d4_all.json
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
from scipy import stats as scistats
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score, accuracy_score
from sklearn.model_selection import StratifiedKFold, train_test_split

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from src.detection.features import EXTRACTORS, iter_records  # noqa: E402

LAGS = (1, 2, 3, 5, 7, 10)
N_BINS = 16
ALL_SOURCES = ("qrng", "urandom", "prng_short_seed", "prng_biased", "prng_fixed", "prng_stuck")


def _per_key_features(byte_arr: np.ndarray) -> np.ndarray:
    """26-dim per-key feature vector: 4 moments + 16 histogram bins + 6 autocorr lags."""
    if byte_arr.size == 0:
        return np.zeros(4 + N_BINS + len(LAGS), dtype=np.float64)
    x = byte_arr.astype(np.float64)
    mu = float(x.mean())
    var = float(x.var())
    # scipy.stats.skew/kurt; degenerate (constant) → 0
    skew = float(scistats.skew(x)) if var > 0 else 0.0
    kurt = float(scistats.kurtosis(x)) if var > 0 else 0.0
    hist, _ = np.histogram(byte_arr, bins=N_BINS, range=(0, 256))
    hist = hist.astype(np.float64) / max(byte_arr.size, 1)
    # autocorrelation
    centered = x - mu
    denom = float((centered * centered).sum())
    ac = np.zeros(len(LAGS), dtype=np.float64)
    if denom > 0 and byte_arr.size > max(LAGS) + 1:
        for i, k in enumerate(LAGS):
            ac[i] = float((centered[:-k] * centered[k:]).sum() / denom)
    return np.concatenate([np.array([mu, var, skew, kurt]), hist, ac])


_NAME_RE = re.compile(
    r"^(?P<prefix>[a-zA-Z0-9.+\-_]+?)_(?P<source>"
    + "|".join(ALL_SOURCES)
    + r")(_.*)?\.jsonl$"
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


def _find_files_for_algorithm(results_dir: Path, algorithm: str) -> dict[str, Path]:
    """Return {source_id: jsonl_path} for the given algorithm."""
    found = {}
    for p in sorted(results_dir.glob("*.jsonl")):
        m = _NAME_RE.match(p.name)
        if not m:
            continue
        prefix = m.group("prefix")
        if _PREFIX_TO_ALG.get(prefix) == algorithm:
            found[m.group("source")] = p
    return found


def build_dataset(results_dir: Path, algorithm: str) -> tuple[np.ndarray, np.ndarray, list[str]]:
    """Return (X [N×26], y [N], source_id_per_label_index)."""
    extractor = EXTRACTORS[algorithm]
    src_to_path = _find_files_for_algorithm(results_dir, algorithm)
    if not src_to_path:
        raise FileNotFoundError(f"no JSONL files found for {algorithm} in {results_dir}")
    sources = sorted(src_to_path.keys())
    feats = []
    labels = []
    for label_idx, src in enumerate(sources):
        for rec in iter_records(src_to_path[src]):
            byte_arr = extractor(rec)
            feats.append(_per_key_features(byte_arr))
            labels.append(label_idx)
    X = np.array(feats, dtype=np.float64)
    y = np.array(labels, dtype=np.int64)
    return X, y, sources


def run_classifier(X: np.ndarray, y: np.ndarray, sources: list[str]) -> dict:
    t0 = time.monotonic()
    n_classes = len(sources)

    # 70/30 stratified split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, stratify=y, random_state=42
    )

    # 5-fold CV on training set
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = []
    for fold, (tr_idx, va_idx) in enumerate(skf.split(X_train, y_train)):
        clf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
        clf.fit(X_train[tr_idx], y_train[tr_idx])
        cv_scores.append(float(accuracy_score(y_train[va_idx], clf.predict(X_train[va_idx]))))

    # Final fit on full training set; evaluate on holdout
    clf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)

    overall_acc = float(accuracy_score(y_test, y_pred))

    # One-vs-rest AUC per source
    per_source_auc = {}
    for idx, src in enumerate(sources):
        y_bin = (y_test == idx).astype(int)
        if y_bin.sum() == 0 or y_bin.sum() == len(y_bin):
            per_source_auc[src] = None
            continue
        try:
            per_source_auc[src] = float(roc_auc_score(y_bin, y_proba[:, idx]))
        except Exception as exc:
            per_source_auc[src] = f"error: {exc}"

    # Feature importances
    importances = clf.feature_importances_
    feature_names = (
        ["mean", "variance", "skewness", "kurtosis"]
        + [f"hist_bin_{i}" for i in range(N_BINS)]
        + [f"autocorr_lag_{k}" for k in LAGS]
    )
    top10 = sorted(zip(feature_names, importances.tolist()), key=lambda x: -x[1])[:10]

    chance = 1.0 / n_classes

    return {
        "n_classes": n_classes,
        "sources": sources,
        "n_samples_total": int(X.shape[0]),
        "n_samples_train": int(X_train.shape[0]),
        "n_samples_test": int(X_test.shape[0]),
        "chance_accuracy": chance,
        "overall_accuracy": overall_acc,
        "above_chance": overall_acc > chance + 0.05,
        "cv_accuracy_mean": float(np.mean(cv_scores)),
        "cv_accuracy_stdev": float(np.std(cv_scores)),
        "per_source_auc": per_source_auc,
        "n_sources_auc_ge_0.8": sum(
            1 for v in per_source_auc.values()
            if isinstance(v, float) and v >= 0.8
        ),
        "top10_features": top10,
        "wall_seconds": round(time.monotonic() - t0, 2),
    }


def analyze_algorithm(results_dir: Path, algorithm: str) -> dict:
    X, y, sources = build_dataset(results_dir, algorithm)
    result = run_classifier(X, y, sources)
    result["algorithm"] = algorithm
    return result


def _print_summary(reports: list[dict]) -> None:
    print(f"\n{'algorithm':<22} {'n':>8} {'chance':>8} {'acc':>8} {'cv':>8} "
          f"{'AUC≥0.8':>8} {'top1 feature':<22}")
    print("-" * 90)
    for r in reports:
        top1 = r["top10_features"][0] if r.get("top10_features") else ("-", 0)
        print(
            f"{r['algorithm']:<22} {r['n_samples_total']:>8d} "
            f"{r['chance_accuracy']:>8.3f} {r['overall_accuracy']:>8.3f} "
            f"{r['cv_accuracy_mean']:>8.3f} {r['n_sources_auc_ge_0.8']:>8d} "
            f"{top1[0]:<22}"
        )


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="D4 — RF distinguisher (PRD §13.14)")
    p.add_argument("--algorithm", choices=sorted(EXTRACTORS.keys()))
    p.add_argument("--all_algos", action="store_true")
    p.add_argument("--results_dir", type=Path,
                   default=_HIDDEN_RNG_ROOT / "results")
    p.add_argument("--output", type=Path)
    args = p.parse_args(argv)

    if args.all_algos:
        reports = []
        for alg in sorted(EXTRACTORS.keys()):
            print(f"--- {alg} ---", flush=True)
            try:
                rep = analyze_algorithm(args.results_dir, alg)
                reports.append(rep)
                print(
                    f"  n={rep['n_samples_total']}  "
                    f"acc={rep['overall_accuracy']:.3f}  "
                    f"chance={rep['chance_accuracy']:.3f}  "
                    f"AUC≥0.8 sources: {rep['n_sources_auc_ge_0.8']}/{rep['n_classes']}",
                    flush=True,
                )
            except Exception as exc:
                print(f"  FAILED: {exc}", flush=True)
                reports.append({"algorithm": alg, "error": str(exc)})
        _print_summary([r for r in reports if not r.get("error")])
        report = {"reports": reports}
    else:
        if not args.algorithm:
            p.error("--algorithm or --all_algos required")
        report = analyze_algorithm(args.results_dir, args.algorithm)
        print(json.dumps(report, indent=2))

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2))
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
