"""Per-keypair distinguisher: can a classifier recover the entropy source?

Given a coefficient vector recovered from a single ML-KEM-768 or ML-DSA-87
secret key, extract a small fixed-length feature vector (moments, histogram,
autocorrelation) and train a random forest to predict which entropy source
produced it. A reliable distinguisher means the source leaks enough
structure that an attacker could tell it apart from true randomness with
only the public-format artifact in hand.

The module exposes two layers:

* ``extract_features_*`` — deterministic, stateless. Convert one coefficient
  vector into a feature vector suitable for any sklearn classifier.
* ``DistinguisherReport`` / ``train_distinguisher`` — 70/30 split, optional
  CV, ROC (one-vs-rest per source class), and per-class accuracy. Returns a
  plain dataclass so it serializes cleanly to JSON next to the campaign
  results.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, roc_curve, auc
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.preprocessing import label_binarize

from src.experiment_b.coeff_analyzer import (
    MLDSA87_ETA,
    MLDSA87_SK_BYTES,
    MLKEM768_Q,
    MLKEM768_SK_BYTES,
    mldsa87_s1s2_coeffs,
    mlkem768_ntt_coeffs,
)


# ---------------------------------------------------------------------------
# Feature extractors — per-keypair
# ---------------------------------------------------------------------------

_MLKEM_HIST_BINS = 16  # 16 equal-width buckets of [0, q-1]
_MLKEM_EDGES = np.linspace(0, MLKEM768_Q, _MLKEM_HIST_BINS + 1)
_MLDSA_SUPPORT = np.arange(-MLDSA87_ETA, MLDSA87_ETA + 1)  # -2..2
_AUTOCORR_LAGS: Tuple[int, ...] = (1, 2, 3, 5, 7, 10)


def _moments(x: np.ndarray) -> Tuple[float, float, float, float]:
    """(mean, variance, skewness, kurtosis) without scipy import cost."""
    m = float(x.mean())
    c = x - m
    v = float((c * c).mean())
    if v > 0:
        s = float((c ** 3).mean() / (v ** 1.5))
        k = float((c ** 4).mean() / (v ** 2) - 3.0)
    else:
        s = 0.0
        k = 0.0
    return m, v, s, k


def _autocorr(x: np.ndarray, lags: Sequence[int]) -> np.ndarray:
    c = x - x.mean()
    denom = float((c * c).sum())
    if denom <= 0:
        return np.zeros(len(lags))
    out = np.empty(len(lags))
    for i, lag in enumerate(lags):
        if lag >= x.size:
            out[i] = 0.0
            continue
        num = float((c[:-lag] * c[lag:]).sum())
        out[i] = num / denom
    return out


def extract_features_mlkem(coeffs: np.ndarray) -> np.ndarray:
    """Feature vector for one ML-KEM-768 NTT-coefficient sequence.

    Layout: [mean, var, skew, kurt, 16 histogram frequencies, 6 autocorr lags]
    → 26 features.
    """
    coeffs = np.asarray(coeffs, dtype=np.float64)
    if coeffs.size != 768:
        raise ValueError(f"expected 768 coeffs, got {coeffs.size}")
    m, v, s, k = _moments(coeffs)
    hist, _ = np.histogram(coeffs, bins=_MLKEM_EDGES)
    freqs = hist.astype(np.float64) / coeffs.size
    ac = _autocorr(coeffs, _AUTOCORR_LAGS)
    return np.concatenate([[m, v, s, k], freqs, ac])


def extract_features_mldsa(coeffs: np.ndarray) -> np.ndarray:
    """Feature vector for one ML-DSA-87 s1||s2 coefficient sequence.

    Layout: [mean, var, skew, kurt, 5 symbol frequencies, 6 autocorr lags]
    → 15 features.
    """
    coeffs = np.asarray(coeffs, dtype=np.int64)
    if coeffs.size != 3840:
        raise ValueError(f"expected 3840 coeffs, got {coeffs.size}")
    m, v, s, k = _moments(coeffs.astype(np.float64))
    freqs = np.array(
        [float((coeffs == v).sum()) / coeffs.size for v in _MLDSA_SUPPORT],
        dtype=np.float64,
    )
    ac = _autocorr(coeffs.astype(np.float64), _AUTOCORR_LAGS)
    return np.concatenate([[m, v, s, k], freqs, ac])


def extract_features_from_sk(sk: bytes, algorithm: str) -> np.ndarray:
    if len(sk) == MLKEM768_SK_BYTES and algorithm.upper() == "ML-KEM-768":
        return extract_features_mlkem(mlkem768_ntt_coeffs(sk))
    if len(sk) == MLDSA87_SK_BYTES and algorithm.upper() == "ML-DSA-87":
        return extract_features_mldsa(mldsa87_s1s2_coeffs(sk))
    raise ValueError(f"unsupported algorithm={algorithm} / sk len={len(sk)}")


def feature_names(algorithm: str) -> List[str]:
    moments = ["mean", "variance", "skewness", "kurtosis"]
    lags = [f"autocorr_lag{l}" for l in _AUTOCORR_LAGS]
    if algorithm.upper() == "ML-KEM-768":
        hist = [f"hist_bin{i}" for i in range(_MLKEM_HIST_BINS)]
        return moments + hist + lags
    if algorithm.upper() == "ML-DSA-87":
        hist = [f"freq_{int(v)}" for v in _MLDSA_SUPPORT]
        return moments + hist + lags
    raise ValueError(f"unknown algorithm {algorithm}")


# ---------------------------------------------------------------------------
# Distinguisher training
# ---------------------------------------------------------------------------

@dataclass
class DistinguisherReport:
    algorithm: str
    sources: List[str]
    n_per_source: int
    n_features: int
    train_size: int
    test_size: int
    overall_accuracy: float
    per_class_accuracy: Dict[str, float]
    confusion_matrix: List[List[int]]
    roc_auc_ovr: Dict[str, float]
    roc_curves: Dict[str, Dict[str, List[float]]] = field(default_factory=dict)
    cv_scores: Optional[List[float]] = None
    feature_importances: Dict[str, float] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


def train_distinguisher(
    features_by_source: Dict[str, np.ndarray],
    algorithm: str,
    train_split: float = 0.7,
    n_estimators: int = 100,
    cv_folds: Optional[int] = 5,
    random_state: int = 0,
) -> DistinguisherReport:
    """Fit a random forest to classify the source of each keypair.

    ``features_by_source[label]`` is an ``(n_i, n_features)`` matrix of per-
    keypair feature vectors. Classes are balanced by truncating each source
    to the smallest ``n_i`` so the prior does not leak into the accuracy
    number. Reports overall accuracy, per-class accuracy, confusion matrix,
    and one-vs-rest ROC AUC per source.
    """
    sources = sorted(features_by_source.keys())
    if len(sources) < 2:
        raise ValueError(f"need ≥2 sources, got {sources}")

    min_n = min(features_by_source[s].shape[0] for s in sources)
    if min_n < 10:
        raise ValueError(f"too few samples per source (min={min_n})")

    Xs = []
    ys = []
    for i, s in enumerate(sources):
        mat = features_by_source[s][:min_n]
        Xs.append(mat)
        ys.append(np.full(min_n, i, dtype=np.int64))
    X = np.concatenate(Xs, axis=0)
    y = np.concatenate(ys)

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y,
        train_size=train_split,
        random_state=random_state,
        stratify=y,
    )

    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        random_state=random_state,
        n_jobs=-1,
    )
    clf.fit(X_tr, y_tr)
    y_pred = clf.predict(X_te)

    overall_acc = float(accuracy_score(y_te, y_pred))
    cm = confusion_matrix(y_te, y_pred, labels=list(range(len(sources))))
    per_class_acc: Dict[str, float] = {}
    for i, s in enumerate(sources):
        row = cm[i]
        per_class_acc[s] = float(row[i] / row.sum()) if row.sum() > 0 else 0.0

    # One-vs-rest ROC AUC per class.
    proba = clf.predict_proba(X_te)
    y_bin = label_binarize(y_te, classes=list(range(len(sources))))
    roc_auc: Dict[str, float] = {}
    roc_curves: Dict[str, Dict[str, List[float]]] = {}
    for i, s in enumerate(sources):
        if y_bin.shape[1] == 1:  # binary fallback
            fpr, tpr, _ = roc_curve(y_te == i, proba[:, i])
        else:
            fpr, tpr, _ = roc_curve(y_bin[:, i], proba[:, i])
        roc_auc[s] = float(auc(fpr, tpr))
        roc_curves[s] = {"fpr": fpr.tolist(), "tpr": tpr.tolist()}

    cv: Optional[List[float]] = None
    if cv_folds and cv_folds > 1:
        skf = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=random_state)
        cv_scores = cross_val_score(
            RandomForestClassifier(
                n_estimators=n_estimators, random_state=random_state, n_jobs=-1
            ),
            X, y, cv=skf, scoring="accuracy", n_jobs=-1,
        )
        cv = [float(v) for v in cv_scores]

    names = feature_names(algorithm)
    importances: Dict[str, float] = {
        n: float(v) for n, v in zip(names, clf.feature_importances_)
    }

    return DistinguisherReport(
        algorithm=algorithm,
        sources=sources,
        n_per_source=min_n,
        n_features=X.shape[1],
        train_size=X_tr.shape[0],
        test_size=X_te.shape[0],
        overall_accuracy=overall_acc,
        per_class_accuracy=per_class_acc,
        confusion_matrix=[[int(v) for v in row] for row in cm],
        roc_auc_ovr=roc_auc,
        roc_curves=roc_curves,
        cv_scores=cv,
        feature_importances=importances,
    )
