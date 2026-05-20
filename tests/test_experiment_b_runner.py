"""Phase 4 tests: feature extraction, distinguisher training, runner smoke.

The runner test uses a dramatically reduced N (20) on three cheap non-QRNG
sources so it finishes in a few seconds while still exercising the full
pipeline — feature matrix on disk, pooled chi², JSONL rollup, summary.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

from src.experiment_b.distinguisher import (
    extract_features_mldsa,
    extract_features_mlkem,
    feature_names,
    train_distinguisher,
)
from src.experiment_b.runner import (
    CampaignConfig,
    SourceSpec,
    run_campaign,
    write_summary,
)


# ---------------------------------------------------------------------------
# Feature extractor shape + value sanity
# ---------------------------------------------------------------------------

def test_mlkem_feature_vector_shape():
    rng = np.random.default_rng(0)
    coeffs = rng.integers(0, 3329, size=768)
    f = extract_features_mlkem(coeffs)
    assert f.shape == (4 + 16 + 6,)
    assert np.all(np.isfinite(f))
    # Histogram frequencies sum to 1.
    assert abs(f[4:20].sum() - 1.0) < 1e-9


def test_mldsa_feature_vector_shape():
    rng = np.random.default_rng(0)
    coeffs = rng.integers(-2, 3, size=3840)  # -2..2
    f = extract_features_mldsa(coeffs)
    assert f.shape == (4 + 5 + 6,)
    assert np.all(np.isfinite(f))
    assert abs(f[4:9].sum() - 1.0) < 1e-9


def test_feature_names_match_vector_length():
    assert len(feature_names("ML-KEM-768")) == 4 + 16 + 6
    assert len(feature_names("ML-DSA-87")) == 4 + 5 + 6


# ---------------------------------------------------------------------------
# Distinguisher sanity: with well-separated features, it should achieve near
# perfect accuracy. The check guards against regressions in the RF pipeline.
# ---------------------------------------------------------------------------

def test_distinguisher_separates_obviously_different_sources():
    rng = np.random.default_rng(42)
    # "uniform" source: features cluster around (0, 1)
    a = rng.normal(0.0, 0.1, size=(200, 6))
    # "biased" source: features cluster around (3, 5)
    b = rng.normal(3.0, 0.1, size=(200, 6))
    rep = train_distinguisher(
        {"uniform": a, "biased": b},
        algorithm="ML-DSA-87",  # label names don't matter for this synthetic test
        train_split=0.7,
        n_estimators=30,
        cv_folds=3,
        random_state=0,
    )
    assert rep.overall_accuracy > 0.95
    assert all(v > 0.9 for v in rep.per_class_accuracy.values())
    assert all(v > 0.95 for v in rep.roc_auc_ovr.values())


def test_distinguisher_struggles_on_indistinguishable_sources():
    rng = np.random.default_rng(0)
    a = rng.normal(0.0, 1.0, size=(200, 4))
    b = rng.normal(0.0, 1.0, size=(200, 4))  # same distribution
    rep = train_distinguisher(
        {"a": a, "b": b},
        algorithm="ML-DSA-87",
        train_split=0.7,
        n_estimators=20,
        cv_folds=None,
        random_state=0,
    )
    # Chance accuracy = 0.5 on two balanced classes; a forest may overfit
    # slightly but should not claim strong separation.
    assert 0.3 < rep.overall_accuracy < 0.7


# ---------------------------------------------------------------------------
# End-to-end smoke: tiny campaign with cheap non-QRNG sources
# ---------------------------------------------------------------------------

def test_run_campaign_smoke(tmp_path: Path):
    # 3 cheap sources × 1 algorithm × 20 keypairs — ~1s.
    sources = [
        SourceSpec(name="urandom", kind="urandom"),
        SourceSpec(name="prng_biased", kind="prng_biased", params={"bias": 0.55}),
        SourceSpec(name="prng_fixed", kind="prng_fixed", params={"seed": 42}),
    ]
    cfg = CampaignConfig(
        algorithms=["ML-DSA-87"],
        sources=sources,
        n_keypairs=20,
        train_split=0.7,
        n_estimators=10,
        cv_folds=0,  # disable CV to keep test fast
        random_state=0,
        chi2_alpha=0.05,
    )
    results, reports = run_campaign(cfg, out_dir=tmp_path)
    write_summary(results, tmp_path)

    assert len(results) == 3
    assert (tmp_path / "runs.jsonl").exists()
    assert (tmp_path / "summary.json").exists()
    assert (tmp_path / "summary.csv").exists()
    assert (tmp_path / "config.json").exists()

    for rec in results:
        assert rec.algorithm == "ML-DSA-87"
        assert rec.n_keypairs == 20
        assert rec.bytes_consumed == 20 * 32  # ML-DSA-87: 32 random bytes per keygen
        feat = np.load(tmp_path / "features" / f"ML-DSA-87__{rec.source}.npz")["features"]
        assert feat.shape == (20, 4 + 5 + 6)

    # One report per algorithm
    assert "ML-DSA-87" in reports
    assert (tmp_path / "distinguisher" / "ML-DSA-87.json").exists()
