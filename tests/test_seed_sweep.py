"""Phase 6.2 — distinguisher seed-bits sweep smoke test.

N=50 keypairs × 2 seed sizes × 1 algorithm exercises the full pipeline
(keygen → features → RF training → AUC) in a few seconds without contending
with a parallel enumeration background job.
"""

from __future__ import annotations

from pathlib import Path

from src.experiment_b.seed_sweep_runner import run_sweep


def test_sweep_emits_schema(tmp_path: Path):
    reports = run_sweep(
        seed_bits_list=[16, 128],
        algorithms=["ML-KEM-768"],
        n_keypairs=50,
        out_dir=tmp_path,
    )
    assert len(reports) == 2
    for r in reports:
        assert r.algorithm == "ML-KEM-768"
        assert r.seed_bits in {16, 128}
        assert r.n_keypairs == 50
        assert 0.0 <= r.auc_ovr_short_seed <= 1.0
        assert 0.0 <= r.overall_accuracy <= 1.0

    # JSONL + CSV written
    assert (tmp_path / "runs.jsonl").exists()
    assert (tmp_path / "summary.csv").exists()
    lines = (tmp_path / "runs.jsonl").read_text().strip().splitlines()
    assert len(lines) == 2
