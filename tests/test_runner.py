"""Smoke tests for the Experiment A runner and its summarizer.

We do not run the full HNP attack here — that's covered in
``tests/test_hnp_attack.py``. These tests verify the orchestration wiring:
deterministic seeds, record shape, summarization math, and CSV writing.
"""

from __future__ import annotations

import csv
from pathlib import Path

from src.experiment_a.runner import (
    CampaignConfig,
    RunRecord,
    _derive_seed,
    _messages_for,
    summarize,
    write_summary_csv,
)


def test_derive_seed_is_deterministic():
    a = _derive_seed("biased", 4, 100, 0)
    b = _derive_seed("biased", 4, 100, 0)
    c = _derive_seed("biased", 4, 100, 1)
    assert a == b
    assert a != c
    assert 0 <= a < (1 << 64)


def test_messages_are_stable_and_sized():
    msgs = _messages_for(rep=0, n_sigs=5, size=32)
    assert len(msgs) == 5
    assert all(len(m) == 32 for m in msgs)
    assert len(set(msgs)) == 5  # all distinct
    assert _messages_for(0, 5, 32) == msgs  # deterministic


def _make_record(arm, bias, n_sigs, rep, success=True):
    return RunRecord(
        arm=arm,
        entropy_source="test",
        curve="secp192r1",
        bias_bits=bias,
        n_sigs=n_sigs,
        rep=rep,
        success=success,
        recovered_key_matches=success,
        bkz_block=20 if success else None,
        bkz_blocks_tried=[20] if success else [20, 25, 30],
        time_lll=0.1,
        time_bkz_total=0.2 if not success else 0.0,
        time_total=0.3,
        seed=123,
        private_key_bits=192,
    )


def test_summarize_computes_success_rates():
    records = [
        _make_record("biased", 8, 100, 0, success=True),
        _make_record("biased", 8, 100, 1, success=True),
        _make_record("biased", 8, 100, 2, success=False),
        _make_record("biased", 2, 80, 0, success=False),
        _make_record("qrng", 0, 200, 0, success=False),
    ]
    rows = summarize(records)
    by_key = {(r["arm"], r["bias_bits"], r["n_sigs"]): r for r in rows}

    assert by_key[("biased", 8, 100)]["successes"] == 2
    assert by_key[("biased", 8, 100)]["reps"] == 3
    assert abs(by_key[("biased", 8, 100)]["success_rate"] - 2 / 3) < 1e-9
    assert by_key[("biased", 2, 80)]["success_rate"] == 0.0
    assert by_key[("qrng", 0, 200)]["success_rate"] == 0.0


def test_write_summary_csv_roundtrip(tmp_path: Path):
    rows = summarize(
        [
            _make_record("biased", 4, 100, 0, success=True),
            _make_record("biased", 4, 100, 1, success=False),
        ]
    )
    path = tmp_path / "summary.csv"
    write_summary_csv(rows, path)

    with path.open("r", newline="") as fh:
        back = list(csv.DictReader(fh))
    assert len(back) == 1
    assert back[0]["arm"] == "biased"
    assert back[0]["bias_bits"] == "4"
    assert back[0]["n_sigs"] == "100"
    assert back[0]["reps"] == "2"
    assert back[0]["successes"] == "1"


def test_campaign_config_override(tmp_path: Path):
    cfg = CampaignConfig(
        curve="secp192r1",
        bias_levels=[4, 8],
        n_sigs_list=[100],
        repetitions=1,
        qrng_n_sigs_list=[],
        qrng_repetitions=0,
        bkz_block_sizes=(20,),
        message_size=32,
        run_qrng=False,
    )
    d = cfg.to_dict()
    assert d["curve"] == "secp192r1"
    assert d["bkz_block_sizes"] == [20]
    assert d["run_qrng"] is False
