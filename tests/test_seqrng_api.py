"""Tests for the SeQRNG API wrapper (session is monkey-patched, no network)."""

from __future__ import annotations

import base64
from unittest.mock import MagicMock

import pytest

from src.entropy.seqrng_client import (
    SeQRNGAPI,
    SeQRNGConfig,
    _decode_output,
    _extract_data_and_report,
    summarize_report,
)


@pytest.fixture
def cfg(tmp_path):
    return SeQRNGConfig(
        endpoint="https://example.test/api/v1/get_data",
        verify_ssl=True,
        timeout=10,
        output_type="base64",
        package_size=8,
        package_total=2,
        self_testing_report=1,
        total_bytes=48,
        cache_dir=tmp_path,
        cache_file="out.bin",
    )


def _mock_response(payload):
    resp = MagicMock()
    resp.json.return_value = payload
    resp.raise_for_status.return_value = None
    return resp


def test_decode_output_single_string():
    b64 = base64.b64encode(b"hello").decode()
    assert _decode_output(b64, "base64") == b"hello"


def test_decode_output_list_of_strings():
    items = [base64.b64encode(x).decode() for x in (b"ab", b"cd", b"ef")]
    assert _decode_output(items, "base64") == b"abcdef"


def test_decode_output_hex():
    assert _decode_output("ab01ff", "hex") == bytes.fromhex("ab01ff")


def test_extract_data_and_report_real_response():
    payload = {
        "success": {
            "base64_data": base64.b64encode(b"\x01" * 8).decode(),
            "input": {"request_type": "data"},
            "self_testing_report": [
                {"PKG": "00000001"},
                {"Statistics": {"ETY": "0.859378", "VIS": "+0.98426"}},
            ],
        }
    }
    data, report = _extract_data_and_report(payload)
    assert base64.b64decode(data) == b"\x01" * 8
    assert summarize_report(report)["Statistics"]["ETY"] == "0.859378"


def test_extract_data_and_report_error_response():
    with pytest.raises(RuntimeError, match="SeQRNG error"):
        _extract_data_and_report({"error": "bad token"})


def test_fetch_chunk_posts_correct_body(cfg):
    api = SeQRNGAPI(cfg, token="test-token")
    payload_bytes = b"\x01\x02\x03\x04\x05\x06\x07\x08" * 2
    response = _mock_response(
        {
            "success": {
                "base64_data": base64.b64encode(payload_bytes).decode(),
                "self_testing_report": [{"PKG": "00000001"}],
            }
        }
    )
    api._session = MagicMock()
    api._session.post.return_value = response

    result = api.fetch_chunk()

    assert result == payload_bytes
    assert api.last_report == [{"PKG": "00000001"}]
    api._session.post.assert_called_once()
    _, kwargs = api._session.post.call_args
    body = kwargs["json"]
    assert body == {
        "request_type": "data",
        "package_size": "8",
        "package_total": "2",
        "output_type": "base64",
        "self_testing_report": 1,
    }
    assert kwargs["timeout"] == 10
    assert kwargs["verify"] is True


def test_prefetch_loops_until_target_bytes(cfg, tmp_path):
    api = SeQRNGAPI(cfg, token="test-token")
    per_call_bytes = b"x" * cfg.bytes_per_request
    response = _mock_response(
        {
            "success": {
                "base64_data": base64.b64encode(per_call_bytes).decode(),
                "self_testing_report": [{"PKG": "0001"}],
            }
        }
    )
    api._session = MagicMock()
    api._session.post.return_value = response

    target = tmp_path / "cache.bin"
    written = api.prefetch_to_file(target, total_bytes=50)

    assert written == 50
    assert target.stat().st_size == 50
    expected_calls = (50 + cfg.bytes_per_request - 1) // cfg.bytes_per_request
    assert api._session.post.call_count == expected_calls

    reports_path = target.with_suffix(target.suffix + ".reports.jsonl")
    assert reports_path.exists()
    lines = reports_path.read_text().strip().splitlines()
    assert len(lines) == expected_calls


def test_config_load(tmp_path):
    cfg_yaml = tmp_path / "seqrng.yaml"
    cfg_yaml.write_text(
        """
endpoint: "https://sequrequantumeaas.com/api/v1/get_data"
verify_ssl: true
timeout: 15
prefetch:
  output_type: base64
  package_size: 1024
  package_total: 512
  self_testing_report: 1
  total_bytes: 1048576
  cache_dir: "cache"
  cache_file: "q.bin"
"""
    )
    cfg = SeQRNGConfig.load(cfg_yaml)
    assert cfg.endpoint == "https://sequrequantumeaas.com/api/v1/get_data"
    assert cfg.package_size == 1024
    assert cfg.package_total == 512
    assert cfg.self_testing_report == 1
    assert cfg.total_bytes == 1048576
    assert cfg.bytes_per_request == 1024 * 512
