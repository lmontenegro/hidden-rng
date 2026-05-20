"""Tests for the cached QRNG source (does not touch the network)."""

from __future__ import annotations

import os

import pytest

from src.entropy.base import EntropyExhausted
from src.entropy.seqrng_client import CachedQRNGSource


def test_cached_source_sequential_reads(tmp_path):
    path = tmp_path / "qrng.bin"
    payload = os.urandom(1024)
    path.write_bytes(payload)

    src = CachedQRNGSource(path)
    assert src.read(100) == payload[:100]
    assert src.read(924) == payload[100:]

    with pytest.raises(EntropyExhausted):
        src.read(1)


def test_cached_source_reset(tmp_path):
    path = tmp_path / "qrng.bin"
    path.write_bytes(b"\x00" * 64)
    src = CachedQRNGSource(path)
    src.read(32)
    src.reset()
    assert src.read(64) == b"\x00" * 64


def test_cached_source_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        CachedQRNGSource(tmp_path / "does_not_exist.bin")
