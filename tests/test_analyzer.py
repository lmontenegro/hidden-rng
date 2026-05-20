"""Smoke tests for entropy diagnostics."""

from __future__ import annotations

import os

from src.entropy import analyzer
from src.entropy.biased_rng import BiasedBitPRNG, FixedSeedAESCTR


def test_uniform_bytes_look_uniform():
    data = os.urandom(65536)
    report = analyzer.analyze(data)
    assert report.n_bytes == 65536
    assert report.shannon_bits_per_byte > 7.95
    assert report.min_entropy_bits_per_byte > 7.2
    assert 0.48 < report.monobit_fraction_ones < 0.52
    assert report.chi_square_pvalue > 0.001


def test_biased_source_lowers_shannon_entropy():
    biased = BiasedBitPRNG(p0=0.7, seed=0).read(65536)
    uniform = BiasedBitPRNG(p0=0.5, seed=0).read(65536)
    assert analyzer.shannon_entropy_bits(biased) < analyzer.shannon_entropy_bits(uniform)


def test_fixed_seed_is_deterministic():
    a = FixedSeedAESCTR(seed=42).read(4096)
    b = FixedSeedAESCTR(seed=42).read(4096)
    assert a == b
    c = FixedSeedAESCTR(seed=43).read(4096)
    assert a != c


def test_monobit_fraction_shifts_with_bias():
    biased = BiasedBitPRNG(p0=0.9, seed=0).read(8192)
    fraction_ones = analyzer.monobit_fraction(biased)
    assert fraction_ones < 0.2
