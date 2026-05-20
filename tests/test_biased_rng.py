"""Unit tests for biased/degraded RNG implementations."""

from __future__ import annotations

import pytest

from src.entropy.biased_rng import (
    BiasedBitPRNG,
    MSBFixedNonceRNG,
    ShortSeedAESCTR,
    URandomSource,
    build_source,
)


def test_urandom_returns_requested_length():
    src = URandomSource()
    assert len(src.read(128)) == 128


def test_biased_bit_prng_matches_expected_marginal():
    src = BiasedBitPRNG(p0=0.8, seed=123)
    data = src.read(4096)
    total_bits = len(data) * 8
    ones = sum(bin(b).count("1") for b in data)
    fraction_ones = ones / total_bits
    assert abs(fraction_ones - 0.2) < 0.02


def test_msb_fixed_nonce_zeroes_top_bits():
    k = 6
    word = 32
    src = MSBFixedNonceRNG(bias_bits=k, word_bytes=word, seed=0)
    data = src.read(word * 1000)
    mask = 0xFF >> k
    for i in range(0, len(data), word):
        assert data[i] <= mask
        assert data[i] & ~mask == 0


def test_msb_fixed_nonce_rejects_misaligned_read():
    src = MSBFixedNonceRNG(bias_bits=4, word_bytes=32, seed=0)
    with pytest.raises(ValueError):
        src.read(31)


def test_short_seed_prng_reproducible_for_same_seed():
    a = ShortSeedAESCTR(seed_bits=64, seed=12345).read(1024)
    b = ShortSeedAESCTR(seed_bits=64, seed=12345).read(1024)
    assert a == b


def test_build_source_factory_known_names():
    assert build_source({"name": "urandom"}).name == "urandom"
    assert build_source({"name": "prng_biased", "bias": 0.6}).read(16)
    assert build_source({"name": "prng_short_seed", "seed_bits": 32}).read(16)
    assert build_source({"name": "prng_fixed", "seed": 7}).read(16)


def test_build_source_rejects_unknown_name():
    with pytest.raises(ValueError):
        build_source({"name": "qrng"})
