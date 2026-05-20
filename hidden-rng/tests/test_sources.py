"""PRD §13.2 verification tests for the six entropy sources.

QRNGSource is NOT exercised here — it makes live network calls. See
``tests/test_qrng_smoke.py`` (manual run only) for that.

Run from hidden-rng/:
    python -m pytest tests/test_sources.py -v
"""
from __future__ import annotations

import statistics
import sys
from pathlib import Path

import pytest

_HIDDEN_RNG_ROOT = Path(__file__).resolve().parents[1]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from src.entropy.sources import (  # noqa: E402
    ALL_SOURCE_IDS,
    BiasedPRNG,
    FixedSeedPRNG,
    ShortSeedPRNG,
    StuckPRNG,
    UrandomSource,
)


# ----------------------------- size & type ---------------------------------

@pytest.mark.parametrize(
    "factory",
    [
        UrandomSource,
        ShortSeedPRNG,
        lambda: BiasedPRNG(seed=42),
        FixedSeedPRNG,
        StuckPRNG,
    ],
)
def test_returns_exact_byte_count(factory):
    src = factory()
    for n in (0, 1, 17, 1000, 1024, 1024 * 1024):
        out = src.get_bytes(n)
        assert isinstance(out, bytes)
        assert len(out) == n


# ----------------------------- FixedSeedPRNG -------------------------------

def test_fixed_seed_prng_reproducible_across_instances():
    """PRD §13.2: FixedSeedPRNG produces identical output across two fresh instances."""
    a = FixedSeedPRNG().get_bytes(1000)
    b = FixedSeedPRNG().get_bytes(1000)
    assert a == b
    # And the bytes are not trivially zero — AES-CTR keystream is high-entropy.
    assert len(set(a)) > 200


def test_fixed_seed_prng_stream_advances_within_instance():
    src = FixedSeedPRNG()
    first = src.get_bytes(16)
    second = src.get_bytes(16)
    assert first != second, "stream must advance, not reset between calls"


# ----------------------------- ShortSeedPRNG -------------------------------

def test_short_seed_prng_differs_across_instances():
    """PRD §13.2: ShortSeedPRNG instances draw fresh 64-bit seeds and differ."""
    a = ShortSeedPRNG()
    b = ShortSeedPRNG()
    assert a.seed_value != b.seed_value
    assert a.get_bytes(1000) != b.get_bytes(1000)


def test_short_seed_prng_reproducible_with_fixed_seed():
    a = ShortSeedPRNG(seed=0xDEADBEEFCAFEBABE)
    b = ShortSeedPRNG(seed=0xDEADBEEFCAFEBABE)
    assert a.seed_value == b.seed_value == 0xDEADBEEFCAFEBABE
    assert a.get_bytes(1000) == b.get_bytes(1000)


def test_short_seed_prng_seed_recorded():
    src = ShortSeedPRNG()
    assert src.seed_value is not None
    assert 0 <= src.seed_value < (1 << 64)


# ----------------------------- StuckPRNG -----------------------------------

def test_stuck_prng_constant_byte():
    out = StuckPRNG().get_bytes(64)
    assert out == bytes([0xAB] * 64)


# ----------------------------- BiasedPRNG ----------------------------------

def test_biased_prng_bias_visible_in_distribution():
    """P(bit = 0) = 0.55 should produce ~55% zero bits over a large sample."""
    src = BiasedPRNG(seed=12345)
    data = src.get_bytes(100_000)
    total_bits = len(data) * 8
    zero_bits = sum(8 - bin(b).count("1") for b in data)
    p_zero_observed = zero_bits / total_bits
    # 3-sigma envelope around 0.55 at this sample size is ~0.005.
    assert abs(p_zero_observed - 0.55) < 0.01, (
        f"observed p_zero={p_zero_observed:.4f}, expected ≈0.55"
    )


def test_biased_prng_reproducible_with_seed():
    a = BiasedPRNG(seed=999).get_bytes(1000)
    b = BiasedPRNG(seed=999).get_bytes(1000)
    assert a == b


# ----------------------------- UrandomSource -------------------------------

def test_urandom_high_byte_diversity():
    out = UrandomSource().get_bytes(10_000)
    # At 10k bytes from urandom, expect ~all 256 byte values present.
    assert len(set(out)) >= 240


# ----------------------------- registry sanity -----------------------------

def test_all_source_ids_have_distinct_classes():
    from src.entropy.sources import SOURCE_REGISTRY

    assert set(ALL_SOURCE_IDS) == set(SOURCE_REGISTRY.keys())
    assert len(set(SOURCE_REGISTRY.values())) == len(SOURCE_REGISTRY)


def test_source_id_attribute_matches_registry_key():
    from src.entropy.sources import SOURCE_REGISTRY

    for sid, cls in SOURCE_REGISTRY.items():
        if sid == "qrng":
            # QRNGSource needs SEQRNG_TOKEN to instantiate; check class attr only.
            assert cls.source_id == sid
        else:
            assert cls().source_id == sid


# ----------------------------- bit-balance sanity --------------------------

@pytest.mark.parametrize(
    "factory,expect_p_zero",
    [
        (UrandomSource, 0.50),
        (FixedSeedPRNG, 0.50),
        (ShortSeedPRNG, 0.50),
    ],
)
def test_uniform_sources_balanced(factory, expect_p_zero):
    """urandom, FixedSeedPRNG, ShortSeedPRNG should be near 50/50 at the bit level."""
    data = factory().get_bytes(50_000)
    bits = len(data) * 8
    zero_bits = sum(8 - bin(b).count("1") for b in data)
    p_zero = zero_bits / bits
    # 3-sigma envelope at 50k bytes is ~0.005; allow 0.015 for slack.
    assert abs(p_zero - expect_p_zero) < 0.015, (
        f"{factory.__name__}: p_zero={p_zero:.4f}, expected ≈{expect_p_zero}"
    )
