"""Phase 3 acceptance tests: liboqs custom-RNG hook + coefficient analysis.

Every test runs with ``urandom`` so the results are representative of
cryptographically healthy keygen; the Phase 4 campaign compares these against
degraded sources.
"""

from __future__ import annotations

import numpy as np
import pytest

from src.entropy.biased_rng import FixedSeedAESCTR, URandomSource
from src.experiment_b.coeff_analyzer import (
    MLDSA87_ETA,
    MLDSA87_SK_BYTES,
    MLKEM768_Q,
    MLKEM768_SK_BYTES,
    analyze_mldsa87,
    analyze_mlkem768,
    mldsa87_s1s2_coeffs,
    mlkem768_ntt_coeffs,
)
from src.experiment_b.pqc_keygen import kem_keypair, sig_keypair, use_entropy


# ---------------------------------------------------------------------------
# Keygen wrapper smoke tests
# ---------------------------------------------------------------------------

def test_kem_keypair_returns_correct_sizes():
    with use_entropy(URandomSource()):
        pk, sk = kem_keypair("ML-KEM-768")
    assert len(pk) == 1184
    assert len(sk) == MLKEM768_SK_BYTES


def test_sig_keypair_returns_correct_sizes():
    with use_entropy(URandomSource()):
        pk, sk = sig_keypair("ML-DSA-87")
    assert len(pk) == 2592
    assert len(sk) == MLDSA87_SK_BYTES


def test_fixed_seed_produces_deterministic_kem_keys():
    with use_entropy(FixedSeedAESCTR(seed=42)):
        pk1, sk1 = kem_keypair("ML-KEM-768")
    with use_entropy(FixedSeedAESCTR(seed=42)):
        pk2, sk2 = kem_keypair("ML-KEM-768")
    assert pk1 == pk2
    assert sk1 == sk2


def test_fixed_seed_produces_deterministic_dsa_keys():
    with use_entropy(FixedSeedAESCTR(seed=7)):
        pk1, sk1 = sig_keypair("ML-DSA-87")
    with use_entropy(FixedSeedAESCTR(seed=7)):
        pk2, sk2 = sig_keypair("ML-DSA-87")
    assert pk1 == pk2
    assert sk1 == sk2


def test_different_seeds_produce_different_keys():
    with use_entropy(FixedSeedAESCTR(seed=1)):
        _, sk1 = kem_keypair("ML-KEM-768")
    with use_entropy(FixedSeedAESCTR(seed=2)):
        _, sk2 = kem_keypair("ML-KEM-768")
    assert sk1 != sk2


def test_use_entropy_cannot_be_nested():
    with pytest.raises(RuntimeError, match="nested"):
        with use_entropy(URandomSource()):
            with use_entropy(URandomSource()):
                pass


def test_keygen_outside_context_raises():
    with pytest.raises(RuntimeError, match="active use_entropy"):
        kem_keypair("ML-KEM-768")


def test_entropy_context_counts_bytes():
    with use_entropy(URandomSource()) as ctx:
        kem_keypair("ML-KEM-768")
    # ML-KEM-768 consumes exactly 64 random bytes (d ‖ z seeds, FIPS 203).
    assert ctx.bytes_consumed == 64
    assert ctx.calls >= 1


# ---------------------------------------------------------------------------
# Coefficient extraction sanity
# ---------------------------------------------------------------------------

def test_mlkem_coeffs_live_in_Zq():
    with use_entropy(URandomSource()):
        _, sk = kem_keypair("ML-KEM-768")
    coeffs = mlkem768_ntt_coeffs(sk)
    assert coeffs.shape == (768,)
    assert coeffs.min() >= 0
    assert coeffs.max() < MLKEM768_Q


def test_mldsa_s1s2_coeffs_in_eta_range():
    with use_entropy(URandomSource()):
        _, sk = sig_keypair("ML-DSA-87")
    coeffs = mldsa87_s1s2_coeffs(sk)
    assert coeffs.shape == (3840,)
    assert coeffs.min() >= -MLDSA87_ETA
    assert coeffs.max() <= MLDSA87_ETA
    # All five values appear in a healthy keypair
    assert len(set(coeffs.tolist())) == 5


# ---------------------------------------------------------------------------
# Distribution tests over 100 keypairs (Phase 3 acceptance)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def mlkem_urandom_sks() -> list[bytes]:
    out = []
    with use_entropy(URandomSource()):
        for _ in range(100):
            _, sk = kem_keypair("ML-KEM-768")
            out.append(sk)
    return out


@pytest.fixture(scope="module")
def mldsa_urandom_sks() -> list[bytes]:
    out = []
    with use_entropy(URandomSource()):
        for _ in range(100):
            _, sk = sig_keypair("ML-DSA-87")
            out.append(sk)
    return out


def test_mlkem_100_urandom_keys_look_uniform_over_Zq(mlkem_urandom_sks):
    report = analyze_mlkem768(mlkem_urandom_sks, n_bins=16)
    assert report.n_samples == 100 * 768
    # With 76800 samples pooled, a healthy run clears p > 0.01 easily.
    assert report.chi_square_pvalue > 0.01, f"p={report.chi_square_pvalue}, report={report}"
    expected_mean = (MLKEM768_Q - 1) / 2.0
    assert abs(report.mean - expected_mean) < 20


def test_mldsa_100_urandom_keys_uniform_over_eta_range(mldsa_urandom_sks):
    report = analyze_mldsa87(mldsa_urandom_sks)
    assert report.n_samples == 100 * 3840
    # Uniform over 5 values (dof=4), 384000 samples — huge statistical power.
    assert report.chi_square_pvalue > 0.01, f"p={report.chi_square_pvalue}, report={report}"
    # Uniform[-2,2] has mean 0, variance = ((-2)²+(-1)²+0+1+4)/5 = 2.
    assert abs(report.mean) < 0.05
    assert abs(report.variance - 2.0) < 0.1


def test_fixed_seed_kem_coeffs_collapse_to_single_vector():
    """Worst-case: FixedSeedAESCTR yields the same key → all 100 coefficient
    vectors are identical, so pooled variance across keys is zero."""
    sks = []
    for _ in range(5):
        with use_entropy(FixedSeedAESCTR(seed=123)):
            _, sk = kem_keypair("ML-KEM-768")
            sks.append(sk)
    coeffs = np.stack([mlkem768_ntt_coeffs(sk) for sk in sks])
    # Every row identical → std across keys is 0 everywhere.
    assert np.all(coeffs.std(axis=0) == 0)
