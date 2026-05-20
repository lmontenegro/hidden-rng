"""Sanity tests for the ECDSA signer with pluggable entropy."""

from __future__ import annotations

import pytest
from ecdsa.numbertheory import inverse_mod

from src.entropy.biased_rng import MSBFixedNonceRNG, URandomSource
from src.experiment_a.ecdsa_signer import (
    ECDSASigner,
    curve_word_bytes,
    get_curve,
    hash_msg_to_int,
)


@pytest.mark.parametrize("curve_name", ["secp256k1", "secp192r1"])
def test_sign_equation_holds(curve_name):
    signer = ECDSASigner(curve_name=curve_name, entropy=URandomSource())
    sig = signer.sign(b"hello world")
    n = signer.n

    # r matches R.x() mod n
    R = sig.k * signer.generator
    assert R.x() % n == sig.r

    # s matches k^-1 (h + r*d) mod n
    k_inv = inverse_mod(sig.k, n)
    expected_s = (k_inv * (sig.h + sig.r * signer.private_key)) % n
    assert expected_s == sig.s

    # Hash truncation respected
    assert sig.h == hash_msg_to_int(b"hello world", n)
    assert sig.h.bit_length() <= n.bit_length()


def test_sign_many_returns_distinct_nonces():
    signer = ECDSASigner(curve_name="secp192r1", entropy=URandomSource())
    msgs = [f"msg {i}".encode() for i in range(20)]
    sigs = signer.sign_many(msgs)
    assert len(sigs) == 20
    assert {sig.msg for sig in sigs} == set(msgs)
    assert len({sig.k for sig in sigs}) == 20


def test_biased_entropy_forces_msb_zero():
    bias = 10
    curve = get_curve("secp192r1")
    wb = curve_word_bytes(curve)
    signer = ECDSASigner(
        curve_name="secp192r1",
        entropy=MSBFixedNonceRNG(bias_bits=bias, word_bytes=wb, seed=7),
    )
    for _ in range(25):
        sig = signer.sign(b"x")
        assert sig.k < 1 << (signer.n.bit_length() - bias)


def test_explicit_private_key_is_used():
    signer = ECDSASigner(
        curve_name="secp192r1",
        entropy=URandomSource(),
        private_key=12345,
    )
    assert signer.private_key == 12345
    assert signer.public_key_point == 12345 * signer.generator


def test_get_curve_rejects_unknown():
    with pytest.raises(ValueError):
        get_curve("not-a-curve")
