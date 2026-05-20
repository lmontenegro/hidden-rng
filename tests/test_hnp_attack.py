"""End-to-end HNP attack tests covering the three Phase 1 scenarios:

1. Heavy MSB bias on few signatures -> LLL alone recovers the key (sanity).
2. Full-entropy nonces on secp192r1 -> attack must fail (negative control).
3. 8-bit MSB bias, 100 signatures on secp192r1 -> attack recovers the key
   (matches the PRD milestone, scaled to secp192r1 so the test stays fast).
"""

from __future__ import annotations

from typing import Tuple

import pytest

from src.entropy.base import EntropySource
from src.entropy.biased_rng import MSBFixedNonceRNG, URandomSource
from src.experiment_a.ecdsa_signer import ECDSASigner, curve_word_bytes, get_curve
from src.experiment_a.hnp_attack import hnp_attack_msb


def _make_signer(
    curve_name: str, bias_bits: int, seed: int
) -> Tuple[ECDSASigner, EntropySource]:
    wb = curve_word_bytes(get_curve(curve_name))
    if bias_bits > 0:
        entropy: EntropySource = MSBFixedNonceRNG(
            bias_bits=bias_bits, word_bytes=wb, seed=seed
        )
    else:
        entropy = URandomSource()
    signer = ECDSASigner(curve_name=curve_name, entropy=entropy)
    return signer, entropy


def test_heavy_bias_recovers_with_lll_only():
    bias = 96
    signer, _ = _make_signer("secp192r1", bias_bits=bias, seed=42)
    sigs = signer.sign_many([f"m{i}".encode() for i in range(8)])

    result = hnp_attack_msb(
        sigs,
        signer.n,
        bias_bits=bias,
        public_key_point=signer.public_key_point,
        generator=signer.generator,
        bkz_block_sizes=(),
    )
    assert result.success
    assert result.recovered_key == signer.private_key
    assert result.bkz_block is None
    assert result.bkz_blocks_tried == []


def test_unbiased_nonces_attack_fails():
    signer, _ = _make_signer("secp192r1", bias_bits=0, seed=0)
    sigs = signer.sign_many([f"m{i}".encode() for i in range(30)])

    result = hnp_attack_msb(
        sigs,
        signer.n,
        bias_bits=0,
        public_key_point=signer.public_key_point,
        generator=signer.generator,
        bkz_block_sizes=(20,),
    )
    assert not result.success
    assert result.recovered_key is None


def test_8bit_bias_100_sigs_recovers():
    bias = 8
    signer, _ = _make_signer("secp192r1", bias_bits=bias, seed=1)
    sigs = signer.sign_many([f"m{i}".encode() for i in range(100)])

    result = hnp_attack_msb(
        sigs,
        signer.n,
        bias_bits=bias,
        public_key_point=signer.public_key_point,
        generator=signer.generator,
        bkz_block_sizes=(20, 25),
    )
    assert result.success, f"HNP failed: {result}"
    assert result.recovered_key == signer.private_key
