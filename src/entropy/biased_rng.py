"""Biased / degraded RNGs used as comparison sources against the QRNG.

Four variants cover the experimental matrix:

* ``BiasedBitPRNG``      — Bernoulli per-bit bias, ``p = P(bit == 0)``.
* ``MSBFixedNonceRNG``   — returns uniform bytes but forces the top ``k``
                           MSBs of each ``word_bytes``-sized block to zero;
                           used by Experiment A to simulate nonce bias.
* ``ShortSeedAESCTR``    — AES-CTR keystream seeded from only ``seed_bits``
                           of entropy (the rest of the key is zero-padded).
* ``FixedSeedAESCTR``    — AES-CTR with a hard-coded seed, worst case.

All implementations are ``EntropySource`` instances.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from typing import Optional

import numpy as np
from Crypto.Cipher import AES
from Crypto.Util import Counter

from src.entropy.base import EntropySource


class URandomSource(EntropySource):
    name = "urandom"

    def read(self, n: int) -> bytes:
        return os.urandom(n)


class BiasedBitPRNG(EntropySource):
    """Each output bit is independently drawn with ``P(0) = p0``.

    p0 = 0.5 is unbiased; p0 = 0.55 matches the PRD ``prng_biased`` source.
    """

    def __init__(self, p0: float = 0.55, seed: Optional[int] = None):
        if not 0.0 < p0 < 1.0:
            raise ValueError("p0 must be in (0, 1)")
        self.p0 = p0
        self.name = f"biased_bit_p0={p0:.3f}"
        self._rng = np.random.default_rng(seed)

    def read(self, n: int) -> bytes:
        bits = self._rng.random(n * 8) >= self.p0
        packed = np.packbits(bits.astype(np.uint8))
        return packed.tobytes()


class MSBFixedNonceRNG(EntropySource):
    """Emit uniformly-random blocks with the top ``k`` MSBs forced to zero.

    Used by the ECDSA nonce-bias experiment. ``word_bytes`` determines the
    size of the aligned block whose top bits are biased (32 for secp256k1,
    24 for secp192r1). Requests that are not multiples of ``word_bytes``
    still respect alignment — the caller must size its reads appropriately.
    """

    def __init__(self, bias_bits: int, word_bytes: int, seed: Optional[int] = None):
        if bias_bits < 0 or bias_bits >= word_bytes * 8:
            raise ValueError("bias_bits must satisfy 0 <= bias_bits < word_bytes*8")
        self.bias_bits = bias_bits
        self.word_bytes = word_bytes
        self.name = f"msb_fixed_{bias_bits}bits_word{word_bytes}"
        self._rng = np.random.default_rng(seed)

    def read(self, n: int) -> bytes:
        if n % self.word_bytes != 0:
            raise ValueError(
                f"MSBFixedNonceRNG requires reads that are multiples of "
                f"word_bytes={self.word_bytes}, got {n}"
            )
        words = self._rng.bytes(n)
        if self.bias_bits == 0:
            return words
        buf = bytearray(words)
        full_zero_bytes, remainder_bits = divmod(self.bias_bits, 8)
        for offset in range(0, n, self.word_bytes):
            for j in range(full_zero_bytes):
                buf[offset + j] = 0
            if remainder_bits:
                mask = 0xFF >> remainder_bits
                buf[offset + full_zero_bytes] &= mask
        return bytes(buf)


class _AESCTRKeystream(EntropySource):
    """Base class for AES-CTR-based PRNGs."""

    def __init__(self, key: bytes, name: str):
        if len(key) not in (16, 24, 32):
            raise ValueError(f"AES key must be 16/24/32 bytes, got {len(key)}")
        self.name = name
        ctr = Counter.new(128, initial_value=0)
        self._cipher = AES.new(key, AES.MODE_CTR, counter=ctr)

    def read(self, n: int) -> bytes:
        return self._cipher.encrypt(b"\x00" * n)


class ShortSeedAESCTR(_AESCTRKeystream):
    """AES-CTR seeded with only ``seed_bits`` of real entropy.

    The remaining key material is deterministic (SHA-256 of the low-entropy
    seed), so the effective key space is ``2**seed_bits``.
    """

    def __init__(self, seed_bits: int = 64, seed: Optional[int] = None):
        if seed_bits <= 0 or seed_bits > 128:
            raise ValueError("seed_bits must be in (0, 128]")
        if seed is None:
            seed = secrets.randbits(seed_bits)
        seed &= (1 << seed_bits) - 1
        byte_len = (seed_bits + 7) // 8
        seed_bytes = seed.to_bytes(byte_len, "big")
        key = hashlib.sha256(seed_bytes).digest()[:16]
        super().__init__(key, name=f"aes_ctr_short_seed_{seed_bits}b")
        self.seed_bits = seed_bits
        self.seed = seed


class FixedSeedAESCTR(_AESCTRKeystream):
    """AES-CTR with a fixed, documented seed — deterministic worst case.

    Note: the stream is stateful across calls within one instance. The 10k
    keygens in Exp B therefore consume distinct byte slices of one keystream,
    producing distinct-but-reproducible keypairs. For a ``same-bytes-every-call``
    limit case, see :class:`StuckSource`.
    """

    def __init__(self, seed: int = 42):
        seed_bytes = seed.to_bytes(16, "big", signed=False) if seed >= 0 else \
            (seed & ((1 << 128) - 1)).to_bytes(16, "big")
        key = hashlib.sha256(seed_bytes).digest()[:16]
        super().__init__(key, name=f"aes_ctr_fixed_seed_{seed}")
        self.seed = seed


class StuckSource(EntropySource):
    """Returns the exact same bytes on every call — limit-case collapse.

    Unlike :class:`FixedSeedAESCTR`, which produces a distinct slice of a
    deterministic keystream per call, ``StuckSource`` ignores the stream
    position and always returns ``pattern * ceil(n / len(pattern))`` truncated
    to ``n``. Downstream, SHAKE then sees identical inputs on every keygen,
    and the generated keypair is bit-for-bit identical across calls.
    """

    def __init__(self, pattern: bytes = b"\x00"):
        if len(pattern) == 0:
            raise ValueError("pattern must be non-empty")
        self.pattern = pattern
        self.name = "prng_stuck" if pattern == b"\x00" else f"prng_stuck_{pattern.hex()[:8]}"

    def read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        reps = (n + len(self.pattern) - 1) // len(self.pattern)
        return (self.pattern * reps)[:n]


def build_source(spec: dict) -> EntropySource:
    """Factory that maps an ``experiments.yaml`` entropy_sources entry to an instance.

    Only the non-QRNG entries are handled here; the QRNG source is loaded via
    ``seqrng_client.open_qrng_source`` to keep network config out of this module.
    """
    name = spec["name"]
    if name == "urandom":
        return URandomSource()
    if name == "prng_biased":
        return BiasedBitPRNG(p0=float(spec.get("bias", 0.55)))
    if name == "prng_short_seed":
        return ShortSeedAESCTR(seed_bits=int(spec.get("seed_bits", 64)))
    if name == "prng_fixed":
        return FixedSeedAESCTR(seed=int(spec.get("seed", 42)))
    if name == "prng_stuck":
        pattern = spec.get("pattern", b"\x00")
        if isinstance(pattern, str):
            pattern = bytes.fromhex(pattern) if pattern else b"\x00"
        return StuckSource(pattern=pattern)
    raise ValueError(f"Unknown entropy source '{name}' — use open_qrng_source for QRNG")
