"""ECDSA signing with a pluggable per-signature nonce source.

Signs on secp256k1 (primary, Bitcoin) or NIST192p / secp192r1 (validation,
smaller lattice). Nonces come from an ``EntropySource`` instead of RFC 6979 so
the caller can feed MSB-biased, short-seed, or QRNG bytes directly into ``k``.

A ``Signature`` carries the nonce ``k`` and hashed message ``h`` alongside
``(r, s)``. In production ``k`` would never leave the signer, but this project
is exactly about recovering what happens when entropy leaks.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Optional, Sequence

from ecdsa.curves import NIST192p, SECP256k1, Curve
from ecdsa.numbertheory import inverse_mod

from src.entropy.base import EntropySource
from src.entropy.biased_rng import URandomSource


_CURVES = {
    "secp256k1": SECP256k1,
    "SECP256k1": SECP256k1,
    "secp192r1": NIST192p,
    "NIST192p": NIST192p,
}


def get_curve(name: str) -> Curve:
    try:
        return _CURVES[name]
    except KeyError as exc:
        raise ValueError(
            f"Unknown curve '{name}'; supported: {sorted(set(_CURVES))}"
        ) from exc


def curve_word_bytes(curve: Curve) -> int:
    return (curve.generator.order().bit_length() + 7) // 8


@dataclass
class Signature:
    r: int
    s: int
    h: int
    k: int
    msg: bytes


def hash_msg_to_int(msg: bytes, n: int) -> int:
    """SHA-256 the message and truncate to ``n.bit_length()`` leftmost bits."""
    digest = hashlib.sha256(msg).digest()
    z = int.from_bytes(digest, "big")
    h_bits = len(digest) * 8
    n_bits = n.bit_length()
    if h_bits > n_bits:
        z >>= h_bits - n_bits
    return z


def _draw_scalar(entropy: EntropySource, n: int, word_bytes: int) -> int:
    while True:
        buf = entropy.read(word_bytes)
        v = int.from_bytes(buf, "big")
        if 1 <= v < n:
            return v


class ECDSASigner:
    """ECDSA signer that draws each nonce from an ``EntropySource``."""

    def __init__(
        self,
        curve_name: str = "secp256k1",
        entropy: Optional[EntropySource] = None,
        private_key: Optional[int] = None,
        keygen_entropy: Optional[EntropySource] = None,
    ):
        self.curve_name = curve_name
        self.curve = get_curve(curve_name)
        self.generator = self.curve.generator
        self.n: int = self.generator.order()
        self.word_bytes: int = curve_word_bytes(self.curve)
        self.entropy = entropy or URandomSource()

        if private_key is None:
            keygen = keygen_entropy or URandomSource()
            private_key = _draw_scalar(keygen, self.n, self.word_bytes)
        if not (1 <= private_key < self.n):
            raise ValueError(
                f"private_key out of range [1, n-1] for curve {curve_name}"
            )
        self.private_key: int = private_key
        self.public_key_point = private_key * self.generator

    def _draw_nonce(self) -> int:
        while True:
            buf = self.entropy.read(self.word_bytes)
            k = int.from_bytes(buf, "big")
            if 1 <= k < self.n:
                return k

    def sign(self, msg: bytes) -> Signature:
        n = self.n
        h = hash_msg_to_int(msg, n)
        while True:
            k = self._draw_nonce()
            R = k * self.generator
            r = R.x() % n
            if r == 0:
                continue
            k_inv = inverse_mod(k, n)
            s = (k_inv * (h + r * self.private_key)) % n
            if s == 0:
                continue
            return Signature(r=r, s=s, h=h, k=k, msg=msg)

    def sign_many(self, messages: Sequence[bytes]) -> List[Signature]:
        return [self.sign(m) for m in messages]
