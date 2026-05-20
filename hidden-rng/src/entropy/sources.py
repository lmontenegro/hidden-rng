"""Six entropy sources for The Hidden RNG (PRD §13.2).

Source IDs (PRD Table 2):
    qrng              Certified quantum source (SeQRNG)             ~256 bits
    urandom           OS RNG (/dev/urandom)                          ~256 bits
    prng_short_seed   AES-CTR seeded with 64 bits of urandom            64 bits
    prng_biased       Bernoulli p(0) = 0.55                          ~254 bits
    prng_fixed        AES-CTR, hardcoded 128-bit key (integer 42)       128 bits joint ≈0
    prng_stuck        Constant 0xAB                                      0 bits

All sources implement ``EntropySource.get_bytes(n) -> bytes``. ``ShortSeedPRNG``
records its 64-bit seed on ``self.seed_value`` so corpus metadata can persist
it for reproducibility.

The PRD names ``cryptography`` as the AES-CTR library; we follow that literally
so the same dependency surface covers the classical keygen modules.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import time
from abc import ABC, abstractmethod
from base64 import b64decode
from typing import Optional

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class EntropySource(ABC):
    source_id: str = "base"
    seed_value: Optional[int] = None  # populated by ShortSeedPRNG only

    @abstractmethod
    def get_bytes(self, n: int) -> bytes:
        ...

    def __repr__(self) -> str:
        return f"<{type(self).__name__} source_id={self.source_id}>"


class UrandomSource(EntropySource):
    source_id = "urandom"

    def get_bytes(self, n: int) -> bytes:
        return os.urandom(n)


class _AESCTRStream:
    """Stateful AES-CTR keystream. 16-byte key, IV = zeros, counter advances per call."""

    def __init__(self, key: bytes):
        if len(key) != 16:
            raise ValueError(f"AES key must be 16 bytes, got {len(key)}")
        self._cipher = Cipher(algorithms.AES(key), modes.CTR(b"\x00" * 16)).encryptor()

    def read(self, n: int) -> bytes:
        return self._cipher.update(b"\x00" * n)


class ShortSeedPRNG(EntropySource):
    """AES-CTR keystream from a 64-bit seed (PRD §13.2 ShortSeedPRNG).

    Seed is drawn from os.urandom on construction and persisted on
    ``self.seed_value`` for reproducibility logging. Key = SHA-256(seed)[:16].
    """

    source_id = "prng_short_seed"

    def __init__(self, seed: Optional[int] = None):
        if seed is None:
            seed_bytes = os.urandom(8)
            seed = int.from_bytes(seed_bytes, "big")
        else:
            seed &= (1 << 64) - 1
            seed_bytes = seed.to_bytes(8, "big")
        self.seed_value = seed
        key = hashlib.sha256(seed_bytes).digest()[:16]
        self._stream = _AESCTRStream(key)

    def get_bytes(self, n: int) -> bytes:
        return self._stream.read(n)


class BiasedPRNG(EntropySource):
    """Bernoulli per-bit bias, P(bit = 0) = 0.55 (PRD §13.2 BiasedPRNG).

    Uses numpy.random.Generator with a fixed seed so the bitstream is
    reproducible across runs. The bias yields ~0.993 bits of entropy per bit
    (Shannon), i.e. ~254 effective bits per 256-bit block.
    """

    source_id = "prng_biased"

    def __init__(self, p_zero: float = 0.55, seed: int = 0xB1A5E0):
        self.p_zero = p_zero
        self._rng = np.random.default_rng(seed)

    def get_bytes(self, n: int) -> bytes:
        # Draw 8n uniform[0,1) floats; bit = 0 when draw < p_zero.
        bits = (self._rng.random(n * 8) >= self.p_zero).astype(np.uint8)
        return np.packbits(bits).tobytes()


class FixedSeedPRNG(EntropySource):
    """AES-CTR with a hardcoded 128-bit key (integer 42, zero-padded to 16 bytes).

    The stream is *never* reset between calls within one instance. Individual
    slices are distinct (so per-key tests pass), but the entire population is
    jointly compressible to a single 128-bit value — the factory-hardcoded
    DRBG seed model from PRD Table 2.
    """

    source_id = "prng_fixed"
    SEED_INT = 42

    def __init__(self):
        key = self.SEED_INT.to_bytes(16, "big")
        self._stream = _AESCTRStream(key)

    def get_bytes(self, n: int) -> bytes:
        return self._stream.read(n)


class StuckPRNG(EntropySource):
    """Constant output: always returns 0xAB repeated (PRD §13.2 StuckPRNG)."""

    source_id = "prng_stuck"
    BYTE = 0xAB

    def get_bytes(self, n: int) -> bytes:
        return bytes([self.BYTE]) * n


class QRNGSource(EntropySource):
    """Sequential reader from the SeQRNG REST API, buffered locally.

    The PRD specifies ``GET /api/v1/random?length=n`` but the live SeQRNG API
    is ``POST /api/v1/get_data`` returning base64-encoded bytes under
    ``success.base64_data``. We use the real endpoint.

    The token is read from ``SEQRNG_TOKEN`` (loaded from a .env file at the
    project root if present). Buffer: prefetch on construction, refill when
    the buffer drops below the threshold. If the API is unavailable, raise a
    clear exception rather than falling back silently (PRD §13.2).
    """

    source_id = "qrng"

    DEFAULT_ENDPOINT = "https://sequrequantumeaas.com/api/v2/get_data"
    DEFAULT_PREFETCH_BYTES = 10 * 1024 * 1024  # 10 MB
    DEFAULT_REFILL_THRESHOLD = 1024 * 1024     # 1 MB
    DEFAULT_BYTES_PER_CALL = 1024 * 1024       # 1 MB per HTTP call
    DEFAULT_TIMEOUT_S = 30
    DEFAULT_MAX_RETRIES = 5
    DEFAULT_BACKOFF_BASE_S = 2.0
    DEFAULT_DELAY_MS = 100

    def __init__(
        self,
        endpoint: str = DEFAULT_ENDPOINT,
        prefetch_bytes: int = DEFAULT_PREFETCH_BYTES,
        refill_threshold: int = DEFAULT_REFILL_THRESHOLD,
        bytes_per_call: int = DEFAULT_BYTES_PER_CALL,
        timeout_s: int = DEFAULT_TIMEOUT_S,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_base_s: float = DEFAULT_BACKOFF_BASE_S,
        delay_ms: int = DEFAULT_DELAY_MS,
        verify_ssl: bool = True,
        token: Optional[str] = None,
        prefetch_on_init: bool = True,
    ):
        import requests  # local import: keep numpy-only imports at module top

        self._requests = requests
        self.endpoint = endpoint
        self.refill_threshold = refill_threshold
        self.bytes_per_call = bytes_per_call
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.backoff_base_s = backoff_base_s
        self.delay_ms = delay_ms
        self.verify_ssl = verify_ssl
        self._buffer = bytearray()
        self.api_calls = 0
        self.bytes_fetched = 0

        tok = token or os.environ.get("SEQRNG_TOKEN")
        if not tok:
            raise RuntimeError(
                "SEQRNG_TOKEN env var is not set. Add it to .env at the project "
                "root before constructing QRNGSource."
            )
        self._session = requests.Session()
        self._session.headers.update(
            {
                "Authorization": f"Bearer {tok}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )

        if prefetch_on_init:
            self._fill_to(prefetch_bytes)

    def get_bytes(self, n: int) -> bytes:
        while len(self._buffer) < n:
            self._fetch_one_chunk()
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        if len(self._buffer) < self.refill_threshold:
            self._fetch_one_chunk()
        return out

    def _fill_to(self, target_bytes: int) -> None:
        while len(self._buffer) < target_bytes:
            self._fetch_one_chunk()

    def _fetch_one_chunk(self) -> None:
        # package_size * package_total = bytes_per_call. Pick package_size=1024.
        package_size = 1024
        package_total = max(1, self.bytes_per_call // package_size)
        body = {
            "request_type": "data",
            "package_size": str(package_size),
            "package_total": str(package_total),
            "output_type": "base64",
            "self_testing_report": 0,
        }
        attempt = 0
        while True:
            try:
                resp = self._session.post(
                    self.endpoint,
                    json=body,
                    timeout=self.timeout_s,
                    verify=self.verify_ssl,
                )
                resp.raise_for_status()
                payload = resp.json()
                break
            except Exception as exc:
                attempt += 1
                if attempt > self.max_retries:
                    raise RuntimeError(
                        f"SeQRNG fetch failed after {self.max_retries} retries: {exc}"
                    ) from exc
                # exponential backoff with jitter
                jitter = secrets.randbelow(1000) / 1000.0  # 0..1
                sleep_s = (self.backoff_base_s ** attempt) + jitter
                time.sleep(sleep_s)
        chunk = self._decode(payload)
        self._buffer.extend(chunk)
        self.api_calls += 1
        self.bytes_fetched += len(chunk)
        if self.delay_ms > 0:
            time.sleep(self.delay_ms / 1000.0)

    @staticmethod
    def _decode(payload: dict) -> bytes:
        if not isinstance(payload, dict):
            raise RuntimeError(f"SeQRNG response is not a JSON object: {payload!r}")
        if "error" in payload and "success" not in payload:
            raise RuntimeError(f"SeQRNG error: {payload['error']}")
        body = payload.get("success", payload)
        if not isinstance(body, dict):
            raise RuntimeError(f"SeQRNG response body unexpected: {body!r}")
        data = body.get("base64_data")
        if data is None:
            raise RuntimeError(f"SeQRNG response missing base64_data: {payload!r}")
        if isinstance(data, list):
            return b"".join(b64decode(s) for s in data)
        return b64decode(data)


SOURCE_REGISTRY = {
    "qrng": QRNGSource,
    "urandom": UrandomSource,
    "prng_short_seed": ShortSeedPRNG,
    "prng_biased": BiasedPRNG,
    "prng_fixed": FixedSeedPRNG,
    "prng_stuck": StuckPRNG,
}

ALL_SOURCE_IDS = tuple(SOURCE_REGISTRY.keys())


def make_source(source_id: str, **kwargs) -> EntropySource:
    """Construct an EntropySource by id. Extra kwargs are forwarded to __init__."""
    try:
        cls = SOURCE_REGISTRY[source_id]
    except KeyError as exc:
        raise ValueError(
            f"Unknown source_id {source_id!r}; expected one of {ALL_SOURCE_IDS}"
        ) from exc
    return cls(**kwargs)
