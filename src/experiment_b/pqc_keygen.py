"""PQC keygen with a pluggable entropy source.

Wraps liboqs (via `oqs-python`) and installs a C callback through
`OQS_randombytes_custom_algorithm` so every byte consumed by ML-KEM-768 /
ML-DSA-87 keygen comes from an ``EntropySource`` of our choice.

The module ensures liboqs from the project's ``build_deps/install`` tree is
loaded — no need to export ``DYLD_LIBRARY_PATH`` in the shell.

Usage:
    from src.entropy.biased_rng import URandomSource
    from src.experiment_b.pqc_keygen import use_entropy, kem_keypair

    with use_entropy(URandomSource()) as ctx:
        pk, sk = kem_keypair("ML-KEM-768")
        print(ctx.bytes_consumed)
"""

from __future__ import annotations

import ctypes as ct
import os
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional, Tuple

from src.entropy.base import EntropyExhausted, EntropySource

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_LIBOQS_INSTALL = _PROJECT_ROOT / "build_deps" / "install"

os.environ.setdefault("OQS_INSTALL_PATH", str(_LIBOQS_INSTALL))

import oqs  # noqa: E402 — import after OQS_INSTALL_PATH is set


_RANDOMBYTES_CB = ct.CFUNCTYPE(None, ct.POINTER(ct.c_uint8), ct.c_size_t)


@dataclass
class EntropyContext:
    """Per-`use_entropy` session state — mutated by the C callback."""

    source: EntropySource
    bytes_consumed: int = 0
    calls: int = 0
    error: Optional[BaseException] = field(default=None, repr=False)
    record_bytes: bool = False
    recorded: list = field(default_factory=list)  # List[bytes] — one entry per read()


_active: Optional[EntropyContext] = None
_callback_ref: Optional[ct._CFuncPtr] = None  # keep alive across C transitions


def _randombytes_trampoline(buf: "ct._Pointer[ct.c_uint8]", n: int) -> None:
    """C-callable callback — must never let a Python exception escape.

    Errors are stashed on the active context; the caller checks after keygen.
    """
    ctx = _active
    if ctx is None:
        for i in range(n):
            buf[i] = 0
        return
    try:
        data = ctx.source.read(int(n))
        if len(data) != n:
            raise RuntimeError(
                f"EntropySource {ctx.source.name} returned {len(data)} bytes, "
                f"expected {n}"
            )
        ct.memmove(buf, data, n)
        ctx.bytes_consumed += n
        ctx.calls += 1
        if ctx.record_bytes:
            ctx.recorded.append(bytes(data))
    except BaseException as exc:  # noqa: BLE001 — must not propagate into C
        if ctx.error is None:
            ctx.error = exc
        for i in range(n):
            buf[i] = 0


def _install_callback_once() -> None:
    global _callback_ref
    if _callback_ref is None:
        _callback_ref = _RANDOMBYTES_CB(_randombytes_trampoline)
        oqs.native().OQS_randombytes_custom_algorithm(_callback_ref)


def _switch_to_system() -> None:
    rc = oqs.native().OQS_randombytes_switch_algorithm(b"system")
    if rc != oqs.OQS_SUCCESS:
        raise RuntimeError("Failed to switch OQS RNG back to 'system'")


@contextmanager
def use_entropy(source: EntropySource, record_bytes: bool = False) -> Iterator[EntropyContext]:
    """Route liboqs RNG calls through ``source`` for the duration of the block.

    Nested use is not supported. On exit, liboqs is reset to its ``system``
    RNG so accidental calls outside the block do not consume the caller's
    source.

    When ``record_bytes`` is True, every chunk returned by the source is
    appended to ``ctx.recorded`` (as a plain ``bytes`` object). This is off
    by default because recording allocates and defeats streaming sources.
    """
    global _active
    if _active is not None:
        raise RuntimeError("use_entropy contexts cannot be nested")

    _install_callback_once()
    oqs.native().OQS_randombytes_custom_algorithm(_callback_ref)
    ctx = EntropyContext(source=source, record_bytes=record_bytes)
    _active = ctx
    try:
        yield ctx
    finally:
        _active = None
        _switch_to_system()
    if ctx.error is not None:
        raise ctx.error


def kem_keypair(algorithm: str = "ML-KEM-768") -> Tuple[bytes, bytes]:
    """Generate a KEM keypair using the currently-active entropy source.

    Must be called inside a ``use_entropy`` context.
    """
    if _active is None:
        raise RuntimeError("kem_keypair requires an active use_entropy context")
    with oqs.KeyEncapsulation(algorithm) as kem:
        pk = kem.generate_keypair()
        sk = kem.export_secret_key()
    return bytes(pk), bytes(sk)


def sig_keypair(algorithm: str = "ML-DSA-87") -> Tuple[bytes, bytes]:
    """Generate a signature keypair using the currently-active entropy source."""
    if _active is None:
        raise RuntimeError("sig_keypair requires an active use_entropy context")
    with oqs.Signature(algorithm) as sig:
        pk = sig.generate_keypair()
        sk = sig.export_secret_key()
    return bytes(pk), bytes(sk)


def available_kems() -> list[str]:
    return list(oqs.get_enabled_kem_mechanisms())


def available_sigs() -> list[str]:
    return list(oqs.get_enabled_sig_mechanisms())
