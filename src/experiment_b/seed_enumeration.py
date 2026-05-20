"""Seed-enumeration attack against ShortSeedAESCTR-seeded PQC keygen.

Given a public key produced by ``ShortSeedAESCTR(seed_bits=B, seed=s*)`` feeding
an ML-KEM-768 / ML-DSA-87 keygen, enumerate ``s in [0, 2**B)``, re-run keygen
for each candidate, and match on the target public key. This turns the paper's
theoretical ``S_eff = min(S_nominal, H_inf(seed))`` bound (``sections/07``)
into a demonstrated break at small seed sizes, with a log-linear extrapolation
out to the operational 64-bit regime.

Phase 6.1 entry point. The outer runner (Phase 6.1) drives this across
``seed_bits ∈ {16, 20, 24, 28, 32}``.
"""

from __future__ import annotations

import multiprocessing as mp
import os
import time
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from src.entropy.biased_rng import ShortSeedAESCTR
from src.experiment_b.pqc_keygen import kem_keypair, sig_keypair, use_entropy


_SAFETY_BITS_CAP = 40  # programming rail; the project policy caps the runner at 32
_DEFAULT_CHUNK_SIZE = 1 << 14  # 16384 candidates per Pool task — ~0.4s/chunk on M4 Pro


@dataclass
class RecoveryResult:
    seed: Optional[int]
    wall_time_s: float
    keygens_attempted: int
    seed_bits: int
    algorithm: str

    @property
    def keygens_per_s(self) -> float:
        return self.keygens_attempted / self.wall_time_s if self.wall_time_s > 0 else 0.0


def recover_seed(
    pk_target: bytes,
    seed_bits: int,
    algorithm: str = "ML-KEM-768",
    max_seeds: Optional[int] = None,
    progress_every: int = 1 << 14,
    on_progress: Optional[Callable[[int, float], None]] = None,
) -> RecoveryResult:
    """Enumerate ``ShortSeedAESCTR`` seeds until keygen reproduces ``pk_target``.

    Returns ``RecoveryResult(seed=None, ...)`` if no match is found within the
    enumerated prefix. Uses a single ``use_entropy`` context and swaps the
    source per candidate to avoid per-iteration callback install overhead.
    """
    if seed_bits <= 0 or seed_bits > _SAFETY_BITS_CAP:
        raise ValueError(
            f"seed_bits must be in (0, {_SAFETY_BITS_CAP}] for practical enumeration"
        )

    space = 1 << seed_bits
    limit = space if max_seeds is None else min(max_seeds, space)
    keygen = _keygen_for(algorithm)

    t0 = time.perf_counter()
    with use_entropy(ShortSeedAESCTR(seed_bits=seed_bits, seed=0)) as ctx:
        for candidate in range(limit):
            ctx.source = ShortSeedAESCTR(seed_bits=seed_bits, seed=candidate)
            pk, _ = keygen(algorithm)
            if pk == pk_target:
                return RecoveryResult(
                    seed=candidate,
                    wall_time_s=time.perf_counter() - t0,
                    keygens_attempted=candidate + 1,
                    seed_bits=seed_bits,
                    algorithm=algorithm,
                )
            tried = candidate + 1
            if on_progress is not None and tried % progress_every == 0:
                on_progress(tried, time.perf_counter() - t0)
    return RecoveryResult(
        seed=None,
        wall_time_s=time.perf_counter() - t0,
        keygens_attempted=limit,
        seed_bits=seed_bits,
        algorithm=algorithm,
    )


def _keygen_for(algorithm: str):
    if algorithm.upper().startswith("ML-KEM"):
        return kem_keypair
    if algorithm.upper().startswith("ML-DSA"):
        return sig_keypair
    raise ValueError(f"Unsupported algorithm for seed enumeration: {algorithm}")


def _scan_chunk(
    args: Tuple[bytes, int, str, int, int],
) -> Tuple[Optional[int], int]:
    """Worker entry point: scan seeds in [start, end) for a pk match.

    Returns ``(found_seed_or_None, scanned_count)``. Runs inside a spawned
    subprocess — imports must be resolvable from a cold interpreter, which is
    why `_keygen_for` is re-derived here rather than passed via closure.
    """
    pk_target, seed_bits, algorithm, start, end = args
    keygen = _keygen_for(algorithm)
    with use_entropy(ShortSeedAESCTR(seed_bits=seed_bits, seed=start)) as ctx:
        for candidate in range(start, end):
            ctx.source = ShortSeedAESCTR(seed_bits=seed_bits, seed=candidate)
            pk, _ = keygen(algorithm)
            if pk == pk_target:
                return (candidate, candidate - start + 1)
    return (None, end - start)


def recover_seed_parallel(
    pk_target: bytes,
    seed_bits: int,
    algorithm: str = "ML-KEM-768",
    n_workers: Optional[int] = None,
    chunk_size: int = _DEFAULT_CHUNK_SIZE,
    max_seeds: Optional[int] = None,
    on_progress: Optional[Callable[[int, float], None]] = None,
) -> RecoveryResult:
    """Parallel seed enumeration using a ``multiprocessing.Pool`` (spawn).

    Divides ``[0, max_seeds)`` into contiguous chunks of ``chunk_size`` and
    feeds them to ``Pool.imap_unordered``. When any chunk returns a match, the
    pool is terminated — outstanding chunks complete at most one more chunk
    of work each before being cancelled (bounded waste ≤ ``n_workers *
    chunk_size`` keygens).

    Default ``n_workers`` = number of P-cores (8 on M4 Pro), falling back to
    ``os.cpu_count() - 2`` if the platform does not expose the performance
    tier.
    """
    if seed_bits <= 0 or seed_bits > _SAFETY_BITS_CAP:
        raise ValueError(
            f"seed_bits must be in (0, {_SAFETY_BITS_CAP}] for practical enumeration"
        )

    if n_workers is None:
        n_workers = _default_p_core_workers()

    space = 1 << seed_bits
    limit = space if max_seeds is None else min(max_seeds, space)

    chunks = []
    start = 0
    while start < limit:
        end = min(start + chunk_size, limit)
        chunks.append((pk_target, seed_bits, algorithm, start, end))
        start = end

    t0 = time.perf_counter()
    found: Optional[int] = None
    scanned_total = 0
    chunks_done = 0
    ctx_mp = mp.get_context("spawn")
    with ctx_mp.Pool(n_workers) as pool:
        try:
            for candidate, scanned in pool.imap_unordered(_scan_chunk, chunks):
                scanned_total += scanned
                chunks_done += 1
                if on_progress is not None:
                    on_progress(scanned_total, time.perf_counter() - t0)
                if candidate is not None:
                    found = candidate
                    break
        finally:
            pool.terminate()
            pool.join()

    return RecoveryResult(
        seed=found,
        wall_time_s=time.perf_counter() - t0,
        keygens_attempted=scanned_total,
        seed_bits=seed_bits,
        algorithm=algorithm,
    )


def _default_p_core_workers() -> int:
    """Apple Silicon exposes P-core count via sysctl; fall back to cpu_count-2."""
    try:
        import subprocess
        out = subprocess.run(
            ["sysctl", "-n", "hw.perflevel0.logicalcpu"],
            capture_output=True, text=True, check=True, timeout=1,
        )
        n = int(out.stdout.strip())
        if n > 0:
            return n
    except (subprocess.SubprocessError, ValueError, FileNotFoundError, OSError):
        pass
    cpu = os.cpu_count() or 4
    return max(1, cpu - 2)
