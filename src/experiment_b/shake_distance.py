"""Probe the SHAKE input/output layer directly across entropy sources.

Context: Experiment B reports a null result on coefficient-space tests ---
chi², autocorrelation, and an RF distinguisher all fail to tell the five
entropy sources apart. A natural follow-up (suggested by Steve) is to go one
layer up and look at what liboqs *feeds* into SHAKE on each keygen:

    EntropySource.read(n)  --[liboqs]-->  SHAKE(seed)  --> sampler --> keypair

This module runs a sub-campaign where every byte the custom RNG callback
delivers is captured per keygen. It then:

1. Concatenates the bytes of each keygen into one "seed" per keypair.
2. Computes pairwise Hamming-distance distributions on raw seeds.
3. Expands each seed via SHAKE128 (ML-KEM) or SHAKE256 (ML-DSA) in Python
   and computes the same pairwise distribution on SHAKE outputs.
4. Saves results as NPZ + JSON rollup under ``results/experiment_b_shake/``.

The expected outcome (see ``paper/shake_distance_analysis.md``):
  * Every source except ``prng_stuck`` produces distinct seeds on every call.
  * All distance distributions concentrate near 0.5 of the bit count, except
    ``prng_stuck`` which collapses to 0.
  * SHAKE preserves this --- its output distance distribution mirrors its
    input's, because SHAKE is deterministic (doesn't add randomness).

Runs in under a minute on the laptop; designed to be cheap enough to rerun
whenever a source changes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

from src.entropy.base import EntropySource
from src.entropy.biased_rng import build_source
from src.entropy.seqrng_client import open_qrng_source
from src.experiment_b.pqc_keygen import kem_keypair, sig_keypair, use_entropy

log = logging.getLogger("experiment_b.shake_distance")

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_OUT_DIR = _PROJECT_ROOT / "results" / "experiment_b_shake"


def _relpath(path: Path) -> str:
    """Return ``path`` relative to the project root when possible, else absolute."""
    resolved = Path(path).resolve()
    try:
        return str(resolved.relative_to(_PROJECT_ROOT))
    except ValueError:
        return str(resolved)

# Per-keygen byte budget observed empirically (one callback call per keygen):
#   ML-KEM-768: 64 bytes (d || z, each 32 B)
#   ML-DSA-87 : 32 bytes (zeta)
_EXPECTED_BYTES: Dict[str, int] = {"ML-KEM-768": 64, "ML-DSA-87": 32}

# SHAKE expansion length per seed --- larger than the sampler consumes, to
# give the distance test statistical power without being wasteful.
_SHAKE_OUT_BYTES = 1024


# ---------------------------------------------------------------------------
# Campaign parameters
# ---------------------------------------------------------------------------

@dataclass
class SourceSpec:
    name: str
    kind: str
    params: dict = field(default_factory=dict)

    def build(self) -> EntropySource:
        if self.kind == "qrng":
            return open_qrng_source()
        spec = {"name": self.kind, **self.params}
        return build_source(spec)


DEFAULT_SOURCES: List[SourceSpec] = [
    SourceSpec("qrng", "qrng"),
    SourceSpec("urandom", "urandom"),
    SourceSpec("prng_short_seed", "prng_short_seed", {"seed_bits": 64}),
    SourceSpec("prng_biased", "prng_biased", {"bias": 0.55}),
    SourceSpec("prng_fixed", "prng_fixed", {"seed": 42}),
    SourceSpec("prng_stuck", "prng_stuck"),
]

DEFAULT_ALGOS: Tuple[str, ...] = ("ML-KEM-768", "ML-DSA-87")


# ---------------------------------------------------------------------------
# Core: byte capture per (source, algorithm)
# ---------------------------------------------------------------------------

def capture_seeds(
    source_spec: SourceSpec,
    algorithm: str,
    n_keypairs: int,
) -> np.ndarray:
    """Return ``(n_keypairs, expected_bytes)`` uint8 array of captured seeds."""
    expected = _EXPECTED_BYTES[algorithm]
    source = source_spec.build()
    seeds = np.empty((n_keypairs, expected), dtype=np.uint8)
    keygen_fn = kem_keypair if algorithm == "ML-KEM-768" else sig_keypair
    with use_entropy(source, record_bytes=True) as ctx:
        for i in range(n_keypairs):
            before = len(ctx.recorded)
            keygen_fn(algorithm)
            after = len(ctx.recorded)
            # Concatenate any bytes delivered during this keygen.
            chunk = b"".join(ctx.recorded[before:after])
            if len(chunk) != expected:
                raise RuntimeError(
                    f"{source_spec.name} / {algorithm}: expected {expected} B per "
                    f"keygen, observed {len(chunk)} B (calls={after - before})"
                )
            seeds[i] = np.frombuffer(chunk, dtype=np.uint8)
    return seeds


# ---------------------------------------------------------------------------
# Core: SHAKE expansion
# ---------------------------------------------------------------------------

def shake_expand(seeds: np.ndarray, algorithm: str, out_bytes: int = _SHAKE_OUT_BYTES) -> np.ndarray:
    """Expand each row of ``seeds`` with SHAKE matching the algorithm.

    * ML-KEM uses SHAKE128 for the ``XOF`` building block (FIPS 203 §4.1).
    * ML-DSA uses SHAKE256 for all its hash instantiations (FIPS 204 §3.7).

    We use ``hashlib.shake_128`` / ``shake_256`` directly; this is the same
    primitive liboqs consumes internally, with no domain separation in the
    pass we model. The distance-distribution analysis here is about
    ``H(seed_i) vs H(seed_j)`` --- whether SHAKE preserves the near-50%
    Hamming distance between distinct seeds --- not about exactly reproducing
    the CBD / ExpandS sampler path inside liboqs.
    """
    n, _ = seeds.shape
    out = np.empty((n, out_bytes), dtype=np.uint8)
    xof = hashlib.shake_128 if algorithm == "ML-KEM-768" else hashlib.shake_256
    for i in range(n):
        out[i] = np.frombuffer(xof(seeds[i].tobytes()).digest(out_bytes), dtype=np.uint8)
    return out


# ---------------------------------------------------------------------------
# Core: pairwise Hamming distance distribution
# ---------------------------------------------------------------------------

def pairwise_hamming_fractions(
    data: np.ndarray,
    max_pairs: Optional[int] = None,
    rng: Optional[np.random.Generator] = None,
) -> np.ndarray:
    """Return Hamming distance as a fraction of total bits, one value per pair.

    ``data`` is ``(n, L)`` of uint8. The number of pairs is ``n*(n-1)/2``.
    If that exceeds ``max_pairs``, we uniformly subsample pairs to keep the
    output manageable (default: no cap, i.e., all pairs).
    """
    n, L = data.shape
    if n < 2:
        return np.zeros(0, dtype=np.float64)
    total_bits = L * 8
    idx_i, idx_j = np.triu_indices(n, k=1)
    n_pairs = idx_i.size
    if max_pairs is not None and n_pairs > max_pairs:
        rng = rng or np.random.default_rng(0)
        sel = rng.choice(n_pairs, size=max_pairs, replace=False)
        idx_i, idx_j = idx_i[sel], idx_j[sel]
        n_pairs = idx_i.size
    dists = np.empty(n_pairs, dtype=np.float64)
    # Process in chunks so memory stays modest even for large n.
    chunk = 4096
    for start in range(0, n_pairs, chunk):
        stop = min(start + chunk, n_pairs)
        xor_block = np.bitwise_xor(data[idx_i[start:stop]], data[idx_j[start:stop]])
        bits = np.unpackbits(xor_block, axis=1)
        dists[start:stop] = bits.sum(axis=1) / total_bits
    return dists


# ---------------------------------------------------------------------------
# Summary statistics over the pairwise distribution
# ---------------------------------------------------------------------------

def summarize_distances(dists: np.ndarray) -> Dict[str, float]:
    if dists.size == 0:
        return {"n_pairs": 0, "mean": float("nan"), "std": float("nan"),
                "min": float("nan"), "max": float("nan"),
                "p01": float("nan"), "p50": float("nan"), "p99": float("nan"),
                "frac_identical": 0.0}
    return {
        "n_pairs": int(dists.size),
        "mean": float(dists.mean()),
        "std": float(dists.std()),
        "min": float(dists.min()),
        "max": float(dists.max()),
        "p01": float(np.quantile(dists, 0.01)),
        "p50": float(np.quantile(dists, 0.50)),
        "p99": float(np.quantile(dists, 0.99)),
        "frac_identical": float((dists == 0.0).mean()),
    }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

@dataclass
class CellResult:
    source: str
    algorithm: str
    n_keypairs: int
    unique_seeds: int
    unique_shake: int
    seed_stats: Dict[str, float]
    shake_stats: Dict[str, float]
    seed_path: str
    shake_path: str


def _count_unique(arr: np.ndarray) -> int:
    return int(np.unique(arr, axis=0).shape[0])


def run(
    sources: Sequence[SourceSpec] = DEFAULT_SOURCES,
    algorithms: Sequence[str] = DEFAULT_ALGOS,
    n_keypairs: int = 500,
    out_dir: Path = _DEFAULT_OUT_DIR,
    max_pairs: Optional[int] = 20000,
    verbose: bool = True,
) -> List[CellResult]:
    out_dir = Path(out_dir)
    (out_dir / "raw_seeds").mkdir(parents=True, exist_ok=True)
    (out_dir / "shake_outputs").mkdir(parents=True, exist_ok=True)

    results: List[CellResult] = []
    rng = np.random.default_rng(0)

    for algo in algorithms:
        for spec in sources:
            t0 = time.perf_counter()
            if verbose:
                log.info("cell %s / %s --- capturing %d seeds", algo, spec.name, n_keypairs)
            seeds = capture_seeds(spec, algo, n_keypairs)
            shake_out = shake_expand(seeds, algo)

            seed_dists = pairwise_hamming_fractions(seeds, max_pairs=max_pairs, rng=rng)
            shake_dists = pairwise_hamming_fractions(shake_out, max_pairs=max_pairs, rng=rng)

            seed_path = out_dir / "raw_seeds" / f"{algo}__{spec.name}.npz"
            shake_path = out_dir / "shake_outputs" / f"{algo}__{spec.name}.npz"
            np.savez_compressed(seed_path, seeds=seeds, dists=seed_dists)
            np.savez_compressed(shake_path, shake=shake_out, dists=shake_dists)

            res = CellResult(
                source=spec.name,
                algorithm=algo,
                n_keypairs=n_keypairs,
                unique_seeds=_count_unique(seeds),
                unique_shake=_count_unique(shake_out),
                seed_stats=summarize_distances(seed_dists),
                shake_stats=summarize_distances(shake_dists),
                seed_path=_relpath(seed_path),
                shake_path=_relpath(shake_path),
            )
            results.append(res)

            if verbose:
                dt = time.perf_counter() - t0
                log.info(
                    "  unique seeds=%d/%d  seed_mean=%.4f  shake_mean=%.4f  (%.1fs)",
                    res.unique_seeds, n_keypairs, res.seed_stats["mean"],
                    res.shake_stats["mean"], dt,
                )

    summary = {
        "n_keypairs_per_cell": n_keypairs,
        "max_pairs_sampled": max_pairs,
        "algorithms": list(algorithms),
        "sources": [s.name for s in sources],
        "expected_bytes_per_seed": _EXPECTED_BYTES,
        "shake_out_bytes": _SHAKE_OUT_BYTES,
        "cells": [res.__dict__ for res in results],
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--n-keypairs", type=int, default=500)
    parser.add_argument("--out-dir", type=Path, default=_DEFAULT_OUT_DIR)
    parser.add_argument("--max-pairs", type=int, default=20000,
                        help="subsample this many pairs per cell; 0 = all pairs")
    parser.add_argument("--only-algo", default=None, choices=list(DEFAULT_ALGOS))
    parser.add_argument("--skip-qrng", action="store_true",
                        help="skip the QRNG cell (useful when running offline)")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(message)s",
        datefmt="%H:%M:%S",
    )

    sources = [s for s in DEFAULT_SOURCES if not (args.skip_qrng and s.kind == "qrng")]
    algos = (args.only_algo,) if args.only_algo else DEFAULT_ALGOS
    max_pairs = args.max_pairs if args.max_pairs > 0 else None

    run(
        sources=sources,
        algorithms=algos,
        n_keypairs=args.n_keypairs,
        out_dir=args.out_dir,
        max_pairs=max_pairs,
    )
    return 0


if __name__ == "__main__":
    sys.exit(_cli())
