"""Module 10 — D5: seed enumeration attack on PQC and static ECDH (PRD §13.13).

Premise: a device generates its long-term keypair from an s-bit seed. The
public key is observed. The attacker enumerates all 2^s candidate seeds,
regenerates the keypair from each, and matches on the public key. Time-to-
recover is dominated by per-keygen cost × 2^s on average.

The headline result: for *any* PQC algorithm, this attack works regardless of
output-side detectability. There is no algorithm-side defense — the seed
space is the attack surface.

Approach:
- ``SeededAESCTR``: in-memory AES-CTR keystream seeded from an s-bit value,
  same KDF as ShortSeedPRNG (SHA-256(seed_bytes)[:16]).
- For each trial:
    1. Pick a random s-bit ``victim_seed``.
    2. Generate the victim keypair using ``SeededAESCTR(victim_seed, s)``.
    3. Enumerate ``c ∈ [0, 2^s)``: regenerate keypair, compare pk.
    4. Record wall time and whether recovery succeeded.
- Repeat N_TRIALS times per (algorithm, s).
- Log-linear fit: ``log10(time) = a · s + b``. Slope should be ≈ log10(2).

Usage:
    cd hidden-rng
    python -m src.attacks.seed_enum --algorithm ML-KEM-768 --s 14 --n_trials 5
    python -m src.attacks.seed_enum --sweep --algorithm ML-KEM-768
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import secrets
import statistics
import sys
import time
from pathlib import Path
from typing import Optional

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from scipy import stats

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from src.pqc.pqc_keygen import (  # noqa: E402
    ALL_ALGOS as PQC_ALGOS,
    KEM_ALGOS,
    SIG_ALGOS,
    _generate_kem_keypair,
    _generate_sig_keypair,
    use_entropy as use_pqc_entropy,
)

# ECDH P-256 via the pure-Python ecdsa library
from ecdsa import NIST256p, SigningKey  # noqa: E402

ECDH_ALGOS = ("ECDH-P256",)
ALL_D5_ALGOS = PQC_ALGOS + list(ECDH_ALGOS)


# ---------------------------------------------------------------------------
# In-memory seeded entropy that quacks like CorpusEntropy for use_pqc_entropy
# ---------------------------------------------------------------------------

class SeededAESCTR:
    """AES-CTR keystream from an s-bit seed. Same KDF as ShortSeedPRNG."""

    def __init__(self, seed: int, seed_bits: int):
        self.seed = seed
        self.seed_bits = seed_bits
        self.bytes_consumed = 0
        byte_len = max(1, (seed_bits + 7) // 8)
        seed_bytes = seed.to_bytes(byte_len, "big")
        key = hashlib.sha256(seed_bytes).digest()[:16]
        self._cipher = Cipher(algorithms.AES(key), modes.CTR(b"\x00" * 16)).encryptor()

    def get_bytes(self, n: int) -> bytes:
        if n <= 0:
            return b""
        data = self._cipher.update(b"\x00" * n)
        self.bytes_consumed += n
        return data

    # Matching the rough shape CorpusEntropy uses
    def close(self) -> None:
        pass


def _pqc_keygen_from_seed(algorithm: str, seed: int, seed_bits: int) -> bytes:
    """Generate one PQC keypair from an s-bit seed; returns the public key bytes."""
    entropy = SeededAESCTR(seed, seed_bits)
    with use_pqc_entropy(entropy):
        if algorithm in KEM_ALGOS:
            pk, _sk = _generate_kem_keypair(KEM_ALGOS[algorithm])
        elif algorithm in SIG_ALGOS:
            pk, _sk = _generate_sig_keypair(SIG_ALGOS[algorithm])
        else:
            raise ValueError(f"unknown PQC algorithm {algorithm!r}")
    return pk


def _ecdh_keygen_from_seed(seed: int, seed_bits: int) -> bytes:
    """Generate one ECDH-P256 keypair from an s-bit seed; returns verifying_key bytes."""
    entropy = SeededAESCTR(seed, seed_bits)
    sk = SigningKey.generate(curve=NIST256p, entropy=lambda n: entropy.get_bytes(n))
    return sk.verifying_key.to_string()


def _keygen_from_seed(algorithm: str, seed: int, seed_bits: int) -> bytes:
    if algorithm in ECDH_ALGOS:
        return _ecdh_keygen_from_seed(seed, seed_bits)
    return _pqc_keygen_from_seed(algorithm, seed, seed_bits)


def _run_one_trial(algorithm: str, seed_bits: int) -> dict:
    """One D5 trial: pick victim seed, enumerate, time-to-recover."""
    space = 1 << seed_bits
    victim_seed = secrets.randbelow(space)
    victim_pk = _keygen_from_seed(algorithm, victim_seed, seed_bits)

    t0 = time.monotonic()
    found = None
    n_tried = 0
    for c in range(space):
        candidate_pk = _keygen_from_seed(algorithm, c, seed_bits)
        n_tried += 1
        if candidate_pk == victim_pk:
            found = c
            break
    elapsed = time.monotonic() - t0

    return {
        "algorithm": algorithm,
        "seed_bits": seed_bits,
        "search_space": space,
        "victim_seed": victim_seed,
        "recovered_seed": found,
        "recovered": (found == victim_seed),
        "n_candidates_tried": n_tried,
        "wall_seconds": round(elapsed, 4),
        "keys_per_second": round(n_tried / elapsed, 1) if elapsed > 0 else None,
    }


def run_cell(algorithm: str, seed_bits: int, n_trials: int) -> dict:
    trials = [_run_one_trial(algorithm, seed_bits) for _ in range(n_trials)]
    secs = [t["wall_seconds"] for t in trials]
    rates = [t["keys_per_second"] for t in trials if t.get("keys_per_second")]
    return {
        "algorithm": algorithm,
        "seed_bits": seed_bits,
        "n_trials": n_trials,
        "all_recovered": all(t["recovered"] for t in trials),
        "wall_seconds_mean": float(statistics.mean(secs)),
        "wall_seconds_stdev": float(statistics.stdev(secs)) if len(secs) > 1 else 0.0,
        "keys_per_second_mean": float(statistics.mean(rates)) if rates else None,
        "trials": trials,
    }


def loglinear_fit(cells: list[dict]) -> dict:
    """Fit log10(mean wall seconds) = a · s + b. Slope ≈ log10(2) ≈ 0.301."""
    s_vals, logt_vals = [], []
    for c in cells:
        m = c.get("wall_seconds_mean")
        if m is not None and m > 0:
            s_vals.append(c["seed_bits"])
            logt_vals.append(math.log10(m))
    if len(s_vals) < 2:
        return {"error": "need ≥2 cells for fit"}
    res = stats.linregress(s_vals, logt_vals)
    extrapolations = {}
    for s in (24, 28, 32, 40, 48, 64):
        log10_t = res.slope * s + res.intercept
        extrapolations[s] = {
            "log10_seconds": float(log10_t),
            "seconds_estimate": float(10 ** log10_t),
            "human_estimate": _human_time(10 ** log10_t),
        }
    return {
        "slope": float(res.slope),
        "intercept": float(res.intercept),
        "r_value": float(res.rvalue),
        "stderr": float(res.stderr),
        "theoretical_slope_log10_of_2": math.log10(2),
        "n_points": len(s_vals),
        "extrapolations": extrapolations,
    }


def _human_time(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hr"
    if seconds < 31_557_600:
        return f"{seconds / 86400:.1f} days"
    return f"{seconds / 31_557_600:.2e} yr"


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="D5 — seed enumeration (PRD §13.13)")
    p.add_argument("--algorithm", choices=ALL_D5_ALGOS, default="ML-KEM-768")
    p.add_argument("--s", type=int, help="Seed size in bits, single cell.")
    p.add_argument("--n_trials", type=int, default=3)
    p.add_argument("--sweep", action="store_true",
                   help="Sweep s ∈ {12, 14, 16, 18}, fit log-linear, extrapolate.")
    p.add_argument("--s_values", type=int, nargs="+", default=[12, 14, 16, 18])
    p.add_argument("--output", type=Path)
    args = p.parse_args(argv)

    if args.sweep:
        cells = []
        for s in args.s_values:
            print(f"--- s={s} bits, {args.n_trials} trials, {args.algorithm} ---", flush=True)
            cell = run_cell(args.algorithm, s, args.n_trials)
            cells.append(cell)
            print(
                f"  mean time: {cell['wall_seconds_mean']:.3f}s  "
                f"(stdev {cell['wall_seconds_stdev']:.3f}s)  "
                f"rate: {cell['keys_per_second_mean']:.0f} keys/s  "
                f"all recovered: {cell['all_recovered']}",
                flush=True,
            )
        fit = loglinear_fit(cells)
        report = {"algorithm": args.algorithm, "cells": cells, "fit": fit}
        print("\nLog-linear fit:")
        print(json.dumps(fit, indent=2))
    else:
        if not args.s:
            p.error("--s required unless --sweep is set")
        cell = run_cell(args.algorithm, args.s, args.n_trials)
        report = {"algorithm": args.algorithm, "cells": [cell]}
        print(json.dumps(cell, indent=2))

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2))
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
