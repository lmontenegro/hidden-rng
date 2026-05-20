"""Module 8 — D2: cross-key population analysis (PRD §13.11).

Three sub-analyses, one per algorithm family:

- **RSA batched GCD** (§13.11.1): product-tree pairwise GCD on the modulus
  population. Finds any pair (n_i, n_j) sharing a prime factor — the Heninger
  et al. 2012 attack. Runs in O(n log² n) rather than O(n²). Requires gmpy2.

- **ECC pairwise distance** (§13.11.2): pairwise Euclidean distance between
  public key affine (x, y) coords for ECDSA + ECDH. Sample 1000 pairs at
  random rather than full N(N-1)/2 (which is 50M at N=10k).

- **PQC Hamming distance** (§13.11.2): pairwise Hamming distance on raw pk
  bytes. Sample 1000 pairs. Random baseline mean is ~0.5; significant
  deviation is the signal.

Heninger model caveat: the GCD attack triggers when many independent devices
share or have overlapping seeds. Within ONE corpus all keys come from one
keystream, consuming disjoint slices — so they're typically pairwise coprime
even for ``prng_fixed``. The headline Heninger result requires generating
keys via the **multi-device** wrapper (PRD §13.11 future work) where N
keypairs are drawn from N independent short seeds. The GCD pipeline here is
the algorithm; the multi-device wrapper feeds it the right population.

Usage:
    cd hidden-rng
    python -m src.detection.cross_key --algorithm RSA-2048 \\
        --jsonl /tmp/rsa_smoke_prng_fixed.jsonl --source prng_fixed
    python -m src.detection.cross_key --all --results_dir /tmp
"""
from __future__ import annotations

import argparse
import json
import math
import random
import re
import sys
import time
from pathlib import Path
from typing import Optional

import numpy as np

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from src.detection.features import iter_records  # noqa: E402

PAIR_SAMPLE_DEFAULT = 1000


# ---------------------------------------------------------------------------
# RSA: product-tree batched GCD
# ---------------------------------------------------------------------------

def _product_tree(values):
    """Build a binary product tree. Returns list of layers, layer 0 = leaves."""
    import gmpy2
    layer = [gmpy2.mpz(v) for v in values]
    tree = [layer]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            if i + 1 < len(layer):
                nxt.append(layer[i] * layer[i + 1])
            else:
                nxt.append(layer[i])
        layer = nxt
        tree.append(layer)
    return tree


def _batch_gcd(values) -> list:
    """Bernstein/Bach-Shallit batch GCD.

    For each value v_i, computes gcd(v_i, prod_{j != i} v_j). If the result is
    > 1, v_i shares a factor with at least one other element of the batch.
    Returns a list of gcds aligned with the input values.
    """
    import gmpy2
    tree = _product_tree(values)
    n = len(values)
    # Top-down remainder pass: at each parent node P with children L, R,
    #   send to L: parent_remainder mod L^2
    #   send to R: parent_remainder mod R^2
    # Root parent_remainder is the product of all values mod (the root) which
    # is 0 in mpz — but Bernstein's recipe sends remainders down via:
    #   r_i = parent_rem mod (subtree_prod ** 2)
    # Start with the product of all as "rem" at the root.
    rem = [tree[-1][0]]
    for layer_idx in range(len(tree) - 1, 0, -1):
        layer = tree[layer_idx - 1]
        new_rem = []
        parent_rem = rem
        for i, sub in enumerate(layer):
            p = parent_rem[i // 2]
            new_rem.append(p % (sub * sub))
        rem = new_rem
    # rem now has len = number of leaves; rem[i] = (prod_all) mod (v_i ** 2)
    gcds = []
    for i, v in enumerate(tree[0]):
        # gcd(v_i, rem_i / v_i)
        # rem_i is divisible by v_i (since it's prod_all mod v_i^2 and prod_all
        # is a multiple of v_i). Divide and take gcd with v_i.
        quotient = rem[i] // v if v != 0 else gmpy2.mpz(0)
        gcds.append(int(gmpy2.gcd(v, quotient)))
    return gcds


def rsa_gcd_attack(jsonl_path: Path) -> dict:
    """Batched GCD on all RSA moduli in a JSONL file."""
    t0 = time.monotonic()
    moduli = []
    record_idx_for_modulus = []
    for i, rec in enumerate(iter_records(jsonl_path)):
        moduli.append(int(rec["n_hex"], 16))
        record_idx_for_modulus.append(i)
    n = len(moduli)
    if n < 2:
        return {
            "n_moduli": n,
            "error": "need at least 2 moduli for batched GCD",
        }
    gcds = _batch_gcd(moduli)
    shared_factor_indices = [i for i, g in enumerate(gcds) if g > 1 and g < moduli[i]]
    # Recovered prime factors
    recovered = sorted(set(gcds[i] for i in shared_factor_indices))
    return {
        "n_moduli": n,
        "n_shared_factor_keys": len(shared_factor_indices),
        "n_distinct_recovered_factors": len(recovered),
        "first_10_recovered_factors_hex": [format(p, "x")[:32] + ("…" if len(format(p, "x")) > 32 else "") for p in recovered[:10]],
        "wall_seconds": round(time.monotonic() - t0, 3),
    }


# ---------------------------------------------------------------------------
# ECC: pairwise Euclidean distance on (x, y) coords
# ---------------------------------------------------------------------------

def _load_ecc_points(jsonl_path: Path) -> np.ndarray:
    pts = []
    for rec in iter_records(jsonl_path):
        pts.append((int(rec["x"]), int(rec["y"])))
    # log(x), log(y) — Euclidean distance on raw integers is enormous; rescale.
    # We just keep the affine coords as Python ints and compute pairwise diffs
    # on their float64 logs of the magnitude for distributional analysis.
    return pts


def _pair_distance_ecc(pt_a, pt_b) -> float:
    """Euclidean distance on float64 representations of (x, y). Useful as a
    coarse population-clustering metric; PRD §13.11.2 doesn't specify a
    particular scaling so we report the raw float distance for clustering."""
    ax, ay = pt_a
    bx, by = pt_b
    dx = float(ax - bx)
    dy = float(ay - by)
    return math.hypot(dx, dy)


def ecc_pairwise_distance(jsonl_path: Path, n_pairs: int = PAIR_SAMPLE_DEFAULT,
                          rng_seed: int = 0xCAFE) -> dict:
    t0 = time.monotonic()
    pts = _load_ecc_points(jsonl_path)
    n = len(pts)
    if n < 2:
        return {"n_keys": n, "error": "need ≥2 keys"}
    rng = random.Random(rng_seed)
    sampled = []
    max_pairs = n * (n - 1) // 2
    n_pairs = min(n_pairs, max_pairs)
    seen = set()
    while len(sampled) < n_pairs:
        i = rng.randrange(n)
        j = rng.randrange(n)
        if i == j:
            continue
        key = (min(i, j), max(i, j))
        if key in seen:
            continue
        seen.add(key)
        sampled.append(_pair_distance_ecc(pts[i], pts[j]))
    arr = np.array(sampled, dtype=np.float64)
    # Normalize by curve order's magnitude so distances are scale-invariant
    # (not strictly necessary; just easier to compare across curves).
    return {
        "n_keys": n,
        "n_pairs_sampled": int(len(sampled)),
        "mean_distance_log10": float(np.log10(arr.mean()) if arr.mean() > 0 else 0),
        "stdev_distance_log10": float(np.log10(arr.std()) if arr.std() > 0 else 0),
        "min_distance": float(arr.min()),
        "max_distance": float(arr.max()),
        "n_zero_distance_pairs": int((arr == 0).sum()),
        "wall_seconds": round(time.monotonic() - t0, 3),
    }


# ---------------------------------------------------------------------------
# PQC: pairwise Hamming distance on raw pk bytes
# ---------------------------------------------------------------------------

def _load_pqc_pks(jsonl_path: Path) -> list[np.ndarray]:
    out = []
    for rec in iter_records(jsonl_path):
        out.append(np.frombuffer(bytes.fromhex(rec["pk_hex"]), dtype=np.uint8))
    return out


def pqc_pairwise_hamming(jsonl_path: Path, n_pairs: int = PAIR_SAMPLE_DEFAULT,
                          rng_seed: int = 0xCAFE) -> dict:
    t0 = time.monotonic()
    pks = _load_pqc_pks(jsonl_path)
    n = len(pks)
    if n < 2:
        return {"n_keys": n, "error": "need ≥2 keys"}
    rng = random.Random(rng_seed)
    sampled = []
    seen = set()
    max_pairs = n * (n - 1) // 2
    n_pairs = min(n_pairs, max_pairs)
    while len(sampled) < n_pairs:
        i, j = rng.randrange(n), rng.randrange(n)
        if i == j: continue
        key = (min(i, j), max(i, j))
        if key in seen: continue
        seen.add(key)
        a, b = pks[i], pks[j]
        if len(a) != len(b):
            continue  # shouldn't happen — all pks same length per algo
        # Per-bit Hamming distance, normalized to [0, 1]. Random baseline ≈ 0.5.
        xor = np.bitwise_xor(a, b)
        bits_diff = int(np.unpackbits(xor).sum())
        sampled.append(bits_diff / (len(a) * 8))
    arr = np.array(sampled, dtype=np.float64)
    pk_len = len(pks[0]) if pks else 0
    return {
        "n_keys": n,
        "pk_len_bytes": pk_len,
        "n_pairs_sampled": len(sampled),
        "mean_hamming_normalized": float(arr.mean()) if arr.size else None,
        "stdev_hamming_normalized": float(arr.std()) if arr.size else None,
        "min_hamming_normalized": float(arr.min()) if arr.size else None,
        "max_hamming_normalized": float(arr.max()) if arr.size else None,
        "n_identical_keys": int((arr == 0).sum()),
        "wall_seconds": round(time.monotonic() - t0, 3),
    }


# ---------------------------------------------------------------------------
# CLI / dispatcher
# ---------------------------------------------------------------------------

def analyze_cell(jsonl_path: Path, algorithm: str, source_id: str) -> dict:
    base = {
        "algorithm": algorithm,
        "source_id": source_id,
        "input": str(jsonl_path),
    }
    if algorithm == "RSA-2048":
        base["analysis"] = "batched_gcd"
        base.update(rsa_gcd_attack(jsonl_path))
    elif algorithm in ("ECDSA-secp256k1", "ECDH-P256"):
        base["analysis"] = "pairwise_euclidean_distance"
        base.update(ecc_pairwise_distance(jsonl_path))
    elif algorithm in ("ML-KEM-768", "ML-DSA-65", "Falcon-512", "SLH-DSA-SHAKE-128s"):
        base["analysis"] = "pairwise_hamming_distance"
        base.update(pqc_pairwise_hamming(jsonl_path))
    else:
        base["error"] = f"no D2 analysis registered for algorithm {algorithm!r}"
    return base


_NAME_RE = re.compile(
    r"^(?P<prefix>[a-zA-Z0-9.+\-_]+?)_(?P<source>"
    r"qrng|urandom|prng_short_seed|prng_biased|prng_fixed|prng_stuck)(_.*)?\.jsonl$"
)
_PREFIX_TO_ALG = {
    "rsa": "RSA-2048",
    "rsa_smoke": "RSA-2048",
    "ecdsa_keys": "ECDSA-secp256k1",
    "ecdh_keys": "ECDH-P256",
    "pqc_ML-KEM-768": "ML-KEM-768",
    "pqc_ML-DSA-65": "ML-DSA-65",
    "pqc_Falcon-512": "Falcon-512",
    "pqc_SLH-DSA-SHAKE-128s": "SLH-DSA-SHAKE-128s",
}


def _infer_alg_source(path: Path) -> Optional[tuple[str, str]]:
    m = _NAME_RE.match(path.name)
    if not m:
        return None
    prefix = m.group("prefix")
    source = m.group("source")
    alg = _PREFIX_TO_ALG.get(prefix)
    return (alg, source) if alg else None


def analyze_all(results_dir: Path, pattern: str = "*.jsonl") -> dict:
    cells = []
    for p in sorted(results_dir.glob(pattern)):
        match = _infer_alg_source(p)
        if not match:
            continue
        alg, src = match
        try:
            cells.append(analyze_cell(p, alg, src))
        except Exception as exc:
            cells.append({"algorithm": alg, "source_id": src, "input": str(p),
                          "error": str(exc)})
    return {"n_cells": len(cells), "cells": cells}


def _print_summary(report: dict) -> None:
    print(f"\n{'algorithm':<22} {'source':<18} {'analysis':<28} {'headline':<40}")
    print("-" * 110)
    for c in report["cells"]:
        a = c.get("analysis", "?")
        if a == "batched_gcd":
            head = (
                f"n={c.get('n_moduli', 0)}  shared_factor_keys={c.get('n_shared_factor_keys', 0)}  "
                f"recovered={c.get('n_distinct_recovered_factors', 0)}"
            )
        elif a == "pairwise_euclidean_distance":
            head = (
                f"n={c.get('n_keys', 0)}  pairs={c.get('n_pairs_sampled', 0)}  "
                f"mean_log10={c.get('mean_distance_log10', 0):.1f}  "
                f"zero_pairs={c.get('n_zero_distance_pairs', 0)}"
            )
        elif a == "pairwise_hamming_distance":
            mh = c.get('mean_hamming_normalized')
            head = (
                f"n={c.get('n_keys', 0)}  mean_h={(mh if mh is not None else 0):.3f}  "
                f"identical={c.get('n_identical_keys', 0)}"
            )
        else:
            head = c.get("error", "?")
        print(f"{c['algorithm']:<22} {c['source_id']:<18} {a:<28} {head:<40}")


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="D2 — cross-key population analysis (PRD §13.11)")
    p.add_argument("--algorithm")
    p.add_argument("--source")
    p.add_argument("--jsonl", type=Path)
    p.add_argument("--all", action="store_true")
    p.add_argument("--results_dir", type=Path, default=Path("/tmp"))
    p.add_argument("--pattern", default="*.jsonl")
    p.add_argument("--output", type=Path)
    args = p.parse_args(argv)

    if args.all:
        report = analyze_all(args.results_dir, args.pattern)
    else:
        if not (args.algorithm and args.source and args.jsonl):
            p.error("--algorithm, --source, --jsonl all required when --all is not set")
        report = {"n_cells": 1, "cells": [
            analyze_cell(args.jsonl, args.algorithm, args.source)
        ]}

    _print_summary(report)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2))
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
