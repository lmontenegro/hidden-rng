"""Phase 6.1 runner — sweep seed-enumeration attack across ``seed_bits``.

Drives :func:`recover_seed_parallel` across a configurable ``seed_bits`` sweep
with multiple reps per size, emitting incremental JSONL + a final CSV. The
JSONL is append-only so the sweep is resumable: an interrupted run can be
relaunched with ``--resume`` and it will skip cells already present.

Defaults match the Phase 6 plan: ``{16, 20, 24, 28, 32}`` × 3 reps on
ML-KEM-768, 8 P-workers (M4 Pro).

Usage:
    .venv/bin/python -m src.experiment_b.seed_enumeration_runner \\
        --out-dir results/experiment_b \\
        --seed-bits 16 20 24 28

    # Overnight full sweep including 32 bits:
    nohup .venv/bin/python -m src.experiment_b.seed_enumeration_runner \\
        > results/experiment_b/seed_enumeration.log 2>&1 &
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set, Tuple

from src.entropy.biased_rng import ShortSeedAESCTR
from src.experiment_b.pqc_keygen import kem_keypair, sig_keypair, use_entropy
from src.experiment_b.seed_enumeration import (
    RecoveryResult,
    recover_seed_parallel,
)

log = logging.getLogger("seed_enum_runner")

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_OUT_DIR = _PROJECT_ROOT / "results" / "experiment_b"
_DEFAULT_SEED_BITS = (16, 20, 24, 28, 32)
_DEFAULT_REPS = 3


@dataclass
class SweepCell:
    seed_bits: int
    rep: int
    algorithm: str
    secret_seed: int
    wall_time_s: float
    keygens_attempted: int
    keygens_per_s: float
    n_workers: int
    recovered: bool
    match: bool  # recovered seed == secret_seed


def derive_secret_seed(seed_bits: int, rep: int, algorithm: str) -> int:
    """Reproducible secret per (seed_bits, rep, algorithm) via SHA-256."""
    tag = f"phase6_exp_b|{algorithm}|{seed_bits}|{rep}".encode()
    digest = hashlib.sha256(tag).digest()
    return int.from_bytes(digest[:8], "big") & ((1 << seed_bits) - 1)


def build_target_pk(seed_bits: int, secret_seed: int, algorithm: str) -> bytes:
    keygen = kem_keypair if algorithm.upper().startswith("ML-KEM") else sig_keypair
    with use_entropy(ShortSeedAESCTR(seed_bits=seed_bits, seed=secret_seed)):
        pk, _ = keygen(algorithm)
    return pk


def load_completed(jsonl_path: Path) -> Set[Tuple[int, int, str]]:
    """Read existing JSONL to discover (seed_bits, rep, algorithm) cells done."""
    completed: Set[Tuple[int, int, str]] = set()
    if not jsonl_path.exists():
        return completed
    with jsonl_path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                completed.add((row["seed_bits"], row["rep"], row["algorithm"]))
            except (json.JSONDecodeError, KeyError):
                continue
    return completed


def run_sweep(
    out_dir: Path,
    seed_bits_list: Sequence[int],
    reps: int,
    algorithms: Sequence[str],
    n_workers: int,
    chunk_size: int,
    resume: bool,
) -> List[SweepCell]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl = out_dir / "seed_enumeration.jsonl"
    csv_path = out_dir / "seed_enumeration.csv"

    completed = load_completed(jsonl) if resume else set()
    if completed:
        log.info("resume: %d cells already present in %s", len(completed), jsonl)

    rows: List[SweepCell] = []
    t_start = time.perf_counter()

    for algorithm in algorithms:
        for seed_bits in seed_bits_list:
            for rep in range(reps):
                if (seed_bits, rep, algorithm) in completed:
                    log.info("skip %s seed_bits=%d rep=%d (done)", algorithm, seed_bits, rep)
                    continue
                secret = derive_secret_seed(seed_bits, rep, algorithm)
                log.info(
                    "run %s seed_bits=%d rep=%d secret=%d workers=%d",
                    algorithm, seed_bits, rep, secret, n_workers,
                )
                pk_target = build_target_pk(seed_bits, secret, algorithm)
                result = recover_seed_parallel(
                    pk_target,
                    seed_bits=seed_bits,
                    algorithm=algorithm,
                    n_workers=n_workers,
                    chunk_size=chunk_size,
                )
                cell = SweepCell(
                    seed_bits=seed_bits,
                    rep=rep,
                    algorithm=algorithm,
                    secret_seed=secret,
                    wall_time_s=result.wall_time_s,
                    keygens_attempted=result.keygens_attempted,
                    keygens_per_s=result.keygens_per_s,
                    n_workers=n_workers,
                    recovered=result.seed is not None,
                    match=(result.seed == secret),
                )
                rows.append(cell)
                _append_jsonl(jsonl, cell)
                log.info(
                    "  → recovered=%s wall=%.2fs throughput=%.0f keygens/s",
                    cell.match, cell.wall_time_s, cell.keygens_per_s,
                )
                if not cell.match:
                    log.error(
                        "MISMATCH for seed_bits=%d rep=%d: expected %d got %s",
                        seed_bits, rep, secret, result.seed,
                    )

    _write_csv(csv_path, jsonl)
    log.info("sweep total wall-time: %.1fs", time.perf_counter() - t_start)
    log.info("wrote %s and %s", jsonl, csv_path)
    return rows


def _append_jsonl(path: Path, cell: SweepCell) -> None:
    with path.open("a") as f:
        f.write(json.dumps(asdict(cell)) + "\n")


def _write_csv(csv_path: Path, jsonl_path: Path) -> None:
    """Regenerate CSV from the canonical JSONL so resume is consistent."""
    if not jsonl_path.exists():
        return
    fieldnames = [
        "seed_bits", "rep", "algorithm", "secret_seed",
        "wall_time_s", "keygens_attempted", "keygens_per_s",
        "n_workers", "recovered", "match",
    ]
    with jsonl_path.open() as fin, csv_path.open("w", newline="") as fout:
        writer = csv.DictWriter(fout, fieldnames=fieldnames)
        writer.writeheader()
        for line in fin:
            line = line.strip()
            if not line:
                continue
            writer.writerow(json.loads(line))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Seed-enumeration sweep (Phase 6.1)")
    parser.add_argument("--out-dir", type=Path, default=_DEFAULT_OUT_DIR)
    parser.add_argument(
        "--seed-bits", type=int, nargs="+", default=list(_DEFAULT_SEED_BITS),
        help=f"Seed sizes to enumerate (default: {list(_DEFAULT_SEED_BITS)})",
    )
    parser.add_argument("--reps", type=int, default=_DEFAULT_REPS)
    parser.add_argument(
        "--algorithms", nargs="+", default=["ML-KEM-768"],
        help="PQC algorithms (default: ML-KEM-768 only; ML-DSA-87 available)",
    )
    parser.add_argument("--n-workers", type=int, default=8)
    parser.add_argument("--chunk-size", type=int, default=1 << 14)
    parser.add_argument("--resume", action="store_true",
                        help="Skip (seed_bits, rep, algorithm) cells already present in JSONL")
    args = parser.parse_args(argv)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(args.out_dir / "seed_enumeration.log", mode="a"),
        ],
    )

    run_sweep(
        out_dir=args.out_dir,
        seed_bits_list=args.seed_bits,
        reps=args.reps,
        algorithms=args.algorithms,
        n_workers=args.n_workers,
        chunk_size=args.chunk_size,
        resume=args.resume,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
