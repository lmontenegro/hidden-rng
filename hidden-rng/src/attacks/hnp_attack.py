"""Module 9 — D3: HNP lattice attack on ECDSA secp256k1 (PRD §13.12).

Reads the per-key signature JSONL produced by Module 3
(``src/classical/ecdsa_keygen.py``), groups signatures by ``key_idx``, and
runs the Boneh-Venkatesan HNP lattice attack on each trial key.

Lattice (dimension ``N + 2``, K = 2^l) following the standard formulation:

    [ K*n   0     ...   0    0    0 ]
    [ 0     K*n   ...   0    0    0 ]
    [ ...                            ]
    [ 0     0     ...   K*n  0    0 ]
    [ K*t_1 K*t_2 ...   K*t_N 1   0 ]
    [ K*u_1 K*u_2 ...   K*u_N 0   n ]

with t_i = r_i * s_i^-1 mod n, u_i = h_i * s_i^-1 mod n. From the ECDSA
signing equation, k_i ≡ d * t_i + u_i mod n. A short lattice vector has
the shape (K*k_1, ..., K*k_N, d, n) up to sign, so the private key falls
out of the second-to-last entry of any reduced row whose last entry is
±n.

**PRD §13.12 open question.** Standard HNP exploits bit-level bias in the
nonce (top ``l`` MSBs known to be zero). Our nonces are rejection-sampled
uniformly from [1, n) (see ``ecdsa_keygen._draw_scalar``), so at any
hypothesised ``l > 0`` the lattice target is too large and the attack is
expected to return a *null*. That null is itself a paper result: it
demonstrates that the realistic short-seeded-AES-CTR failure mode does
not surface as classical MSB-bias HNP, and the actual recovery channel
is D5 seed enumeration on the nonce generator (see ``seed_enum.py``).

The module emits standard HNP results regardless and lets the aggregator
flag any non-null cell.

Usage:
    cd hidden-rng
    python -m src.attacks.hnp_attack --source urandom --N 200 \\
        --n_trials 2 --bias_bits 1 --skip_bkz
    python -m src.attacks.hnp_attack --source prng_short_seed --N 500 \\
        --n_trials 20 --bias_bits 1 2 3 \\
        --output results/detection/d3_hnp_prng_short_seed_N500.json
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import multiprocessing as _mp
import os
import statistics
import sys
import time
from pathlib import Path
from typing import Iterable, Optional

from fpylll import BKZ, LLL, IntegerMatrix

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

# secp256k1 curve order. Hardcoded so this module has no curve-library dep
# beyond fpylll. Matches ecdsa.SECP256k1.generator.order().
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

DEFAULT_BKZ_BLOCKS = (20, 25, 30)


# ---------------------------------------------------------------------------
# Lattice construction (Boneh-Venkatesan, MSB-bias formulation)
# ---------------------------------------------------------------------------

def build_bv_lattice(
    ts: list[int],
    us: list[int],
    n: int,
    bias_bits: int,
) -> IntegerMatrix:
    m = len(ts)
    K = 1 << bias_bits
    dim = m + 2
    modulus = K * n
    B = IntegerMatrix(dim, dim)
    for i in range(m):
        B[i, i] = modulus
    for i in range(m):
        B[m, i] = (K * ts[i]) % modulus
        B[m + 1, i] = (K * us[i]) % modulus
    B[m, m] = 1
    B[m + 1, m + 1] = n
    return B


def candidates_from_row(row: Iterable[int], n: int) -> list[int]:
    row = list(row)
    if len(row) < 2:
        return []
    last = row[-1]
    second_last = row[-2]
    out: list[int] = []
    for sign in (1, -1):
        if last * sign == n:
            cand = (second_last * sign) % n
            if cand != 0:
                out.append(cand)
    return out


def scan_for_key(B: IntegerMatrix, n: int, d_true: int) -> Optional[int]:
    for i in range(B.nrows):
        for cand in candidates_from_row(B[i], n):
            if cand == d_true:
                return cand
    return None


# ---------------------------------------------------------------------------
# Per-trial attack
# ---------------------------------------------------------------------------

def run_trial(
    sigs: list[dict],
    d_true: int,
    bias_bits: int,
    bkz_blocks: tuple[int, ...] = DEFAULT_BKZ_BLOCKS,
    n: int = SECP256K1_N,
) -> dict:
    """One HNP trial: build lattice, run LLL → BKZ escalation, return result."""
    ts: list[int] = []
    us: list[int] = []
    for sig in sigs:
        s_inv = pow(sig["s"], -1, n)
        ts.append((sig["r"] * s_inv) % n)
        us.append((sig["h"] * s_inv) % n)

    B = build_bv_lattice(ts, us, n, bias_bits)
    dim = B.nrows

    t0 = time.perf_counter()
    LLL.reduction(B)
    time_lll = time.perf_counter() - t0

    key = scan_for_key(B, n, d_true)
    if key is not None:
        return {
            "success": True,
            "stage": "LLL",
            "bkz_block": None,
            "bkz_blocks_tried": [],
            "time_lll": round(time_lll, 4),
            "time_bkz_total": 0.0,
            "lattice_dim": dim,
            "bias_bits": bias_bits,
        }

    tried: list[int] = []
    total_bkz = 0.0
    for block in bkz_blocks:
        if block >= dim:
            break
        tried.append(block)
        t0 = time.perf_counter()
        BKZ.reduction(B, BKZ.Param(block_size=block))
        total_bkz += time.perf_counter() - t0
        key = scan_for_key(B, n, d_true)
        if key is not None:
            return {
                "success": True,
                "stage": f"BKZ-{block}",
                "bkz_block": block,
                "bkz_blocks_tried": tried,
                "time_lll": round(time_lll, 4),
                "time_bkz_total": round(total_bkz, 4),
                "lattice_dim": dim,
                "bias_bits": bias_bits,
            }

    return {
        "success": False,
        "stage": None,
        "bkz_block": None,
        "bkz_blocks_tried": tried,
        "time_lll": round(time_lll, 4),
        "time_bkz_total": round(total_bkz, 4),
        "lattice_dim": dim,
        "bias_bits": bias_bits,
    }


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_sigs_by_key(path: Path) -> dict[int, list[dict]]:
    """Read an ecdsa_sigs_*.jsonl file and group by key_idx."""
    by_key: dict[int, list[dict]] = {}
    with path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            by_key.setdefault(row["key_idx"], []).append(row)
    for k in by_key:
        by_key[k].sort(key=lambda r: r["sig_idx"])
    return by_key


def sigs_path(base_dir: Path, source: str, n_sigs: int) -> Path:
    return base_dir / f"ecdsa_sigs_{source}_N{n_sigs}.jsonl"


# ---------------------------------------------------------------------------
# Checkpointing
#
# A cell's final JSON is only written after ALL its trials finish. The
# 2026-05-21 run lost ~11h of compute when the first cell was killed at
# 18/20 trials with nothing persisted. To make a cell resumable, each
# completed trial is appended durably to a ``.partial.jsonl`` sidecar as it
# finishes; on restart those trials are loaded and skipped. The sidecar is
# removed once the final JSON is written.
# ---------------------------------------------------------------------------

def checkpoint_path_for(target: Path) -> Path:
    """Partial-progress sidecar path for a cell's final JSON output."""
    return target.with_suffix(".partial.jsonl")


def _load_checkpoint(path: Optional[Path]) -> dict[tuple[int, int], dict]:
    """Map (bias_bits, key_idx) -> completed trial result from a sidecar."""
    done: dict[tuple[int, int], dict] = {}
    if path is None or not path.exists():
        return done
    with path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                # Tolerate a torn final line from a hard kill; that trial reruns.
                continue
            done[(rec["bias_bits"], rec["key_idx"])] = rec
    return done


def _append_checkpoint(path: Optional[Path], record: dict) -> None:
    """Durably append one completed trial result to the sidecar (fsync'd)."""
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(json.dumps(record) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


# ---------------------------------------------------------------------------
# Cell orchestration
# ---------------------------------------------------------------------------

def _trial_worker(args: tuple) -> dict:
    """Pickle-safe entry point for multiprocessing.Pool."""
    key_sigs, d_true, n_sigs, bias_bits, bkz_blocks, key_idx = args
    t0 = time.perf_counter()
    result = run_trial(
        key_sigs[:n_sigs],
        d_true,
        bias_bits=bias_bits,
        bkz_blocks=bkz_blocks,
    )
    result["wall_seconds"] = round(time.perf_counter() - t0, 4)
    result["key_idx"] = key_idx
    return result


def run_cell(
    source: str,
    n_sigs: int,
    n_trials: int,
    bias_bits_list: list[int],
    bkz_blocks: tuple[int, ...],
    base_dir: Path,
    n_workers: int = 1,
    checkpoint_path: Optional[Path] = None,
) -> dict:
    sigs_file = sigs_path(base_dir, source, n_sigs)
    by_key = load_sigs_by_key(sigs_file)
    key_indices = sorted(by_key)
    if len(key_indices) < n_trials:
        raise RuntimeError(
            f"only {len(key_indices)} keys in {sigs_file.name}, requested {n_trials} trials"
        )
    chosen = key_indices[:n_trials]

    done = _load_checkpoint(checkpoint_path)
    if done:
        print(
            f"  resume: {len(done)} trial(s) already done in {checkpoint_path.name}",
            flush=True,
        )

    def _emit(result: dict) -> None:
        # Persist before logging so a kill right after the print can't lose it.
        _append_checkpoint(checkpoint_path, result)
        print(
            f"  bias={result['bias_bits']}  key_idx={result['key_idx']}  "
            f"success={result['success']}  stage={result['stage']}  "
            f"wall={result['wall_seconds']}s",
            flush=True,
        )

    bias_cells: list[dict] = []
    for bias_bits in bias_bits_list:
        # Seed with any trials already completed for this bias (resume).
        trials: list[dict] = [
            done[(bias_bits, k)] for k in chosen if (bias_bits, k) in done
        ]

        worker_args = []
        for key_idx in chosen:
            if (bias_bits, key_idx) in done:
                continue
            sigs = by_key[key_idx]
            if len(sigs) < n_sigs:
                raise RuntimeError(
                    f"key {key_idx} has only {len(sigs)} sigs in {sigs_file.name}"
                )
            d_true = int(sigs[0]["d_hex"], 16)
            worker_args.append((sigs, d_true, n_sigs, bias_bits, bkz_blocks, key_idx))

        if n_workers <= 1:
            for arg in worker_args:
                result = _trial_worker(arg)
                trials.append(result)
                _emit(result)
        elif worker_args:
            with _mp.Pool(processes=n_workers) as pool:
                for result in pool.imap_unordered(_trial_worker, worker_args):
                    trials.append(result)
                    _emit(result)

        successes = [t for t in trials if t["success"]]
        wall_secs = [t["wall_seconds"] for t in trials]
        bias_cells.append({
            "bias_bits": bias_bits,
            "n_trials": len(trials),
            "n_successes": len(successes),
            "success_rate": len(successes) / len(trials),
            "wall_seconds_mean": float(statistics.mean(wall_secs)),
            "wall_seconds_stdev": (
                float(statistics.stdev(wall_secs)) if len(wall_secs) > 1 else 0.0
            ),
            "trials": trials,
        })

    return {
        "source": source,
        "N_sigs": n_sigs,
        "n_trials": n_trials,
        "bkz_blocks": list(bkz_blocks),
        "sigs_file": str(sigs_file),
        "bias_sweep": bias_cells,
    }


# ---------------------------------------------------------------------------
# Campaign driver
# ---------------------------------------------------------------------------

def _ts() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2))
    tmp.replace(path)


def run_campaign(
    sources: list[str],
    n_sigs_list: list[int],
    n_trials: int,
    bias_bits_list: list[int],
    bkz_blocks: tuple[int, ...],
    n_workers: int,
    base_dir: Path,
    output_dir: Path,
    resume: bool = True,
) -> None:
    grid = [(src, n) for src in sources for n in n_sigs_list]
    print(
        f"[{_ts()}] D3 campaign: {len(grid)} cells  "
        f"(sources={sources}, N_values={n_sigs_list}, n_trials={n_trials}, "
        f"bias_bits={bias_bits_list}, bkz_blocks={list(bkz_blocks)}, "
        f"n_workers={n_workers}, resume={resume})",
        flush=True,
    )
    campaign_t0 = time.perf_counter()
    completed = 0
    skipped = 0
    for source, n_sigs in grid:
        target = output_dir / f"d3_hnp_{source}_N{n_sigs}.json"
        if resume and target.exists():
            print(f"[{_ts()}] SKIP  {target.name} (exists)", flush=True)
            skipped += 1
            continue

        cell_t0 = time.perf_counter()
        print(f"[{_ts()}] CELL  source={source} N={n_sigs}  starting", flush=True)
        ckpt = checkpoint_path_for(target)
        cell = run_cell(
            source=source,
            n_sigs=n_sigs,
            n_trials=n_trials,
            bias_bits_list=bias_bits_list,
            bkz_blocks=bkz_blocks,
            base_dir=base_dir,
            n_workers=n_workers,
            checkpoint_path=ckpt,
        )
        cell["wall_seconds_total"] = round(time.perf_counter() - cell_t0, 4)
        _atomic_write_json(target, cell)
        ckpt.unlink(missing_ok=True)

        summary = "  ".join(
            f"bias={b['bias_bits']} {b['n_successes']}/{b['n_trials']}"
            for b in cell["bias_sweep"]
        )
        print(
            f"[{_ts()}] DONE  {target.name}  "
            f"wall={cell['wall_seconds_total']:.1f}s  {summary}",
            flush=True,
        )
        completed += 1

    elapsed = time.perf_counter() - campaign_t0
    print(
        f"[{_ts()}] CAMPAIGN COMPLETE  "
        f"completed={completed}  skipped={skipped}  total_wall={elapsed:.1f}s",
        flush=True,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

KNOWN_SOURCES = (
    "urandom",
    "qrng",
    "prng_biased",
    "prng_stuck",
    "prng_short_seed",
    "prng_fixed",
)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="D3 — HNP lattice attack on ECDSA (PRD §13.12)")
    p.add_argument("--source", choices=KNOWN_SOURCES,
                   help="Single-cell mode: source. Ignored in --campaign mode.")
    p.add_argument("--N", type=int, default=200,
                   help="Single-cell mode: signatures per key. Ignored in --campaign mode.")
    p.add_argument("--n_trials", type=int, default=20,
                   help="Number of distinct keys to attack per cell.")
    p.add_argument("--bias_bits", type=int, nargs="+", default=[1],
                   help="Hypothesised MSB-zero bits on the nonce. Sweep multiple values.")
    p.add_argument("--bkz_blocks", type=int, nargs="*", default=list(DEFAULT_BKZ_BLOCKS),
                   help="BKZ block sizes to escalate through after LLL.")
    p.add_argument("--skip_bkz", action="store_true",
                   help="Run LLL only (smoke testing).")
    p.add_argument("--results_dir", type=Path,
                   default=_HIDDEN_RNG_ROOT / "results",
                   help="Directory containing ecdsa_sigs_*.jsonl files.")
    p.add_argument("--output", type=Path, default=None,
                   help="Single-cell output JSON. Defaults to results/detection/d3_hnp_{source}_N{N}.json")
    p.add_argument("--n_workers", type=int,
                   default=min(20, os.cpu_count() or 1),
                   help="Process-pool workers per cell (trial-level parallelism).")
    # Campaign mode
    p.add_argument("--campaign", action="store_true",
                   help="Run the full PRD §6.4 grid: sources × N_values × n_trials.")
    p.add_argument("--sources", choices=KNOWN_SOURCES, nargs="+",
                   default=list(KNOWN_SOURCES),
                   help="Campaign mode: sources to run.")
    p.add_argument("--N_values", type=int, nargs="+",
                   default=[200, 300, 500, 1000],
                   help="Campaign mode: signature counts to run.")
    p.add_argument("--no_resume", action="store_true",
                   help="Campaign mode: re-run cells even if output JSON exists.")
    args = p.parse_args(argv)

    bkz_blocks: tuple[int, ...] = tuple() if args.skip_bkz else tuple(args.bkz_blocks)
    output_dir = _HIDDEN_RNG_ROOT / "results" / "detection"

    if args.campaign:
        run_campaign(
            sources=args.sources,
            n_sigs_list=args.N_values,
            n_trials=args.n_trials,
            bias_bits_list=args.bias_bits,
            bkz_blocks=bkz_blocks,
            n_workers=args.n_workers,
            base_dir=args.results_dir,
            output_dir=output_dir,
            resume=not args.no_resume,
        )
        return 0

    if not args.source:
        p.error("--source required unless --campaign is set")

    print(
        f"D3 cell: source={args.source}  N={args.N}  "
        f"n_trials={args.n_trials}  bias_bits={args.bias_bits}  "
        f"bkz_blocks={list(bkz_blocks)}  n_workers={args.n_workers}",
        flush=True,
    )
    out_path = args.output or (
        output_dir / f"d3_hnp_{args.source}_N{args.N}.json"
    )
    ckpt = checkpoint_path_for(out_path)
    t0 = time.perf_counter()
    cell = run_cell(
        source=args.source,
        n_sigs=args.N,
        n_trials=args.n_trials,
        bias_bits_list=args.bias_bits,
        bkz_blocks=bkz_blocks,
        base_dir=args.results_dir,
        n_workers=args.n_workers,
        checkpoint_path=ckpt,
    )
    cell["wall_seconds_total"] = round(time.perf_counter() - t0, 4)

    print("\nCell summary:")
    for b in cell["bias_sweep"]:
        print(
            f"  bias={b['bias_bits']}  "
            f"successes={b['n_successes']}/{b['n_trials']}  "
            f"rate={b['success_rate']:.2f}  "
            f"mean_wall={b['wall_seconds_mean']:.2f}s"
        )

    _atomic_write_json(out_path, cell)
    ckpt.unlink(missing_ok=True)
    print(f"\nWrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
