"""Experiment A campaign runner.

Sweeps ``bias_bits × n_signatures × repetitions`` for MSB-biased nonces, plus
a QRNG control arm (``bias_bits=0``, larger signature counts). Each attack
re-generates a fresh ECDSA keypair, signs the required messages with the
target entropy source, and runs the HNP lattice attack.

Output layout (under ``results/experiment_a/``):

* ``runs.jsonl``         — one JSON line per attack, appended as runs complete
* ``summary.csv``        — aggregated success rate + median times per cell
* ``config.json``        — exact parameters used for the campaign

Seeds are deterministic: ``seed(arm, bias, n_sigs, rep)`` so a single cell
can be re-run for debugging. QRNG runs consume from the cached blob
sequentially (``CachedQRNGSource``), so reproducibility relies on the cache
contents being stable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import statistics
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from src.entropy.base import EntropySource
from src.entropy.biased_rng import MSBFixedNonceRNG
from src.entropy.seqrng_client import open_qrng_source
from src.experiment_a.ecdsa_signer import ECDSASigner, curve_word_bytes, get_curve
from src.experiment_a.hnp_attack import HNPResult, hnp_attack_msb

log = logging.getLogger("experiment_a.runner")

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CONFIG = _PROJECT_ROOT / "config" / "experiments.yaml"
_DEFAULT_RESULTS_DIR = _PROJECT_ROOT / "results" / "experiment_a"


_CURVE_ALIASES = {
    "secp256k1": "secp256k1",
    "SECP256k1": "secp256k1",
    "secp192r1": "secp192r1",
    "SECP192r1": "secp192r1",
    "NIST192p": "secp192r1",
}


def _normalize_curve(name: str) -> str:
    try:
        return _CURVE_ALIASES[name]
    except KeyError as exc:
        raise ValueError(f"Unknown curve '{name}'") from exc


def _derive_seed(arm: str, bias_bits: int, n_sigs: int, rep: int) -> int:
    """Stable 64-bit seed derived from the run coordinates."""
    raw = f"{arm}|bias={bias_bits}|sigs={n_sigs}|rep={rep}".encode()
    digest = hashlib.sha256(raw).digest()
    return int.from_bytes(digest[:8], "big")


@dataclass
class RunRecord:
    arm: str                 # "biased" or "qrng"
    entropy_source: str
    curve: str
    bias_bits: int
    n_sigs: int
    rep: int
    success: bool
    recovered_key_matches: bool
    bkz_block: Optional[int]
    bkz_blocks_tried: List[int]
    time_lll: float
    time_bkz_total: float
    time_total: float
    seed: int
    private_key_bits: int

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)


@dataclass
class CampaignConfig:
    curve: str
    bias_levels: List[int]
    n_sigs_list: List[int]
    repetitions: int
    qrng_n_sigs_list: List[int]
    qrng_repetitions: int
    bkz_block_sizes: Tuple[int, ...]
    message_size: int
    run_qrng: bool

    def to_dict(self) -> dict:
        return {
            "curve": self.curve,
            "bias_levels": list(self.bias_levels),
            "n_sigs_list": list(self.n_sigs_list),
            "repetitions": self.repetitions,
            "qrng_n_sigs_list": list(self.qrng_n_sigs_list),
            "qrng_repetitions": self.qrng_repetitions,
            "bkz_block_sizes": list(self.bkz_block_sizes),
            "message_size": self.message_size,
            "run_qrng": self.run_qrng,
        }

    @classmethod
    def from_yaml(
        cls,
        path: Path,
        curve: Optional[str] = None,
        overrides: Optional[dict] = None,
    ) -> "CampaignConfig":
        with path.open("r") as fh:
            raw = yaml.safe_load(fh)
        exp = raw["experiment_a"]
        curve_name = _normalize_curve(curve or exp["curves"]["validation"])
        cfg = cls(
            curve=curve_name,
            bias_levels=list(exp["bias_levels"]),
            n_sigs_list=list(exp["signature_counts"]),
            repetitions=int(exp["repetitions"]),
            qrng_n_sigs_list=list(exp["qrng_signature_counts"]),
            qrng_repetitions=int(exp["qrng_repetitions"]),
            bkz_block_sizes=(int(exp["bkz_block_size"]), 25, 30),
            message_size=int(exp["message_size"]),
            run_qrng=True,
        )
        if overrides:
            for k, v in overrides.items():
                if hasattr(cfg, k) and v is not None:
                    setattr(cfg, k, v)
        return cfg


def _messages_for(rep: int, n_sigs: int, size: int) -> List[bytes]:
    """Deterministic unique messages per (rep, index) — SHA-256 fed bytes."""
    base = f"rep={rep}|n={n_sigs}".encode()
    msgs: List[bytes] = []
    for i in range(n_sigs):
        h = hashlib.sha256(base + b"|i=" + str(i).encode()).digest()
        if size <= len(h):
            msgs.append(h[:size])
        else:
            msgs.append((h * ((size // len(h)) + 1))[:size])
    return msgs


def _run_single(
    arm: str,
    curve: str,
    bias_bits: int,
    n_sigs: int,
    rep: int,
    entropy: EntropySource,
    bkz_block_sizes: Tuple[int, ...],
    message_size: int,
) -> RunRecord:
    seed = _derive_seed(arm, bias_bits, n_sigs, rep)
    signer = ECDSASigner(
        curve_name=curve,
        entropy=entropy,
        keygen_entropy=MSBFixedNonceRNG(
            bias_bits=0,
            word_bytes=curve_word_bytes(get_curve(curve)),
            seed=seed ^ 0xA5A5_A5A5_A5A5_A5A5,
        ),
    )
    msgs = _messages_for(rep, n_sigs, message_size)
    t0 = time.perf_counter()
    sigs = signer.sign_many(msgs)
    result: HNPResult = hnp_attack_msb(
        sigs,
        signer.n,
        bias_bits=bias_bits,
        public_key_point=signer.public_key_point,
        generator=signer.generator,
        bkz_block_sizes=bkz_block_sizes,
    )
    t_total = time.perf_counter() - t0

    matches = bool(
        result.success and result.recovered_key == signer.private_key
    )
    return RunRecord(
        arm=arm,
        entropy_source=getattr(entropy, "name", type(entropy).__name__),
        curve=curve,
        bias_bits=bias_bits,
        n_sigs=n_sigs,
        rep=rep,
        success=bool(result.success),
        recovered_key_matches=matches,
        bkz_block=result.bkz_block,
        bkz_blocks_tried=list(result.bkz_blocks_tried),
        time_lll=float(result.time_lll),
        time_bkz_total=float(result.time_bkz_total),
        time_total=float(t_total),
        seed=seed,
        private_key_bits=signer.n.bit_length(),
    )


def _biased_entropy(bias_bits: int, word_bytes: int, seed: int) -> EntropySource:
    return MSBFixedNonceRNG(bias_bits=bias_bits, word_bytes=word_bytes, seed=seed)


def _iter_biased_cells(
    cfg: CampaignConfig,
) -> Iterable[Tuple[int, int, int]]:
    for bias in cfg.bias_levels:
        for n_sigs in cfg.n_sigs_list:
            for rep in range(cfg.repetitions):
                yield bias, n_sigs, rep


def _iter_qrng_cells(
    cfg: CampaignConfig,
) -> Iterable[Tuple[int, int]]:
    for n_sigs in cfg.qrng_n_sigs_list:
        for rep in range(cfg.qrng_repetitions):
            yield n_sigs, rep


def run_campaign(
    cfg: CampaignConfig,
    out_dir: Path,
    log_every: int = 5,
) -> List[RunRecord]:
    out_dir.mkdir(parents=True, exist_ok=True)
    runs_path = out_dir / "runs.jsonl"
    cfg_path = out_dir / "config.json"

    with cfg_path.open("w") as fh:
        json.dump(cfg.to_dict(), fh, indent=2, sort_keys=True)

    word_bytes = curve_word_bytes(get_curve(cfg.curve))
    records: List[RunRecord] = []

    biased_cells = list(_iter_biased_cells(cfg))
    qrng_cells = list(_iter_qrng_cells(cfg)) if cfg.run_qrng else []
    total = len(biased_cells) + len(qrng_cells)
    log.info(
        "campaign: curve=%s biased=%d qrng=%d total=%d bkz_blocks=%s",
        cfg.curve,
        len(biased_cells),
        len(qrng_cells),
        total,
        cfg.bkz_block_sizes,
    )

    runs_path.unlink(missing_ok=True)
    runs_fh = runs_path.open("w")

    t_start = time.perf_counter()
    try:
        idx = 0
        for bias, n_sigs, rep in biased_cells:
            idx += 1
            seed = _derive_seed("biased", bias, n_sigs, rep)
            entropy = _biased_entropy(bias, word_bytes, seed)
            rec = _run_single(
                arm="biased",
                curve=cfg.curve,
                bias_bits=bias,
                n_sigs=n_sigs,
                rep=rep,
                entropy=entropy,
                bkz_block_sizes=cfg.bkz_block_sizes,
                message_size=cfg.message_size,
            )
            records.append(rec)
            runs_fh.write(rec.to_json() + "\n")
            runs_fh.flush()
            if idx == 1 or idx % log_every == 0 or idx == total:
                log.info(
                    "[%d/%d] biased bias=%d n=%d rep=%d success=%s t=%.2fs",
                    idx,
                    total,
                    bias,
                    n_sigs,
                    rep,
                    rec.success,
                    rec.time_total,
                )

        if cfg.run_qrng and qrng_cells:
            qrng = open_qrng_source()
            try:
                for n_sigs, rep in qrng_cells:
                    idx += 1
                    rec = _run_single(
                        arm="qrng",
                        curve=cfg.curve,
                        bias_bits=0,
                        n_sigs=n_sigs,
                        rep=rep,
                        entropy=qrng,
                        bkz_block_sizes=cfg.bkz_block_sizes,
                        message_size=cfg.message_size,
                    )
                    records.append(rec)
                    runs_fh.write(rec.to_json() + "\n")
                    runs_fh.flush()
                    if idx == 1 or idx % log_every == 0 or idx == total:
                        log.info(
                            "[%d/%d] qrng n=%d rep=%d success=%s t=%.2fs",
                            idx,
                            total,
                            n_sigs,
                            rep,
                            rec.success,
                            rec.time_total,
                        )
            finally:
                qrng.close()
    finally:
        runs_fh.close()

    elapsed = time.perf_counter() - t_start
    log.info("campaign complete in %.1fs (%d runs)", elapsed, len(records))
    return records


def _median_or_none(xs: Sequence[float]) -> Optional[float]:
    return statistics.median(xs) if xs else None


def summarize(records: Sequence[RunRecord]) -> List[dict]:
    """Aggregate run records into one row per (arm, bias, n_sigs) cell."""
    buckets: Dict[Tuple[str, int, int], List[RunRecord]] = {}
    for rec in records:
        key = (rec.arm, rec.bias_bits, rec.n_sigs)
        buckets.setdefault(key, []).append(rec)

    rows: List[dict] = []
    for (arm, bias, n_sigs), runs in sorted(buckets.items()):
        successes = [r for r in runs if r.recovered_key_matches]
        rows.append(
            {
                "arm": arm,
                "bias_bits": bias,
                "n_sigs": n_sigs,
                "reps": len(runs),
                "successes": len(successes),
                "success_rate": len(successes) / len(runs),
                "median_time_total_s": _median_or_none([r.time_total for r in runs]),
                "median_time_lll_s": _median_or_none([r.time_lll for r in runs]),
                "median_time_bkz_s": _median_or_none([r.time_bkz_total for r in runs]),
                "median_time_success_s": _median_or_none(
                    [r.time_total for r in successes]
                ),
                "max_bkz_block_used": max(
                    [r.bkz_block for r in successes if r.bkz_block is not None],
                    default=None,
                ),
            }
        )
    return rows


def write_summary_csv(rows: Sequence[dict], path: Path) -> None:
    import csv

    if not rows:
        path.write_text("")
        return
    fields = list(rows[0].keys())
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for row in rows:
            w.writerow(row)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Experiment A campaign runner")
    parser.add_argument(
        "--config",
        type=Path,
        default=_DEFAULT_CONFIG,
        help="Path to experiments.yaml",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=_DEFAULT_RESULTS_DIR,
        help="Directory where runs.jsonl / summary.csv / config.json are written",
    )
    parser.add_argument(
        "--curve",
        type=str,
        default=None,
        help="Override the curve (default: experiments.yaml validation curve)",
    )
    parser.add_argument(
        "--bias-levels",
        type=int,
        nargs="+",
        default=None,
        help="Override bias levels (bits)",
    )
    parser.add_argument(
        "--n-sigs",
        type=int,
        nargs="+",
        default=None,
        help="Override signature counts for the biased arm",
    )
    parser.add_argument(
        "--reps",
        type=int,
        default=None,
        help="Override repetitions per cell (biased arm)",
    )
    parser.add_argument(
        "--qrng-n-sigs",
        type=int,
        nargs="+",
        default=None,
        help="Override signature counts for the QRNG control arm",
    )
    parser.add_argument(
        "--qrng-reps",
        type=int,
        default=None,
        help="Override repetitions for the QRNG control arm",
    )
    parser.add_argument(
        "--bkz-blocks",
        type=int,
        nargs="+",
        default=None,
        help="Override BKZ block-size escalation tuple (e.g. 20 25 30)",
    )
    parser.add_argument(
        "--no-qrng",
        action="store_true",
        help="Skip the QRNG control arm",
    )
    parser.add_argument(
        "--log-every",
        type=int,
        default=5,
        help="Log every N runs",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    overrides: dict = {}
    if args.bias_levels is not None:
        overrides["bias_levels"] = list(args.bias_levels)
    if args.n_sigs is not None:
        overrides["n_sigs_list"] = list(args.n_sigs)
    if args.reps is not None:
        overrides["repetitions"] = int(args.reps)
    if args.qrng_n_sigs is not None:
        overrides["qrng_n_sigs_list"] = list(args.qrng_n_sigs)
    if args.qrng_reps is not None:
        overrides["qrng_repetitions"] = int(args.qrng_reps)
    if args.bkz_blocks is not None:
        overrides["bkz_block_sizes"] = tuple(args.bkz_blocks)
    if args.no_qrng:
        overrides["run_qrng"] = False

    cfg = CampaignConfig.from_yaml(args.config, curve=args.curve, overrides=overrides)
    records = run_campaign(cfg, out_dir=args.out_dir, log_every=args.log_every)

    rows = summarize(records)
    write_summary_csv(rows, args.out_dir / "summary.csv")
    with (args.out_dir / "summary.json").open("w") as fh:
        json.dump(rows, fh, indent=2, sort_keys=True)

    log.info("wrote %s", args.out_dir / "summary.csv")
    log.info("wrote %s", args.out_dir / "summary.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
