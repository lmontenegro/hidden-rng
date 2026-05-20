"""Module 0b — pre-generate the entropy corpus (PRD §13.3).

Writes ``corpus/{source_id}.bin`` for each of the six sources, with metadata
sidecar ``corpus/{source_id}.meta.json`` and consumption-offset tracking at
``corpus/{source_id}.offset.json``.

Usage:
    python -m src.entropy.generate_corpus --all_sources --size_mb 10
    python -m src.entropy.generate_corpus --source qrng --size_mb 500
    python -m src.entropy.generate_corpus --all_sources --size_mb 500 \
        --output_dir corpus --qrng_delay_ms 100

All downstream modules read from ``corpus_reader(source_id, offset, n_bytes)``
rather than calling the live sources directly. This guarantees:
  - reproducibility (every experiment uses the same bits),
  - independence from API availability,
  - external verifiability (reviewers can run their own test batteries on the
    archived .bin files).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Make ``src.entropy.sources`` importable when running as a module from the
# hidden-rng/ root via ``python -m src.entropy.generate_corpus``.
_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

# Load .env from the parent repo (where SEQRNG_TOKEN lives).
try:
    from dotenv import load_dotenv
    for candidate in (_HIDDEN_RNG_ROOT / ".env", _HIDDEN_RNG_ROOT.parent / ".env"):
        if candidate.exists():
            load_dotenv(candidate)
            break
except ImportError:
    pass  # dotenv is optional; env vars may be set externally

from src.entropy.sources import (  # noqa: E402  -- sys.path must be set first
    ALL_SOURCE_IDS,
    QRNGSource,
    make_source,
)

CHUNK_BYTES = 1024 * 1024  # 1 MB streaming chunk
_BYTES_PER_MB = 1024 * 1024


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_BYTES), b""):
            h.update(chunk)
    return h.hexdigest()


def _sources_module_version() -> str:
    sources_path = _THIS.parent / "sources.py"
    return hashlib.sha256(sources_path.read_bytes()).hexdigest()


def generate_one(
    source_id: str,
    output_dir: Path,
    size_bytes: int,
    qrng_delay_ms: int = 100,
) -> dict:
    """Write ``size_bytes`` from ``source_id`` to ``output_dir/{source_id}.bin``.

    Returns the metadata dict that was written to the sidecar.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    bin_path = output_dir / f"{source_id}.bin"
    meta_path = output_dir / f"{source_id}.meta.json"

    if source_id == "qrng":
        source = QRNGSource(delay_ms=qrng_delay_ms)
    else:
        source = make_source(source_id)

    t0 = time.monotonic()
    written = 0
    last_logged_mb = 0
    with bin_path.open("wb") as fh:
        while written < size_bytes:
            n = min(CHUNK_BYTES, size_bytes - written)
            buf = source.get_bytes(n)
            if len(buf) != n:
                raise RuntimeError(
                    f"{source_id}: requested {n} bytes, got {len(buf)}"
                )
            fh.write(buf)
            written += n
            written_mb = written // _BYTES_PER_MB
            if written_mb - last_logged_mb >= 50 or written == size_bytes:
                elapsed = time.monotonic() - t0
                rate = written / elapsed if elapsed > 0 else 0.0
                remaining = (size_bytes - written) / rate if rate > 0 else 0.0
                print(
                    f"  [{source_id}] {written_mb:>4d}/{size_bytes // _BYTES_PER_MB} MB"
                    f"  ({100.0 * written / size_bytes:5.1f}%)"
                    f"  rate={rate / _BYTES_PER_MB:.1f} MB/s"
                    f"  eta={remaining:.0f}s",
                    flush=True,
                )
                last_logged_mb = written_mb
    elapsed = time.monotonic() - t0
    sha = _sha256_file(bin_path)

    meta = {
        "source_id": source_id,
        "size_bytes": size_bytes,
        "sha256": sha,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python_version": sys.version.split()[0],
        "sources_module_version": _sources_module_version(),
        "seed_value": getattr(source, "seed_value", None),
        "generation_seconds": round(elapsed, 2),
    }
    if source_id == "qrng":
        meta["qrng_api_calls"] = getattr(source, "api_calls", None)
        meta["qrng_delay_ms"] = qrng_delay_ms

    meta_path.write_text(json.dumps(meta, indent=2) + "\n")

    # Reset offset tracker on (re)generation.
    offset_path = output_dir / f"{source_id}.offset.json"
    offset_path.write_text(json.dumps({"source_id": source_id, "offset": 0}) + "\n")

    return meta


def corpus_reader(source_id: str, offset: int, n_bytes: int, corpus_dir: Path) -> bytes:
    """Read ``n_bytes`` from ``corpus/{source_id}.bin`` at ``offset``.

    All key generation modules use this rather than calling sources directly.
    The caller is responsible for advancing the persisted offset via
    ``advance_offset`` after consuming the returned bytes.
    """
    bin_path = corpus_dir / f"{source_id}.bin"
    with bin_path.open("rb") as fh:
        fh.seek(offset)
        data = fh.read(n_bytes)
    if len(data) < n_bytes:
        raise RuntimeError(
            f"{source_id}: corpus underflow at offset {offset}, "
            f"requested {n_bytes} bytes, got {len(data)} (file ends)"
        )
    return data


def current_offset(source_id: str, corpus_dir: Path) -> int:
    p = corpus_dir / f"{source_id}.offset.json"
    if not p.exists():
        return 0
    return int(json.loads(p.read_text())["offset"])


def advance_offset(source_id: str, n_bytes: int, corpus_dir: Path) -> int:
    """Advance the persisted byte offset for ``source_id`` by ``n_bytes``. Returns new offset."""
    p = corpus_dir / f"{source_id}.offset.json"
    cur = current_offset(source_id, corpus_dir)
    new = cur + n_bytes
    p.write_text(json.dumps({"source_id": source_id, "offset": new}) + "\n")
    return new


def _print_summary(metas: list[dict]) -> None:
    print("\n" + "=" * 78)
    print(f"{'source_id':<18} {'size_MB':>8} {'sha256[:16]':<18} {'seconds':>9}")
    print("-" * 78)
    for m in metas:
        print(
            f"{m['source_id']:<18} {m['size_bytes'] // _BYTES_PER_MB:>8d} "
            f"{m['sha256'][:16]:<18} {m['generation_seconds']:>9.2f}"
        )
    print("=" * 78)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(
        description="Pre-generate the entropy corpus (PRD §13.3)."
    )
    p.add_argument(
        "--size_mb",
        type=int,
        default=500,
        help="Bytes per source, in MB. Default 500 (production). Use 10 for smoke tests.",
    )
    p.add_argument(
        "--source",
        choices=ALL_SOURCE_IDS,
        help="Generate one source only. Mutually exclusive with --all_sources.",
    )
    p.add_argument(
        "--all_sources",
        action="store_true",
        help="Generate every source listed in ALL_SOURCE_IDS.",
    )
    p.add_argument(
        "--output_dir",
        type=Path,
        default=_HIDDEN_RNG_ROOT / "corpus",
        help="Destination directory. Default: hidden-rng/corpus/.",
    )
    p.add_argument(
        "--qrng_delay_ms",
        type=int,
        default=100,
        help="Inter-call delay for SeQRNG (rate-limit). Default 100 ms.",
    )
    args = p.parse_args(argv)

    if bool(args.source) == bool(args.all_sources):
        p.error("specify exactly one of --source / --all_sources")

    targets = ALL_SOURCE_IDS if args.all_sources else (args.source,)
    size_bytes = args.size_mb * _BYTES_PER_MB
    print(
        f"Generating corpus: {len(targets)} source(s) × {args.size_mb} MB "
        f"into {args.output_dir}"
    )

    metas: list[dict] = []
    for source_id in targets:
        print(f"\n--- {source_id} ---", flush=True)
        meta = generate_one(
            source_id=source_id,
            output_dir=args.output_dir,
            size_bytes=size_bytes,
            qrng_delay_ms=args.qrng_delay_ms,
        )
        metas.append(meta)

    _print_summary(metas)
    return 0


if __name__ == "__main__":
    sys.exit(main())
