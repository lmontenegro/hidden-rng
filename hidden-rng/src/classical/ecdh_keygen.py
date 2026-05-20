"""Module 4 — Static ECDH keypair generation on P-256 (PRD §13.7).

ECDH-static-key is a useful transitional algorithm for the paper: like ECDSA
the entropy goes into a scalar multiplication, but like the PQC algorithms
there is no per-operation leakage to recover from (no nonce stream). The
detection asymmetry should land somewhere in between.

Same pure-Python ``ecdsa`` library + entropy-callback injection as Module 3.
P-256 (NIST P-256 / secp256r1) per PRD §6.2 — note this is a different curve
from ECDSA's secp256k1.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Callable, Optional

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from ecdsa import NIST256p, SigningKey  # noqa: E402

from src.classical.rng_injection import CorpusEntropy  # noqa: E402

CURVE = NIST256p
CURVE_NAME = "P-256 / secp256r1"


def _entropy_cb(entropy: CorpusEntropy) -> Callable[[int], bytes]:
    return lambda n: entropy.get_bytes(n)


def generate_keypair(entropy: CorpusEntropy) -> SigningKey:
    """Generate one static ECDH-P-256 keypair from corpus entropy."""
    return SigningKey.generate(curve=CURVE, entropy=_entropy_cb(entropy))


def _keypair_record(sk: SigningKey, idx: int, source_id: str) -> dict:
    pt = sk.verifying_key.pubkey.point
    return {
        "i": idx,
        "source_id": source_id,
        "d_hex": format(sk.privkey.secret_multiplier, "x"),
        "x": int(pt.x()),
        "y": int(pt.y()),
    }


def verify_injection_via_fixed(corpus_dir: Path) -> dict:
    e1 = CorpusEntropy("prng_fixed", corpus_dir, start_offset=0)
    e2 = CorpusEntropy("prng_fixed", corpus_dir, start_offset=0)
    try:
        sk1 = generate_keypair(e1)
        sk2 = generate_keypair(e2)
    finally:
        e1.close()
        e2.close()
    d1 = sk1.privkey.secret_multiplier
    d2 = sk2.privkey.secret_multiplier
    works = (d1 == d2) and (e1.bytes_consumed == e2.bytes_consumed)
    return {
        "injection_works": works,
        "curve": CURVE_NAME,
        "d1_first16_hex": format(d1, "x")[:16],
        "d2_first16_hex": format(d2, "x")[:16],
        "bytes_consumed_1": e1.bytes_consumed,
        "bytes_consumed_2": e2.bytes_consumed,
        "verdict": (
            "ecdsa library entropy callback OK for P-256 — clean injection."
            if works
            else "INJECTION FAILED — keys differ from identical bytes."
        ),
    }


def run_keypair_campaign(
    source_id: str,
    n_keys: int,
    corpus_dir: Path,
    output_path: Path,
    progress_every: int = 500,
) -> dict:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    entropy = CorpusEntropy(source_id, corpus_dir)
    t0 = time.monotonic()
    with output_path.open("w") as out, entropy:
        for i in range(n_keys):
            sk = generate_keypair(entropy)
            out.write(json.dumps(_keypair_record(sk, i, source_id)) + "\n")
            if (i + 1) % progress_every == 0 or (i + 1) == n_keys:
                elapsed = time.monotonic() - t0
                rate = (i + 1) / elapsed if elapsed > 0 else 0.0
                print(
                    f"  [ecdh/{source_id}] {i + 1}/{n_keys}  "
                    f"{rate:.0f} keys/s  bytes_used={entropy.bytes_consumed}",
                    flush=True,
                )
        offset_after = entropy.commit()
    elapsed = time.monotonic() - t0
    return {
        "campaign": "ecdh_keys",
        "source_id": source_id,
        "curve": CURVE_NAME,
        "n_keys": n_keys,
        "wall_seconds": round(elapsed, 2),
        "keys_per_second": round(n_keys / elapsed, 1) if elapsed > 0 else None,
        "bytes_consumed": entropy.bytes_consumed,
        "corpus_offset_after": offset_after,
        "output_path": str(output_path),
    }


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Static ECDH P-256 keygen (PRD §13.7)")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--source")
    p.add_argument("--n_keys", type=int, default=100)
    p.add_argument("--corpus_dir", type=Path, default=_HIDDEN_RNG_ROOT / "corpus")
    p.add_argument("--output_path", type=Path, default=None)
    args = p.parse_args(argv)

    if args.verify:
        result = verify_injection_via_fixed(args.corpus_dir)
        print(json.dumps(result, indent=2))
        return 0 if result["injection_works"] else 2

    if not args.source:
        p.error("--source required unless --verify is set")

    out = args.output_path or (
        _HIDDEN_RNG_ROOT / "results" / f"ecdh_keys_{args.source}_{args.n_keys}.jsonl"
    )
    summary = run_keypair_campaign(args.source, args.n_keys, args.corpus_dir, out)
    print("\n" + json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
