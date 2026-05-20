"""Heninger-style multi-device RSA attack (PRD §13.11.1).

Model: M independent "devices" each ship with their own random s-bit seed.
Each device generates ONE RSA keypair from a fresh ``SeededAESCTR(seed, s)``
keystream. Run batched product-tree GCD across all M moduli.

When the seed space 2^s is comparable to or smaller than M, birthday
collisions cause full-key collisions (different devices, same seed → same
key) which GCD trivially finds. When 2^s >> M, the expected number of
shared-prime collisions on this single-phase model is essentially zero —
the headline Heninger 2012 attack relies on a more nuanced two-phase boot
entropy starvation pattern that this experimental wrapper does not yet
simulate (see PRD §13.11.1 note on "overlapping seed orbits").

Output JSONL has one record per device:
  {device_id, seed_hex, seed_bits, n_hex, p_hex, q_hex, e}
plus a separate ``_summary.json`` with the batched-GCD results.

Usage:
    cd hidden-rng
    python -m src.attacks.multi_device_rsa --s 16 --n_devices 1000 \\
        --output_dir results/multi_device_rsa/
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path
from typing import Optional

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from Crypto.PublicKey import RSA as _PCD_RSA  # noqa: E402

from src.attacks.seed_enum import SeededAESCTR  # noqa: E402
from src.detection.cross_key import _batch_gcd  # noqa: E402

RSA_BITS = 2048
RSA_E = 65537


def _generate_one_device(seed: int, seed_bits: int) -> dict:
    """Generate one RSA-2048 keypair from a SeededAESCTR(seed, seed_bits) stream."""
    stream = SeededAESCTR(seed, seed_bits)
    key = _PCD_RSA.generate(RSA_BITS, randfunc=stream.get_bytes, e=RSA_E)
    n, p, q = int(key.n), int(key.p), int(key.q)
    byte_len = max(1, (seed_bits + 7) // 8)
    return {
        "seed_hex": seed.to_bytes(byte_len, "big").hex(),
        "seed_int": seed,
        "seed_bits": seed_bits,
        "n_hex": format(n, "x"),
        "p_hex": format(p, "x"),
        "q_hex": format(q, "x"),
        "e": RSA_E,
        "bytes_consumed": stream.bytes_consumed,
    }


def run_multi_device(s_bits: int, n_devices: int, output_path: Path,
                     progress_every: int = 50) -> dict:
    """Generate ``n_devices`` independent RSA keypairs, each from an s-bit seed."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    space = 1 << s_bits
    t0 = time.monotonic()
    with output_path.open("w") as out:
        for i in range(n_devices):
            seed = secrets.randbelow(space)
            rec = _generate_one_device(seed, s_bits)
            rec["device_id"] = i
            out.write(json.dumps(rec) + "\n")
            if (i + 1) % progress_every == 0 or (i + 1) == n_devices:
                elapsed = time.monotonic() - t0
                rate = (i + 1) / elapsed if elapsed > 0 else 0.0
                print(f"  s={s_bits} device {i + 1}/{n_devices}  "
                      f"{rate:.2f} keys/s  elapsed={elapsed:.0f}s", flush=True)
    elapsed = time.monotonic() - t0
    return {
        "s_bits": s_bits,
        "n_devices": n_devices,
        "wall_seconds": round(elapsed, 2),
        "output_path": str(output_path),
    }


def gcd_attack_population(jsonl_path: Path) -> dict:
    """Batched product-tree GCD over all moduli in the multi-device JSONL."""
    t0 = time.monotonic()
    records = []
    with jsonl_path.open() as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    moduli = [int(r["n_hex"], 16) for r in records]
    n = len(moduli)
    if n < 2:
        return {"n_moduli": n, "error": "need ≥2"}

    # Full-key collision detection — exact equality of moduli
    seen = {}
    full_key_pairs = 0
    seed_pairs_sharing_n = 0
    for i, m in enumerate(moduli):
        if m in seen:
            full_key_pairs += 1
            if records[i]["seed_int"] == records[seen[m]]["seed_int"]:
                seed_pairs_sharing_n += 1
        else:
            seen[m] = i

    # Batched GCD — finds shared-factor pairs even without full-key collisions
    gcds = _batch_gcd(moduli)
    shared_factor_idx = [i for i, g in enumerate(gcds) if g > 1 and g < moduli[i]]
    recovered_factors = sorted(set(gcds[i] for i in shared_factor_idx))

    return {
        "n_moduli": n,
        "n_full_key_collision_pairs": full_key_pairs,
        "n_collision_pairs_from_shared_seed": seed_pairs_sharing_n,
        "n_shared_factor_keys": len(shared_factor_idx),
        "n_distinct_recovered_factors": len(recovered_factors),
        "first_5_recovered_factors_hex": [format(p, "x")[:32] for p in recovered_factors[:5]],
        "wall_seconds": round(time.monotonic() - t0, 3),
    }


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Heninger-style multi-device RSA (PRD §13.11.1)")
    p.add_argument("--s", type=int, required=True, help="Per-device seed size in bits.")
    p.add_argument("--n_devices", type=int, default=1000)
    p.add_argument("--output_dir", type=Path,
                   default=_HIDDEN_RNG_ROOT / "results" / "multi_device_rsa")
    p.add_argument("--skip_generate", action="store_true",
                   help="Reuse existing JSONL instead of regenerating.")
    args = p.parse_args(argv)

    out_jsonl = args.output_dir / f"mdrsa_s{args.s}_n{args.n_devices}.jsonl"
    summary_path = args.output_dir / f"mdrsa_s{args.s}_n{args.n_devices}_summary.json"

    if not args.skip_generate:
        print(f"=== Generate {args.n_devices} devices, s={args.s} bits ===", flush=True)
        gen_summary = run_multi_device(args.s, args.n_devices, out_jsonl)
        print(json.dumps(gen_summary, indent=2))
    else:
        print(f"[skip-gen] using existing {out_jsonl}")

    print(f"=== Batched GCD ===", flush=True)
    attack = gcd_attack_population(out_jsonl)
    print(json.dumps(attack, indent=2))

    summary_path.write_text(json.dumps({
        "s_bits": args.s,
        "n_devices": args.n_devices,
        "input": str(out_jsonl),
        "attack": attack,
    }, indent=2))
    print(f"\nWrote {summary_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
