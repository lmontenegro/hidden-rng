"""Module 3 — ECDSA keypair + signature generation on secp256k1 (PRD §13.6).

Uses the pure-Python ``ecdsa`` library, which accepts an explicit ``entropy``
callable for both key generation and signature nonce drawing. This is the
same "clean injection" reason we pivoted RSA to pycryptodome: the
``cryptography`` library's secp256k1 path goes through OpenSSL and bypasses
Python-level hooks (verified empirically in rsa_keygen.py).

Two campaigns per PRD §13.6:

- **Keypair campaign**: ``--keys-campaign``. 10k keypairs per source. Stores
  public key (x, y) coords.

- **Signature campaign**: ``--sigs-campaign``. Per (source, N) cell: 50
  independent private keys (long-term key from urandom — strong), N sigs per
  key drawing per-nonce bytes from the source under test. Models a realistic
  failure: good keygen, degraded nonce RNG.

Usage:
    cd hidden-rng
    python -m src.classical.ecdsa_keygen --verify
    python -m src.classical.ecdsa_keygen --source urandom --n_keys 100 --keys-campaign
    python -m src.classical.ecdsa_keygen --source prng_short_seed \\
        --n_keys 5 --n_sigs 200 --sigs-campaign
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Callable, Optional

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from ecdsa import SECP256k1, SigningKey  # noqa: E402
from ecdsa.numbertheory import inverse_mod  # noqa: E402

from src.classical.rng_injection import CorpusEntropy  # noqa: E402

CURVE = SECP256k1
CURVE_ORDER = CURVE.generator.order()
CURVE_NAME = "secp256k1"
SCALAR_BYTES = (CURVE_ORDER.bit_length() + 7) // 8  # 32 for secp256k1


def _entropy_cb(entropy: CorpusEntropy) -> Callable[[int], bytes]:
    """Wrap a CorpusEntropy so it matches the ecdsa library's entropy callable signature."""
    return lambda n: entropy.get_bytes(n)


def _draw_scalar(entropy: CorpusEntropy) -> int:
    """Rejection-sample a scalar k ∈ [1, CURVE_ORDER) from entropy bytes."""
    while True:
        buf = entropy.get_bytes(SCALAR_BYTES)
        k = int.from_bytes(buf, "big")
        if 1 <= k < CURVE_ORDER:
            return k


def _sign_with_explicit_nonce(privkey_int: int, msg: bytes, nonce: int) -> dict:
    """Manual ECDSA sign with caller-supplied nonce. Returns {r, s, h}.

    We do this manually (rather than via SigningKey.sign) so we have explicit
    control over the per-signature nonce — the entropy source under test
    governs it byte-for-byte.
    """
    n = CURVE_ORDER
    G = CURVE.generator
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    # ecdsa spec: truncate z to curve order bit length
    if z.bit_length() > n.bit_length():
        z >>= z.bit_length() - n.bit_length()
    R = nonce * G
    r = R.x() % n
    if r == 0:
        raise ValueError("r=0 — degenerate nonce")
    k_inv = inverse_mod(nonce, n)
    s = (k_inv * (z + r * privkey_int)) % n
    if s == 0:
        raise ValueError("s=0 — degenerate signature")
    # Cast back to Python int — gmpy2.mpz returns are common when gmpy2 is
    # installed (the ecdsa lib switches to mpz internally for speed), and
    # json.dumps does not know how to serialize mpz.
    return {"r": int(r), "s": int(s), "h": int(z)}


def generate_keypair(entropy: CorpusEntropy) -> SigningKey:
    """Generate one ECDSA-secp256k1 keypair drawing from the entropy source."""
    return SigningKey.generate(curve=CURVE, entropy=_entropy_cb(entropy))


def _keypair_record(sk: SigningKey, idx: int, source_id: str) -> dict:
    vk = sk.verifying_key
    pt = vk.pubkey.point
    return {
        "i": idx,
        "source_id": source_id,
        "d_hex": format(sk.privkey.secret_multiplier, "x"),
        "x": int(pt.x()),
        "y": int(pt.y()),
    }


def _signature_record(sig: dict, msg_hex: str, k_int: int) -> dict:
    return {
        "r": int(sig["r"]),
        "s": int(sig["s"]),
        "h": int(sig["h"]),
        "k": int(k_int),  # ground-truth nonce — would never be exposed in production
        "msg_hex": msg_hex,
    }


def verify_injection_via_fixed(corpus_dir: Path) -> dict:
    """PRD §13.6 step 2 — verify clean entropy injection on ECDSA keygen + signing.

    Same approach as RSA: two readers at offset 0 of prng_fixed corpus should
    produce identical keys and identical signatures. ecdsa is pure Python so
    we expect this to work, but verify anyway.
    """
    # Keypair injection check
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
    keygen_clean = (d1 == d2) and (e1.bytes_consumed == e2.bytes_consumed)

    # Signature injection check
    msg = b"hello injection test"
    fixed_priv = 0x4242424242424242424242424242424242424242424242424242424242424242
    n1 = CorpusEntropy("prng_fixed", corpus_dir, start_offset=0)
    n2 = CorpusEntropy("prng_fixed", corpus_dir, start_offset=0)
    try:
        k1 = _draw_scalar(n1)
        k2 = _draw_scalar(n2)
        sig1 = _sign_with_explicit_nonce(fixed_priv, msg, k1)
        sig2 = _sign_with_explicit_nonce(fixed_priv, msg, k2)
    finally:
        n1.close()
        n2.close()
    sig_clean = (sig1 == sig2) and (n1.bytes_consumed == n2.bytes_consumed)

    return {
        "keygen": {
            "injection_works": keygen_clean,
            "d1_first16_hex": format(d1, "x")[:16],
            "d2_first16_hex": format(d2, "x")[:16],
            "bytes_consumed_1": e1.bytes_consumed,
            "bytes_consumed_2": e2.bytes_consumed,
        },
        "signing": {
            "injection_works": sig_clean,
            "r1_first16_hex": format(sig1["r"], "x")[:16],
            "r2_first16_hex": format(sig2["r"], "x")[:16],
            "k1_first16_hex": format(k1, "x")[:16],
            "k2_first16_hex": format(k2, "x")[:16],
            "bytes_consumed_1": n1.bytes_consumed,
            "bytes_consumed_2": n2.bytes_consumed,
        },
        "verdict": (
            "ecdsa library entropy callback OK — clean injection on both keygen and signing."
            if (keygen_clean and sig_clean)
            else "INJECTION FAILED on at least one path."
        ),
    }


def run_keypair_campaign(
    source_id: str,
    n_keys: int,
    corpus_dir: Path,
    output_path: Path,
    progress_every: int = 100,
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
                    f"  [keys/{source_id}] {i + 1}/{n_keys}  "
                    f"{rate:.0f} keys/s  bytes_used={entropy.bytes_consumed}",
                    flush=True,
                )
        offset_after = entropy.commit()
    elapsed = time.monotonic() - t0
    return {
        "campaign": "keys",
        "source_id": source_id,
        "n_keys": n_keys,
        "wall_seconds": round(elapsed, 2),
        "keys_per_second": round(n_keys / elapsed, 1) if elapsed > 0 else None,
        "bytes_consumed": entropy.bytes_consumed,
        "corpus_offset_after": offset_after,
        "output_path": str(output_path),
    }


def run_signature_campaign(
    source_id: str,
    n_sigkeys: int,
    n_sigs: int,
    corpus_dir: Path,
    output_path: Path,
    progress_every_keys: int = 5,
) -> dict:
    """PRD §13.6 step 4 — private keys from urandom (strong); per-sig nonce from source."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    nonce_entropy = CorpusEntropy(source_id, corpus_dir)
    t0 = time.monotonic()
    sig_count = 0
    with output_path.open("w") as out, nonce_entropy:
        for ki in range(n_sigkeys):
            # Long-term key: strong entropy from os.urandom, NOT the corpus
            priv = secrets.randbelow(CURVE_ORDER - 1) + 1
            for si in range(n_sigs):
                msg = os.urandom(32)
                k = _draw_scalar(nonce_entropy)
                sig = _sign_with_explicit_nonce(priv, msg, k)
                rec = _signature_record(sig, msg.hex(), k)
                rec["key_idx"] = ki
                rec["sig_idx"] = si
                rec["d_hex"] = format(priv, "x")  # ground-truth private key for verification
                rec["source_id"] = source_id
                out.write(json.dumps(rec) + "\n")
                sig_count += 1
            if (ki + 1) % progress_every_keys == 0 or (ki + 1) == n_sigkeys:
                elapsed = time.monotonic() - t0
                rate = sig_count / elapsed if elapsed > 0 else 0.0
                print(
                    f"  [sigs/{source_id} N={n_sigs}] key {ki + 1}/{n_sigkeys}  "
                    f"{sig_count} sigs  {rate:.0f} sigs/s  "
                    f"bytes_used={nonce_entropy.bytes_consumed}",
                    flush=True,
                )
        offset_after = nonce_entropy.commit()
    elapsed = time.monotonic() - t0
    return {
        "campaign": "sigs",
        "source_id": source_id,
        "n_sigkeys": n_sigkeys,
        "n_sigs_per_key": n_sigs,
        "n_sigs_total": sig_count,
        "wall_seconds": round(elapsed, 2),
        "sigs_per_second": round(sig_count / elapsed, 1) if elapsed > 0 else None,
        "bytes_consumed": nonce_entropy.bytes_consumed,
        "corpus_offset_after": offset_after,
        "output_path": str(output_path),
    }


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="ECDSA-secp256k1 keygen + sign (PRD §13.6)")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--source")
    p.add_argument("--n_keys", type=int, default=10, help="Keys per source.")
    p.add_argument("--n_sigs", type=int, default=200, help="Signatures per key (sigs campaign).")
    p.add_argument(
        "--n_sigkeys", type=int, default=5, help="Number of independent sig-campaign keys."
    )
    p.add_argument("--keys-campaign", action="store_true", help="Run keypair campaign.")
    p.add_argument("--sigs-campaign", action="store_true", help="Run signature campaign.")
    p.add_argument("--corpus_dir", type=Path, default=_HIDDEN_RNG_ROOT / "corpus")
    p.add_argument("--output_path", type=Path, default=None)
    args = p.parse_args(argv)

    if args.verify:
        result = verify_injection_via_fixed(args.corpus_dir)
        print(json.dumps(result, indent=2))
        ok = result["keygen"]["injection_works"] and result["signing"]["injection_works"]
        return 0 if ok else 2

    if not args.source:
        p.error("--source required unless --verify is set")
    if not (args.keys_campaign or args.sigs_campaign):
        p.error("specify --keys-campaign and/or --sigs-campaign")

    if args.keys_campaign:
        out = args.output_path or (
            _HIDDEN_RNG_ROOT / "results" / f"ecdsa_keys_{args.source}_{args.n_keys}.jsonl"
        )
        summary = run_keypair_campaign(
            args.source, args.n_keys, args.corpus_dir, out
        )
        print("\n" + json.dumps(summary, indent=2))
    if args.sigs_campaign:
        out = args.output_path or (
            _HIDDEN_RNG_ROOT / "results"
            / f"ecdsa_sigs_{args.source}_N{args.n_sigs}_K{args.n_sigkeys}.jsonl"
        )
        summary = run_signature_campaign(
            args.source, args.n_sigkeys, args.n_sigs, args.corpus_dir, out
        )
        print("\n" + json.dumps(summary, indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())
