"""Module 2 — RSA-2048 key generation (PRD §13.5).

Two responsibilities:

1. ``verify_injection_via_stuck()`` — the empirical gate that PRD §13.5 step 2
   demands. If injection works, two consecutive keygens under a deterministic
   entropy source must produce identical keys. If they don't, the Python-level
   monkeypatch was bypassed (OpenSSL drew entropy from its own C-level RNG)
   and the algorithm must be implemented with a different injection strategy.

2. ``generate_rsa_2048(entropy)`` — calls ``cryptography``'s RSA keygen with
   the entropy-source injection active for the duration. Caller is
   responsible for any persisted offset commits.

Usage:
    cd hidden-rng
    python -m src.classical.rsa_keygen --verify
    python -m src.classical.rsa_keygen --source urandom --n_keys 100

Output format per PRD §13.5 step 4: per-keypair JSON record with
``n`` (hex), ``e``, ``bit_p``, ``bit_q``, ``lsb_p``, ``lsb_q``.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Optional

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

from Crypto.PublicKey import RSA as _PCD_RSA  # pycryptodome  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from src.classical.rng_injection import CorpusEntropy, injected_urandom  # noqa: E402

RSA_BITS = 2048
RSA_E = 65537


def _cryptography_key_record(privkey: "rsa.RSAPrivateKey") -> dict:
    nums = privkey.private_numbers()
    p, q = nums.p, nums.q
    pub = nums.public_numbers
    return {
        "n_hex": format(pub.n, "x"),
        "e": pub.e,
        "bit_p": p.bit_length(),
        "bit_q": q.bit_length(),
        "lsb_p": p & 1,
        "lsb_q": q & 1,
    }


def _pycryptodome_key_record(key) -> dict:
    n, e, p, q = int(key.n), int(key.e), int(key.p), int(key.q)
    return {
        "n_hex": format(n, "x"),
        "e": e,
        "p_hex": format(p, "x"),  # ground-truth prime, kept for D1 byte-distribution analysis
        "q_hex": format(q, "x"),
        "bit_p": p.bit_length(),
        "bit_q": q.bit_length(),
        "lsb_p": p & 1,
        "lsb_q": q & 1,
    }


def _generate_via_cryptography(entropy: CorpusEntropy) -> "rsa.RSAPrivateKey":
    """PRD's literal strategy: monkeypatch os.urandom while cryptography keygens.

    Verified empirically to be BYPASSED by OpenSSL's C-level RAND_bytes for
    RSA. Retained here so the failed-injection result is reproducible.
    """
    with injected_urandom(entropy):
        return rsa.generate_private_key(public_exponent=RSA_E, key_size=RSA_BITS)


def _generate_via_pycryptodome(entropy: CorpusEntropy):
    """Pycryptodome RSA keygen with an explicit randfunc callback.

    randfunc receives an int n and must return exactly n bytes. Pycryptodome
    routes ALL its entropy draws (prime candidate sampling, primality
    randomization) through this callback, so injection is clean by
    construction — no monkeypatching, no OpenSSL bypass.
    """
    def randfunc(n: int) -> bytes:
        return entropy.get_bytes(n)
    return _PCD_RSA.generate(RSA_BITS, randfunc=randfunc, e=RSA_E)


def generate_rsa_2048(entropy: CorpusEntropy, backend: str = "pycryptodome"):
    """Generate one RSA-2048 keypair. ``backend`` ∈ {pycryptodome, cryptography}.

    Default is ``pycryptodome`` because its randfunc parameter gives clean
    Python-level entropy injection. The ``cryptography`` backend is kept for
    documenting the failed monkeypatch approach (see verify_injection).
    """
    if backend == "pycryptodome":
        return _generate_via_pycryptodome(entropy)
    if backend == "cryptography":
        return _generate_via_cryptography(entropy)
    raise ValueError(f"unknown backend {backend!r}")


def _stuck_keygen_pair(corpus_dir: Path, backend: str) -> dict:
    """Run two RSA keygens from offset-0 of the prng_fixed corpus.

    prng_fixed (AES-CTR keystream from a hardcoded key) is high-entropy
    enough to actually find primes, AND deterministic across instances —
    so two offset-0 readers consume the exact same bytes. Identical keys
    means injection works; differing keys means the keygen drew entropy
    elsewhere (bypass).
    """
    e1 = CorpusEntropy("prng_fixed", corpus_dir, start_offset=0)
    e2 = CorpusEntropy("prng_fixed", corpus_dir, start_offset=0)
    try:
        k1 = generate_rsa_2048(e1, backend=backend)
        k2 = generate_rsa_2048(e2, backend=backend)
        if backend == "pycryptodome":
            n1, n2 = int(k1.n), int(k2.n)
        else:
            n1 = k1.private_numbers().public_numbers.n
            n2 = k2.private_numbers().public_numbers.n
    finally:
        e1.close()
        e2.close()
    return {
        "backend": backend,
        "injection_works": (n1 == n2),
        "n1_first16_hex": format(n1, "x")[:16],
        "n2_first16_hex": format(n2, "x")[:16],
        "bytes_consumed_1": e1.bytes_consumed,
        "bytes_consumed_2": e2.bytes_consumed,
    }


def verify_injection_via_stuck(corpus_dir: Path) -> dict:
    """PRD §13.5 step 2 — empirically test that injection actually works.

    Tests BOTH backends so the paper has a reproducible side-by-side: the
    cryptography library's monkeypatch is bypassed by OpenSSL (documented
    failure), while pycryptodome's randfunc parameter intercepts cleanly.
    """
    results = [
        _stuck_keygen_pair(corpus_dir, "cryptography"),
        _stuck_keygen_pair(corpus_dir, "pycryptodome"),
    ]
    overall = next((r for r in results if r["backend"] == "pycryptodome"), {})
    return {
        "per_backend": results,
        "chosen_backend": "pycryptodome",
        "injection_works": overall.get("injection_works", False),
        "verdict": (
            "pycryptodome randfunc OK — clean Python-level injection. "
            "cryptography monkeypatch is bypassed by OpenSSL (expected)."
            if overall.get("injection_works")
            else "BOTH backends failed — need a deeper injection strategy "
                 "(OpenSSL RAND_set_method via FFI, or pure-Python prime search)."
        ),
    }


def generate_population(
    source_id: str,
    n_keys: int,
    corpus_dir: Path,
    output_path: Path,
    progress_every: int = 10,
) -> dict:
    """Generate ``n_keys`` RSA-2048 keypairs from ``source_id``'s corpus.

    Writes one JSON object per line (JSONL) to ``output_path``. Returns
    summary metadata. Single-process for now — multiprocessing per PRD §13.5
    step 6 will be wired up once we've confirmed injection actually works at
    scale and have a realistic per-key wall time.
    """
    entropy = CorpusEntropy(source_id, corpus_dir)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    with output_path.open("w") as out, entropy:
        for i in range(n_keys):
            key = generate_rsa_2048(entropy, backend="pycryptodome")
            rec = _pycryptodome_key_record(key)
            rec["i"] = i
            rec["source_id"] = source_id
            out.write(json.dumps(rec) + "\n")
            if (i + 1) % progress_every == 0 or (i + 1) == n_keys:
                elapsed = time.monotonic() - t0
                rate = (i + 1) / elapsed if elapsed > 0 else 0.0
                print(
                    f"  [{source_id}] {i + 1}/{n_keys} keys"
                    f"  {rate:.2f} keys/s  bytes_used={entropy.bytes_consumed}",
                    flush=True,
                )
        offset_after = entropy.commit()
    elapsed = time.monotonic() - t0
    return {
        "source_id": source_id,
        "n_keys": n_keys,
        "wall_seconds": round(elapsed, 2),
        "keys_per_second": round(n_keys / elapsed, 3) if elapsed > 0 else None,
        "bytes_consumed": entropy.bytes_consumed,
        "corpus_offset_after": offset_after,
        "output_path": str(output_path),
    }


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="RSA-2048 keygen (PRD §13.5)")
    p.add_argument(
        "--verify",
        action="store_true",
        help="Run the injection verification (PRD §13.5 step 2) and exit.",
    )
    p.add_argument("--source", help="Entropy source id (e.g. urandom, qrng).")
    p.add_argument("--n_keys", type=int, default=10, help="Number of keypairs (default 10).")
    p.add_argument(
        "--corpus_dir",
        type=Path,
        default=_HIDDEN_RNG_ROOT / "corpus",
    )
    p.add_argument(
        "--output_path",
        type=Path,
        default=None,
        help="Default: results/rsa_{source}_{n_keys}.jsonl",
    )
    args = p.parse_args(argv)

    if args.verify:
        result = verify_injection_via_stuck(args.corpus_dir)
        print(json.dumps(result, indent=2))
        return 0 if result["injection_works"] else 2

    if not args.source:
        p.error("--source is required unless --verify is set")

    out = args.output_path or (
        _HIDDEN_RNG_ROOT / "results" / f"rsa_{args.source}_{args.n_keys}.jsonl"
    )
    summary = generate_population(
        source_id=args.source,
        n_keys=args.n_keys,
        corpus_dir=args.corpus_dir,
        output_path=out,
    )
    print("\n" + json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
