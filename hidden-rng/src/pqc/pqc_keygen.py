"""Module 6 — PQC keypair generation with corpus-backed entropy (PRD §13.9).

Algorithms (PRD §6.2):
    ML-KEM-768                       (Kyber-class KEM, NIST L3)
    ML-DSA-65                        (Dilithium-class sig, NIST L3)
    Falcon-512                       (NTRU lattice sig)
    SPHINCS+-SHAKE-128s-simple       (SLH-DSA-SHAKE-128s, hash-based sig)

Entropy injection is C-level: ``OQS_randombytes_custom_algorithm`` installs a
Python callback that liboqs calls for every random byte during keygen. Unlike
the Python-level monkeypatch that failed for cryptography+OpenSSL, this hook
operates *inside* liboqs and is the documented liboqs extension point — so
injection is clean by construction.

Feature extraction (NTT coefficients, s1/s2 symbols, etc. per PRD §13.9 step 5)
is deferred to Module 7 (D1 per-key stats). This module stores raw
public/secret key bytes as hex; the analyzer parses them.
"""
from __future__ import annotations

import argparse
import ctypes as ct
import json
import os
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

_THIS = Path(__file__).resolve()
_HIDDEN_RNG_ROOT = _THIS.parents[2]
if str(_HIDDEN_RNG_ROOT) not in sys.path:
    sys.path.insert(0, str(_HIDDEN_RNG_ROOT))

# Importing oqs may trigger a one-time auto-install of liboqs on first import.
import oqs  # noqa: E402

from src.classical.rng_injection import CorpusEntropy  # noqa: E402


_RANDOMBYTES_CB = ct.CFUNCTYPE(None, ct.POINTER(ct.c_uint8), ct.c_size_t)


@dataclass
class _RNGSession:
    entropy: CorpusEntropy
    bytes_consumed: int = 0
    calls: int = 0
    error: Optional[BaseException] = field(default=None, repr=False)


_active: Optional[_RNGSession] = None
_cb_ref: Optional[ct._CFuncPtr] = None  # keep alive across C boundary


def _randombytes_trampoline(buf, n: int) -> None:
    """C-callable trampoline. Must never let a Python exception escape into C.

    Errors are stashed on the active session; the context manager re-raises
    them after the with-block exits.
    """
    sess = _active
    if sess is None:
        for i in range(n):
            buf[i] = 0
        return
    try:
        data = sess.entropy.get_bytes(int(n))
        if len(data) != n:
            raise RuntimeError(
                f"CorpusEntropy returned {len(data)} bytes, expected {n}"
            )
        ct.memmove(buf, data, n)
        sess.bytes_consumed += n
        sess.calls += 1
    except BaseException as exc:  # noqa: BLE001
        if sess.error is None:
            sess.error = exc
        for i in range(n):
            buf[i] = 0


def _install_cb_once() -> None:
    global _cb_ref
    if _cb_ref is None:
        _cb_ref = _RANDOMBYTES_CB(_randombytes_trampoline)
        oqs.native().OQS_randombytes_custom_algorithm(_cb_ref)


def _switch_to_system() -> None:
    rc = oqs.native().OQS_randombytes_switch_algorithm(b"system")
    if rc != oqs.OQS_SUCCESS:
        raise RuntimeError("OQS_randombytes_switch_algorithm('system') failed")


@contextmanager
def use_entropy(entropy: CorpusEntropy) -> Iterator[_RNGSession]:
    """Route liboqs RNG calls through ``entropy`` for the duration of the block.

    Not nestable. On exit, liboqs is reset to its ``system`` RNG so any later
    accidental call outside the block uses a safe source.
    """
    global _active
    if _active is not None:
        raise RuntimeError("use_entropy contexts cannot be nested")
    _install_cb_once()
    oqs.native().OQS_randombytes_custom_algorithm(_cb_ref)
    sess = _RNGSession(entropy=entropy)
    _active = sess
    try:
        yield sess
    finally:
        _active = None
        _switch_to_system()
    if sess.error is not None:
        raise sess.error


# Algorithm registry: which OQS class, which OQS mechanism name.
KEM_ALGOS = {
    "ML-KEM-768": "ML-KEM-768",
}
SIG_ALGOS = {
    "ML-DSA-65": "ML-DSA-65",
    "Falcon-512": "Falcon-512",
    "SLH-DSA-SHAKE-128s": "SPHINCS+-SHAKE-128s-simple",
}
ALL_ALGOS = list(KEM_ALGOS.keys()) + list(SIG_ALGOS.keys())


def _generate_kem_keypair(mechanism: str) -> tuple[bytes, bytes]:
    with oqs.KeyEncapsulation(mechanism) as kem:
        pk = kem.generate_keypair()
        sk = kem.export_secret_key()
    return bytes(pk), bytes(sk)


def _generate_sig_keypair(mechanism: str) -> tuple[bytes, bytes]:
    with oqs.Signature(mechanism) as sig:
        pk = sig.generate_keypair()
        sk = sig.export_secret_key()
    return bytes(pk), bytes(sk)


def generate_keypair(algorithm: str, entropy: CorpusEntropy) -> tuple[bytes, bytes]:
    """Generate one (pk, sk) keypair from corpus entropy. Caller already in use_entropy."""
    if algorithm in KEM_ALGOS:
        return _generate_kem_keypair(KEM_ALGOS[algorithm])
    if algorithm in SIG_ALGOS:
        return _generate_sig_keypair(SIG_ALGOS[algorithm])
    raise ValueError(f"unknown PQC algorithm: {algorithm!r}; expected one of {ALL_ALGOS}")


def verify_injection_via_fixed(corpus_dir: Path, algorithm: str) -> dict:
    """PRD §13.9 step 2 — empirical gate for OQS_randombytes_custom_algorithm."""
    e1 = CorpusEntropy("prng_fixed", corpus_dir, start_offset=0)
    e2 = CorpusEntropy("prng_fixed", corpus_dir, start_offset=0)
    try:
        with use_entropy(e1) as s1:
            pk1, sk1 = generate_keypair(algorithm, e1)
        with use_entropy(e2) as s2:
            pk2, sk2 = generate_keypair(algorithm, e2)
    finally:
        e1.close()
        e2.close()
    works = (pk1 == pk2) and (sk1 == sk2) and (s1.bytes_consumed == s2.bytes_consumed)
    return {
        "algorithm": algorithm,
        "injection_works": works,
        "pk1_first16_hex": pk1.hex()[:16],
        "pk2_first16_hex": pk2.hex()[:16],
        "pk_len": len(pk1),
        "sk_len": len(sk1),
        "bytes_consumed_1": s1.bytes_consumed,
        "bytes_consumed_2": s2.bytes_consumed,
        "calls_1": s1.calls,
        "calls_2": s2.calls,
        "verdict": (
            "OQS_randombytes_custom_algorithm OK — C-level injection clean."
            if works
            else "INJECTION FAILED — pk/sk differ from identical bytes (or "
                 "byte counts disagree)."
        ),
    }


def verify_all_algorithms(corpus_dir: Path) -> dict:
    """Run the injection gate for every PQC algorithm."""
    results = []
    for alg in ALL_ALGOS:
        try:
            results.append(verify_injection_via_fixed(corpus_dir, alg))
        except Exception as exc:
            results.append({"algorithm": alg, "injection_works": False, "error": str(exc)})
    overall = all(r.get("injection_works") for r in results)
    return {"all_ok": overall, "per_algorithm": results}


def _record(algorithm: str, source_id: str, idx: int, pk: bytes, sk: bytes) -> dict:
    return {
        "i": idx,
        "algorithm": algorithm,
        "source_id": source_id,
        "pk_hex": pk.hex(),
        "sk_hex": sk.hex(),
    }


def run_keypair_campaign(
    algorithm: str,
    source_id: str,
    n_keys: int,
    corpus_dir: Path,
    output_path: Path,
    progress_every: int = 100,
) -> dict:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    entropy = CorpusEntropy(source_id, corpus_dir)
    t0 = time.monotonic()
    total_bytes = 0
    with output_path.open("w") as out, entropy, use_entropy(entropy) as sess:
        for i in range(n_keys):
            pk, sk = generate_keypair(algorithm, entropy)
            out.write(json.dumps(_record(algorithm, source_id, i, pk, sk)) + "\n")
            if (i + 1) % progress_every == 0 or (i + 1) == n_keys:
                elapsed = time.monotonic() - t0
                rate = (i + 1) / elapsed if elapsed > 0 else 0.0
                print(
                    f"  [{algorithm}/{source_id}] {i + 1}/{n_keys}  "
                    f"{rate:.1f} keys/s  bytes_used={sess.bytes_consumed}",
                    flush=True,
                )
        total_bytes = sess.bytes_consumed
        offset_after = entropy.commit()
    elapsed = time.monotonic() - t0
    return {
        "campaign": "pqc_keys",
        "algorithm": algorithm,
        "source_id": source_id,
        "n_keys": n_keys,
        "wall_seconds": round(elapsed, 2),
        "keys_per_second": round(n_keys / elapsed, 2) if elapsed > 0 else None,
        "bytes_consumed": total_bytes,
        "bytes_per_key": total_bytes // n_keys if n_keys else None,
        "corpus_offset_after": offset_after,
        "output_path": str(output_path),
    }


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="PQC keygen (PRD §13.9)")
    p.add_argument("--verify", action="store_true",
                   help="Run injection verification across all PQC algorithms.")
    p.add_argument("--algorithm", choices=ALL_ALGOS, help="Single algorithm.")
    p.add_argument("--source", help="Entropy source id.")
    p.add_argument("--n_keys", type=int, default=10)
    p.add_argument("--corpus_dir", type=Path, default=_HIDDEN_RNG_ROOT / "corpus")
    p.add_argument("--output_path", type=Path, default=None)
    args = p.parse_args(argv)

    if args.verify:
        result = verify_all_algorithms(args.corpus_dir)
        print(json.dumps(result, indent=2))
        return 0 if result["all_ok"] else 2

    if not (args.algorithm and args.source):
        p.error("--algorithm and --source are required unless --verify is set")

    out = args.output_path or (
        _HIDDEN_RNG_ROOT / "results"
        / f"pqc_{args.algorithm}_{args.source}_{args.n_keys}.jsonl"
    )
    summary = run_keypair_campaign(
        args.algorithm, args.source, args.n_keys, args.corpus_dir, out
    )
    print("\n" + json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
