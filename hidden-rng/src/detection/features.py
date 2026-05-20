"""Per-algorithm feature extraction (shared by D1 per-key stats and D4 ML classifier).

For each algorithm, returns a flat ``np.ndarray[uint8]`` of "informative bytes"
extracted from one keypair record. Pool across N keys to get the per-cell
feature pool used by chi-square (D1) and autocorrelation (D1).

Per-algorithm choice:

- **RSA-2048**: concatenated bytes of p and q (the secret primes). 256 bytes/key.
  PRD §13.10 D1 specifies "Distribution of prime candidates, bit-length of
  factors, LSB distribution of p and q" — we use the raw prime bytes as the
  empirical proxy for "prime candidate distribution".

- **ECDSA-secp256k1**: private scalar d bytes. ~32 bytes/key.

- **ECDH-P256**: private scalar d bytes. ~32 bytes/key.

- **PQC (ML-KEM-768, ML-DSA-65, Falcon-512, SLH-DSA-SHAKE-128s)**: raw public
  key bytes. PRD §13.10 D1 specifies algorithm-aware features (NTT
  coefficients for ML-KEM, s1/s2 symbols for ML-DSA, etc.). We start with
  raw pk bytes — that's still a valid uniformity test and decouples D1 from
  algorithm-specific parsers. A follow-up extractor module can add NTT and
  η=4 binomial parsing if the raw-byte D1 doesn't tell us enough.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Callable, Iterable

import numpy as np


def _hex_to_uint8(hex_str: str) -> np.ndarray:
    """Decode a hex string to a uint8 array. Pads to an even length if needed."""
    if len(hex_str) % 2:
        hex_str = "0" + hex_str
    return np.frombuffer(bytes.fromhex(hex_str), dtype=np.uint8)


def _rsa_features(rec: dict) -> np.ndarray:
    p_bytes = _hex_to_uint8(rec["p_hex"])
    q_bytes = _hex_to_uint8(rec["q_hex"])
    return np.concatenate([p_bytes, q_bytes])


def _ecdsa_features(rec: dict) -> np.ndarray:
    return _hex_to_uint8(rec["d_hex"])


def _ecdh_features(rec: dict) -> np.ndarray:
    return _hex_to_uint8(rec["d_hex"])


def _pqc_features(rec: dict) -> np.ndarray:
    return _hex_to_uint8(rec["pk_hex"])


# Algorithm id (as it appears in the record's "algorithm" field, or as a
# convenience tag for non-PQC) -> extractor.
EXTRACTORS: dict[str, Callable[[dict], np.ndarray]] = {
    "RSA-2048": _rsa_features,
    "ECDSA-secp256k1": _ecdsa_features,
    "ECDH-P256": _ecdh_features,
    "ML-KEM-768": _pqc_features,
    "ML-DSA-65": _pqc_features,
    "Falcon-512": _pqc_features,
    "SLH-DSA-SHAKE-128s": _pqc_features,
}


def iter_records(jsonl_path: Path) -> Iterable[dict]:
    """Stream JSONL records from disk."""
    with jsonl_path.open() as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def pool_features(jsonl_path: Path, algorithm: str) -> np.ndarray:
    """Concatenate per-key feature arrays into one flat uint8 pool."""
    extractor = EXTRACTORS.get(algorithm)
    if extractor is None:
        raise ValueError(
            f"no feature extractor registered for algorithm {algorithm!r}; "
            f"known: {sorted(EXTRACTORS)}"
        )
    arrs = [extractor(rec) for rec in iter_records(jsonl_path)]
    if not arrs:
        return np.empty(0, dtype=np.uint8)
    return np.concatenate(arrs)


# ---------------------------------------------------------------------------
# Algorithm-aware extractors (PRD §13.10 step 1 — clean D1 for ML-KEM / ML-DSA)
# ---------------------------------------------------------------------------

ML_KEM_Q = 3329  # ML-KEM-768 NTT-coefficient range, uniform on [0, q)
ML_DSA_ETA = 4   # ML-DSA-65 η for s1/s2; coefficients are UNIFORM on [-η, η]
                 # per FIPS 204 §4.1 (NOT centered binomial — that's ML-KEM's noise sampling).
                 # Encoded as u = η - c ∈ {0, ..., 2η}, so encoded symbols ~ Uniform[0, 2η+1).


def _unpack_12bit_le(packed: bytes) -> np.ndarray:
    """Unpack 12-bit little-endian-packed unsigned ints. 2 coeffs per 3 bytes."""
    arr = np.frombuffer(packed, dtype=np.uint8)
    n_pairs = len(arr) // 3
    arr = arr[: n_pairs * 3]
    b0 = arr[0::3].astype(np.uint16)
    b1 = arr[1::3].astype(np.uint16)
    b2 = arr[2::3].astype(np.uint16)
    coef_lo = b0 | ((b1 & 0x0F) << 8)
    coef_hi = (b1 >> 4) | (b2 << 4)
    out = np.empty(2 * n_pairs, dtype=np.uint16)
    out[0::2] = coef_lo
    out[1::2] = coef_hi
    return out


def mlkem768_pk_ntt_coeffs(rec: dict) -> np.ndarray:
    """ML-KEM-768 public key → 768 NTT coefficients in [0, 3329).

    Pubkey layout (FIPS 203): t̂ (1152 bytes packed 12-bit ints) ‖ ρ (32 bytes).
    k=3 polynomials × 256 coeffs = 768 coeffs total.
    """
    pk = bytes.fromhex(rec["pk_hex"])
    if len(pk) != 1184:
        raise ValueError(f"ML-KEM-768 pubkey must be 1184 bytes, got {len(pk)}")
    coeffs = _unpack_12bit_le(pk[:1152])
    # Sanity: any value ≥ q indicates parsing bug or invalid key. ML-KEM allows
    # raw values up to 2^12-1 = 4095 in the encoded stream; valid values are
    # reduced mod q. Counts at value ≥ q would be a defect.
    return coeffs


def _unpack_4bit(packed: bytes) -> np.ndarray:
    """Unpack 4-bit values from byte stream, low nibble first."""
    arr = np.frombuffer(packed, dtype=np.uint8)
    out = np.empty(2 * len(arr), dtype=np.uint8)
    out[0::2] = arr & 0x0F
    out[1::2] = arr >> 4
    return out


# ML-DSA-65 layout per FIPS 204:
#   ρ (32) ‖ K (32) ‖ tr (64) ‖ s1 (ℓ×128) ‖ s2 (k×128) ‖ t0 (k×416)
# ML-DSA-65: ℓ=5, k=6, η=4, so s1=640 B, s2=768 B, t0=2496 B; total 32+32+64+640+768+2496 = 4032 B.
ML_DSA_65_RHO = 32
ML_DSA_65_K = 32
ML_DSA_65_TR = 64
ML_DSA_65_S1_LEN = 5 * 128
ML_DSA_65_S2_LEN = 6 * 128
ML_DSA_65_S1_OFFSET = ML_DSA_65_RHO + ML_DSA_65_K + ML_DSA_65_TR
ML_DSA_65_S2_OFFSET = ML_DSA_65_S1_OFFSET + ML_DSA_65_S1_LEN


def mldsa65_sk_s1s2_symbols(rec: dict) -> np.ndarray:
    """ML-DSA-65 secret key → s1 and s2 nibble symbols in [0, 8].

    With η=4, each polynomial coefficient encodes 9 values in [0, 2η] = [0, 8]
    stored in 4 bits. We return the raw nibble values; the centered-binomial
    expected distribution is computed by the analyzer.
    """
    sk = bytes.fromhex(rec["sk_hex"])
    if len(sk) != 4032:
        raise ValueError(f"ML-DSA-65 sk must be 4032 bytes, got {len(sk)}")
    s1s2 = sk[ML_DSA_65_S1_OFFSET : ML_DSA_65_S2_OFFSET + ML_DSA_65_S2_LEN]
    nibbles = _unpack_4bit(s1s2)
    return nibbles


AWARE_EXTRACTORS = {
    "ML-KEM-768": mlkem768_pk_ntt_coeffs,
    "ML-DSA-65": mldsa65_sk_s1s2_symbols,
    # Falcon-512 secret key uses variable-length / Huffman encoding — skip.
    # SLH-DSA raw bytes already in EXTRACTORS path.
}

EXPECTED_DIST = {
    # spec: ("uniform_range", upper_exclusive) or ("categorical", pmf_np_array)
    "ML-KEM-768": ("uniform_range", ML_KEM_Q),         # uniform on [0, 3329)
    "ML-DSA-65": ("uniform_range", 2 * ML_DSA_ETA + 1),  # uniform on [0, 9)
}


def pool_features_aware(jsonl_path: Path, algorithm: str) -> tuple[np.ndarray, tuple]:
    """Return (pooled values, expected_distribution_spec).

    For algorithms with a registered aware extractor + expected distribution,
    use them. Otherwise fall back to raw bytes + uniform[0, 256).
    """
    extractor = AWARE_EXTRACTORS.get(algorithm)
    if extractor is not None:
        arrs = [extractor(rec) for rec in iter_records(jsonl_path)]
        pooled = np.concatenate(arrs) if arrs else np.empty(0, dtype=np.uint16)
        return pooled, EXPECTED_DIST[algorithm]
    pooled = pool_features(jsonl_path, algorithm)
    return pooled, ("uniform_range", 256)
