"""Coefficient extraction and distribution statistics for ML-KEM / ML-DSA keys.

The Phase 3 thesis is that entropy quality leaves a measurable signature in
the polynomial coefficients of PQC secret keys. To measure that, we need to
recover the coefficients from the raw ``sk`` byte strings that liboqs hands
us.

* ``ML-KEM-768`` — ``sk = dk_PKE || ek || H(ek) || z``. ``dk_PKE`` is
  ``ByteEncode_12(ŝ)`` over three length-256 polynomials in NTT form. We parse
  the 768 12-bit coefficients and report stats against ``Uniform[0, q-1]``
  with ``q = 3329`` (the NTT of CBD samples is approximately uniform over
  Z_q, which is what FIPS 203 relies on for ciphertext indistinguishability).

* ``ML-DSA-87`` — ``sk = ρ || K || tr || s1 || s2 || t0`` with ``s1`` of
  length 7·96 = 672 B and ``s2`` of length 8·96 = 768 B (η = 2 → 3 bits per
  coefficient, encoded as ``η - c``). We parse all 15·256 = 3840 coefficients
  in ``[-2, 2]`` and test for uniformity.

All stats functions return plain dicts so they serialize cleanly to JSON.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, Sequence

import numpy as np
from scipy import stats


# --- ML-KEM-768 constants (FIPS 203, Table 2) ---
MLKEM768_Q: int = 3329
MLKEM768_N: int = 256
MLKEM768_K: int = 3
MLKEM768_DK_PKE_BYTES: int = 12 * MLKEM768_K * MLKEM768_N // 8  # 1152
MLKEM768_SK_BYTES: int = 2400

# --- ML-DSA-87 constants (FIPS 204, Table 1) ---
MLDSA87_N: int = 256
MLDSA87_K: int = 8
MLDSA87_L: int = 7
MLDSA87_ETA: int = 2
MLDSA87_ETA_BITS: int = 3  # bitlen(2·eta) = bitlen(4)
MLDSA87_RHO_BYTES: int = 32
MLDSA87_K_BYTES: int = 32
MLDSA87_TR_BYTES: int = 64
MLDSA87_POLY_ETA_BYTES: int = MLDSA87_N * MLDSA87_ETA_BITS // 8  # 96
MLDSA87_SK_BYTES: int = 4896


# ---------------------------------------------------------------------------
# Bit unpackers
# ---------------------------------------------------------------------------

def _unpack_bits(data: bytes, bits_per_value: int, n_values: int) -> np.ndarray:
    """Decode ``n_values`` little-endian bit-packed integers of ``bits_per_value``.

    FIPS 203's ``BitsToBytes`` / ``ByteEncode_d`` write the *least significant*
    bit of each integer to the lowest bit position of the output bit-stream,
    reading bytes in little-endian bit order (bit 0 = LSB of byte 0). We
    implement that directly rather than via ``np.unpackbits`` to keep the
    byte / bit ordering unambiguous.
    """
    if len(data) * 8 < bits_per_value * n_values:
        raise ValueError(
            f"not enough bytes: need {bits_per_value * n_values} bits, "
            f"have {len(data) * 8}"
        )
    out = np.empty(n_values, dtype=np.int64)
    arr = np.frombuffer(data, dtype=np.uint8)
    bit_pos = 0
    for i in range(n_values):
        value = 0
        for b in range(bits_per_value):
            byte_idx = (bit_pos + b) >> 3
            bit_idx = (bit_pos + b) & 7
            bit = (int(arr[byte_idx]) >> bit_idx) & 1
            value |= bit << b
        out[i] = value
        bit_pos += bits_per_value
    return out


def mlkem768_ntt_coeffs(sk: bytes) -> np.ndarray:
    """Return the 768 NTT-form coefficients encoded in dk_PKE."""
    if len(sk) != MLKEM768_SK_BYTES:
        raise ValueError(f"ML-KEM-768 sk must be {MLKEM768_SK_BYTES} bytes, got {len(sk)}")
    dk_pke = sk[:MLKEM768_DK_PKE_BYTES]
    coeffs = _unpack_bits(dk_pke, bits_per_value=12, n_values=MLKEM768_K * MLKEM768_N)
    return coeffs


def mldsa87_s1s2_coeffs(sk: bytes) -> np.ndarray:
    """Return s1||s2 coefficients in [-eta, eta] recovered from ML-DSA-87 sk."""
    if len(sk) != MLDSA87_SK_BYTES:
        raise ValueError(f"ML-DSA-87 sk must be {MLDSA87_SK_BYTES} bytes, got {len(sk)}")
    header = MLDSA87_RHO_BYTES + MLDSA87_K_BYTES + MLDSA87_TR_BYTES
    n_polys = MLDSA87_L + MLDSA87_K
    s_bytes = sk[header : header + n_polys * MLDSA87_POLY_ETA_BYTES]
    packed = _unpack_bits(
        s_bytes,
        bits_per_value=MLDSA87_ETA_BITS,
        n_values=n_polys * MLDSA87_N,
    )
    # BitPack stores (eta - c), so c = eta - packed.
    coeffs = MLDSA87_ETA - packed
    return coeffs


# ---------------------------------------------------------------------------
# Statistical tests
# ---------------------------------------------------------------------------

@dataclass
class DistReport:
    n_samples: int
    mean: float
    variance: float
    chi_square_stat: float
    chi_square_pvalue: float
    chi_square_dof: int

    def as_dict(self) -> Dict[str, float]:
        return asdict(self)


def uniform_chi2_binned(
    values: np.ndarray, low: int, high: int, n_bins: int = 16
) -> DistReport:
    """Chi² goodness-of-fit against Uniform{low, low+1, ..., high}, ``n_bins`` equal-width buckets."""
    values = np.asarray(values, dtype=np.int64)
    edges = np.linspace(low, high + 1, n_bins + 1)
    counts, _ = np.histogram(values, bins=edges)
    expected = np.full(n_bins, values.size / n_bins)
    stat, pvalue = stats.chisquare(counts, expected)
    return DistReport(
        n_samples=int(values.size),
        mean=float(values.mean()),
        variance=float(values.var(ddof=0)),
        chi_square_stat=float(stat),
        chi_square_pvalue=float(pvalue),
        chi_square_dof=n_bins - 1,
    )


def uniform_chi2_discrete(values: np.ndarray, support: Sequence[int]) -> DistReport:
    """Chi² goodness-of-fit against a uniform discrete distribution over ``support``."""
    values = np.asarray(values, dtype=np.int64)
    support = np.asarray(sorted(set(int(v) for v in support)), dtype=np.int64)
    counts = np.array([int((values == v).sum()) for v in support], dtype=np.int64)
    if int(counts.sum()) != int(values.size):
        raise ValueError(
            f"{int(values.size) - int(counts.sum())} values fell outside support {support.tolist()}"
        )
    expected = np.full(support.size, values.size / support.size)
    stat, pvalue = stats.chisquare(counts, expected)
    return DistReport(
        n_samples=int(values.size),
        mean=float(values.mean()),
        variance=float(values.var(ddof=0)),
        chi_square_stat=float(stat),
        chi_square_pvalue=float(pvalue),
        chi_square_dof=support.size - 1,
    )


def analyze_mlkem768(sk_list: Sequence[bytes], n_bins: int = 16) -> DistReport:
    """Pool NTT coefficients across ``sk_list`` and test Uniform[0, q-1]."""
    coeffs = np.concatenate([mlkem768_ntt_coeffs(sk) for sk in sk_list])
    return uniform_chi2_binned(coeffs, low=0, high=MLKEM768_Q - 1, n_bins=n_bins)


def analyze_mldsa87(sk_list: Sequence[bytes]) -> DistReport:
    """Pool s1||s2 coefficients across ``sk_list`` and test Uniform[-eta, eta]."""
    coeffs = np.concatenate([mldsa87_s1s2_coeffs(sk) for sk in sk_list])
    support = list(range(-MLDSA87_ETA, MLDSA87_ETA + 1))
    return uniform_chi2_discrete(coeffs, support=support)
