"""Entropy quality diagnostics used to sanity-check every RNG in the project.

The output is intentionally lightweight — a full NIST SP 800-22 suite is out
of scope for Phase 0. We report:

* Shannon entropy per byte (expected ~8.0 on uniform input)
* Min-entropy per byte (expected ~8.0)
* Chi-square goodness-of-fit vs. uniform byte distribution
* Monobit balance (fraction of 1 bits)

Each function accepts raw bytes and returns a plain dataclass or dict so
results are easy to log and compare across sources.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict

import numpy as np
from scipy import stats


@dataclass
class EntropyReport:
    n_bytes: int
    shannon_bits_per_byte: float
    min_entropy_bits_per_byte: float
    chi_square_stat: float
    chi_square_pvalue: float
    monobit_fraction_ones: float

    def as_dict(self) -> Dict[str, float]:
        return asdict(self)


def byte_counts(data: bytes) -> np.ndarray:
    arr = np.frombuffer(data, dtype=np.uint8)
    return np.bincount(arr, minlength=256).astype(np.int64)


def shannon_entropy_bits(data: bytes) -> float:
    """Shannon entropy per byte in bits. Returns 8.0 on perfectly uniform data."""
    if not data:
        return 0.0
    counts = byte_counts(data)
    probs = counts / counts.sum()
    nz = probs[probs > 0]
    return float(-np.sum(nz * np.log2(nz)))


def min_entropy_bits(data: bytes) -> float:
    """Min-entropy per byte: -log2(p_max). Upper bound on predictability."""
    if not data:
        return 0.0
    counts = byte_counts(data)
    p_max = counts.max() / counts.sum()
    return float(-np.log2(p_max))


def chi_square_uniform(data: bytes) -> tuple[float, float]:
    """Chi-square test against uniform byte distribution."""
    counts = byte_counts(data)
    if counts.sum() == 0:
        return 0.0, 1.0
    expected = np.full(256, counts.sum() / 256.0)
    stat, pvalue = stats.chisquare(counts, expected)
    return float(stat), float(pvalue)


def monobit_fraction(data: bytes) -> float:
    """Fraction of 1-bits in the stream. 0.5 is ideal."""
    if not data:
        return 0.5
    arr = np.frombuffer(data, dtype=np.uint8)
    ones = int(np.unpackbits(arr).sum())
    return ones / (len(data) * 8)


def analyze(data: bytes) -> EntropyReport:
    chi_stat, chi_p = chi_square_uniform(data)
    return EntropyReport(
        n_bytes=len(data),
        shannon_bits_per_byte=shannon_entropy_bits(data),
        min_entropy_bits_per_byte=min_entropy_bits(data),
        chi_square_stat=chi_stat,
        chi_square_pvalue=chi_p,
        monobit_fraction_ones=monobit_fraction(data),
    )
