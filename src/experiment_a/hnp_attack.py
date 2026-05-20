"""Hidden Number Problem solver against MSB-biased ECDSA nonces.

Given ``m`` signatures whose nonces satisfy ``0 <= k_i < n / 2^l`` (the top
``l`` MSBs are known to be zero, as produced by ``MSBFixedNonceRNG``), rebuild
the classic Boneh-Venkatesan embedding lattice and run LLL followed by BKZ
with escalating block size until the private key falls out of a reduced row.

Lattice layout (dimension ``m + 2``):

    [ K*n   0     ...   0    0    0 ]
    [ 0     K*n   ...   0    0    0 ]
    [ ...                             ]
    [ 0     0     ...   K*n  0    0 ]
    [ K*t_1 K*t_2 ...   K*t_m 1   0 ]
    [ K*u_1 K*u_2 ...   K*u_m 0   n ]

with ``K = 2^l``, ``t_i = r_i * s_i^-1 mod n``, ``u_i = h_i * s_i^-1 mod n``.
A valid short vector has form ``(K*k_1, ..., K*k_m, x, n)`` — all entries
bounded by ``n``. Scanning the reduced basis for a row whose last entry is
``±n`` yields the private-key candidate in the second-to-last entry.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from fpylll import BKZ, LLL, IntegerMatrix

from src.experiment_a.ecdsa_signer import Signature


@dataclass
class HNPResult:
    success: bool
    recovered_key: Optional[int]
    n_signatures: int
    bias_bits: int
    bkz_block: Optional[int]
    time_lll: float
    time_bkz_total: float
    bkz_blocks_tried: List[int] = field(default_factory=list)


def _build_lattice(
    ts: Sequence[int],
    us: Sequence[int],
    n: int,
    bias_bits: int,
) -> IntegerMatrix:
    m = len(ts)
    K = 1 << bias_bits
    dim = m + 2
    modulus = K * n
    B = IntegerMatrix(dim, dim)
    for i in range(m):
        B[i, i] = modulus
    for i in range(m):
        B[m, i] = (K * ts[i]) % modulus
        B[m + 1, i] = (K * us[i]) % modulus
    B[m, m] = 1
    B[m + 1, m + 1] = n
    return B


def _candidates_from_row(row: Sequence[int], n: int) -> List[int]:
    """Extract plausible private-key values from a reduced-basis row.

    Target vector is ``(K*k_1, ..., K*k_m, x, n)`` (or its negation), so the
    private key lives in the second-to-last slot whenever the last slot is
    ``±n``.
    """
    if len(row) < 2:
        return []
    last = row[-1]
    second_last = row[-2]
    cands: List[int] = []
    for sign in (1, -1):
        if last * sign == n:
            cand = (second_last * sign) % n
            if cand != 0:
                cands.append(cand)
    return cands


def _scan_for_key(
    B: IntegerMatrix,
    n: int,
    public_key_point,
    generator,
) -> Optional[int]:
    for i in range(B.nrows):
        row = list(B[i])
        for cand in _candidates_from_row(row, n):
            if cand * generator == public_key_point:
                return cand
    return None


def hnp_attack_msb(
    signatures: Sequence[Signature],
    n: int,
    bias_bits: int,
    public_key_point,
    generator,
    bkz_block_sizes: Tuple[int, ...] = (20, 25, 30),
) -> HNPResult:
    """Run LLL (+ BKZ escalation) on the HNP embedding lattice.

    ``bkz_block_sizes`` is tried in order; the first block size that reveals
    a valid private key short-circuits. Pass an empty tuple to stop after LLL.
    """
    m = len(signatures)
    ts: List[int] = []
    us: List[int] = []
    for sig in signatures:
        s_inv = pow(sig.s, -1, n)
        ts.append((sig.r * s_inv) % n)
        us.append((sig.h * s_inv) % n)

    B = _build_lattice(ts, us, n, bias_bits)

    t0 = time.perf_counter()
    LLL.reduction(B)
    time_lll = time.perf_counter() - t0

    key = _scan_for_key(B, n, public_key_point, generator)
    if key is not None:
        return HNPResult(
            success=True,
            recovered_key=key,
            n_signatures=m,
            bias_bits=bias_bits,
            bkz_block=None,
            time_lll=time_lll,
            time_bkz_total=0.0,
        )

    tried: List[int] = []
    total_bkz = 0.0
    for block in bkz_block_sizes:
        if block >= B.nrows:
            break
        tried.append(block)
        t0 = time.perf_counter()
        BKZ.reduction(B, BKZ.Param(block_size=block))
        total_bkz += time.perf_counter() - t0
        key = _scan_for_key(B, n, public_key_point, generator)
        if key is not None:
            return HNPResult(
                success=True,
                recovered_key=key,
                n_signatures=m,
                bias_bits=bias_bits,
                bkz_block=block,
                time_lll=time_lll,
                time_bkz_total=total_bkz,
                bkz_blocks_tried=tried,
            )

    return HNPResult(
        success=False,
        recovered_key=None,
        n_signatures=m,
        bias_bits=bias_bits,
        bkz_block=None,
        time_lll=time_lll,
        time_bkz_total=total_bkz,
        bkz_blocks_tried=tried,
    )
