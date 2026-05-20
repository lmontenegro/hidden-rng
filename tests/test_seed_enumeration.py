"""Phase 6.1 — seed-enumeration smoke tests.

At 12 bits the space is 4096 candidates; at ML-KEM-768 keygen throughput
(~10^4 keypairs/s/core in this codebase) the full sweep finishes in <1 s.
We deliberately pick a secret near the top of each space to exercise the
full traversal path, not just the first few iterations.
"""

from __future__ import annotations

from src.entropy.biased_rng import ShortSeedAESCTR
from src.experiment_b.pqc_keygen import kem_keypair, use_entropy
from src.experiment_b.seed_enumeration import recover_seed, recover_seed_parallel


def _target_pk(seed_bits: int, seed: int, algorithm: str = "ML-KEM-768") -> bytes:
    with use_entropy(ShortSeedAESCTR(seed_bits=seed_bits, seed=seed)):
        if algorithm.startswith("ML-KEM"):
            pk, _ = kem_keypair(algorithm)
        else:
            from src.experiment_b.pqc_keygen import sig_keypair
            pk, _ = sig_keypair(algorithm)
    return pk


def test_recover_12bit_seed_known():
    secret = 4091  # near top of 12-bit space → forces ~full traversal
    pk_target = _target_pk(seed_bits=12, seed=secret)
    result = recover_seed(pk_target, seed_bits=12)
    assert result.seed == secret
    assert result.keygens_attempted == secret + 1
    assert result.wall_time_s > 0
    assert result.algorithm == "ML-KEM-768"


def test_recover_fails_on_altered_pk():
    pk_target = _target_pk(seed_bits=10, seed=123)
    altered = bytes([pk_target[0] ^ 0x01]) + pk_target[1:]
    result = recover_seed(altered, seed_bits=10)
    assert result.seed is None
    assert result.keygens_attempted == 1 << 10


def test_recovery_is_deterministic():
    secret = 500
    pk_target = _target_pk(seed_bits=10, seed=secret)
    r1 = recover_seed(pk_target, seed_bits=10)
    r2 = recover_seed(pk_target, seed_bits=10)
    assert r1.seed == r2.seed == secret
    assert r1.keygens_attempted == r2.keygens_attempted


def test_max_seeds_truncates_search():
    secret = 200
    pk_target = _target_pk(seed_bits=10, seed=secret)
    result = recover_seed(pk_target, seed_bits=10, max_seeds=100)
    assert result.seed is None
    assert result.keygens_attempted == 100


# ---------------------------------------------------------------------------
# Parallel path — spawn overhead makes this measurably slower than the serial
# smoke tests, but it exercises the multiprocessing dispatch end-to-end.
# ---------------------------------------------------------------------------


def test_parallel_recovers_14bit_seed():
    secret = 16000  # near top of 14-bit space (2^14 = 16384)
    pk_target = _target_pk(seed_bits=14, seed=secret)
    result = recover_seed_parallel(
        pk_target, seed_bits=14, n_workers=2, chunk_size=1 << 12
    )
    assert result.seed == secret
    assert result.keygens_attempted > 0


def test_parallel_fails_on_altered_pk():
    pk_target = _target_pk(seed_bits=10, seed=321)
    altered = bytes([pk_target[0] ^ 0xFF]) + pk_target[1:]
    result = recover_seed_parallel(
        altered, seed_bits=10, n_workers=2, chunk_size=1 << 9
    )
    assert result.seed is None
    assert result.keygens_attempted == 1 << 10
