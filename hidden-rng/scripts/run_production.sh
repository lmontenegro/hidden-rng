#!/usr/bin/env bash
# Full laptop pipeline: PRD §13.5–§13.9 keygen + signature campaigns.
#
# Order (fastest first, RSA last):
#   ECDH     10k × 6 sources                          ~20 s
#   ECDSA    keys 10k × 6, sigs (50 keys × N) × 4 N × 6  ~4 min
#   PQC      10k × 6 × {ML-KEM-768, ML-DSA-65, Falcon-512, SLH-DSA}  ~50 min
#   RSA      10k × 5 (skip stuck — can't find primes)  ~2.3 h
#
# Cells with an existing JSONL are skipped — safe to resume after interruption.
# Corpus offsets advance sequentially within each source so cells consume
# disjoint byte slices.

set -euo pipefail

HIDDEN_RNG=/Users/luis/Dev/entropy-matters/hidden-rng
PY=/Users/luis/Dev/entropy-matters/.venv/bin/python
RES="$HIDDEN_RNG/results"
mkdir -p "$RES"

SOURCES_ALL="qrng urandom prng_short_seed prng_biased prng_fixed prng_stuck"
SOURCES_RSA="qrng urandom prng_short_seed prng_biased prng_fixed"  # skip stuck
PQC_ALGOS="ML-KEM-768 ML-DSA-65 Falcon-512 SLH-DSA-SHAKE-128s"
SIG_NS="200 300 500 1000"

cd "$HIDDEN_RNG"

run_if_missing() {
    local label="$1"
    local out="$2"
    shift 2
    if [ -f "$out" ]; then
        local lines
        lines=$(wc -l < "$out")
        echo "[SKIP] $label   exists ($lines lines)"
        return
    fi
    echo "[RUN ] $label"
    "$@"
}

echo "===== ECDH static keypair campaign ====="
for src in $SOURCES_ALL; do
    run_if_missing "ECDH/$src" "$RES/ecdh_keys_${src}.jsonl" \
        "$PY" -m src.classical.ecdh_keygen \
            --source "$src" --n_keys 10000 \
            --output_path "$RES/ecdh_keys_${src}.jsonl"
done

echo "===== ECDSA keypair campaign ====="
for src in $SOURCES_ALL; do
    run_if_missing "ECDSA-keys/$src" "$RES/ecdsa_keys_${src}.jsonl" \
        "$PY" -m src.classical.ecdsa_keygen \
            --source "$src" --n_keys 10000 --keys-campaign \
            --output_path "$RES/ecdsa_keys_${src}.jsonl"
done

echo "===== ECDSA signature campaign (50 keys × N sigs) ====="
for src in $SOURCES_ALL; do
    for N in $SIG_NS; do
        run_if_missing "ECDSA-sigs/$src/N=$N" "$RES/ecdsa_sigs_${src}_N${N}.jsonl" \
            "$PY" -m src.classical.ecdsa_keygen \
                --source "$src" --n_sigs "$N" --n_sigkeys 50 --sigs-campaign \
                --output_path "$RES/ecdsa_sigs_${src}_N${N}.jsonl"
    done
done

echo "===== PQC keypair campaign (4 algos × 6 sources) ====="
for alg in $PQC_ALGOS; do
    for src in $SOURCES_ALL; do
        run_if_missing "PQC/$alg/$src" "$RES/pqc_${alg}_${src}.jsonl" \
            "$PY" -m src.pqc.pqc_keygen \
                --algorithm "$alg" --source "$src" --n_keys 10000 \
                --output_path "$RES/pqc_${alg}_${src}.jsonl"
    done
done

echo "===== RSA-2048 keypair campaign (skip prng_stuck) ====="
for src in $SOURCES_RSA; do
    run_if_missing "RSA/$src" "$RES/rsa_${src}.jsonl" \
        "$PY" -m src.classical.rsa_keygen \
            --source "$src" --n_keys 10000 \
            --output_path "$RES/rsa_${src}.jsonl"
done

echo ""
echo "===== ALL PRODUCTION CAMPAIGNS COMPLETE ====="
date
