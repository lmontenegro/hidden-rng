#!/bin/bash
# fetch_qrng_dataset.sh — pre-cache QRNG entropy to disk.
#
# Requires:
#   export SEQRNG_TOKEN=<user-token>
#   config/seqrng.yaml pointing at the live endpoint
#
# Usage:
#   bash scripts/fetch_qrng_dataset.sh              # uses package_total from config
#   bash scripts/fetch_qrng_dataset.sh 50000        # override package count

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
cd "${PROJECT_DIR}"

if [ -z "${SEQRNG_TOKEN:-}" ]; then
    echo "error: SEQRNG_TOKEN is not set" >&2
    exit 1
fi

if [ $# -ge 1 ]; then
    python -m src.entropy.seqrng_client --prefetch --packages "$1"
else
    python -m src.entropy.seqrng_client --prefetch
fi
