#!/bin/bash
# install_liboqs.sh — Build liboqs + oqs-python from source
# Supports custom RNG injection for entropy experiments
#
# Prerequisites (Ubuntu/Debian):
#   sudo apt-get install -y cmake gcc g++ libssl-dev python3-dev ninja-build git
#
# Prerequisites (macOS):
#   brew install cmake openssl ninja
#
# Usage:
#   bash scripts/install_liboqs.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="${PROJECT_DIR}/build_deps"

echo "=== Building liboqs + oqs-python from source ==="
echo "Build dir: ${BUILD_DIR}"

mkdir -p "${BUILD_DIR}"
cd "${BUILD_DIR}"

# --- 1. Clone and build liboqs ---
echo ""
echo "--- Step 1: Building liboqs ---"
if [ ! -d "liboqs" ]; then
    git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git
fi

cd liboqs
mkdir -p build && cd build

cmake -GNinja \
    -DCMAKE_INSTALL_PREFIX="${BUILD_DIR}/install" \
    -DBUILD_SHARED_LIBS=ON \
    -DOQS_BUILD_ONLY_LIB=OFF \
    -DCMAKE_BUILD_TYPE=Release \
    ..

ninja -j$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
ninja install

echo "liboqs installed to ${BUILD_DIR}/install"

# --- 2. Clone and install oqs-python ---
echo ""
echo "--- Step 2: Installing oqs-python ---"
cd "${BUILD_DIR}"

if [ ! -d "liboqs-python" ]; then
    git clone --depth 1 https://github.com/open-quantum-safe/liboqs-python.git
fi

cd liboqs-python

# Point to our custom liboqs build
export liboqs_DIR="${BUILD_DIR}/install"
export LD_LIBRARY_PATH="${BUILD_DIR}/install/lib:${LD_LIBRARY_PATH:-}"
export DYLD_LIBRARY_PATH="${BUILD_DIR}/install/lib:${DYLD_LIBRARY_PATH:-}"

pip install . --break-system-packages 2>/dev/null || pip install .

# --- 3. Verify installation ---
echo ""
echo "--- Step 3: Verification ---"

python3 -c "
import oqs
print(f'oqs-python version: OK')
print(f'Supported KEMs: {len(oqs.get_enabled_kem_mechanisms())}')
print(f'Supported Sigs: {len(oqs.get_enabled_sig_mechanisms())}')
print(f'ML-KEM-768 available: {\"ML-KEM-768\" in oqs.get_enabled_kem_mechanisms()}')
print(f'ML-DSA-87 available: {\"ML-DSA-87\" in oqs.get_enabled_sig_mechanisms()}')
"

echo ""
echo "=== Done! ==="
echo ""
echo "Add to your shell profile:"
echo "  export LD_LIBRARY_PATH=\"${BUILD_DIR}/install/lib:\$LD_LIBRARY_PATH\""
echo ""
echo "Or on macOS:"
echo "  export DYLD_LIBRARY_PATH=\"${BUILD_DIR}/install/lib:\$DYLD_LIBRARY_PATH\""
