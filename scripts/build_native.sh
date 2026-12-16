#!/bin/bash
set -e

PYTHON_EXE=${PYTHON_EXE:-python3}
BUILD_DIR="native/build"

echo "=== Compilando modulo nativo (Linux + libtins) ==="

command -v g++ >/dev/null || { echo "ERROR: g++ no encontrado"; exit 1; }

$PYTHON_EXE -c "import pybind11" 2>/dev/null || \
    $PYTHON_EXE -m pip install pybind11

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

cmake ../native \
    -DCMAKE_BUILD_TYPE=Release \
    -DPython_EXECUTABLE="$PYTHON_EXE"

cmake --build . --config Release -j "$(nproc)"

echo ""
echo "Modulo: $BUILD_DIR/security_native*.so"