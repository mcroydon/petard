#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/target/workers"
mkdir -p "${OUT_DIR}"

BLOOD_BIN="${BLOOD_BIN:-$(command -v blood || echo "$HOME/.blood/bin/blood")}"

# On macOS, Xcode's Apple Clang lacks the wasm32 backend; auto-detect Homebrew LLVM clang if installed.
if [[ "$(uname -s)" == "Darwin" && -z "${BLOOD_CC:-}" ]]; then
    if [[ -x /opt/homebrew/opt/llvm/bin/clang ]]; then
        export BLOOD_CC=/opt/homebrew/opt/llvm/bin/clang
    elif [[ -x /usr/local/opt/llvm/bin/clang ]]; then
        export BLOOD_CC=/usr/local/opt/llvm/bin/clang
    fi
fi

# Locate wasm-ld (native wasm-ld, Homebrew lld, or rustup rust-lld symlink)
if [[ -z "${BLOOD_WASM_LD:-}" ]]; then
    if command -v wasm-ld >/dev/null 2>&1; then
        export BLOOD_WASM_LD="$(command -v wasm-ld)"
    elif [[ -x /opt/homebrew/opt/lld/bin/wasm-ld ]]; then
        export BLOOD_WASM_LD=/opt/homebrew/opt/lld/bin/wasm-ld
    elif [[ -x /usr/local/opt/lld/bin/wasm-ld ]]; then
        export BLOOD_WASM_LD=/usr/local/opt/lld/bin/wasm-ld
    else
        RUST_LLD="$(ls "$HOME"/.rustup/toolchains/*/lib/rustlib/*/bin/rust-lld 2>/dev/null | head -n1 || true)"
        if [[ -n "${RUST_LLD}" ]]; then
            mkdir -p /tmp/petard-wasm-ld
            ln -sf "${RUST_LLD}" /tmp/petard-wasm-ld/wasm-ld
            export BLOOD_WASM_LD=/tmp/petard-wasm-ld/wasm-ld
        fi
    fi
fi

if [[ -z "${BLOOD_WASM_LD:-}" ]]; then
    echo "ERROR: wasm-ld not found (install lld or rustup, or set BLOOD_WASM_LD)" >&2
    exit 1
fi

(
    cd "${ROOT_DIR}/examples/workers/blood_worker"
    BLOOD_CPU=-mno-simd128 "${BLOOD_BIN}" build blood_worker.handle \
        --target wasm32-unknown-unknown --emit cdylib --opt z \
        -o "${OUT_DIR}/blood_worker.wasm"
)
echo "built ${OUT_DIR}/blood_worker.wasm"
