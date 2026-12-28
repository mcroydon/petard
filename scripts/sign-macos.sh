#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ $# -lt 1 ]]; then
    echo "usage: sign-macos.sh <binary-path>" >&2
    exit 2
fi
if [[ "$(uname -s)" == "Darwin" ]]; then
    codesign --force --sign - --entitlements "$SCRIPT_DIR/entitlements.plist" "$1"
fi
