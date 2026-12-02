#!/bin/bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NATIVE="$SCRIPT_DIR/../cb-mpc"
PATCH="$SCRIPT_DIR/openssl/bn-openssl-3.5.10.patch"

# Keep the native gitlink intact; accept only this patch or its already-applied form.
if git -C "$NATIVE" apply --reverse --check "$PATCH" 2>/dev/null; then
    exit 0
fi
git -C "$NATIVE" apply --check "$PATCH"
git -C "$NATIVE" apply "$PATCH"
