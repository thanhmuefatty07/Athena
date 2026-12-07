#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLCHAIN_BIN="${RUSTUP_TOOLCHAIN_BIN:-$HOME/.rustup/toolchains/1.100.1-aarch64-apple-darwin/bin}"
if [[ -d "$TOOLCHAIN_BIN" ]]; then
  export PATH="$TOOLCHAIN_BIN:$PATH"
fi

TARGET_DIR="${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}"

cargo build \
  --manifest-path "$SCRIPT_DIR/Cargo.toml" \
  --locked \
  --target wasm32-wasip2 \
  --release \
  --target-dir "$TARGET_DIR"

mkdir -p "$SCRIPT_DIR/prebuilt"
cp "$TARGET_DIR/wasm32-wasip2/release/athena_guest_toon_filter.wasm" "$SCRIPT_DIR/prebuilt/toon_filter.wasm"
cp "$TARGET_DIR/wasm32-wasip2/release/athena_guest_trap_suite.wasm" "$SCRIPT_DIR/prebuilt/trap_suite.wasm"

ls -lh "$SCRIPT_DIR/prebuilt/"*.wasm
