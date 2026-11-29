#!/usr/bin/env bash
# CI checks. Non-root profiles cannot write to toolchain paths owned by
# root, so every cache lives under $HOME.
set -euo pipefail
cd "${REACTORCIDE_CODE_DIR:-/job/src}"
export HOME="${HOME:-/tmp/home}"
mkdir -p "$HOME"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export PATH="$CARGO_HOME/bin:$PATH" CARGO_TERM_COLOR=never RUSTFLAGS="-D warnings"

if ! command -v rustup >/dev/null 2>&1; then
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none >/dev/null
fi
rustup toolchain install --no-self-update
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked
cargo test --workspace --locked

if ! command -v npm >/dev/null 2>&1; then
    NODE_VERSION=22.12.0
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" | tar -xJ -C "$HOME"
    export PATH="$HOME/node-v${NODE_VERSION}-linux-x64/bin:$PATH"
fi
cd ui
npm ci --ignore-scripts --no-audit --no-fund
npm rebuild esbuild
npm run build
