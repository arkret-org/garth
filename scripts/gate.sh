#!/usr/bin/env sh

set -eu

quick=0
if [ "${1:-}" = "--quick" ]; then
    quick=1
fi

cd "$(dirname "$0")/.."

cargo test --locked -p xtask
cargo xtask check-layering

# Scoped to this package on purpose. The SDK is a sibling path dependency, and
# `cargo fmt --all` reaches into that repository and rewrites it.
echo "==> cargo +nightly fmt -- --check"
cargo +nightly fmt -- --check

cargo check --locked --lib --features native,public-mls-history

echo "==> cargo check --workspace --all-features"
cargo check --workspace --all-features

echo "==> cargo clippy --locked --workspace --no-deps --all-features --all-targets -- -D warnings"
cargo clippy --locked --workspace --no-deps --all-features --all-targets -- -D warnings

echo "==> cargo test --workspace --all-features"
cargo test --workspace --all-features

if [ "$quick" -eq 0 ]; then
    echo "==> cargo check --target wasm32-unknown-unknown --no-default-features --features wasm"
    cargo check --target wasm32-unknown-unknown --no-default-features --features wasm
    sh scripts/test-wasm.sh
fi

echo "gate: PASS"
