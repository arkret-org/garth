#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner
cargo test --locked --target wasm32-unknown-unknown --no-default-features --features wasm,public-mls-history --lib --test host_ports
