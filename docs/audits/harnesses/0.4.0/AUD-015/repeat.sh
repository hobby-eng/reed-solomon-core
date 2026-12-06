#!/usr/bin/env bash
set -euo pipefail

workspace=$(cd .. && pwd -P)
export CARGO_HOME="$workspace/workingspace/cargo"
export RUSTUP_HOME="$workspace/workingspace/rustup"
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_NET_OFFLINE=true

node ../.github/scripts/verify-action-pins.mjs .
run-capped --light --time 2m -- cargo package --locked --offline --list
for manifest in Cargo.toml wasm/Cargo.toml fuzz/Cargo.toml; do
    lockfile=${manifest%Cargo.toml}Cargo.lock
    run-capped --light --time 2m -- cargo fmt --check --manifest-path "$manifest"
    run-capped --light --time 2m -- cargo audit --no-fetch --json -f "$lockfile"
    run-capped --light --time 2m -- cargo deny --manifest-path "$manifest" --offline check advisories bans sources
done
