# Public contract and file checks for AUD-020

These checks cover reed-solomon-core 0.5.0 at `a328cdd2cc0f8bfbb7e85ec852ca1fc3cb2967c2`. The path dependency uses the current checkout. A run after an edit describes that edit. All inputs are synthetic or public.

## API contracts

Run from the repository root with Rust 1.100.1. Use the workspace Cargo and Rustup homes and the workspace resource wrapper on the development machine.

```sh
h=docs/audits/harnesses/0.5.0/AUD-020
run-capped -- cargo fmt --manifest-path "$h/Cargo.toml" --check
run-capped -- cargo clippy --manifest-path "$h/Cargo.toml" --target-dir target/aud020-contracts --locked --all-targets -- -D warnings
run-capped -- cargo test --manifest-path "$h/Cargo.toml" --target-dir target/aud020-contracts --locked -- --nocapture
run-capped -- cargo test --manifest-path "$h/Cargo.toml" --target-dir target/aud020-contracts --locked --no-default-features -- --nocapture
```

Each feature selection runs five baseline tests in `contracts.rs` and two follow-up tests in `tests/round_trip.rs`. All seven should pass. The tests exercise the distinct upper thresholds of encoding and sharing, a vote without a quorum, atomic correction at all ten pairs of positions in a five-shard word, a public MHFE-REPAIR-1 parity vector with four marked placeholders, and erasures beyond parity. The threshold test prints the diagnostic for inspection. It asserts the variant and the two limits, leaving the wording free to improve.

The follow-up exercises six pairs of points across 17 field representations with repeated output indexes. It also checks all 35 triples of seven shares with both check modes in the 16 representations that have enough nonzero points. These two tests were added after the baseline run. The fixture filler is deterministic and only suitable for public tests.

## Version 1 file compatibility

Python 3.10 or newer uses the standard library and the [earlier independent codec](../AUD-019/shard_files/reference.py). The driver builds valid sets across both file fields, four thresholds, three block widths, empty and nonempty data, exact block boundaries and both digest modes. The Rust adapter writes files, then reads files made by Python. Each read uses either the full set or exactly a quorum in reverse order, without shard zero.

Use the `wasm32-unknown-unknown` target and Node.js 26.15.0 or the CI pin. Run from the repository root.

```sh
h=docs/audits/harnesses/0.5.0/AUD-020
a=docs/audits/harnesses/0.5.0/AUD-019/shard_files
run-capped -- cargo build --locked --manifest-path "$a/Cargo.toml" --target-dir target/aud020-ref --bin said
run-capped -- cargo build --locked --manifest-path "$a/Cargo.toml" --target-dir target/aud020-ref --lib --target wasm32-unknown-unknown
python3 -IB "$h/files.py" target/aud020-ref/debug/said
SAID_WASM=target/aud020-ref/wasm32-unknown-unknown/debug/said_wasm.wasm python3 -IB "$h/files.py" "$a/said.mjs"
```

Each run prints `280 writes, 1206 files, 560 reads, all equal`. The two engines receive the same cases. All commands exit zero on success. A build error, failed assertion, missing answer or mismatch exits nonzero.
