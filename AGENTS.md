# reed-solomon-core

Reed–Solomon coding for sets of shards. Workspace rules: `AGENTS.md` in the workspace root, and the
coding guide it names (CORE, RUST, TOOL, DOC).

Toolchain: Rust 1.100.1 (`rust-toolchain.toml`). On the development machine set `CARGO_HOME` and
`RUSTUP_HOME` as the workspace rules say, and start every cargo command through `run-capped`.

Fast gates (CORE-43):

- `cargo fmt --check`, and `dprint check` for the Markdown
- `cargo clippy --all-targets -- -D warnings`
- `cargo clippy --no-default-features --features alloc --all-targets -- -D warnings` (buffers in
  the allocator's memory)
- `cargo clippy --no-default-features -- -D warnings` (the crate without an allocator)
- `cargo clippy --target wasm32-unknown-unknown -- -D warnings`, and `cargo fmt --check` and
  `cargo clippy --target wasm32-unknown-unknown -- -D warnings` with `--manifest-path wasm/Cargo.toml`
- `cargo clippy --no-default-features --target thumbv7em-none-eabihf -- -D warnings`, and with
  `--features alloc`: a target without an operating system (`rustup target add` it first)
- `cargo test`, and `cargo test --no-default-features --features alloc`
- `cargo test --no-default-features`: the unit tests and the self-test without an allocator
- `cargo doc --no-deps`, and with `--no-default-features`, both with `RUSTDOCFLAGS="-D warnings"`
- `cargo fmt --check --manifest-path fuzz/Cargo.toml` and `cargo clippy --manifest-path
  fuzz/Cargo.toml --all-targets -- -D warnings`: the fuzz targets
- `cargo clippy --all-targets --target <target> -- -D warnings` for `aarch64-linux-android`,
  `aarch64-apple-ios` and `aarch64-apple-ios-sim`, which no runner tests yet
- the checks of `wasm/` in Node: `cargo build --release --manifest-path wasm/Cargo.toml --target
  wasm32-unknown-unknown`, then `node wasm/run.mjs
  wasm/target/wasm32-unknown-unknown/release/reed_solomon_core_wasm_checks.wasm`

CI (`.github/workflows/ci.yml`) runs these gates on x86-64 Linux, the checks of `wasm/` in Node, and
the tests on ARM Linux, macOS and Windows; `docs/audits/TARGETS.md` says how each target is checked; `audit.yml` holds `Cargo.lock`, `fuzz/Cargo.lock` and `wasm/Cargo.lock` against the RustSec advisories.

Before a release, and after a change of the decoder, the shard file or a call on sets: the fuzz
targets under `fuzz/` (`files`, `sets`, `plans`, `cyclic`, `calls`) run under the sanitizer, `cargo +nightly
fuzz run --fuzz-dir fuzz --target x86_64-unknown-linux-gnu <target> -- -max_total_time=60
-rss_limit_mb=3000 -max_len=4096` (the release workflow runs each for 90 seconds before it packages a tag), after `cargo +nightly run --manifest-path fuzz/Cargo.toml
--example seeds --target x86_64-unknown-linux-gnu -- fuzz/corpus/files` gives `files` whole sets to
start from; and the proof that each field is one checks its largest fields, `cargo test --release
--lib field::proof -- --ignored` (minutes). A change of the field arithmetic runs `cargo run --release --no-default-features
--features alloc --example timing`: products and inverses must take the same time whatever their
elements, which only the compiled code shows (exit code 0); the release workflow runs it before it
packages a tag. The release commit runs the whole release workflow by hand on a draft branch before
it is tagged (`gh workflow run release.yml --ref <branch> -f tag=v<version>`): such a run ends with
the package and attests nothing.

Layout: `src/buffer*` the memory every result and working buffer of data lies in, protected
pages or the allocator's; `src/strict*` the strict mode, the calls for a secret in the open;
`src/stack.rs` the clearing of the stack below a call that worked on data; `src/compare.rs` the comparison of short values that follow from a secret; `src/list.rs` the short lists of a search; `src/field*` the named fields, those of `Field::binary` and the word-wide scaling kernel;
`src/code*` the code, its sources and the whole-shard helpers; `src/correct*` the decoder, the correction and the plan of
changes for marked gaps; `src/cyclic*` the cyclic code in the caller's memory (`words.rs`) and in
its own (`owned.rs`), with the search of one word (`decode.rs`); `src/recurrence.rs`
Berlekamp–Massey for both codes; `src/sharing*` Shamir's sharing of a secret, its digest, reports and groups; `src/self_test.rs` the known answers a program runs at start; `src/file*` the shard file, its header, checksum and reading, and sets of
files (`pile`, `set`, `writing`), with the vote that names the files that differ from the rest
(`set/vote`); `tests/strict/` the strict mode, in a test process of its own whose lock limit
no other test uses up, with every strict call under a spent limit in `lock_limit.rs`;
`tests/shared/` the test data both test programs draw; `tests/secret_pages.rs` a program of one thread, with no test harness,
whose buffers lie in Linux's secret memory; `tests/full_heap.rs` a program with an allocator that
refuses, the one place of `unsafe` in the package, where every strict call answers `Memory`; `tests/suite/` the tests against an independent implementation, over every choice
of shards, of shard files written apart and damaged, and of sets put together from their files.
Keep `docs/API.md` in sync with public Rust calls and their contracts. Update
`docs/TECHNICAL.md` when the algorithms, file format or implementation guarantees change.

The crate holds no key; its one cryptographic function is SHA-256, of the data, of a shared
secret and of the shards a plan is made for, from the `sha2` crate, never written here. It never
indexes a table by a byte of a shard and never branches on one in the scaling kernel or in the
checksum; keep that when changing `src/field/lanes.rs` and `src/file/crc32c.rs`. Every buffer
that holds data or values that follow from it is wiped
when let go, every result that holds data and every working buffer of its bytes is a `Buffer`,
and no `Debug` text shows data; keep that in new code (`docs/TECHNICAL.md`, Secrets in memory).
A new buffer of data comes from `Buffer::zeros`, or for numbers from `Numbers::zeros`, which a
strict call checks before anything goes in, and the calls of `src/strict*` take a secret only through the sealed `Held` traits; a new
call that handles data gets its strict counterpart (`docs/TECHNICAL.md`, The strict mode) and runs
its body in `crate::cleared`, which clears the stack below it with `protect`.

## Audits

An audit, a review of findings or a remediation follow-up of this repository follows the workspace's audit rules, `../.github/instructions/audits.instructions.md`, and the procedure files they name in `../.github/audits/`: `FULL_AUDIT_GUIDE_V2.md` (section 17 for Rust crates and every target they are built for), `FULL_AUDIT_GUIDE_V3.md` before a major release, `AUDIT_STANDARD.md`, `AUDIT_TEMPLATE.md`, and the schemas `audit-version.schema.json` and `audit-report-rust.schema.json`. Section 17's targets, their runners and the fuzzing budgets are in [`docs/audits/TARGETS.md`](docs/audits/TARGETS.md). Each version has one record, `docs/audits/<version>.md` and `docs/audits/json/<version>.json`, its harnesses in `docs/audits/harnesses/<version>/`.
