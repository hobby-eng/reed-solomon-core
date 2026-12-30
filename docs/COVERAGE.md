# Test coverage

On 2026-12-22 UTC the tests of version 0.5.0 covered **97.86%** of the source lines that LLVM reports for the Linux x86-64 build with the default features (6,685 of 6,831). The run passed every test the build has: 56 unit tests, 197 tests of the public interface (`tests/suite`), 15 tests of the strict mode (`tests/strict`), which runs in a test process of its own, and the 2 checks of `tests/secret_pages.rs`, a program of one thread whose buffers lie in the kernel's secret memory.

## Measurement

Rust 1.100.1 and cargo-llvm-cov 0.9.1 measured the Linux build on kernel 7.0.0-48-generic, x86-64, with the `protect` feature, which is the default: the buffers lie in protected pages. The measured source, run with two test threads, is version 0.5.0 as committed in `64a27f5b3a04647e7c3b43f30b2bf0f7ab00bdd3`, but for comments and the text of one self-test name, which changed after the run; the SHA-256 fingerprint of the inputs measured is `fc3432c8d1908750110dd71943c4464d93cd28cfa3bbd8a23ee5f1b86dd7b4a9`. The commits after it, up to the tag `v0.5.0`, change documents only; the code changed since is not measured.

What the figure leaves out:

- The build without `protect`, whose buffers lie in the allocator's memory (`src/buffer/heap.rs`). At every push the tests that both builds have pass on it: the suite of the public interface, except its test of protected pages and its example of `clear_stack_once`, and the unit tests that do not need `protect`. The tests of the strict mode, `tests/secret_pages.rs` and `tests/full_heap.rs` need `protect` and run only with it. The lines of this build are not measured.
- The systems other than Linux for x86-64. The tests run on Linux for AArch64, macOS and Windows at every push, without a measurement of their lines.
- The large fields of the field proof, which run before a release with `--ignored`; doctests; files under `tests/`; and the fuzz targets.

An audit under [audits](https://github.com/hobby-eng/reed-solomon-core/blob/main/docs/audits/README.md) that measured coverage records it for the tree it reviewed.

## Reproduce on Linux

From the repository root, with the pinned toolchain.

```sh
cargo llvm-cov --locked --json --summary-only --output-path coverage.json -- --test-threads=2
```

Start with no older test programs in `target/llvm-cov-target`: their lines would be counted too. The figure sums the lines of the files under `src/`. For the source fingerprint, hash each Rust file under `src/` and `tests/`, plus `Cargo.toml`, `Cargo.lock` and `rust-toolchain.toml`. Sort by repository-relative path in byte order. Hash the resulting manifest of lowercase SHA-256 digests, two spaces, path and a line feed per file.

## Coverage by source file

| File                     | Covered lines | Measured lines | Coverage |
| ------------------------ | ------------: | -------------: | -------: |
| `src/buffer.rs`          |            76 |             76 |  100.00% |
| `src/buffer/numbers.rs`  |            29 |             32 |   90.62% |
| `src/buffer/pages.rs`    |            36 |             36 |  100.00% |
| `src/code.rs`            |           200 |            212 |   94.34% |
| `src/code/owned.rs`      |           159 |            161 |   98.76% |
| `src/compare.rs`         |            17 |             17 |  100.00% |
| `src/correct.rs`         |           682 |            688 |   99.13% |
| `src/correct/changes.rs` |           199 |            201 |   99.00% |
| `src/correct/errors.rs`  |            27 |             27 |  100.00% |
| `src/correct/plan.rs`    |           273 |            277 |   98.56% |
| `src/cyclic.rs`          |            10 |             10 |  100.00% |
| `src/cyclic/decode.rs`   |           229 |            234 |   97.86% |
| `src/cyclic/owned.rs`    |           322 |            330 |   97.58% |
| `src/cyclic/words.rs`    |           208 |            210 |   99.05% |
| `src/field.rs`           |           231 |            231 |  100.00% |
| `src/field/binary.rs`    |           115 |            121 |   95.04% |
| `src/field/gf2048.rs`    |            68 |             68 |  100.00% |
| `src/field/gf256.rs`     |            56 |             56 |  100.00% |
| `src/field/gf65536.rs`   |            63 |             63 |  100.00% |
| `src/field/lanes.rs`     |           112 |            112 |  100.00% |
| `src/field/proof.rs`     |            97 |            111 |   87.39% |
| `src/file.rs`            |           100 |            107 |   93.46% |
| `src/file/crc32c.rs`     |            25 |             25 |  100.00% |
| `src/file/facts.rs`      |           150 |            150 |  100.00% |
| `src/file/header.rs`     |           266 |            269 |   98.88% |
| `src/file/pile.rs`       |            45 |             48 |   93.75% |
| `src/file/reading.rs`    |           151 |            154 |   98.05% |
| `src/file/set.rs`        |           432 |            457 |   94.53% |
| `src/file/set/shards.rs` |           372 |            379 |   98.15% |
| `src/file/set/sink.rs`   |            54 |             54 |  100.00% |
| `src/file/set/vote.rs`   |           338 |            341 |   99.12% |
| `src/file/writing.rs`    |           203 |            207 |   98.07% |
| `src/list.rs`            |            50 |             52 |   96.15% |
| `src/recurrence.rs`      |            36 |             37 |   97.30% |
| `src/self_test.rs`       |           300 |            308 |   97.40% |
| `src/sharing.rs`         |           221 |            226 |   97.79% |
| `src/sharing/groups.rs`  |            91 |             95 |   95.79% |
| `src/stack.rs`           |            62 |             62 |  100.00% |
| `src/strict.rs`          |           103 |            105 |   98.10% |
| `src/strict/codes.rs`    |           173 |            173 |  100.00% |
| `src/strict/files.rs`    |           203 |            208 |   97.60% |
| `src/strict/sharing.rs`  |           101 |            101 |  100.00% |
