# Test coverage

On 2026-11-30 UTC the tests of version 0.3.0 covered **98.29%** of the source lines that LLVM reports for the Linux x86-64 build with the default features (6,282 of 6,391). The run passed every test the build has: 53 unit tests, 157 tests of the public interface (`tests/suite`), 9 tests of the strict mode (`tests/strict`), which runs in a test process of its own, and the 2 checks of `tests/secret_pages.rs`, a program of one thread whose buffers lie in the kernel's secret memory.

## Measurement

Rust 1.99.1 and cargo-llvm-cov 0.9.1 measured the Linux build on kernel 7.0.0-44-generic, x86-64, with the `protect` feature, which is the default: the buffers lie in protected pages. The measured source is version 0.3.0 as committed in `56aa41872a6c2309d4d2b65ad08c3f033e515eb2`, with two test threads; the SHA-256 fingerprint of its inputs is `e2434ecc5a0e26dab2418f73b521eea9b1a9cc17b0cc28d9fa4c5f7faee7bf65`. The commits after it, up to the release of 0.3.0, change comments and documents only. Version 0.4.0 changes the code, the tests, the dependencies and the compiler; its coverage is measured before its release.

What the figure leaves out:

- The build without `protect`, whose buffers lie in the allocator's memory (`src/buffer/heap.rs`). The same tests pass on it at every push; its lines are not measured.
- The systems other than Linux for x86-64. The tests run on Linux for AArch64, macOS and Windows at every push, without a measurement of their lines.
- The large fields of the field proof, which run before a release with `--ignored`; doctests; files under `tests/`; and the fuzz targets.

An audit under [audits](https://github.com/hobby-eng/reed-solomon-core/blob/main/docs/audits/README.md) that measured coverage records it for the tree it reviewed.

## Reproduce on Linux

From the repository root, with the pinned toolchain.

```sh
cargo llvm-cov --locked --json --summary-only --output-path coverage.json -- --test-threads=2
```

The figure sums the lines of the files under `src/`. For the source fingerprint, hash each Rust file under `src/` and `tests/`, plus `Cargo.toml`, `Cargo.lock` and `rust-toolchain.toml`. Sort by repository-relative path in byte order. Hash the resulting manifest of lowercase SHA-256 digests, two spaces, path and a line feed per file.

## Coverage by source file

| File                     | Covered lines | Measured lines | Coverage |
| ------------------------ | ------------: | -------------: | -------: |
| `src/buffer.rs`          |            82 |             82 |  100.00% |
| `src/buffer/numbers.rs`  |            32 |             33 |   96.97% |
| `src/buffer/pages.rs`    |            27 |             27 |  100.00% |
| `src/code.rs`            |           190 |            202 |   94.06% |
| `src/code/owned.rs`      |           107 |            108 |   99.07% |
| `src/correct.rs`         |           702 |            704 |   99.72% |
| `src/correct/changes.rs` |           209 |            209 |  100.00% |
| `src/correct/errors.rs`  |            27 |             27 |  100.00% |
| `src/correct/plan.rs`    |           292 |            295 |   98.98% |
| `src/cyclic.rs`          |            10 |             10 |  100.00% |
| `src/cyclic/decode.rs`   |           235 |            237 |   99.16% |
| `src/cyclic/owned.rs`    |           309 |            312 |   99.04% |
| `src/cyclic/words.rs`    |           191 |            192 |   99.48% |
| `src/field.rs`           |           242 |            242 |  100.00% |
| `src/field/binary.rs`    |            63 |             69 |   91.30% |
| `src/field/gf2048.rs`    |            70 |             70 |  100.00% |
| `src/field/gf256.rs`     |            58 |             58 |  100.00% |
| `src/field/gf65536.rs`   |            64 |             64 |  100.00% |
| `src/field/lanes.rs`     |           118 |            118 |  100.00% |
| `src/field/proof.rs`     |           106 |            120 |   88.33% |
| `src/file.rs`            |           106 |            115 |   92.17% |
| `src/file/crc32c.rs`     |            28 |             28 |  100.00% |
| `src/file/facts.rs`      |           151 |            151 |  100.00% |
| `src/file/header.rs`     |           273 |            276 |   98.91% |
| `src/file/pile.rs`       |            49 |             50 |   98.00% |
| `src/file/reading.rs`    |           160 |            163 |   98.16% |
| `src/file/set.rs`        |           451 |            476 |   94.75% |
| `src/file/set/shards.rs` |           392 |            398 |   98.49% |
| `src/file/set/sink.rs`   |            58 |             58 |  100.00% |
| `src/file/set/vote.rs`   |           340 |            343 |   99.13% |
| `src/file/writing.rs`    |           214 |            216 |   99.07% |
| `src/list.rs`            |            52 |             52 |  100.00% |
| `src/recurrence.rs`      |            40 |             40 |  100.00% |
| `src/self_test.rs`       |           284 |            292 |   97.26% |
| `src/stack.rs`           |            59 |             59 |  100.00% |
| `src/strict.rs`          |           133 |            134 |   99.25% |
| `src/strict/codes.rs`    |           152 |            152 |  100.00% |
| `src/strict/files.rs`    |           206 |            209 |   98.56% |
