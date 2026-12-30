# Test coverage

On 2026-12-30 UTC the tests of version 0.5.1 covered **98.22%** of the source lines that LLVM reports for the Linux x86-64 build with the default features (6,746 of 6,868). The run passed every test the build has: 58 unit tests, 205 tests of the public interface (`tests/suite`), 15 tests of the strict mode (`tests/strict`), which runs in a test process of its own, the 2 checks of `tests/secret_pages.rs`, a program of one thread whose buffers lie in the kernel's secret memory, and the 53 calls of `tests/full_heap.rs` on a heap that refuses.

## Measurement

Rust 1.100.1 and cargo-llvm-cov 0.9.1 measured the Linux build on kernel 7.0.0-56-generic, x86-64, with the `protect` feature, which is the default: the buffers lie in protected pages. The measured source, run with two test threads, is that of version 0.5.1; the SHA-256 fingerprint of its inputs is `e358f333da1c807eb4454bc452c54aec0396f565ba2d433294e9701a918f2cb0`.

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
| `src/code.rs`            |           201 |            212 |   94.81% |
| `src/code/owned.rs`      |           159 |            161 |   98.76% |
| `src/compare.rs`         |            17 |             17 |  100.00% |
| `src/correct.rs`         |           683 |            688 |   99.27% |
| `src/correct/changes.rs` |           199 |            201 |   99.00% |
| `src/correct/errors.rs`  |            27 |             27 |  100.00% |
| `src/correct/plan.rs`    |           273 |            277 |   98.56% |
| `src/cyclic.rs`          |            10 |             10 |  100.00% |
| `src/cyclic/decode.rs`   |           229 |            234 |   97.86% |
| `src/cyclic/owned.rs`    |           323 |            330 |   97.88% |
| `src/cyclic/words.rs`    |           208 |            210 |   99.05% |
| `src/field.rs`           |           231 |            231 |  100.00% |
| `src/field/binary.rs`    |           115 |            121 |   95.04% |
| `src/field/gf2048.rs`    |            68 |             68 |  100.00% |
| `src/field/gf256.rs`     |            56 |             56 |  100.00% |
| `src/field/gf65536.rs`   |            63 |             63 |  100.00% |
| `src/field/lanes.rs`     |           112 |            112 |  100.00% |
| `src/field/proof.rs`     |            97 |            111 |   87.39% |
| `src/file.rs`            |           101 |            107 |   94.39% |
| `src/file/crc32c.rs`     |            25 |             25 |  100.00% |
| `src/file/facts.rs`      |           150 |            150 |  100.00% |
| `src/file/header.rs`     |           266 |            269 |   98.88% |
| `src/file/pile.rs`       |            47 |             48 |   97.92% |
| `src/file/reading.rs`    |           152 |            154 |   98.70% |
| `src/file/set.rs`        |           433 |            457 |   94.75% |
| `src/file/set/shards.rs` |           378 |            379 |   99.74% |
| `src/file/set/sink.rs`   |            54 |             54 |  100.00% |
| `src/file/set/vote.rs`   |           338 |            341 |   99.12% |
| `src/file/writing.rs`    |           205 |            207 |   99.03% |
| `src/list.rs`            |            50 |             52 |   96.15% |
| `src/recurrence.rs`      |            36 |             37 |   97.30% |
| `src/self_test.rs`       |           300 |            308 |   97.40% |
| `src/sharing.rs`         |           222 |            226 |   98.23% |
| `src/sharing/groups.rs`  |            95 |             95 |  100.00% |
| `src/stack.rs`           |            99 |             99 |  100.00% |
| `src/strict.rs`          |           104 |            105 |   99.05% |
| `src/strict/codes.rs`    |           173 |            173 |  100.00% |
| `src/strict/files.rs`    |           205 |            208 |   98.56% |
| `src/strict/sharing.rs`  |           101 |            101 |  100.00% |
