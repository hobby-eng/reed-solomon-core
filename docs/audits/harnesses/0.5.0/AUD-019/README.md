# AUD-019: programs of the audit

These programs belong to AUD-019, the audit of the tree that is prepared as version 0.5.0, on commit `25c792fe5961d752471143dce85f56d1072cbfdb` with uncommitted changes (tree `69351c64b35f80d759a42d35b1e0b4ba2f590ccb`). They use synthetic data only. Run on a later tree, they say something about that tree.

They need Rust 1.100.1 and x86-64 Linux; `memcheck.sh` needs Valgrind 3.26. Build from the repository root, once for each set of features:

```sh
cargo build --locked --release --manifest-path docs/audits/harnesses/0.5.0/AUD-019/Cargo.toml --target-dir target/aud019
cargo build --locked --release --manifest-path docs/audits/harnesses/0.5.0/AUD-019/Cargo.toml --target-dir target/aud019-protect --features protect
```

| Command | What it checks | Expected |
| --- | --- | --- |
| `target/aud019/release/timing 1000000` | Dudect timing of the comparison and of sharing, opening and correcting in five fields. The first line is a control that must show | Exit 0 in half a minute; a case is marked when two runs show \|t\| above 4.5 |
| `target/aud019/release/timing 8000000` | The same with eight times the samples, about 2 GB of memory | The two cases of `correct` in GF(2^11) and GF(2^10) differ and the exit code is 1; the next row says why. Every other case stays below 4.5 |
| `target/aud019/release/first_byte 1000000` | That this difference is the search for a syndrome other than zero, which stops at the first such byte, and not the arithmetic | Exit 0, four lines `as told` |
| `docs/audits/harnesses/0.5.0/AUD-019/memcheck.sh target/aud019/release/marks` | Branches and addresses that follow from bytes marked secret, in eleven calls | Exit 0: only the control, the check that symbols are elements of the field and the verdict on a digest report |
| `target/aud019/release/alloc_failure` | Eighteen calls with each of their allocations refused in turn | Exit 0; 380 endings, all `Returned` (309 with `protect`) |
| `target/aud019/release/sharing_edges` | Findings SEC001, API001 and API003 | Exit 0 while the findings stand; once one is fixed, a failed assertion and exit code 101 |
| `target/aud019/release/long_plan` | Finding ARC007: plans of changes in shards longer than one stripe of the decoder, which no test of the crate makes | Exit 0 in a minute, `108 plans` … `every change found and made` |
| `target/aud019-protect/release/observed kept` | Finding DOC005: pages that stay after the last buffer | `held 40, after the drop 16, after lockable_bytes 0` |
| `(ulimit -S -l 64; target/aud019-protect/release/observed limit)` | Finding DOC006: the raised lock limit | 65536 before the first buffer, the hard limit after it |
| `(ulimit -l 4096; target/aud019-protect/release/observed given)` | Finding DOC008, and that a strict call refuses an owned buffer that is not locked | `Ok((Some(Unprotected), true))` |

Run `timing`, `alloc_failure` and `memcheck.sh` with the programs of `target/aud019-protect` too. Timing needs a quiet machine and one core: put `taskset -c 2` before it.

`src/timing.rs`, `src/secret_marks.rs` and `src/alloc_failure.rs` are the workspace's templates for version 3 of the audit procedure, unchanged.

## Shard files against an independent program

`shard_files/reference.py` writes and reads shard files, sets, repairs and votes as docs/TECHNICAL.md describes them, with the standard library of Python and no code of the crate. It starts `said`, a small program built on the crate, gives both the same files, whole, damaged and forged, and compares every line they say. Its author had read the crate's source before.

```sh
cargo build --locked --manifest-path docs/audits/harnesses/0.5.0/AUD-019/shard_files/Cargo.toml --target-dir target/aud019-files --bins
cargo build --locked --manifest-path docs/audits/harnesses/0.5.0/AUD-019/shard_files/Cargo.toml --target-dir target/aud019-files --lib --target wasm32-unknown-unknown
python3 -I docs/audits/harnesses/0.5.0/AUD-019/shard_files/reference.py target/aud019-files/debug/said 1000 11
SAID_WASM=target/aud019-files/wasm32-unknown-unknown/debug/said_wasm.wasm python3 -I docs/audits/harnesses/0.5.0/AUD-019/shard_files/reference.py docs/audits/harnesses/0.5.0/AUD-019/shard_files/said.mjs 1000 12
target/aud019-files/debug/hostile votes
target/aud019-files/debug/corpus sets fuzz/corpus/sets
```

The two numbers are the count of random piles and the seed. Each comparison takes half a minute and ends with `differences: 0` and exit code 0; another code means a difference, which it prints. The second run is the same in WebAssembly, where `usize` has 32 bits, and needs Node.js. `hostile votes` checks 600 votes whose wrong files are known. `corpus` counts the outcomes that the inputs of a fuzz target reach, for finding ARC004; the corpus is what a run of that target leaves.
