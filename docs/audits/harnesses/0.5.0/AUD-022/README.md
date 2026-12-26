# AUD-022: programs of the audit

These programs belong to AUD-022, the audit of commit `2740342ad8f1a0a18ca3502ef39ac1b90f4a7836`, tree `d79a98257730f3c24558bf64cfa8d26313f78cb4`, which is `main` after the release of 0.5.0. They use synthetic data only. The path dependency takes the current checkout, so a run on a later commit checks that commit.

They need Rust 1.100.1. `refused` and `limit` need Linux, the comparison in WebAssembly the target `wasm32-unknown-unknown` and Node.js 26.15.0 or the version CI pins. Build from the repository root:

```sh
h=docs/audits/harnesses/0.5.0/AUD-022
cargo build --locked --release --manifest-path "$h/Cargo.toml" --target-dir target/aud022
cargo build --locked --release --manifest-path "$h/Cargo.toml" --target-dir target/aud022 --lib --target wasm32-unknown-unknown
cargo build --locked --release --manifest-path "$h/Cargo.toml" --target-dir target/aud022-protect --features protect --bin refused --bin limit
```

| Command | What it checks | Expected |
| --- | --- | --- |
| `target/aud022/release/brute` | Plans, corrections, cyclic codes, sharing and reports against brute force in arithmetic of its own, bit by bit; every degree from 2 to 16; the limits of each call. A name such as `decode` runs one comparison, a number after it sets the seed | Exit 0 in about a minute, eight lines with the counts, among them 69,334 polynomials, 220,485 columns, 101,728 cyclic words, 40,000 reports and 3,000 group sharings |
| `target/aud022/release/piles 100000 7` | Random piles of shard files whose checksums hold and whose facts an attacker chose, with the heap and the time of each | Exit 0 in half a minute, first line `piles 100000, hash c6621ef0a792614c`; the times and the heap are for reading |
| `node "$h/run.mjs" target/aud022/wasm32-unknown-unknown/release/aud022.wasm 100000 7` | The comparisons and the same piles for a machine of 32 bits | Exit 0 in a minute, eight comparisons run to their end and the same hash |
| `target/aud022-protect/release/refused` | Finding API001: the heap refuses every allocation of a call from the n-th on, in a child process for each n | Exit 0, each answer `Ok` or `Memory`, last line `0 ended the process` |
| `target/aud022-protect/release/limit` | The same with a real limit of the address space, 200 limits for each call | Exit 0 in seconds, no strict call ended. `encode` can end at a few limits by a memory fault: there the kernel cannot let the stack of the main thread grow for the clearing, an observation of the audit and not this finding |

On the audited commit both end with exit code 1, which is API001: `refused` says `32 ended the process`, and `limit` finds one of 200 limits for each strict call whose heap was filled first. To see that, check out that commit and copy this folder into it.
