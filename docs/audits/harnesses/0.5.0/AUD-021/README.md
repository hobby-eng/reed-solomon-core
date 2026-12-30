# AUD-021: programs of the audit

These programs belong to AUD-021, the audit of 0.5.0 after the fixes of AUD-020: commit `a328cdd2cc0f8bfbb7e85ec852ca1fc3cb2967c2` with uncommitted changes, tree `2f9d1bbc80237666c8a19d40d16aec6c3e7bd583`. They use synthetic data only. The path dependency takes the current checkout, so a run on a later tree says something about that tree.

They need Rust 1.100.1. `residue` needs Linux, the comparisons Python 3.10 or newer and Node.js 26.15.0 or the version CI pins, and the target `wasm32-unknown-unknown`. Build from the repository root:

```sh
h=docs/audits/harnesses/0.5.0/AUD-021
cargo build --locked --release --manifest-path "$h/Cargo.toml" --target-dir target/aud021
cargo build --locked --release --manifest-path "$h/Cargo.toml" --target-dir target/aud021-protect --features protect --bin residue
cargo build --locked --release --manifest-path "$h/Cargo.toml" --target-dir target/aud021 --lib --target wasm32-unknown-unknown
wasm=target/aud021/wasm32-unknown-unknown/release/aud021.wasm
```

| Command | What it checks | Expected |
| --- | --- | --- |
| `target/aud021/release/near` | Every correction in small codes over GF(4) and GF(8), for every received word and every set of marked places, against a search for the nearest word in arithmetic of its own | Exit 0 in about two minutes; 18,056 and 15,228,928 cases of `Code`, 32,844,160 of `CyclicWords` |
| `target/aud021/release/share` | In GF(4) and GF(8), that fewer shares than the threshold are spread evenly and alike for every secret; the largest share counts of six fields | Exit 0 at once. The table of digests and the last two lines are for reading |
| `target/aud021/release/collude` | Finding DOC002: holders who change their shares together have an untouched share named | Exit 0, five lines; the rest open the secret in each |
| `target/aud021/release/both` and `node "$h/both.mjs" "$wasm"` | 60,000 random calls and 9,683 lengths near `usize::MAX`, with 64 and with 32 bits | Both print `sizes 9683 hash 8d26161f5b78c1cd` |
| `python3 -IB "$h/hostile.py" target/aud021/release/say` | Shard files with every value of every header byte, cut or changed at every place, against a reader written from docs/TECHNICAL.md | Exit 0 in half a minute, `124961 files, differences 0` |
| `python3 -IB "$h/hostile.py" node "$h/say.mjs" "$wasm"` | The same in WebAssembly | The same |
| `target/aud021/release/votes` | 6,000 votes against a search in arithmetic of its own; digests with each bit changed | Exit 0 |
| `target/aud021/release/refuse` | Calls on files with each allocation refused in turn, and refusals at a late block | Exit 0; outputs are kept or zero, never half written |
| `target/aud021/release/costs` | Time, memory and steps of hostile piles, and that no vote takes more steps than `vote_work` says | Exit 0; the times are for reading |
| `target/aud021-protect/release/residue leaky none share secret report more encode correct plan word files rebuild` | What a call leaves in the memory of its process, with `protect`. `leaky` is the control and must be found | Exit 0, `0 of 12 cases failed` |
| the same with `strict-` before each case but `leaky`, also `strict-panic` and `strict-reshare` | The same for strict calls | Exit 0 |
| `target/aud021/release/residue leaky none share secret report files rebuild plan` | Finding DOC003: the same without `protect` | Exit 1: `secret` and `rebuild` leave the secret on the stack, and `files` a piece of it. The documents say so |

`residue` starts itself as a child and reads the child's memory through `/proc`. With `threads-` before a case the child has a second thread, and its buffers lie in ordinary pages instead of the kernel's secret memory. The calls themselves run on the main thread. The program skips a mapping whole when it cannot read a page of it, as the guard page of a thread's stack, so it does not search the stack of any other thread; such mappings are counted as unreadable.
