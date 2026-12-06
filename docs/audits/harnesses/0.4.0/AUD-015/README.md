# AUD-015 baseline checks

These commands accompany the [0.4.0 release audit](../../../0.4.0.md#aud-015) of `d3d50115af83f5a34f632ce77c75edbce1814f8c`. They use checked-in source and public fixtures. The registered results name the exact candidate. Commands run on a later version give evidence for that version.

From the repository root, use the workspace Rust 1.100.1 toolchain, Cargo registry cache and formatter cache. `run-capped` must be on `PATH`. The lightweight repeat stage checks the package's file list, all three locked dependency graphs, rustfmt and action pins.

```sh
bash docs/audits/harnesses/0.4.0/AUD-015/repeat.sh
```

The stage exits zero when the commands pass and nonzero when any command fails. RustSec may print the recorded development-only `lru` advisory. Local logs retained by the original audit are under `docs/audits/AUD-015-evidence/`, which Git ignores. The release package excludes these audit scripts. No separate vulnerability fixtures were used for the static findings.

The [exact CI](https://github.com/hobby-eng/reed-solomon-core/actions/runs/47700819828) ran `cargo test --locked` across the native platforms and the release WASM harness in Node 26.13.0. Consult the report's matrix before treating a native or release profile as checked. The longer tagged package/fuzz/provenance workflow is a separate phase.
