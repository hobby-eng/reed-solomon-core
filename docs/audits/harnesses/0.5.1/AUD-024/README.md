# AUD-024 public examples and compatibility checks

These are functional checks for reed-solomon-core 0.5.1 at `8e1548590fa1f06bd8c10b761ac8521936ab2131`. They use the two checked-in test fixture modules, the published Rust snippets and the four generator arrays from `mhfe_core` at `4d71a69`, in `src/repair/code.rs`. The numbers used as input are synthetic. No external data or checkout of the consumer is needed to run the tests.

Use the Rust 1.100.1 toolchain for the repository, Cargo with its locked dependencies cached, Bash, jq and Python 3. Run from the repository root. The workspace launcher limits CPU temperature and memory. On other systems run the commands after `--` directly.

```sh
set -euo pipefail
export WORK="$(mktemp -d "$(realpath ../tmp)/rsc-024.XXXXXXXX")"
export CARGO_NET_OFFLINE=true
run-capped -- env WORK="$WORK" bash docs/audits/harnesses/0.5.1/AUD-024/build.sh
run-capped -- "$WORK/checks" --test-threads 1 --nocapture
run-capped -- "$WORK/examples" --test-threads 1
```

All commands should exit 0. The build reads the paths of the compiled library and its dependencies from Cargo. No file in the checkout is replaced. The two binaries stay in the scratch directory.

* The first binary runs four tests. The example in the guide matches indices 77 and 192. A valid header and a damaged second copy can coexist. One changed file can give a digest error. The card test checks 20 input shapes and 810 round trips, including cases with marked positions at the repair limit. The three placements sample the possible locations.
* The second binary runs the README example and nine API examples as printed at this revision. Only the test wrappers, the README entry point invocation and the final success return are supplied. Run where the strict example can allocate protected memory.

The existing `tests/suite/shares.rs` fixture checks the ambiguous report case. To select it, run `run-capped -- cargo test --locked --test suite of_two_shares_that_open_to_different_secrets_neither_is_named`. One test should pass.

