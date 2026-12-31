#!/usr/bin/env bash
# Run from the repository root. Use a fresh scratch directory for each run.
set -euo pipefail
: "${WORK:?Set WORK to a private scratch directory}"
here=$(dirname "$(realpath "$0")")
cargo build --locked --offline --lib --message-format=json > "$WORK/build.jsonl"
rlib=$(jq -r 'select(.reason=="compiler-artifact" and .target.name=="reed_solomon_core") |
    .filenames[] | select(endswith(".rlib"))' "$WORK/build.jsonl")
test -f "$rlib"
paths=()
while IFS= read -r dir; do
    paths+=("-L" "dependency=$dir")
done < <(jq -r 'select(.reason=="compiler-artifact") | .filenames[] |
    sub("/[^/]+$"; "")' "$WORK/build.jsonl" | sort -u)
compile=(rustc --edition=2024 --test "${paths[@]}" --extern "reed_solomon_core=$rlib")
"${compile[@]}" "$here/checks.rs" -o "$WORK/checks"
python3 -IB "$here/examples.py" | "${compile[@]}" - -o "$WORK/examples"
