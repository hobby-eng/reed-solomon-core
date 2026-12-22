#!/usr/bin/env bash
# memcheck.sh MARKS_BINARY: every case of `marks` under Valgrind's Memcheck. A report is a branch or
# an address that follows from bytes marked secret. Three places may report: the check that every
# symbol is an element of the field, the verdict on a digest, both of which become the answer of the
# call, and the control `leaky`, which must report. Exit code 1: any other place reports, or the
# control stays silent.
set -u
bin=$1 bad=0
allowed='in_field|check_symbols|symbols \(|Sources>::symbols|canonical|Sharing>::open'
for case in $("$bin" list); do
  out=$(${VALGRIND:-valgrind} --error-exitcode=99 --track-origins=yes --num-callers=12 "$bin" "$case" 2>&1); code=$?
  # The innermost frame of each report that names a source file of the crate.
  places=$(awk '/Conditional jump|Use of uninit/ {want = 1; next}
    want && /\((code|owned|words|sharing|groups|correct|changes|plan|decode|recurrence|errors|list|field|binary|lanes|gf[0-9]+|set|shards|sink|vote|facts|header|pile|reading|writing|crc32c|compare|buffer|heap|pages|numbers|marks)\.rs:[0-9]+\)/ {sub(/^==[0-9]+== +(at|by) 0x[0-9A-F]+: /, ""); print; want = 0}' <<<"$out" | sort -u)
  other=$(grep -vE "$allowed" <<<"$places" | grep .)
  if [ "$case" = leaky ]; then
    [ "$code" = 99 ] || { echo "leaky: the control did not report"; bad=1; }
    echo "leaky: reports, as it must"; continue
  fi
  if [ "$code" != 0 ] && [ "$code" != 99 ]; then echo "$case: ended with $code"; bad=1; fi
  if [ -n "$other" ]; then echo "$case: a branch elsewhere: $other"; bad=1; fi
  echo "$case: $([ "$code" = 0 ] && echo "no report" || echo "only the check of symbols or the digest's verdict")"
done
exit $bad
