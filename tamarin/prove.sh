#!/bin/bash
# usage: prove.sh model.spthy lemma [timeout-seconds]   (log goes to tamarin/logs/)
cd "$(dirname "$0")/.." || exit 1
export LANG=C.UTF-8 LC_ALL=C.UTF-8
m=$1; l=$2; t=${3:-270}
log=tamarin/logs/$(basename "$m" .spthy)__$l.log
start=$(date +%s)
timeout "$t" tamarin-prover --prove="$l" --derivcheck-timeout=0 "$m" > "$log" 2>&1
rc=$?
echo "$(basename "$m") $l rc=$rc $(( $(date +%s) - start ))s: $(grep -E "^ *$l \(" "$log" | tail -1 | sed 's/^ *//')"
