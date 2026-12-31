#!/usr/bin/env bash
# Prove every model completely, one tamarin-prover run per model, and write
#   tamarin/logs/<model>.log   (raw output) and tamarin/logs/SUMMARY.txt
# Needs tamarin-prover 1.12.0 and Maude 3.5.1 on PATH (see README.md).
# usage: tamarin/run-all.sh [model-name ...]   (default: all nine)
cd "$(dirname "$0")" || exit 1
export LANG=C.UTF-8 LC_ALL=C.UTF-8
python3 gen.py || exit 1
mkdir -p logs
MODELS=${@:-noisetftp noisetftp-records noisetftp-bounded noisetftp-buggy-early-error noisetftp-records-buggy-reseal noisetftp-window noisetftp-listener noisetftp-window-buggy-nomark noisetftp-listener-buggy-repeat}
{ echo "tamarin: $(tamarin-prover --version 2>&1 | grep -m1 -i version)"; echo "maude:   $(maude --version 2>&1 | head -1)"; echo "date:    $(date -u +%FT%TZ)"; echo; } > logs/SUMMARY.txt
for m in $MODELS; do
    start=$(date +%s)
    tamarin-prover --prove --derivcheck-timeout=0 "$m.spthy" > "logs/$m.log" 2>&1
    echo "== $m  (rc=$?, $(( $(date +%s) - start )) s)" | tee -a logs/SUMMARY.txt
    :
done
./summarize.sh >/dev/null
