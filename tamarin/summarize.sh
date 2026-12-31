#!/usr/bin/env bash
# Rebuild logs/SUMMARY.txt from the raw logs (run-all.sh does this for the models it ran;
# use this after running models one at a time).
cd "$(dirname "$0")" || exit 1
{
  echo "tamarin: $(grep -m1 'Tamarin version' logs/noisetftp.log)"
  echo "maude:   $(grep -m1 'Maude version' logs/noisetftp.log)"
  echo
  for m in noisetftp noisetftp-records noisetftp-bounded noisetftp-buggy-early-error noisetftp-records-buggy-reseal noisetftp-window noisetftp-listener noisetftp-window-buggy-nomark noisetftp-listener-buggy-repeat; do
    [ -f logs/$m.log ] || continue
    echo "== $m   $(grep -m1 'processing time' logs/$m.log | sed 's/^ *//')"
    sed -n '/summary of summaries/,$p' logs/$m.log | grep -E "\((exists-trace|all-traces)\)" | sed 's/^ */  /'
    grep -q "wellformedness checks were successful" logs/$m.log && echo "  (all wellformedness checks successful)"
  done
} > logs/SUMMARY.txt
cat logs/SUMMARY.txt
