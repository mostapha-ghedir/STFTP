#!/usr/bin/env bash
# Matched Plain vs NoiseTFTP benchmark: same client binary, file, blksize and window, interleaved.
# Server (two instances, same directory, same commit):
#   tftpd --foreground --secure --create --permissive --address IP:16970 ROOT
#   tftpd --foreground --secure --create --permissive --address IP:16969 --key-file server.keys ROOT
#   (server.keys directory field must be ROOT; ROOT must contain bench.bin, 1048576 bytes)
# Client:  bash bench-matched.sh ./tftp/tftp SERVER_IP client.key bench.bin > results.csv
# The last argument is a local copy of the same bench.bin.  Env: N=30 PLAIN=16970 SEC=16969
set -u
BIN=$(readlink -f "$1"); HOST=$2; KEY=$(readlink -f "$3"); REF=$(readlink -f "$4")
N=${N:-30}; PLAIN=${PLAIN:-16970}; SEC=${SEC:-16969}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
SUM=$(sha256sum < "$REF")
echo "# date=$(date -Is) commit=$(git -C "$(dirname "$BIN")" rev-parse HEAD 2>/dev/null) bytes=$(stat -c %s "$REF")"
ping -c 20 -q "$HOST" 2>/dev/null | sed 's/^/# /'
command -v tailscale >/dev/null && tailscale status | sed 's/^/# /'
echo "run,mode,op,blksize,window,ms,rc,integrity"
one() { # run mode op blk win
    local args=() port=$PLAIN t0 t1 rc ok=NA
    [ "$2" = secure ] && { args=(--key-file "$KEY"); port=$SEC; }
    rm -f "$W/got"; t0=$(date +%s%N)
    if [ "$3" = get ]; then
        timeout 300 "$BIN" "${args[@]}" -m binary -B "$4" -W "$5" "$HOST" "$port" -c get bench.bin "$W/got" >/dev/null 2>&1; rc=$?
    else
        timeout 300 "$BIN" "${args[@]}" -m binary -B "$4" -W "$5" "$HOST" "$port" -c put "$REF" "up-$2.bin" >/dev/null 2>&1; rc=$?
    fi
    t1=$(date +%s%N)
    if [ "$3" = put ]; then   # read the upload back (not timed)
        timeout 300 "$BIN" "${args[@]}" -m binary -B 1428 -W 16 "$HOST" "$port" -c get "up-$2.bin" "$W/got" >/dev/null 2>&1
    fi
    if [ -f "$W/got" ]; then [ "$(sha256sum < "$W/got")" = "$SUM" ] && ok=PASS || ok=FAIL; fi
    echo "$1,$2,$3,$4,$5,$(( (t1 - t0) / 1000000 )),$rc,$ok"
}
for run in $(seq 1 "$N"); do
    for cfg in "512 1" "512 16" "512 64" "1428 1" "1428 16"; do
        order="plain secure"; [ $((run % 2)) = 0 ] && order="secure plain"
        for op in get put; do for mode in $order; do one "$run" $mode $op $cfg; done; done
    done
done
