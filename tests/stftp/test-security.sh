#!/usr/bin/env bash
# Regression tests for what an S-TFTP server reveals and accepts.
# Run as a normal user after "make". Takes about 30 s.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PORT=${PORT:-17070}
D=$(mktemp -d /tmp/stftp-sec.XXXXXX) SRV= FAILED=0
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$D"' EXIT
chmod 755 "$D"; mkdir "$D/root"

${CC:-gcc} ${PROBE_CFLAGS:--g} -I"$ROOT/common" -I"$ROOT" -I"$ROOT/config" \
    -o "$D/probe" "$ROOT/tests/stftp/probe.c" "$ROOT/common/libcommon.a" || exit 1
K=0102030405060708 P=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
(umask 077; echo "$K $P rw $D/root 100000000" > "$D/server.keys"; echo "$K $P" > "$D/a.key")
echo secret-content > "$D/root/exists"; chmod 644 "$D/root/exists"
echo x > "$D/root/denied"; chmod 000 "$D/root/denied"

"$ROOT/tftpd/tftpd" --foreground --stderr --user "$(id -un)" --create --permissive \
    --address "127.0.0.1:$PORT" --key-file "$D/server.keys" "$D/root" 2>"$D/server.log" &
SRV=$!; sleep 0.5
kill -0 $SRV 2>/dev/null || { cat "$D/server.log"; exit 1; }

probe() { "$D/probe" "$PORT" "$D/a.key" "$@"; }
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; echo "$out"; FAILED=1; fi; }
no_error() { grep -q OACK <<<"$out" && ! grep -q opcode=5 <<<"$out"; }

for mode in silent forge; do
    for f in exists missing denied; do
        out=$(probe rrq $mode $f)
        check "RRQ $f, $mode: no error before proof" no_error
    done
    out=$(probe wrq $mode nodir/x)
    check "WRQ bad directory, $mode: no error before proof" no_error
done
out=$(probe rrq ack missing)
check "error is delivered after proof" 'grep -q "opcode=5 code=1" <<<"$out"'
out=$(probe rrq silent exists rollover 1)
check "rollover=1 is not acknowledged" 'grep -q OACK <<<"$out" && ! grep -q rollover <<<"$out"'
out=$(probe rrq silent exists rollover 0)
check "rollover=0 is acknowledged" 'grep -q "rollover 0" <<<"$out"'
out=$(probe rrq ack exists)
check "DATA retransmission is byte-identical" \
    'grep -Eq "identical_retransmits=[1-9][0-9]* different=0" <<<"$out"'

[ $FAILED = 0 ] && echo "ALL SECURITY TESTS PASSED" || echo "SOME TESTS FAILED"
exit $FAILED
