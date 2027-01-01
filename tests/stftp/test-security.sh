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
    -o "$D/probe" "$ROOT/tests/stftp/probe.c" "$ROOT/common/libcommon.a" \
    $(sed -n 's/^LIBS *= *//p' "$ROOT/config/MCONFIG") || exit 1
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

# Opening a FIFO must not wait for a reader/writer before authentication and
# file-type validation.  The error remains deferred until the client proves
# the session keys, just like a missing-file error.
mkfifo "$D/root/fifo" || exit 1
out=$(probe rrq ack fifo)
check "FIFO RRQ is rejected after proof" 'grep -q "opcode=5 code=2" <<<"$out"'

# The OACK must have one length, whatever the file and the options
lens=
for args in "rrq silent exists" "rrq silent missing" "rrq silent denied" "rrq silent exists blksize 1024 tsize 0" \
    "rrq silent missing blksize 1024 tsize 0" "rrq silent denied blksize 1024 tsize 0" "wrq silent nodir/x" \
    "wrq silent new blksize 1428 windowsize 8 timeout 3"; do
    o=$(probe $args | sed -n 's/^OACK len=\([0-9]*\).*/\1/p' | head -1)
    lens="$lens $o"
done
out="$lens"
check "OACK length is the same for every file state and option set ($lens )" \
    '[ "$(echo $lens | tr " " "\n" | sort -u | wc -l)" = 1 ] && [ -n "$(echo $lens)" ]'

# A logical P2 larger than STFTP_P2_PAD used to make an existing-file
# request fail while a missing-file request still received an OACK.  Check
# both sides of that boundary and the largest accepted request cookie.
cookie_lens=
for n in 120 121 255; do
    cookie=$(printf '%*s' "$n" '' | tr ' ' c)
    for f in exists missing denied; do
        out=$(probe rrq silent "$f" cookie "$cookie")
        len=$(sed -n 's/^OACK len=\([0-9]*\).*/\1/p' <<<"$out" | head -1)
        cookie_lens="$cookie_lens $len"
        check "OACK returned for cookie $n, $f" '[ -n "$len" ]'
    done
done
out="$cookie_lens"
check "OACK length is fixed for boundary cookies ($cookie_lens )" \
    '[ "$(echo $cookie_lens | tr " " "\n" | sort -u | wc -l)" = 1 ] && [ -n "$(echo $cookie_lens)" ]'

out=$(probe rrq silent exists rollover 1)
check "rollover=1 is not acknowledged" 'grep -q OACK <<<"$out" && ! grep -q rollover <<<"$out"'
out=$(probe rrq silent exists rollover 0)
check "rollover=0 is acknowledged" 'grep -q "rollover 0" <<<"$out"'
out=$(probe rrq ack exists)
check "DATA retransmission is byte-identical" \
    'grep -Eq "identical_retransmits=[1-9][0-9]* different=0" <<<"$out"'

# Symbolic links must not lead out of the device directory
mkdir "$D/outside" "$D/root/sub" "$D/cli"; chmod 777 "$D/outside"
echo TOP-SECRET > "$D/outside/secret"; chmod 644 "$D/outside/secret"
echo inside > "$D/root/sub/in"; chmod 644 "$D/root/sub/in"
ln -s "$D/outside/secret" "$D/root/abs"; ln -s ../outside/secret "$D/root/rel"
ln -s "$D/outside" "$D/root/outdir"; ln -s sub/in "$D/root/inner"
tftp() { (cd "$D/cli" && timeout 60 "$ROOT/tftp/tftp" -m binary \
    --key-file "$D/a.key" 127.0.0.1 "$PORT" -c "$@" 2>&1); }
for f in abs rel outdir/secret; do
    out=$(tftp get "$f" got)
    check "read through $f is refused" '! grep -qs TOP-SECRET "$D/cli/got"'
    rm -f "$D/cli/got"
done
echo new > "$D/cli/new"
out=$(tftp put new outdir/planted)
check "upload through a directory link is refused" '[ ! -e "$D/outside/planted" ]'
out=$(tftp put new abs)
check "upload onto a link leaves its target" 'grep -q TOP-SECRET "$D/outside/secret"'
out=$(tftp get inner got)
check "a link inside the directory still works" 'grep -qs inside "$D/cli/got"'
out=$(tftp put new sub/up)
check "upload into a subdirectory works" 'grep -qs new "$D/root/sub/up"'

# Independent Python client against the C server
if python3 -c 'import cryptography' 2>/dev/null; then
    out=$(cd "$ROOT/tests/stftp" && python3 interop.py "$PORT" "$D/a.key" "$D/root" 2>&1)
    echo "$out" | grep -E '^(PASS|FAIL)'
    check "Python client: interoperability and protocol abuse" 'grep -q "ALL INTEROP TESTS PASSED" <<<"$out"'
    kill $SRV 2>/dev/null; SRV=
    out=$(cd "$ROOT/tests/stftp" && python3 killtest.py "$ROOT/tftpd/tftpd" "$D" $((PORT + 20)) 2>&1)
    echo "$out" | grep -E '^(PASS|FAIL|     left)'
    check "server killed at every stage of an upload" 'grep -q "ALL KILL TESTS PASSED" <<<"$out"'
else
    echo "SKIP interop (python3 'cryptography' package missing)"
fi

[ $FAILED = 0 ] && echo "ALL SECURITY TESTS PASSED" || echo "SOME TESTS FAILED"
exit $FAILED
