#!/bin/bash
# Uploads must respect the file's own permissions, and many devices must load.
# Run as root (the server drops to "nobody").
cd "$(dirname "$0")/../.." || exit 1
ROOT=$PWD; PORT=${PORT:-17420}
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 0; }
T=$(mktemp -d); chmod 755 "$T"; mkdir "$T/root"; chmod 777 "$T/root"; FAIL=0; S=
trap '[ -n "$S" ] && kill $S 2>/dev/null; rm -rf "$T"' EXIT
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; FAIL=1; fi; }
K=0a0b0c0d0e0f1011; P=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')
(umask 077; echo "$K $P rw $T/root 1000000" >"$T/s"; echo "$K $P" >"$T/c")
echo protected >"$T/root/ro"; chmod 644 "$T/root/ro"
echo open >"$T/root/rw"; chmod 666 "$T/root/rw"
echo evil >"$T/new"
"$ROOT/tftpd/tftpd" --foreground --permissive --create --user nobody --address 127.0.0.1:$PORT \
    --key-file "$T/s" "$T/root" 2>"$T/log" & S=$!
sleep 1
put() { (cd "$T" && timeout 30 "$ROOT/tftp/tftp" -m binary --key-file c 127.0.0.1 $PORT -c put new "$1" >/dev/null 2>&1); }
put ro
check "upload over a file the server cannot write is refused" '[ "$(cat "$T/root/ro")" = protected ] && [ "$(stat -c %U "$T/root/ro")" = root ]'
put rw;    check "upload over a writable file works" '[ "$(cat "$T/root/rw")" = evil ]'
put fresh; check "new upload works" '[ "$(cat "$T/root/fresh")" = evil ]'
kill $S; wait $S 2>/dev/null
(umask 077; : >"$T/many"; for i in $(seq 1 1100); do printf '%016x %s r %s 10\n' "$i" "$P" "$T/root"; done >>"$T/many")
(ulimit -S -n 1024; exec "$ROOT/tftpd/tftpd" --foreground --user nobody --address 127.0.0.1:$((PORT+1)) \
    --key-file "$T/many" "$T/root" 2>"$T/log2") & S=$!
sleep 2
check "1100 devices load with a soft limit of 1024 descriptors" 'kill -0 $S'
exit $FAIL
