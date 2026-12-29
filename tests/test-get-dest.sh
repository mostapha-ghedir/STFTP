#!/bin/bash
# "get" must not change what the destination is: links, devices, modes, owners.
cd "$(dirname "$0")/.." || exit 1
ROOT=$PWD; PORT=${PORT:-17411}; T=$(mktemp -d); FAIL=0
chmod 755 "$T"; mkdir "$T/root" "$T/c"; chmod 755 "$T/root"
head -c 100000 /dev/urandom > "$T/root/f"; chmod 644 "$T/root/f"
"$ROOT/tftpd/tftpd" --foreground --secure --user "$(id -un)" --address 127.0.0.1:$PORT "$T/root" 2>"$T/log" & SRV=$!
trap 'kill $SRV; rm -rf "$T"' EXIT; sleep 1
get() { timeout 20 "$ROOT/tftp/tftp" -m binary 127.0.0.1 $PORT -c get "$1" "$2" >/dev/null 2>&1; }
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; FAIL=1; fi; }
cd "$T/c" || exit 1
get f new;               check "new file" 'cmp -s new ../root/f'
echo old > priv; chmod 600 priv; get f priv
check "mode 0600 is kept" '[ $(stat -c %a priv) = 600 ] && cmp -s priv ../root/f'
echo old > keep; get nosuch keep
check "failed get keeps the old file" '[ "$(cat keep)" = old ]'
: > real; ln -s real link; get f link
check "symbolic link stays a link" '[ -L link ] && cmp -s real ../root/f'
ln -s later dangling; get f dangling
check "dangling link is followed" '[ -L dangling ] && cmp -s later ../root/f'
: > h1; ln h1 h2; get f h1
check "hard links stay linked" '[ $(stat -c %i h1) = $(stat -c %i h2) ] && cmp -s h2 ../root/f'
mkfifo pipe; cat pipe > piped & R=$!; get f pipe; wait $R
check "FIFO stays a FIFO" '[ -p pipe ] && cmp -s piped ../root/f'
if [ "$(id -u)" = 0 ]; then
    mknod null c 1 3; get f null
    check "device node stays a device" '[ -c null ]'
    echo old > other; chown 65534:65534 other; get f other
    check "owner is kept" '[ $(stat -c %u:%g other) = 65534:65534 ]'
fi
check "no temporary files left" '! ls | grep -q "\.tmp\."'
exit $FAIL
