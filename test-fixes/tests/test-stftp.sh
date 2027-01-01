#!/usr/bin/env bash
# End-to-end tests of S-TFTP on localhost. Run as a normal user after "make".
# Takes about two and a half minutes (rejected handshakes wait 15 s before failing).
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TFTPD=$ROOT/tftpd/tftpd TFTP=$ROOT/tftp/tftp
PORT=${PORT:-17069}
D=$(mktemp -d /tmp/stftp-test.XXXXXX) SRV= FAILED=0
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$D"' EXIT
chmod 755 "$D"; mkdir "$D/root" "$D/cli"

hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
ok()  { echo "PASS $1"; }
bad() { echo "FAIL $1"; FAILED=1; }
check() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

K1=$(hex 8) K2=$(hex 8) P1=$(hex 32) P2=$(hex 32)
( umask 077
  printf '%s %s rw %s 100000000\n' "$K1" "$P1" "$D/root" "$K2" "$P2" "$D/root" > "$D/server.keys"
  echo "$K1 $P1" > "$D/a.key"; echo "$K2 $P2" > "$D/b.key"
  echo "$K1 $(hex 32)" > "$D/wrong.key"; echo "$(hex 8) $P1" > "$D/unknown.key" )

"$TFTPD" --foreground --stderr --user "$(id -un)" --create --permissive \
    --address "127.0.0.1:$PORT" --key-file "$D/server.keys" "$D/root" \
    2>"$D/server.log" &
SRV=$!; sleep 1
kill -0 $SRV 2>/dev/null || { cat "$D/server.log"; exit 1; }

cd "$D/cli"
cli() { local key=$1; shift; timeout 90 "$TFTP" -m binary --key-file "$D/$key.key" "$@"; }
get() { cli a "${@:3}" 127.0.0.1 "$PORT" -c get "$1" "$2"; }
put() { cli a "${@:3}" 127.0.0.1 "$PORT" -c put "$1" "$2"; }
roundtrip() { # name size client-options...
    local n=$1 size=$2; shift 2
    head -c "$size" /dev/urandom > "$D/root/$n"; chmod 644 "$D/root/$n"
    get "$n" "g_$n" "$@" && cmp -s "g_$n" "$D/root/$n" &&
    put "g_$n" "u_$n" "$@" && cmp -s "g_$n" "$D/root/u_$n"
}

for s in 0 511 512 513; do check "get/put $s bytes" roundtrip "s$s" $s; done
check "get/put 40 MB, blksize 512 (block wrap)" roundtrip big 40000000 -B 512
# 70 MB at 512 bytes is 136720 blocks: the 16-bit block number wraps twice (secure mode wraps to 0)
check "get/put 70 MB, blksize 512, lock-step (two block wraps)" roundtrip wrap2 70000000 -B 512 -W 1
check "get/put 70 MB, blksize 512, windowsize 64 (two block wraps)" roundtrip wrap2w 70000000 -B 512 -W 64
for b in 512 1428 65464; do check "blksize $b" roundtrip "b$b" 200000 -B $b; done
for w in 1 64; do check "windowsize $w" roundtrip "w$w" 2000000 -B 1428 -W $w; done

echo data > "$D/root/f"; chmod 644 "$D/root/f"
alternate() { for k in a b a b; do cli $k 127.0.0.1 "$PORT" -c get f "alt_$k" || return 1; done; }
check "two devices alternating" alternate

rejected() { # key: the client must fail, explain why, and write nothing
    ! cli "$1" 127.0.0.1 "$PORT" -c put "$D/root/f" "no_$1" 2>err &&
    grep -q "handshake failed" err && [ ! -e "$D/root/no_$1" ]
}
check "wrong key rejected"   rejected wrong
check "unknown kid rejected" rejected unknown
plain() { ! timeout 20 "$TFTP" 127.0.0.1 "$PORT" -c get f p 2>err && grep -q "secure TFTP required" err; }
check "plain client rejected" plain

quick() { local t=$SECONDS; get f quick && [ $((SECONDS - t)) -lt 3 ]; }
for _ in 1 2 3 4; do get nofile z 2>/dev/null; done
check "slots freed after failed requests" quick

if command -v python3 >/dev/null; then
    # Record one genuine request, then replay it: the oldest slot is evicted
    python3 - "$((PORT + 1))" "$D/request" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.settimeout(10)
open(sys.argv[2], "wb").write(s.recv(1024))
PY
    CAP=$!; sleep 0.5
    cli a 127.0.0.1 $((PORT + 1)) -c get f r >/dev/null 2>&1 & C=$!
    wait $CAP; kill $C 2>/dev/null; wait $C 2>/dev/null
    python3 - "$PORT" "$D/request" <<'PY'
import socket, sys, time
data = open(sys.argv[2], "rb").read()
socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(12)]
for s in socks:
    s.sendto(data, ("127.0.0.1", int(sys.argv[1]))); time.sleep(0.02)
PY
    sleep 0.5
    check "replayed requests do not lock the device out" quick
    half_open() {               # the request and 4 repeats
        local i             # a finished transfer may still be exiting
        for i in $(seq 20); do
            [ "$(pgrep -P $SRV | wc -l)" -le 5 ] && return 0
            sleep 0.1
        done
        return 1
    }
    check "replays hold at most 4 half-open workers" half_open
    # The same request again must be dropped by the listener, so that a
    # replay at any rate cannot keep evicting the device's own sessions
    sleep 1.1                   # rejections are logged at most once a second
    python3 - "$PORT" "$D/request" <<'PY'
import socket, sys, time
data = open(sys.argv[2], "rb").read(); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(2):
    s.sendto(data, ("127.0.0.1", int(sys.argv[1]))); time.sleep(0.05)
PY
    sleep 0.3
    check "a repeated request is refused" grep -q "repeated request" "$D/server.log"
    python3 - "$PORT" "$D/request" <<'PY' &
import socket, sys, time
data = open(sys.argv[2], "rb").read(); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + 6
while time.time() < end:
    s.sendto(data, ("127.0.0.1", int(sys.argv[1]))); time.sleep(0.002)
PY
    FLOOD=$!; sleep 1
    check "transfer succeeds during a flood of one replayed request" quick
    wait $FLOOD

    # Someone who sees a request may send a copy first, from another port; the
    # device's own request must still be served
    python3 - "$((PORT + 2))" "$PORT" <<'PY' &
import select, socket, sys, time
l = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); l.bind(("127.0.0.1", int(sys.argv[1])))
up, other = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
server = ("127.0.0.1", int(sys.argv[2])); client = tid = None; end = time.time() + 40
while time.time() < end:
    for s in select.select([l, up], [], [], 1)[0]:
        d, a = s.recvfrom(70000)
        if s is l:
            if client is None:
                other.sendto(d, server); time.sleep(0.1)
            client = a; up.sendto(d, server if tid is None or d[1] in (1, 2) else tid)
        else:
            tid = a; l.sendto(d, client)
PY
    RELAY=$!; sleep 0.5
    copied_first() { cli a 127.0.0.1 $((PORT + 2)) -c get f copied && cmp -s copied "$D/root/f"; }
    check "a copy sent ahead of the request does not block it" copied_first
    kill $RELAY 2>/dev/null; wait $RELAY 2>/dev/null

    # Devices that share a key and start together: each needs its own half-open
    # slot until it has proven itself (the relay adds a 200 ms round trip)
    python3 - "$((PORT + 3))" "$PORT" <<'PY' &
import heapq, itertools, select, socket, sys, time
l = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); l.bind(("127.0.0.1", int(sys.argv[1])))
server = ("127.0.0.1", int(sys.argv[2])); flows = {}; ups = {}; queue = []; n = itertools.count()
end = time.time() + 40
while time.time() < end:
    wait = max(0, queue[0][0] - time.time()) if queue else 0.5
    for s in select.select([l, *ups], [], [], wait)[0]:
        d, a = s.recvfrom(70000)
        if s is l:
            if a not in flows:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); flows[a] = [u, server]; ups[u] = a
            u, tid = flows[a]; item = (u, d, server if d[1] in (1, 2) else tid)
        else:
            flows[ups[s]][1] = a; item = (l, d, ups[s])
        heapq.heappush(queue, (time.time() + 0.1, next(n), item))
    while queue and queue[0][0] <= time.time():
        s, d, to = heapq.heappop(queue)[2]; s.sendto(d, to)
PY
    RELAY=$!; sleep 0.5
    together() {
        local i p= bad=0
        for i in $(seq 16); do
            timeout 30 "$TFTP" -m binary --key-file "$D/a.key" 127.0.0.1 $((PORT + 3)) -c get f "t_$i" 2>/dev/null & p="$p $!"
        done
        for i in $p; do wait "$i" || bad=1; done
        [ $bad = 0 ]
    }
    check "16 devices sharing a key can start together" together
    kill $RELAY 2>/dev/null; wait $RELAY 2>/dev/null

    # 70 genuine requests that the server never received, then all of them at
    # once: the number of workers stays bounded and the device is still served
    python3 - "$((PORT + 4))" "$PORT" "$TFTP" "$D/a.key" "$D/held" <<'PY'
import pickle, socket, subprocess, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", int(sys.argv[1]))); s.settimeout(10)
held = []
for _ in range(70):
    c = subprocess.Popen([sys.argv[3], "-m", "binary", "--key-file", sys.argv[4], "127.0.0.1", sys.argv[1],
                          "-c", "get", "f", "/dev/null"], stderr=subprocess.DEVNULL)
    held.append(s.recv(1024)); c.kill(); c.wait()
    s.setblocking(False)
    try:
        while True: s.recv(1024)
    except BlockingIOError: pass
    s.settimeout(10)
pickle.dump(held, open(sys.argv[5], "wb"))
PY
    sleep 16                    # let the workers of earlier tests expire
    python3 - "$PORT" "$D/held" <<'PY'
import pickle, socket, sys, time
socks = []
for d in pickle.load(open(sys.argv[2], "rb")):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(d, ("127.0.0.1", int(sys.argv[1]))); socks.append(s); time.sleep(0.005)
PY
    sleep 0.5
    bounded() { local w; w=$(pgrep -P $SRV | wc -l); echo "  workers: $w"; [ "$w" -gt 4 ] && [ "$w" -le 64 ]; }
    check "at most 64 half-open workers" bounded
    check "the device is served while all slots are taken" quick
else
    echo "SKIP replay tests (python3 not found)"
fi

echo OLD > "$D/root/keep"; chmod 644 "$D/root/keep"
head -c 60000000 /dev/urandom > huge
timeout 0.1 "$TFTP" -m binary --key-file "$D/a.key" -B 512 127.0.0.1 "$PORT" -c put huge keep >/dev/null 2>&1
check "interrupted upload keeps the old file" [ "$(head -c 3 "$D/root/keep")" = OLD ]

[ $FAILED = 0 ] && echo "ALL TESTS PASSED" || { echo "SOME TESTS FAILED"; tail -5 "$D/server.log"; }
exit $FAILED
