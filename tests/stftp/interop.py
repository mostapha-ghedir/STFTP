#!/usr/bin/env python3
"""Interoperability and protocol-abuse checks: the independent Python
implementation (stftp_core.py) as client against the C server.
usage: interop.py PORT KEYFILE ROOTDIR
KEYFILE holds "<kid hex> <psk hex>"; ROOTDIR is the directory the key serves."""
import os, socket, sys, time
from swclient import *

port, keyfile, root = int(sys.argv[1]), sys.argv[2], sys.argv[3]
KID, PSK = load_key(keyfile)
failed = 0
blk = 1024
opts = b"blksize\0" + str(blk).encode() + b"\0"

def check(name, ok):
    global failed
    print(("PASS " if ok else "FAIL ") + name)
    failed |= not ok

def S(op, name, **kw):
    return Session(port, KID, PSK, op, name, opts, **kw)

def silent(sock, seconds=0.7, repeats=()):
    """True if nothing new arrives: byte-identical retransmissions of the
    server's own last records (listed in repeats) do not count."""
    sock.settimeout(seconds)
    end = time.time() + seconds
    try:
        while time.time() < end:
            sock.settimeout(max(0.01, end - time.time()))
            d, _ = sock.recvfrom(70000)
            if d not in repeats:
                return False
        return True
    except socket.timeout:
        return True
    finally:
        sock.settimeout(3.0)

# --- download over several blocks ---
data = os.urandom(5000)
open(os.path.join(root, "interop-down"), "wb").write(data)
s = S(1, "interop-down")
check("RRQ: OACK options decrypt", b"blksize\x001024\x00" in s.options)
s.send(ACK, 0)
got, n = b"", 1
while True:
    r = s.recv(n)
    if r is None or r[0] != DATA or r[1] != n:
        break
    got += r[2]
    s.send(ACK, n)
    n += 1
    if len(r[2]) < blk:
        break
check("RRQ: 5000-byte file received intact over %d blocks" % (n - 1), got == data)

# --- upload ---
up = os.urandom(3000)
s = S(2, "interop-up")
n, off, ok = 1, 0, True
while True:
    chunk = up[off:off + blk]
    s.send(DATA, n, chunk)
    r = s.recv(n)
    ok &= r is not None and r[0] == ACK and r[1] == n
    off += len(chunk)
    n += 1
    if len(chunk) < blk:
        break
check("WRQ: every DATA acknowledged with a valid record", ok)
time.sleep(0.3)
check("WRQ: stored file equals the upload",
      os.path.exists(os.path.join(root, "interop-up")) and
      open(os.path.join(root, "interop-up"), "rb").read() == up)

# --- missing file: the error arrives encrypted, after the proof ---
s = S(1, "interop-missing")
s.send(ACK, 0)
r = s.recv(1)
check("RRQ missing file: encrypted ERROR record", r is not None and r[0] == ERROR and b"\0" in r[2])

# --- special files must not block the server before the proof ---
fifo = os.path.join(root, "interop-fifo")
if not os.path.exists(fifo):
    os.mkfifo(fifo)
s = S(1, "interop-fifo")
s.send(ACK, 0)
r = s.recv(1)
check("RRQ FIFO: rejected after proof without blocking", r is not None and r[0] == ERROR)
s = S(2, "interop-fifo")
s.send(DATA, 1, b"bad")
r = s.recv(1)
check("WRQ FIFO: rejected after proof without blocking", r is not None and r[0] == ERROR)

# --- malformed authenticated P1 fields are rejected after the proof ---
for label, op, bad_opts in (
    ("dangling option name", 1, b"foo\0"),
    ("trailing empty field", 1, b"\0"),
    ("dangling option after a pair", 2, b"foo\0bar\0baz\0"),
):
    name = "interop-down" if op == 1 else "interop-malformed"
    s = Session(port, KID, PSK, op, name, opts=bad_opts, timeout=3)
    if op == 1:
        s.send(ACK, 0)
    else:
        s.send(DATA, 1, b"bad")
    r = s.recv(0 if op == 1 else 1)
    check("malformed P1 (%s): encrypted ERROR" % label,
          r is not None and r[0] == ERROR)
    if op == 2:
        check("malformed P1 does not create an upload",
              not os.path.exists(os.path.join(root, name)))

# --- damaged records are ignored, the genuine one still works ---
s = S(1, "interop-down")
bad = bytearray(protect(s.kcs, ACK, 0)); bad[-1] ^= 1
s.sock.sendto(bytes(bad), s.peer)
check("damaged ACK 0 (tag) gets no answer", silent(s.sock))
s.send(ACK, 0)
r = s.recv(1)
last = s.last
check("genuine ACK 0 afterwards still works", r is not None and r[0] == DATA and r[1] == 1)

# --- forged authenticated header: valid tag, altered header ---
good = protect(s.kcs, ACK, 1)
for label, hdr in (("block number", good[:2] + b"\0\2"), ("opcode", b"\0\3" + good[2:4]),
                   ("block number by 65536 wrap", good[:2] + b"\0\1")):
    forged = hdr + good[4:]
    if forged == good:
        continue
    s.sock.sendto(forged, s.peer)
    check("header with altered %s is ignored" % label, silent(s.sock, repeats=(last,)))
s.send(ACK, 1)
r = s.recv(2)
check("genuine ACK 1 afterwards gets DATA 2", r is not None and r[0] == DATA and r[1] == 2)

# --- a recorded record replayed into another session ---
a = S(1, "interop-down")
b = S(1, "interop-down")
b.sock.sendto(protect(a.kcs, ACK, 0), b.peer)
check("ACK 0 of session A replayed into session B is ignored", silent(b.sock))
b.send(ACK, 0)
r = b.recv(1)
check("session B still works with its own keys", r is not None and r[0] == DATA)

# --- a recorded request replayed many times, then a legitimate transfer ---
rec = S(1, "interop-down")
flood = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
t0 = time.time()
for _ in range(3000):
    flood.sendto(rec.request, ("127.0.0.1", port))
check("3000 replays of one recorded request sent in %.1f s" % (time.time() - t0), True)
# Half-open workers (the replays, and the sessions above that never sent
# their first record) are limited and freed by timeout: measure the recovery.
t0, recovered = time.time(), None
while time.time() - t0 < 45 and recovered is None:
    try:
        s = S(1, "interop-down", timeout=1.5)
        s.send(ACK, 0)
        r = s.recv(1)
        if r is not None and r[0] == DATA:
            recovered = time.time() - t0
    except (socket.timeout, TimeoutError, AssertionError):
        time.sleep(0.5)
print("     service recovered %s after the flood" % ("in %.1f s" % recovered if recovered is not None else "NEVER"))
check("legitimate transfer works again within 45 s of the replay flood", recovered is not None)

print("ALL INTEROP TESTS PASSED" if not failed else "SOME INTEROP TESTS FAILED")
sys.exit(failed)
