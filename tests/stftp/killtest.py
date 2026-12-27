#!/usr/bin/env python3
"""Kill the server (SIGKILL) at every stage of an upload and check that an
existing destination file is never damaged and no partial file takes its name.
usage: killtest.py TFTPD_BINARY WORKDIR [PORT]"""
import os, signal, subprocess, sys, time, glob
from swclient import *

tftpd, work = sys.argv[1], sys.argv[2]
port = int(sys.argv[3]) if len(sys.argv) > 3 else 17090
root = os.path.join(work, "kt-root"); os.makedirs(root, exist_ok=True)
kid, psk = os.urandom(8), os.urandom(32)
keys = os.path.join(work, "kt.keys")
fd = os.open(keys, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, ("%s %s rw %s 100000000\n" % (kid.hex(), psk.hex(), root)).encode()); os.close(fd)
blk, old = 1024, b"OLD-CONTENT\n" * 100
failed = 0

def start():
    p = subprocess.Popen([tftpd, "--foreground", "--stderr", "--user", os.popen("id -un").read().strip(),
                          "--create", "--permissive", "--address", "127.0.0.1:%d" % port,
                          "--key-file", keys, root], stderr=subprocess.DEVNULL, start_new_session=True)
    time.sleep(0.5)
    return p

def check(name, ok):
    global failed
    print(("PASS " if ok else "FAIL ") + name)
    failed |= not ok

opts = b"blksize\0" + str(blk).encode() + b"\0"
payload = os.urandom(blk * 4 + 100)                  # 5 blocks, the last one short
stages = ["after OACK, before any DATA", "after DATA 1", "after DATA 3", "before the final block is acknowledged"]
for stage, label in enumerate(stages):
    dest = os.path.join(root, "kt-target")
    open(dest, "wb").write(old)
    for f in glob.glob(os.path.join(root, ".*")) + glob.glob(os.path.join(root, "kt-target.*")):
        os.unlink(f)
    srv = start()
    try:
        s = Session(port, kid, psk, 2, "kt-target", opts)
        sends = {0: 0, 1: 1, 2: 3, 3: 4}[stage]
        for n in range(1, sends + 1):
            s.send(DATA, n, payload[(n - 1) * blk:n * blk])
            r = s.recv(n)
            assert r and r[0] == ACK
        if stage == 3:
            s.send(DATA, 5, payload[4 * blk:])       # final block sent, kill before reading the ACK
        os.killpg(srv.pid, signal.SIGKILL); srv.wait()   # listener and workers, as a crash would
    finally:
        if srv.poll() is None:
            srv.kill(); srv.wait()
    time.sleep(0.2)
    now = open(dest, "rb").read() if os.path.exists(dest) else None
    ok = now == old or (stage == 3 and now == payload)
    check("killed %s: destination is the old file%s" % (label, " (or the complete new one)" if stage == 3 else ""), ok)
    stray = [f for f in os.listdir(root) if f != "kt-target"]
    print("     leftover files after the kill: %s" % (stray or "none"))
    srv = start()                                     # the restart cleans them up
    time.sleep(0.5)
    left = [f for f in os.listdir(root) if f != "kt-target"]
    check("restart removes the leftover temporary files (%d before, %d after)" % (len(stray), len(left)), not left)
    srv.kill(); srv.wait()

# only the listener is killed: the worker still holds the transfer and removes its own temporary file on timeout
open(os.path.join(root, "kt-target"), "wb").write(old)
srv = start()
s = Session(port, kid, psk, 2, "kt-target", opts)
s.send(DATA, 1, payload[:blk]); r = s.recv(1); assert r and r[0] == ACK
srv.send_signal(signal.SIGKILL); srv.wait()
t0 = time.time(); gone = None
while time.time() - t0 < 150 and gone is None:
    if not [f for f in os.listdir(root) if f.startswith(".stftp-")]:
        gone = time.time() - t0
    time.sleep(0.25)
print("     worker removed its temporary file %s after the listener was killed" % ("in %.1f s" % gone if gone is not None else "NEVER"))
check("listener killed alone: the orphaned worker cleans up and the old file survives",
      gone is not None and open(os.path.join(root, "kt-target"), "rb").read() == old)
subprocess.call(["pkill", "-f", "address 127.0.0.1:%d" % port])

# a second server starting while an upload is running must not remove its temporary file
open(os.path.join(root, "kt-target"), "wb").write(old)
srv = start()
try:
    s = Session(port, kid, psk, 2, "kt-target", opts)
    s.send(DATA, 1, payload[:blk]); r = s.recv(1); assert r and r[0] == ACK
    other = subprocess.Popen([tftpd, "--foreground", "--stderr", "--user", os.popen("id -un").read().strip(),
                              "--create", "--permissive", "--address", "127.0.0.1:%d" % (port + 1),
                              "--key-file", keys, root], stderr=subprocess.DEVNULL)
    time.sleep(0.7)
    live = [f for f in os.listdir(root) if f.startswith(".stftp-")]
    check("a second server leaves the temporary file of a running upload alone", len(live) == 1)
    for n in range(2, 6):
        s.send(DATA, n, payload[(n - 1) * blk:n * blk]); r = s.recv(n); assert r and r[0] == ACK
    time.sleep(0.3)
    check("that upload still completes", open(os.path.join(root, "kt-target"), "rb").read() == payload)
    other.kill(); other.wait()
finally:
    srv.kill(); srv.wait()

# a restarted server serves the old file and accepts a new upload
open(os.path.join(root, "kt-target"), "wb").write(old)
srv = start()
try:
    s = Session(port, kid, psk, 2, "kt-target", opts)
    chunks = [payload[i:i + blk] for i in range(0, len(payload), blk)]
    for n, c in enumerate(chunks, 1):
        s.send(DATA, n, c); r = s.recv(n); assert r and r[0] == ACK
    time.sleep(0.3)
    check("after the kills, a normal upload still completes", open(os.path.join(root, "kt-target"), "rb").read() == payload)
finally:
    srv.kill(); srv.wait()
print("ALL KILL TESTS PASSED" if not failed else "SOME KILL TESTS FAILED")
sys.exit(failed)
