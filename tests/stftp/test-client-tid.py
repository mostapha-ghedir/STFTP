#!/usr/bin/env python3
"""Does the client accept packets from a wrong source?  usage: tid.py BUILD [trials]
A relay sits between the client and the real server and injects one forged DATA block."""
import os, secrets, select, signal, socket, struct, subprocess, sys, tempfile, time
B = os.path.abspath(sys.argv[1]); N = int(sys.argv[2]) if len(sys.argv) > 2 else 10; bad = 0
W = tempfile.mkdtemp(); os.chmod(W, 0o755); os.mkdir(W + "/root", 0o755)
data = secrets.token_bytes(1000); open(W + "/root/f", "wb").write(data); os.chmod(W + "/root/f", 0o644)
kid, psk = secrets.token_hex(8), secrets.token_hex(32)
for n, t in (("s.keys", f"{kid} {psk} r {W}/root 100000\n"), ("c.key", f"{kid} {psk}\n")):
    with os.fdopen(os.open(f"{W}/{n}", os.O_WRONLY | os.O_CREAT, 0o600), "w") as f: f.write(t)
def server(port, extra):
    return subprocess.Popen([B + "/tftpd/tftpd", "--foreground", "--user", "root", "--secure", "--address", f"127.0.0.1:{port}"]
                            + extra + [W + "/root"], stderr=subprocess.DEVNULL)
srv = {"plain": (26801, server(26801, [])), "secure": (26802, server(26802, ["--key-file", W + "/s.keys"]))}
time.sleep(0.5)
def sock(ip="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 0)); return s
seen = set()
def trial(mode, case):
    front, tid, up = sock(), sock(), sock()
    rogue = sock("127.0.0.2" if case == "other-address" else "127.0.0.1")
    got = W + "/got"
    if os.path.exists(got): os.unlink(got)
    cmd = [B + "/tftp/tftp", "-m", "binary"] + (["--key-file", W + "/c.key"] if mode == "secure" else [])
    c = subprocess.Popen(cmd + ["127.0.0.1", str(front.getsockname()[1]), "-c", "get", "f", got],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client = peer = None; replies = 0; forged = b"\0\3\0\1FORGED"; end = time.time() + 20
    while c.poll() is None and time.time() < end:
        for s in select.select([front, tid, up], [], [], 0.05)[0]:
            p, a = s.recvfrom(65536)
            if s is up:
                peer = a; replies += 1
                if replies == 1:   # aim at the block the client expects next
                    first = p[:2]; nxt = 1 if p[:2] == b"\0\6" else 2
                    forged = b"\0\3" + struct.pack("!H", nxt) + b"FORGED".ljust(len(data), b"x")  # same length as the file, so the size check passes
                    seen.add("OACK" if p[:2] == b"\0\6" else "DATA")
                if case == "other-address" and replies == 1:
                    rogue.sendto(forged, client)
                if case == "queued-before-connect" and replies == 1:
                    c.send_signal(signal.SIGSTOP); os.waitpid(c.pid, os.WUNTRACED)
                    tid.sendto(p, client); rogue.sendto(forged, client)   # both queued, client not yet connected
                    c.send_signal(signal.SIGCONT)
                else:
                    tid.sendto(p, client)
            else:
                client = a
                if s is tid and case == "after-connect" and p[:2] == b"\0\4":
                    # the client has answered our transfer ID, so it is connected to it
                    rogue.sendto(forged, client); time.sleep(0.05)
                up.sendto(p, peer if s is tid else ("127.0.0.1", srv[mode][0]))
    if c.poll() is None: c.kill()
    c.wait()
    out = open(got, "rb").read() if os.path.exists(got) else None
    for s in (front, tid, up, rogue): s.close()
    return "intact" if c.returncode == 0 and out == data else "FORGED-ACCEPTED" if out and b"FORGED" in out else "failed"
for mode in ("plain", "secure"):
    for case in ("other-address", "after-connect", "queued-before-connect"):
        r = [trial(mode, case) for _ in range(N)]
        bad += N - r.count("intact")
        print(f"{mode:6} {case:22} trials={N} " + " ".join(f"{k}={r.count(k)}" for k in ("intact", "FORGED-ACCEPTED", "failed")), flush=True)
print("first server reply:", seen)
for _, p in srv.values(): p.kill()
sys.exit(1 if bad else 0)
