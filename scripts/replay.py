#!/usr/bin/env python3
"""usage: replay.py BUILD [N]. Replay N captured genuine requests at a fixed rate while the same device reads a file, 16 ms RTT.  usage: replay.py BUILD"""
import subprocess, sys, time, socket, threading, os, hashlib, json
B = os.path.abspath(sys.argv[1]); H = os.path.dirname(os.path.abspath(__file__)); W = H + "/x"
def client(port, out, key=0):
    return [f"{B}/tftp/tftp", "-m", "binary", "-B", "1428", "-W", "4", "--key-file", f"{W}/c{key}.key", "127.0.0.1", str(port), "-c", "get", "small.bin", out]
NREQ = int(sys.argv[2]) if len(sys.argv) > 2 else 1   # distinct recorded requests, replayed in turn
requests = []
for _ in range(NREQ):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 24100))
    p = subprocess.Popen(client(24100, W + "/got/cap"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    requests.append(s.recv(2048)); p.kill(); p.wait(); s.close()
srv = subprocess.Popen([f"{B}/tftpd/tftpd", "--foreground", "--stderr", "--user", "root", "--secure", "--address", "127.0.0.1:18302",
                        "--key-file", W + "/server.keys", W + "/root"], stderr=open(W + "/srv18302.log", "wb"))
px = subprocess.Popen([H + "/imp", "24101", "18302", "7500", "0", "0", "0", "1"], stderr=subprocess.DEVNULL); time.sleep(0.3)
ref = hashlib.sha256(open(W + "/root/small.bin", "rb").read()).digest()
for rate in ((0, 1, 10, 100, 500, 1000) if NREQ == 1 else (100, 1000)):
    stop = False; sent = 0
    def flood():
        global sent
        a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); t = time.monotonic()
        while not stop:
            a.sendto(requests[sent % NREQ], ("127.0.0.1", 18302)); sent += 1
            time.sleep(max(0, t + sent / rate - time.monotonic()))
        a.close()
    th = threading.Thread(target=flood) if rate else None
    t0 = time.monotonic()
    if th: th.start(); time.sleep(2)
    res = []
    for i in range(10):
        out = f"{W}/got/r{rate}-{i}"; t = time.monotonic()
        try: rc = subprocess.run(client(24101, out), capture_output=True, timeout=70).returncode
        except subprocess.TimeoutExpired: rc = "timeout"
        ok = rc == 0 and hashlib.sha256(open(out, "rb").read()).digest() == ref
        res.append((int(ok), round(time.monotonic() - t, 2)))
        time.sleep(0.2)
    stop = True; el = time.monotonic() - t0
    if th: th.join()
    good = sorted(x for o, x in res if o)
    print(json.dumps(dict(distinct=NREQ, rate=rate, achieved=round(sent / el), ok=sum(o for o, _ in res), of=10,
                          median_ok_s=good[len(good) // 2] if good else None, times=res)), flush=True)
    time.sleep(16)
px.kill(); srv.terminate()
