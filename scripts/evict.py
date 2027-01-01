#!/usr/bin/env python3
"""How do clients that share one key fail when more than four start together?  usage: evict.py BUILD"""
import subprocess, sys, time, collections, os
B = os.path.abspath(sys.argv[1]); H = os.path.dirname(os.path.abspath(__file__)); W = H + "/x"
srv = subprocess.Popen([f"{B}/tftpd/tftpd", "--foreground", "--stderr", "--user", "root", "--secure", "--address", "127.0.0.1:18301",
                        "--key-file", W + "/server.keys", W + "/root"], stderr=open(W + "/srv18301.log", "wb"))
time.sleep(0.5)
px = subprocess.Popen([H + "/imp", "24000", "18301", "7500", "0", "0", "0", "1"], stderr=subprocess.DEVNULL); time.sleep(0.1)
t0 = time.monotonic(); ps = {}
for i in range(16):
    ps[i] = subprocess.Popen([f"{B}/tftp/tftp", "-m", "binary", "-B", "1428", "-W", "4", "--key-file", W + "/c0.key", "127.0.0.1", "24000",
                              "-c", "get", "small.bin", f"{W}/got/e{i}"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
left = set(ps); res = []
while left and time.monotonic() - t0 < 500:
    for i in list(left):
        if ps[i].poll() is not None:
            left.remove(i); res.append((round(time.monotonic() - t0, 1), ps[i].returncode, ps[i].stderr.read().decode().strip().replace("\n", " | ")[:90]))
    time.sleep(0.05)
for r in res: print(r)
print("still running after 500 s:", len(left))
for i in left: ps[i].kill()
px.kill(); srv.terminate()
