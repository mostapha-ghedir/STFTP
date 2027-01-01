#!/usr/bin/env python3
"""Block-number wrap under loss, concurrent sessions, and peak memory. usage: extra.py BUILD"""
import hashlib, os, secrets, subprocess, sys, time, json, threading, glob
B = os.path.abspath(sys.argv[1]); H = os.path.dirname(os.path.abspath(__file__)); W = H + "/x"
os.makedirs(W + "/root", exist_ok=True); os.makedirs(W + "/got", exist_ok=True); os.umask(0o022)
def mk(name, n):
    d = secrets.token_bytes(n); open(f"{W}/root/{name}", "wb").write(d); return hashlib.sha256(d).digest()
big = mk("big.bin", 40 * 1024 * 1024); small = mk("small.bin", 64 * 1024); mid = mk("mid.bin", 4 * 1024 * 1024)
def keys(kids):
    ks = [(secrets.token_hex(8), secrets.token_hex(32)) for _ in range(kids)]
    def w(p, t):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, t.encode()); os.close(fd)
    w(W + "/server.keys", "".join(f"{k} {p} rw {W}/root 100000000\n" for k, p in ks))
    for i, (k, p) in enumerate(ks): w(f"{W}/c{i}.key", f"{k} {p}\n")
keys(64)
def server(port, extra):
    return subprocess.Popen([f"{B}/tftpd/tftpd", "--foreground", "--stderr", "--user", "root", "--secure", "--create", "--permissive",
        "--address", f"127.0.0.1:{port}", *extra, W + "/root"], stderr=open(f"{W}/srv{port}.log", "wb"))
PORT = {"plain": 18200, "secure": 18201}
srv = {"plain": server(18200, []), "secure": server(18201, ["--key-file", W + "/server.keys"])}
time.sleep(1)
def proxy(lport, sport, delay, loss=0, seed=1, wrap=False):
    a = [H + "/imp", str(lport), str(sport), str(delay), str(loss), "0", "0", str(seed)] + (["wrap"] if wrap else [])
    p = subprocess.Popen(a, stderr=subprocess.PIPE); time.sleep(0.05); return p
def stop(p):
    p.terminate(); return p.communicate()[1].decode().strip()
def cli(mode, port, args, key=0):
    c = [f"{B}/tftp/tftp", "-m", "binary", *args[0]]
    if mode == "secure": c += ["--key-file", f"{W}/c{key}.key"]
    return subprocess.Popen(c + ["127.0.0.1", str(port), "-c", *args[1]], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
def sha(p): return hashlib.sha256(open(p, "rb").read()).digest() if os.path.exists(p) else None
def sect(name): print("== " + name, flush=True)

n = 0
sect("wrap under loss: 40 MiB, blksize 512 (81921 blocks), window 64, targeted first-copy drop around 65535 + 0.02% random loss")
n = 0
for run in (1, 2, 3):
    for mode in ("plain", "secure"):
        for op in ("get", "put"):
            n += 1; px = proxy(21000 + n, PORT[mode], 100, 0.02, 100 + run, True)
            out = f"{W}/got/wrap{n}" if op == "get" else f"{W}/root/wrap{n}"
            a = (["-B", "512", "-W", "64"], ["get", "big.bin", out] if op == "get" else ["put", f"{W}/root/big.bin", f"wrap{n}"])
            t = time.monotonic(); p = cli(mode, 21000 + n, a); err = p.communicate(timeout=600)[1]; t = time.monotonic() - t
            time.sleep(0.5)
            print(json.dumps(dict(run=run, mode=mode, op=op, rc=p.returncode, match=sha(out) == big, s=round(t, 1), proxy=stop(px), err=err.decode()[:100])), flush=True)
            if os.path.exists(out): os.remove(out)

sect("concurrent GETs of 64 KiB, 16 ms RTT; all started together")
for mode in ("plain", "secure"):
    for shared in ((True,) if mode == "plain" else (True, False)):
        for conc in ((1, 4, 8, 16, 32, 64, 128) if shared and mode == "secure" else (1, 4, 8, 16, 32, 64)):
            okl = []
            for run in range(3):
                n += 1; t0 = time.monotonic(); px = proxy(22000 + n, PORT[mode], 7500, seed=run)
                ps = []
                for i in range(conc):
                    out = f"{W}/got/c{n}-{i}"
                    ps.append((cli(mode, 22000 + n, (["-B", "1428", "-W", "4"], ["get", "small.bin", out]), 0 if shared else i), out))
                ok = 0; errs = set()
                for p, out in ps:
                    try: e = p.communicate(timeout=max(1, t0 + 45 - time.monotonic()))[1].decode()
                    except subprocess.TimeoutExpired: p.kill(); p.communicate(); e = "not finished within 45 s"
                    good = p.returncode == 0 and sha(out) == small; ok += good
                    if not good: errs.add(e.strip().replace("\n", " | ")[:90])
                stop(px); okl.append(ok)
                time.sleep(1)
            print(json.dumps(dict(mode=mode, keys="one" if shared else "one per client", clients=conc, ok_per_run=okl, errors=sorted(errs)[:3])), flush=True)

sect("peak resident memory (VmHWM, KiB) of server worker and client during a 4 MiB GET over 16 ms RTT")
def hwm(pid):
    try:
        for l in open(f"/proc/{pid}/status"):
            if l.startswith("VmHWM"): return int(l.split()[1])
    except OSError: pass
    return 0
def kids(pid):
    out = []
    for s in glob.glob("/proc/[0-9]*/stat"):
        try: f = open(s).read().rsplit(")", 1)[1].split()
        except OSError: continue
        if int(f[1]) == pid: out.append(int(s.split("/")[2]))
    return out
for blk, win in ((512, 1), (512, 64), (8192, 64)):
    for mode in ("plain", "secure"):
        sv, cl, ok = [], [], []
        for run in range(5):
            time.sleep(1.5); n += 1; px = proxy(23000 + n, PORT[mode], 7500, seed=run)
            out = f"{W}/got/m{n}"
            p = cli(mode, 23000 + n, (["-B", str(blk), "-W", str(win)], ["get", "mid.bin" if win > 1 else "small.bin", out]))
            s = c = 0
            while p.poll() is None:
                c = max(c, hwm(p.pid))
                for k in kids(srv[mode].pid): s = max(s, hwm(k))
                time.sleep(0.005)
            stop(px); sv.append(s); cl.append(c); ok.append(int(p.returncode == 0 and sha(out) == (mid if win > 1 else small)))
        print(json.dumps(dict(mode=mode, blksize=blk, window=win, server_worker=sorted(sv)[2], client=sorted(cl)[2], intact=sum(ok), server_all=sv, client_all=cl)), flush=True)
for p in srv.values(): p.terminate()
print("done")
