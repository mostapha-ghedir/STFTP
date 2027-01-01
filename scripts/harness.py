#!/usr/bin/env python3
"""Integrity tests under impairment: plain vs NoiseTFTP, same binaries. usage: harness.py BUILD OUT.csv"""
import csv, hashlib, os, secrets, subprocess, sys, time, itertools, zlib, concurrent.futures as cf
B, OUT = os.path.abspath(sys.argv[1]), sys.argv[2]
HERE = os.path.dirname(os.path.abspath(__file__))
W = os.path.join(HERE, "w"); os.makedirs(W + "/root", exist_ok=True); os.makedirs(W + "/got", exist_ok=True)
os.chmod(W + "/root", 0o755); os.umask(0o022)
data = secrets.token_bytes(256 * 1024); ref = hashlib.sha256(data).digest()
open(W + "/root/f.bin", "wb").write(data); open(W + "/ref.bin", "wb").write(data)
kid, psk = secrets.token_hex(8), secrets.token_hex(32)
for name, text in (("server.keys", f"{kid} {psk} rw {W}/root 100000000\n"), ("client.key", f"{kid} {psk}\n")):
    fd = os.open(f"{W}/{name}", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, text.encode()); os.close(fd)
def server(port, extra):
    return subprocess.Popen([f"{B}/tftpd/tftpd", "--foreground", "--stderr", "--user", os.environ.get("USER", "root"),
        "--secure", "--create", "--permissive", "--address", f"127.0.0.1:{port}", *extra, W + "/root"],
        stderr=open(f"{W}/srv{port}.log", "wb"))
PORTS = {"plain": 18100, "secure": 18101}
srv = [server(18100, []), server(18101, ["--key-file", W + "/server.keys"])]
time.sleep(1)
IMP = {"loss1": (1, 0, 0), "loss5": (5, 0, 0), "dup5": (0, 5, 0), "reorder5": (0, 0, 5), "mix222": (2, 2, 2)}
CFG = [(512, 1), (512, 16), (1428, 64)]
def trial(job):
    idx, mode, op, blk, win, imp, run = job
    lport = 20000 + idx
    seed = zlib.crc32(f"{op}-{blk}-{win}-{imp}-{run}".encode())
    loss, dup, reo = IMP[imp]
    px = subprocess.Popen([HERE + "/imp", str(lport), str(PORTS[mode]), "2000", str(loss), str(dup), str(reo), str(seed)],
                          stderr=subprocess.PIPE)
    time.sleep(0.05)
    got = f"{W}/got/{idx}"
    up = f"up-{idx}.bin"
    cmd = [f"{B}/tftp/tftp", "-m", "binary", "-B", str(blk), "-W", str(win)]
    if mode == "secure": cmd += ["--key-file", W + "/client.key"]
    cmd += ["127.0.0.1", str(lport), "-c"] + (["get", "f.bin", got] if op == "get" else ["put", W + "/ref.bin", up])
    t0 = time.monotonic()
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=200); rc, err = r.returncode, r.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        rc, err = "hang", ""
    ms = int((time.monotonic() - t0) * 1000)
    path = got if op == "get" else f"{W}/root/{up}"
    if op == "put": time.sleep(1.0)   # let a late server worker finish
    exists = os.path.exists(path)
    match = exists and hashlib.sha256(open(path, "rb").read()).digest() == ref
    px.terminate(); st = px.communicate()[1].decode().strip()
    return dict(mode=mode, op=op, blksize=blk, window=win, impairment=imp, run=run, seed=seed, rc=rc, ms=ms,
                exists=int(exists), match=int(match), error=err.strip().replace("\n", " | ")[:160], proxy=st)
jobs = []
for run in range(1, 7):
    for (blk, win), imp, op, mode in itertools.product(CFG, IMP, ["get", "put"], ["plain", "secure"]):
        jobs.append((len(jobs), mode, op, blk, win, imp, run))
with cf.ThreadPoolExecutor(8) as ex, open(OUT, "w", newline="") as fo:
    wr = None
    for row in ex.map(trial, jobs):
        if wr is None: wr = csv.DictWriter(fo, row.keys()); wr.writeheader()
        wr.writerow(row); fo.flush()
for p in srv: p.terminate()
print("done", len(jobs))
