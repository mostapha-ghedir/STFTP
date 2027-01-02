"""Constant one-way delay relay on loopback for one client at a time. usage: proxy.py LISTEN SERVER ONE_WAY_US"""
import heapq, select, socket, sys, time
lp, sp, d = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]) / 1e6
L = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); L.bind(("127.0.0.1", lp))
U = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); U.bind(("127.0.0.1", 0))
q, n, cli = [], 0, None
while True:
    wait = max(0, q[0][0] - time.monotonic()) if q else None
    for s in select.select([L, U], [], [], wait)[0]:
        data, addr = s.recvfrom(65536)
        if s is L:
            cli = addr; dst = (U, ("127.0.0.1", sp))
        else:
            dst = (L, cli)
        n += 1; heapq.heappush(q, (time.monotonic() + d, n, data, dst))
    while q and q[0][0] <= time.monotonic():
        _, _, data, (out, to) = heapq.heappop(q); out.sendto(data, to)
