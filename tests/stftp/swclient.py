"""Minimal NoiseTFTP client on the independent Python implementation (stftp_core.py)."""
import base64, os, socket, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from stftp_core import *

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
b64d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def load_key(path):
    kid, psk = open(path).read().split()[:2]
    return bytes.fromhex(kid), bytes.fromhex(psk)

def request_datagram(kid, psk, op, name, opts=b""):
    """Returns (datagram, handshake); the datagram can be replayed."""
    hs = Handshake(psk, op, kid)
    p1 = name.encode() + b"\0octet\0" + opts
    value = b64(b"\x01" + kid + hs.write_msg1(p1))
    return b"\0" + bytes([op]) + b"\0octet\0noisetftp\0" + value.encode() + b"\0", hs

class Session:
    def __init__(self, port, kid, psk, op, name, opts=b"", timeout=3.0, wait_oack=True):
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        self.request, hs = request_datagram(kid, psk, op, name, opts)
        self.sock.sendto(self.request, ("127.0.0.1", port))
        if not wait_oack:
            return
        d, self.peer = self.sock.recvfrom(2048)
        assert d[:12] == b"\0\6noisetftp\0" and d[-1] == 0, d[:20]
        self.options = unpad_p2(hs.read_msg2(b64d(d[12:-1].decode())))
        self.kcs, self.ksc = hs.split()

    def send(self, op, seq, payload=b""):
        self.sock.sendto(protect(self.kcs, op, seq, payload), self.peer)

    def recv(self, expected):
        d, _ = self.sock.recvfrom(70000)
        self.last = d
        return unprotect(self.ksc, d, expected)
