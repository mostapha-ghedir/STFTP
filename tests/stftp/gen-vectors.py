#!/usr/bin/env python3
"""Write vectors.txt: complete NoiseTFTP packets built by the independent Python
implementation (stftp_core.py) from fixed keys and ephemeral secrets.
test-packets.c rebuilds every line with the C code and compares byte for byte.
Usage: gen-vectors.py > vectors.txt  (needs the 'cryptography' package)"""
import base64, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from stftp_core import *

PSK = bytes(range(32)); KID = bytes.fromhex("0102030405060708")
EC = bytes([0x11] * 32); ES = bytes([0x22] * 32)
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
out = []
def line(name, data): out.append("%s %s" % (name, data.hex()))

line("psk", PSK); line("kid", KID); line("ec", EC); line("es", ES)
for op in (1, 2):
    p1 = b"boot.img\0octet\0blksize\0" + b"1024\0" + b"tsize\0" + b"0\0"
    p2 = b"blksize\0" + b"1024\0" + b"tsize\0" + b"15\0"
    cli = Handshake(PSK, op, KID, esk=X25519PrivateKey.from_private_bytes(EC))
    msg1 = cli.write_msg1(p1)
    value = b64(b"\x01" + KID + msg1)
    rq = b"\0" + bytes([op]) + b"\0octet\0noisetftp\0" + value.encode() + b"\0"
    srv = Handshake(PSK, op, KID, esk=X25519PrivateKey.from_private_bytes(ES))
    assert srv.read_msg1(msg1) == p1
    msg2 = srv.write_msg2(pad_p2(p2))
    oack = b"\0\6noisetftp\0" + b64(msg2).encode() + b"\0"
    assert unpad_p2(cli.read_msg2(msg2)) == p2
    kcs, ksc = cli.split()
    assert (kcs, ksc) == tuple(srv.split())
    line("p1_%d" % op, p1); line("p2_%d" % op, p2)
    line("request_%d" % op, rq); line("oack_%d" % op, oack)
    if op == 1:
        line("ack0", protect(kcs, ACK, 0))
        line("data1", protect(ksc, DATA, 1, b"hello, world\n"))
        line("data65537", protect(ksc, DATA, 65537, b"0123456789"))
        line("ack65537", protect(kcs, ACK, 65537))
        line("error1", protect(ksc, ERROR, 0, b"No such file\0", code=1))
sys.stdout.write("\n".join(out) + "\n")
