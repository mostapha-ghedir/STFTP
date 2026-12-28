"""نموذج تعليمي لنواة S-TFTP v0.3 (بدون شبكة). ليس للاستخدام الإنتاجي."""
import struct, hashlib, hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidTag

NAME = b"Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s"   # أطول من 32 بايت
RRQ, WRQ, DATA, ACK, ERROR = 1, 2, 3, 4, 5

def H(x): return hashlib.blake2s(x).digest()

def hkdf(ck, ikm, n):
    temp = hmac.new(ck, ikm, hashlib.blake2s).digest()
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac.new(temp, prev + bytes([i]), hashlib.blake2s).digest()
        out.append(prev)
    return out

def nonce(n): return b"\0" * 4 + struct.pack("<Q", n)

def pub(sk): return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

class Handshake:
    def __init__(self, psk, opcode, kid, ver=1, esk=None):
        assert len(psk) == 32 and len(kid) == 8
        self.psk, self.esk, self.k = psk, esk or X25519PrivateKey.generate(), None
        self.h = self.ck = H(NAME)
        self.mix_hash(b"NoiseTFTP/1" + struct.pack("!HB", opcode, ver) + kid)   # prologue (19 بايت)

    def mix_hash(self, d): self.h = H(self.h + d)
    def mix_key(self, ikm): self.ck, self.k = hkdf(self.ck, ikm, 2)
    def mix_psk(self):
        self.ck, th, self.k = hkdf(self.ck, self.psk, 3)
        self.mix_hash(th)
    def seal(self, p):                      # EncryptAndHash
        c = ChaCha20Poly1305(self.k).encrypt(nonce(0), p, self.h)
        self.mix_hash(c); return c
    def open(self, c):                      # DecryptAndHash
        p = ChaCha20Poly1305(self.k).decrypt(nonce(0), c, self.h)
        self.mix_hash(c); return p
    def mix_e(self, e):                     # قاعدة أنماط PSK
        self.mix_hash(e); self.mix_key(e)

    # العميل
    def write_msg1(self, p1):
        self.mix_psk(); e = pub(self.esk); self.mix_e(e)
        return e + self.seal(p1)
    # الخادم
    def read_msg1(self, m):
        self.mix_psk(); self.re = m[:32]; self.mix_e(self.re)
        return self.open(m[32:])
    def write_msg2(self, p2):
        e = pub(self.esk); self.mix_e(e)
        self.mix_key(self.esk.exchange(X25519PublicKey.from_public_bytes(self.re)))
        return e + self.seal(p2)
    # العميل
    def read_msg2(self, m):
        re = m[:32]; self.mix_e(re)
        self.mix_key(self.esk.exchange(X25519PublicKey.from_public_bytes(re)))
        return self.open(m[32:])

    def split(self):                        # (عميل→خادم ، خادم→عميل)
        return hkdf(self.ck, b"", 2)

P2_PAD = 128          # every P2 is zero-padded to this length on the wire

def valid_p2(p2):
    """Logical P2: empty, or non-empty name/value pairs ending in NUL."""
    if not p2:
        return True
    if p2[-1] != 0:
        return False
    fields = p2[:-1].split(b"\0")
    return len(fields) % 2 == 0 and all(fields)

def pad_p2(p2):
    if len(p2) > P2_PAD or not valid_p2(p2):
        raise ValueError("invalid logical P2")
    return p2 + bytes(P2_PAD - len(p2))

def unpad_p2(b):
    if len(b) != P2_PAD:
        raise ValueError("P2 must contain exactly 128 bytes")
    n = len(b.rstrip(b"\0"))
    if n == P2_PAD:
        raise ValueError("P2 has no terminating NUL")
    p2 = b[:n + 1] if n else b""
    if not valid_p2(p2):
        raise ValueError("P2 is not a sequence of non-empty name/value pairs")
    return p2

def protect(key, opcode, seq, plaintext=b"", code=None):
    assert 0 <= seq < 2**56
    field = code if opcode == ERROR else seq & 0xFFFF
    hdr = struct.pack("!HH", opcode, field)
    n = (opcode << 56) | seq
    return hdr + ChaCha20Poly1305(key).encrypt(nonce(n), plaintext, hdr)

def recover_seq(low16, expected):
    s = expected + ((low16 - expected + 32768) % 65536) - 32768
    return s if s >= 0 else None

def unprotect(key, packet, expected):
    """يعيد (opcode, seq, plaintext) أو None: أسقط الحزمة بصمت."""
    if len(packet) < 20: return None
    opcode, field = struct.unpack("!HH", packet[:4])
    if opcode not in (DATA, ACK, ERROR): return None
    seq = 0 if opcode == ERROR else recover_seq(field, expected)
    if seq is None: return None
    try:
        p = ChaCha20Poly1305(key).decrypt(nonce((opcode << 56) | seq), packet[4:], packet[:4])
    except InvalidTag:
        return None
    return opcode, seq, p
