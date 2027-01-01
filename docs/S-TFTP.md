# NoiseTFTP protocol notes

Describes the code in this repository. The wire option is `noisetftp`; "S-TFTP" and `stftp` remain
only as internal file and identifier names.

## Goal
Optional security extension to TFTP: mutual authentication, confidentiality,
integrity. Keeps UDP, port 69, same packet model, tiny code, low resource use
on weak devices. Not a new protocol, not TLS over TFTP.

## Keys
- Each device has a random 32-byte PSK and an 8-byte kid.
- Server holds a copy. One PSK per device-server pair; device is always client.
- No passwords.

## Handshake
Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s, client is initiator for RRQ and WRQ.

Prologue = "NoiseTFTP/1" || opcode(2 bytes, as on the wire) || ver || kid

## Request
Empty filename, mode "octet", one option "noisetftp". Value is unpadded base64url
of: ver=0x01 || kid(8) || e_c(32) || Enc(P1)

P1 = filename 0 mode 0 (name 0 value 0)*   max 312 bytes
All real options are inside P1. Enc is Noise EncryptAndHash (includes 16-byte tag).

## OACK
OACK "noisetftp" value: e_s(32) || Enc(P2)

P2 = (name 0 value 0)* 0*      always exactly 128 bytes on the wire
All real options are inside P2. The logical P2 is zero-padded to 128 bytes, so
the OACK has the same length (244 bytes) whatever the file and the granted
options are. A logical P2 is empty, or ends with the NUL of a non-empty value.
The receiver requires exactly 128 bytes, then drops the zero padding: the
logical P2 ends with the NUL following the last non-zero byte. At most 128
bytes of options can be granted (the server's options need about 108).
The receiver rejects a payload with no room for that terminating NUL or with
a dangling name, an empty value, or an odd number of fields; it never invents
an extra output byte or activates a session for a malformed P2.

## Records
DATA/ACK = opcode | block | ciphertext | tag(16)
ERROR = opcode | code | ciphertext | tag(16)
AAD = first 4 bytes. One key per direction from the Noise split.

n = (opcode << 56) \| seq ; nonce = 4 zero bytes \| n little-endian
seq = 64-bit block number, low 16 bits on the wire, seq < 2^56.
ACK plaintext is empty. ERROR uses seq 0; at most one distinct ERROR per session.
blksize counts plaintext; the tag is extra.

Receiver takes the only seq in [e-32768, e+32767] matching the low bits.
windowsize <= 32767, implementation limit 64.
Block number wraps to 0; other rollover values are rejected.

## Rules
- Retransmit stored packets or identical buffered plaintext. Never
  re-read a file to rebuild a sent packet.
- Never encrypt in place in the retransmission buffer; encrypt on-the-fly
  from the plaintext buffer.
- A packet failing authentication is dropped silently. Successfully
  decrypted DATA and ACK nonces are tracked in separate 64-entry receive
  windows and repeated nonces are rejected as new records; the fixed ERROR
  nonce is accepted once. An identical authenticated retransmission is passed to the
  TFTP engine (without marking a new nonce) so duplicate-data ACKs and
  out-of-order recovery still work. A different record using a used nonce,
  or a record outside the window, is dropped.
- Client takes the server port only from a valid OACK, ignores
  unauthenticated replies, never falls back to plain TFTP. Once the port is
  known, datagrams from any other port are discarded, including ones already
  queued on the socket.
- Server order: size/format, kid lookup, P1 tag, permissions, X25519.
- No file data sent, and no file created, truncated or changed, before
  a valid tagged packet from the client.
- At most 64 half-open sessions per kid, each living at most 15 s. A new request that finds all
  slots taken evicts the oldest one (through a pidfd; without pidfd the new request is refused).
- The listener remembers the last 256 client ephemerals per kid. A repeated request never evicts.
  It is dropped (no reply) while a session it started from the same address and port is half open,
  when repeated requests already hold 4 slots, or when no slot is free; otherwise it is served
  with fresh keys and the client locks to the first valid OACK.
- After the last block keep state for two timeouts, then erase keys.
  Erase ephemeral secrets once session keys exist.
- Per-device read/write rights, directory, maximum size.
- Write to a temporary file, replace the target only on success.
- Constant-time tag comparison, erase secrets, validate every length.
- Never fall back to plain TFTP when security is required.
- Never log keys.

## Size targets and status
- Added code below 20 KiB: met by the client library on Cortex-M4 (static build), not on x86-64.
- Session state below 2 KB without block buffers: not met (about 3.1 KB).

## MTU adjustment
For S-TFTP sessions, MTU-based blksize must subtract an additional 16 bytes
(for the 16-byte auth tag). blksize counts plaintext; tag is extra.

## Remap
Filename remap rules apply to the filename from P1 (decrypted), not from the
cleartext request (which is empty for S-TFTP).

## Implementation notes (differences and limits)
- A permission or file error found after authentication is sent as one
  encrypted ERROR following the OACK, not as a plain ERROR, and only after
  the client has proven possession of the session keys (ACK 0 or DATA 1).
- The OACK has a fixed length (P2 padding above), so a replayed request
  cannot tell an existing file from a missing one by length. Timing is not
  equalised: the server does more work for a request that opens a file.
- In secure mode windowsize is at most 64 (STFTP_MAX_WINDOW) on both sides: the
  sender keeps a separate bounded cache for DATA and for ACK, each with at most
  64 slots. A client refuses a larger window granted by a server.
- The kid and P1 tag are verified by the listener before fork(). Invalid
  secure requests get no reply; plain requests get a short ERROR.
- The client gives up a handshake after waits of 1, 2, 4 and 8 times the
  retransmission interval.
- File names are relative to the device directory. Symbolic links are
  resolved as if that directory were the root (refused without openat2()).
  Opens use nonblocking mode and `fstat()`; only regular files are accepted,
  so a FIFO or device cannot block a worker during path validation.
- The server prepares and validates the responder ephemeral key in the
  per-kid worker before opening a file. The same DH is reused for msg2;
  low-order client public keys are rejected without file access.
- Secure reads defer their file lock until the first authenticated ACK;
  uploads create only a temporary file after the client is proven.
- Sealed records of the current window are kept and retransmitted as they
  are in the opcode's own cache; each cache has at most windowsize slots,
  including its fixed record header and alignment overhead.
- The half-open limit is per listener process; inetd instances do not share it.

## Build options

`./configure --with-openssl` encrypts records with OpenSSL's ChaCha20-Poly1305
instead of the built-in Monocypher code. The bytes on the wire are the same, so
the two builds interoperate. It is faster for large files and, because the
library has to be loaded, slower for very small ones. The handshake always uses
the built-in code.
