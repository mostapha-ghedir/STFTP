# tests/stftp

UNTESTED - do not use in production.

Tests to be written later:
- RFC 8439 ChaCha20-Poly1305 AEAD vectors
- X25519 including all-zero rejection
- BLAKE2s-256 vectors
- HMAC-BLAKE2s (RFC 2104, block 64) for Noise HKDF
- Noise NNpsk0 handshake vectors (cacophony/snow)
- Key file parsing and binary search
- Wrong PSK, unknown kid, every-byte flips, replays
- Plain/secure cross-mode behavior
- Interrupted uploads, size/block boundaries
- ASan/UBSan, fuzzing