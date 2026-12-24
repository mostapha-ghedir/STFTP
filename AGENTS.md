# S-TFTP project rules

Goal: add the S-TFTP security extension to this tftp-hpa fork.
docs/S-TFTP.md is the specification. If it is unclear or looks wrong,
stop and ask. Never invent protocol behavior.

Lightness (top priority together with security):
- Target small, weak devices. Minimize code size, RAM and CPU.
- Per packet: O(payload) time, O(1) extra state, no heap allocation,
  no unnecessary copies.
- Buffers: at most O(windowsize * blksize).
- Key lookup: sorted table and binary search, O(log N).
- At most one new small dependency set; justify its size.

Security:
- Never implement cryptographic primitives yourself.
- Never reuse a (key, nonce) pair. Retransmit identical bytes.
- Constant-time tag comparison, erase secrets, validate every length.
- Never fall back to plain TFTP when security is required.
- Never log keys.

Code:
- New logic in common/stftp.c and stftp.h; minimal hooks elsewhere.
- Plain TFTP behavior must not change when S-TFTP is off.
- Small commits. Add tests with every feature.
- Never claim something works without showing the command output.
