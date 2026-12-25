# REVIEW

EXPERIMENTAL: not audited, not formally verified.

## Where the spec is implemented
- Handshake: common/stftp-noise.c
- Keys, base64url, record layer, sequence recovery: common/stftp.c
- Client request, OACK, callbacks: tftp/tftp.c (sec_*)
- Server checks, permissions, OACK, uploads: tftpd/tftpd.c (sec_*)
- Pre-fork request check: tftpd/tftpd.c (sec_screen)
- Half-open limits, oldest evicted (shared memory): tftpd/stftpd.c
- End-to-end tests: tests/test-stftp.sh

## Checked
- Noise messages and hash equal the Python noiseprotocol package.
- Local GET/PUT over IPv4, several sizes, block wrap, netascii, 3% loss and
  duplication, wrong key, plain client, path traversal, size limit.
- Plain TFTP GET with and without S-TFTP compiled in.

- tests/test-stftp.sh passes, also with AddressSanitizer and UBSan.
- 400 forged or plain requests created no process (strace).
- Old and new plain client/server interoperate.

## Not checked
IPv6, inetd/systemd, -u/jail combinations, real network, concurrent load,
fuzzing, constrained hardware, non-Linux. tests/test-tftp.sh did not
complete on the test host, with the same first failures before S-TFTP.

## Targets (measured)
- Session buffers are allocated per transfer: two of max(blksize,600)+20 bytes.
  bss is about 2.3 KB (was 199 KB). Oversized datagrams are dropped.
- Crypto, handshake and record layer on Cortex-M4, -Os: about 15.6 KB of
  text in a minimal link. Full integration was NOT measured on Cortex-M.
- x86-64 added text is about 32-38 KB.
- On loopback (CPU bound) secure GET is about 2-3 times slower than plain.
  The <10% target is not met without network delay.

## Decisions where the spec is silent or differs (please confirm)
- With --key-file the server rejects all plain requests.
- A permission or file error after authentication is sent as an encrypted
  ERROR right after the OACK.
- A repeated request starts a new session.
- Remap rules that test for file existence always see "not found".

## Known limits
- Symlinks inside a device directory are followed for reads.
- A killed server process can leave a `.stftp-*.tmp` file.
- Session slots are not shared between separate inetd invocations.
- Man pages are not updated.
- A flood of replayed genuine requests can evict a legitimate half-open
  session before its client answers.
- A plain request gets a short unauthenticated ERROR from the listener.

