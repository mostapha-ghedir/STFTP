# REVIEW

EXPERIMENTAL: not audited, not formally verified.

## Where the spec is implemented
- Handshake: common/stftp-noise.c
- Keys, base64url, record layer, sequence recovery: common/stftp.c
- Client request, OACK, callbacks: tftp/tftp.c (sec_*)
- Server checks, permissions, OACK, uploads: tftpd/tftpd.c (sec_*)
- Half-open limits (shared memory): tftpd/stftpd.c

## Checked
- Noise messages and hash equal the Python noiseprotocol package.
- Local GET/PUT over IPv4, several sizes, block wrap, netascii, 3% loss and
  duplication, wrong key, plain client, path traversal, size limit.
- Plain TFTP GET with and without S-TFTP compiled in.

## Not checked
IPv6, inetd/systemd, -u/jail combinations, concurrent load, session limits
under flood, replay, fuzzing, memory sanitizers on tftp/tftpd, non-Linux.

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
