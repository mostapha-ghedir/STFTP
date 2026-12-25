# USAGE

EXPERIMENTAL: not audited, not formally verified. Do not use in production.

## Build

    ./configure            # ./autogen.sh first if configure is missing
    make

`./configure --disable-stftp` builds plain TFTP only.

## Keys

Generate a kid and a key with `openssl rand -hex 8` and `openssl rand -hex 32`.
Both files must be mode 0600.

    server:  <kid> <psk> <r|w|rw> <directory> <max upload bytes>
    client:  <kid> <psk>

The directory is absolute, and relative to the server root when `-s` is used.

## Run

    tftpd -L -s -c -p -U 000 --key-file /etc/stftp.keys /srv/tftp
    tftp --key-file device.key -m binary server -c get boot.img

## Behaviour

- A server with `--key-file` refuses plain TFTP requests.
- The client never falls back to plain TFTP; `--no-options` is rejected.
- The window is limited to 64 and rollover is always 0.
- Keys are read at startup only; restart tftpd after changing them.
- `-c` is needed to upload files that do not exist yet. Uploads need write
  access to the device directory (temporary file, then rename).
- File names are relative to the device directory; a leading "/" is
  ignored, so an absolute server path does not work.
- If the handshake fails, the client says why after about 15 s. An error
  text shown there is not authenticated.
- At most 4 half-open sessions per key: a fifth request ends the oldest.
  In inetd mode this limit is not shared between tftpd instances.

## Tests

    bash tests/test-stftp.sh    # as a normal user, about one minute

