# Tests for the secure mode (NoiseTFTP)

Build everything with the project first (`sh autogen.sh && sh ./configure && make`), then:

| command | what it covers | takes |
|---|---|---|
| `cd tests/stftp && make test-vectors test-record test-packets && ./test-vectors && ./test-record && ./test-packets vectors.txt` | primitives, Noise handshake (values from the Python `noiseprotocol` package), record layer, retransmission and nonce rules, key-file `max_size` parsing, **complete RRQ/OACK/ACK/DATA/ERROR packets byte for byte against the independent Python implementation** | seconds |
| `cd tests/stftp && make test-seq && ./test-seq --quick` | sanitized sequence-number arithmetic: edge grid plus the "already sealed" window against a plain set; use `./test-seq --exhaustive` for every 16-bit wire value against every position in 5 blocks incl. both ends of the 2^56 range (2.1e10 cases) | quick run seconds; exhaustive about 1 min without sanitizers |
| `bash tests/stftp/test-security.sh` | against a running server (run as a normal user): no error before the client proves its keys (replayed and forged requests), `rollover=1` not acknowledged, retransmissions byte-identical, symbolic links cannot leave the device directory (read and write), **Python client interoperability and abuse** (`interop.py`), **server killed at every stage of an upload** (`killtest.py`) | about 1.5 min |
| `bash tests/test-stftp.sh` | the 20 end-to-end transfer tests (sizes, block wrap once and twice, lock-step and windowed, blksize, wrong keys, slots, interrupted upload) | about 45 s |

`PORT=17080 bash tests/stftp/test-security.sh` changes the base port (the kill test uses PORT+20).
`PROBE_CFLAGS="-g -fsanitize=address,undefined"` builds the probe with sanitizers; configure the
project itself with `CFLAGS="-g -O1 -fsanitize=address,undefined"` to sanitize the server.

## Files

* `vectors.txt` is written by `gen-vectors.py` (needs the `cryptography` package) from
  `../../stftp_core.py`; regenerate with `python3 gen-vectors.py > vectors.txt` and the file must not change.
* `probe.c`: sends one request, prints what the server answers; "silent", "forge" and "ack" modes.
* `swclient.py`: minimal NoiseTFTP client on the Python implementation.
* `interop.py`: download of 5 blocks, upload, encrypted ERROR for a missing file, damaged tag,
  forged header (block number, opcode), a record replayed into another session, 3000 replayed
  requests followed by a legitimate transfer (reports how long the service needs to recover).
* `killtest.py`: SIGKILL of the server after the OACK, after DATA 1, after DATA 3, and before the
  last ACK (the whole process group, as a crash would). The old destination file must survive and
  a restart must remove the leftover `.stftp-<hex>.tmp`; a second server must not touch a running
  upload's temporary file; with only the listener killed, the worker removes its file after about
  60-70 s (the test waits up to 150 s). The suite takes about 2 minutes.

## Not covered here

Performance, real network impairments, IPv6, inetd/systemd mode, several simultaneous
transfers under load, constrained hardware: see the plan, phase 2.
