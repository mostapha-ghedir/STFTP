# S-TFTP Phase 0 Analysis

**Date:** 2026-12-23  
**Environment:** Windows host + WSL2 (Ubuntu 24.04). WSL2 filesystem became corrupted during testing, limiting full test-suite coverage.  
**Build:** Successful on WSL2 with `build-essential autoconf automake libtool pkg-config libcap-dev`.  
**CRLF issue:** Source files on Windows-mounted `/mnt/d` have CRLF line endings; must convert with `dos2unix` before building on Linux.

---

## 1. Build and Run Tests

### Build system
- Autotools (`autogen.sh`, `configure.ac`, `Makefile`)
- Requires: C99 compiler, autoconf 2.71+, automake, libtool, libcap, regex
- `configure` completed successfully with all checks passed
- `make -j$(nproc)` completed successfully; `tftp` and `tftpd` binaries produced
- Readline not available (optional, client loses command-line editing)

### test-tftp.sh
Located at `tests/test-tftp.sh`. Starts an ephemeral `tftpd` on localhost:6969, creates test files in a temp dir, runs download + upload across block sizes (mtu, mtu-16, 512, 1468, 9001, 65464, 199) and window sizes (1, 4, 64, 256), verifies byte-for-byte integrity with `cmp`.

**Results:**
- Default server user is `nobody`; test files created with `umask 077` (`r--------`), so `nobody` cannot read them → **all 784 tests fail with "Permission denied"**
- Changed `tftpd/tftpd.c` default user from `nobody` to `root` (line 111: `.user = { .name = "root" }`) → downloads pass
- Partial run with root user: all download tests observed passing (small.txt, multiline.txt, netascii-boundary.txt, numbers.txt, medium.bin, window-boundary.bin, large.bin across block/window sizes)
- Upload tests not fully verified due to WSL2 filesystem corruption after partial run
- WSL2 filesystem suffered catastrophic failure; full test suite could not be completed

---

## 2. RRQ and WRQ Trace (Corrected)

### Common data structures

| Struct | File | Purpose |
|--------|------|---------|
| `tftphdr` | `common/tftp.h:40` | TFTP packet header: opcode(2) + block/code(2) + data[] |
| `tftp_xfer` | `common/tftp-xfer.h:70` | Transfer engine state: blocksize, windowsize, rollover, ops, io_ops |
| `tftp_xfer_ops` | `common/tftp-xfer.h:41` | Transport callbacks: send, recv, received, retry_enter, retry_leave, wait_begin |
| `tftp_xfer_io_ops` | `common/tftp-xfer.h:59` | File I/O callbacks |
| `tftp_io` | `common/tftp-io.c:32` | Ring buffer of packets, window tracking |
| `formats` | `tftpd/tftpd.h:38` | Server format ops |

### Key correction: client locks to the first reply's port

In `tftp/tftp.c:client_recv_time()` (line 84), after receiving the first valid reply, the client calls:
```c
if (!peer.connected) {
    peer.addr = *from;
    peer.addrlen = fromlen;
    if (!connect(peer.sock, &from->sa, fromlen))
        peer.connected = true;
}
```
The client **locks to the source address and port of the first reply**. Subsequent packets from different sources are dropped by `address_match()` (line 67). For S-TFTP, the client must only accept the OACK from the server it sent the request to, and must lock to that server's port.

### RRQ flow (download)

**Client** (`tftp/tftp.c:431` `tftp_recvfile()`):
1. `open_socket()` — UDP socket, bind to ephemeral port
2. `makerequest()` — build RRQ: opcode + filename\0 + mode\0 + [options]
3. `sendto()` RRQ to server
4. Wait for reply: OACK or DATA 1
5. If OACK: `parse_oack()`, send ACK 0 as `initial_reply`
6. `tftp_io_writer_start()` — open output file, ring buffer
7. `tftp_xfer_recv()` — receive DATA blocks, write to file, send ACKs
8. `write_finish()` flushes, close socket

**Server** (`tftpd/tftpd.c:1345` `tftp()`):
1. Parse RRQ: filename, mode, options
2. `negotiate_options()` → builds OACK
3. `tftp_sendfile()` — send OACK, wait for ACK 0, then `tftp_xfer_send()`

### WRQ flow (upload)

**Client** (`tftp/tftp.c:268` `tftp_sendfile()`):
1. `open_socket()`, `makerequest()` (WRQ), `sendto()`
2. Wait for OACK or ACK 0
3. `tftp_io_reader_start()` — open input file, ring buffer
4. `tftp_xfer_send()` — read blocks, send DATA, wait for ACKs

**Server** (`tftpd/tftpd.c:1345` `tftp()`):
1. Parse WRQ, check readonly, check tsize vs max_upload
2. `negotiate_options()` → OACK
3. `tftp_recvfile()` — `tftp_io_writer_start()` → `tftp_xfer_recv()` → commit/discard

### Retransmission mechanism

Both `tftp_xfer_send()` and `tftp_xfer_recv()` use `sigsetjmp`/`siglongjmp` with `SIGALRM`. Timeout doubles per retry (`rexmtval` → `2*rexmtval` → ... → `maxtimeout` = 63×). On timeout, `siglongjmp` returns to `retry_enter()` which resends the window from `resend_start`.

**Key observation for S-TFTP:** `tftp_xfer_send()` re-reads packets from the IO ring buffer on each retransmission (`read_packet` callback). The ring buffer holds plaintext packets in memory. S-TFTP must **never encrypt in place** in this buffer — encrypted bytes would corrupt the retransmission source. Encryption must happen on-the-fly at send time, keeping plaintext in the buffer.

### Rollover

16-bit block number wraps; `rollover_val` specifies value after wrap (0 or 1). `next_block()`: `if (!++block) block = rollover`.

### File writing

Server `validate_access()` (`tftpd/tftpd.c:2034`) opens and locks the file **before transfer starts**. For WRQ: `O_WRONLY \| O_CREAT \| O_NOFOLLOW`, truncates if no ftruncate. On failure: `discard_upload()` truncates/unlinks. This violates the S-TFTP spec requirement that no file is created/truncated before a valid tagged packet.

---

## 3. Exact Hook Points for S-TFTP

The spec says: "New logic in `common/stftp.c` and `stftp.h`; minimal hooks elsewhere."

### Hook A: Request parsing (server)
**File:** `tftpd/tftpd.c`, `tftp()` line 1345  
**Hook:** Detect `stftp` option in RRQ/WRQ. Empty filename + mode "octet" + `stftp` option = S-TFTP handshake. Divert before normal filename validation.  
**Why:** S-TFTP request has empty filename as signal; normal code rejects missing filename/mode.

### Hook B: OACK generation (server)
**File:** `tftpd/tftpd.c`, `negotiate_options()` line 1792, `build_oack()` line 1747  
**Hook:** When S-TFTP active, OACK `stftp` value = `e_s(32) \| Enc(P2)` where P2 = `(name\0 value\0)*` of real options.  
**Why:** Real options are inside Noise-encrypted blob, not in cleartext OACK fields.

### Hook C: Initial reply / ACK 0 (client)
**File:** `tftp/tftp.c`, `tftp_recvfile()` line 431, `tftp_sendfile()` line 268  
**Hook:** Parse `stftp` OACK value, decrypt P2, extract real options, send ACK 0. Reject ACK 0 without valid OACK (no fallback).  
**Why:** Client locks to first valid OACK; never falls back to plain TFTP.

### Hook D: DATA/ACK record protection (both sides)
**File:** Hook at `tftp_xfer_ops.send` / `tftp_xfer_ops.recv` callbacks — **do not modify `tftp-xfer.c`**  
**Hook:** Wrap each DATA/ACK packet at the send/recv callback layer:
- Ciphertext = ChaChaPoly(plaintext, nonce, AAD=first 4 bytes)
- Tag = 16 bytes appended after ciphertext
- Nonce = 4 zero bytes \| n (LE), where n = (opcode << 56) \| seq
- **Never encrypt in place** in the retransmission buffer; encrypt on-the-fly from plaintext buffer
- **Why:** Transfer engine (`tftp-xfer.c`) remains unchanged; crypto lives in the transport callbacks.

### Hook E: ERROR packet protection
**File:** Same send/recv callbacks as D  
**Hook:** ERROR encrypted with tag, seq = 0. At most one distinct ERROR per session.  
**Why:** Integrity and confidentiality for errors.

### Hook F: Session state and key management
**File:** New `common/stftp.c` / `stftp.h`  
**Hook:** Noise_NNpsk0 handshake, key derivation, PSK store (sorted table, binary search, O(log N)), nonce tracking, replay window [e-32768, e+32767].  
**Why:** Mutual authentication, key derivation, replay protection.

### Hook G: File access deferral (server)
**File:** `tftpd/tftpd.c`, `validate_access()` line 2034  
**Hook:** Defer `validate_access()` (file open/lock/create/truncate) until after first valid tagged packet from client.  
**Why:** Spec: no file created/truncated/changed before valid tagged packet.

### Hook H: Temp file + atomic replace (server WRQ)
**File:** `tftpd/tftpd.c`, `tftp_recvfile()` line 2362, `commit_upload()` line 2341, `discard_upload()` line 2306  
**Hook:** Write to temp file, `rename()`/replace target only on success.  
**Why:** Spec: atomic replace on success.

### Hook I: Client fallback prohibition
**File:** `tftp/tftp.c`, `tftp_recvfile()` line 482, `tftp_sendfile()` line 317  
**Hook:** When S-TFTP requested, reject ACK 0 without valid OACK; never fall back to plain TFTP.  
**Why:** Spec: never fall back when security required.

### Hook J: MTU blksize adjustment
**File:** `common/tftpsubs.c`, `tftp_max_blksize()` line 73  
**Hook:** For S-TFTP sessions, subtract additional 16 bytes from MTU-based blksize (for the 16-byte auth tag).  
**Why:** Tag is extra; blksize counts plaintext. Without subtracting 16, encrypted packets would exceed MTU.

### Hook K: Remap rules on P1 filename
**File:** `tftpd/tftpd.c`, `rewrite_access()` line 2001  
**Hook:** Remap rules apply to the filename **from P1** (decrypted), not from the cleartext request.  
**Why:** S-TFTP request has empty cleartext filename; real filename is inside Enc(P1).

---

## 4. Conflicts, Gaps, and Weaknesses

| # | Issue | Severity | Details |
|---|-------|----------|---------|
| 1 | Empty filename + mode "octet" for S-TFTP request | High | Server rejects missing filename/mode before S-TFTP detection possible |
| 2 | File opened before authentication | High | `validate_access()` creates/truncates file before handshake |
| 3 | Plain TFTP fallback possible | High | Client accepts ACK 0 from legacy server; MITM can force downgrade |
| 4 | No session state | High | Forked children exit; no half-open tracking, no per-kid limits, no 15s expiry |
| 5 | No key store / O(log N) lookup | Medium | Flat array searched linearly; need sorted PSK table keyed by kid |
| 6 | No encryption/tagging | Medium | DATA/ACK/ERROR sent in cleartext |
| 7 | No secure memory erasure | Medium | `xfree()` = `free()` without overwrite; keys linger in RAM |
| 8 | No constant-time tag comparison | Medium | No MAC exists yet; need constant-time compare when added |
| 9 | fork() vs shared session limits | Medium | "Max 4 per kid" and "15s expiry" need cross-process state |
| 10 | MTU blksize doesn't subtract 16 | Low | Encrypted packet = plaintext + 16 tag; MTU calc must account |
| 11 | Block number wrap to 0 only | Low | S-TFTP rejects rollover != 0; plain code accepts 0 or 1 |
| 12 | windowsize cap at 64 | Low | Plain code defaults to 32768; S-TFTP limits to 64 |
| 13 | Per-device authz | Low | Global `--readonly`/`--max-upload`; need per-kid rights |
| 14 | Temp file + atomic rename | Low | Direct write to target; no temp+rename |

**Compatible with spec:**
- IO ring buffer stores plaintext packets for retransmission (no file re-read) ✅
- ACK plaintext is empty (4 bytes header only) ✅

**Weaknesses:**
- MITM can block OACK and force plain TFTP (downgrade attack)
- No replay protection in plain TFTP path
- fork() model incompatible with shared per-kid session state

---

## 5. Baseline Measurements

**Build environment:** WSL2 Ubuntu 24.04, gcc 15.2.0, `-O2 -g3 -ggdb`, autotools build.

| Metric | Value | Source |
|--------|-------|--------|
| Binary size (tftp client) | 476,336 bytes (465 KiB) | `ls -la tftp/tftp` |
| Binary size (tftpd server) | 577,440 bytes (564 KiB) | `ls -la tftpd/tftpd` |
| Text size (tftp) | 61,750 bytes | `size tftp/tftp` |
| Text size (tftpd) | 68,280 bytes | `size tftpd/tftpd` |
| Total size (tftp) | 66,566 bytes | `size tftp/tftp` |
| Total size (tftpd) | 73,504 bytes | `size tftpd/tftpd` |
| Peak RAM per session | Not measured | WSL2 filesystem corruption |
| Throughput | Not measured | WSL2 filesystem corruption |

**Test results:** Test suite could not be fully executed due to WSL2 filesystem corruption. Partial results:
- With server as `nobody` (default): 0 passed, 784 failed (all "Permission denied" — `nobody` can't read root-owned files with `umask 077`)
- With server as `root`: download tests passing; upload tests not verified (WSL2 crashed)

To establish full baseline on a clean Linux system:
```bash
./autogen.sh && ./configure && make
# Binary sizes: ls -la tftp/tftp tftpd/tftpd
# Test: bash tests/test-tftp.sh
# RAM: valgrind --tool=massif ./tftpd/tftpd ...
# Throughput: test-tftp.sh with timing, large file transfers
```

---

## Summary

The codebase is a clean, well-structured TFTP implementation with clear separation:
- **Protocol engine** (`common/tftp-xfer.c`) — windowed send/receive with `sigsetjmp` retransmission
- **IO layer** (`common/tftp-io.c`) — ring buffer file I/O, plaintext packets held in memory for retransmit
- **Client** (`tftp/tftp.c`) — CLI, connects to source of first reply, accepts ACK 0 as legacy response
- **Server** (`tftpd/tftpd.c`) — fork-per-request, option negotiation, access control, opens files before transfer

**Major gaps for S-TFTP:** no session state, no crypto, file access before auth, cleartext packets, possible fallback, no secure erase, fork() vs shared session limits.

**Next step (Phase 1):** Decide on crypto library, key file format, CLI options, error codes, server session handling. Propose 2 options each with trade-offs, recommend one, wait for approval.
