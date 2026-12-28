# What has been verified, with what, and what has not

Status after phases 0 and 1 of the plan. Evidence is in `results/`, `tamarin/logs/`, `fuzz/`.

| claim | evidence | strength | limit |
|---|---|---|---|
| Mutual authentication, agreement on operation, keys, file name, options; server side injective | Tamarin, `noisetftp.spthy` | machine-checked, symbolic | ideal crypto; see `tamarin/README.md` |
| Keys of a session are fresh and secret unless the PSK leaked first, or later together with an ephemeral secret | Tamarin, 6 helper lemmas | machine-checked, symbolic | |
| First-block data forward secrecy with ephemeral compromise | Tamarin | machine-checked | first block only |
| The first request (file name) has **no** forward secrecy; a recorded request can be replayed | Tamarin, falsified lemmas | machine-checked counterexamples | documented limits, not defects |
| One AEAD invocation per (key, type, sequence), for DATA, ACK **and** ERROR, also when `stftp_seal()` is called directly | Tamarin `noisetftp-records.spthy` (induction); C: `test-record.c`, fuzz-record | machine-checked + tests | modular with the key lemmas, composition argued by hand; the model does not cover the C interface |
| A block is accepted at most once, in order | Tamarin records + bounded models | machine-checked | order and authenticity for <= 3 blocks |
| ERROR only after the client proved its keys; only authentic ERROR accepted; the OACK length does not depend on the file | Tamarin (full, records, bounded); `test-security.sh` replays, forged requests, 8-case length test | machine-checked + tests | length and timing are outside the Tamarin models |
| Sequence recovery and the sealed-sequence window are correct | `test-seq.c`, exhaustive | exhaustive for the tested blocks | arithmetic, not the whole protocol |
| The wire format equals the specification | `test-packets.c` against `stftp_core.py`; `interop.py` | two independent implementations agree byte for byte | both written by the same project |
| Symbolic links cannot leave the device directory | `test-security.sh` | tests | requires `openat2()` (Linux >= 5.6) or the component-by-component fallback; both tested |
| An interrupted upload never damages the old file; stale temporary files are removed | `killtest.py` | tests | no start-up cleanup in inetd mode |
| No memory error or undefined behaviour in the tested paths | ASan/UBSan on the end-to-end and security suites, with leak detection for the end-to-end suite only; fuzzing | 140 s fuzz smoke run only | the 24 h campaign is not done; 7 small one-shot leaks remain (below) |

## Problems found, and their state

0. **`stftp_seal()` could seal several different ERRORs with one nonce** (found by an external review of commit
   `1c0b8da`; reproduced with a 20-line program: `first=27 second=27 different=yes`). `err_len` was set only by
   `stftp_send()`, so only that path was protected. **Fixed in the interface itself:** the session remembers that an ERROR
   was sealed (`err_sealed`) and refuses every later ERROR; `test-record.c` checks it directly (7 new checks) and
   `fuzz-record.c` now requires the first ERROR to succeed and all later ones to fail (the corrected harness fails on the
   old code within seconds). The Tamarin models do not cover this (they model one ERROR per session by construction).
   Note: the sequence window is shared by DATA and ACK in one session; each side seals one kind, so this only makes
   the interface stricter than necessary.

1. **OACK length leaked file existence** (103 vs 73 bytes). **Fixed:** P2 is zero-padded to 128 bytes, the
   OACK is always 244 bytes (`test-security.sh`: eight file/option combinations, one length). Costs:
   a replayed request of about 105 bytes now draws 4 OACKs of 244 bytes (976 bytes, about 9.5x when
   the source address is spoofed); there is no rate limiting yet. Timing is not equalised. The length
   is not modelled in Tamarin; the padding is outside the proofs.
2. **Leftover `.stftp-*.tmp` after a kill.** **Fixed for crashes:** the upload holds a lock on its temporary
   file; a starting standalone server removes unlocked ones below each key's directory (`killtest.py`:
   after a kill of the whole process group; a second server leaves a running upload alone). If only the
   listener is killed, its worker removes the file itself after about 60-70 s. In inetd mode there is
   no start-up cleanup.
3. **The first request has no forward secrecy and can be replayed** (NNpsk0 design). Documented design limit;
   mitigated, not solved, by the limit of 4 half-open workers (service recovered about 2 s after a flood of
   3000 replays, `interop-tests.txt`). `flood.py` at maximum rate is not reproducible on a one-core VM
   (the unmodified code gave 54 ms and 3056 ms medians in two runs); rows at 1000 and 10000 requests/s are stable.
4. **Memory of the sealed-record cache** is bounded: windowsize <= 64 on both sides (the client used to accept any
   value a server granted), the first record fixes the slot size and a longer one is refused
   (`test-record.c`). Worst case `64 x (blksize + 20)`.
5. **Leaks (LeakSanitizer).** Earlier runs used `detect_leaks=0`, so they did not cover leaks. With detection on,
   one leak in the server (a path built and never used in the upload check) was found and fixed. Seven
   one-shot buffers remain in short-lived client and worker processes (159-516 bytes each, 2901 bytes in all
   18 end-to-end tests including a 40 MB transfer): they do not grow with the transfer and are not fixed.
6. Sizes (commit `4aedd4a` then now): `struct stftp_session` 720 -> 752 bytes; tftpd text 102709 -> 106185;
   tftp text 93973 -> 94693. The sending side keeps up to `windowsize x (blksize + 20)` bytes of sealed records.
   Cortex-M4 and speed were not measured; `m4/` now builds from the real `common/stftp.c` (`-DSTFTP_EMBEDDED`) but was
   only checked on the host: no ARM toolchain was available.
7. Not done: 24-hour fuzzing, independent review, real hardware, QEMU/Renode (plan phases 2-5).

## What must not be claimed in a paper

* "The protocol is formally verified": say what the models cover (design, symbolic, with the
  bounds above).
* "Fuzzed for N hours" for anything but the campaign you run yourself.
* "Encrypts each block once" as a proven property of the code: it is enforced by a guard and a
  record cache and tested; the Tamarin result is about the model.
