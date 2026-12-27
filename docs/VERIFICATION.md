# What has been verified, with what, and what has not

Status after phases 0 and 1 of the plan. Evidence is in `results/`, `tamarin/logs/`, `fuzz/`.

| claim | evidence | strength | limit |
|---|---|---|---|
| Mutual authentication, agreement on operation, keys, file name, options; server side injective | Tamarin, `noisetftp.spthy` | machine-checked, symbolic | ideal crypto; see `tamarin/README.md` |
| Keys of a session are fresh and secret unless the PSK leaked first, or later together with an ephemeral secret | Tamarin, 6 helper lemmas | machine-checked, symbolic | |
| First-block data forward secrecy with ephemeral compromise | Tamarin | machine-checked | first block only |
| The first request (file name) has **no** forward secrecy; a recorded request can be replayed | Tamarin, falsified lemmas | machine-checked counterexamples | documented limits, not defects |
| One AEAD invocation per (key, type, sequence) | Tamarin `noisetftp-records.spthy` (induction); C: `test-record.c`, fuzz-record | machine-checked + tests | modular with the key lemmas, composition argued by hand |
| A block is accepted at most once, in order | Tamarin records + bounded models | machine-checked | order and authenticity for <= 3 blocks |
| ERROR only after the client proved its keys; only authentic ERROR accepted | Tamarin (full, records, bounded); `test-security.sh` replays, forged requests | machine-checked + tests | the OACK length still depends on the requested file (below) |
| Sequence recovery and the sealed-sequence window are correct | `test-seq.c`, exhaustive | exhaustive for the tested blocks | arithmetic, not the whole protocol |
| The wire format equals the specification | `test-packets.c` against `stftp_core.py`; `interop.py` | two independent implementations agree byte for byte | both written by the same project |
| Symbolic links cannot leave the device directory | `test-security.sh` | tests | requires `openat2()` (Linux >= 5.6) or the component-by-component fallback; both tested |
| An interrupted upload never damages the old file | `killtest.py` | tests | temporary files stay behind |
| No memory error or undefined behaviour in the tested paths | ASan/UBSan on all suites; fuzzing | 140 s smoke run only | the 24 h campaign is not done |

## Open problems found

1. **OACK length leaks file existence.** A recorded RRQ that carries options, replayed without the
   keys, gets an OACK of 103 bytes if the file exists and 73 bytes if not (the options are only
   granted for an existing file). Fix: pad the encrypted P2 to a fixed length. This changes
   the specification and is not done.
2. **Leftover temporary files** after the server is killed in the middle of an upload.
3. **The first request has no forward secrecy** and can be replayed (by design of NNpsk0 with the
   request in the first message). The server's answer to a replay costs a key agreement; see
   `flood.py` and the half-open limit of 4 workers (service recovers about 2 s after
   a flood of 3000 replays in `interop-tests.txt`).
4. Sizes: the session structure is 752 bytes (was 720); the sending side keeps up to
   `windowsize x (blksize + 20)` bytes of sealed records. The code size grew by about 1.6 KB in
   the server. The Cortex-M4 figures in the paper must be measured again.
5. Not done in phases 0/1: 24-hour fuzzing, independent review, real hardware (plan phases 2-5).

## What must not be claimed in a paper

* "The protocol is formally verified": say what the models cover (design, symbolic, with the
  bounds above).
* "Fuzzed for N hours" for anything but the campaign you run yourself.
* "Encrypts each block once" as a proven property of the code: it is enforced by a guard and a
  record cache and tested; the Tamarin result is about the model.
