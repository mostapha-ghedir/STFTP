# Changes in phases 0 and 1

## Code (`git log` from `4aedd4a`)

| commit | change |
|---|---|
| defer file errors | the server sends a file or permission error only after the client proved its keys (ACK 0 or DATA 1), as an encrypted ERROR |
| rollover | `rollover=1` is no longer acknowledged in secure mode (the records assume the wrap to 0) |
| sealed records | the sealed record of each block is kept and retransmitted unchanged; `stftp_seal()` refuses a nonce already used, even for identical bytes (`common/stftp.c`) |
| confinement | secure reads and uploads open files below the device directory with `openat2(RESOLVE_IN_ROOT)`, or component by component with `O_NOFOLLOW` when `openat2` is missing |
| protocol name | Noise prologue is `NoiseTFTP/1` (22 bytes). **Old and new builds do not interoperate.** The option name on the wire is still `stftp`; file and directory names still say S-TFTP |
| test hook | `-DSTFTP_TEST` adds a replaceable random source and a seal counter (not compiled otherwise) |
| bench | `flood.py` no longer crashes at 10000 requests/s |

Plan item 0.5 (negative `max_size`): the parser already rejected it; a test now proves it.

## Later in the same work (commit "fixed-length OACK ...")

* **Fixed-length OACK:** P2 is zero-padded to 128 bytes (`STFTP_P2_PAD`); every OACK is 244 bytes. Wire change: old and
  new builds do not interoperate (the prologue change already guaranteed that).
* **Stale upload files** are removed at start-up (standalone/systemd mode) using a lock held by the writer.
* **Client window cap:** `stftp_reserve()` refuses windowsize > 64.
* **m4:** `rec.c` removed; `m4/` uses `common/stftp.c` with `-DSTFTP_EMBEDDED` (no sockets, files or random source;
  `m4/stubs.c` provides a refusing `stftp_random`). `stftp_sealed_record()` is public for transports without sockets.
* **Server leak** in the upload path fixed.
* **`stftp_seal()` and ERROR:** one ERROR per session is now enforced by the interface, not only by `stftp_send()`.
* **Wrap tests:** 70 MB at blksize 512 (two wraps of the 16-bit block number), lock-step and windowsize 64, both directions.

## Tests, models, fuzzing

See `tests/stftp/README.md`, `tamarin/README.md`, `fuzz/README.md`, `docs/VERIFICATION.md`.

## Costs

| | before | after |
|---|---|---|
| `struct stftp_session` | 720 B | 752 B |
| tftpd text | 102709 B | 106185 B |
| tftp text | 93973 B | 94693 B |
| sender RAM | | `windowsize x (blksize + 20)` B of kept records (93 KB at 1428 x 64, 4 MB at 65464 x 64; no extra in lock-step) |

Speed was not measured. All size figures of the paper (including Cortex-M4) must be taken again.

## Not done

Plan items 0.6 beyond the prologue (file and option names), 5.x, phases 2-5, the padding of P2
(see `docs/VERIFICATION.md`), the 24-hour fuzzing campaign.
