# Fuzzing

## Long campaign (run this yourself)

    fuzz/run-fuzz.sh 3600      # one hour
    fuzz/run-fuzz.sh 7200      # two hours

Needs `clang` (with libFuzzer), `llvm-profdata`, `llvm-cov`, `autoconf`, `python3`, a Linux host.
The first run builds an instrumented copy of the project in `fuzz/build/` (about a minute); set
`FUZZ_KEEP=1` to reuse it. Time split: handshake 30 %, record 25 %, base64 8 %, key file 7 %,
network 30 %.

Output goes to `fuzz/results/<date>/`: `summary.txt` (read this), per-target logs,
`coverage.txt` (llvm-cov table), `coverage-lines.txt` (per-line), `netfuzz.log`, and
`artifacts/` (a crashing input, or sanitizer reports from the server). The corpora in
`fuzz/corpus/` are kept and grow from one run to the next. Exit status 0 means no crash, no
sanitizer report, no invariant violation and a server that still serves a transfer afterwards.

To reproduce a crash: `fuzz/build/fuzz-<target> fuzz/results/<date>/artifacts/<file>`
(the harnesses use a deterministic random source seeded from the input).

## Targets

| target | what it checks |
|---|---|
| `fuzz-handshake` | raw text as request or OACK value never crashes; a valid request with fuzzed P1/P2 payloads round-trips exactly and the two sessions then exchange a record; a single changed character of a valid request or OACK is rejected |
| `fuzz-record` | program of seal/open operations on two sessions: what one side seals the other opens identically; the same nonce is never sealed twice, even for identical bytes; a damaged record never opens; garbage never crashes |
| `fuzz-b64` | the decoder never overflows, accepts only the canonical text, and round-trips |
| `fuzz-keyfile` | server key table and client key file: no crash, table sorted without duplicates, every key findable |
| `netfuzz` + `tftpd` | mutated and structured requests (file names, modes, option names and values, missing NULs, oversize datagrams, damaged datagrams) with a valid key, so the server's option parser is reached; after the handshake it sends damaged records and garbage. The server runs with ASan and UBSan |

## Sample result (smoke run, 140 s, not the long campaign)

`results/fuzz-smoke/summary.txt`: no crash or report, server still serving; coverage after that
short run: `stftp.c` 88 % of lines, `stftp-noise.c` 99 %, `tftpd.c` 56 %. The recorded source hash
is the commit before this work was committed; the code is the same. **A 24-hour campaign has not
been run.** Do not describe this as one.

## Limits

* libFuzzer harnesses exercise the library functions; the server's option parser and packet
  framing are reached only through `netfuzz`, which is a random generator, not coverage-guided.
* The handshake harness runs about 400 executions per second (X25519), so it explores slowly.
* `fuzz-legacy.c.old` is the earlier harness, kept for reference; it could not pass authentication
  (zero key) and is no longer built.
