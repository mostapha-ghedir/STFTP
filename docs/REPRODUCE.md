# Reproducing everything from this tree

Tested on Ubuntu 24.04 (kernel 6.18), gcc 13, clang 18, Python 3.12, one core.

## Dependencies

    apt-get install build-essential autoconf automake procps clang llvm python3 python3-pip
    pip install cryptography                       # Python reference implementation and interop tests
    # Tamarin 1.12.0 and Maude 3.5.1: release binaries from github.com/tamarin-prover/tamarin-prover
    # and github.com/maude-lang/Maude (put both on PATH)

## Build

    sh autogen.sh && sh ./configure && make        # builds tftp and tftpd, 36 compiler warnings (37 before this work)

## Tests (in this order; outputs of the official run are in `results/phase0-1/`)

    cd tests/stftp && make test-vectors test-record test-packets test-seq
    ./test-vectors && ./test-record && ./test-packets vectors.txt && ./test-seq --quick
    # Use ./test-seq --exhaustive for the full 2.1e10-case arithmetic run.
    python3 gen-vectors.py | diff - vectors.txt                                     # must print nothing
    cd ../..
    bash tests/stftp/test-security.sh        # as a normal user, not root
    bash tests/test-stftp.sh                 # as a normal user, about 45 s

The two shell suites start their own server on localhost ports 17070-17111 and clean up after themselves.

Sanitizers (add `fast_unwind_on_malloc=0` for full leak stacks; leave `detect_leaks` at its default to check leaks): configure a second copy with
`CFLAGS="-g -O1 -fsanitize=address,undefined" LDFLAGS="-fsanitize=address,undefined"`, run the same two
shell suites with `ASAN_OPTIONS=detect_leaks=0 PROBE_CFLAGS="-g -fsanitize=address,undefined"`.

## Formal models

    tamarin/run-all.sh                       # about 8 minutes; then read tamarin/logs/SUMMARY.txt

## Fuzzing

    fuzz/run-fuzz.sh 7200                    # two hours; see fuzz/README.md

## Table of what was run and where the output is

| what | command | output |
|---|---|---|
| unit tests | see above | `results/phase0-1/unit-test-*.txt` |
| security, interop, kill tests | `tests/stftp/test-security.sh` | `security-tests.txt`, `interop-tests.txt` |
| same under ASan/UBSan | | `security-tests-asan.txt`, `end-to-end-tests-asan.txt` |
| original end-to-end | `tests/test-stftp.sh` | `end-to-end-tests.txt` |
| build | | `build.log`, `environment.txt` |
| formal models | `tamarin/run-all.sh` | `tamarin/logs/` |
| fuzzing smoke run (140 s) | `FUZZ_SECONDS=140 fuzz/run-fuzz.sh` | `results/fuzz-smoke/` |

Not yet reproducible from this tree: the measurements of the paper (hardware, comparison, statistics):
plan phases 2-4.
