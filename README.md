# Supplement to "NoiseTFTP: Authenticated Encryption for TFTP with a Pre-Shared-Key Noise Handshake"

Code: https://github.com/mostapha-ghedir/STFTP, commit ee448e2.

Machine: virtual machine, 2 vCPU Intel Xeon 2.10 GHz, Linux 6.18, GCC 13.3.

## Changed test scripts (`test-fixes/`)
The test results were obtained with these three files copied over ee448e2. They change tests only:
the slot check in `test-stftp.sh` now waits up to 2 s for finishing workers (it failed under
AddressSanitizer), and `test-security.sh` and `tests/stftp/Makefile` link the libraries that
`configure` selected (needed with `--with-openssl`).

## Scripts (`scripts/`)
The shell scripts are the drivers used for the runs and contain the paths of that machine; adapt
them before use. `build.sh` builds, `phaseA.sh` runs the tests, `phaseB.sh` and `emu.sh` the
measurements, `nf.sh` the network fuzzer. The Python programs take a build tree as argument
(`gcc -O2 imp.c -o imp` first; `extra.py` creates the keys and files used by `replay.py` and
`evict.py`). Loopback, amplification and legitimate-client scripts are in `experiments/` of the
repository; the emulated-delay programs are in `bench/`.

## Results (`results/`)
Runs on ee448e2. `earlier/` holds runs on a673e5d, cited in the paper for comparison.
`netfuzz.log`: sanitizer build, 6 rounds of 3,000. `evicted.log`: 16 clients, all succeeded.
`tamarin/`: window model, listener model and the broken listener variant. No log of the broken
window variant was kept; it reported `delivered_once` falsified (trace found, 3270 steps) with
`--prove=delivered_once --stop-on-trace=BFS`. Logs of the other five models are in the repository.

Two-machine and libFuzzer figures in the paper were reported by the author; their raw logs are
not included.

Check integrity with `sha256sum -c SHA256SUMS`.
