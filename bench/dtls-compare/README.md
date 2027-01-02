# NoiseTFTP and DTLS 1.3 in one harness

Added after release v1.0.0. `cmp.c` runs the same lock-step TFTP read over UDP, protected either by
the NoiseTFTP library of this repository or by DTLS 1.3 (wolfSSL 5.8.2-stable, external PSK with
X25519, TLS13-CHACHA20-POLY1305-SHA256, portable C), with and without the server cookie.

    sh bench/dtls-compare/run.sh . all          # from the repository root

Needs git, gcc, clang, ld.lld, python3, valgrind; the `constrained` step needs root and cgroup v1.
The script clones wolfSSL into `build/` and applies `wolfssl-noaes.patch` (5.8.2 does not compile
DTLS 1.3 with `NO_AES`). `wolfssl-early-data.patch` is used only by the `early` step, which lets the
client send without waiting for the server's ACK of its Finished. Results used in the paper: `results/`.

Limits: one x86-64 virtual machine; the "constrained" step limits the CPU share and memory of the
client and does not emulate a slow processor; Cortex-M4 figures are static (not executed); the harness
leaves out tftpd's admission rule, file access and process creation; the two sides use different
implementations of the primitives (Monocypher and wolfCrypt), so CPU differences are not due to the
protocols alone; the wolfSSL configuration was reduced by hand and may not be the smallest possible.
