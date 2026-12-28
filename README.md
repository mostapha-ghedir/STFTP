# STFTP / NoiseTFTP

TFTP with an authenticated, encrypted secure mode (Noise NNpsk0, ChaCha20-Poly1305), built on tftp-hpa
style sources. Research code, not production.

* `docs/S-TFTP.md` protocol, `docs/VERIFICATION.md` what is proven and what is not,
  `docs/REPRODUCE.md` how to build and run everything, `docs/PHASE0-1_ar.md` Arabic summary.
* Needs Linux (fork, openat2, flock, bash). Build: `sh autogen.sh && sh ./configure && make`.
* Tests: `tests/stftp/README.md`. Formal models: `tamarin/README.md`. Fuzzing: `fuzz/README.md`.
