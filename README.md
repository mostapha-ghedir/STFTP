# STFTP / NoiseTFTP

An authenticated, encrypted mode for TFTP (Noise NNpsk0, ChaCha20-Poly1305),
implemented on tftp-hpa. Research code, not production.

Build (Linux): `sh autogen.sh && sh ./configure && make`

| Directory | Content |
|---|---|
| `common/`, `tftp/`, `tftpd/` | implementation |
| `tests/` | unit, end-to-end and security tests |
| `tamarin/` | formal models and proof logs |
| `fuzz/` | fuzz targets and campaign script (`fuzz/run-fuzz.sh`) |
| `bench/` | plain vs secure benchmark |
| `experiments/` | earlier attack and measurement scripts, not maintained |
| `results/final/` | results and the commit each one was taken on |

`README` and `README.security` are the original tftp-hpa files.
