# NoiseTFTP

An authenticated, encrypted mode for TFTP (Noise NNpsk0, ChaCha20-Poly1305), implemented on
tftp-hpa. Research code, not independently reviewed, not for production.

## Build (Linux)

    sh autogen.sh && sh ./configure && make      # or: ./configure --with-openssl

## Use

Key files must not be readable by group or others.

    server keys:  kid(16 hex) psk(64 hex) rights(r|w|rw) directory max_size
    client key:   kid(16 hex) psk(64 hex)
    tftpd --key-file server.keys /srv/tftp
    tftp  --key-file client.key SERVER -c get boot.img

## Layout

| Directory | Content |
|---|---|
| `common/`, `tftp/`, `tftpd/` | implementation |
| `docs/S-TFTP.md` | protocol notes |
| `tests/` | unit, end-to-end and security tests |
| `tamarin/` | formal models |
| `fuzz/` | fuzz targets and campaign script |
| `bench/` | delay relay, plain vs secure benchmark, Cortex-M4 footprint |
| `experiments/`, `scripts/` | measurement scripts; `scripts/` holds the drivers of the paper's runs (paths of that machine) |
| `results/` | raw results; `results/README.md` says which commit each belongs to |

`README` and `README.security` are the original tftp-hpa files.
