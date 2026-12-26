# S-TFTP unit checks

Run `make && ./test-vectors && ./test-record` after configuring the tree. Covers primitives,
the Noise handshake and the record layer.

`test-security.sh` checks error disclosure, rollover, retransmission and symbolic links against
a running server. `../test-stftp.sh` holds the end-to-end transfer tests.
