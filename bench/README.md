# Benchmarks

`bench-matched.sh` compares plain TFTP and NoiseTFTP with the same client binary,
file, block size and window size, interleaved. Usage is in the script header.
Env: `N` (repetitions), `PLAIN` and `SEC` (ports).

`delayproxy.c` adds a constant one-way delay on loopback (no loss, no bandwidth
limit). Run after building, from the project root:

    gcc -O2 bench/delayproxy.c -o delayproxy
    # servers: 127.0.0.1:16970 without --key-file, 127.0.0.1:16969 with it, both
    # --foreground --secure --create --permissive, root containing bench.bin (1 MiB)
    ./delayproxy 26970 16970 7500 &  ./delayproxy 26969 16969 7500 &
    N=10 PLAIN=26970 SEC=26969 bash bench/bench-matched.sh ./tftp/tftp 127.0.0.1 client.key bench.bin > results.csv
