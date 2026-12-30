# Final results

| File / item | Commit | Notes |
|---|---|---|
| `emulated-results.csv` | a673e5d | loopback, 16 ms median RTT added by `bench/delayproxy.c`, N=10, 200/200 PASS |
| `tamarin/*.txt` | not recorded | summaries of the later run; the full model `noisetftp` has no completed proof in them. Its completed run is in `tamarin/logs/SUMMARY.txt` |
| Tailscale measurements (two machines) | 11c8acc | 1 MiB, block 512, 5 rounds: PUT median 1194 ms, GET median 1140 ms. Window size and RTT not recorded. **Raw report to be added.** |
| Fuzzing, libFuzzer (handshake, record, b64, keyfile) | library identical at 11c8acc and a673e5d | 541 / 451 / 145 / 127 s, no reported failure. **Raw logs to be added.** |
| Fuzzing, network | a673e5d | 16 rounds x 1000 iterations, seeds 6405-6420, 568 s, all exit 0. **Raw logs to be added.** |
