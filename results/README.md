# Results

* `release/`: release 1.0.0 (wire option `noisetftp`, client port check). Virtual machine,
  2 vCPU Xeon 2.10 GHz, Linux 6.18, GCC 13.3. `netfuzz.log`: sanitizer build of the server.
  `client-tid.log`: `tests/stftp/test-client-tid.py`, 50 trials per case.
  Two comparison runs use the release with one change each:
  `client-tid-without-port-check.log` (the port comparison in `tftp/tftp.c` disabled) and
  `replay-evict-variant.log` (`STFTPD_SLOTS` 4 and every repeated request treated as new in
  `tftpd/stftpd.c`).
* `ee448e2/`: runs on that commit.
* `earlier/`: runs on `a673e5d`.
* `tamarin/`: window and listener models, run by the author.

Raw logs of the two-machine measurements (commit `11c8acc`) and of the libFuzzer campaigns are
not included.
