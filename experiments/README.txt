Reproduction files for the additional results (commit b01abab).
rec.c is the record layer copied from common/stftp.c.
  python3 run_setc.py /path/to/STFTP          (after make; run as root)
  cd m4 && ./build.sh /path/to/STFTP
  gcc -O2 -I$R/common -I$R mb.c $R/common/stftp.c $R/common/stftp-noise.c \
      $R/common/crypto/monocypher.c $R/common/crypto/blake2s-ref.c -o mb && ./mb
  tamarin-prover --prove stftp_wrq.spthy

Revision 3
  git apply defer-errors.patch                 (on commit b01abab)
  python3 probe.py  /path/to/STFTP/tftpd/tftpd  replay oracle and amplification
  python3 legit.py  /path/to/STFTP              honest client still gets errors
  python3 flood.py  /path/to/STFTP              forged-request flood
  clang -g -O1 -fsanitize=fuzzer,address,undefined -I$R/common -I$R fuzz.c $R/common/stftp.c \
    $R/common/stftp-noise.c $R/common/crypto/monocypher.c $R/common/crypto/blake2s-ref.c -o fuzz
