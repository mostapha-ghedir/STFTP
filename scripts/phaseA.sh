cd /tmp/claude-0/final; S=$PWD/res; export USER=root
step() { echo "$1 rc=$2 $(date +%T)" >> run/A.log; }
for t in def ssl; do
  (cd $t/tests/stftp; [ $t = ssl ] && sed -i 's/-DSTFTP_TEST$/-DSTFTP_TEST -DSTFTP_OPENSSL/; s/^LDFLAGS = -fsanitize=address,undefined$/LDFLAGS = -fsanitize=address,undefined -lcrypto/' Makefile
   for u in test-vectors test-record test-packets test-error test-seq; do timeout 900 make -s $u >/dev/null 2>&1; a=; [ $u = test-packets ] && a=vectors.txt; [ $u = test-seq ] && a=--quick; echo "== $u"; timeout 900 ./$u $a 2>&1 | tail -3; echo "rc=${PIPESTATUS[0]}"; done) > $S/unit-$t.log 2>&1; step unit-$t $?
done
for t in def ssl asan; do (cd $t && timeout 900 bash tests/test-stftp.sh > $S/test-stftp-$t.log 2>&1); step test-stftp-$t $?; done
for t in def ssl; do (cd $t && timeout 900 bash tests/stftp/test-security.sh > $S/security-$t.log 2>&1); step security-$t $?; done
(cd def && timeout 600 bash tests/stftp/test-server-perms.sh > $S/perms.log 2>&1); step perms $?
(cd def && timeout 600 bash tests/test-get-dest.sh > $S/getdest.log 2>&1); step getdest $?
sh src/bench/cortex-m4/build.sh > /dev/null 2>&1; (cd src && sh bench/cortex-m4/build.sh -Os > $S/cortex-m4.log 2>&1; sh bench/cortex-m4/build.sh -Oz > $S/cortex-m4-Oz.log 2>&1); step m4 $?
echo DONE >> run/A.log
