cd /tmp/claude-0/final; F=$PWD; S=$F/res; export USER=root
step() { echo "$1 rc=$2 $(date +%T)" >> run/B.log; }
clean() { pkill -x tftpd; pkill -x imp; sleep 1; }
bash run/emu.sh > run/emu.out 2>&1; step emulated $?
clean
for t in def ssl; do
  rm -rf /tmp/bn; mkdir -p run/loop-$t; (cd run/loop-$t && timeout 900 python3 -u $F/src/experiments/run_setc.py $F/$t > $S/loopback-$t.log 2>&1 && cp res.json $S/loopback-$t.json); step loop-$t $?; clean
  timeout 900 python3 -u src/experiments/run64.py $F/$t > $S/loopback64-$t.log 2>&1; step loop64-$t $?; cp /tmp/bn/res64.json $S/loopback64-$t.json; clean
done
rm -rf /tmp/pr; timeout 200 python3 src/experiments/probe.py $F/def/tftpd/tftpd > $S/amplification.log 2>&1; step probe $?; clean
R=$F/src
for p in mb seal; do gcc -O2 -I$R/common -I$R run/$p.c $R/common/stftp.c $R/common/stftp-noise.c $R/common/crypto/monocypher.c $R/common/crypto/blake2s-ref.c -o run/$p && ./run/$p > $S/$p.log; step $p $?; done
cd run; gcc -O2 imp.c -o imp
timeout 900 python3 -u extra.py $F/def > $S/concurrency-memory-wrap.log 2>&1; step extra $?; clean
timeout 300 python3 -u replay.py $F/def > $S/replay1.log 2>&1; step replay1 $?; clean
timeout 300 python3 -u replay.py $F/def 8 > $S/replay8.log 2>&1; step replay8 $?; clean
timeout 300 python3 -u flood.py $F/def > $S/flood.log 2>&1; step flood $?; clean
timeout 300 python3 -u evict.py $F/def > $S/evicted.log 2>&1; step evict $?; clean
timeout 900 python3 harness.py $F/def $S/impairment.csv > harness.log 2>&1; step impair $?; clean
cd ..
gcc -O2 -I$R/common -I$R $(ls $R/fuzz/netfuzz.c) $R/common/stftp.c $R/common/stftp-noise.c $R/common/crypto/monocypher.c $R/common/crypto/blake2s-ref.c -o nf/netfuzz; step buildfuzz $?
D=$F/nf; cd $D; umask 077; rm -rf w; mkdir -p w/root/sub
K=0a0b0c0d0e0f1011; P=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')
echo "$K $P rw $D/w/root 100000000" > w/server.keys; echo "$K $P" > w/a.key; echo "file contents" > w/root/exists; echo x > w/root/sub/f
export ASAN_OPTIONS=detect_leaks=0:log_path=$D/asan UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:log_path=$D/ubsan
$F/asan/tftpd/tftpd --foreground --stderr --user root --create --permissive --address 127.0.0.1:17555 --key-file w/server.keys $D/w/root 2>tftpd.log & SRV=$!
sleep 1; END=$(( $(date +%s) + 600 )); SEED=8400; N=0
echo "start $(date -Is) ee448e2" > $S/netfuzz.log
while [ $(date +%s) -lt $END ]; do SEED=$((SEED+1)); N=$((N+1)); echo "seed=$SEED $(./netfuzz 17555 w/a.key $SEED 3000)" >> $S/netfuzz.log; kill -0 $SRV || { echo "SERVER DIED $SEED" >> $S/netfuzz.log; break; }; done
timeout 60 $F/asan/tftp/tftp -m binary --key-file w/a.key 127.0.0.1 17555 -c get exists got >/dev/null 2>&1
cmp -s got w/root/exists && echo "final transfer OK" >> $S/netfuzz.log || echo "final transfer FAIL" >> $S/netfuzz.log
kill $SRV; echo "rounds=$N end $(date -Is) sanitizer_files=$(ls asan* ubsan* 2>/dev/null | wc -l)" >> $S/netfuzz.log; step netfuzz 0
echo DONE >> $F/run/B.log
