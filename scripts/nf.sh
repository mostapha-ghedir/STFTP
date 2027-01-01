F=/tmp/claude-0/final; S=$F/res; D=$F/nf; cd $D; umask 077; rm -rf w asan* ubsan*; mkdir -p w/root/sub
K=0a0b0c0d0e0f1011; P=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')
echo "$K $P rw $D/w/root 100000000" > w/server.keys; echo "$K $P" > w/a.key; echo "file contents" > w/root/exists; echo x > w/root/sub/f
export ASAN_OPTIONS=detect_leaks=0:log_path=$D/asan UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:log_path=$D/ubsan
$F/asan/tftpd/tftpd --foreground --stderr --user root --create --permissive --address 127.0.0.1:17555 --key-file w/server.keys $D/w/root 2>tftpd.log & SRV=$!
sleep 1; T0=$(date +%s); END=$((T0 + 600)); SEED=8400; N=0
echo "start $(date -Is) ee448e2" > $S/netfuzz.log
while [ $(date +%s) -lt $END ]; do SEED=$((SEED+1)); N=$((N+1)); out=$(./netfuzz 17555 w/a.key $SEED 3000) || { echo "netfuzz failed rc=$? seed $SEED $out" >> $S/netfuzz.log; break; }; echo "seed=$SEED $out" >> $S/netfuzz.log; kill -0 $SRV || { echo "SERVER DIED $SEED" >> $S/netfuzz.log; break; }; done
timeout 60 $F/asan/tftp/tftp -m binary --key-file w/a.key 127.0.0.1 17555 -c get exists got >/dev/null 2>&1
cmp -s got w/root/exists && echo "final transfer OK" >> $S/netfuzz.log || echo "final transfer FAIL" >> $S/netfuzz.log
kill $SRV; echo "rounds=$N seconds=$(($(date +%s)-T0)) sanitizer_files=$(ls asan* ubsan* 2>/dev/null | wc -l)" >> $S/netfuzz.log
