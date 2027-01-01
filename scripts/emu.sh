cd /tmp/claude-0/final; F=$PWD/def; D=$PWD/run/emu; rm -rf $D; mkdir -p $D/root; umask 077
gcc -O2 src/bench/delayproxy.c -o $D/dp || exit 1
head -c 1048576 /dev/urandom > $D/root/bench.bin; chmod 644 $D/root/bench.bin; chmod 755 run $D $D/root; cp $D/root/bench.bin $D/ref
K=$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n'); P=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')
echo "$K $P rw $D/root 100000000" > $D/s.keys; echo "$K $P" > $D/c.key
$F/tftpd/tftpd --foreground --user root --secure --create --permissive --address 127.0.0.1:26970 $D/root 2>$D/a.log & A=$!
$F/tftpd/tftpd --foreground --user root --secure --create --permissive --address 127.0.0.1:26969 --key-file $D/s.keys $D/root 2>$D/b.log & B=$!
$D/dp 26100 26970 7500 & P1=$!; $D/dp 26101 26969 7500 & P2=$!; sleep 1
N=10 PLAIN=26100 SEC=26101 bash src/bench/bench-matched.sh $F/tftp/tftp 127.0.0.1 $D/c.key $D/ref > res/emulated-delay.csv
kill $A $B $P1 $P2
