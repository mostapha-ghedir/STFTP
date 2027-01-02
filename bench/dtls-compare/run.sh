#!/bin/sh
# NoiseTFTP vs DTLS 1.3 (wolfSSL 5.8.2), same harness. usage: sh run.sh /path/to/STFTP [build|measure|delay|early|constrained|m4|all]
# Needs: git, gcc, clang, ld.lld, python3, valgrind; "constrained" needs root and cgroup v1.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "${1:?path to the STFTP repository}" && pwd); WHAT=${2:-all}
B=$HERE/build; W=$B/wolfssl; OUT=$HERE/out; mkdir -p $B $OUT
FILES="src/internal src/tls src/tls13 src/dtls src/dtls13 src/keys src/ssl src/wolfio wolfcrypt/src/sha256 wolfcrypt/src/hmac wolfcrypt/src/hash wolfcrypt/src/kdf wolfcrypt/src/chacha wolfcrypt/src/poly1305 wolfcrypt/src/chacha20_poly1305 wolfcrypt/src/curve25519 wolfcrypt/src/fe_operations wolfcrypt/src/fe_low_mem wolfcrypt/src/random wolfcrypt/src/wc_port wolfcrypt/src/memory wolfcrypt/src/logging wolfcrypt/src/error wolfcrypt/src/coding wolfcrypt/src/wc_encrypt"
[ -d $W ] || { git clone -q --depth 1 --branch v5.8.2-stable https://github.com/wolfSSL/wolfssl.git $W && git -C $W apply $HERE/wolfssl-noaes.patch; } || exit 1

build() {
    rm -rf $B/obj; mkdir -p $B/obj
    for f in $FILES; do gcc -O2 -ffunction-sections -fdata-sections -DWOLFSSL_USER_SETTINGS -I$HERE -I$W -c $W/$f.c -o $B/obj/$(basename $f).o || exit 1; done
    rm -f $B/libw.a; ar rcs $B/libw.a $B/obj/*.o
    printf '#define HAVE_STFTP 1\n' > $B/config.h
    C=$REPO/common
    gcc -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections -DWOLFSSL_USER_SETTINGS -I$HERE -I$B -I$W -I$C -I$C/crypto \
        $HERE/cmp.c $C/stftp.c $C/stftp-noise.c $C/crypto/monocypher.c $C/crypto/blake2s-ref.c $B/libw.a -o $B/cmp || exit 1
}
cmp=$B/cmp
P=18000
one() { P=$((P+1)); timeout 300 ${SPRE:-} $cmp server $1 $P $2 $3 $4 >/dev/null 2>>$OUT/server.err & S=$!; sleep 1; timeout 300 ${CPRE:-} $cmp client $1 $P $2 $3 $4; wait $S; }
PROTOS="noise dtls-nocookie dtls"

measure() {
    echo "## wire and native time"
    for p in $PROTOS; do one $p 0 512 50; done
    for b in 512 1428; do for p in $PROTOS; do one $p 1048576 $b 20; done; done
    echo "## instructions: IR proto size blk sessions client server"
    for cfg in "0 512 1" "0 512 21" "1048576 512 1" "1048576 512 3" "1048576 1428 1" "1048576 1428 3"; do for p in $PROTOS; do set -- $cfg
        SPRE="valgrind --tool=callgrind --callgrind-out-file=$OUT/s.cg" CPRE="valgrind --tool=callgrind --callgrind-out-file=$OUT/c.cg" one $p $1 $2 $3 >/dev/null 2>&1
        echo "IR $p $1 $2 $3 $(awk '/^summary:|^totals:/{v=$2} END{print v}' $OUT/c.cg) $(awk '/^summary:|^totals:/{v=$2} END{print v}' $OUT/s.cg)"; done; done
    echo "## peak heap and stack, bytes (1 MiB, blk 512)"
    pk() { awk -F= '/^mem_heap_B/{h=$2}/^mem_heap_extra_B/{if(h+$2>mh)mh=h+$2}/^mem_stacks_B/{if($2>ms)ms=$2} END{print "heap_peak="mh+0" stack_peak="ms}' $1; }
    for p in $PROTOS; do
        SPRE="valgrind --tool=massif --stacks=yes --massif-out-file=$OUT/s.ms" CPRE="valgrind --tool=massif --stacks=yes --massif-out-file=$OUT/c.ms" one $p 1048576 512 1 >/dev/null 2>&1
        echo "MEM $p client $(pk $OUT/c.ms) | server $(pk $OUT/s.ms)"; done
}
delay() {
    echo "proto,rtt_ms,size,first_ms,total_ms"; Q=19000
    for d in ${DELAYS:-0 7500 25000 100000}; do for size in 4096 65536; do for p in $PROTOS; do Q=$((Q+2))
        $cmp server $p $Q $size 1428 5 2>>$OUT/server.err & S=$!; python3 $HERE/proxy.py $((Q+1)) $Q $d & D=$!; sleep 0.5
        r=$(timeout 100 $cmp client $p $((Q+1)) $size 1428 5); kill $D; wait $S $D 2>/dev/null
        echo "$p,$((d*2/1000)),$size,$(echo "$r" | sed -n 's/.*first_ms=\([0-9.]*\) total_ms=\([0-9.]*\).*/\1,\2/p')"
    done; done; done
}
early() {
    git -C $W apply $HERE/wolfssl-early-data.patch && build && CMP_EARLY=1 DELAYS=25000 delay; git -C $W checkout -q src/tls13.c; build
}
constrained() {
    C=/sys/fs/cgroup/cpu/cmpdev; M=/sys/fs/cgroup/memory/cmpdev; mkdir -p $C $M || exit 1; Q=22000
    echo 100000 > $C/cpu.cfs_period_us; echo 33554432 > $M/memory.limit_in_bytes
    echo "proto,cpu_percent,workload,sessions,wall_ms_per_session,completed"
    for rep in 1 2 3 4 5; do for q in 100000 10000 2000; do for w in "0 512 200 handshake" "1048576 512 5 file1MiB"; do for p in $PROTOS; do
        set -- $w; Q=$((Q+1)); echo $q > $C/cpu.cfs_quota_us
        $cmp server $p $Q $1 $2 $3 2>>$OUT/server.err & S=$!; sleep 0.2
        t0=$(date +%s%N); sh -c "echo \$\$ > $C/cgroup.procs; echo \$\$ > $M/cgroup.procs; exec timeout 300 $cmp client $p $Q $1 $2 $3" >/dev/null; rc=$?; t1=$(date +%s%N)
        wait $S
        echo "$p,$((q/1000)),$4,$3,$(awk "BEGIN{printf \"%.3f\", ($t1-$t0)/1e6/$3}"),$([ $rc = 0 ] && echo yes || echo no)"
    done; done; done; done
    rmdir $C $M
}
m4() {
    M=$B/m4; rm -rf $M; mkdir -p $M/o; cp -r $REPO/bench/cortex-m4/inc $M/inc; cp $REPO/bench/cortex-m4/rt.c $M/rt.c
    cat $HERE/m4/extra-string.h >> $M/inc/string.h; echo 'void *realloc(void *, size_t);' >> $M/inc/stdlib.h; cat $HERE/m4/extra-rt.c >> $M/rt.c
    sed '/cmp_seed\|CUSTOM_RAND/d' $HERE/user_settings.h > $M/user_settings.h; cat $HERE/m4/extra-settings.h >> $M/user_settings.h
    F="--target=thumbv7em-none-eabi -mcpu=cortex-m4 -mthumb -ffreestanding -ffunction-sections -fdata-sections -DWOLFSSL_USER_SETTINGS -I$M/inc -I$M -I$W"
    for O in -Os -Oz; do
        rm -f $M/o/*
        for f in $FILES; do clang $F $O -w -c $W/$f.c -o $M/o/$(basename $f).o || exit 1; done
        clang $F $O -w -c $HERE/m4/client.c -o $M/o/client.o && clang $F $O -w -c $M/rt.c -o $M/o/rt.o || exit 1
        (cd $M && ld.lld --gc-sections -e _start -Map=o/map o/*.o -o o/client.elf && echo "== DTLS 1.3 $O" && python3 $HERE/m4/size.py)
        mkdir -p $M/t/bench; rm -rf $M/t/bench/cortex-m4 $M/t/common; cp -r $REPO/bench/cortex-m4 $M/t/bench/; cp -r $REPO/common $M/t/
        echo "== NoiseTFTP $O"; sh $M/t/bench/cortex-m4/build.sh $O | grep LIBRARY
    done
}
case $WHAT in
build) build ;;
measure|delay|constrained) [ -x $cmp ] || build; $WHAT ;;
early) early ;;
m4) m4 ;;
all) build; measure | tee $OUT/measure.log; delay | tee $OUT/delay.csv; early | tee $OUT/delay-early.csv; constrained | tee $OUT/constrained.csv; m4 | tee $OUT/cortex-m4.log ;;
*) echo "unknown step $WHAT" >&2; exit 2 ;;
esac
