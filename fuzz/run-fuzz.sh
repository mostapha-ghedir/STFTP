#!/usr/bin/env bash
# Long fuzzing campaign. usage: fuzz/run-fuzz.sh [SECONDS]   (default 3600; 7200 for two hours)
#   FUZZ_SECONDS=...  same thing as the argument
#   FUZZ_KEEP=1       keep the instrumented build between runs
# Needs: clang with libFuzzer and llvm-profdata/llvm-cov, autoconf, python3.
# Targets, with their share of the time:
#   handshake 30%  record 25%  b64 8%  keyfile 7%   (libFuzzer, ASan+UBSan)
#   network   30%  (netfuzz against an ASan/UBSan/coverage tftpd)
# Results go to fuzz/results/<date>/ ; corpora to fuzz/corpus/ (kept for the next run).
# A crash leaves its input in fuzz/results/<date>/artifacts/ and the script exits 1.
set -u
TOTAL=${1:-${FUZZ_SECONDS:-3600}}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(dirname "$HERE")
STAMP=$(date +%Y%m%d-%H%M%S); OUT=$HERE/results/$STAMP; BUILD=$HERE/build
CLANG=${CLANG:-clang}; PROF=${LLVM_PROFDATA:-llvm-profdata}; COV=${LLVM_COV:-llvm-cov}
mkdir -p "$OUT/artifacts" "$OUT/prof" "$HERE/corpus"/{handshake,record,b64,keyfile,net} "$BUILD"
LOG=$OUT/summary.txt; CRASH=0
say() { echo "$@" | tee -a "$LOG"; }
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:symbolize=1
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1

say "NoiseTFTP fuzzing campaign $STAMP, ${TOTAL}s total"
say "host: $(uname -srm), $($CLANG --version | head -1), nproc=$(nproc)"
say "source: $(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"

SRC="common/stftp.c common/stftp-noise.c common/crypto/monocypher.c common/crypto/blake2s-ref.c"
CF="-DSTFTP_TEST -I$ROOT/common -I$ROOT -I$ROOT/config -g -O1"
cd "$ROOT"
for t in handshake record b64 keyfile; do
    $CLANG $CF -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
        "$HERE/fuzz-$t.c" $SRC -o "$BUILD/fuzz-$t" || exit 2
    $CLANG $CF -fsanitize=fuzzer -fprofile-instr-generate -fcoverage-mapping \
        "$HERE/fuzz-$t.c" $SRC -o "$BUILD/cov-$t" || exit 2
done

# Instrumented server for the network phase (separate copy: the tree stays clean)
if [ ! -x "$BUILD/src/tftpd/tftpd" ] || [ -z "${FUZZ_KEEP:-}" ]; then
    rm -rf "$BUILD/src"; mkdir -p "$BUILD/src"
    (cd "$ROOT" && tar --exclude=./fuzz/build --exclude=./fuzz/results --exclude=./fuzz/corpus --exclude=./.git -cf - .) | tar -xf - -C "$BUILD/src"
    (cd "$BUILD/src" && sh autogen.sh && CC=$CLANG sh ./configure \
        CFLAGS="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -fprofile-instr-generate -fcoverage-mapping" \
        LDFLAGS="-fsanitize=address,undefined -fprofile-instr-generate" && make -j"$(nproc)") >"$OUT/build.log" 2>&1 \
        || { say "instrumented server build failed, see $OUT/build.log"; exit 2; }
fi
$CLANG -g -fsanitize=address,undefined -fprofile-instr-generate -I"$ROOT/common" -I"$BUILD/src" -I"$BUILD/src/config" "$HERE/netfuzz.c" "$BUILD/src/common/libcommon.a" -o "$BUILD/netfuzz" || exit 2

run_target() {      # name seconds maxlen
    local name=$1 secs=$2 maxlen=$3
    say ""; say "== libFuzzer: $name for ${secs}s"
    "$BUILD/fuzz-$name" -max_total_time="$secs" -max_len="$maxlen" -timeout=30 -rss_limit_mb=2048 \
        -artifact_prefix="$OUT/artifacts/$name-" -print_final_stats=1 "$HERE/corpus/$name" >"$OUT/$name.log" 2>&1
    local rc=$?
    grep -E "^(stat::number_of_executed_units|stat::average_exec_per_sec|stat::new_units_added)" "$OUT/$name.log" | tee -a "$LOG"
    tail -3 "$OUT/$name.log" | grep -E "cov:|DONE" | tee -a "$LOG"
    if [ $rc -ne 0 ]; then say "CRASH or failure in $name (exit $rc): see $OUT/$name.log"; CRASH=1; fi
}
share() { echo $(( TOTAL * $1 / 100 )); }
run_target handshake $(share 30) 700
run_target record    $(share 25) 1500
run_target b64       $(share 8)  1200
run_target keyfile   $(share 7)  2000

# ---- network phase
NET=$(share 30)
say ""; say "== network fuzzing for ${NET}s"
W=$(mktemp -d /tmp/stftp-netfuzz.XXXXXX); chmod 755 "$W"; mkdir "$W/root"
K=0a0b0c0d0e0f1011; P=$(head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')
(umask 077; echo "$K $P rw $W/root 100000000" >"$W/server.keys"; echo "$K $P" >"$W/a.key")
echo "file contents" >"$W/root/exists"; mkdir "$W/root/sub"; echo x >"$W/root/sub/f"
PORT=${FUZZ_PORT:-17190}
LLVM_PROFILE_FILE="$OUT/prof/tftpd-%p.profraw" ASAN_OPTIONS="$ASAN_OPTIONS:log_path=$OUT/artifacts/tftpd-asan" \
UBSAN_OPTIONS="$UBSAN_OPTIONS:log_path=$OUT/artifacts/tftpd-ubsan" \
    "$BUILD/src/tftpd/tftpd" --foreground --stderr --user "$(id -un)" --create --permissive \
    --address "127.0.0.1:$PORT" --key-file "$W/server.keys" "$W/root" 2>"$OUT/tftpd.log" & SRV=$!
sleep 1
END=$(( $(date +%s) + NET )); SEED=$RANDOM; ROUNDS=0
while [ "$(date +%s)" -lt "$END" ]; do
    SEED=$((SEED + 1)); ROUNDS=$((ROUNDS + 1))
    "$BUILD/netfuzz" "$PORT" "$W/a.key" "$SEED" 3000 | tee -a "$OUT/netfuzz.log" >/dev/null
    if ! kill -0 $SRV 2>/dev/null; then say "SERVER DIED in round $ROUNDS (seed $SEED): see $OUT/tftpd.log and artifacts/"; CRASH=1; break; fi
done
say "network rounds: $ROUNDS (3000 requests each); totals:"
awk '{for(i=1;i<=NF;i++){split($i,a,"=");t[a[1]]+=a[2]}} END{for(k in t) printf "  %s=%d\n",k,t[k]}' "$OUT/netfuzz.log" | sort | tee -a "$LOG"
if kill -0 $SRV 2>/dev/null; then
    # the server must still serve a real transfer
    (cd "$W" && timeout 60 "$BUILD/src/tftp/tftp" -m binary --key-file "$W/a.key" 127.0.0.1 "$PORT" -c get exists got >/dev/null 2>&1)
    if cmp -s "$W/got" "$W/root/exists"; then say "server still serves a transfer after the campaign: yes"; else say "server still serves a transfer after the campaign: NO"; CRASH=1; fi
    kill -TERM $SRV; wait $SRV 2>/dev/null
fi
ls "$OUT/artifacts" | grep -q asan && { say "ASan reports from the server:"; cat "$OUT"/artifacts/tftpd-asan* | head -40 | tee -a "$LOG"; CRASH=1; }
ls "$OUT/artifacts" | grep -q ubsan && { say "UBSan reports from the server:"; cat "$OUT"/artifacts/tftpd-ubsan* | head -40 | tee -a "$LOG"; CRASH=1; }
rm -rf "$W"

# ---- coverage of the corpora (library) and of the network phase (server)
say ""; say "== coverage"
for t in handshake record b64 keyfile; do
    LLVM_PROFILE_FILE="$OUT/prof/$t-%p.profraw" "$BUILD/cov-$t" -runs=0 "$HERE/corpus/$t" >/dev/null 2>&1
done
mapfile -t RAW < <(ls "$OUT"/prof/*.profraw 2>/dev/null)
if [ ${#RAW[@]} -gt 0 ]; then
    $PROF merge -sparse "${RAW[@]}" -o "$OUT/prof/all.profdata" 2>>"$OUT/build.log"
    OBJS=(-object "$BUILD/cov-record" -object "$BUILD/cov-b64" -object "$BUILD/cov-keyfile" -object "$BUILD/src/tftpd/tftpd")
    $COV report "$BUILD/cov-handshake" "${OBJS[@]}" -instr-profile="$OUT/prof/all.profdata" \
        "$ROOT/common/stftp.c" "$ROOT/common/stftp-noise.c" "$BUILD/src/tftpd/tftpd.c" 2>>"$OUT/build.log" | tee "$OUT/coverage.txt" | tee -a "$LOG"
    $COV show "$BUILD/cov-handshake" "${OBJS[@]}" -instr-profile="$OUT/prof/all.profdata" \
        "$ROOT/common/stftp.c" "$ROOT/common/stftp-noise.c" "$BUILD/src/tftpd/tftpd.c" -format=text >"$OUT/coverage-lines.txt" 2>>"$OUT/build.log"
fi
say ""
if [ $CRASH -eq 0 ]; then say "RESULT: no crash, no sanitizer report, no invariant violation"; else say "RESULT: FAILURES, see above"; fi
say "results in $OUT"
exit $CRASH
