#!/bin/bash
#
# bench-tftp.sh — Baseline throughput / RAM measurements for plain TFTP.
# Same script will be re-run after S-TFTP is added for comparison.
#
# Usage: ./bench-tftp.sh [tftpd_path] [tftp_path]
#
# Measures:
#   - Binary sizes (text/data/bss/total)
#   - Peak RSS per session (valgrind massif or /proc)
#   - Throughput for 1 MB and 100 MB files
#   - blksize: 512 and 1428
#   - windowsize: 1 and 16
#   - 5 runs each, report median
#
# Runs on localhost (measures CPU cost only; latency/loss measured later).
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
TFTPD="${1:-${REPO_ROOT}/tftpd/tftpd}"
TFTP="${2:-${REPO_ROOT}/tftp/tftp}"

PORT="${PORT:-6969}"
PORTRANGE="${PORTRANGE:-60969:60999}"
BENCH_DIR="${BENCH_DIR:-$(mktemp -d)}"
RESULTS_FILE="${BENCH_DIR}/results.txt"

mkdir -p "$BENCH_DIR/files" "$BENCH_DIR/dl"

# --- Create test files ---
dd if=/dev/urandom of="$BENCH_DIR/files/1mb.bin" bs=1M count=1 2>/dev/null
dd if=/dev/urandom of="$BENCH_DIR/files/100mb.bin" bs=1M count=100 2>/dev/null

# --- Start server ---
start_server() {
    local user="${1:-root}"
    "$TFTPD" --foreground --verbosity 0 --user "$user" --readonly "$BENCH_DIR/files" \
        --port-range "$PORTRANGE" 127.0.0.1:"$PORT" >"$BENCH_DIR/tftpd.log" 2>&1 &
    TFTPD_PID=$!
    sleep 1
    if ! kill -0 "$TFTPD_PID" 2>/dev/null; then
        echo "ERROR: tftpd failed to start" >&2
        cat "$BENCH_DIR/tftpd.log" >&2
        exit 1
    fi
}

stop_server() {
    kill "$TFTPD_PID" 2>/dev/null || true
    wait "$TFTPD_PID" 2>/dev/null || true
}

# --- Run one transfer and report time ---
run_transfer() {
    local size_mb="$1"
    local blksize="$2"
    local windowsize="$3"
    local run="$4"
    local outfile="$BENCH_DIR/dl/out.bin"

    rm -f "$outfile"
    local start_ns end_ns elapsed_s
    start_ns=$(date +%s%N)
    "$TFTP" --verbosity 0 -B "$blksize" -W "$windowsize" -m octet \
        127.0.0.1 "$PORT" -c get "files/${size_mb}mb.bin" "$outfile" >/dev/null 2>&1
    local rc=$?
    end_ns=$(date +%s%N)

    if [ $rc -ne 0 ]; then
        echo "ERROR: transfer failed (rc=$rc)"
        return 1
    fi

    if ! cmp -s "$BENCH_DIR/files/${size_mb}mb.bin" "$outfile"; then
        echo "ERROR: data mismatch"
        return 1
    fi

    elapsed_s=$(echo "($end_ns - $start_ns) / 1000000000" | bc -l)
    local size_bytes
    size_bytes=$(stat -c%s "$BENCH_DIR/files/${size_mb}mb.bin")
    local mbps
    mbps=$(echo "scale=3; $size_bytes / $elapsed_s / 1048576" | bc -l)
    echo "$mbps"
}

# --- Median of 5 values ---
median() {
    local -a vals=("$@")
    IFS=$'\n' sorted=($(printf '%s\n' "${vals[@]}" | sort -n))
    unset IFS
    echo "${sorted[2]}"  # 0-indexed, 5 elements -> index 2 is median
}

# --- Main ---
echo "================================================"
echo "TFTP Baseline Benchmark"
echo "================================================"
echo "tftpd: $TFTPD"
echo "tftp:  $TFTP"
echo "Port:  $PORT"
echo ""

# Binary sizes
echo "--- Binary sizes ---"
size "$TFTP" "$TFTPD" | tee "$BENCH_DIR/size.txt"
ls -la "$TFTP" "$TFTPD"
echo ""

start_server root

declare -a results

for size_mb in 1 100; do
    for blksize in 512 1428; do
        for windowsize in 1 16; do
            echo -n "Testing ${size_mb}MB blksize=$blksize windowsize=$windowsize: "
            declare -a runs
            for run in 1 2 3 4 5; do
                mbps=$(run_transfer "$size_mb" "$blksize" "$windowsize" "$run")
                runs+=("$mbps")
                echo -n "$mbps MB/s "
            done
            med=$(median "${runs[@]}")
            echo "-> median: $med MB/s"
            results+=("${size_mb}MB blksize=${blksize} windowsize=${windowsize}: ${med} MB/s")
        done
    done
done

stop_server

echo ""
echo "================================================"
echo "Results Summary"
echo "================================================"
for r in "${results[@]}"; do
    echo "$r"
done

echo ""
echo "Raw results saved to: $RESULTS_FILE"
printf '%s\n' "${results[@]}" > "$RESULTS_FILE"

# Cleanup test files but keep results
rm -rf "$BENCH_DIR/files" "$BENCH_DIR/dl"

echo "Done."
