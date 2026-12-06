#!/usr/bin/env bash
# Privileged container / Linux host helper script using kernel tc-netem and tcpdump.
# Requires: --cap-add=NET_ADMIN --cap-add=NET_RAW (and sch_netem kernel module loaded).
set -euo pipefail

BUILD_DIR="${1:-build/asan-ubsan}"
PCAP_OUT="${BUILD_DIR}/tcpdump_netem.pcap"

if ! ip link show lo >/dev/null 2>&1; then
    echo "iproute2 not available" >&2
    exit 1
fi

cleanup() {
    tc qdisc del dev lo root 2>/dev/null || true
    if [[ -n "${TCPDUMP_PID:-}" ]]; then
        kill "${TCPDUMP_PID}" 2>/dev/null || true
        wait "${TCPDUMP_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo "[1/3] Applying kernel tc netem on loopback (delay 5ms +/- 2ms, loss 2%, reorder 5%)..."
tc qdisc replace dev lo root netem delay 5ms 2ms loss 2% reorder 5%

echo "[2/3] Starting tcpdump capture to ${PCAP_OUT}..."
tcpdump -i lo -U -w "${PCAP_OUT}" "tcp or udp" >/dev/null 2>&1 &
TCPDUMP_PID=$!
sleep 0.5

echo "[3/3] Running POSIX integration test under kernel netem conditions..."
"${BUILD_DIR}/test_posix_comm"

echo "Completed successfully. Captured PCAP at: ${PCAP_OUT}"
