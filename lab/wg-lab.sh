#!/usr/bin/env bash
# The WireGuard lab: two network namespaces joined by a virtual cable, a WireGuard
# tunnel between them (user space, wireguard-go), a ping through the tunnel, a capture of
# the cable, and wgsniff opening the handshake. Needs root, Go, tcpdump and ping.
#
#   sudo lab/wg-lab.sh [out-dir]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-out/wg}
mkdir -p "$OUT"
BIN=$(mktemp -d)
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  ip netns del pz-wg-a 2>/dev/null || true
  ip netns del pz-wg-b 2>/dev/null || true
  rm -rf "$BIN"
}
trap cleanup EXIT

go build -o "$BIN/wgpeer" ./cmd/wgpeer
go build -o "$BIN/wgsniff" ./cmd/wgsniff

ip netns del pz-wg-a 2>/dev/null || true
ip netns del pz-wg-b 2>/dev/null || true
ip netns add pz-wg-a
ip netns add pz-wg-b
ip link add pzwg-a netns pz-wg-a type veth peer name pzwg-b netns pz-wg-b
ip -n pz-wg-a addr add 10.93.0.1/24 dev pzwg-a
ip -n pz-wg-b addr add 10.93.0.2/24 dev pzwg-b
for n in pz-wg-a pz-wg-b; do
  ip -n "$n" link set lo up
  ip -n "$n" link set "pzwg-${n: -1}" up
done

mapfile -t A < <("$BIN/wgpeer" genkey)
mapfile -t B < <("$BIN/wgpeer" genkey)
# Throwaway keys made for this run only; saved so the capture can be studied afterwards.
printf 'A private %s\nA public  %s\nB private %s\nB public  %s\n' "${A[0]}" "${A[1]}" "${B[0]}" "${B[1]}" > "$OUT/lab-keys.txt"
# A starts the handshake (it knows B's address); B waits to be contacted.
ip netns exec pz-wg-b "$BIN/wgpeer" up -name wg0 -private "${B[0]}" -listen 51820 -peer "${A[1]}" -allowed 10.200.0.1/32 > "$OUT/peer-b.log" 2>&1 &
PIDS+=($!)
ip netns exec pz-wg-a "$BIN/wgpeer" up -name wg0 -private "${A[0]}" -listen 51820 -peer "${B[1]}" -endpoint 10.93.0.2:51820 -allowed 10.200.0.2/32 > "$OUT/peer-a.log" 2>&1 &
PIDS+=($!)
for i in $(seq 50); do
  if ip -n pz-wg-a link show wg0 >/dev/null 2>&1 && ip -n pz-wg-b link show wg0 >/dev/null 2>&1; then break; fi
  sleep 0.1
done
ip -n pz-wg-a addr add 10.200.0.1/24 dev wg0
ip -n pz-wg-b addr add 10.200.0.2/24 dev wg0
ip -n pz-wg-a link set wg0 up
ip -n pz-wg-b link set wg0 up

# Capture the cable, not the tunnel: this is what anyone on the path would see.
ip netns exec pz-wg-a tcpdump -i pzwg-a -U -w "$OUT/underlay.pcap" udp port 51820 > /dev/null 2>&1 &
PIDS+=($!)
sleep 1

PATTERN=5061636b65745a6f6f    # "PacketZoo" in hex, repeated in every ping
echo "== ping through the tunnel (10.200.0.2) =="
ip netns exec pz-wg-a ping -c 20 -i 0.05 -p "$PATTERN" 10.200.0.2 | tee "$OUT/ping-tunnel.txt" | tail -2
echo "== ping on the cable (10.93.0.2) =="
ip netns exec pz-wg-a ping -c 20 -i 0.05 -p "$PATTERN" 10.93.0.2 | tee "$OUT/ping-cable.txt" | tail -2
sleep 1
kill "${PIDS[2]}" 2>/dev/null || true
sleep 0.5

echo "== what the cable carried =="
"$BIN/wgsniff" -pcap "$OUT/underlay.pcap" -responder-private "${B[0]}" -initiator-public "${A[1]}" \
  -look PacketZoo -json "$OUT/wgsniff.json" | tee "$OUT/wgsniff.txt" | grep -v "transport data" || exit 1
echo "wireguard lab passed"
