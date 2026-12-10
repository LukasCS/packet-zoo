#!/usr/bin/env bash
# A small routed network made of Linux network namespaces, for testing hops on one machine.
#
#   client 10.92.1.2 -- r1 -- r2 -- r3 -- target 10.92.4.2
#
#   sudo lab/route-lab.sh up      build it
#   sudo lab/route-lab.sh down    remove it
# Run a command inside the client with: sudo ip netns exec pz-client COMMAND
set -euo pipefail

NS=(pz-client pz-r1 pz-r2 pz-r3 pz-target)

down() {
  for n in "${NS[@]}"; do ip netns del "$n" 2>/dev/null || true; done
}

up() {
  down
  for n in "${NS[@]}"; do
    ip netns add "$n"
    ip -n "$n" link set lo up
  done
  for i in 1 2 3 4; do
    left=${NS[$((i-1))]}
    right=${NS[$i]}
    ip link add "pz$i-l" netns "$left" type veth peer name "pz$i-r" netns "$right"
    ip -n "$left" link set "pz$i-l" up
    ip -n "$right" link set "pz$i-r" up
  done
  # addresses: on link i the side nearer the client is .2 for the client and .1 for routers
  ip -n pz-client addr add 10.92.1.2/24 dev pz1-l
  ip -n pz-r1 addr add 10.92.1.1/24 dev pz1-r
  ip -n pz-r1 addr add 10.92.2.1/24 dev pz2-l
  ip -n pz-r2 addr add 10.92.2.2/24 dev pz2-r
  ip -n pz-r2 addr add 10.92.3.1/24 dev pz3-l
  ip -n pz-r3 addr add 10.92.3.2/24 dev pz3-r
  ip -n pz-r3 addr add 10.92.4.1/24 dev pz4-l
  ip -n pz-target addr add 10.92.4.2/24 dev pz4-r
  # routes
  ip -n pz-client route add default via 10.92.1.1
  ip -n pz-r1 route add default via 10.92.2.2
  ip -n pz-r2 route add 10.92.1.0/24 via 10.92.2.1
  ip -n pz-r2 route add 10.92.4.0/24 via 10.92.3.2
  ip -n pz-r3 route add default via 10.92.3.1
  ip -n pz-target route add default via 10.92.4.1
  for r in pz-r1 pz-r2 pz-r3; do
    ip netns exec "$r" sysctl -qw net.ipv4.ip_forward=1
    # routers answer "time exceeded" at full speed (the default limit is 1 per second per host)
    ip netns exec "$r" sysctl -qw net.ipv4.icmp_ratelimit=0
  done
  ip netns exec pz-target sysctl -qw net.ipv4.icmp_ratelimit=0
  echo "route lab up: client 10.92.1.2 -> r1 10.92.1.1 -> r2 10.92.2.2 -> r3 10.92.3.2 -> target 10.92.4.2"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
