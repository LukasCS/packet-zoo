#!/usr/bin/env bash
# Runs every check of Packet Zoo on one Linux machine and stops at the first failure.
# Needs root (network namespaces, port 53), Go, Node 22+, dig, traceroute, tcpdump, ping.
#
#   sudo tools/check.sh                 everything
#   sudo tools/check.sh path/to.mmdb    also the location checks with a DB-IP city database
set -euo pipefail
cd "$(dirname "$0")/.."
GEO=${1:-}
OUT=out/check
rm -rf "$OUT"
mkdir -p "$OUT"
BIN=$(mktemp -d)
LAB_PID=""
cleanup() {
  [ -n "$LAB_PID" ] && kill "$LAB_PID" 2>/dev/null && wait "$LAB_PID" 2>/dev/null || true
  lab/route-lab.sh down 2>/dev/null || true
  rm -rf "$BIN"
}
trap cleanup EXIT

pass=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
fail() { echo "FAIL $*"; exit 1; }
expect() { # expect "description" "wanted" "got"
  if [ "$2" == "$3" ]; then ok "$1"; else fail "$1: wanted [$2], got [$3]"; fi
}

echo "== Go and Node tests"
go vet ./...
go test -count=1 ./... > "$OUT/go-test.txt" || { cat "$OUT/go-test.txt"; fail "go test"; }
ok "go test ./... ($(grep -c '^ok' "$OUT/go-test.txt") packages)"
GOOS=windows go build -o /dev/null ./cmd/hops && ok "hops builds for Windows"
node --test "map/test/*.test.cjs" > "$OUT/node-test.txt" || { cat "$OUT/node-test.txt"; fail "node tests"; }
ok "map tests ($(grep '^# pass' "$OUT/node-test.txt"))"

go build -o "$BIN/zoodns" ./cmd/zoodns
go build -o "$BIN/hops" ./cmd/hops

echo "== DNS lab, asked with dig"
"$BIN/zoodns" lab -dir lab/zones > "$OUT/dns-lab.txt" 2>&1 &
LAB_PID=$!
for i in $(seq 50); do grep -q "lab ready" "$OUT/dns-lab.txt" && break; sleep 0.1; done
grep -q "lab ready" "$OUT/dns-lab.txt" || fail "the DNS lab did not start: $(cat "$OUT/dns-lab.txt")"
R=127.53.0.10
d() { dig @"$R" +time=3 +tries=1 "$@"; }
expect "resolver: www.zoo.test A" "192.0.2.80" "$(d www.zoo.test A +short)"
expect "resolver: www.zoo.test AAAA" "2001:db8::80" "$(d www.zoo.test AAAA +short)"
expect "resolver: CNAME inside the zone" "www.zoo.test. 192.0.2.80" "$(d penguins.zoo.test A +short | tr '\n' ' ' | sed 's/ $//')"
expect "resolver: CNAME into a zone with a glueless delegation" "parrot.aviary.test. 192.0.2.66" "$(d lion.zoo.test A +short | tr '\n' ' ' | sed 's/ $//')"
expect "resolver: MX" "10 mail.zoo.test." "$(d zoo.test MX +short)"
expect "resolver: NXDOMAIN" "NXDOMAIN" "$(d nothing.zoo.test A | sed -n 's/.*status: \([A-Z]*\).*/\1/p')"
expect "resolver: NODATA has no answer and NOERROR" "NOERROR 0" "$(d www.zoo.test MX | sed -n 's/.*status: \([A-Z]*\).*/\1/p') $(d www.zoo.test MX +short | wc -l)"
expect "resolver: a CNAME loop gives SERVFAIL" "SERVFAIL" "$(d loop1.zoo.test A | sed -n 's/.*status: \([A-Z]*\).*/\1/p')"
expect "resolver sets RA" "1" "$(d www.zoo.test A | grep -c 'flags: qr rd ra')"
expect "root server gives a referral, not an answer" "test. ns1.nic.test." "$(dig @127.53.0.1 +norec www.zoo.test A +noall +authority | awk '{print $1, $5}')"
expect "root server sends glue" "127.53.0.2" "$(dig @127.53.0.1 +norec www.zoo.test A +noall +additional | awk '$4=="A"{print $5}')"
expect "zoo server answers with the aa flag" "1" "$(dig @127.53.0.3 +norec www.zoo.test A | grep -c 'flags: qr aa;')"
expect "zoo server refuses names it does not serve" "REFUSED" "$(dig @127.53.0.3 +norec example.com A | sed -n 's/.*status: \([A-Z]*\).*/\1/p')"
expect "a large answer is truncated on plain UDP and dig retries over TCP" "1 6" \
  "$(dig @127.53.0.3 +norec +noedns big.zoo.test TXT | grep -c 'Truncated, retrying in TCP mode') $(dig @127.53.0.3 +norec +noedns big.zoo.test TXT +short | wc -l)"
expect "TCP directly" "192.0.2.80" "$(dig @127.53.0.3 +tcp +norec www.zoo.test A +short)"
"$BIN/zoodns" resolve -trace owl.aviary.test > "$OUT/trace-owl.txt"
expect "the walk for owl.aviary.test asks root, TLD, then finds ns.zoo.test itself" "5" "$(grep -c ' -> ' "$OUT/trace-owl.txt")"
"$BIN/zoodns" bench -server 127.53.0.3:53 -n 50000 -c 32 | tee "$OUT/bench-auth.txt" | sed 's/^/     /'
ok "authoritative bench, no failed queries"
"$BIN/zoodns" bench -server 127.53.0.10:53 -rd -name penguins.zoo.test. -n 50000 -c 32 | tee "$OUT/bench-resolver.txt" | sed 's/^/     /'
ok "resolver bench from the cache, no failed queries"
kill "$LAB_PID"; wait "$LAB_PID" 2>/dev/null || true; LAB_PID=""

echo "== Route lab: hops against the system traceroute"
lab/route-lab.sh up > /dev/null
ip netns exec pz-client "$BIN/hops" -n -json "$OUT/route.json" 10.92.4.2 > "$OUT/hops.txt"
ip netns exec pz-client traceroute -n -q 1 10.92.4.2 > "$OUT/traceroute.txt"
mine=$(awk 'NR>1{print $2}' "$OUT/hops.txt" | tr '\n' ' ')
theirs=$(awk 'NR>1{print $2}' "$OUT/traceroute.txt" | tr '\n' ' ')
expect "hops finds the same 4 routers as traceroute" "$theirs" "$mine"
expect "the last hop is marked as the target" "true" "$(python3 -c 'import json,sys;print(str(json.load(open(sys.argv[1]))["hops"][-1].get("reached",False)).lower())' "$OUT/route.json")"
ip netns exec pz-r2 iptables -A OUTPUT -p icmp --icmp-type time-exceeded -j DROP
ip netns exec pz-client "$BIN/hops" -n -w 300ms 10.92.4.2 > "$OUT/hops-silent.txt"
expect "a router that stays silent is shown as * and the trace goes on" "10.92.1.1 * 10.92.3.2 10.92.4.2" "$(awk 'NR>1{print $2}' "$OUT/hops-silent.txt" | tr '\n' ' ' | sed 's/ $//')"
# Linux sends "no route" (ICMP net unreachable) at most once a second per host (ip_error, burst 5), and that limit
# shares its tokens with the ICMP limiter the probes above just used, so without a pause the answer is sometimes
# not sent at all (measured 2026-12-11 on Linux 6.18: 4 to 6 of 8 runs without the pause, 8 of 8 with it). The limit
# (net.ipv4.route.error_cost) cannot be changed inside a network namespace.
sleep 1.5
ip netns exec pz-client "$BIN/hops" -n -max 5 -w 300ms 10.92.9.9 > "$OUT/hops-unreach.txt"
expect "a router without a route ends the trace with 'unreachable'" "1" "$(grep -c 'destination unreachable' "$OUT/hops-unreach.txt")"
lab/route-lab.sh down

echo "== Map page in jsdom"
node tools/see_it_run.mjs | sed 's/^/     /'
ok "page checks with the saved routes"
if [ -n "$GEO" ]; then
  "$BIN/hops" place -geo "$GEO" map/test/geo-fixture.json "$OUT/geo-placed.json"
  node tools/see_it_run.mjs "$OUT/geo-placed.json" | sed 's/^/     /'
  ok "page checks with placed hops"
  python3 tools/crosscheck_geo.py "$GEO" 20000 | sed 's/^/     /'
  ok "Go mmdb reader agrees with the maxminddb package"
fi

echo "== WireGuard lab"
lab/wg-lab.sh "$OUT/wg" > "$OUT/wg-lab.txt" 2>&1 || { cat "$OUT/wg-lab.txt"; fail "WireGuard lab"; }
ok "WireGuard handshake opened, plain text never on the cable ($(grep -o '[0-9]* UDP packets' "$OUT/wg-lab.txt"))"

echo
echo "all $pass checks passed"
