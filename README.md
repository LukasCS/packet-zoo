# Packet Zoo

Three network animals, each built from the packets up and each checked against the real tools:

1. **zoodns**, a DNS server written from scratch in Go: it reads and writes the DNS wire format itself, serves
   zone files as an authoritative server, and resolves any name as a recursive resolver that starts at the root
   servers and follows referrals down, with a cache. Tested with `dig`.
2. **hops**, a traceroute, and a **route map** page that puts every router on a world map and marks the places
   that the measured round trip rules out.
3. **A WireGuard write-up** ([docs/wireguard.md](docs/wireguard.md)) made from a tunnel captured in a lab, with
   its own code that opens the captured handshake and checks every field.

Only the Go standard library is used for DNS, the traceroute and the database reader. The WireGuard lab uses
`wireguard-go` to run the tunnel; the code that reads the capture is separate from it.

## 1. zoodns

```
$ zoodns resolve -trace lion.zoo.test
127.53.0.1:53     .              lion.zoo.test. A -> referral to test. (0.3 ms)
127.53.0.2:53     test.          lion.zoo.test. A -> referral to zoo.test. (0.4 ms)
127.53.0.3:53     zoo.test.      lion.zoo.test. A -> answer (1 records) (0.2 ms)
127.53.0.2:53     test.          parrot.aviary.test. A -> referral to aviary.test. (0.1 ms)
  127.53.0.3:53     zoo.test.      ns.zoo.test. A -> answer (1 records) (0.1 ms)
127.53.0.4:53     aviary.test.   parrot.aviary.test. A -> answer (1 records) (0.2 ms)
;; status: NOERROR
lion.zoo.test.	300	IN	CNAME	parrot.aviary.test.
parrot.aviary.test.	300	IN	A	192.0.2.66
;; 6 queries sent
```

The lab (`zoodns lab`) is a small copy of the internet's DNS on loopback addresses: a root server
(127.53.0.1), a server for the top level domain `test.` (127.53.0.2), two servers for `zoo.test.` and one of them
also for `aviary.test.`, and the recursive resolver on 127.53.0.10. The zone files are in `lab/zones/`. In the
trace above the resolver follows a CNAME out of `zoo.test.` into `aviary.test.`, whose name server
`ns.zoo.test.` has no glue in the parent zone, so the resolver first looks that server's address up itself
(the indented line). `test.` is then already in the cache, so the walk starts there.

What is in it:

- `dns/msg.go`: messages, all header flags, name compression when writing, compression pointers when reading
  (only backwards, so a pointer loop is impossible), A, AAAA, NS, CNAME, MX, TXT, SOA, and EDNS (OPT).
- `dns/zone.go`: zone files in the usual master format: `$ORIGIN`, `$TTL`, `@`, relative names, an empty owner
  for "same as before", parentheses over several lines, comments and quoted strings.
- `dns/auth.go`: authoritative answers as RFC 1034 describes them: referrals with glue below a zone cut, CNAME
  chains inside the zone, NXDOMAIN and NODATA with the SOA (its TTL capped by the SOA minimum, RFC 2308),
  empty non-terminals, and a SERVFAIL for a CNAME loop.
- `dns/server.go`: UDP and TCP. An answer that does not fit into 512 bytes (or the size the client announced
  with EDNS, at most 1232) goes out with the TC flag, and the client asks again over TCP.
- `dns/resolver.go`: iterative resolution with a cache that counts TTLs down, negative caching, glueless
  delegations, CNAMEs across zones, and a limit on the number of queries per question. It keeps only records
  inside the zone of the server that sent them (the "bailiwick" rule), sends every query from a new random port
  with a random ID, and ignores answers whose ID or question does not match.

## 2. hops and the route map

```
$ sudo ip netns exec pz-client hops -n 10.92.4.2
route to 10.92.4.2 (10.92.4.2), UDP probes, ICMP answers read with IP_RECVERR (Linux)
  1  10.92.1.1                                0.036 ms  0.022 ms  0.066 ms
  2  10.92.2.2                                0.004 ms  0.003 ms  0.020 ms
  3  10.92.3.2                                0.004 ms  0.004 ms  0.015 ms
  4  10.92.4.2                                0.005 ms  0.004 ms  0.012 ms
```

- On Linux, `hops` sends UDP packets with TTL 1, 2, 3 ... and reads the routers' ICMP answers from the socket's
  error queue (`IP_RECVERR`). This needs no root rights and no raw socket.
- On Windows it uses `IcmpSendEcho` from `iphlpapi.dll`, the call `tracert` uses, which also needs no
  administrator rights. Run on a Windows 11 laptop to 1.1.1.1: 9 hops, the target reached, as many hops as
  `tracert -d`, 8 of the 9 routers the same address (see "Measured on a laptop").
- `hops -geo dbip-city-ipv4.mmdb -json route.json HOST` places every router with the free DB-IP "IP to City
  Lite" database (CC BY 4.0). `geo/mmdb.go` reads the MaxMind DB format itself.
- `map/index.html` draws a route file on a world map (Natural Earth outlines, no map service). It also tests
  every place against physics: light in fibre covers about 100 km per millisecond of round trip, so a router
  that answers in 4 ms cannot stand 10,000 km away. Such hops are drawn red. Location databases often give the
  address of the company that owns a router instead of where it stands, and this shows it.

The route lab (`lab/route-lab.sh`) builds a client, three routers and a target as Linux network namespaces.

## 3. WireGuard

[docs/wireguard.md](docs/wireguard.md) goes through one captured tunnel: the 148-byte initiation, the 92-byte
response and the 128-byte data packets, field by field. `wgproto/` repeats the responder's side of the Noise
handshake from the protocol description (X25519, BLAKE2s, HKDF, ChaCha20-Poly1305) and, with the responder's
key, recovers the initiator's public key and the timestamp from the captured bytes.

## Measured

All on one 4-core cloud machine (Intel Xeon, 2.1 GHz), Linux, on 2026-12-10.

| What | Result |
|---|---|
| Go unit tests (`dns`, `geo`, `wgproto`) | 22 passed |
| Fuzzing the DNS message reader for 60 seconds | about 3.97 million inputs, no crash, everything it accepted could be written again |
| Checks with `dig` 9.18 against the lab (`tools/check.sh`) | 16 of 16 |
| Authoritative server, 50,000 queries, 32 at a time, client on the same machine, 6 runs | 24,800 to 29,700 answers per second (median of the 6 runs 26,700), median answer time 0.49 to 0.63 ms, 99th percentile 5.2 to 6.3 ms |
| Recursive resolver answering from its cache, same load, 6 runs | 22,700 to 28,600 answers per second (median of the 6 runs 25,300), median answer time 0.50 to 0.69 ms, 99th percentile 5.5 to 6.8 ms |
| `hops` against the system `traceroute` on the 4-router lab | the same 4 addresses in the same order |
| `hops` with one router made silent (its ICMP dropped) | `*` at that TTL, the trace goes on to the target |
| Own `.mmdb` reader against the `maxminddb` Python package, 20,000 random IPv4 addresses | 20,000 of 20,000 answers the same (17,318 had a record) |
| The same with the IPv6 database file, 20,000 addresses | 20,000 of 20,000 the same |
| WireGuard lab: packets on the cable that contain the ping text | 0 of 42 |
| Ping round trip on the cable / through user-space WireGuard (20 pings each) | 0.042 ms / 0.757 ms on average |

The benchmark client opens a new UDP socket for every query, so the answer rates above include that cost on
the same 4 cores; they are not the limit of the server alone. The rates differed by up to
about 25% from run to run on this shared machine, so the table gives the range.

The build machine had no route to the real internet for DNS or traceroute packets, and no browser. Those parts
were run later on a laptop, below.

## Measured on a laptop

Windows 11 laptop (Intel Core Ultra 9 275HX), on 2026-12-11. The Linux parts ran in Docker Desktop (Linux 6.18
in WSL 2) in the image `tools/Dockerfile.check`, the container limited to 4 CPUs. `python tools/see_it_run.py`
runs all of it: 12 of 12.

| What | Result |
|---|---|
| `tools/check.sh` with the DB-IP city database | 29 of 29 checks |
| Authoritative server, 50,000 queries, 32 at a time, 3 runs | 62,800 to 64,500 answers per second, median answer time 0.18 to 0.19 ms, 99th percentile 2.2 ms |
| Recursive resolver answering from its cache, same load, 3 runs | 62,200 to 63,800 answers per second, median 0.18 to 0.19 ms, 99th percentile 2.3 ms |
| Recursive resolver on the **real internet**, starting at the real root servers, 6 names, compared with the answers of 1.1.1.1 | 6 of 6 the same status and records: A, AAAA, MX, a CNAME chain (www.wikipedia.org, 6 queries), a delegation without glue (ns1.google.com, 8 queries), NXDOMAIN |
| `hops` on Windows to 1.1.1.1 against `tracert -d` | 9 hops each, target reached; 8 of 9 the same router. At hop 7 the two tools saw different routers, and over 3 more runs each tool saw 2 different routers there: a load-balanced hop |
| The map page in Chrome | land drawn, the lab route as 4 rows without dots, a placed route as one dot per placed hop and lines between them, red dots matching the summary, no script errors |

The real route from the laptop is on the map page (pick "Real internet" in the list;
`map/routes/laptop-to-1.1.1.1.json`), traced with `hops -geo` on 2026-12-11. 9 hops, 5 of them placed by
DB-IP. The physics test marks 3 places as impossible, which is the point of the page:

- hops 5 and 6 are placed in Madrid, but they answer in 27 to 29 ms, so they stand at most about 2,900 km
  away, and Madrid is about 10,000 km away. The addresses belong to a Spanish
  carrier's network, so the database gives the owner's home, not the router's place.
- hop 9, 1.1.1.1 itself, is placed in Sydney. 1.1.1.1 is anycast: the same address is announced from many
  cities, and the answer in 28 ms came from a nearby one. The hop before it (162.158.225.25, Cloudflare)
  is placed in Santiago, which fits its round trip.

Two faults showed up only here and are fixed:

- The world map drew a band across Asia in Chrome. `tools/make_world.mjs` split shapes that cross the 180th
  meridian into open pieces, and SVG fills every piece as if a straight line closed it. The outlines are now
  drawn with `d3-geo`, which cuts such shapes and closes them along the edge of the map. jsdom draws no pixels,
  so the earlier check could not see it.
- The check "a router without a route ends the trace with 'unreachable'" failed in some runs. Linux
  sends "no route" at most about once a second per host, and the trace before it had just used that allowance.
  `tools/check.sh` now waits 1.5 s before that trace: 8 of 8 runs passed, against 4 to 6 of 8 without the wait.

## Run it

Needs Go 1.26 or newer. The labs need Linux and root (network namespaces and port 53).

```sh
go build -o bin/ ./cmd/...

# DNS
sudo bin/zoodns lab                                  # the lab on 127.53.0.x, port 53
dig @127.53.0.10 lion.zoo.test                       # ask the resolver
bin/zoodns lab -port 5353                            # without root: every lab server on port 5353
dig @127.53.0.10 -p 5353 lion.zoo.test
bin/zoodns resolve -roots 127.53.0.1:5353 -port 5353 -trace owl.aviary.test
bin/zoodns serve -listen 127.0.0.1:5300 -zone lab/zones/zoo.zone   # serve your own zone file

# traceroute and map
bin/hops example.com                                 # Linux or Windows
npm pack @ip-location-db/dbip-city-mmdb              # the free DB-IP city database, then unpack it
bin/hops -geo dbip-city-ipv4.mmdb -json map/routes/mine.json example.com
# add {"file": "mine.json", "title": "..."} to map/routes/index.json, then serve the folder:
python3 -m http.server -d map 8092                   # http://127.0.0.1:8092

# everything at once (Linux, root)
npm ci --prefix tools
sudo tools/check.sh [path/to/dbip-city-ipv4.mmdb]
```

`tools/check.sh` runs the Go and Node tests, the dig checks, the route lab against `traceroute`, the map page
in jsdom, and the WireGuard lab, and stops at the first failure. `python tools/see_it_run.py` (Docker,
Playwright, Chrome) runs that script in Docker, the real-internet resolver comparison, `hops` on Windows
against `tracert`, and the map page in Chrome. GitHub Actions runs `tools/check.sh` and the map page in Chrome
on every push (`.github/workflows/check.yml`).

## Data

- Land outlines: Natural Earth 1:110m (public domain), through the `world-atlas` package; `map/world.js` is
  made by `tools/make_world.mjs` with `d3-geo`.
- IP locations: [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0. The database is not part of this
  repository.
- All addresses in the lab zones are from the ranges reserved for documentation (192.0.2.0/24, 2001:db8::/32)
  and the `test.` top level domain reserved for testing.

## License

MIT. See `LICENSE`.

## Screenshots

![The map of the recorded network traffic](docs/map.png)
