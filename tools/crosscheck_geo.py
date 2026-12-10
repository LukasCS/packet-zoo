"""Compares the Go .mmdb reader (hops locate) with the maxminddb Python package.

    pip install maxminddb
    python tools/crosscheck_geo.py path/to/dbip-city-ipv4.mmdb [count]

Random addresses (fixed seed) are looked up by both readers; every field must match.
Floats are compared as 32-bit floats, the precision the database stores them in.
"""
import ipaddress
import json
import random
import struct
import subprocess
import sys

import maxminddb


def f32(x):
    return struct.unpack("f", struct.pack("f", x))[0]


def same(a, b):
    if a is None or b is None:
        return a is None and b is None
    if a.keys() != b.keys():
        return False
    for k in a:
        x, y = a[k], b[k]
        if isinstance(x, float) or isinstance(y, float):
            if f32(float(x)) != f32(float(y)):
                return False
        elif x != y:
            return False
    return True


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    db_path = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 20000
    rng = random.Random(92)
    reader = maxminddb.open_database(db_path)
    v6 = reader.metadata().ip_version == 6
    ips = []
    for i in range(count):
        if v6 and i % 2:
            ips.append(str(ipaddress.IPv6Address(rng.getrandbits(128) & ~(0xFFFF << 112) | (0x2000 << 112))))
        else:
            ips.append(str(ipaddress.IPv4Address(rng.getrandbits(32))))
    out = subprocess.run(["go", "run", "./cmd/hops", "locate", "-geo", db_path],
                         input="\n".join(ips), capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()
    assert len(lines) == len(ips), (len(lines), len(ips))
    found = mismatch = 0
    for ip, line in zip(ips, lines):
        got = json.loads(line)
        assert got["ip"] == ip
        want = reader.get(ip)
        if want is not None:
            found += 1
        if not same(got["record"], want):
            mismatch += 1
            if mismatch <= 5:
                print("MISMATCH", ip, got["record"], want)
    print(f"{len(ips)} addresses, {found} with a record, {len(ips) - mismatch} answers the same, {mismatch} different")
    sys.exit(1 if mismatch else 0)


main()
