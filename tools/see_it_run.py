"""Checks everything a visitor is told, against the real thing.

    python tools/see_it_run.py                                         see below
    python tools/see_it_run.py https://lukascs.github.io/packet-zoo/   only the published map page

1. tools/check.sh in a privileged Docker container (tools/Dockerfile.check): Go and Node tests, the DNS lab asked
   with dig, the benches, the route lab against traceroute, the map in jsdom, the WireGuard lab, and, with the free
   DB-IP city database (fetched with `npm pack` into a temporary folder), the location checks.
2. The recursive resolver on the real internet: six names resolved from the real root servers, compared with the
   answers of the public resolver 1.1.1.1.
3. On Windows: hops.exe (built for Windows in the container) traces 1.1.1.1 and is compared with tracert. Only the
   counts are printed; the addresses of the route (the home router and the provider) are not printed or saved.
4. The map page in Chrome: land drawn, the lab route listed with 4 rows and no dots, a placed route drawn as dots
   and lines, the published real route (map/routes/laptop-to-1.1.1.1.json) picked from the list, no script errors.

Needs Docker, Node (npm), Playwright and an installed Chrome. Exit code 1 when a check fails.
"""
import functools
import http.server
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
IMAGE = "packetzoo-check"
ROOTS = "198.41.0.4,199.9.14.201,192.33.4.12,199.7.91.13"  # a, b, c and d.root-servers.net
NAMES = [("a.root-servers.net", "A"), ("k.root-servers.net", "AAAA"), ("ns1.google.com", "A"), ("www.wikipedia.org", "A"),
         ("iana.org", "MX"), ("this-name-does-not-exist-pz92.com", "A")]
results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(("ok   " if good else "FAIL ") + name, detail, flush=True)


def docker(*args, timeout=1500, **kw):
    return subprocess.run(["docker", *args], capture_output=True, timeout=timeout, **kw)


def lab_checks(work):
    built = docker("build", "-q", "-f", str(ROOT / "tools" / "Dockerfile.check"), "-t", IMAGE, str(ROOT / "tools"))
    check("the check image builds (Go 1.26, Node 24, dig, traceroute, tcpdump)", built.returncode == 0, built.stderr.decode(errors="replace")[-300:])
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    packed = subprocess.run([npm, "pack", "@ip-location-db/dbip-city-mmdb", "--silent"], cwd=work, capture_output=True, timeout=600)
    tgz = packed.stdout.decode().strip().splitlines()[-1] if packed.returncode == 0 else ""
    geo = os.path.join(work, "geo")
    os.makedirs(geo, exist_ok=True)
    if tgz:
        subprocess.run(["tar", "-xzf", os.path.join(work, tgz), "-C", geo], check=True, timeout=300)
    check("the DB-IP city database (CC BY 4.0) is fetched", os.path.exists(os.path.join(geo, "package", "dbip-city-ipv4.mmdb")), tgz)
    script = ("apt-get update -qq >/dev/null && apt-get install -y -qq python3-maxminddb >/dev/null 2>&1;"
              " npm ci --prefix tools --silent && tools/check.sh /geo/dbip-city-ipv4.mmdb")
    ran = docker("run", "--rm", "--privileged", "--cpus=4", "-v", f"{ROOT}:/src", "-v", f"{os.path.join(geo, 'package')}:/geo:ro",
                 "-w", "/src", IMAGE, "sh", "-c", script)
    said = ran.stdout.decode("utf-8", "replace")
    total = re.search(r"all (\d+) checks passed", said)
    check("tools/check.sh passes every check, with the location checks", ran.returncode == 0 and total is not None, total.group(0) if total else "")
    if ran.returncode:
        print(said[-2500:], ran.stderr.decode("utf-8", "replace")[-1500:])
    for line in said.splitlines():
        if "answers per second" in line or "answers the same" in line or "UDP packets" in line:
            print("     " + line.strip())
    check("hops finds the same routers as traceroute in the route lab", "ok   hops finds the same 4 routers as traceroute" in said)
    check("WireGuard: the handshake is opened and the ping text is never on the cable", "plain text never on the cable" in said)
    return os.path.join(geo, "package")


def real_internet():
    script = "go build -o /tmp/zoodns ./cmd/zoodns && " + " && ".join(
        f'echo "== {n} {t}" && /tmp/zoodns resolve -roots {ROOTS} {n} {t} 2>&1; echo "-- 1.1.1.1"; '
        f"dig @1.1.1.1 +time=3 {n} {t} | sed -n 's/.*status: \\([A-Z]*\\).*/;; status: \\1/p'; "
        f"dig @1.1.1.1 +time=3 +noall +answer {n} {t}" for n, t in NAMES)
    ran = docker("run", "--rm", "-v", f"{ROOT}:/src:ro", "-w", "/src", IMAGE, "sh", "-c", script, timeout=600)
    said = ran.stdout.decode("utf-8", "replace")
    def status(text):
        found = re.search(r";; status: (\w+)", text)
        return found.group(1) if found else ""

    def rows(text):  # answer records without their TTL, which counts down differently in each cache
        return sorted(" ".join(line.split()[3:]) for line in text.splitlines() if re.match(r"\S+\.\s+\d+\s+IN\s", line))

    same = 0
    for block in said.split("== ")[1:]:
        mine, theirs = block.split("-- 1.1.1.1")
        ok = status(mine) == status(theirs) and rows(mine) == rows(theirs)
        same += ok
        if not ok:
            print("     differs:", block.splitlines()[0])
    check("the resolver, starting at the real root servers, gives the same answers as 1.1.1.1 for 6 names",
          same == len(NAMES), f"{same} of {len(NAMES)} (A, AAAA, MX, a CNAME chain, a glueless delegation, NXDOMAIN)")


def windows_hops(work):
    if platform.system() != "Windows":
        print("not run: hops on Windows needs Windows")
        return
    out = pathlib.Path(work)
    built = docker("run", "--rm", "-v", f"{ROOT}:/src:ro", "-v", f"{out}:/out", "-w", "/src", "-e", "GOOS=windows", "-e", "GOARCH=amd64",
                   IMAGE, "go", "build", "-o", "/out/hops.exe", "./cmd/hops", timeout=600)
    if built.returncode:
        check("hops builds for Windows", False, built.stderr.decode(errors="replace")[-300:])
        return
    mine = subprocess.run([str(out / "hops.exe"), "-n", "1.1.1.1"], capture_output=True, text=True, timeout=300).stdout.splitlines()
    theirs = subprocess.run(["tracert", "-d", "-w", "1000", "-h", "30", "1.1.1.1"], capture_output=True, text=True, timeout=300).stdout.splitlines()
    mine_hops = [line.split()[1] for line in mine[1:] if line.split()]
    their_hops = [line.split()[-1] for line in theirs if re.match(r"^\s+\d+\s", line)]
    same = sum(a == b for a, b in zip(mine_hops, their_hops))
    check("hops on Windows (IcmpSendEcho) reaches 1.1.1.1 in as many hops as tracert",
          mine_hops and mine_hops[-1] == "1.1.1.1" and len(mine_hops) == len(their_hops),
          f"{len(mine_hops)} hops, {same} of them the same router as tracert's (a load-balanced hop can differ between runs)")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def page_checks(p, url, placed_file):
    browser = p.chromium.launch(channel="chrome", headless=True)
    page = browser.new_page(viewport={"width": 1300, "height": 900})
    problems = []
    page.on("pageerror", lambda e: problems.append(str(e)))
    page.goto(url)
    page.wait_for_function("window.PacketZooMap && document.querySelectorAll('#rows tr').length > 0")
    page.wait_for_timeout(300)
    check("land outlines are drawn", len(page.get_attribute("#land", "d") or "") > 50000)
    check("the lab route is listed and shows 4 rows without dots (private addresses have no place)",
          page.locator("#pick option").count() >= 1 and page.locator("#rows tr").count() == 4 and page.locator("#hops circle").count() == 0)
    if placed_file and os.path.exists(placed_file):
        route = json.loads(pathlib.Path(placed_file).read_text(encoding="utf-8"))
        placed = sum(1 for h in route["hops"] if h.get("place"))
        page.evaluate("route => window.PacketZooMap.show(route)", route)
        page.wait_for_timeout(300)
        check("a route placed with the DB-IP database is drawn: one dot per placed hop, lines between them",
              page.locator("#hops circle").count() == placed and page.locator("#legs path").count() == placed - 1, f"{placed} placed hops")
        bad = page.locator("#hops circle.bad").count()
        check("hops the round trip rules out are red, and the summary says how many",
              f"{bad} placed where the round trip cannot reach" in page.locator("#summary").text_content(), f"{bad} red")
    real = json.loads((ROOT / "map" / "routes" / "laptop-to-1.1.1.1.json").read_text(encoding="utf-8"))
    placed = sum(1 for h in real["hops"] if h.get("place"))
    page.select_option("#pick", "laptop-to-1.1.1.1.json")
    page.wait_for_function(f"document.querySelectorAll('#hops circle').length === {placed}")
    page.wait_for_timeout(300)
    rows = page.locator("#rows tr").count()
    bad = page.locator("#hops circle.bad").count()
    check("the real laptop route to 1.1.1.1 can be picked: a row per hop, a dot per placed hop, the impossible places red",
          rows == len(real["hops"]) and bad >= 1 and f"{bad} placed where the round trip cannot reach" in page.locator("#summary").text_content(),
          f"{rows} hops, {placed} placed, {bad} red")
    if not url.startswith("https"):
        page.screenshot(path=ROOT / "docs" / "map.png")
    check("no script errors", not problems, "; ".join(problems))
    browser.close()


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else None
    static = None
    work = tempfile.mkdtemp(prefix="packetzoo-")
    try:
        with sync_playwright() as p:
            placed = None
            if not url:
                lab_checks(work)
                placed = str(ROOT / "out" / "check" / "geo-placed.json")
                real_internet()
                windows_hops(work)
                static = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(ROOT / "map")))
                threading.Thread(target=static.serve_forever, daemon=True).start()
            page_checks(p, url or f"http://127.0.0.1:{static.server_address[1]}/", placed)
    finally:
        if static:
            static.shutdown()
        shutil.rmtree(work, ignore_errors=True)
    print(sum(results), "of", len(results))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
