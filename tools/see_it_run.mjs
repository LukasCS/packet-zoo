// Opens the map page in jsdom (a browser page model for Node, not a real browser),
// runs its scripts, and checks what it draws.
//
//   node tools/see_it_run.mjs [route-with-places.json]
//
// Without a file only the saved routes are checked. With a file (a route with places, as
// written by "hops place"), the page draws it and the check counts dots, lines and rows.
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { JSDOM, VirtualConsole } from "jsdom";

const root = fileURLToPath(new URL("../map/", import.meta.url));
const types = { ".html": "text/html", ".js": "text/javascript", ".json": "application/json" };
const server = createServer((req, res) => {
  const path = normalize(join(root, decodeURIComponent(new URL(req.url, "http://x").pathname)));
  if (!path.startsWith(root)) { res.writeHead(403).end(); return; }
  try {
    const body = readFileSync(path.endsWith("/") ? join(path, "index.html") : path);
    res.writeHead(200, { "content-type": types[extname(path)] || "application/octet-stream" }).end(body);
  } catch { res.writeHead(404).end(); }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}/`;
let failed = 0;
const check = (ok, what) => { console.log((ok ? "ok   " : "FAIL ") + what); if (!ok) failed++; };

try {
  const errors = [];
  const vc = new VirtualConsole();
  vc.on("jsdomError", (e) => errors.push(e.message));
  vc.on("error", (e) => errors.push(String(e)));
  const html = await (await fetch(base)).text();
  const dom = new JSDOM(html, {
    url: base, runScripts: "dangerously", resources: "usable", virtualConsole: vc,
    beforeParse(window) {
      // jsdom has no fetch; hand the page Node's, resolved against the page address.
      window.fetch = (u) => fetch(new URL(u, base));
    },
  });
  const w = dom.window;
  await new Promise((ok) => w.addEventListener("load", ok));
  await w.PacketZooMap.ready;
  await new Promise((ok) => setTimeout(ok, 100));
  const d = w.document;
  check(d.getElementById("land").getAttribute("d").length > 50000, "land outlines are drawn");
  check(d.querySelectorAll("#pick option").length >= 1, "the saved routes are listed");
  const lab = JSON.parse(readFileSync(join(root, "routes", "lab-4-routers.json"), "utf8"));
  check(d.querySelectorAll("#rows tr").length === lab.hops.length, `the lab route shows ${lab.hops.length} rows`);
  check(d.querySelectorAll("#hops circle").length === 0, "the lab route has no dots (private addresses have no place)");
  check(/no place/.test(d.getElementById("rows").textContent), "rows say why a hop has no place");

  const file = process.argv[2];
  if (file) {
    const route = JSON.parse(readFileSync(file, "utf8"));
    const placed = route.hops.filter((h) => h.place).length;
    w.PacketZooMap.show(route);
    check(d.querySelectorAll("#hops circle").length === placed, `${placed} placed hops give ${placed} dots`);
    check(d.querySelectorAll("#legs path").length === Math.max(0, placed - 1), `${Math.max(0, placed - 1)} lines join them`);
    const bad = d.querySelectorAll("#hops circle.bad").length;
    const said = Number(/(\d+) placed where the round trip cannot reach/.exec(d.getElementById("summary").textContent)[1]);
    check(bad === said, `red dots (${bad}) match the summary (${said})`);
  }
  check(errors.length === 0, "no script errors" + (errors.length ? ": " + errors.join("; ") : ""));
  w.close();
} finally {
  server.close();
}
console.log(failed ? `${failed} checks failed` : "all page checks passed");
process.exit(failed ? 1 : 0);
