// Writes ../../map/world.js: land and country outlines as SVG paths in an
// equirectangular projection 1000 x 500 (x = longitude, y = latitude).
// Data: Natural Earth 1:110m (public domain) through the world-atlas package.
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { feature, mesh } from "topojson-client";

const require = createRequire(import.meta.url);
const topo = JSON.parse(readFileSync(require.resolve("world-atlas/countries-110m.json"), "utf8"));
const W = 1000, H = 500;
const px = ([lon, lat]) => [((lon + 180) / 360) * W, ((90 - lat) / 180) * H];
const r = (v) => Math.round(v * 10) / 10;

function ringPath(ring) {
  let d = "";
  let prev = null;
  for (const c of ring) {
    const [x, y] = px(c);
    // a jump across most of the map means the line crosses the 180th meridian: start over
    const jump = prev && Math.abs(x - prev[0]) > W / 2;
    d += (d === "" || jump ? "M" : "L") + r(x) + " " + r(y);
    prev = [x, y];
  }
  return d;
}

function geomPath(g) {
  const polys = g.type === "Polygon" ? [g.coordinates] : g.type === "MultiPolygon" ? g.coordinates : [];
  return polys.map((p) => p.map((ring) => ringPath(ring) + "Z").join("")).join("");
}

const land = feature(topo, topo.objects.land);
const landPath = land.features ? land.features.map((f) => geomPath(f.geometry)).join("") : geomPath(land.geometry);
const borders = mesh(topo, topo.objects.countries, (a, b) => a !== b);
const borderPath = borders.coordinates.map((line) => ringPath(line)).join("");

const out = `// Made by tools/make_world.mjs from Natural Earth 1:110m (public domain), world-atlas 2.0.2.
// Equirectangular projection, 1000 x 500. Do not edit by hand.
var WORLD = { width: ${W}, height: ${H}, land: ${JSON.stringify(landPath)}, borders: ${JSON.stringify(borderPath)} };
if (typeof module !== "undefined") module.exports = WORLD;
`;
writeFileSync(new URL("../map/world.js", import.meta.url), out);
console.log(`map/world.js: ${out.length} bytes`);
