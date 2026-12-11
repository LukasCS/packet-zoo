// Writes ../../map/world.js: land and country outlines as SVG paths in an
// equirectangular projection 1000 x 500 (x = longitude, y = latitude).
// Data: Natural Earth 1:110m (public domain) through the world-atlas package.
//
// d3-geo draws the paths because it cuts every shape that crosses the 180th meridian
// (Russia's far east, Fiji, Antarctica) and closes it along the map's edge. The first
// version of this file started a new subpath at the jump instead; SVG fills every subpath
// as if it were closed by a straight line, which drew a band across Asia in a real browser.
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { geoEquirectangular, geoPath } from "d3-geo";
import { feature, mesh } from "topojson-client";

const require = createRequire(import.meta.url);
const topo = JSON.parse(readFileSync(require.resolve("world-atlas/countries-110m.json"), "utf8"));
const W = 1000, H = 500;
// x = (lon + 180) / 360 * W and y = (90 - lat) / 180 * H, the same as RouteMath.project in map/route.js
const projection = geoEquirectangular().scale(W / (2 * Math.PI)).translate([W / 2, H / 2]).precision(0.1);
const path = geoPath(projection).digits(1);

const landPath = path(feature(topo, topo.objects.land));
const borderPath = path(mesh(topo, topo.objects.countries, (a, b) => a !== b));

const out = `// Made by tools/make_world.mjs from Natural Earth 1:110m (public domain), world-atlas 2.0.2, drawn with d3-geo 3.
// Equirectangular projection, 1000 x 500. Do not edit by hand.
var WORLD = { width: ${W}, height: ${H}, land: ${JSON.stringify(landPath)}, borders: ${JSON.stringify(borderPath)} };
if (typeof module !== "undefined") module.exports = WORLD;
`;
writeFileSync(new URL("../map/world.js", import.meta.url), out);
console.log(`map/world.js: ${out.length} bytes`);
