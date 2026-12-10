// Pure functions behind the map page. They run in the browser (window.RouteMath) and in
// Node for the tests (module.exports).
(function (root) {
  "use strict";

  var EARTH_KM = 6371.0088;
  // Light in optical fibre covers about 200 000 km per second (refractive index near 1.47),
  // so 1 ms of round trip can reach at most 100 km away and come back.
  var FIBRE_KM_PER_MS = 200;

  function toRad(d) { return (d * Math.PI) / 180; }

  // Great-circle distance in km between two {lat, lon} points (haversine formula).
  function distanceKm(a, b) {
    var dLat = toRad(b.lat - a.lat);
    var dLon = toRad(b.lon - a.lon);
    var h = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
      Math.cos(toRad(a.lat)) * Math.cos(toRad(b.lat)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
    return 2 * EARTH_KM * Math.asin(Math.min(1, Math.sqrt(h)));
  }

  // The smallest round trip in ms that a path of this length allows over fibre.
  function minimumRttMs(km) { return (2 * km) / FIBRE_KM_PER_MS; }

  function bestRtt(hop) {
    if (!hop.rtt_ms || hop.rtt_ms.length === 0) return null;
    return Math.min.apply(null, hop.rtt_ms);
  }

  // Points along the great circle from a to b, for drawing an arc.
  function arc(a, b, steps) {
    steps = steps || 32;
    var p1 = [toRad(a.lat), toRad(a.lon)], p2 = [toRad(b.lat), toRad(b.lon)];
    var d = distanceKm(a, b) / EARTH_KM;
    if (d < 1e-9) return [{ lat: a.lat, lon: a.lon }];
    var out = [];
    for (var i = 0; i <= steps; i++) {
      var f = i / steps;
      var A = Math.sin((1 - f) * d) / Math.sin(d), B = Math.sin(f * d) / Math.sin(d);
      var x = A * Math.cos(p1[0]) * Math.cos(p1[1]) + B * Math.cos(p2[0]) * Math.cos(p2[1]);
      var y = A * Math.cos(p1[0]) * Math.sin(p1[1]) + B * Math.cos(p2[0]) * Math.sin(p2[1]);
      var z = A * Math.sin(p1[0]) + B * Math.sin(p2[0]);
      out.push({ lat: (Math.atan2(z, Math.sqrt(x * x + y * y)) * 180) / Math.PI, lon: (Math.atan2(y, x) * 180) / Math.PI });
    }
    return out;
  }

  // Equirectangular projection onto a width x height map.
  function project(p, width, height) {
    return [((p.lon + 180) / 360) * width, ((90 - p.lat) / 180) * height];
  }

  // SVG path for a list of points; the line is broken where it crosses the 180th meridian.
  function pathFor(points, width, height) {
    var d = "", prev = null;
    for (var i = 0; i < points.length; i++) {
      var xy = project(points[i], width, height);
      var jump = prev && Math.abs(xy[0] - prev[0]) > width / 2;
      d += (d === "" || jump ? "M" : "L") + xy[0].toFixed(1) + " " + xy[1].toFixed(1);
      prev = xy;
    }
    return d;
  }

  // Looks at a route and says, for each placed hop, whether its place is possible:
  // a router cannot be farther from the first placed hop than its round trip allows.
  // (The database often gives the address of the company that owns a router, not where
  // the router stands.)
  function analyse(route) {
    var hops = route.hops || [];
    var placed = [];
    var anchor = null;
    var total = 0;
    var last = null;
    var rows = hops.map(function (h) {
      var row = { ttl: h.ttl, addr: h.addr || "", name: h.name || "", rtt: bestRtt(h), place: h.place || null,
        reached: !!h.reached, note: h.note || "", status: "", km: null };
      if (!h.addr) { row.status = "no answer"; return row; }
      if (!h.place) { row.status = "no place (private or unknown address)"; return row; }
      var p = { lat: h.place.lat, lon: h.place.lon };
      if (anchor === null) {
        anchor = { p: p, rtt: row.rtt };
        row.status = "first placed hop";
      } else {
        var km = distanceKm(anchor.p, p);
        row.km = km;
        var need = minimumRttMs(km);
        if (row.rtt !== null && row.rtt < need) {
          row.status = "impossible place: " + Math.round(km) + " km needs at least " + need.toFixed(1) +
            " ms, measured " + row.rtt.toFixed(1) + " ms";
          row.impossible = true;
        } else {
          row.status = "possible";
        }
      }
      if (last) total += distanceKm(last, p);
      last = p;
      placed.push({ ttl: h.ttl, p: p, impossible: !!row.impossible });
      return row;
    });
    return { rows: rows, placed: placed, totalKm: total };
  }

  var api = { distanceKm: distanceKm, minimumRttMs: minimumRttMs, arc: arc, project: project,
    pathFor: pathFor, analyse: analyse, bestRtt: bestRtt };
  if (typeof module !== "undefined") module.exports = api;
  else root.RouteMath = api;
})(this);
