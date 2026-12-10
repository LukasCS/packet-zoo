const test = require("node:test");
const assert = require("node:assert/strict");
const R = require("../route.js");

const santiago = { lat: -33.4489, lon: -70.6693 };
const madrid = { lat: 40.4168, lon: -3.7038 };
const sydney = { lat: -33.8688, lon: 151.2093 };

test("distance Santiago to Madrid is about 10 700 km", () => {
  const km = R.distanceKm(santiago, madrid);
  assert.ok(km > 10600 && km < 10800, String(km));
  assert.equal(Math.round(R.distanceKm(madrid, santiago)), Math.round(km));
  assert.equal(R.distanceKm(santiago, santiago), 0);
});

test("1 ms of round trip reaches at most 100 km over fibre", () => {
  assert.equal(R.minimumRttMs(100), 1);
  assert.equal(R.minimumRttMs(10700), 107);
});

test("an arc starts and ends at its two points", () => {
  const pts = R.arc(santiago, madrid, 10);
  assert.equal(pts.length, 11);
  assert.ok(Math.abs(pts[0].lat - santiago.lat) < 1e-9 && Math.abs(pts[10].lon - madrid.lon) < 1e-9);
});

test("a path that crosses the 180th meridian is broken in two, not drawn across the map", () => {
  const d = R.pathFor(R.arc(santiago, sydney, 40), 1000, 500);
  assert.equal((d.match(/M/g) || []).length, 2);
  const d2 = R.pathFor(R.arc(santiago, madrid, 40), 1000, 500);
  assert.equal((d2.match(/M/g) || []).length, 1);
});

test("a hop placed farther than its round trip allows is marked impossible", () => {
  const route = {
    target: "x", target_ip: "192.0.2.1", hops: [
      { ttl: 1, addr: "10.0.0.1", rtt_ms: [1] },
      { ttl: 2, addr: "200.27.0.1", rtt_ms: [5, 4], place: { city: "Santiago", lat: santiago.lat, lon: santiago.lon } },
      // Madrid 4.5 ms after Santiago: 10 700 km would need 107 ms
      { ttl: 3, addr: "192.0.2.3", rtt_ms: [4.5], place: { city: "Madrid", lat: madrid.lat, lon: madrid.lon } },
      { ttl: 4, addr: "192.0.2.4", rtt_ms: [130], place: { city: "Madrid", lat: madrid.lat, lon: madrid.lon } },
      { ttl: 5, rtt_ms: [] },
    ],
  };
  const a = R.analyse(route);
  assert.deepEqual(a.rows.map((r) => r.status.split(":")[0]),
    ["no place (private or unknown address)", "first placed hop", "impossible place", "possible", "no answer"]);
  assert.equal(a.placed.length, 3);
  assert.equal(a.rows[1].rtt, 4);
  assert.ok(a.totalKm > 10600 && a.totalKm < 10800);
});
