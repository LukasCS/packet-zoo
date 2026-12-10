// Draws a route file (written by hops -json) on the world map.
(function () {
  "use strict";
  var NS = "http://www.w3.org/2000/svg";
  var W = WORLD.width, H = WORLD.height;
  document.getElementById("land").setAttribute("d", WORLD.land);
  document.getElementById("borders").setAttribute("d", WORLD.borders);

  function el(tag, attrs, text) {
    var e = document.createElementNS(tag === "tr" || tag === "td" ? "http://www.w3.org/1999/xhtml" : NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function clear(id) {
    var n = document.getElementById(id);
    while (n.firstChild) n.removeChild(n.firstChild);
    return n;
  }

  function placeText(p) {
    if (!p) return "";
    return [p.city, p.region, p.country].filter(Boolean).join(", ");
  }

  function show(route) {
    var a = RouteMath.analyse(route);
    var legs = clear("legs"), hops = clear("hops"), rows = clear("rows");
    for (var i = 1; i < a.placed.length; i++) {
      var pts = RouteMath.arc(a.placed[i - 1].p, a.placed[i].p, 48);
      legs.appendChild(el("path", { "class": "leg", d: RouteMath.pathFor(pts, W, H) }));
    }
    a.placed.forEach(function (h) {
      var xy = RouteMath.project(h.p, W, H);
      var g = el("g", { "data-ttl": String(h.ttl) });
      g.appendChild(el("circle", { "class": "hop" + (h.impossible ? " bad" : ""), cx: xy[0].toFixed(1), cy: xy[1].toFixed(1), r: 4 }));
      g.appendChild(el("text", { "class": "hop-label", x: (xy[0] + 5).toFixed(1), y: (xy[1] - 5).toFixed(1) }, String(h.ttl)));
      hops.appendChild(g);
    });
    a.rows.forEach(function (r) {
      var tr = document.createElement("tr");
      function td(text, cls) { var c = document.createElement("td"); c.textContent = text; if (cls) c.className = cls; tr.appendChild(c); }
      td(String(r.ttl), "num");
      td(r.addr ? (r.name ? r.name + " (" + r.addr + ")" : r.addr) : "*");
      td(r.rtt === null ? "" : r.rtt.toFixed(3) + " ms", "num");
      td(placeText(r.place));
      td(r.status + (r.note ? " (" + r.note + ")" : "") + (r.reached ? " (target)" : ""),
        r.impossible ? "bad-text" : r.status === "possible" ? "ok-text" : "");
      rows.appendChild(tr);
    });
    var bad = a.rows.filter(function (r) { return r.impossible; }).length;
    document.getElementById("summary").textContent =
      "Route to " + route.target + " (" + route.target_ip + "): " + a.rows.length + " hops, " +
      a.placed.length + " placed, " + bad + " placed where the round trip cannot reach, " +
      Math.round(a.totalKm) + " km between placed hops. Method: " + route.method + ".";
  }

  function load(url) {
    return fetch(url).then(function (r) {
      if (!r.ok) throw new Error(url + ": " + r.status);
      return r.json();
    }).then(show).catch(function (e) {
      document.getElementById("summary").textContent = "Could not load " + url + ": " + e.message;
    });
  }

  var pick = document.getElementById("pick");
  window.PacketZooMap = { show: show, ready: null };
  window.PacketZooMap.ready = fetch("routes/index.json").then(function (r) { return r.json(); }).then(function (list) {
    list.forEach(function (item) {
      var o = document.createElement("option");
      o.value = item.file;
      o.textContent = item.title;
      pick.appendChild(o);
    });
    pick.addEventListener("change", function () { load("routes/" + pick.value); });
    if (list.length) return load("routes/" + list[0].file);
  });

  document.getElementById("file").addEventListener("change", function (ev) {
    var f = ev.target.files[0];
    if (!f) return;
    f.text().then(function (t) { show(JSON.parse(t)); });
  });
})();
