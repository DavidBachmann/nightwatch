// The live page asks Watchman for /live.json every two seconds and puts
// each value in place with textContent, so no value becomes markup. When
// Watchman stops answering, the page dims its data and names the time of
// the last update, so old numbers never look current.
"use strict";

(function () {
  var every = 2000, timeout = 4000, staleAfter = 6000;
  var lastOK = 0, lastAt = "";
  var svgNS = "http://www.w3.org/2000/svg";
  // compact matches the page's one-line layout, which shows the newest
  // query first so a new query never falls off the line.
  var compact = window.matchMedia("(max-height: 400px), (max-width: 720px)");

  function el(id) { return document.getElementById(id); }
  function text(id, s) { el(id).textContent = s == null ? "" : String(s); }
  function show(id, on) { el(id).hidden = !on; }
  function clock(iso) { return new Date(iso).toISOString().slice(11, 19); }

  function markStale() {
    document.body.classList.add("stale");
    text("updated", lastAt ? "Not current. Last update at " + clock(lastAt) + " UTC." : "Watchman did not answer. No data yet.");
  }

  function svg(name, attrs, content) {
    var n = document.createElementNS(svgNS, name);
    Object.keys(attrs).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (content != null) n.textContent = String(content);
    return n;
  }

  // drawBars draws the earlier periods and the window itself, with the
  // usual count and the surge threshold as lines. The scale reaches at
  // least the threshold, so it changes only when a bar passes it. A
  // dashed outline is a window without data, and a hollow bar a window
  // that does not set the usual count.
  function drawBars(node, win, kind) {
    while (node.firstChild) node.removeChild(node.firstChild);
    var w = node.clientWidth, h = node.clientHeight;
    if (!win || !win.bars || !win.baseline || w < 50 || h < 50) return;
    node.setAttribute("viewBox", "0 0 " + w + " " + h);
    var left = 96, top = 26, base = h - 24, rule = win.baseline, missing = false;
    var max = Math.max(rule.surge_threshold, 1);
    win.bars.forEach(function (b) { max = Math.max(max, b.successful); });
    max *= 1.08;
    function y(v) { return base - (base - top) * v / max; }
    var n = win.bars.length, slot = (w - left) / n, bw = slot * 0.62;
    win.bars.forEach(function (b, i) {
      var x = left + i * slot + (slot - bw) / 2, last = i === n - 1, cls = "bar";
      if (last) cls += kind === "case" ? " case" : " now";
      else if (!b.observed) cls += " missing";
      else if (!b.ordinary) cls += " other";
      var known = b.observed || last, yy = known ? y(b.successful) : top + (base - top) / 2;
      missing = missing || !known;
      node.appendChild(svg("rect", { "class": cls, x: x, y: yy, width: bw, height: Math.max(base - yy, 1) }));
      if (known) node.appendChild(svg("text", { x: x + bw / 2, y: yy - 6, "text-anchor": "middle" }, b.successful));
      node.appendChild(svg("text", { "class": "small", x: x + bw / 2, y: h - 4, "text-anchor": "middle" }, b.label));
    });
    function line(v, cls, label) {
      node.appendChild(svg("line", { "class": "line " + cls, x1: left - 6, x2: w, y1: y(v), y2: y(v) }));
      node.appendChild(svg("text", { "class": "small", x: 0, y: y(v) + 5 }, label));
    }
    line(rule.surge_threshold, "threshold", "surge " + rule.surge_threshold);
    if (rule.usual != null) line(rule.usual, "usual", "usual " + rule.usual);
    if (missing) node.appendChild(svg("text", { "class": "small", x: left, y: 14 }, "Dashed: no data for that window."));
  }

  function renderQueries(list, queries) {
    while (list.firstChild) list.removeChild(list.firstChild);
    queries = (queries || []).slice();
    if (queries.length === 0) {
      list.appendChild(document.createElement("li")).textContent = "None yet.";
      return;
    }
    if (compact.matches) queries.reverse();
    queries.forEach(function (q) {
      var li = document.createElement("li"), at = document.createElement("span");
      at.className = "at";
      at.textContent = clock(q.at);
      li.appendChild(at);
      var rest = " " + (q.label || q.tool);
      if (q.status && q.status !== "ok") rest += " " + q.status;
      if (q.evidence_id) rest += " " + q.evidence_id;
      li.appendChild(document.createTextNode(rest));
      list.appendChild(li);
    });
  }

  // renderCount fills the count block from a window, or from the case.
  function renderCount(count, win, usual) {
    text("count", count);
    text("count-label", win.label);
    text("success", win.success_text);
    text("usual", usual);
  }

  function renderCase(c) {
    var link = el("pin-link");
    link.href = c.link;
    link.textContent = c.case_id;
    if (c.unexplained != null) {
      text("pin-count", c.unexplained);
      text("pin-text", c.unexplained === 1 ? "unexplained request" : "unexplained requests");
    } else {
      text("pin-count", "");
      text("pin-text", c.title + ".");
    }
    renderCount(c.observed, c.window || {}, c.count_text);
    text("page", c.page.text);
    var inv = c.investigator;
    text("investigator", inv.text + (inv.evidence_error ? " " + inv.evidence_error : ""));
    renderQueries(el("queries"), inv.queries);
    text("coverage", c.check && c.check.answered ? "Coverage " + c.check.coverage + ", as Watchman's own check found it."
      : "Not checked yet.");
    text("check", c.check ? c.check.text : "Watchman has not checked the scheduler yet.");
  }

  function render(v) {
    text("name", v.name || "Nightwatch live");
    text("operation", v.operation);
    if (!v.configured) {
      text("setup", v.setup);
      show("setup", true);
      show("data", false);
      return;
    }
    show("setup", false);
    show("data", true);
    var c = v.case, win = v.window, closed = v.closed;
    // A closed window at or above its surge threshold stays in front of
    // the open one until the baseline compares it.
    var front = closed && closed.successful >= closed.baseline.surge_threshold ? closed : win;
    document.body.classList.toggle("has-case", !!c);
    show("case", !!c);
    show("pinned", !!c);
    show("closed", !c && !!closed);
    text("now", "");
    if (c) {
      renderCase(c);
      text("now", "Now: " + win.requests + " " + win.label + ".");
      front = c.window;
    } else {
      renderCount(front.requests, front, front.baseline.usual_text);
      if (front === closed) {
        text("closed", closed.evaluates_text);
        text("now", "Now: " + win.requests + " " + win.label + ".");
      } else if (closed) {
        text("closed", closed.requests + " " + closed.label + ". " + closed.evaluates_text);
      }
    }
    drawBars(el("bars"), front, c ? "case" : "now");
    text("feed", v.feed_state.text);
    var rule = (front || win).baseline, impaired = win.baseline.impaired;
    text("baseline", impaired ? rule.text + " The last evaluated window is impaired: " + impaired + "." : rule.text);
    text("updated", v.updated_text);
  }

  function poll() {
    var ctl = new AbortController(), timer = setTimeout(function () { ctl.abort(); }, timeout);
    fetch("/live.json", { cache: "no-store", credentials: "same-origin", signal: ctl.signal })
      .then(function (r) {
        if (!r.ok) throw new Error("status " + r.status);
        return r.json();
      })
      .then(function (v) {
        render(v);
        lastOK = Date.now();
        lastAt = v.updated_at;
        document.body.classList.remove("stale");
      })
      .catch(markStale)
      .then(function () {
        clearTimeout(timer);
        setTimeout(poll, every);
      });
  }

  setInterval(function () {
    if (Date.now() - lastOK > staleAfter) markStale();
  }, 1000);
  poll();
})();
