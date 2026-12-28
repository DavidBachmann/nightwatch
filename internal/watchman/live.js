// The live page asks Watchman for /live.json every two seconds and puts
// each value in place with textContent, so no value becomes markup. When
// Watchman stops answering, the page dims its data and names the time of
// the last update, so old numbers never look current. Data attributes on
// #live carry the states of the window, the case, its page and the
// investigator, so assistive tools and test scripts can wait for a state
// instead of a timer.
"use strict";

(function () {
  var every = 2000, timeout = 4000, staleAfter = 6000;
  var lastOK = 0, lastAt = "", signedOut = false, drawn = null;
  var svgNS = "http://www.w3.org/2000/svg";
  // compact matches the layouts that show the queries on one line, newest
  // first, so a new query never falls off the line.
  var compact = window.matchMedia("(max-height: 640px), (max-width: 1100px)");

  function el(id) { return document.getElementById(id); }
  function text(id, s) { el(id).textContent = s == null ? "" : String(s); }
  function show(id, on) { el(id).hidden = !on; }
  function clock(iso) { return new Date(iso).toISOString().slice(11, 19); }
  function state(name, value) { el("live").setAttribute("data-" + name, value); }

  // markStale dims the data. A 401 means the session ended, and the page
  // offers the sign-in link in place of a password dialog.
  function markStale(err) {
    signedOut = signedOut || !!err && err.status === 401;
    document.body.classList.add("stale");
    state("fresh", signedOut ? "signed-out" : "stale");
    show("sign-in-again", signedOut);
    if (signedOut) {
      text("updated", "Not current. The session ended.");
      return;
    }
    text("updated", lastAt ? "Not current. Last update at " + clock(lastAt) + " UTC." : "Watchman did not answer. No data yet.");
  }

  function svg(name, attrs, content) {
    var n = document.createElementNS(svgNS, name);
    Object.keys(attrs).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (content != null) n.textContent = String(content);
    return n;
  }

  // niceStep rounds a grid step up to 1, 2 or 5 times a power of ten.
  function niceStep(x) {
    if (x <= 1) return 1;
    var pow = Math.pow(10, Math.floor(Math.log10(x))), f = x / pow;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * pow;
  }

  // drawBars draws the earlier periods and the window itself, with the
  // usual count as a dashed line and the surge threshold as a dotted
  // line. The scale reaches at least the threshold, so it changes only
  // when a bar passes it. A boxed number above each bar gives its count.
  // A dashed outline is a window without data, and a hollow bar a window
  // that does not set the usual count. Only the window itself takes the
  // color of its meaning.
  function drawBars(node, win, kind) {
    while (node.firstChild) node.removeChild(node.firstChild);
    if (!win || !win.bars || !win.baseline) return;
    var rule = win.baseline;
    text("legend-usual", rule.usual == null ? "not known" : rule.usual);
    text("legend-surge", rule.surge_threshold);
    var w = node.clientWidth, h = node.clientHeight;
    if (w < 120 || h < 70) return;
    node.setAttribute("viewBox", "0 0 " + w + " " + h);
    var right = 48, top = 40, base = h - 22, plot = w - right, missing = false;
    var max = Math.max(rule.surge_threshold, 1);
    win.bars.forEach(function (b) { max = Math.max(max, b.successful); });
    var step = niceStep(max * 1.1 / 4);
    max = Math.ceil(max * 1.1 / step) * step;
    function y(v) { return Math.round(base - (base - top) * v / max) + 0.5; }
    // A short chart keeps only its base line, so the axis labels never
    // overlap.
    var tall = base - top >= 60;
    for (var v = 0; v <= max; v += step) {
      if (!tall && v > 0) break;
      node.appendChild(svg("line", { "class": "grid", x1: 0, x2: plot, y1: y(v), y2: y(v) }));
      if (tall) node.appendChild(svg("text", { "class": "axis", x: plot + 8, y: y(v) + 4 }, v));
    }
    var n = win.bars.length, slot = plot / n, bw = Math.min(slot * 0.5, 56);
    win.bars.forEach(function (b, i) {
      var cx = Math.round(slot * (i + 0.5)) + 0.5, x = cx - bw / 2, last = i === n - 1, cls = "bar";
      if (last) cls += " " + kind;
      else if (!b.observed) cls += " missing";
      else if (!b.ordinary) cls += " other";
      var known = b.observed || last, yy = known ? y(b.successful) : top + (base - top) / 2;
      missing = missing || !known;
      node.appendChild(svg("line", { "class": "guide", x1: cx, x2: cx, y1: 30, y2: base }));
      var value = known ? String(b.successful) : "-", mw = 14 + value.length * 7.5;
      node.appendChild(svg("rect", { "class": last ? "marker now" : "marker", x: cx - mw / 2, y: 6.5, width: mw, height: 20 }));
      node.appendChild(svg("text", { "class": "marker-text", x: cx, y: 20.5, "text-anchor": "middle" }, value));
      node.appendChild(svg("rect", { "class": cls, x: x, y: yy, width: bw, height: Math.max(base - yy, 1) }));
      node.appendChild(svg("text", { "class": "axis", x: cx, y: h - 4, "text-anchor": "middle" }, b.label));
    });
    node.appendChild(svg("line", { "class": "line threshold", x1: 0, x2: plot, y1: y(rule.surge_threshold), y2: y(rule.surge_threshold) }));
    if (rule.usual != null) node.appendChild(svg("line", { "class": "line usual", x1: 0, x2: plot, y1: y(rule.usual), y2: y(rule.usual) }));
    show("legend-missing", missing);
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
      var li = document.createElement("li");
      function part(cls, value) {
        var span = document.createElement("span");
        span.className = cls;
        span.textContent = value;
        li.appendChild(span);
      }
      part("at", clock(q.at));
      part("q-label", (q.label || q.tool) + (q.status && q.status !== "ok" ? " " + q.status : ""));
      if (q.evidence_id) part("q-ref", q.evidence_id);
      list.appendChild(li);
    });
  }

  // pillStates name each case state as the case page does.
  var pillStates = {
    needs_human: ["unexplained", "alert", "Human review"],
    reported: ["explained", "check-circle", "Reported"],
    resolved: ["neutral", "check", "Resolved"]
  };

  function renderPill(c) {
    var pill = el("live-pill"), s = ["neutral", "progress", "No open case"];
    if (c) {
      var label = c.state.replace(/_/g, " ");
      s = pillStates[c.state] || ["neutral", "progress", label.charAt(0).toUpperCase() + label.slice(1)];
    }
    pill.className = "pill tone-" + s[0];
    pill.setAttribute("data-tone", c ? s[0] : "none");
    pill.setAttribute("data-icon", s[1]);
    text("live-pill-text", s[2]);
  }

  // renderCount fills the count block from a window, or from the case.
  function renderCount(count, win, usual) {
    text("count", count);
    text("count-label", win.label);
    text("success", win.success_text);
    text("usual", usual);
  }

  // renderBand fills the band above the window. It keeps its place with
  // or without a case, so the link never moves.
  function renderBand(c) {
    var link = el("pin-link"), band = el("pinned");
    show("pin-link", !!c);
    if (!c) {
      band.setAttribute("data-tone", "none");
      text("pin-count", "");
      text("pin-link", "Open the case");
      text("pin-text", "No baseline case is open for this credential.");
      return;
    }
    link.href = c.link;
    link.textContent = "Open " + c.case_id;
    if (c.unexplained != null) {
      band.setAttribute("data-tone", c.unexplained > 0 ? "unexplained" : "explained");
      text("pin-count", c.unexplained);
      text("pin-text", c.unexplained === 1 ? "unexplained request" : "unexplained requests");
    } else {
      band.setAttribute("data-tone", "open");
      text("pin-count", "");
      text("pin-text", c.title + ".");
    }
  }

  function clearCase() {
    ["page", "investigator", "coverage", "check"].forEach(function (id) { text(id, "-"); });
    var list = el("queries");
    while (list.firstChild) list.removeChild(list.firstChild);
    list.appendChild(document.createElement("li")).textContent = "-";
  }

  function renderCase(c) {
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
    text("name", v.name || "Live");
    text("operation", v.operation);
    state("updated", v.updated_at);
    text("clock", v.updated_at.slice(0, 10) + " " + v.updated_at.slice(11, 16) + " UTC");
    el("clock").setAttribute("datetime", v.updated_at);
    if (!v.configured) {
      text("setup", v.setup);
      show("setup", true);
      show("data", false);
      state("window", "none");
      return;
    }
    show("setup", false);
    show("data", true);
    var c = v.case, win = v.window, closed = v.closed;
    // A closed window at or above its surge threshold stays in front of
    // the open one until the baseline compares it.
    var front = closed && closed.successful >= closed.baseline.surge_threshold ? closed : win;
    document.body.classList.toggle("has-case", !!c);
    show("closed", !c && !!closed);
    text("now", "");
    renderBand(c);
    renderPill(c);
    state("case", c ? c.state : "none");
    state("page", c ? c.page.state : "none");
    state("investigator", c ? c.investigator.state : "none");
    if (c) {
      renderCase(c);
      text("now", "Now: " + win.requests + " " + win.label + ".");
      front = c.window;
    } else {
      clearCase();
      renderCount(front.requests, front, front.baseline.usual_text);
      if (front === closed) {
        text("closed", closed.evaluates_text);
        text("now", "Now: " + win.requests + " " + win.label + ".");
      } else if (closed) {
        text("closed", closed.requests + " " + closed.label + ". " + closed.evaluates_text);
      }
    }
    state("window", (front || win).state);
    drawn = { win: front, kind: !c ? "now" : c.unexplained === 0 ? "explained" : "case" };
    drawBars(el("bars"), drawn.win, drawn.kind);
    text("feed", v.feed_state.text);
    var rule = (front || win).baseline, impaired = win.baseline.impaired;
    text("baseline", impaired ? rule.text + " The last evaluated window is impaired: " + impaired + "." : rule.text);
    text("updated", v.updated_text);
  }

  function poll() {
    var ctl = new AbortController(), timer = setTimeout(function () { ctl.abort(); }, timeout);
    fetch("/live.json", { cache: "no-store", credentials: "same-origin", signal: ctl.signal })
      .then(function (r) {
        if (!r.ok) {
          var err = new Error("status " + r.status);
          err.status = r.status;
          throw err;
        }
        return r.json();
      })
      .then(function (v) {
        render(v);
        lastOK = Date.now();
        lastAt = v.updated_at;
        signedOut = false;
        document.body.classList.remove("stale");
        state("fresh", "current");
        show("sign-in-again", false);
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
  // The chart scales with its box, so a resized window redraws it at once.
  window.addEventListener("resize", function () {
    if (drawn) drawBars(el("bars"), drawn.win, drawn.kind);
  });
  poll();
})();
