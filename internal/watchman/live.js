// The live page asks the detector for /live.json every two seconds and puts
// each value in place with textContent, so no value becomes markup. When
// the detector stops answering, the page dims its data and names the time of
// the last update, so old numbers never look current. Data attributes on
// #live carry the states of the window, the case, its page, the
// investigator, the investigation region and each step of the case
// timeline, so assistive tools and test scripts can wait for a state
// instead of a timer.
"use strict";

(function () {
  var every = 2000, timeout = 4000, staleAfter = 6000;
  var lastOK = 0, lastAt = "", signedOut = false, drawn = null;
  var svgNS = "http://www.w3.org/2000/svg";
  var stepNames = ["surge", "hold", "investigator", "evidence", "check", "page", "resolution"];
  // hold counts down to the deadline of a held page. It measures from
  // the detector's clock at the last update, so a skewed browser clock does
  // not change it.
  var hold = null;

  var thousands = nwInvestigation.count;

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
    text("updated", lastAt ? "Not current. Last update at " + clock(lastAt) + " UTC." : "The detector did not answer. No data yet.");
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
  // color of its meaning. The window of a sign-in failure case draws its
  // failed sign-ins.
  function drawBars(node, win, kind) {
    while (node.firstChild) node.removeChild(node.firstChild);
    if (!win || !win.bars || !win.baseline) return;
    var rule = win.baseline;
    function count(b) { return win.sign_in ? b.failed || 0 : b.successful; }
    text("legend-usual", rule.usual == null ? "not known" : thousands(rule.usual));
    text("legend-surge", thousands(rule.surge_threshold));
    var w = node.clientWidth, h = node.clientHeight;
    if (w < 120 || h < 70) return;
    node.setAttribute("viewBox", "0 0 " + w + " " + h);
    var right = 48, top = 40, base = h - 22, plot = w - right, missing = false;
    var max = Math.max(rule.surge_threshold, 1);
    win.bars.forEach(function (b) { max = Math.max(max, count(b)); });
    var step = niceStep(max * 1.1 / 4);
    max = Math.ceil(max * 1.1 / step) * step;
    function y(v) { return Math.round(base - (base - top) * v / max) + 0.5; }
    // A short chart keeps only its base line, so the axis labels never
    // overlap.
    var tall = base - top >= 90;
    for (var v = 0; v <= max; v += step) {
      if (!tall && v > 0) break;
      node.appendChild(svg("line", { "class": "grid", x1: 0, x2: plot, y1: y(v), y2: y(v) }));
      if (tall) node.appendChild(svg("text", { "class": "axis", x: plot + 8, y: y(v) + 4 }, thousands(v)));
    }
    var n = win.bars.length, slot = plot / n, bw = Math.min(slot * 0.5, 56);
    // Axis labels that would touch keep every k-th one, counted back from
    // the window itself.
    var longest = 0;
    win.bars.forEach(function (b) { longest = Math.max(longest, String(b.label).length); });
    var every = Math.max(1, Math.ceil((longest * 7.5 + 8) / slot));
    // A count box that would touch the box to its right gives way, counted
    // back from the window itself, so the window's count always shows.
    var boxes = win.bars.map(function (b, i) {
      var value = b.observed || i === n - 1 ? thousands(count(b)) : "-", mw = 14 + value.length * 7.5;
      return { value: value, left: Math.round(slot * (i + 0.5)) + 0.5 - mw / 2, width: mw, shown: true };
    });
    for (var j = n - 2, edge = boxes[n - 1].left; j >= 0; j--) {
      boxes[j].shown = boxes[j].left + boxes[j].width + 2 <= edge;
      if (boxes[j].shown) edge = boxes[j].left;
    }
    win.bars.forEach(function (b, i) {
      var cx = Math.round(slot * (i + 0.5)) + 0.5, x = cx - bw / 2, last = i === n - 1, cls = "bar";
      if (last) cls += " " + kind;
      else if (!b.observed) cls += " missing";
      else if (!b.ordinary) cls += " other";
      var known = b.observed || last, yy = known ? y(count(b)) : top + (base - top) / 2;
      missing = missing || !known;
      node.appendChild(svg("line", { "class": "guide", x1: cx, x2: cx, y1: 30, y2: base }));
      var box = boxes[i];
      if (box.shown) {
        node.appendChild(svg("rect", { "class": last ? "marker now" : "marker", x: box.left, y: 6.5, width: box.width, height: 20 }));
        node.appendChild(svg("text", { "class": "marker-text", x: cx, y: 20.5, "text-anchor": "middle" }, box.value));
      }
      node.appendChild(svg("rect", { "class": cls, x: x, y: yy, width: bw, height: Math.max(base - yy, 1) }));
      if ((n - 1 - i) % every === 0) node.appendChild(svg("text", { "class": "axis", x: cx, y: h - 4, "text-anchor": "middle" }, b.label));
    });
    node.appendChild(svg("line", { "class": "line threshold", x1: 0, x2: plot, y1: y(rule.surge_threshold), y2: y(rule.surge_threshold) }));
    if (rule.usual != null) node.appendChild(svg("line", { "class": "line usual", x1: 0, x2: plot, y1: y(rule.usual), y2: y(rule.usual) }));
    show("legend-missing", missing);
  }

  // stepLabels keep the label of each step before it happens.
  var stepLabels = {};
  stepNames.forEach(function (n) { stepLabels[n] = el(n + "-label").textContent; });

  // renderChips lists the evidence IDs of the queries, oldest first. Each
  // links to its row on the case page.
  function renderChips(list, c) {
    while (list.firstChild) list.removeChild(list.firstChild);
    var queries = c ? c.investigator.queries.filter(function (q) { return q.evidence_id; }) : [];
    if (queries.length === 0) {
      var none = list.appendChild(document.createElement("li"));
      none.className = "chip-none";
      none.textContent = c ? "None yet." : "";
      return;
    }
    queries.forEach(function (q) {
      var a = document.createElement("a");
      a.className = "chip";
      a.href = c.link + "#" + q.evidence_id;
      a.title = (q.label || q.tool) + ", " + (q.status || "no status") + ", " + clock(q.at) + " UTC";
      a.textContent = q.evidence_id;
      list.appendChild(document.createElement("li")).appendChild(a);
    });
  }

  // tick writes the time left on a held page, in minutes and seconds.
  function tick() {
    if (!hold) return;
    var left = hold.until - (hold.server + Date.now() - hold.local);
    var s = Math.max(0, Math.ceil(left / 1000));
    var mmss = Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
    text("hold", hold.text + " " + mmss + " left.");
    text("hold-short", mmss + " left");
  }

  // renderSteps fills the case timeline. Every step keeps its row, so a
  // step that happens fills in its place and nothing moves.
  function renderSteps(c, updatedAt) {
    var byName = {};
    ((c && c.steps) || []).forEach(function (s) { byName[s.name] = s; });
    hold = null;
    stepNames.forEach(function (n) {
      var s = byName[n] || { state: "pending", tone: "plain", label: stepLabels[n], text: "", short: "-" };
      if (!c && n === "surge") s.text = "No case is open. The detector opens one when a window passes the surge line.";
      var li = el("step-" + n), at = el(n + "-at");
      li.setAttribute("data-state", s.state);
      li.setAttribute("data-tone", s.tone);
      li.setAttribute("data-wait", s.state === "active" && s.until ? "true" : "false");
      state("step-" + n, s.state);
      text(n + "-label", s.label);
      text(n + "-short", s.short);
      at.textContent = s.at ? clock(s.at) : "";
      if (s.at) at.setAttribute("datetime", s.at);
      else at.removeAttribute("datetime");
      if (n === "evidence") {
        el("queries").setAttribute("aria-label", s.text ? "Evidence queries. " + s.text : "Evidence queries");
      } else if (n === "check") {
        text("check", s.text);
        text("coverage", c && c.check && c.check.answered ? "Coverage " + c.check.coverage + "." : "");
      } else {
        text(n, s.text);
      }
      if (n === "hold" && s.state === "active" && s.until) {
        hold = { until: Date.parse(s.until), server: Date.parse(updatedAt), local: Date.now(), text: s.text };
      }
    });
    renderChips(el("queries"), c);
    tick();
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
      // Before the first call of the current attempt, the investigator is
      // only dispatched, as the case page says too.
      if (c.state === "investigating" && c.investigation && c.investigation.state === "dispatched") {
        s = ["neutral", "progress", "Investigator dispatched"];
      }
    }
    pill.className = "pill tone-" + s[0];
    pill.setAttribute("data-tone", c ? s[0] : "none");
    pill.setAttribute("data-icon", s[1]);
    text("live-pill-text", s[2]);
  }

  // renderCount fills the count block from a window, or from the case.
  function renderCount(count, win, usual) {
    text("count", thousands(count));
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
      text("pin-count", thousands(c.unexplained));
      text("pin-text", c.unexplained === 1 ? "unexplained request" : "unexplained requests");
    } else {
      band.setAttribute("data-tone", "open");
      text("pin-count", "");
      text("pin-text", c.title + ".");
    }
  }

  // renderInvestigation fills the investigation region. Once a case has a
  // job, the region takes the main space and the chart shrinks.
  function renderInvestigation(c, updatedAt) {
    var inv = c ? c.investigation : null;
    document.body.classList.toggle("has-investigation", !!inv);
    show("investigation", !!inv);
    nwInvestigation.render(el("investigation"), inv, c ? c.link : "", updatedAt);
    nwInvestigation.attrs(el("investigation"), inv);
    nwInvestigation.attrs(el("live"), inv);
  }

  function render(v) {
    text("name", v.name || "Live");
    text("operation", v.operation);
    state("updated", v.updated_at);
    text("clock", v.updated_at.slice(0, 10) + " " + v.updated_at.slice(11, 16) + " UTC");
    el("clock").setAttribute("datetime", v.updated_at);
    // The update line follows every answer, also one without a live
    // section, so the green dot never stands beside "Waiting".
    text("updated", v.updated_text);
    if (!v.configured) {
      text("setup", v.setup);
      show("setup", true);
      show("data", false);
      state("window", "none");
      state("refused", 0);
      renderInvestigation(null, v.updated_at);
      nwContainment.render(null, null);
      return;
    }
    show("setup", false);
    show("data", true);
    var c = v.case, win = v.window, closed = v.closed;
    // A case of failed sign-ins is not about the followed key, so the head
    // names the failed sign-ins and their operation instead.
    var signIn = !!(c && c.window && c.window.sign_in);
    if (c && c.name) {
      text("name", c.name);
      text("operation", c.operation);
    }
    el("bars").setAttribute("aria-label", signIn ? "Failed sign-ins in the case window and in the same window of earlier periods"
      : "Successful requests in this window and in the same window of earlier periods");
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
    renderSteps(c, v.updated_at);
    renderInvestigation(c, v.updated_at);
    nwContainment.render(c ? c.containment : null, c ? c.case_id : null);
    var refused = v.refused;
    text("refused", refused ? refused.text : "");
    state("refused", refused ? refused.requests : 0);
    if (c) {
      renderCount(c.observed, c.window || {}, c.count_text);
      if (!signIn) text("now", "Now: " + thousands(win.requests) + " " + win.label + ".");
      front = c.window;
    } else {
      renderCount(front.requests, front, front.baseline.usual_text);
      if (front === closed) {
        text("closed", closed.evaluates_text);
        text("now", "Now: " + thousands(win.requests) + " " + win.label + ".");
      } else if (closed) {
        text("closed", thousands(closed.requests) + " " + closed.label + ". " + closed.evaluates_text);
      }
    }
    state("window", (front || win).state);
    drawn = { win: front, kind: !c ? "now" : c.unexplained === 0 ? "explained" : "case" };
    drawBars(el("bars"), drawn.win, drawn.kind);
    text("feed", v.feed_state.text);
    var rule = (front || win).baseline, impaired = win.baseline.impaired;
    text("baseline", impaired ? rule.text + " The last evaluated window is impaired: " + impaired + "." : rule.text);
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
    tick();
    nwInvestigation.tick();
  }, 1000);
  // The chart scales with its box, so a resized window redraws it at once.
  window.addEventListener("resize", function () {
    if (drawn) drawBars(el("bars"), drawn.win, drawn.kind);
  });
  poll();
})();
