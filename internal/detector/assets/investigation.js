// The investigation region of the live page and the case page. The detector
// serves this script in front of each page's own script. It builds the
// region from the investigation in the page's JSON, with textContent only,
// so no value becomes markup. It rebuilds the region only when the JSON
// changes. The countdown of a held page ticks every second from the detector's
// clock at the last update, so a skewed browser clock does not change it.
"use strict";

var nwInvestigation = (function () {
  var svgNS = "http://www.w3.org/2000/svg";
  // clock maps the browser's time to the detector's: the detector's time at the
  // last update, and the browser's time when it arrived.
  var clock = null;
  // drawn holds the JSON that each region shows, by the region's ID.
  var drawn = {};
  // revealed holds the reveal state of each response pattern that the page
  // has shown, by case and evidence ID: dots while the bars wait, then
  // full. A rebuilt region takes its state from here, so a refresh never
  // plays the reveal again.
  var revealed = {}, revealDelay = 1500;
  // chart is the pattern that the page draws now and its SVG. sizer draws
  // it again when the size of its box changes.
  var chart = null, sizer = null;
  var outcomes = { ok: "Answered", partial: "Partial answer", missing: "No evidence", failed: "Failed", other: "Another window" };

  function make(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = String(text);
    return n;
  }
  // icon returns a symbol of the page's icon set, or for working the
  // turning ring that marks work that runs now, as the server's icon does.
  function icon(name) {
    if (name === "working") {
      var ring = make("span", "spin");
      ring.setAttribute("aria-hidden", "true");
      return ring;
    }
    var svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    var use = document.createElementNS(svgNS, "use");
    use.setAttribute("href", "#i-" + name);
    svg.appendChild(use);
    return svg;
  }
  function hhmmss(iso) { return new Date(iso).toISOString().slice(11, 19); }
  // count writes a count for a person, with a comma between groups of
  // three digits, such as 2,844, as the detector writes counts in its texts.
  function count(n) { return typeof n === "number" ? n.toLocaleString("en-US") : n; }
  function callIcon(result) { return result === "ok" ? "check" : result === "failed" ? "x-circle" : "gap"; }
  // holdIcon is the symbol of a hold's state, as InvestigationHold.Icon
  // picks it: the ring while the detector checks, the clock until a deadline.
  var holdIcons = { checking: "working", held: "clock", released: "send", not_held: "send", dropped: "check-circle" };
  function holdIcon(state) { return holdIcons[state] || "circle"; }

  // label puts a text and an optional Sprite name, set as data, in node.
  function label(node, text, sprite) {
    node.appendChild(document.createTextNode(text));
    if (sprite) {
      node.appendChild(document.createTextNode(" "));
      node.appendChild(make("span", "data inv-sprite", sprite));
    }
    return node;
  }

  function row(id, iconName, labelNode, value) {
    var li = make("li", "inv-row");
    li.id = id;
    var mark = make("span", "inv-icon");
    mark.appendChild(icon(iconName));
    li.appendChild(mark);
    li.appendChild(labelNode);
    if (value) li.appendChild(value);
    return li;
  }

  function ref(base, id) {
    var a = make("a", "ref", id);
    a.href = base + "#" + id;
    return a;
  }

  function withID(node, id) {
    node.id = id;
    return node;
  }

  // head leads with the case's question. On the live page, base links the
  // case, because the full stage hides the band that holds its link.
  function head(inv, base) {
    var h = withID(make("header", "inv-head"), "inv-head");
    var ask = make("div", "inv-ask");
    ask.appendChild(withID(make("p", "inv-question", inv.question), "inv-question"));
    ask.appendChild(withID(make("p", "inv-title", inv.detector), "inv-title"));
    var st = make("div", "inv-state"), pill = withID(make("span", "pill tone-" + inv.status_tone, inv.status_label), "inv-status");
    pill.setAttribute("data-status", inv.state);
    st.appendChild(pill);
    st.appendChild(withID(make("p", "inv-usual", inv.head.usual_text), "inv-usual"));
    if (base) {
      var open = withID(make("a", "inv-open", "Open the case"), "inv-open");
      open.href = base;
      st.appendChild(open);
    }
    h.appendChild(ask);
    h.appendChild(st);
    return h;
  }

  function rows(inv) {
    var ul = make("ul", "inv-rows");
    var hold = inv.hold, value = withID(make("span", "inv-value data", hold.text), "inv-countdown");
    if (hold.until) value.setAttribute("data-until", hold.until);
    var h = row("inv-hold", holdIcon(hold.state), make("span", "inv-label", hold.label), value);
    h.setAttribute("data-hold", hold.state);
    ul.appendChild(h);
    var model = withID(make("span", "inv-value", inv.model ? inv.model_name : inv.runner_text), "inv-model");
    if (inv.model) model.title = inv.model;
    ul.appendChild(row("inv-runner", "search", label(make("span", "inv-label"), inv.runner, inv.sprite), model));
    var p = inv.page;
    if (p && !inv.handoff && p.state !== "none" && p.state !== "held") {
      var pr = row("inv-page", "send", label(make("span", "inv-label"), p.text, p.sprite));
      pr.setAttribute("data-page", p.state);
      pr.setAttribute("data-tone", p.tone);
      ul.appendChild(pr);
    }
    return ul;
  }

  // rule says what the detector's fixed rule does with the held page. While
  // the detector checks for job history, the hold row above shows the work,
  // so the rule shows the hollow circle of a wait.
  function rule(r) {
    var p = withID(make("p", "inv-rule"), "inv-rule");
    p.setAttribute("data-rule", r.state);
    p.appendChild(icon(r.state === "held" ? "clock" : r.state === "checking" ? "circle"
      : r.state === "released" || r.state === "no_job_source" ? "send" : "check-circle"));
    p.appendChild(make("span", null, r.text));
    return p;
  }

  function call(c, base) {
    var item = make("li", "inv-call"), mark = make("span", "inv-call-icon"), body = make("div", "inv-call-body");
    item.setAttribute("data-tool", c.tool);
    item.setAttribute("data-origin", c.origin);
    item.setAttribute("data-result", c.result);
    if (c.finding) item.setAttribute("data-finding", "true");
    mark.appendChild(icon(callIcon(c.result)));
    // The evidence ID follows the question it answers, as the template
    // writes it, and a tag comes last.
    var q = make("p", "inv-call-q", c.question);
    if (c.evidence_id) {
      q.appendChild(document.createTextNode(" "));
      q.appendChild(ref(base, c.evidence_id));
    }
    if (c.origin === "chosen") {
      q.appendChild(document.createTextNode(" "));
      q.appendChild(make("span", "inv-chosen", "Chosen"));
    }
    body.appendChild(q);
    if (c.finding) body.appendChild(make("p", "inv-call-finding", c.finding));
    item.appendChild(mark);
    item.appendChild(body);
    return item;
  }

  function calls(inv, base) {
    var box = withID(make("div", "inv-calls"), "inv-calls");
    var ol = make("ol", "inv-batches");
    inv.batches.forEach(function (b) {
      var li = make("li", "inv-batch"), top = make("p", "inv-batch-head"), at = make("time", "inv-batch-at", hhmmss(b.at));
      var ul = make("ul", "inv-batch-calls");
      li.setAttribute("data-kind", b.kind);
      if (b.turn) li.setAttribute("data-turn", b.turn);
      if (b.earlier) li.setAttribute("data-earlier", "true");
      at.setAttribute("datetime", b.at);
      top.appendChild(make("span", "inv-batch-title", b.heading));
      top.appendChild(at);
      b.calls.forEach(function (c) { ul.appendChild(call(c, base)); });
      li.appendChild(top);
      li.appendChild(ul);
      ol.appendChild(li);
    });
    box.appendChild(ol);
    return box;
  }

  function pending(inv) {
    var p = withID(make("p", "inv-pending"), "inv-pending");
    p.appendChild(icon(inv.pending_icon || "working"));
    p.appendChild(make("span", null, inv.pending));
    return p;
  }

  // topics builds the findings by topic. On the live view, base links the
  // case page, which shows every topic.
  function topics(inv, base) {
    var box = withID(make("div", "inv-topics"), "inv-topics"), dl = make("dl", "topics");
    box.appendChild(make("p", "inv-sub", "Findings"));
    if (!inv.topics.length) {
      box.appendChild(make("p", "inv-none", "No finding yet."));
      return box;
    }
    inv.topics.forEach(function (t) {
      var d = withID(make("div", "topic"), t.id), dd = make("dd");
      d.setAttribute("data-tone", t.tone);
      dd.appendChild(make("span", "topic-verdict", t.verdict));
      if (t.text) {
        dd.appendChild(document.createTextNode(" "));
        dd.appendChild(make("span", "topic-detail", t.text));
      }
      d.appendChild(make("dt", null, t.topic));
      d.appendChild(dd);
      dl.appendChild(d);
    });
    box.appendChild(dl);
    if (base != null) box.appendChild(more("topics-more", base + "#inv-topics"));
    return box;
  }

  // more is the line below a findings list on the live view. It names the
  // items that the column leaves out and links the list on the case page.
  // fit fills it.
  function more(id, href) {
    var p = withID(make("p", "inv-more"), id), a = make("a", null, "see the case");
    a.href = href;
    p.appendChild(make("span"));
    p.appendChild(a);
    p.hidden = true;
    return p;
  }

  // moreWords names the items that each line counts.
  var moreWords = { "topics-more": ["finding", "findings"], "tree-more": ["session followed", "sessions followed"] };

  // fit keeps the lead finding whole, then counts what each findings list
  // leaves out. The lead finding is the branch of the session to review.
  // Without one, it is the first finding by topic, or else a followed
  // session that used an operation new for its account. While it does not
  // show whole, fit asks the region to drop one more part that matters
  // less, and counts again. data-pin on the region's body holds the number
  // of parts. The stylesheet drops them where they sit above the lead
  // finding.
  function fit() {
    var lead = document.querySelector("#inv-tree .tree-branch[data-review='true']") || document.querySelector("#inv-topics .topic") ||
      document.querySelector("#inv-sessions .ss-follow .ss-branch[data-new='true']");
    var body = lead && lead.closest(".inv-body");
    if (body) body.removeAttribute("data-pin");
    tally();
    for (var pin = 1; lead && !shows(lead) && pin <= pinParts; pin++) {
      body.setAttribute("data-pin", pin);
      tally();
    }
  }

  var pinParts = 4;

  // shows reports whether item shows whole in the box that holds it. It
  // must start in the column that shows and end above the box's bottom
  // edge. An item that the layout does not draw at all needs no room.
  function shows(item) {
    if (!item.getClientRects().length) return true;
    var box = item.parentNode;
    while (getComputedStyle(box).display === "contents") box = box.parentNode;
    var b = box.getBoundingClientRect(), r = item.getBoundingClientRect();
    return r.left < b.right - 1 && r.bottom <= b.bottom + 1;
  }

  // tally counts the items of each findings list that the live view leaves
  // out: an item that wraps to the column that the overflow hides, and one
  // that a short window hides. The line below the list names them, so no
  // finding drops out without a word. It counts without the line first,
  // because the line takes room that a last item may need.
  function tally() {
    Object.keys(moreWords).forEach(function (id) {
      var line = document.getElementById(id), list = line && line.previousElementSibling, w = moreWords[id];
      if (!list) return;
      line.hidden = true;
      var n = left(list);
      if (n === 0) return;
      line.hidden = false;
      n = left(list);
      line.firstChild.textContent = n + " more " + (n === 1 ? w[0] : w[1]) + " - ";
    });
  }

  // left counts the items of list that do not show.
  function left(list) {
    var edge = list.getBoundingClientRect().right - 1, n = 0;
    Array.prototype.forEach.call(list.children, function (item) {
      var r = item.getClientRects();
      if (!r.length || r[0].left >= edge) n++;
    });
    return n;
  }

  // watchFit runs fit now, once more when the current update is done,
  // because the live page draws the containment card above the region
  // after the region, and again before the next paint whenever the column
  // of a findings list or one of its items changes size, such as when the
  // window or a font changes. It watches the column and not the list,
  // because the line that fit shows or hides changes the size of the
  // list, and a change inside the callback would only wait for the next
  // frame.
  var fitter = null;
  function watchFit() {
    if (fitter) fitter.disconnect();
    fit();
    setTimeout(fit, 0);
    if (!window.ResizeObserver) return;
    fitter = fitter || new ResizeObserver(fit);
    Object.keys(moreWords).forEach(function (id) {
      var line = document.getElementById(id), list = line && line.previousElementSibling;
      if (!list) return;
      fitter.observe(line.parentNode);
      Array.prototype.forEach.call(list.children, function (item) { fitter.observe(item); });
    });
  }

  function line(id, iconName, node) {
    var p = withID(make("p", "handoff-line"), id);
    p.appendChild(icon(iconName));
    p.appendChild(node);
    return p;
  }

  // part is a labelled part of the handoff.
  function part(id, cls, title, node) {
    var d = withID(make("div", cls), id);
    d.appendChild(make("p", "handoff-label", title));
    d.appendChild(node);
    return d;
  }

  // detectorFound lists what the detector found itself when it checked a
  // sign-in answer: the session coverage when it is not complete, and its
  // own unknowns. No model wrote them.
  function detectorFound(h, found) {
    var box = withID(make("div", "handoff-detector"), "handoff-detector"), ul = make("ul", "detector-found");
    box.setAttribute("data-unknowns", found.length);
    function item(id, code, text) {
      var li = withID(make("li"), id);
      li.setAttribute("data-code", code);
      li.appendChild(icon("gap"));
      li.appendChild(make("span", null, text));
      ul.appendChild(li);
    }
    if (h.coverage) item("handoff-coverage", "session_coverage", h.coverage);
    found.forEach(function (u, i) { item("handoff-detector-" + (i + 1), u.code, u.text); });
    box.appendChild(make("p", "handoff-label", "The detector found"));
    box.appendChild(ul);
    box.appendChild(make("p", "detector-words", h.detector_words));
    return box;
  }

  function handoff(inv, base) {
    var h = inv.handoff, box = withID(make("div", "handoff"), "handoff");
    box.setAttribute("data-handoff", h.state);
    box.setAttribute("data-tone", h.tone);
    var top = make("div", "handoff-top");
    top.appendChild(make("p", "handoff-title", h.title));
    top.appendChild(withID(make("span", "pill tone-" + h.tone, h.assessment_label), "handoff-assessment"));
    box.appendChild(top);
    if (h.summary) box.appendChild(withID(make("p", "handoff-sentence", h.summary), "handoff-summary"));
    if (h.sentence) box.appendChild(withID(make("p", "handoff-sentence", h.sentence), "handoff-sentence"));
    if (h.limit) box.appendChild(withID(make("p", "handoff-limit", h.limit), "handoff-limit"));
    var found = h.detector_unknowns || [];
    if (found.length || h.coverage) box.appendChild(detectorFound(h, found));
    if (h.pattern) box.appendChild(withID(make("p", "handoff-pattern", h.pattern), "handoff-pattern"));
    var dl = withID(make("dl", "handoff-counts"), "handoff-counts");
    h.counts.forEach(function (c) {
      var d = withID(make("div", "hc tone-" + c.tone), c.id);
      d.appendChild(make("dt", null, c.label));
      d.appendChild(make("dd", "data", count(c.value)));
      dl.appendChild(d);
    });
    box.appendChild(dl);
    if (h.action_label) {
      var rec = make("div", "handoff-rec");
      rec.appendChild(make("p", "handoff-label", "Recommendation"));
      rec.appendChild(withID(make("p", "handoff-action", h.action_label), "handoff-action"));
      box.appendChild(rec);
    }
    if (h.hypotheses.length) {
      var ol = make("ol");
      h.hypotheses.forEach(function (x) {
        var li = make("li", "hyp"), status = make("span", "hyp-status", x.status_label), cites = make("span", "cites");
        status.setAttribute("data-status", x.status);
        status.setAttribute("data-tone", x.tone);
        x.evidence.forEach(function (id) {
          cites.appendChild(ref(base, id));
          cites.appendChild(document.createTextNode(" "));
        });
        var text = make("span", "hyp-text", x.text + " ");
        text.appendChild(cites);
        li.appendChild(status);
        li.appendChild(text);
        ol.appendChild(li);
      });
      box.appendChild(part("handoff-hypotheses", "handoff-hyps", "Competing explanations", ol));
    }
    if (h.unknown) {
      box.appendChild(part("handoff-unknown", "handoff-unknown", "What we still don't know", make("p", "handoff-unknown-text", h.unknown)));
    }
    if (h.hypotheses.length || h.unknown) box.appendChild(make("p", "handoff-words", h.words));
    if (h.differs) {
      var differs = line("handoff-differs", "gap", make("span", null, h.differs));
      differs.setAttribute("data-tone", "gap");
      box.appendChild(differs);
    }
    var checked = line("handoff-checked", "check-circle", make("span", null, h.checked));
    checked.setAttribute("data-tone", h.checked_tone);
    box.appendChild(checked);
    var p = inv.page;
    if (p) {
      var pl = line("handoff-page", "send", label(make("span"), p.text, p.sprite));
      pl.setAttribute("data-page", p.state);
      pl.setAttribute("data-tone", p.tone);
      box.appendChild(pl);
    }
    return box;
  }

  function notes(inv) {
    var ul = withID(make("ul", "inv-notes"), "inv-notes");
    inv.notes.forEach(function (n) {
      var li = make("li");
      li.setAttribute("data-tone", n.tone);
      li.appendChild(icon(n.tone === "healthy" ? "check-circle" : "gap"));
      li.appendChild(make("span", null, n.text));
      ul.appendChild(li);
    });
    return ul;
  }

  function svgNode(name, attrs, text) {
    var n = document.createElementNS(svgNS, name);
    Object.keys(attrs).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text != null) n.textContent = String(text);
    return n;
  }

  function recordsPer(rows) { return count(rows) + (rows === 1 ? " record" : " records") + " per response"; }

  // tickLabel writes an offset as :15 in a window of a minute or less, and
  // as 2:30 in a longer one.
  function tickLabel(s, interval) {
    s = Math.round(s);
    if (interval <= 60) return ":" + String(s).padStart(2, "0");
    return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
  }

  // reveal shows the dots of a new pattern first and adds its bars after
  // revealDelay, on whichever region shows the pattern by then.
  function reveal(key, id) {
    revealed[key] = "dots";
    setTimeout(function () {
      revealed[key] = "full";
      var n = document.getElementById("inv-pattern");
      if (n && n.getAttribute("data-evidence") === id) n.setAttribute("data-pattern", "full");
    }, revealDelay);
  }

  // patternBlock builds the response pattern of the case: a header, the
  // chart, which draw fills once the region is in the page, and the
  // pattern's fixed text. Without a pattern it is an empty, hidden node
  // whose data-pattern says none.
  function patternBlock(inv, base) {
    var p = inv.pattern;
    if (!p) {
      var none = withID(make("div"), "inv-pattern");
      none.setAttribute("data-pattern", "none");
      none.hidden = true;
      return none;
    }
    var key = base + "|" + p.evidence_id;
    if (!revealed[key]) reveal(key, p.evidence_id);
    var box = withID(make("section", "inv-pattern"), "inv-pattern");
    box.setAttribute("aria-label", "Response pattern");
    box.setAttribute("data-pattern", revealed[key]);
    box.setAttribute("data-evidence", p.evidence_id);
    box.setAttribute("data-verified", p.verified ? "true" : "false");
    box.setAttribute("data-partial", p.partial ? "true" : "false");

    var top = make("header", "pat-head"), title = make("p", "pat-title", "Response pattern"), meta = make("ul", "pat-meta");
    var chosen = inv.batches.some(function (b) {
      return b.calls.some(function (c) { return c.evidence_id === p.evidence_id && c.origin === "chosen"; });
    });
    if (chosen) {
      title.appendChild(document.createTextNode(" "));
      title.appendChild(make("span", "inv-chosen", "Chosen by the investigator"));
    }
    // A time takes a word as its label, as the case page's metadata does:
    // the clock icon marks a wait until a known time, and nothing else.
    function item(mark, text) {
      var li = make("li");
      li.appendChild(mark);
      li.appendChild(make("span", "data", text));
      meta.appendChild(li);
    }
    if (p.credential) item(icon("key"), p.credential);
    if (p.operation) item(icon("route"), p.operation);
    var at = Date.parse(p.window_start);
    if (at > 0) item(make("span", "meta-key", "Window from"), new Date(at).toISOString().slice(11, 16) + " UTC");
    top.appendChild(title);
    top.appendChild(meta);
    box.appendChild(top);

    var plot = make("div", "pat-plot"), svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("class", "pat-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", p.text);
    plot.appendChild(svg);
    box.appendChild(plot);
    box.appendChild(withID(make("p", "pat-summary", p.text), "inv-pattern-summary"));
    if (p.partial) {
      var gap = make("p", "pat-partial");
      gap.appendChild(icon("gap"));
      gap.appendChild(make("span", null, p.partial_text));
      box.appendChild(gap);
    }
    var bucket = p.bucket_seconds === 1 ? "one second" : p.bucket_seconds + " seconds";
    box.appendChild(make("p", "pat-key", "Each dot is one response. Each bar counts responses in " + bucket + "."));
    return box;
  }

  // drawChart draws the pattern p in svg at the size of its box. Two rows
  // share one time axis: the earlier window's regular responses as dots,
  // and this window's regular responses as dots above its new responses,
  // which stand as bars per bucket. Dots inside the span of the new
  // responses get a ring. A wide box names each lane in a column on the
  // left; a narrow one names it above the lane. Every number comes from
  // the pattern. The new responses, their span and the rings carry the
  // class pat-new, which the reveal shows last.
  function drawChart(svg, p) {
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    var w = svg.clientWidth, h = svg.clientHeight;
    if (w < 160 || h < 80) return;
    svg.setAttribute("viewBox", "0 0 " + w + " " + h);
    var interval = p.interval_seconds, bucket = p.bucket_seconds, minute = interval === 60;
    var fs = Math.round(Math.max(12, Math.min(22, h / 22, w / 64))), cap = Math.max(11, Math.round(fs * 0.86));
    var r = Math.max(3.5, Math.min(8, fs * 0.36)), ring = r + Math.max(3, r * 0.6);
    var rows = [minute ? "Earlier comparable minute" : "Earlier comparable window", minute ? "This minute" : "This window"];
    var regular = p.regular_rows == null ? "No response with a row count" : recordsPer(p.regular_rows);
    var fresh = p.new_rows == null ? "No new response size" : recordsPer(p.new_rows);
    // The marks join the page before they are placed, so their labels can
    // be measured.
    var g = svg.appendChild(svgNode("g", {})), news = svgNode("g", { "class": "pat-new" });

    function text(cls, x, y, size, s, anchor) {
      var t = svgNode("text", { "class": cls, x: x, y: y, "font-size": size }, s);
      if (anchor) t.setAttribute("text-anchor", anchor);
      return t;
    }
    // label puts a lane's name and its rows per response in one line.
    function label(x, y, name, rows) {
      var t = text("pat-label", x, y, fs, null);
      t.appendChild(svgNode("tspan", { "class": "pat-row" }, name));
      t.appendChild(svgNode("tspan", { "class": "pat-cap", dx: Math.round(fs * 0.6), "font-size": cap }, rows));
      return t;
    }

    // A wide box names its lanes in a column on the left, as wide as the
    // longest name. When the names take more than a third of the box, they
    // go above the lanes instead.
    var names = [], column = 0;
    if (w >= 560) {
      [[rows[0], fs, "pat-row"], [regular, cap, "pat-cap"], [rows[1], fs, "pat-row"], [regular, cap, "pat-cap"],
        [fresh, cap, "pat-cap"]].forEach(function (n) {
        names.push(g.appendChild(text(n[2], 0, 0, n[1], n[0])));
      });
      names.forEach(function (t) { column = Math.max(column, t.getComputedTextLength() + fs * 2); });
      if (column > w * 0.36) {
        names.forEach(function (t) { g.removeChild(t); });
        names = [];
        column = 0;
      }
    }
    var wide = column > 0;
    var x0 = wide ? column : Math.round(fs * 1.3), x1 = w - Math.round(Math.max(fs * 1.3, ring + 2));
    function X(s) { return x0 + (x1 - x0) * s / interval; }

    var capH = wide ? 0 : Math.round(fs * 1.5), lane = Math.round(Math.max(ring * 2 + 6, wide ? fs * 2.6 : fs * 1.2, h * 0.14));
    var sep = Math.round(fs * 0.9), above = Math.round(fs * 1.6), axisH = Math.round(fs * 1.9), axisY = h - axisH;
    // A short box gives up the room around the lanes before the bars lose
    // theirs.
    if (axisY - 2 - 2 * (capH + lane) - sep - above < fs * 3) {
      capH = wide ? 0 : Math.round(fs * 1.3);
      // The names beside a lane take two lines.
      lane = Math.round(Math.max(ring * 2 + 4, wide ? fs * 2.1 : 0));
      sep = Math.round(fs * 0.5);
      above = Math.round(fs * 1.2);
    }
    // A box too short for both rows keeps this window's row only.
    var both = axisY - 2 - 2 * (capH + lane) - sep - above >= fs * 2;
    var y1 = 2 + capH + lane / 2, ys = y1 + lane / 2 + sep / 2, y2 = both ? ys + sep / 2 + capH + lane / 2 : y1;
    var barTop = y2 + lane / 2 + above;
    if (!both && wide) {
      g.removeChild(names[0]);
      g.removeChild(names[1]);
    }

    for (var k = 0; k <= 4; k++) {
      var tx = X(interval * k / 4);
      g.appendChild(svgNode("line", { "class": "pat-guide", x1: tx, x2: tx, y1: y1 - lane / 2, y2: axisY }));
      g.appendChild(svgNode("line", { "class": "pat-tick", x1: tx, x2: tx, y1: axisY, y2: axisY + Math.round(fs * 0.35) }));
      g.appendChild(text("pat-axis", tx, axisY + Math.round(fs * 1.4), cap, tickLabel(interval * k / 4, interval), "middle"));
    }
    if (both) g.appendChild(svgNode("line", { "class": "pat-sep", x1: 0, x2: w, y1: ys, y2: ys }));
    g.appendChild(svgNode("line", { "class": "pat-base", x1: x0, x2: x1, y1: axisY, y2: axisY }));

    var first = p.counts.new_first_offset, last = p.counts.new_last_offset;
    if (first != null && last != null) {
      news.appendChild(svgNode("rect", { "class": "pat-span", x: X(first), y: y2 - lane / 2, width: X(last + bucket) - X(first),
        height: axisY - (y2 - lane / 2) }));
    }
    g.appendChild(news);

    // dots draws one dot per offset on the lane at y. Dots of the same
    // second stack, so each response stays countable. ringed lists the
    // offsets whose dots get a ring.
    function dots(list, y, ringed) {
      g.appendChild(svgNode("line", { "class": list.length ? "pat-lane" : "pat-lane empty", x1: x0, x2: x1, y1: y, y2: y }));
      var per = {}, seen = {};
      list.forEach(function (s) { per[s] = (per[s] || 0) + 1; });
      list.forEach(function (s) {
        var i = seen[s] = (seen[s] || 0) + 1, cx = X(s + 0.5), cy = y + (i - 1 - (per[s] - 1) / 2) * (r * 2 + 1.5);
        if (ringed.indexOf(s) >= 0) news.appendChild(svgNode("circle", { "class": "pat-ring", cx: cx, cy: cy, r: ring }));
        g.appendChild(svgNode("circle", { "class": "pat-dot", cx: cx, cy: cy, r: r }));
      });
    }
    if (both) dots(p.earlier_regular || [], y1, []);
    dots(p.current_regular || [], y2, p.counts.regular_in_new_span_offsets || []);

    // Bars scale to the busiest bucket. Its count stands above the bars
    // that reach it.
    var bars = p.new_per_second || [], most = 0, peak = [], bw = Math.max(1, (X(bucket) - X(0)) * 0.72);
    bars.forEach(function (b) { most = Math.max(most, b[1]); });
    bars.forEach(function (b) {
      var cx = (X(b[0]) + X(b[0] + bucket)) / 2, bh = Math.max(1, (axisY - barTop) * b[1] / most);
      news.appendChild(svgNode("rect", { "class": "pat-bar", x: cx - bw / 2, y: axisY - bh, width: bw, height: bh }));
      if (b[1] === most) peak.push(cx);
    });
    if (peak.length) {
      var unit = bucket === 1 ? " per second" : " per " + bucket + " seconds";
      news.appendChild(text("pat-max", (peak[0] + peak[peak.length - 1]) / 2, barTop - Math.round(fs * 0.45), cap,
        wide ? count(most) + unit : count(most), "middle"));
    }

    if (wide) {
      // Two lines for each dot lane, centered on it, and one level with
      // the top of the bars.
      [y1 - fs * 0.15, y1 + cap * 1.05, y2 - fs * 0.15, y2 + cap * 1.05, barTop + cap * 0.8].forEach(function (y, i) {
        names[i].setAttribute("y", Math.round(y));
      });
      news.appendChild(names[4]);
      return;
    }
    if (both) g.appendChild(label(0, Math.round(y1 - lane / 2 - fs * 0.45), rows[0], regular));
    g.appendChild(label(0, Math.round(y2 - lane / 2 - fs * 0.45), rows[1], regular));
    // The bars' name goes beside them where it fits, and else at the left.
    var b = news.appendChild(text("pat-cap", 0, Math.round((barTop + axisY) / 2 + cap * 0.35), cap, fresh));
    var bl = b.getComputedTextLength(), room = fs * 0.6;
    var from = X(first == null ? 0 : first), to = X(last == null ? 0 : last + bucket);
    if (to + room + bl <= w) b.setAttribute("x", Math.round(to + room));
    else if (from - room - bl >= 0) b.setAttribute("x", Math.round(from - room - bl));
  }

  // draw fills the chart of the region's pattern, and draws it again
  // whenever the size of its box changes.
  function draw(p) {
    var svg = document.querySelector("#inv-pattern .pat-svg");
    if (sizer) sizer.disconnect();
    chart = svg && p ? { svg: svg, p: p } : null;
    if (!chart) return;
    drawChart(svg, p);
    if (window.ResizeObserver) {
      sizer = sizer || new ResizeObserver(function () { if (chart) drawChart(chart.svg, chart.p); });
      sizer.observe(svg);
    }
  }

  // sessions builds the choice of a sign-in investigation: every listed
  // session as a mark in start order, with the line that says which ones
  // the list flagged and which had more than one request, then each
  // follow-up turn with one branch per followed session. A followed mark
  // keeps its place, so the marks that stay unexamined stay in view. The
  // live view shows what fits from the top. So there a turn lists first
  // the sessions that used an operation new for their account, and the
  // words on the choice follow the branches.
  function sessions(s, base, live) {
    var box = withID(make("div", "inv-sessions"), "inv-sessions");
    box.setAttribute("data-started", s.started);
    var first = withID(make("div", "ss-step"), "inv-sessions-started");
    first.appendChild(stepHead("Sessions started", s.at));
    var counts = make("p", "ss-counts");
    counts.appendChild(withID(make("span", "ss-started", s.started_text), "ss-started"));
    counts.appendChild(withID(make("span", "ss-limit", s.limit_text), "ss-limit"));
    counts.appendChild(ref(base, s.evidence_id));
    first.appendChild(counts);
    var marks = withID(make("ol", "ss-marks"), "session-marks");
    marks.setAttribute("aria-label", "Sessions in start order");
    s.marks.forEach(function (m) {
      var li = withID(make("li", "ss-mark"), "session-mark-" + m.position);
      li.setAttribute("data-position", m.position);
      li.setAttribute("data-followed", m.followed ? "true" : "false");
      li.setAttribute("data-new", m["new"] ? "true" : "false");
      li.setAttribute("data-session", m.session_ref);
      if (m.flagged) li.setAttribute("data-flagged", m.flagged);
      li.title = m.label;
      li.appendChild(make("span", "visually-hidden", m.label));
      marks.appendChild(li);
    });
    first.appendChild(marks);
    first.appendChild(withID(make("p", "ss-key", "Filled: followed by the investigator. Red: new for its account."), "ss-key"));
    if (s.when_listed) first.appendChild(withID(make("p", "ss-listed", s.when_listed), "ss-listed"));
    if (s.unlisted_text) first.appendChild(withID(make("p", "ss-unlisted", s.unlisted_text), "ss-unlisted"));
    box.appendChild(first);
    s.steps.forEach(function (st, i) {
      var step = withID(make("div", "ss-step ss-follow"), "inv-follow-" + i);
      if (st.turn) step.setAttribute("data-turn", st.turn);
      step.appendChild(stepHead(st.heading, st.at));
      var chosen = i === 0 && s.chosen ? withID(make("p", "ss-chosen", s.chosen), "ss-chosen") : null;
      if (chosen && !live) step.appendChild(chosen);
      var ul = make("ul", "ss-branches");
      (live ? newFirst(st.branches) : st.branches).forEach(function (b) {
        var li = withID(make("li", "ss-branch"), "follow-" + b.evidence_id), body = make("div", "ss-branch-body");
        li.setAttribute("data-position", b.position);
        li.setAttribute("data-session", b.session_ref);
        li.setAttribute("data-new", b["new"] ? "true" : "false");
        li.setAttribute("data-result", b.result);
        li.setAttribute("data-chosen", b.chosen ? "true" : "false");
        var pos = make("span", "ss-pos", b.position || "-");
        pos.setAttribute("aria-hidden", "true");
        li.appendChild(pos);
        var top = make("p", "ss-branch-head");
        if (b.account) top.appendChild(make("strong", "data", b.account));
        if (b.earlier) top.appendChild(make("span", "ss-earlier", b.earlier));
        if (b.evidence_id) top.appendChild(ref(base, b.evidence_id));
        if (b.chosen) top.appendChild(make("span", "inv-chosen", "Chosen"));
        body.appendChild(top);
        body.appendChild(make("p", "ss-branch-text", b.text));
        li.appendChild(body);
        ul.appendChild(li);
      });
      step.appendChild(ul);
      if (chosen && live) step.appendChild(chosen);
      if (i === 0 && s.by) {
        var by = withID(make("p", "ss-by"), "ss-by"), span = make("span");
        by.appendChild(icon("search"));
        span.appendChild(document.createTextNode(s.by));
        if (s.sprite) {
          span.appendChild(document.createTextNode(" "));
          span.appendChild(make("span", "data", s.sprite));
        }
        span.appendChild(document.createTextNode(". " + s.via));
        by.appendChild(span);
        step.appendChild(by);
      }
      box.appendChild(step);
    });
    return box;
  }

  function newFirst(branches) {
    return branches.filter(function (b) { return b["new"]; }).concat(branches.filter(function (b) { return !b["new"]; }));
  }

  function stepHead(title, at) {
    var top = make("p", "inv-batch-head"), t = make("time", "inv-batch-at", hhmmss(at));
    t.setAttribute("datetime", at);
    top.appendChild(make("span", "inv-batch-title", title));
    top.appendChild(t);
    return top;
  }

  // tree builds what the shown sign-in report found: one branch per
  // followed session, the session to review first, and for an operation
  // that was new for its account, its beats. What the app returned leads,
  // the operation follows as its detail, and the beat that the operation
  // was new for the account comes last. Only the live page shows it; the
  // case page shows the same tree in its findings.
  function tree(t, base) {
    var box = withID(make("div", "inv-topics inv-tree"), "inv-tree");
    box.appendChild(make("p", "inv-sub", "Findings"));
    box.appendChild(make("p", "tree-title", t.title));
    var ul = make("ul", "tree");
    t.branches.forEach(function (b, i) {
      var li = withID(make("li", "tree-branch"), "inv-branch-" + (i + 1)), top = make("p", "tree-head");
      li.setAttribute("data-session", b.session_ref);
      li.setAttribute("data-review", b.review ? "true" : "false");
      if (b.position) li.setAttribute("data-position", b.position);
      top.appendChild(make("strong", "data", b.account));
      top.appendChild(make("span", "tree-earlier", b.earlier));
      var cites = top.appendChild(make("span", "cites"));
      b.evidence.forEach(function (id, i) {
        if (i) cites.appendChild(document.createTextNode(" "));
        cites.appendChild(ref(base, id));
      });
      if (b.review) top.appendChild(make("span", "tree-review", "Session to review"));
      li.appendChild(top);
      b["new"].forEach(function (n) {
        var op = make("div", "tree-new"), beats = make("ol", "tree-beats"), first = null;
        n.beats.forEach(function (x) {
          var beat = make(x.kind === "first" ? "p" : "li", "tree-beat");
          beat.setAttribute("data-beat", x.kind);
          if (x.kind === "checked") beat.appendChild(icon("check"));
          beat.appendChild(make("span", null, x.text));
          if (x.kind === "first") first = beat;
          else beats.appendChild(beat);
        });
        op.appendChild(beats);
        op.appendChild(make("p", "tree-op data", n.operation));
        if (first) op.appendChild(first);
        li.appendChild(op);
      });
      b.did.forEach(function (d) { li.appendChild(make("p", "tree-did", d)); });
      ul.appendChild(li);
    });
    box.appendChild(ul);
    box.appendChild(more("tree-more", base + "#story-tree"));
    return box;
  }

  // record lists every call for the case page, with its origin and its
  // outcome.
  function record(inv, base) {
    var wrap = withID(make("div", "inv-record table-wrap"), "inv-record"), table = make("table", "grid-table");
    var tr = make("tr"), body = make("tbody");
    table.appendChild(make("caption", null, "Record of the evidence calls"));
    ["Evidence", "Check", "Turn", "Need", "Asked by", "Outcome"].forEach(function (t) {
      var th = make("th", null, t);
      th.scope = "col";
      tr.appendChild(th);
    });
    table.appendChild(make("thead")).appendChild(tr);
    inv.batches.forEach(function (b) {
      b.calls.forEach(function (c) {
        var r = make("tr"), ev = make("td"), turn = make("td", "data", c.turn || "-");
        r.setAttribute("data-tool", c.tool);
        r.setAttribute("data-origin", c.origin);
        ev.appendChild(c.evidence_id ? ref(base, c.evidence_id) : document.createTextNode("-"));
        if (b.earlier) {
          turn.appendChild(document.createTextNode(" "));
          turn.appendChild(make("span", "muted", "earlier attempt"));
        }
        [ev, make("td", null, c.question), turn, make("td", null, c.need), make("td", null, c.initiator),
          make("td", null, outcomes[c.result] || "")].forEach(function (td) { r.appendChild(td); });
        body.appendChild(r);
      });
    });
    table.appendChild(body);
    wrap.appendChild(table);
    return wrap;
  }

  // build returns the nodes of the region, in the order of the case page's
  // template. Only this script draws the response pattern, because its
  // chart needs the size of its box. withRecord adds the record of the
  // calls, which only the case page shows.
  function build(inv, base, withRecord) {
    var body = make("div", "inv-body"), main = make("div", "inv-main");
    main.appendChild(rows(inv));
    if (inv.rule) main.appendChild(rule(inv.rule));
    if (inv.source_text) {
      var src = withID(make("p", "inv-source"), "inv-source");
      src.appendChild(icon("gap"));
      src.appendChild(make("span", null, inv.source_text));
      main.appendChild(src);
    }
    if (inv.sessions) main.appendChild(sessions(inv.sessions, base, !withRecord));
    var list = calls(inv, base);
    list.hidden = !!inv.sessions;
    main.appendChild(list);
    body.appendChild(main);
    body.appendChild(patternBlock(inv, base));
    if (inv.pending) body.appendChild(pending(inv));
    if (inv.findings) body.appendChild(topics(inv, withRecord ? null : base));
    if (inv.tree && !withRecord) body.appendChild(tree(inv.tree, base));
    if (inv.handoff) body.appendChild(handoff(inv, base));
    var out = [head(inv, base), body, notes(inv)];
    if (withRecord && inv.batches.length) out.push(record(inv, base));
    return out;
  }

  // attrs names the states of the region on node, for assistive tools and
  // test scripts. data-handoff is none, waiting while the page still waits
  // under the triage hold, report, ready or paged. data-model is present
  // only while a model is credited, and data-awaiting only while a running
  // job waits. The rule line carries its own data-rule. #inv-pattern
  // carries data-pattern: none, dots while the bars of a new pattern wait,
  // or full; and data-verified and data-partial from the pattern.
  function attrs(node, inv) {
    node.setAttribute("data-investigation", inv ? inv.state : "none");
    node.setAttribute("data-calls", inv ? inv.calls : 0);
    node.setAttribute("data-chosen", inv ? inv.chosen : 0);
    node.setAttribute("data-handoff", inv && inv.handoff ? inv.handoff.state : "none");
    node.setAttribute("data-assessment", inv && inv.handoff ? inv.handoff.assessment : "none");
    node.setAttribute("data-hold", inv ? inv.hold.state : "none");
    if (inv && inv.model) node.setAttribute("data-model", inv.model);
    else node.removeAttribute("data-model");
    if (inv && inv.awaiting) node.setAttribute("data-awaiting", inv.awaiting);
    else node.removeAttribute("data-awaiting");
  }

  // render fills root from inv, or empties it for none. base is the case
  // page's path that evidence links lead to, and updatedAt the detector's time
  // of the update. withRecord adds the record of the calls.
  function render(root, inv, base, updatedAt, withRecord) {
    clock = { server: Date.parse(updatedAt), local: Date.now() };
    var s = JSON.stringify(inv || null);
    if (drawn[root.id] !== s) {
      while (root.firstChild) root.removeChild(root.firstChild);
      if (inv) build(inv, base, withRecord).forEach(function (n) { root.appendChild(n); });
      drawn[root.id] = s;
      draw(inv && inv.pattern);
      watchFit();
    }
    tick();
  }

  // tick writes the time left on a held page as minutes and seconds.
  function tick() {
    var node = document.getElementById("inv-countdown");
    var until = node && node.getAttribute("data-until");
    if (!until || !clock) return;
    var left = Date.parse(until) - (clock.server + Date.now() - clock.local);
    var s = Math.max(0, Math.ceil(left / 1000));
    var text = s > 0 ? String(Math.floor(s / 60)).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0") + " remaining"
      : "Deadline reached";
    if (node.textContent !== text) node.textContent = text;
  }

  // reset makes the next render draw again, after a public replay swapped
  // the page for the snapshot of another moment.
  function reset() { drawn = {}; }

  return { render: render, attrs: attrs, tick: tick, count: count, reset: reset };
})();
