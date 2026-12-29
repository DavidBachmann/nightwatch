// The investigation region of the live page and the case page. Watchman
// serves this script in front of each page's own script. It builds the
// region from the investigation in the page's JSON, with textContent only,
// so no value becomes markup. It rebuilds the region only when the JSON
// changes. The countdown of a held page ticks every second from Watchman's
// clock at the last update, so a skewed browser clock does not change it.
"use strict";

var nwInvestigation = (function () {
  var svgNS = "http://www.w3.org/2000/svg";
  // clock maps the browser's time to Watchman's: Watchman's time at the
  // last update, and the browser's time when it arrived.
  var clock = null;
  // drawn holds the JSON that each region shows, by the region's ID.
  var drawn = {};
  var outcomes = { ok: "Answered", partial: "Partial answer", missing: "No evidence", failed: "Failed", other: "Another window" };

  function make(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = String(text);
    return n;
  }
  function icon(name) {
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
  function callIcon(result) { return result === "ok" ? "check" : result === "failed" ? "x-circle" : "gap"; }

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
    ask.appendChild(withID(make("p", "inv-title", inv.watchman), "inv-title"));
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
    var h = row("inv-hold", "clock", make("span", "inv-label", hold.label), value);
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

  // rule says what Watchman's fixed rule does with the held page.
  function rule(r) {
    var p = withID(make("p", "inv-rule"), "inv-rule");
    p.setAttribute("data-rule", r.state);
    p.appendChild(icon(r.state === "held" ? "clock" : r.state === "released" || r.state === "no_job_source" ? "send" : "check-circle"));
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
    var q = make("p", "inv-call-q", c.question);
    if (c.origin === "chosen") {
      q.appendChild(document.createTextNode(" "));
      q.appendChild(make("span", "inv-chosen", "Chosen"));
    }
    body.appendChild(q);
    if (c.finding) body.appendChild(make("p", "inv-call-finding", c.finding));
    item.appendChild(mark);
    item.appendChild(body);
    if (c.evidence_id) item.appendChild(ref(base, c.evidence_id));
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
    p.appendChild(icon("progress"));
    p.appendChild(make("span", null, inv.pending));
    return p;
  }

  function topics(inv) {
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
    return box;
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

  function handoff(inv, base) {
    var h = inv.handoff, box = withID(make("div", "handoff"), "handoff");
    box.setAttribute("data-handoff", h.state);
    box.setAttribute("data-tone", h.tone);
    var top = make("div", "handoff-top");
    top.appendChild(make("p", "handoff-title", h.title));
    top.appendChild(withID(make("span", "pill tone-" + h.tone, h.assessment_label), "handoff-assessment"));
    box.appendChild(top);
    if (h.sentence) box.appendChild(withID(make("p", "handoff-sentence", h.sentence), "handoff-sentence"));
    var dl = withID(make("dl", "handoff-counts"), "handoff-counts");
    h.counts.forEach(function (c) {
      var d = withID(make("div", "hc tone-" + c.tone), c.id);
      d.appendChild(make("dt", null, c.label));
      d.appendChild(make("dd", "data", c.value));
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
        li.appendChild(status);
        li.appendChild(make("span", "hyp-text", x.text));
        li.appendChild(cites);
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
  // template. withRecord adds the record of the calls, which only the case
  // page shows.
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
    main.appendChild(calls(inv, base));
    body.appendChild(main);
    if (inv.pending) body.appendChild(pending(inv));
    if (inv.findings) body.appendChild(topics(inv));
    if (inv.handoff) body.appendChild(handoff(inv, base));
    var out = [head(inv, base), body, notes(inv)];
    if (withRecord && inv.batches.length) out.push(record(inv, base));
    return out;
  }

  // attrs names the states of the region on node, for assistive tools and
  // test scripts. data-handoff is none, waiting while the page still waits
  // under the triage hold, report, ready or paged. data-model is present
  // only while a model is credited, and data-awaiting only while a running
  // job waits. The rule line carries its own data-rule.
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
  // page's path that evidence links lead to, and updatedAt Watchman's time
  // of the update. withRecord adds the record of the calls.
  function render(root, inv, base, updatedAt, withRecord) {
    clock = { server: Date.parse(updatedAt), local: Date.now() };
    var s = JSON.stringify(inv || null);
    if (drawn[root.id] !== s) {
      while (root.firstChild) root.removeChild(root.firstChild);
      if (inv) build(inv, base, withRecord).forEach(function (n) { root.appendChild(n); });
      drawn[root.id] = s;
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

  return { render: render, attrs: attrs, tick: tick };
})();
