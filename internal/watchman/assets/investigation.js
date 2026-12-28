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

  function head(inv) {
    var h = make("header", "inv-head");
    h.id = "inv-head";
    var title = make("p", "inv-title");
    title.id = "inv-title";
    title.appendChild(make("span", "inv-big data", inv.head.observed));
    title.appendChild(document.createTextNode(" "));
    title.appendChild(make("span", "inv-what", inv.head.text));
    var usual = make("p", "inv-usual", inv.head.usual_text);
    usual.id = "inv-usual";
    h.appendChild(title);
    h.appendChild(usual);
    return h;
  }

  function rows(inv) {
    var ul = make("ul", "inv-rows");
    var hold = inv.hold, value = make("span", "inv-value data", hold.text);
    value.id = "inv-countdown";
    if (hold.until) value.setAttribute("data-until", hold.until);
    var h = row("inv-hold", "clock", make("span", "inv-label", hold.label), value);
    h.setAttribute("data-hold", hold.state);
    ul.appendChild(h);
    var model = make("span", inv.model ? "inv-value data" : "inv-value", inv.model || inv.runner_text);
    model.id = "inv-model";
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

  function calls(inv, base) {
    var box = make("div", "inv-calls");
    box.id = "inv-calls";
    var sub = make("p", "inv-sub", "Evidence calls ");
    sub.appendChild(make("span", "data", inv.calls));
    box.appendChild(sub);
    var ol = make("ol", "inv-batches");
    inv.batches.forEach(function (b) {
      var li = make("li", "inv-batch"), at = make("time", "inv-batch-at", hhmmss(b.at)), ul = make("ul", "inv-batch-calls");
      at.setAttribute("datetime", b.at);
      b.calls.forEach(function (c) {
        var item = make("li", "inv-call"), mark = make("span", "inv-call-icon");
        item.setAttribute("data-result", c.result);
        mark.appendChild(icon(callIcon(c.result)));
        item.appendChild(mark);
        item.appendChild(make("span", "inv-call-label", c.label));
        if (c.evidence_id) item.appendChild(ref(base, c.evidence_id));
        ul.appendChild(item);
      });
      li.appendChild(at);
      li.appendChild(ul);
      ol.appendChild(li);
    });
    box.appendChild(ol);
    if (inv.pending) {
      var pending = make("p", "inv-pending");
      pending.id = "inv-pending";
      pending.appendChild(icon("progress"));
      pending.appendChild(make("span", null, inv.pending));
      box.appendChild(pending);
    }
    return box;
  }

  function line(id, iconName, node) {
    var p = make("p", "handoff-line");
    p.id = id;
    p.appendChild(icon(iconName));
    p.appendChild(node);
    return p;
  }

  function handoff(inv, base) {
    var h = inv.handoff, box = make("div", "handoff");
    box.id = "handoff";
    box.setAttribute("data-handoff", h.state);
    box.setAttribute("data-tone", h.tone);
    var top = make("div", "handoff-top"), pill = make("span", "pill tone-" + h.tone, h.assessment_label);
    pill.id = "handoff-assessment";
    top.appendChild(make("p", "handoff-title", h.title));
    top.appendChild(pill);
    box.appendChild(top);
    var dl = make("dl", "handoff-counts");
    dl.id = "handoff-counts";
    h.counts.forEach(function (c) {
      var d = make("div", "hc tone-" + c.tone);
      d.id = c.id;
      d.appendChild(make("dt", null, c.label));
      d.appendChild(make("dd", "data", c.value));
      dl.appendChild(d);
    });
    box.appendChild(dl);
    if (h.action_label) {
      var rec = make("div", "handoff-rec"), action = make("p", "handoff-action", h.action_label);
      action.id = "handoff-action";
      rec.appendChild(make("p", "handoff-label", "Recommendation"));
      rec.appendChild(action);
      box.appendChild(rec);
    }
    if (h.hypotheses.length) {
      var hyps = make("div", "handoff-hyps"), ol = make("ol");
      hyps.id = "handoff-hypotheses";
      hyps.appendChild(make("p", "handoff-label", "Competing explanations"));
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
      hyps.appendChild(ol);
      hyps.appendChild(make("p", "handoff-words", h.words));
      box.appendChild(hyps);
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
    var ul = make("ul", "inv-notes");
    ul.id = "inv-notes";
    inv.notes.forEach(function (n) {
      var li = make("li");
      li.setAttribute("data-tone", n.tone);
      li.appendChild(icon(n.tone === "healthy" ? "check-circle" : "gap"));
      li.appendChild(make("span", null, n.text));
      ul.appendChild(li);
    });
    return ul;
  }

  // build returns the nodes of the region, in the order of the case page's
  // template.
  function build(inv, base) {
    var body = make("div", "inv-body"), main = make("div", "inv-main");
    main.appendChild(rows(inv));
    if (inv.source_text) {
      var src = make("p", "inv-source");
      src.id = "inv-source";
      src.appendChild(icon("gap"));
      src.appendChild(make("span", null, inv.source_text));
      main.appendChild(src);
    }
    main.appendChild(calls(inv, base));
    body.appendChild(main);
    if (inv.handoff) body.appendChild(handoff(inv, base));
    return [head(inv), body, notes(inv)];
  }

  // attrs names the states of the region on node, for assistive tools and
  // test scripts. data-model is present only while a model is credited.
  function attrs(node, inv) {
    node.setAttribute("data-investigation", inv ? inv.state : "none");
    node.setAttribute("data-calls", inv ? inv.calls : 0);
    node.setAttribute("data-handoff", inv && inv.handoff ? inv.handoff.state : "none");
    node.setAttribute("data-assessment", inv && inv.handoff ? inv.handoff.assessment : "none");
    node.setAttribute("data-hold", inv ? inv.hold.state : "none");
    if (inv && inv.model) node.setAttribute("data-model", inv.model);
    else node.removeAttribute("data-model");
  }

  // render fills root from inv, or empties it for none. base is the case
  // page's path that evidence links lead to, and updatedAt Watchman's time
  // of the update.
  function render(root, inv, base, updatedAt) {
    clock = { server: Date.parse(updatedAt), local: Date.now() };
    var s = JSON.stringify(inv || null);
    if (drawn[root.id] !== s) {
      while (root.firstChild) root.removeChild(root.firstChild);
      if (inv) build(inv, base).forEach(function (n) { root.appendChild(n); });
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
