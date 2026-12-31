// An open case page asks the detector for its live.json every two seconds and
// changes in place. Each value goes in with textContent, so no value
// becomes markup. Rows that the page already shows stay where they are,
// and new timeline and evidence rows join in their place. A refresh never
// touches the resolve form, so a reason being typed stays. When the detector
// stops answering, the page says "Not current". Polling stops once the
// case is resolved. Data attributes on #case carry the states, so
// assistive tools and test scripts can wait for a state.
"use strict";

(function () {
  var every = 2000, timeout = 4000, staleAfter = 6000;
  var root = document.getElementById("case");
  if (!root || root.getAttribute("data-refresh") !== "on") return;
  var url = "/cases/" + encodeURIComponent(root.getAttribute("data-case-id")) + "/live.json";
  var lastOK = Date.now(), lastAt = "", drawn = {};

  function byId(id) { return document.getElementById(id); }
  function setText(node, s) {
    s = s == null ? "" : String(s);
    if (node && node.textContent !== s) node.textContent = s;
  }
  function attr(node, name, value) {
    if (value == null || value === "") node.removeAttribute(name);
    else if (node.getAttribute(name) !== value) node.setAttribute(name, value);
  }
  function make(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = String(text);
    return n;
  }
  function icon(name) {
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    var use = document.createElementNS(ns, "use");
    use.setAttribute("href", "#i-" + name);
    svg.appendChild(use);
    return svg;
  }
  function ref(id) {
    var a = make("a", "ref", id);
    a.href = "#" + id;
    return a;
  }
  function stamp(iso) {
    var s = new Date(iso).toISOString();
    return s.slice(0, 10) + " " + s.slice(11, 19) + " UTC";
  }
  function clock(iso) { return new Date(iso).toISOString().slice(11, 19); }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  // changed reports whether a region's data differs from the last refresh,
  // so a region is rebuilt only when its content changes.
  function changed(name, value) {
    var s = JSON.stringify(value);
    if (drawn[name] === s) return false;
    drawn[name] = s;
    return true;
  }

  // place puts the nodes of items into list in their order. A node that
  // the list holds under the same key stays and only moves when needed,
  // so the rows a reader looks at stay put.
  function place(list, items, keyOf, build, update) {
    var have = {};
    Array.prototype.forEach.call(list.children, function (n) { have[n.getAttribute("data-key") || n.id] = n; });
    var next = list.firstElementChild, keep = [];
    items.forEach(function (it) {
      var k = keyOf(it), n = have[k];
      if (n) {
        if (update) update(n, it);
      } else {
        n = build(it);
        if (!n.id) n.setAttribute("data-key", k);
      }
      keep.push(n);
      if (n === next) next = next.nextElementSibling;
      else list.insertBefore(n, next);
    });
    Array.prototype.slice.call(list.children).forEach(function (n) {
      if (keep.indexOf(n) < 0) list.removeChild(n);
    });
  }

  function countNode(c) {
    var n = make("div");
    n.id = c.id;
    var dt = make("dt"), dd = make("dd");
    n.appendChild(dt);
    n.appendChild(dd);
    updateCount(n, c);
    return n;
  }
  // countFace is the rule of countFace in render.go: a value with a letter
  // and no digit is a word, not a number.
  function countFace(v) {
    return /[A-Za-z]/.test(v) && !/[0-9]/.test(v) ? "word" : "data";
  }
  function updateCount(n, c) {
    var cls = "count tone-" + c.tone;
    if (n.className !== cls) n.className = cls;
    setText(n.querySelector("dt"), c.label);
    var dd = n.querySelector("dd"), face = countFace(c.value);
    if (dd.className !== face) dd.className = face;
    setText(dd, c.value);
  }

  function drawCountSource(v) {
    if (!changed("source", [v.count_source, v.count_evidence_id, v.count_note])) return;
    var p = byId("count-source");
    clear(p);
    if (v.count_source) p.appendChild(document.createTextNode(v.count_source + " "));
    if (v.count_evidence_id) {
      p.appendChild(ref(v.count_evidence_id));
      p.appendChild(document.createTextNode(" "));
    }
    if (v.count_note) {
      var note = make("span", "count-note");
      note.appendChild(icon("gap"));
      note.appendChild(document.createTextNode(v.count_note));
      p.appendChild(note);
    }
  }

  function drawState(v) {
    attr(root, "data-state", v.state);
    attr(root, "data-page", v.page.state);
    attr(root, "data-acknowledged", v.acknowledged ? "true" : "false");
    var pill = byId("case-state");
    pill.className = "pill tone-" + v.state_tone;
    pill.querySelector("use").setAttribute("href", "#i-" + v.state_icon);
    setText(byId("case-state-text"), v.state_label);

    var page = byId("page-state");
    attr(page, "data-page", v.page.state);
    byId("page-pill").className = "pill tone-" + v.page.tone;
    setText(byId("page-pill"), v.page.label);
    setText(byId("page-hold"), v.page.hold);
    byId("page-hold").hidden = !v.page.hold;

    setText(byId("next-step-text"), v.next_step);
    setText(byId("rationale"), v.rationale);
    byId("rationale").hidden = !v.rationale;
    setText(byId("impact"), v.impact || "Not known yet.");
  }

  function drawAction(id, action, withReason) {
    var row = byId(id);
    row.hidden = !action;
    if (!action || !changed(id, action)) return;
    var dd = row.querySelector("dd");
    clear(dd);
    dd.appendChild(make("span", "data", stamp(action.at)));
    dd.appendChild(document.createTextNode(" by " + action.by + (withReason ? ": " + action.reason : "")));
  }

  // The page has the row only while archiving is on.
  function drawArchive(a) {
    var dd = byId("archive-state"), link = byId("archive-link");
    if (!dd || !a) return;
    attr(dd, "data-state", a.state);
    setText(byId("archive-text"), a.text);
    if (a.url) link.href = a.url;
    link.hidden = !a.url;
  }

  // drawForms hides the actions that no longer apply. An open resolve
  // form stays, so its text is never lost; the detector answers its POST.
  function drawForms(v) {
    var ack = byId("acknowledge-form");
    if (ack && (v.acknowledged || v.resolved)) ack.hidden = true;
    var panel = byId("resolve-panel");
    if (panel && v.resolved && !panel.open) panel.hidden = true;
  }

  function drawCheck(c) {
    attr(root, "data-verification", c.verification);
    if (!changed("check", c)) return;
    var body = byId("check-body");
    clear(body);
    var dl = make("dl", "facts");
    function fact(label) {
      var f = make("div", "fact"), dd = make("dd");
      f.appendChild(make("dt", null, label));
      f.appendChild(dd);
      dl.appendChild(f);
      return dd;
    }
    var report = fact("Report");
    if (c.verification) {
      report.appendChild(make("span", "data", c.verification));
      report.appendChild(document.createTextNode(" by the detector"));
    } else {
      report.textContent = "No answer from the investigator yet.";
    }
    if (c.rules.length) {
      var rules = fact("Fixed rule");
      c.rules.forEach(function (t) { rules.appendChild(make("p", null, t)); });
      rules.appendChild(make("p", "muted", c.rule_note));
    }
    body.appendChild(dl);
    c.notes.forEach(function (n) {
      var p = make("p", "note"), span = make("span");
      p.appendChild(icon("gap"));
      span.appendChild(make("strong", null, n.label));
      span.appendChild(document.createTextNode(" " + n.text));
      if (n.data) {
        span.appendChild(make("span", "data", n.data));
        span.appendChild(document.createTextNode("."));
      }
      p.appendChild(span);
      body.appendChild(p);
    });
  }

  function eventNode(e) {
    var li = make("li", "event"), mark = make("span", "event-icon"), body = make("div", "event-body"), line = make("p", "event-line");
    mark.appendChild(icon(e.icon));
    line.appendChild(make("strong", null, e.source));
    line.appendChild(document.createTextNode(" " + e.text));
    if (e.evidence_id) {
      line.appendChild(document.createTextNode(" "));
      line.appendChild(ref(e.evidence_id));
    }
    if (e.status) {
      line.appendChild(document.createTextNode(" "));
      line.appendChild(make("span", "data muted", e.status));
    }
    body.appendChild(line);
    body.appendChild(make("p", "event-time data", e.time));
    li.appendChild(mark);
    li.appendChild(body);
    return li;
  }

  function fieldsNode(fields) {
    if (!fields.length) return make("span", "muted", "none");
    var table = make("table", "kv"), tbody = make("tbody");
    fields.forEach(function (f) {
      var tr = make("tr"), th = make("th", null, f.key);
      th.scope = "row";
      tr.appendChild(th);
      tr.appendChild(make("td", null, f.value));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    return table;
  }

  function evidenceNode(e) {
    var tr = make("tr");
    tr.id = e.evidence_id;
    var id = make("td");
    id.appendChild(ref(e.evidence_id));
    var source = make("td", null, e.label);
    if (e.tool) {
      source.appendChild(make("br"));
      source.appendChild(make("span", "data muted", e.tool));
    }
    source.appendChild(make("br"));
    source.appendChild(make("span", "data muted", e.collected));
    var status = make("td", "data", e.status);
    if (e.coverage) {
      status.appendChild(make("br"));
      status.appendChild(make("span", "muted", "coverage " + e.coverage));
    }
    [e.truncated ? "truncated" : "", e.error_code].forEach(function (s) {
      if (!s) return;
      status.appendChild(make("br"));
      status.appendChild(document.createTextNode(s));
    });
    var strict = make("td", "proj proj-strict"), private_ = make("td", "proj proj-private");
    strict.appendChild(fieldsNode(e.strict));
    private_.appendChild(fieldsNode(e.operator));
    [id, source, status, strict, private_].forEach(function (td) { tr.appendChild(td); });
    return tr;
  }

  function drawEvidence(v) {
    byId("evidence-error").hidden = !v.evidence_error;
    setText(byId("evidence-error-text"), v.evidence_error);
    byId("evidence-table").hidden = !v.evidence.length;
    byId("evidence-empty").hidden = !!(v.evidence.length || v.evidence_error);
    if (changed("evidence", v.evidence)) {
      place(byId("evidence-rows"), v.evidence, function (e) { return e.evidence_id; }, evidenceNode);
    }
  }

  function drawGaps(v) {
    var list = byId("gaps"), any = v.gaps.length + v.unknowns.length > 0;
    list.hidden = !any;
    byId("gaps-empty").hidden = any;
    if (!changed("gaps", [v.gaps, v.unknowns])) return;
    clear(list);
    function item(label, text) {
      var li = make("li"), span = make("span");
      li.appendChild(icon("gap"));
      span.appendChild(make("strong", null, label));
      span.appendChild(document.createTextNode(" " + text));
      li.appendChild(span);
      list.appendChild(li);
    }
    v.gaps.forEach(function (t) { item("Gap.", t); });
    v.unknowns.forEach(function (t) { item("Unknown.", t); });
  }

  // drawAfter keeps "What happened after" in step with the containment
  // card, from the card's own texts, as the template words it. Only a case
  // page of a public replay has it.
  function drawAfter(c) {
    var box = byId("work-after");
    if (!box || !changed("after", c)) return;
    box.hidden = !c;
    if (!c) return;
    var target = c.action === "invalidate_session" ? c.session_ref : c.action === "reset_account" ? c.account_ref : "";
    setText(byId("work-after-action"), c.proposed_text + ": " + c.action_text + (target ? " (" + target + ")" : "") + ".");
    var list = byId("work-after-steps"), texts = (c.steps || []).map(function (s) { return s.text; });
    if (!texts.length) texts = [c.status_text || "No operator has approved it yet."];
    clear(list);
    texts.forEach(function (t) { list.appendChild(make("li", null, t)); });
  }

  function draw(v) {
    drawState(v);
    place(byId("count-grid"), v.counts, function (c) { return c.id; }, countNode, updateCount);
    drawCountSource(v);
    drawAction("fact-acknowledged", v.acknowledged, false);
    drawAction("fact-resolved", v.resolved, true);
    drawArchive(v.archive);
    drawForms(v);
    drawCheck(v.check);
    drawEvidence(v);
    drawGaps(v);
    setText(byId("timeline-count"), v.timeline.length);
    if (changed("timeline", v.timeline)) {
      place(byId("events"), v.timeline, function (e) { return e.key; }, eventNode);
    }
    // A sign-in case shows its report in the story, which says none
    // until a report shows.
    var story = byId("sign-in-story"), shown = byId("report") || story && story.getAttribute("data-report") !== "none";
    byId("report-ready").hidden = !(v.has_report && !shown);
    nwContainment.render(v.containment, null);
    drawAfter(v.containment);
    var inv = byId("investigation");
    if (inv && v.investigation) {
      nwInvestigation.render(inv, v.investigation, "", v.updated_at, true);
      nwInvestigation.attrs(inv, v.investigation);
    }
  }

  function fresh(state, text) {
    attr(root, "data-fresh", state);
    root.classList.toggle("stale", state !== "current" && state !== "resolved");
    setText(byId("case-updated"), text);
  }

  function failed(status) {
    if (status === 401) {
      fresh("signed-out", "Not current. The session ended.");
      byId("case-sign-in").hidden = false;
      return false;
    }
    if (Date.now() - lastOK > staleAfter) {
      fresh("stale", lastAt ? "Not current. Last update at " + clock(lastAt) + " UTC" : "Not current. The detector did not answer.");
    }
    return true;
  }

  // next is the timer of the next poll, polling is set while a request is
  // out, and again asks for one more poll as soon as it returns.
  var next = 0, polling = false, again = false;
  function schedule() {
    if (again) {
      again = false;
      poll();
    } else {
      next = setTimeout(poll, every);
    }
  }

  // A frame of a public replay names its own moment in updated_text, so
  // the page never promises a refresh of a run that has ended.
  function poll() {
    polling = true;
    var ctl = window.AbortController ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctl) ctl.abort(); }, timeout);
    fetch(url, { headers: { Accept: "application/json" }, signal: ctl ? ctl.signal : undefined, cache: "no-store" })
      .then(function (r) {
        if (!r.ok) throw { status: r.status };
        return r.json();
      })
      .then(function (v) {
        clearTimeout(timer);
        polling = false;
        lastOK = Date.now();
        lastAt = v.updated_at;
        draw(v);
        if (v.resolved) {
          attr(root, "data-refresh", "off");
          fresh("resolved", v.updated_text || "Resolved. The page no longer updates.");
          // Polling stops here, unless a swap asked for a draw of the
          // newer snapshot.
          if (again) schedule();
          return;
        }
        fresh("current", v.updated_text || "Updated " + clock(v.updated_at) + " UTC");
        schedule();
      }, function (err) {
        clearTimeout(timer);
        polling = false;
        if (failed(err && err.status)) schedule();
      });
  }

  // The resolve panel puts the cursor in the reason when it opens, and
  // Escape closes it again without losing the text.
  var panel = byId("resolve-panel");
  if (panel) {
    panel.addEventListener("toggle", function () {
      if (panel.open) byId("resolve-reason").focus();
    });
    panel.addEventListener("keydown", function (e) {
      if (e.key !== "Escape" || !panel.open) return;
      panel.open = false;
      byId("resolve").focus();
    });
  }

  // A public replay swaps the page's regions for a snapshot of another
  // moment of the run. Every region then draws again from an update that
  // starts at once, so the frame of the moment soon replaces the snapshot.
  document.addEventListener("nightwatch:redraw", function () {
    drawn = {};
    nwInvestigation.reset();
    nwContainment.reset();
    clearTimeout(next);
    if (polling) again = true;
    else poll();
  });

  setInterval(nwInvestigation.tick, 1000);
  next = setTimeout(poll, every);
})();
