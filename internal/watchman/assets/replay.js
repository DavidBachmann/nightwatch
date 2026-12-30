// The player of a public replay site. It loads before the page scripts and
// answers their requests for /live.json and the case's live.json with the
// public frame of the playback moment, so the live view and the case page
// play the captured run as the detector showed it. On the overview, the case
// list and the case page, it swaps the page's regions for the snapshot of
// the playback moment. One stored clock drives everything: the playback
// start lives in sessionStorage, so the replay goes on when the visitor
// opens another page. Before the replay starts and after it ends, every
// page shows the end of the run. At the operator's approval of a
// containment, the replay waits for the visitor's own decision. The
// decision sends nothing; it only lets the replay go on as the live run
// went.
"use strict";

(function () {
  var key = "nightwatch-replay";
  var realFetch = window.fetch.bind(window);
  var loading = null, timeline = null, frames = {};
  var shownView = "final", swapping = false;
  // memory keeps the clock when the browser refuses storage.
  var memory = null;
  // requestTimeout bounds each request of the player, with the read of
  // its body.
  var requestTimeout = 10000;
  // decisionWait is the visible time that the replay waits for the
  // visitor's decision before it goes on by itself, as the live run did.
  var decisionWait = 30000;
  // lastTick is the time of the last update while the page was visible,
  // and 0 when it was hidden.
  var lastTick = 0;
  // cardScrolled marks a page that came to the card from the banner.
  var cardScrolled = false;
  var docEl = document.documentElement;

  docEl.classList.add("replay-js");

  function byId(id) { return document.getElementById(id); }
  function show(id, on) {
    var n = byId(id);
    if (n && n.hidden === !!on) n.hidden = !on;
  }
  function text(node, s) {
    if (node && node.textContent !== s) node.textContent = s;
  }
  function two(n) { return n < 10 ? "0" + n : String(n); }
  function hhmmss(ms) {
    var d = new Date(ms);
    return two(d.getUTCHours()) + ":" + two(d.getUTCMinutes()) + ":" + two(d.getUTCSeconds());
  }
  // mss writes milliseconds of play as minutes and seconds, such as 0:32.
  function mss(ms) {
    var s = Math.floor(ms / 1000);
    return Math.floor(s / 60) + ":" + two(s % 60);
  }

  // get reads the site's file at path as text. It gives up after
  // requestTimeout, so a request that never ends cannot stall the page.
  function get(path, accept) {
    var opts = { headers: { Accept: accept } }, timer = 0;
    if (typeof AbortController === "function") {
      var ctl = new AbortController();
      opts.signal = ctl.signal;
      timer = window.setTimeout(function () { ctl.abort(); }, requestTimeout);
    }
    return realFetch(path, opts)
      .then(function (r) {
        if (!r.ok) throw new Error("no file at " + path);
        return r.text();
      })
      .then(function (body) {
        window.clearTimeout(timer);
        return body;
      }, function (e) {
        window.clearTimeout(timer);
        throw e;
      });
  }

  function load() {
    if (!loading) {
      loading = get("/replay/timeline.json", "application/json")
        .then(function (body) {
          var t = JSON.parse(body);
          t.start = Date.parse(t.started_at);
          t.end = Date.parse(t.ended_at);
          t.opened = Date.parse(t.opened_at);
          t.segments.forEach(function (s) {
            s.from_ms = Date.parse(s.from);
            s.to_ms = Date.parse(s.to);
          });
          [t.live, t["case"], t.views, t.overview, t.case_list].forEach(function (list) {
            list.forEach(function (s) { s.at_ms = Date.parse(s.at); });
          });
          if (t.decision) t.decision.approved_ms = Date.parse(t.decision.approved_at);
          t.run = t.case_id + " " + t.started_at + " " + t.play_ms;
          timeline = t;
          return t;
        });
    }
    return loading;
  }

  function finite(n) { return typeof n === "number" && isFinite(n); }

  // The stored clock: base milliseconds of play at the wall time anchor,
  // and whether the visitor paused. decided is "you" after the visitor's
  // decision and "timeout" after the wait for it ran out. waited is the
  // visible milliseconds of that wait so far. Another page or an extension
  // can write the same key, so a clock of any other shape is discarded.
  function stored() {
    var s = null;
    try {
      var raw = window.sessionStorage.getItem(key);
      if (raw === null) return null;
      s = JSON.parse(raw);
    } catch (e) {
      s = null;
    }
    if (s && typeof s === "object" && typeof s.run === "string" && finite(s.base) && s.base >= 0 && finite(s.anchor) &&
      typeof s.paused === "boolean" && (s.decided === undefined || s.decided === "you" || s.decided === "timeout") &&
      (s.waited === undefined || (finite(s.waited) && s.waited >= 0))) {
      return s;
    }
    try {
      window.sessionStorage.removeItem(key);
    } catch (e) {
      // Without storage there is nothing to discard.
    }
    return null;
  }
  function store(s) {
    try {
      window.sessionStorage.setItem(key, JSON.stringify(s));
    } catch (e) {
      // Without storage the replay plays on this page only.
    }
    memory = s;
  }
  function clockState() { return stored() || memory; }
  // clockOf is the clock s at a new base, anchor and pause state. The
  // visitor's decision stays.
  function clockOf(s, base, anchor, paused) {
    var c = { run: s.run, base: base, anchor: anchor, paused: paused };
    if (s.decided) c.decided = s.decided;
    return c;
  }

  // A page with a stored clock may need the snapshot of an earlier moment.
  // Until the player has put it in place, the page hides its regions, so
  // it never shows the end of the run first.
  if (clockState()) docEl.classList.add("replay-pending");
  function settled() { docEl.classList.remove("replay-pending"); }

  // played returns the milliseconds of play, within the timeline. Until
  // the visitor decides, the play stops at the decision.
  function played(t, s, now) {
    var p = s.paused ? s.base : s.base + (now - s.anchor);
    if (t.decision && !s.decided) p = Math.min(p, t.decision.play_ms);
    return Math.min(Math.max(p, 0), t.play_ms);
  }

  // phase is ready, playing, paused, deciding or finished. deciding is a
  // replay that waits for the visitor's decision.
  function phase(t, now) {
    var s = clockState();
    if (!s || s.run !== t.run) return "ready";
    var p = played(t, s, now);
    if (p >= t.play_ms) return "finished";
    if (t.decision && !s.decided && p >= t.decision.play_ms) return "deciding";
    return s.paused ? "paused" : "playing";
  }
  // running reports a phase between the start and the end of a replay.
  function running(ph) { return ph === "playing" || ph === "paused" || ph === "deciding"; }

  // watchmanAt maps milliseconds of play to the detector's time through the
  // segments, so a shortened wait passes quickly and the rest plays in
  // its own time.
  function watchmanAt(t, p) {
    var acc = 0;
    for (var i = 0; i < t.segments.length; i++) {
      var s = t.segments[i];
      if (p < acc + s.play_ms) return s.from_ms + (s.to_ms - s.from_ms) * (p - acc) / s.play_ms;
      acc += s.play_ms;
    }
    return t.end;
  }

  // moment is the phase, the detector's time and the milliseconds of play.
  function moment(t, now) {
    var ph = phase(t, now), live = running(ph);
    var p = live ? played(t, clockState(), now) : ph === "finished" ? t.play_ms : 0;
    return { phase: ph, at: live ? watchmanAt(t, p) : t.end, played: p };
  }

  // stepAt returns the last step at or before at, or the first one.
  function stepAt(list, at) {
    var out = list[0];
    for (var i = 1; i < list.length && list[i].at_ms <= at; i++) out = list[i];
    return out;
  }

  function frame(path) {
    if (!frames[path]) {
      frames[path] = get(path, "application/json");
      frames[path].catch(function () { delete frames[path]; });
    }
    return frames[path];
  }

  function abortReason(signal) {
    return signal.reason !== undefined ? signal.reason : new DOMException("The request was aborted.", "AbortError");
  }

  // abortable settles as promise does, or rejects when the caller's signal
  // aborts first, as fetch does. The shared requests of the player go on.
  // The caller checks that the signal has not aborted yet.
  function abortable(promise, signal) {
    if (!signal) return promise;
    return new Promise(function (resolve, reject) {
      function stop() { reject(abortReason(signal)); }
      signal.addEventListener("abort", stop);
      promise.then(function (v) {
        signal.removeEventListener("abort", stop);
        resolve(v);
      }, function (e) {
        signal.removeEventListener("abort", stop);
        reject(e);
      });
    });
  }

  // liveOpening finds the time of the first live frame that holds the case.
  // No frame before the case's first frame holds it, so the search starts
  // there. When no live frame holds the case, or a frame fails to load,
  // the case's first frame stands in.
  function liveOpening(t) {
    if (!t.liveOpening) {
      var cues = t.live.filter(function (c) { return c.at_ms >= t.opened; });
      var next = function (i) {
        if (i >= cues.length) return t.opened;
        return frame(cues[i].path).then(function (body) { return JSON.parse(body)["case"] ? cues[i].at_ms : next(i + 1); });
      };
      t.liveOpening = Promise.resolve(next(0)).catch(function () {
        t.liveOpening = null;
        return t.opened;
      });
    }
    return t.liveOpening;
  }

  // liveUnopened shows a notice in place of the live view's card until the
  // first live frame that holds the case. Before it, the live view follows
  // one credential, which the case may not concern. The page script still
  // draws into the hidden card.
  function liveUnopened(on) {
    var live = byId("live");
    if (!live) return;
    var note = byId("replay-live-unopened");
    if (on && !note) {
      note = document.createElement("section");
      note.id = "replay-live-unopened";
      note.className = "empty-state";
      note.setAttribute("role", "status");
      var title = document.createElement("p");
      title.className = "empty-title";
      title.textContent = "No case is open yet.";
      note.appendChild(title);
      var line = document.createElement("p");
      line.className = "empty";
      line.textContent = "The live view shows the case once it opens.";
      note.appendChild(line);
      live.insertBefore(note, byId("data"));
    }
    show("replay-live-unopened", on);
    if (on && live.getAttribute("data-replay") !== "unopened") live.setAttribute("data-replay", "unopened");
    else if (!on && live.hasAttribute("data-replay")) live.removeAttribute("data-replay");
  }

  var livePath = /^\/(live|cases\/NW-[1-9][0-9]*\/live)\.json$/;

  // The page scripts ask for their JSON through this shim. Each answer is
  // the frame of the playback moment, with the detector's time of that moment.
  // The answer honours the caller's abort signal.
  window.fetch = function (input, init) {
    var url;
    try {
      url = new URL(typeof input === "string" ? input : input.url, window.location.href);
    } catch (e) {
      return realFetch(input, init);
    }
    if (url.origin !== window.location.origin || !livePath.test(url.pathname)) return realFetch(input, init);
    var signal = init && init.signal ? init.signal : typeof input === "object" && input.signal ? input.signal : null;
    // An aborted request starts no work, so no promise of its own can
    // reject later with nothing to handle it.
    if (signal && signal.aborted) return Promise.reject(abortReason(signal));
    return abortable(load().then(function (t) {
      var list = url.pathname === "/live.json" ? t.live : url.pathname === t.case_path + "/live.json" ? t["case"] : null;
      if (!list || !list.length) return realFetch(input, init);
      var m = moment(t, Date.now());
      return frame(stepAt(list, m.at).path).then(function (body) {
        var v = JSON.parse(body), iso = new Date(m.at).toISOString();
        v.updated_at = iso;
        if ("updated_text" in v) v.updated_text = "Updated " + hhmmss(m.at) + " UTC";
        var answer = new Response(JSON.stringify(v), { status: 200, headers: { "Content-Type": "application/json" } });
        if (list !== t.live) return answer;
        // The notice changes with the frame that the live view draws.
        if (!running(m.phase)) {
          liveUnopened(false);
          return answer;
        }
        return liveOpening(t).then(function (from) {
          liveUnopened(!v["case"] && m.at < from);
          return answer;
        });
      });
    }, function () { return realFetch(input, init); }), signal);
  };

  // freshFor is how long a newly shown Activity entry keeps its mark.
  var freshFor = 4000;
  // revealed turns true after the first reveal of this page. The entries
  // of that reveal are not new to the visitor, so they get no mark.
  var revealed = false;

  // reveal shows the Activity entries up to the playback moment, and all
  // of them before the replay starts and after it ends. The list holds the
  // newest entry first. An entry that the playback shows gets a mark for a
  // few seconds. The list goes to its top for a new entry, unless the
  // visitor scrolled it.
  function reveal(m) {
    var all = m.phase === "ready" || m.phase === "finished";
    var body = byId("activity-body"), atTop = !body || body.scrollTop <= 1;
    var mark = revealed && m.phase !== "ready";
    var items = document.querySelectorAll("#activity .activity-item"), newest = null, added = false;
    Array.prototype.forEach.call(items, function (li) {
      var t = li.querySelector("time"), on = all || Date.parse(t.getAttribute("datetime")) <= m.at;
      if (on !== li.hasAttribute("data-shown")) {
        if (on) li.setAttribute("data-shown", "");
        else li.removeAttribute("data-shown");
        if (on && mark) fresh(li);
        added = added || on;
      }
      if (on && !newest) newest = li;
    });
    revealed = true;
    show("activity-empty", !newest);
    var latest = document.querySelector("#activity .activity-latest");
    if (latest) {
      latest.hidden = !newest;
      if (newest) {
        var time = latest.querySelector("time"), at = newest.querySelector("time");
        text(time, at.textContent);
        time.setAttribute("datetime", at.getAttribute("datetime"));
        text(latest.querySelector(".activity-source"), newest.querySelector(".activity-source").textContent);
        var into = latest.querySelector(".activity-latest-text"), from = newest.querySelector(".activity-text");
        if (into.textContent !== from.textContent) {
          while (into.firstChild) into.removeChild(into.firstChild);
          Array.prototype.forEach.call(from.childNodes, function (n) { into.appendChild(n.cloneNode(true)); });
        }
      }
    }
    if (added && body && atTop) body.scrollTop = 0;
  }

  // fresh marks an entry that the playback just showed, and takes the mark
  // away after freshFor.
  function fresh(li) {
    li.setAttribute("data-fresh", "");
    window.setTimeout(function () { li.removeAttribute("data-fresh"); }, freshFor);
  }

  // banner moves the banner through its states, and points its action at
  // the next page to watch. While the replay waits for the visitor's
  // decision, the action leads to the containment card.
  function banner(t, m) {
    var root = byId("demo-banner");
    if (!root) return;
    root.setAttribute("data-replay", m.phase === "paused" ? "playing" : m.phase);
    root.setAttribute("data-paused", m.phase === "paused" ? "true" : "false");
    var live = m.phase !== "ready", deciding = m.phase === "deciding";
    show("replay-state", live);
    show("replay-controls", live);
    show("replay-progress", live);
    show("replay-quiet", live && !deciding && m.phase !== "finished" && t.shortened);
    show("replay-pause", m.phase === "playing");
    show("replay-resume", m.phase === "paused");
    // The replay of an incomplete capture ends, but its investigation
    // never finished, so the banner does not call it finished.
    var ended = t.incomplete ? "Replay ended - incomplete capture" : "Replay finished";
    text(byId("replay-state-text"), { ready: "", playing: "Replaying", paused: "Paused", deciding: "Your decision", finished: ended }[m.phase]);
    var clock = byId("replay-clock");
    if (clock) {
      text(clock, live ? hhmmss(m.at) + " UTC" : "");
      clock.setAttribute("datetime", new Date(m.at).toISOString());
    }
    text(byId("replay-progress"), deciding ? "Waiting for you" : live ? mss(m.played) + " of " + mss(t.play_ms) : "");
    var action = byId("demo-action"), label = "Replay an incident", href = "/live";
    if (deciding) {
      label = "Human decision needed";
      href = t.decision.href;
    } else if (live && window.location.pathname === "/live") {
      label = "Open the case";
      href = t.case_path;
    } else if (live) {
      label = "Open the live view";
    }
    if (action) {
      text(byId("demo-action-text"), label);
      if (action.getAttribute("href") !== href) action.setAttribute("href", href);
      waitLine(action, deciding);
    }
    var left = byId("demo-action-left"), s = clockState();
    if (left) {
      text(left, deciding ? secondsLeft((s && s.waited) || 0) + " s" : "");
      if (left.hidden === deciding) left.hidden = !deciding;
    }
    var top = byId("clock");
    if (top && live) {
      var iso = new Date(m.at).toISOString();
      text(top, iso.slice(0, 10) + " " + iso.slice(11, 16) + " UTC");
      top.setAttribute("datetime", iso.slice(0, 19) + "Z");
    }
  }

  function reducedMotion() {
    return typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  // waitLeft is the share of the wait for the decision that is left after
  // waited visible milliseconds. With less motion it counts whole seconds.
  function waitLeft(waited) {
    if (reducedMotion()) waited = Math.floor(waited / 1000) * 1000;
    return Math.max(0, Math.min(1, 1 - waited / decisionWait));
  }

  // secondsLeft is the whole seconds of the wait for the decision that are
  // left after waited visible milliseconds, for the count beside the
  // underline.
  function secondsLeft(waited) {
    return Math.max(0, Math.ceil((decisionWait - waited) / 1000));
  }

  // waitLine draws the underline of the banner action, which shrinks over
  // the visible wait for the decision. A new line starts at its width, so
  // it never slides in after a page change. It is visual only: the card
  // says in words that the replay goes on by itself.
  function waitLine(action, deciding) {
    var line = byId("demo-action-wait");
    if (!line && !deciding) return;
    var s = clockState(), width = "scaleX(" + Math.round(waitLeft((s && s.waited) || 0) * 10000) / 10000 + ")";
    if (!line) {
      line = document.createElement("span");
      line.id = "demo-action-wait";
      line.className = "action-wait";
      line.setAttribute("aria-hidden", "true");
      line.style.transform = width;
      action.appendChild(line);
    }
    if (deciding && line.style.transform !== width) line.style.transform = width;
    if (line.hidden === deciding) line.hidden = !deciding;
  }

  // region is what the player swaps on this page: the element, the
  // timeline's snapshots of it and the page of the end. The overview and
  // the case list swap their main region, and the case page its case.
  function region(t) {
    var path = window.location.pathname;
    if (path === "/" || path === "/cases") {
      return { root: byId("main"), id: "main", cues: path === "/" ? t.overview : t.case_list, end: path, opened: -Infinity };
    }
    var c = byId("case");
    if (c && c.getAttribute("data-case-id") === t.case_id) return { root: c, id: "case", cues: t.views, end: t.case_path, opened: t.opened };
    return null;
  }

  // swap puts the page's snapshot of the playback moment in place of the
  // page's region, and asks the page script to draw again. Before the
  // case's first frame, the case page says that the case has not opened
  // yet. It reports whether the region shows the playback moment.
  function swap(t, m) {
    var r = region(t);
    if (!r || !r.root || !r.cues.length) return true;
    if (swapping) return false;
    var want = "final";
    if (running(m.phase)) want = m.at < r.opened ? "unopened" : stepAt(r.cues, m.at).path;
    if (want === shownView) return true;
    if (want === "unopened") {
      unopened(r.root);
      shownView = want;
      return true;
    }
    swapping = true;
    var root = r.root;
    get(want === "final" ? r.end : want, "text/html")
      .then(function (html) {
        var next = new DOMParser().parseFromString(html, "text/html").getElementById(r.id);
        if (!next) throw new Error("no region in the snapshot");
        Array.prototype.slice.call(root.attributes).forEach(function (a) {
          if (!next.hasAttribute(a.name)) root.removeAttribute(a.name);
        });
        Array.prototype.forEach.call(next.attributes, function (a) { root.setAttribute(a.name, a.value); });
        while (root.firstChild) root.removeChild(root.firstChild);
        Array.prototype.slice.call(next.childNodes).forEach(function (n) { root.appendChild(document.importNode(n, true)); });
        shownView = want;
        document.dispatchEvent(new Event("nightwatch:redraw"));
        return true;
      })
      .catch(function () { return false; })
      .then(function (done) {
        swapping = false;
        // A failed request waits for the next tick, so it never retries
        // in a tight loop.
        if (done) update();
      });
    return false;
  }

  // unopened hides the regions of the case page behind a fixed notice, so
  // the page never shows a later state of a case that has not opened. The
  // page script still draws into the hidden regions. The next snapshot
  // replaces the whole region, notice and all.
  function unopened(root) {
    Array.prototype.forEach.call(root.children, function (n) { n.hidden = true; });
    var note = document.createElement("section");
    note.id = "replay-unopened";
    note.className = "empty-state";
    note.setAttribute("role", "status");
    var title = document.createElement("p");
    title.className = "empty-title";
    title.textContent = "This case has not opened yet in the replay.";
    note.appendChild(title);
    root.insertBefore(note, root.firstChild);
    root.setAttribute("data-replay", "unopened");
  }

  // goOn lets the replay go on from the decision, decided by "you" or by
  // "timeout". It sends nothing.
  function goOn(t, decided, now) {
    var s = clockState();
    if (!s || phase(t, now) !== "deciding") return;
    store({ run: s.run, base: t.decision.play_ms, anchor: now, paused: false, decided: decided });
  }

  // wait counts the visible time that the replay waits for the visitor's
  // decision, and goes on by itself once it reaches decisionWait. Time on
  // a hidden page does not count, so a visitor in another tab misses
  // nothing. The count lives in the stored clock, so it goes on across
  // pages. A gap of more than a second between two updates counts as one
  // second, so a stalled page never ends the wait early.
  function wait(t, now) {
    var seen = lastTick;
    lastTick = document.visibilityState === "hidden" ? 0 : now;
    var s = clockState();
    if (!s || phase(t, now) !== "deciding") return;
    var before = s.waited || 0, waited = before + (seen ? Math.min(Math.max(now - seen, 0), 1000) : 0);
    if (waited >= decisionWait) goOn(t, "timeout", now);
    else if (waited !== before) store({ run: s.run, base: s.base, anchor: s.anchor, paused: s.paused, waited: waited });
  }

  // scrollToCard brings the containment card into view when this page
  // shows it, and reports whether it did. The focus stays where it is.
  function scrollToCard() {
    var c = byId("containment");
    if (!c || c.hidden) return false;
    c.scrollIntoView({ block: "center", behavior: reducedMotion() ? "auto" : "smooth" });
    return true;
  }
  // toCard follows a link to the card on this page, in place of a visit
  // to the case page.
  function toCard(e) {
    if (scrollToCard()) e.preventDefault();
  }

  // card shows the decision on the containment card, on the case page and
  // on the live view: the button while the replay waits, and after the
  // visitor's click a line that stays until the card shows the approval.
  function card(t, m) {
    if (!byId("containment-decide")) return;
    var deciding = m.phase === "deciding", s = clockState(), root = byId("containment");
    var done = (m.phase === "playing" || m.phase === "paused") && !!t.decision && !!s && s.decided === "you" && !!root &&
      root.getAttribute("data-containment") === "proposed";
    if (deciding) {
      var at = byId("containment-decide-at");
      text(byId("containment-decide-label"), t.decision.label);
      text(at, hhmmss(t.decision.approved_ms));
      if (at && at.getAttribute("datetime") !== t.decision.approved_at) at.setAttribute("datetime", t.decision.approved_at);
    }
    show("containment-decide-button", deciding);
    show("containment-decide-text", deciding);
    show("containment-decide-note", deciding);
    show("containment-decide-done", done);
    show("containment-decide", deciding || done);
  }

  // recommends names the action of the decision d by its button: revoke a
  // key, end every session of an account and require a password reset, or
  // end one session.
  function recommends(d) {
    if (d.label === "Revoke this key") return "revoking " + d.target;
    if (d.label === "End all sessions and require a password reset") {
      return "ending all sessions of " + d.target + " and requiring a password reset";
    }
    return "ending " + d.target;
  }

  // notice says above the Activity list that the replay waits for the
  // visitor, with a link to the card. After a wait that ran out, it says so
  // until a restart. It is not an entry of the run.
  function notice(t, m) {
    var aside = byId("activity"), body = byId("activity-body"), deciding = m.phase === "deciding";
    if (!aside || !body) return;
    var s = clockState(), timedOut = m.phase !== "ready" && !deciding && !!s && s.decided === "timeout";
    if (timedOut && !byId("replay-timeout")) {
      var out = document.createElement("div"), line = document.createElement("p");
      out.id = "replay-timeout";
      out.className = "activity-decide activity-timeout";
      line.textContent = "No answer in " + decisionWait / 1000 + " seconds. The replay shows what the real team decided.";
      out.appendChild(line);
      aside.insertBefore(out, body);
    }
    show("replay-timeout", timedOut);
    if (deciding && !byId("replay-decide")) {
      var d = t.decision, n = document.createElement("div"), p = document.createElement("p");
      var lead = document.createElement("strong"), link = document.createElement("a");
      n.id = "replay-decide";
      n.className = "activity-decide";
      lead.textContent = "Waiting for you.";
      p.appendChild(lead);
      p.appendChild(document.createTextNode(" The investigator recommends " + recommends(d) + ". Review the evidence, then decide."));
      n.appendChild(p);
      link.setAttribute("href", d.href);
      link.textContent = "Go to the decision";
      link.addEventListener("click", toCard);
      n.appendChild(link);
      aside.insertBefore(n, body);
    }
    show("replay-decide", deciding);
  }

  // voice gives the approval entry of the Activity the visitor's words
  // after the visitor's own decision, until a restart. Before a replay,
  // and after a wait that ran out, the entry keeps the operator's words.
  function voice(m) {
    var s = clockState(), mine = m.phase !== "ready" && !!s && s.decided === "you";
    Array.prototype.forEach.call(document.querySelectorAll("#activity .activity-item"), function (li) {
      var p = li.hasAttribute("data-visitor") ? li.querySelector(".activity-text") : null;
      if (!p) return;
      if (!li.hasAttribute("data-operator")) li.setAttribute("data-operator", p.textContent);
      text(p, li.getAttribute(mine ? "data-visitor" : "data-operator"));
    });
  }

  function update() {
    if (!timeline) return;
    var now = Date.now();
    wait(timeline, now);
    var m = moment(timeline, now);
    banner(timeline, m);
    voice(m);
    reveal(m);
    card(timeline, m);
    notice(timeline, m);
    // The live view's answers move the notice on Live. Before the case's
    // first frame it shows at once, and outside a replay it goes.
    if (!running(m.phase)) liveUnopened(false);
    else if (m.at < timeline.opened) liveUnopened(true);
    if (swap(timeline, m)) {
      settled();
      // The banner's action leads here from another page. The page
      // scrolled to the card of the end, so it scrolls again to the card
      // of the snapshot.
      if (m.phase === "deciding" && !cardScrolled && window.location.hash === "#containment") cardScrolled = scrollToCard();
    }
  }

  // start and restart load the live view again, so its first answer is
  // already the first moment of the run, not the end that it showed.
  function start() {
    store({ run: timeline.run, base: 0, anchor: Date.now(), paused: false });
    if (window.location.pathname === "/live") window.location.reload();
    else window.location.href = "/live";
  }

  function wire() {
    var action = byId("demo-action");
    if (action) {
      action.addEventListener("click", function (e) {
        var ph = timeline ? phase(timeline, Date.now()) : "";
        if (ph === "deciding") toCard(e);
        if (ph !== "ready") return;
        e.preventDefault();
        start();
      });
    }
    // The card's button may come with a new snapshot of the case page, so
    // the page listens for its clicks.
    document.addEventListener("click", function (e) {
      var b = e.target && typeof e.target.closest === "function" ? e.target.closest("#containment-decide-button") : null;
      if (!b || !timeline) return;
      goOn(timeline, "you", Date.now());
      update();
    });
    document.addEventListener("visibilitychange", update);
    var pause = byId("replay-pause"), resume = byId("replay-resume"), restart = byId("replay-restart");
    if (pause) {
      pause.addEventListener("click", function () {
        var s = clockState(), now = Date.now();
        if (!s) return;
        store(clockOf(s, played(timeline, s, now), now, true));
        update();
        byId("replay-resume").focus();
      });
    }
    if (resume) {
      resume.addEventListener("click", function () {
        var s = clockState();
        if (!s) return;
        store(clockOf(s, s.base, Date.now(), false));
        update();
        byId("replay-pause").focus();
      });
    }
    if (restart) {
      restart.addEventListener("click", function () {
        store({ run: timeline.run, base: 0, anchor: Date.now(), paused: false });
        // The page scripts stop at a resolved case, so the page loads
        // again from the first moment.
        window.location.reload();
      });
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    // Without a stored replay, every entry shows at once.
    if (!clockState()) reveal({ phase: "ready", at: 0 });
    load().then(function () {
      wire();
      update();
      window.setInterval(update, 250);
    }, function () {
      reveal({ phase: "ready", at: 0 });
      settled();
    });
  });
})();
