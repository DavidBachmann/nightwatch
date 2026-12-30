// The player of a public replay site. It loads before the page scripts and
// answers their requests for /live.json and the case's live.json with the
// public frame of the playback moment, so the live view and the case page
// play the captured run as Watchman showed it. One stored clock drives
// everything: the playback start lives in sessionStorage, so the replay
// goes on when the visitor opens another page. Before the replay starts
// and after it ends, every page shows the end of the run.
"use strict";

(function () {
  var key = "nightwatch-replay";
  var realFetch = window.fetch.bind(window);
  var loading = null, timeline = null, frames = {};
  var shownView = "final", swapping = false;
  // memory keeps the clock when the browser refuses storage.
  var memory = null;

  document.documentElement.classList.add("replay-js");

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

  function load() {
    if (!loading) {
      loading = realFetch("/replay/timeline.json", { headers: { Accept: "application/json" } })
        .then(function (r) {
          if (!r.ok) throw new Error("no timeline");
          return r.json();
        })
        .then(function (t) {
          t.start = Date.parse(t.started_at);
          t.end = Date.parse(t.ended_at);
          t.segments.forEach(function (s) {
            s.from_ms = Date.parse(s.from);
            s.to_ms = Date.parse(s.to);
          });
          [t.live, t["case"], t.views].forEach(function (list) {
            list.forEach(function (s) { s.at_ms = Date.parse(s.at); });
          });
          t.run = t.case_id + " " + t.started_at + " " + t.play_ms;
          timeline = t;
          return t;
        });
    }
    return loading;
  }

  // The stored clock: base milliseconds of play at the wall time anchor,
  // and whether the visitor paused.
  function stored() {
    try {
      var s = JSON.parse(window.sessionStorage.getItem(key));
      return s && typeof s.base === "number" && typeof s.anchor === "number" ? s : null;
    } catch (e) {
      return null;
    }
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

  function played(s, now) { return s.paused ? s.base : s.base + (now - s.anchor); }

  // phase is ready, playing, paused or finished.
  function phase(t, now) {
    var s = clockState();
    if (!s || s.run !== t.run) return "ready";
    if (played(s, now) >= t.play_ms) return "finished";
    return s.paused ? "paused" : "playing";
  }

  // watchmanAt maps milliseconds of play to Watchman's time through the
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

  function moment(t, now) {
    var ph = phase(t, now);
    return { phase: ph, at: ph === "playing" || ph === "paused" ? watchmanAt(t, played(clockState(), now)) : t.end };
  }

  // stepAt returns the last step at or before at, or the first one.
  function stepAt(list, at) {
    var out = list[0];
    for (var i = 1; i < list.length && list[i].at_ms <= at; i++) out = list[i];
    return out;
  }

  function frame(path) {
    if (!frames[path]) {
      frames[path] = realFetch(path, { headers: { Accept: "application/json" } }).then(function (r) {
        if (!r.ok) throw new Error("no frame");
        return r.text();
      });
      frames[path].catch(function () { delete frames[path]; });
    }
    return frames[path];
  }

  var livePath = /^\/(live|cases\/NW-[1-9][0-9]*\/live)\.json$/;

  // The page scripts ask for their JSON through this shim. Each answer is
  // the frame of the playback moment, with Watchman's time of that moment.
  window.fetch = function (input, init) {
    var url;
    try {
      url = new URL(typeof input === "string" ? input : input.url, window.location.href);
    } catch (e) {
      return realFetch(input, init);
    }
    if (url.origin !== window.location.origin || !livePath.test(url.pathname)) return realFetch(input, init);
    return load().then(function (t) {
      var list = url.pathname === "/live.json" ? t.live : url.pathname === t.case_path + "/live.json" ? t["case"] : null;
      if (!list || !list.length) return realFetch(input, init);
      var m = moment(t, Date.now());
      return frame(stepAt(list, m.at).path).then(function (body) {
        var v = JSON.parse(body), iso = new Date(m.at).toISOString();
        v.updated_at = iso;
        if ("updated_text" in v) v.updated_text = "Updated " + hhmmss(m.at) + " UTC";
        return new Response(JSON.stringify(v), { status: 200, headers: { "Content-Type": "application/json" } });
      });
    }, function () { return realFetch(input, init); });
  };

  // reveal shows the Activity entries up to the playback moment, and all
  // of them before the replay starts and after it ends.
  function reveal(m) {
    var all = m.phase === "ready" || m.phase === "finished";
    var items = document.querySelectorAll("#activity .activity-item"), newest = null, added = false;
    Array.prototype.forEach.call(items, function (li) {
      var t = li.querySelector("time"), on = all || Date.parse(t.getAttribute("datetime")) <= m.at;
      if (on !== li.hasAttribute("data-shown")) {
        if (on) li.setAttribute("data-shown", "");
        else li.removeAttribute("data-shown");
        added = added || on;
      }
      if (on) newest = li;
    });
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
    var body = byId("activity-body");
    if (added && body) body.scrollTop = body.scrollHeight;
  }

  // banner moves the banner through its states, and points its action at
  // the next page to watch.
  function banner(t, m) {
    var root = byId("demo-banner");
    if (!root) return;
    root.setAttribute("data-replay", m.phase === "paused" ? "playing" : m.phase);
    root.setAttribute("data-paused", m.phase === "paused" ? "true" : "false");
    var live = m.phase !== "ready";
    show("replay-state", live);
    show("replay-controls", live);
    show("replay-quiet", live && t.shortened);
    show("replay-pause", m.phase === "playing");
    show("replay-resume", m.phase === "paused");
    text(byId("replay-state-text"), { ready: "", playing: "Replaying", paused: "Paused", finished: "Replay finished" }[m.phase]);
    var clock = byId("replay-clock");
    if (clock) {
      text(clock, live ? hhmmss(m.at) + " UTC" : "");
      clock.setAttribute("datetime", new Date(m.at).toISOString());
    }
    var action = byId("demo-action"), label = "Replay an incident", href = "/live";
    if (live && window.location.pathname === "/live") {
      label = "Open the case";
      href = t.case_path;
    } else if (live) {
      label = "Open the live view";
    }
    if (action) {
      text(byId("demo-action-text"), label);
      if (action.getAttribute("href") !== href) action.setAttribute("href", href);
    }
    var top = byId("clock");
    if (top && live) {
      var iso = new Date(m.at).toISOString();
      text(top, iso.slice(0, 10) + " " + iso.slice(11, 16) + " UTC");
      top.setAttribute("datetime", iso.slice(0, 19) + "Z");
    }
  }

  // swap puts the case page's snapshot of the playback moment in place of
  // the page's regions, and asks the page script to draw again.
  function swap(t, m) {
    var root = byId("case");
    if (!root || root.getAttribute("data-case-id") !== t.case_id || swapping || !t.views.length) return;
    var want = m.phase === "playing" || m.phase === "paused" ? stepAt(t.views, m.at).path : "final";
    if (want === shownView) return;
    swapping = true;
    realFetch(want === "final" ? t.case_path : want, { headers: { Accept: "text/html" } })
      .then(function (r) {
        if (!r.ok) throw new Error("no snapshot");
        return r.text();
      })
      .then(function (html) {
        var next = new DOMParser().parseFromString(html, "text/html").getElementById("case");
        if (!next) throw new Error("no case in the snapshot");
        Array.prototype.slice.call(root.attributes).forEach(function (a) {
          if (!next.hasAttribute(a.name)) root.removeAttribute(a.name);
        });
        Array.prototype.forEach.call(next.attributes, function (a) { root.setAttribute(a.name, a.value); });
        while (root.firstChild) root.removeChild(root.firstChild);
        Array.prototype.slice.call(next.childNodes).forEach(function (n) { root.appendChild(document.importNode(n, true)); });
        shownView = want;
        document.dispatchEvent(new Event("nightwatch:redraw"));
      })
      .catch(function () {})
      .then(function () { swapping = false; });
  }

  function update() {
    if (!timeline) return;
    var m = moment(timeline, Date.now());
    banner(timeline, m);
    reveal(m);
    swap(timeline, m);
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
        if (!timeline || phase(timeline, Date.now()) !== "ready") return;
        e.preventDefault();
        start();
      });
    }
    var pause = byId("replay-pause"), resume = byId("replay-resume"), restart = byId("replay-restart");
    if (pause) {
      pause.addEventListener("click", function () {
        var s = clockState(), now = Date.now();
        store({ run: s.run, base: played(s, now), anchor: now, paused: true });
        update();
        byId("replay-resume").focus();
      });
    }
    if (resume) {
      resume.addEventListener("click", function () {
        var s = clockState();
        store({ run: s.run, base: s.base, anchor: Date.now(), paused: false });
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
    });
  });
})();
