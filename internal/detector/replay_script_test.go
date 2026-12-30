package detector

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// replayHarness runs the player in a Node vm context with a stubbed
// window and document. It prints one line for each failed check, and
// exits 3 when Node lacks what the player needs.
const replayHarness = `"use strict";
const vm = require("node:vm");
const fs = require("node:fs");
if (typeof Response !== "function" || typeof AbortController !== "function" || typeof DOMException !== "function") process.exit(3);
const src = fs.readFileSync(process.argv[2], "utf8");

const failures = [];
function expect(name, got, want) { if (got !== want) failures.push(name + ": got " + got + ", want " + want); }
// Every promise of the player that rejects must have a handler.
process.on("unhandledRejection", (e) => failures.push("a rejection without a handler: " + (e && e.name)));

const start = "2026-12-30T09:00:00.000Z", end = "2026-12-30T09:01:00.000Z";
const timeline = {format: "nightwatch-replay-1", case_id: "NW-42", case_path: "/cases/NW-42", started_at: start, ended_at: end,
  opened_at: start, play_ms: 60000, shortened: false, incomplete: false, segments: [{from: start, to: end, play_ms: 60000}],
  live: [{at: start, path: "/replay/frames/live-000001.json"}, {at: "2026-12-30T09:00:30.000Z", path: "/replay/frames/live-000002.json"}],
  case: [], views: [], overview: [], case_list: []};
const run = "NW-42 " + start + " 60000";
const files = {"/replay/timeline.json": JSON.stringify(timeline), "/replay/frames/live-000001.json": "{\"n\": 1}",
  "/replay/frames/live-000002.json": "{\"n\": 2}", "/live.json": "{\"n\": \"static\"}"};

// node is a stub element with attributes, children, listeners and the
// hidden flag.
function node(attrs) {
  const n = {attrs: Object.assign({}, attrs), children: [], listeners: {}, hidden: false, style: {}, textContent: "", className: "",
    getAttribute: (k) => k in n.attrs ? n.attrs[k] : null, setAttribute: (k, v) => { n.attrs[k] = String(v); },
    hasAttribute: (k) => k in n.attrs, removeAttribute: (k) => { delete n.attrs[k]; },
    appendChild: (c) => { n.children.push(c); return c; },
    removeChild: (c) => { n.children.splice(n.children.indexOf(c), 1); return c; },
    insertBefore: (c, ref) => { const i = n.children.indexOf(ref); n.children.splice(i < 0 ? n.children.length : i, 0, c); return c; },
    addEventListener: (type, fn) => { n.listeners[type] = fn; }, focus() {},
    querySelector: () => null, querySelectorAll: () => []};
  Object.defineProperty(n, "id", {get: () => n.attrs.id, set: (v) => { n.attrs.id = v; }});
  Object.defineProperty(n, "firstChild", {get: () => n.children[0] || null});
  Object.defineProperty(n, "childNodes", {get: () => n.children});
  Object.defineProperty(n, "attributes", {get: () => Object.entries(n.attrs).map(([name, value]) => ({name, value}))});
  return n;
}

// DOMParser reads a stub snapshot: the region with the given ID holds one
// child whose text attribute is the whole served body.
function DOMParser() {}
DOMParser.prototype.parseFromString = (body) => ({getElementById: (id) => {
  const r = node({id});
  r.appendChild(node({text: body}));
  return r;
}});

// env runs the player with a stubbed window and document. page holds the
// path of the page, its elements by ID and the Activity entries. page.now
// replaces the wall clock, and page.reduced asks for less motion.
function env(storage, hang, page, more) {
  const store = new Map(Object.entries(storage || {}));
  const served = Object.assign({}, files, more || {});
  const ids = (page && page.ids) || {};
  const path = (page && page.path) || "/live";
  const listeners = {};
  const timers = [];
  const intervals = [];
  const classes = new Set();
  let clock = 0, reloads = 0;
  const Wall = page && page.now ? class extends Date {} : Date;
  if (page && page.now) Wall.now = page.now;
  const window = {
    location: {href: "https://replay.test" + path, origin: "https://replay.test", pathname: path, reload() { reloads++; }},
    sessionStorage: {getItem: (k) => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k)},
    setTimeout: (fn, ms) => timers.push({fn, at: clock + ms}),
    clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
    setInterval: (fn) => { intervals.push(fn); return 0; },
    matchMedia: () => ({matches: !!(page && page.reduced)}),
    fetch: (input, init) => {
      const path = new URL(typeof input === "string" ? input : input.url, "https://replay.test").pathname;
      const signal = init && init.signal;
      return new Promise((resolve, reject) => {
        if (signal) {
          if (signal.aborted) return reject(signal.reason);
          signal.addEventListener("abort", () => reject(signal.reason));
        }
        if ((hang || []).includes(path)) return;
        resolve(path in served ? new Response(served[path], {status: 200}) : new Response("", {status: 404}));
      });
    },
  };
  const byId = (id) => ids[id] || Object.values(ids).flatMap((n) => n.children).find((c) => c.id === id) || null;
  const document = {documentElement: {classList: {add: (c) => classes.add(c), remove: (c) => classes.delete(c)}},
    getElementById: byId, querySelector: () => null, visibilityState: "visible",
    querySelectorAll: (sel) => sel === "#activity .activity-item" && page && page.items ? page.items : [],
    createElement: () => node({}), createTextNode: (s) => ({textContent: s}), importNode: (n) => n,
    addEventListener: (type, fn) => { listeners[type] = fn; }, dispatchEvent() {}};
  vm.runInContext(src, vm.createContext({window, document, URL, Response, Promise, JSON, Date: Wall, Math, isFinite, DOMException,
    AbortController, Event, DOMParser}));
  return {window, document, store, listeners, classes, reloads: () => reloads, tick: () => intervals.forEach((f) => f()), advance(ms) {
    clock += ms;
    for (const t of timers) if (t.fn && t.at <= clock) { const f = t.fn; t.fn = null; f(); }
  }, tick() { intervals.forEach((f) => f()); }};
}

// activity is the Activity panel: a scroll box and one entry at each of
// the given times, in page order.
function activity(times) {
  const body = node({id: "activity-body"});
  body.scrollTop = 0;
  const items = times.map((at) => {
    const li = node({});
    li.querySelector = (sel) => sel === "time" ? {getAttribute: () => at} : null;
    return li;
  });
  return {body, items};
}

// settle waits a little for p, and names the outcome.
function settle(p) {
  return Promise.race([p.then((r) => r.json().then((v) => "answer " + v.n), (e) => "error " + (e && e.name)),
    new Promise((resolve) => setTimeout(() => resolve("no answer"), 300))]);
}
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

(async () => {
  const now = Date.now();
  // A malformed stored clock is discarded, so the pages show the end.
  for (const [name, raw] of [
    ["an anchor that is not finite", '{"run": "' + run + '", "base": 5, "anchor": 1e400, "paused": false}'],
    ["a pause that is not a boolean", '{"run": "' + run + '", "base": 0, "anchor": ' + now + ', "paused": "no"}'],
    ["a negative base", '{"run": "' + run + '", "base": -5, "anchor": ' + now + ', "paused": true}'],
    ["text that is not JSON", '{"run": '],
  ]) {
    const e = env({"nightwatch-replay": raw});
    expect(name, await settle(e.window.fetch("/live.json")), "answer 2");
    expect(name + " stays stored", e.store.has("nightwatch-replay"), false);
  }
  // A valid clock plays: the first moment shows the first frame.
  const playing = JSON.stringify({run, base: 0, anchor: now, paused: false});
  expect("a valid clock", await settle(env({"nightwatch-replay": playing}).window.fetch("/live.json")), "answer 1");
  // A paused clock past the end shows the end.
  const past = JSON.stringify({run, base: 10 * 60000, anchor: now, paused: true});
  expect("a clock past the end", await settle(env({"nightwatch-replay": past}).window.fetch("/live.json")), "answer 2");

  // The caller's abort signal ends the answer, before and during it. An
  // aborted request leaves no promise that rejects without a handler, also
  // on a path that the player hands to the site.
  let ctl = new AbortController();
  ctl.abort();
  expect("an aborted signal", await settle(env({"nightwatch-replay": playing}).window.fetch("/live.json", {signal: ctl.signal})),
    "error AbortError");
  expect("an aborted signal on a path without frames", await settle(env({"nightwatch-replay": playing}).window.fetch("/cases/NW-42/live.json",
    {signal: ctl.signal})), "error AbortError");
  ctl = new AbortController();
  const waiting = env({"nightwatch-replay": playing}, ["/replay/frames/live-000001.json"]).window.fetch("/live.json", {signal: ctl.signal});
  await pause(20);
  ctl.abort();
  expect("a signal that aborts while the frame loads", await settle(waiting), "error AbortError");

  // A timeline request that never answers gives up after its timeout, and
  // the pages get the site's own file.
  let e = env({"nightwatch-replay": playing}, ["/replay/timeline.json"]);
  let p = e.window.fetch("/live.json");
  await pause(20);
  e.advance(10000);
  expect("a timeline that never answers", await settle(p), "answer static");
  // A frame request that never answers gives up too.
  e = env({"nightwatch-replay": playing}, ["/replay/frames/live-000001.json"]);
  p = e.window.fetch("/live.json");
  await pause(20);
  e.advance(10000);
  expect("a frame that never answers", (await settle(p)).startsWith("error"), true);

  // The banner shows the play's position and its total in minutes and
  // seconds while the replay plays or is paused. A finished replay says
  // so, and its note on shortened waits goes.
  {
    const long = JSON.stringify(Object.assign({}, timeline, {play_ms: 65500, shortened: true,
      segments: [{from: start, to: end, play_ms: 65500}]}));
    const longRun = "NW-42 " + start + " 65500";
    const clockAt = (ms) => JSON.stringify({run: longRun, base: ms, anchor: now, paused: true});
    for (const [name, clock, state, progress, quiet] of [
      ["a replay that has not started", null, "", "", false],
      ["the first moment", JSON.stringify({run: longRun, base: 0, anchor: now, paused: false}), "Replaying", "0:00 of 1:05", true],
      ["a paused replay", clockAt(32999), "Paused", "0:32 of 1:05", true],
      ["a finished replay", clockAt(10 * 60000), "Replay finished", "1:05 of 1:05", false],
    ]) {
      const ids = {};
      for (const id of ["demo-banner", "replay-state-text", "replay-progress", "replay-quiet"]) ids[id] = node({id});
      ids["replay-progress"].hidden = ids["replay-quiet"].hidden = true;
      env(clock ? {"nightwatch-replay": clock} : {}, [], {ids}, {"/replay/timeline.json": long}).listeners.DOMContentLoaded();
      await pause(20);
      expect(name + ": state", ids["replay-state-text"].textContent, state);
      expect(name + ": progress", ids["replay-progress"].textContent, progress);
      expect(name + ": progress shown", !ids["replay-progress"].hidden, !!clock);
      expect(name + ": note on shortened waits", !ids["replay-quiet"].hidden, quiet);
    }
  }

  // Until the first live frame that holds the case, the live view shows a
  // notice in place of its card: before the case's first frame, and while
  // the live view has not caught up with it. A live frame without the case
  // after it, and the end of the run, show the card.
  {
    const pausedAt = (ms) => JSON.stringify({run, base: ms, anchor: now, paused: true});
    const unopened = JSON.stringify(Object.assign({}, timeline, {opened_at: "2026-12-30T09:00:20.000Z",
      live: [{at: start, path: "/replay/frames/live-000001.json"}, {at: "2026-12-30T09:00:30.000Z", path: "/replay/frames/live-000002.json"},
        {at: "2026-12-30T09:00:50.000Z", path: "/replay/frames/live-000003.json"}]}));
    const frames = {"/replay/timeline.json": unopened, "/replay/frames/live-000002.json": "{\"n\": 2, \"case\": {\"case_id\": \"NW-42\"}}",
      "/replay/frames/live-000003.json": "{\"n\": 3}"};
    for (const [name, clock, answer, want] of [
      ["before the case opens", pausedAt(10000), "answer 1", true],
      ["before the live view holds the case", pausedAt(25000), "answer 1", true],
      ["once the live view holds the case", pausedAt(40000), "answer 2", false],
      ["a live frame without the case after it", pausedAt(55000), "answer 3", false],
      ["the end of the run", pausedAt(10 * 60000), "answer 3", false],
      ["before a replay", null, "answer 3", false],
    ]) {
      const live = node({id: "live"});
      const e = env(clock ? {"nightwatch-replay": clock} : {}, [], {ids: {live}}, frames);
      expect(name + ": frame", await settle(e.window.fetch("/live.json")), answer);
      const note = live.children.find((n) => n.id === "replay-live-unopened");
      expect(name + ": marked", live.getAttribute("data-replay"), want ? "unopened" : null);
      expect(name + ": notice", !!note && !note.hidden, want);
      if (want && note) expect(name + ": notice text", note.children[0] && note.children[0].textContent, "No case is open yet.");
    }
    // Before the case's first frame, the notice shows once the page loads,
    // before the live view's first answer.
    const live = node({id: "live"});
    env({"nightwatch-replay": pausedAt(10000)}, [], {ids: {live}}, frames).listeners.DOMContentLoaded();
    await pause(20);
    expect("a page that loads before the case: marked", live.getAttribute("data-replay"), "unopened");
  }

  // Before the case's first frame, the case page hides its regions behind
  // a fixed notice. After it, the page shows no such notice.
  const opening = JSON.stringify(Object.assign({}, timeline, {opened_at: "2026-12-30T09:00:30.000Z",
    views: [{at: start, path: "/replay/case/000002"}]}));
  const caseRoot = () => {
    const r = node({"data-case-id": "NW-42"});
    r.appendChild(node({}));
    r.appendChild(node({}));
    return r;
  };
  for (const [name, clock, want] of [
    ["a case that has not opened", playing, true],
    ["a case that has opened", JSON.stringify({run, base: 40000, anchor: now, paused: true}), false],
  ]) {
    const root = caseRoot();
    env({"nightwatch-replay": clock}, [], {ids: {case: root}}, {"/replay/timeline.json": opening}).listeners.DOMContentLoaded();
    await pause(20);
    const note = root.children.find((n) => n.id === "replay-unopened");
    expect(name + ": notice", !!note, want);
    if (want && note) {
      expect(name + ": notice text", note.children[0] && note.children[0].textContent, "This case has not opened yet in the replay.");
      expect(name + ": regions hidden", root.children.filter((n) => n !== note).every((n) => n.hidden), true);
    }
  }

  // The overview and the case list show the snapshot of the playback
  // moment, and their own page, the end of the run, before the replay
  // starts and after it ends. The page hides its main region until the
  // snapshot is in place.
  const clocked = JSON.stringify(Object.assign({}, timeline, {
    overview: [{at: start, path: "/replay/overview/000001"}, {at: "2026-12-30T09:00:30.000Z", path: "/replay/overview/000002"}],
    case_list: [{at: start, path: "/replay/cases/000001"}, {at: "2026-12-30T09:00:30.000Z", path: "/replay/cases/000002"}]}));
  const snapshots = {"/replay/timeline.json": clocked, "/replay/overview/000001": "overview 1", "/replay/overview/000002": "overview 2",
    "/replay/cases/000001": "cases 1", "/replay/cases/000002": "cases 2", "/": "overview end", "/cases": "cases end"};
  const page = (path) => {
    const main = node({id: "main"});
    main.appendChild(node({text: path === "/" ? "overview end" : "cases end"}));
    return {path, ids: {main, "replay-restart": node({id: "replay-restart"})}};
  };
  const shown = (p) => p.ids.main.children.map((n) => n.attrs.text).join("|");
  const at = (ms) => JSON.stringify({run, base: ms, anchor: now, paused: true});
  for (const [name, path, clock, want] of [
    ["the overview before the case", "/", at(10000), "overview 1"],
    ["the overview after the case", "/", at(40000), "overview 2"],
    ["the case list before the case", "/cases", at(10000), "cases 1"],
    ["the case list after the case", "/cases", at(40000), "cases 2"],
    ["the case list at the end", "/cases", at(10 * 60000), "cases end"],
    ["the overview before a replay", "/", null, "overview end"],
  ]) {
    const p = page(path);
    const e = env(clock ? {"nightwatch-replay": clock} : {}, [], p, snapshots);
    expect(name + ": hidden at load", e.classes.has("replay-pending"), !!clock);
    e.listeners.DOMContentLoaded();
    await pause(20);
    expect(name, shown(p), want);
    expect(name + ": hidden after the swap", e.classes.has("replay-pending"), false);
  }
  // A timeline that never answers shows the page itself after its timeout.
  {
    const e = env({"nightwatch-replay": at(10000)}, ["/replay/timeline.json"], page("/"), snapshots);
    e.listeners.DOMContentLoaded();
    await pause(20);
    e.advance(10000);
    await pause(20);
    expect("a timeline that never answers: hidden", e.classes.has("replay-pending"), false);
  }
  // Restart after a played-out replay shows the start of the run on the
  // case list and the overview, not the end that they showed.
  for (const path of ["/cases", "/"]) {
    const p = page(path);
    const e = env({"nightwatch-replay": at(10 * 60000)}, [], p, snapshots);
    e.listeners.DOMContentLoaded();
    await pause(20);
    p.ids["replay-restart"].listeners.click();
    expect("restart on " + path + ": reload", e.reloads(), 1);
    const again = page(path);
    env(Object.fromEntries(e.store), [], again, snapshots).listeners.DOMContentLoaded();
    await pause(20);
    expect("restart on " + path, shown(again), path === "/" ? "overview 1" : "cases 1");
  }

  // The Activity holds the newest entry first. Before a replay, every
  // entry shows and none has the mark of a new entry. During the
  // playback, each entry that the playback shows gets data-fresh for 4
  // seconds; the entries that the page showed at load get no mark. The
  // list goes to its top for a new entry, unless the visitor scrolled it.
  {
    const times = [end, "2026-12-30T09:00:20.000Z", "2026-12-30T09:00:10.000Z", start];
    const shownOf = (a) => a.items.map((li) => li.hasAttribute("data-shown") ? "s" : "-").join("");
    const markedOf = (a) => a.items.map((li) => li.hasAttribute("data-fresh") ? "f" : "-").join("");
    let a = activity(times);
    env({}, [], {ids: {"activity-body": a.body}, items: a.items}).listeners.DOMContentLoaded();
    await pause(20);
    expect("before a replay: shown", shownOf(a), "ssss");
    expect("before a replay: marked", markedOf(a), "----");

    a = activity(times);
    const clockAt = (ms) => JSON.stringify({run, base: ms, anchor: Date.now(), paused: false});
    const e = env({"nightwatch-replay": clockAt(5000)}, [], {ids: {"activity-body": a.body}, items: a.items});
    e.listeners.DOMContentLoaded();
    await pause(20);
    expect("at load: shown", shownOf(a), "---s");
    expect("at load: marked", markedOf(a), "----");
    a.body.scrollTop = 0.5;
    e.store.set("nightwatch-replay", clockAt(15000));
    e.tick();
    expect("a new entry: shown", shownOf(a), "--ss");
    expect("a new entry: marked", markedOf(a), "--f-");
    expect("a new entry: scroll", a.body.scrollTop, 0);
    e.advance(2000);
    a.body.scrollTop = 120;
    e.store.set("nightwatch-replay", clockAt(25000));
    e.tick();
    expect("a new entry in a scrolled list: marked", markedOf(a), "-ff-");
    expect("a new entry in a scrolled list: scroll", a.body.scrollTop, 120);
    e.advance(2000);
    expect("4 seconds after the first mark", markedOf(a), "-f--");
    e.advance(2000);
    expect("4 seconds after the second mark", markedOf(a), "----");
    a.body.scrollTop = 0;
    e.store.set("nightwatch-replay", clockAt(60000));
    e.tick();
    expect("the end: shown", shownOf(a), "ssss");
    expect("the end: marked", markedOf(a), "f---");
  }

  // At the operator's approval the replay stops and waits for the
  // visitor. The click on the card's button goes on with decided "you",
  // and 30 visible seconds without a click go on with decided "timeout".
  // Time on a hidden page does not count. The banner, the card, the
  // notice above the Activity and the approval entry follow the decision.
  {
    const decision = {at: "2026-12-30T09:00:20.000Z", approved_at: "2026-12-30T09:00:30.000Z", play_ms: 20000, label: "End this session",
      target: "Session 3", href: "/cases/NW-42#containment"};
    const deciding = JSON.stringify(Object.assign({}, timeline, {decision}));
    const keyed = JSON.stringify(Object.assign({}, timeline, {decision: Object.assign({}, decision, {label: "Revoke this key",
      target: "the Acme Analytics key"})}));
    const reset = JSON.stringify(Object.assign({}, timeline, {decision: Object.assign({}, decision,
      {label: "End all sessions and require a password reset", target: "Account 7"})}));
    const t0 = 1.8e12;
    const visitor = "You approved ending Session 3. In the live run, an operator approved at 09:00:30 UTC.";
    // decisionPage is a page with the banner, the containment card, the
    // Activity and its approval entry, on a wall clock that the test moves.
    const decisionPage = (reduced) => {
      const p = {wall: t0, reduced, ids: {}};
      p.now = () => p.wall;
      for (const id of ["demo-banner", "replay-state-text", "replay-progress", "replay-pause", "replay-resume", "replay-restart",
        "demo-action", "demo-action-text", "demo-action-left", "activity", "activity-body", "containment", "containment-decide", "containment-decide-button",
        "containment-decide-label", "containment-decide-text", "containment-decide-note", "containment-decide-done",
        "containment-decide-at"]) {
        p.ids[id] = node({id});
      }
      p.ids.containment.setAttribute("data-containment", "proposed");
      p.ids["containment-decide"].hidden = p.ids["containment-decide-done"].hidden = p.ids["demo-action-left"].hidden = true;
      p.ids["activity"].appendChild(p.ids["activity-body"]);
      p.entry = node({"data-visitor": visitor});
      p.text = node({});
      p.text.textContent = "An operator approved ending Session 3.";
      p.entry.querySelector = (sel) => sel === "time" ? {getAttribute: () => decision.approved_at} : sel === ".activity-text" ? p.text : null;
      p.items = [p.entry];
      return p;
    };
    const clockAt = (base, more) => JSON.stringify(Object.assign({run, base, anchor: t0, paused: false}, more || {}));
    const open = async (clock, reduced, tl) => {
      const p = decisionPage(reduced);
      const e = env({"nightwatch-replay": clock}, [], p, {"/replay/timeline.json": tl || deciding});
      e.listeners.DOMContentLoaded();
      await pause(20);
      return {p, e, stored: () => JSON.parse(e.store.get("nightwatch-replay")), step: (ms) => { p.wall += ms; e.tick(); }};
    };

    // The clock stops at the decision: well past it, the live view still
    // gets the frame of the decision's moment.
    let r = await open(clockAt(19000));
    r.step(30000);
    expect("past the decision: frame", await settle(r.e.window.fetch("/live.json")), "answer 1");
    expect("past the decision: phase", r.p.ids["demo-banner"].getAttribute("data-replay"), "deciding");
    expect("deciding: state", r.p.ids["replay-state-text"].textContent, "Your decision");
    expect("deciding: progress", r.p.ids["replay-progress"].textContent, "Waiting for you");
    expect("deciding: action", r.p.ids["demo-action-text"].textContent, "Human decision needed");
    expect("deciding: action link", r.p.ids["demo-action"].getAttribute("href"), decision.href);
    // The step past the decision counted one visible second of the wait.
    expect("deciding: seconds left", JSON.stringify([r.p.ids["demo-action-left"].hidden, r.p.ids["demo-action-left"].textContent]),
      JSON.stringify([false, "29 s"]));
    expect("deciding: pause hidden", r.p.ids["replay-pause"].hidden, true);
    expect("deciding: card block", r.p.ids["containment-decide"].hidden, false);
    expect("deciding: card button", r.p.ids["containment-decide-button"].hidden, false);
    expect("deciding: approval time", r.p.ids["containment-decide-at"].textContent, "09:00:30");
    const notice = r.p.ids.activity.children.find((n) => n.id === "replay-decide");
    expect("deciding: notice before the list", !!notice && r.p.ids.activity.children.indexOf(notice) === 0 && !notice.hidden, true);
    expect("deciding: notice text", notice && notice.children[0].children.map((c) => c.textContent).join(""),
      "Waiting for you. The investigator recommends ending Session 3. Review the evidence, then decide.");
    expect("deciding: notice link", notice && notice.children[1].getAttribute("href"), decision.href);
    // The click sends nothing and goes on from the decision.
    const button = r.p.ids["containment-decide-button"];
    r.e.listeners.click({target: {closest: (sel) => sel === "#containment-decide-button" ? button : null}});
    let s = r.stored();
    expect("the click", JSON.stringify([s.base, s.anchor, s.paused, s.decided]), JSON.stringify([20000, r.p.wall, false, "you"]));
    expect("after the click: phase", r.p.ids["demo-banner"].getAttribute("data-replay"), "playing");
    expect("after the click: card line", r.p.ids["containment-decide-done"].hidden, false);
    expect("after the click: card button", r.p.ids["containment-decide-button"].hidden, true);
    expect("after the click: notice", notice && notice.hidden, true);
    expect("after the click: no count", r.p.ids["demo-action-left"].hidden, true);
    expect("after the click: no timeout notice", r.p.ids.activity.children.some((n) => n.id === "replay-timeout"), false);
    r.step(15000);
    expect("after the click: the visitor's words", r.p.text.textContent, visitor);
    r.p.ids.containment.setAttribute("data-containment", "running");
    r.step(250);
    expect("once the card shows the approval", r.p.ids["containment-decide"].hidden, true);
    // Pause and Resume keep the decision.
    r.p.ids["replay-pause"].listeners.click();
    r.p.ids["replay-resume"].listeners.click();
    expect("pause and resume keep the decision", r.stored().decided, "you");
    // At the end, the entry keeps the visitor's words until a restart.
    r.step(60000);
    expect("at the end: the visitor's words", r.p.text.textContent, visitor);
    // Restart clears the decision and the wait, and the operator's words
    // come back.
    r.p.ids["replay-restart"].listeners.click();
    s = r.stored();
    expect("restart", JSON.stringify([s.base, s.paused, s.decided, s.waited]), JSON.stringify([0, false, undefined, undefined]));
    r.step(250);
    expect("after a restart: the operator's words", r.p.text.textContent, "An operator approved ending Session 3.");

    // 30 visible seconds go on by themselves. A hidden page holds the wait.
    r = await open(clockAt(20000));
    for (let i = 0; i < 40; i++) r.step(250);
    expect("10 visible seconds", r.stored().waited, 10000);
    expect("10 visible seconds: seconds left", r.p.ids["demo-action-left"].textContent, "20 s");
    r.e.document.visibilityState = "hidden";
    r.e.listeners.visibilitychange();
    for (let i = 0; i < 40; i++) r.step(250);
    expect("10 hidden seconds", r.stored().waited, 10000);
    r.e.document.visibilityState = "visible";
    r.e.listeners.visibilitychange();
    for (let i = 0; i < 79; i++) r.step(250);
    expect("29.75 visible seconds", r.p.ids["demo-banner"].getAttribute("data-replay"), "deciding");
    expect("29.75 visible seconds: seconds left", r.p.ids["demo-action-left"].textContent, "1 s");
    r.step(250);
    s = r.stored();
    expect("30 visible seconds", JSON.stringify([s.base, s.anchor, s.paused, s.decided]), JSON.stringify([20000, r.p.wall, false, "timeout"]));
    r.step(15000);
    expect("after a timeout: the operator's words", r.p.text.textContent, "An operator approved ending Session 3.");
    expect("after a timeout: no count", r.p.ids["demo-action-left"].hidden, true);
    // The notice says that the wait ran out, until a restart.
    const timeout = () => r.p.ids.activity.children.find((n) => n.id === "replay-timeout");
    const kids = r.p.ids.activity.children;
    expect("after a timeout: notice before the list", !!timeout() && !timeout().hidden &&
      kids.indexOf(timeout()) < kids.indexOf(r.p.ids["activity-body"]), true);
    expect("after a timeout: notice text", timeout() && timeout().children[0].textContent,
      "No answer in 30 seconds. The replay shows what the real team decided.");
    expect("after a timeout: no decision notice", r.p.ids.activity.children.find((n) => n.id === "replay-decide").hidden, true);
    r.step(60000);
    expect("after a timeout: the notice at the end", timeout().hidden, false);
    r.p.ids["replay-restart"].listeners.click();
    r.step(250);
    expect("after a restart: no timeout notice", timeout().hidden, true);
    // A stalled page counts at most one second for one update.
    r = await open(clockAt(20000, {waited: 1000}));
    r.step(250);
    r.step(20000);
    expect("a stalled page", r.stored().waited, 2250);

    // The underline shows the share of the wait that is left, in whole
    // seconds with less motion.
    for (const [name, waited, reduced, want] of [["a third of the wait", 10000, false, "scaleX(0.6667)"],
      ["half of the wait", 15500, false, "scaleX(0.4833)"], ["half of the wait with less motion", 15500, true, "scaleX(0.5)"]]) {
      r = await open(clockAt(20000, {waited}), reduced);
      const line = r.p.ids["demo-action"].children.find((n) => n.id === "demo-action-wait");
      expect(name, line && !line.hidden && line.style.transform, want);
    }
    // A key's decision reads "revoking".
    r = await open(clockAt(20000), false, keyed);
    const keyNotice = r.p.ids.activity.children.find((n) => n.id === "replay-decide");
    expect("a key's notice", keyNotice && keyNotice.children[0].children[1].textContent,
      " The investigator recommends revoking the Acme Analytics key. Review the evidence, then decide.");
    // An account's decision names the reset, and its button says so.
    r = await open(clockAt(20000), false, reset);
    const resetNotice = r.p.ids.activity.children.find((n) => n.id === "replay-decide");
    expect("an account's notice", resetNotice && resetNotice.children[0].children[1].textContent,
      " The investigator recommends ending all sessions of Account 7 and requiring a password reset. Review the evidence, then decide.");
    expect("an account's button", r.p.ids["containment-decide-label"].textContent, "End all sessions and require a password reset");

    // A clock without the new fields stays and waits; a decision or a
    // wait of another shape is discarded.
    r = await open(clockAt(25000));
    expect("a clock without a decision", r.p.ids["demo-banner"].getAttribute("data-replay"), "deciding");
    for (const [name, more] of [["a decision of another kind", {decided: "maybe"}], ["a negative wait", {waited: -1}],
      ["a wait that is not a number", {waited: "10"}]]) {
      const e = env({"nightwatch-replay": clockAt(25000, more)}, [], {}, {"/replay/timeline.json": deciding});
      expect(name, await settle(e.window.fetch("/live.json")), "answer 2");
      expect(name + " stays stored", e.store.has("nightwatch-replay"), false);
    }
  }

  await pause(50);
  for (const f of failures) console.log(f);
  process.exit(failures.length ? 1 : 0);
})();
`

// The player discards a stored clock of another shape, keeps the playback
// within the timeline, honours the caller's abort signal, and gives up on
// a request of its own that never answers. No promise of the player
// rejects without a handler. Before the case's first frame, the case page
// says that the case has not opened yet. The overview and the case list
// show the snapshot of the playback moment, also after Restart. The
// Activity shows its newest entry first and marks each entry that the
// playback shows for a few seconds. It runs in Node, with a stubbed
// window and document; the test skips without Node.
func TestReplayScriptHandlesBadInput(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	harness, script := filepath.Join(dir, "harness.js"), filepath.Join(dir, "replay.js")
	if err := os.WriteFile(harness, []byte(replayHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, replayScript, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, harness, script).CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit) && exit.ExitCode() == 3:
		t.Skip("this node lacks Response, AbortController or DOMException")
	default:
		t.Fatalf("the player failed checks: %v\n%s", err, out)
	}
}
