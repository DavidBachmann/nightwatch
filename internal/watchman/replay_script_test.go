package watchman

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
// path of the page, its elements by ID and the Activity entries.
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
  const window = {
    location: {href: "https://replay.test" + path, origin: "https://replay.test", pathname: path, reload() { reloads++; }},
    sessionStorage: {getItem: (k) => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k)},
    setTimeout: (fn, ms) => timers.push({fn, at: clock + ms}),
    clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
    setInterval: (fn) => { intervals.push(fn); return 0; },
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
    getElementById: byId, querySelector: () => null,
    querySelectorAll: (sel) => sel === "#activity .activity-item" && page && page.items ? page.items : [],
    createElement: () => node({}), importNode: (n) => n, addEventListener: (type, fn) => { listeners[type] = fn; }, dispatchEvent() {}};
  vm.runInContext(src, vm.createContext({window, document, URL, Response, Promise, JSON, Date, Math, isFinite, DOMException,
    AbortController, Event, DOMParser}));
  return {window, store, listeners, classes, reloads: () => reloads, advance(ms) {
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
