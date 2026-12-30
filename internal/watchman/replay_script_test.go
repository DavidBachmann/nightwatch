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

const start = "2026-12-30T09:00:00.000Z", end = "2026-12-30T09:01:00.000Z";
const timeline = {format: "nightwatch-replay-1", case_id: "NW-42", case_path: "/cases/NW-42", started_at: start, ended_at: end,
  play_ms: 60000, shortened: false, incomplete: false, segments: [{from: start, to: end, play_ms: 60000}],
  live: [{at: start, path: "/replay/frames/live-000001.json"}, {at: "2026-12-30T09:00:30.000Z", path: "/replay/frames/live-000002.json"}],
  case: [], views: []};
const run = "NW-42 " + start + " 60000";
const files = {"/replay/timeline.json": JSON.stringify(timeline), "/replay/frames/live-000001.json": "{\"n\": 1}",
  "/replay/frames/live-000002.json": "{\"n\": 2}", "/live.json": "{\"n\": \"static\"}"};

function env(storage, hang) {
  const store = new Map(Object.entries(storage || {}));
  const timers = [];
  let clock = 0;
  const window = {
    location: {href: "https://replay.test/live", origin: "https://replay.test", pathname: "/live", reload() {}},
    sessionStorage: {getItem: (k) => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k)},
    setTimeout: (fn, ms) => timers.push({fn, at: clock + ms}),
    clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].fn = null; },
    setInterval: () => 0,
    fetch: (input, init) => {
      const path = new URL(typeof input === "string" ? input : input.url, "https://replay.test").pathname;
      const signal = init && init.signal;
      return new Promise((resolve, reject) => {
        if (signal) {
          if (signal.aborted) return reject(signal.reason);
          signal.addEventListener("abort", () => reject(signal.reason));
        }
        if ((hang || []).includes(path)) return;
        resolve(path in files ? new Response(files[path], {status: 200}) : new Response("", {status: 404}));
      });
    },
  };
  const document = {documentElement: {classList: {add() {}}}, getElementById: () => null, querySelector: () => null,
    querySelectorAll: () => [], addEventListener() {}, dispatchEvent() {}};
  vm.runInContext(src, vm.createContext({window, document, URL, Response, Promise, JSON, Date, Math, isFinite, DOMException,
    AbortController, Event, DOMParser: function () {}}));
  return {window, store, advance(ms) {
    clock += ms;
    for (const t of timers) if (t.fn && t.at <= clock) { const f = t.fn; t.fn = null; f(); }
  }};
}

// settle waits a little for p, and names the outcome.
function settle(p) {
  return Promise.race([p.then((r) => r.json().then((v) => "answer " + v.n), (e) => "error " + (e && e.name)),
    new Promise((resolve) => setTimeout(() => resolve("no answer"), 300))]);
}

const failures = [];
function expect(name, got, want) { if (got !== want) failures.push(name + ": got " + got + ", want " + want); }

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

  // The caller's abort signal ends the answer, before and during it.
  let ctl = new AbortController();
  ctl.abort();
  expect("an aborted signal", await settle(env({"nightwatch-replay": playing}).window.fetch("/live.json", {signal: ctl.signal})),
    "error AbortError");
  ctl = new AbortController();
  const waiting = env({"nightwatch-replay": playing}, ["/replay/frames/live-000001.json"]).window.fetch("/live.json", {signal: ctl.signal});
  await new Promise((resolve) => setTimeout(resolve, 20));
  ctl.abort();
  expect("a signal that aborts while the frame loads", await settle(waiting), "error AbortError");

  // A timeline request that never answers gives up after its timeout, and
  // the pages get the site's own file.
  let e = env({"nightwatch-replay": playing}, ["/replay/timeline.json"]);
  let p = e.window.fetch("/live.json");
  await new Promise((resolve) => setTimeout(resolve, 20));
  e.advance(10000);
  expect("a timeline that never answers", await settle(p), "answer static");
  // A frame request that never answers gives up too.
  e = env({"nightwatch-replay": playing}, ["/replay/frames/live-000001.json"]);
  p = e.window.fetch("/live.json");
  await new Promise((resolve) => setTimeout(resolve, 20));
  e.advance(10000);
  expect("a frame that never answers", (await settle(p)).startsWith("error"), true);

  for (const f of failures) console.log(f);
  process.exit(failures.length ? 1 : 0);
})();
`

// The player discards a stored clock of another shape, keeps the playback
// within the timeline, honours the caller's abort signal, and gives up on
// a request of its own that never answers. It runs in Node, with a stubbed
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
