package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

const feedMappingForTests = `{"version":1}`

// feedHarness is a deployment without the demo, and the next run for it
// that connects an app.
func feedHarness(t *testing.T) (*harness, func(t *testing.T) Options, *int) {
	t.Helper()
	h := newHarness(t)
	h.api.onList = operatorAddsConnectors
	h.fly.find["nightwatch-notifier"] = ""
	p := firstRunPrompter(t)
	p.confirm["Deploy the demo app"] = false
	if out, err := h.run(context.Background(), Options{}, p); err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	imports := new(int)
	return h, func(t *testing.T) Options {
		t.Helper()
		o, _, err := LastRun(h.repo)
		if err != nil {
			t.Fatal(err)
		}
		path, there, err := FindMapping(context.Background(), h.fly, "nightwatch-detector", "my-api", []byte(feedMappingForTests))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := readConfig(h.repo + "/deploy/detector.example.json")
		if err != nil {
			t.Fatal(err)
		}
		doc["feeds"] = []any{map[string]any{"name": "my-api", "fly_app": "my-api", "environment": "production", "org_slug": "personal",
			"token_env": "NIGHTWATCH_FLY_LOGS_TOKEN", "mapping_path": path, "allowed_routes": []any{"/v1/items"}}}
		config, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		old, err := readOptional(OperatorConfigPath(h.repo, "detector"))
		if err != nil {
			t.Fatal(err)
		}
		o.Feed = &Feed{App: "my-api", DetectorConfig: config, OldConfig: old, Mapping: []byte(feedMappingForTests), MappingPath: path, MappingThere: there,
			TokenEnv: "NIGHTWATCH_FLY_LOGS_TOKEN", Digest: "entry", Binding: "binding", HistoryText: "send 3 requests",
			History: func(ctx context.Context) error { *imports++; return ctx.Err() }}
		return o
	}, imports
}

// planOnly answers the one question of a run that connects an app.
func planOnly(t *testing.T, yes bool) *fakePrompter {
	return &fakePrompter{t: t, confirm: map[string]bool{"Apply this plan?": yes}}
}

// The run asks one question, and the detector gets the mapping and the token
// before the config that needs them.
func TestRunConnectsAFeed(t *testing.T) {
	h, options, imports := feedHarness(t)
	before := len(h.fly.mutations())
	o := options(t)
	p := planOnly(t, false)
	if _, err := h.run(context.Background(), o, p); !errors.Is(err, ErrDeclined) || len(h.fly.mutations()) != before {
		t.Errorf("declined: %v, changes %q", err, h.fly.mutations()[before:])
	}
	if _, err := os.Stat(OperatorConfigPath(h.repo, "detector")); err == nil {
		t.Error("a declined plan wrote deploy/detector.json")
	}

	p = planOnly(t, true)
	out, err := h.run(context.Background(), o, p)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	assertOrder(t, h.fly.mutations()[before:], []string{"fly sftp put nightwatch-detector " + o.Feed.MappingPath, "fly tokens create readonly personal",
		"fly secrets import nightwatch-detector NIGHTWATCH_FLY_LOGS_TOKEN", "fly deploy --app nightwatch-detector"})
	if !o.Feed.Deployed {
		t.Error("the run does not say that it deployed the detector")
	}
	if len(p.asked) != 1 || *imports != 1 {
		t.Errorf("asked %q, %d imports", p.asked, *imports)
	}
	if got := h.fly.secrets["nightwatch-detector"]["NIGHTWATCH_FLY_LOGS_TOKEN"]; got != readTokenForTests {
		t.Errorf("the secret holds %q", got)
	}
	rendered, _ := os.ReadFile(configPath(h.repo, "detector"))
	if f, ok := feedOf(rendered, "my-api"); !ok || f.Name != "my-api" {
		t.Errorf("the rendered config lacks the feed:\n%s", rendered)
	}
	if disk, _ := os.ReadFile(OperatorConfigPath(h.repo, "detector")); !bytes.Equal(disk, o.Feed.DetectorConfig) {
		t.Error("deploy/detector.json is not the new config")
	}
	if !strings.Contains(out, "can read the logs of every app in personal") || strings.Contains(out, "Next steps") {
		t.Errorf("output:\n%s", out)
	}
	checkNoSecretLeaks(t, h, out)
	if _, feeds, _ := LastRun(h.repo); !reflect.DeepEqual(feeds["my-api"], FeedState{Done: "entry", History: "binding"}) {
		t.Errorf("state = %+v", feeds)
	}

	before = len(h.fly.mutations())
	p = planOnly(t, true)
	if out, err := h.run(context.Background(), options(t), p); err != nil || len(p.asked) != 0 || len(h.fly.mutations()) != before || *imports != 1 {
		t.Errorf("second run: %v, asked %q, changes %q\n%s", err, p.asked, h.fly.mutations()[before:], out)
	}
}

// A run that stops anywhere continues, and does nothing twice.
func TestRunContinuesAFeed(t *testing.T) {
	for _, stop := range []string{"put", "tokens create readonly", "deploy nightwatch-evidence", "deploy nightwatch-detector", "history"} {
		t.Run(stop, func(t *testing.T) {
			h, options, imports := feedHarness(t)
			before := len(h.fly.mutations())
			h.fly.failing = func(change string) bool { return strings.HasPrefix(change, stop) }
			o := options(t)
			if stop == "history" {
				o.Feed.History = func(context.Context) error { return errors.New("the detector does not answer") }
			}
			if out, err := h.run(context.Background(), o, planOnly(t, true)); err == nil {
				t.Fatalf("the run did not stop:\n%s", out)
			}
			h.fly.failing = nil
			_, feeds, _ := LastRun(h.repo)
			if _, begun := feeds["my-api"]; !reflect.DeepEqual(feeds["my-api"], FeedState{}) || begun != (strings.HasPrefix(stop, "deploy") || stop == "history") {
				t.Errorf("state after the stop = %+v", feeds)
			}
			if out, err := h.run(context.Background(), options(t), planOnly(t, true)); err != nil {
				t.Fatalf("second run: %v\n%s", err, out)
			}
			changes := h.fly.mutations()[before:]
			for _, once := range []string{"fly sftp put", "fly tokens create readonly", "fly deploy --app nightwatch-detector"} {
				if n := countPrefix(changes, once); n != 1 {
					t.Errorf("%s ran %d times: %q", once, n, changes)
				}
			}
			if *imports != 1 {
				t.Errorf("%d imports", *imports)
			}
		})
	}
}

// A secret that somebody removed comes back, and the detector restarts with
// it although its config stays the same.
func TestANewLogTokenRestartsTheDetector(t *testing.T) {
	h, options, _ := feedHarness(t)
	if out, err := h.run(context.Background(), options(t), planOnly(t, true)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	delete(h.fly.secrets["nightwatch-detector"], "NIGHTWATCH_FLY_LOGS_TOKEN")
	before := len(h.fly.mutations())
	// The run stops after the secret, so only the next one deploys.
	h.fly.failing = func(change string) bool { return change == "deploy nightwatch-detector" }
	if _, err := h.run(context.Background(), options(t), planOnly(t, true)); err == nil {
		t.Fatal("the run did not stop")
	}
	h.fly.failing = nil
	if out, err := h.run(context.Background(), options(t), planOnly(t, true)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	changes := h.fly.mutations()[before:]
	if countPrefix(changes, "fly deploy --app nightwatch-detector") != 1 || countPrefix(changes, "fly tokens create readonly") != 1 {
		t.Errorf("changes = %q", changes)
	}
}

// fly never replaces a file, so a copy that broke off stops this run and the
// next one, before the detector gets a config that it refuses.
func TestABrokenMappingCopyStops(t *testing.T) {
	h, options, _ := feedHarness(t)
	h.fly.cutFile = true
	before := len(h.fly.mutations())
	if _, err := h.run(context.Background(), options(t), planOnly(t, true)); !errors.Is(err, ErrBrokenCopy) {
		t.Fatalf("err = %v", err)
	}
	if changes := h.fly.mutations()[before:]; len(changes) != 1 {
		t.Errorf("the run went on after a broken copy: %q", changes)
	}
	if _, _, err := FindMapping(context.Background(), h.fly, "nightwatch-detector", "my-api", []byte(feedMappingForTests)); !errors.Is(err, ErrBrokenCopy) {
		t.Errorf("the next run: %v", err)
	}
}

// An edit of deploy/detector.json between the read and the write stays.
func TestAChangedDetectorConfigStays(t *testing.T) {
	h, options, _ := feedHarness(t)
	path, edit := OperatorConfigPath(h.repo, "detector"), []byte(`{"edited": true}`)
	o := options(t)
	writeFile(t, path, edit)
	if out, err := h.run(context.Background(), o, planOnly(t, true)); err == nil || !strings.Contains(out, errConfigChanged.Error()) {
		t.Errorf("an edit before the plan: %v\n%s", err, out)
	}
	os.Remove(path)
	before := len(h.fly.mutations())
	p := planOnly(t, true)
	p.onConfirm = func() { writeFile(t, path, edit) }
	if _, err := h.run(context.Background(), o, p); !errors.Is(err, errConfigChanged) {
		t.Errorf("an edit after the plan: %v", err)
	}
	if countPrefix(h.fly.mutations()[before:], "fly tokens create readonly") != 0 {
		t.Error("the run created a token before it saw the edit")
	}
	if disk, _ := os.ReadFile(path); !bytes.Equal(disk, edit) {
		t.Errorf("the file holds %s", disk)
	}
}

func TestLastRunNeedsASetup(t *testing.T) {
	if _, _, err := LastRun(testRepo(t)); err == nil || !strings.Contains(err.Error(), "run nightwatch setup there first") {
		t.Errorf("err = %v", err)
	}
	if _, _, err := FindMapping(context.Background(), nil, "d", "../my-api", nil); err == nil {
		t.Error("an app name with a path passed")
	}
}

// A second run connects another app meanwhile. Both keep their record.
func TestTwoRunsKeepBothRecords(t *testing.T) {
	h, options, _ := feedHarness(t)
	o := options(t)
	p := planOnly(t, true)
	p.onConfirm = func() {
		s, err := loadState(h.repo)
		if err != nil {
			t.Fatal(err)
		}
		s.Feeds = map[string]FeedState{"other-api": {Done: "other"}}
		if err := s.save(h.repo); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := h.run(context.Background(), o, p); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, feeds, _ := LastRun(h.repo); feeds["other-api"].Done != "other" || feeds["my-api"].Done != "entry" {
		t.Errorf("state = %+v", feeds)
	}
}
