package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// demoCapture is the demo API's untouched log output from its first run.
const demoCapture = "../../internal/demo/testdata/first-run.jsonl"

const (
	demoApp       = "nw-demo"
	demoOperation = "GET /v1/records"
)

// Prompt kinds that the demo's first run asks.
const (
	promptWindow   = "window"
	promptCompare  = "compare"
	promptIdentity = "identity"
	promptChoice   = "operation choice"
	promptActions  = "actions"
	promptListPath = "request list path"
	promptSave     = "save watch"
)

var choiceLine = regexp.MustCompile(`(?m)^\s*1\. ` + regexp.QuoteMeta(demoOperation) + `\s`)

// demoResponder answers each prompt by what it asks, not by its place, so
// the questions after the first case may come in another order. Each
// Read serves one answer, which is one prompt.
type demoResponder struct {
	t       *testing.T
	prompts *bytes.Buffer
	stdout  *bytes.Buffer
	read    int
	// beforeCase counts the prompts before the first case appeared.
	beforeCase int
	asked      map[string]int
	actions    []string
}

func (r *demoResponder) Read(p []byte) (int, error) {
	text := r.prompts.String()[r.read:]
	r.read = r.prompts.Len()
	// writeCase ends every case in text with the briefing for the team.
	if !strings.Contains(r.stdout.String(), "For the rest of the team") {
		r.beforeCase++
	}
	last := text[strings.LastIndex(text, "\n")+1:]
	var kind, answer string
	switch {
	case strings.Contains(last, "Window"):
		kind = promptWindow
	case strings.Contains(last, "Compare"):
		kind, answer = promptCompare, "y"
	case strings.Contains(last, "watch") && strings.Contains(last, "mapping") && strings.Contains(last, "[y/N]"):
		kind, answer = promptSave, "y"
	case strings.Contains(last, "authenticat") && strings.Contains(last, "[y/N]"):
		kind, answer = promptIdentity, "n"
	case choiceLine.MatchString(text):
		kind, answer = promptChoice, "1"
	case strings.Contains(last, "[s]") && strings.Contains(last, "[w]"):
		kind = promptActions
		if len(r.actions) > 0 {
			answer, r.actions = r.actions[0], r.actions[1:]
		}
	case strings.Contains(last, "request list to"):
		kind = promptListPath
	default:
		r.t.Errorf("an unexpected prompt:\n%s", text)
		return 0, io.EOF
	}
	r.asked[kind]++
	return copy(p, answer+"\n"), nil
}

// demoFirstRun is one interactive investigate run on the demo capture.
type demoFirstRun struct {
	// capturePath is absolute, because the run changes the directory.
	capturePath         string
	capture             []byte
	dir                 string
	prompts, stdout     string
	beforeCase          int
	asked               map[string]int
	watchPath, mapPath  string
	requestListPath     string
	requestListContents []byte
}

// investigateDemoCapture runs investigate on the capture from a clean
// directory, as a developer would on a first run: Enter for the window,
// yes to compare, no to the credential, then the one operation, the
// request list and the watch.
func investigateDemoCapture(t *testing.T) demoFirstRun {
	t.Helper()
	capture, err := filepath.Abs(demoCapture)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Chdir(dir)
	var prompts, stdout, stderr bytes.Buffer
	r := &demoResponder{t: t, prompts: &prompts, stdout: &stdout, asked: map[string]int{}, actions: []string{"s", "w", ""}}
	s := session{interactive: true, in: bufio.NewReader(r), out: &prompts}
	if err := investigate(context.Background(), capture, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\nprompts:\n%s\nstdout:\n%s", err, prompts.String(), stdout.String())
	}
	run := demoFirstRun{capturePath: capture, capture: data, dir: dir, prompts: prompts.String(), stdout: stdout.String(),
		beforeCase: r.beforeCase, asked: r.asked,
		watchPath: filepath.Join(dir, "nightwatch-watch.json"), mapPath: filepath.Join(dir, "nightwatch-mapping.json"),
		requestListPath: filepath.Join(dir, "nightwatch-requests.csv")}
	if run.requestListContents, err = os.ReadFile(run.requestListPath); err != nil {
		t.Fatalf("no request list: %v\nprompts:\n%s", err, run.prompts)
	}
	return run
}

// captureRequestIDs returns every request_ref in the capture.
func captureRequestIDs(t *testing.T, capture []byte) []string {
	t.Helper()
	var ids []string
	for line := range bytes.SplitSeq(bytes.TrimSpace(capture), []byte("\n")) {
		var l struct {
			Ref string `json:"request_ref"`
		}
		if err := json.Unmarshal(line, &l); err != nil {
			t.Fatal(err)
		}
		if l.Ref != "" {
			ids = append(ids, l.Ref)
		}
	}
	if len(ids) != 11 {
		t.Fatalf("the capture holds %d request refs, want 11", len(ids))
	}
	return ids
}

// The demo's untouched first run, through the CLI: two prompts to the first
// case, the same counts as the demo's own check, in completion lines, a
// request list without IDs, and the watch saved with its mapping.
func TestInvestigateDemoFirstRunSavesWatchAndMapping(t *testing.T) {
	run := investigateDemoCapture(t)

	// The demo logs request_ref, which is no request ID candidate, so the
	// ID question never comes: only the window and the comparison.
	if run.beforeCase != 2 || run.asked[promptWindow] != 1 || run.asked[promptCompare] != 1 {
		t.Errorf("%d prompts before the first case (%v), want 2: the window and the comparison", run.beforeCase, run.asked)
	}
	if strings.Contains(run.prompts, "[yes/no/unsure") {
		t.Error("the run asked about unique request IDs")
	}
	want := map[string]int{promptWindow: 1, promptCompare: 1, promptIdentity: 1, promptChoice: 1,
		promptActions: 3, promptListPath: 1, promptSave: 1}
	for kind, n := range want {
		if run.asked[kind] != n {
			t.Errorf("the %s prompt came %d times, want %d", kind, run.asked[kind], n)
		}
	}
	total := 0
	for _, n := range run.asked {
		total += n
	}
	if total != 9 {
		t.Errorf("%d prompts in all, want 9: %v", total, run.asked)
	}

	for _, fact := range []string{"13 read, 11 completions, 11 accepted", "8 success, 2 denied, 1 client error",
		"8 successful completion lines", "2 denied, 1 client error"} {
		if !strings.Contains(run.stdout, fact) {
			t.Errorf("the run does not say %q:\n%s", fact, run.stdout)
		}
	}
	if strings.Contains(run.stdout, "successful requests") {
		t.Error("the case counts requests, but the demo's IDs are not confirmed unique")
	}

	// One route without history: no novelty claim, only the window.
	if !strings.Contains(run.stdout, "makes no novelty claim and reports only what the window shows") {
		t.Errorf("the case does not say what one route without history can establish:\n%s", run.stdout)
	}
	for _, claim := range []string{"need review", "needs review", "which is new", "newly"} {
		if strings.Contains(run.stdout, claim) {
			t.Errorf("a case without history claims novelty with %q:\n%s", claim, run.stdout)
		}
	}

	checkUntrustedRequestList(t, run)

	w, mappingVersion, err := inquiry.LoadWatch(run.watchPath)
	if err != nil {
		t.Fatalf("the watch was not saved: %v\nprompts:\n%s", err, run.prompts)
	}
	if r := w.Rule; r.Operation != demoOperation || !r.RouteOnly() || r.Outcome != observe.OutcomeSuccess || w.Mode != inquiry.WatchObserveOnly {
		t.Errorf("saved watch = %+v, mode %s", r, w.Mode)
	}
	m, err := observe.LoadMapping(run.mapPath)
	if err != nil {
		t.Fatalf("the mapping was not saved: %v", err)
	}
	if m.Version != mappingVersion || m.RequestIDsUnique || m.Fields.RequestID != "" || len(m.TrustedFields) != 0 {
		t.Errorf("saved mapping = %+v, watch mapping version %d", m, mappingVersion)
	}
	entries, err := os.ReadDir(run.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		if info, err := e.Info(); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", e.Name(), info.Mode().Perm())
		}
	}
	if want := []string{"nightwatch-mapping.json", "nightwatch-requests.csv", "nightwatch-watch.json"}; !slices.Equal(names, want) {
		t.Errorf("the directory holds %v, want %v", names, want)
	}
}

// checkUntrustedRequestList requires time ranges and counts in the list,
// and no request ID from the capture.
func checkUntrustedRequestList(t *testing.T, run demoFirstRun) {
	t.Helper()
	list := string(run.requestListContents)
	for _, id := range captureRequestIDs(t, run.capture) {
		if strings.Contains(list, id) {
			t.Errorf("the request list holds the request ID %q:\n%s", id, list)
		}
	}
	var rows []string
	for line := range strings.SplitSeq(list, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			rows = append(rows, line)
		}
	}
	records, err := csv.NewReader(strings.NewReader(strings.Join(rows, "\n"))).ReadAll()
	if err != nil || len(records) < 2 {
		t.Fatalf("the request list is not a CSV with rows: %v\n%s", err, list)
	}
	if want := []string{"from_utc", "to_utc", "operation", "count"}; !slices.Equal(records[0], want) {
		t.Errorf("request list columns = %v, want %v", records[0], want)
	}
	sum := 0
	for _, rec := range records[1:] {
		from, errFrom := time.Parse(time.RFC3339, rec[0])
		to, errTo := time.Parse(time.RFC3339, rec[1])
		n, errN := strconv.Atoi(rec[3])
		if errFrom != nil || errTo != nil || errN != nil || !to.After(from) || rec[2] != demoOperation {
			t.Errorf("request list row %v is not a time range, the operation and a count", rec)
		}
		sum += n
	}
	if sum != 8 {
		t.Errorf("the request list counts %d completion lines, want 8", sum)
	}
}

// demoLine is one line of the capture as the demo logs it.
type demoLine struct {
	raw    []byte
	time   string
	status int
}

func demoCompletions(t *testing.T, capture []byte) []demoLine {
	t.Helper()
	var out []demoLine
	for line := range bytes.SplitSeq(bytes.TrimSpace(capture), []byte("\n")) {
		var l struct {
			Time   string `json:"time"`
			Msg    string `json:"msg"`
			Status int    `json:"status"`
		}
		if err := json.Unmarshal(line, &l); err != nil {
			t.Fatal(err)
		}
		if l.Msg == "request.completed" {
			out = append(out, demoLine{raw: line, time: l.Time, status: l.Status})
		}
	}
	return out
}

// flyEnvelope wraps an app line as Fly's log stream does.
func flyEnvelope(t *testing.T, app string, l demoLine) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"event": map[string]any{"provider": "app"}, "log": map[string]any{"level": "info"},
		"fly":       map[string]any{"app": map[string]any{"name": app, "instance": "148e2c9b"}, "region": "fra"},
		"timestamp": l.time, "message": string(l.raw),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func startFeed(t *testing.T, f config.Feed, store *cases.Store) {
	t.Helper()
	c, err := feed.New(feed.Config{
		Name: f.Name, FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes, Mapping: f.Mapping,
		NATS:          feed.NATSOptions{Server: f.ServerURL, User: f.OrgSlug, Password: f.Token, PingInterval: 20 * time.Millisecond},
		FlushInterval: 10 * time.Millisecond,
	}, store, clock.System{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func feedStatus(store *cases.Store, name string) cases.FeedStatus {
	list, err := store.FeedStatuses(context.Background())
	if err != nil {
		return cases.FeedStatus{}
	}
	for _, st := range list {
		if st.Name == name {
			return st
		}
	}
	return cases.FeedStatus{}
}

func storedCount(store *cases.Store) int {
	obs, err := store.ObservationsSince(context.Background(), 0, 100)
	if err != nil {
		return -1
	}
	return len(obs)
}

// The files from the demo's first run, unchanged, meet a wrapped demo
// completion: pair-feed binds the mapping to nw-demo in production, watch
// add binds the watch, and the paired collector stores what the watch
// then matches in observe mode, with no page.
func TestDemoHandoffReachesTheWatchThroughThePairedFeed(t *testing.T) {
	run := investigateDemoCapture(t)
	savedMapping, err := os.ReadFile(run.mapPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := natstest.NewServer(t, "personal", pairPassword)
	configPath := writeConfig(t)
	for _, b := range []struct{ app, env string }{{demoApp, "production"}, {demoApp + "-staging", "staging"}} {
		f := pairFeedFlags{mappingPath: run.mapPath, exportPath: run.capturePath, flyApp: b.app, environment: b.env,
			org: "personal", tokenEnv: defaultFeedTokenEnv, server: srv.URL(), configPath: configPath, yes: true}
		var stdout, stderr bytes.Buffer
		if err := pairFeed(context.Background(), f, session{}, &stdout, &stderr); err != nil {
			t.Fatalf("pair-feed %s: %v\n%s", b.app, err, stderr.String())
		}
		if !strings.Contains(stderr.String(), demoOperation) {
			t.Errorf("the pairing preview does not show the demo's operation:\n%s", stderr.String())
		}
	}
	cfg, err := config.Load(configPath, watchmanEnv)
	if err != nil {
		t.Fatalf("load the paired config: %v", err)
	}
	if after, _ := os.ReadFile(run.mapPath); !bytes.Equal(after, savedMapping) {
		t.Fatal("pairing edited the saved mapping")
	}

	store, err := cases.Open(context.Background(), filepath.Join(t.TempDir(), "nightwatch.db"),
		cases.Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://nightwatch.example/cases"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	w := watchman.New(cfg, watchman.Deps{Store: store, Clock: clock.System{}, Log: slog.New(slog.DiscardHandler)})
	op := httptest.NewServer(w.OperatorHandler())
	t.Cleanup(op.Close)
	t.Setenv("NIGHTWATCH_URL", op.URL)
	t.Setenv("NIGHTWATCH_TOKEN", cfg.Operator.Token)
	out, err := runWatchCLI(t, "add", run.watchPath, "-app", demoApp, "-environment", "production", "-yes")
	if err != nil {
		t.Fatalf("watch add: %v\n%s", err, out)
	}
	wantLines(t, out, "Binding    "+demoApp+" in production", "Added W-1 in observe-only mode")
	if ws, err := store.Watches(context.Background()); err != nil || len(ws) != 1 || ws[0].Mode != cases.WatchObserveOnly ||
		ws[0].Rule.Service != demoApp || ws[0].Rule.Environment != "production" || ws[0].Rule.Operation != demoOperation {
		t.Fatalf("watches = %+v, %v; want W-1 on %s in production, observe only", ws, err, demoApp)
	}

	for _, f := range cfg.Feeds {
		startFeed(t, f, store)
	}
	waitFor(t, "both feeds connect", func() bool {
		return feedStatus(store, demoApp).Connected && feedStatus(store, demoApp+"-staging").Connected
	})

	var successes []demoLine
	for _, l := range demoCompletions(t, run.capture) {
		if l.status == 200 {
			successes = append(successes, l)
		}
	}
	first, repeat := successes[0], successes[1]
	evaluate := func() {
		t.Helper()
		if _, err := store.EvaluateWatches(context.Background(), time.Now(), 500); err != nil {
			t.Fatal(err)
		}
	}
	watchCase := func(wantMatches int) cases.Incident {
		t.Helper()
		incs, err := store.Incidents(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(incs) != 1 || incs[0].Fingerprint.WatchID != 1 || incs[0].WatchMatches != wantMatches || incs[0].Severity != "moderate" {
			t.Fatalf("cases = %+v, want one moderate case of W-1 with %d matches", incs, wantMatches)
		}
		ds, err := store.Deliveries(context.Background())
		if err != nil || len(ds) != 0 {
			t.Fatalf("deliveries = %+v, %v; an observe-only watch pages nobody", ds, err)
		}
		return incs[0]
	}

	srv.Publish("logs."+demoApp+".fra.148e2c9b", flyEnvelope(t, demoApp, first))
	waitFor(t, "the demo completion is stored", func() bool { return storedCount(store) == 1 })
	obs, err := store.ObservationsSince(context.Background(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if o := obs[0]; o.Source != demoApp || o.Environment != "production" || o.Operation != demoOperation ||
		o.Status != 200 || o.RequestID != "" || o.CredentialRef != "" {
		t.Errorf("stored observation = %+v; the request ID and the credential must stay out, as the mapping says", o)
	}
	evaluate()
	opened := watchCase(1)

	srv.Publish("logs."+demoApp+".fra.148e2c9b", flyEnvelope(t, demoApp, repeat))
	waitFor(t, "the repeat is stored", func() bool { return storedCount(store) == 2 })
	evaluate()
	if again := watchCase(2); again.ID != opened.ID {
		t.Errorf("the repeat opened case %s, want the same case %s", again.CaseID(), opened.CaseID())
	}

	// None of these reaches the watch: a line that names another app on
	// the demo's subject, a line on another app's subject, a staging
	// completion and another operation.
	srv.Publish("logs."+demoApp+".fra.148e2c9b", flyEnvelope(t, "fictionalco-api", first))
	if n := srv.Publish("logs.fictionalco-api.fra.1", flyEnvelope(t, "fictionalco-api", first)); n != 0 {
		t.Errorf("%d subscribers got another app's line", n)
	}
	srv.Publish("logs."+demoApp+"-staging.fra.148e2c9b", flyEnvelope(t, demoApp+"-staging", first))
	post := first
	post.raw = bytes.Replace(first.raw, []byte(`"method":"GET"`), []byte(`"method":"POST"`), 1)
	srv.Publish("logs."+demoApp+".fra.148e2c9b", flyEnvelope(t, demoApp, post))
	waitFor(t, "the other lines are handled", func() bool {
		return storedCount(store) == 4 && feedStatus(store, demoApp).OtherApps == 1
	})
	evaluate()
	watchCase(2)
	obs, err = store.ObservationsSince(context.Background(), 2, 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range obs {
		got = append(got, o.Environment+" "+o.Operation)
	}
	slices.Sort(got)
	if want := []string{"production POST /v1/records", "staging " + demoOperation}; !slices.Equal(got, want) {
		t.Errorf("the other stored observations are %v, want %v", got, want)
	}
	out, err = runWatchCLI(t, "list")
	if err != nil {
		t.Fatalf("watch list: %v\n%s", err, out)
	}
	if !strings.Contains(out, fmt.Sprintf("%s, 2 matches", opened.CaseID())) {
		t.Errorf("watch list does not show the case with 2 matches:\n%s", out)
	}
}
