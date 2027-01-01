package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/setup"
)

const exportOperation = "GET /api/v1/hotels/:hotelId/guests/export.csv"

// example is the example notifier config. The tests name it, so a notifier
// config that setup generated in this checkout never reaches their output.
const example = "../../deploy/notifier.example.json"

func exportWatchView(status string) detector.WatchView {
	return detector.WatchView{
		WatchID: "W-1", Status: status, Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production",
		Operation: exportOperation, CredentialRef: "int_7f3a", Outcome: "success", MappingVersion: 3,
		AddedBy: "jon", AddedAt: at("09:10:00"),
	}
}

// watchAPI stands in for the detector's watch routes. It records each request
// body by path.
type watchAPI struct {
	mu     sync.Mutex
	bodies map[string][]string
	// noBacklog makes the watch list show W-1 without held pages.
	noBacklog bool
}

func (a *watchAPI) body(path string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bodies[path]
}

func newWatchAPI(t *testing.T) *watchAPI {
	t.Helper()
	api := &watchAPI{bodies: map[string][]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testOperatorToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		api.mu.Lock()
		api.bodies[r.URL.Path] = append(api.bodies[r.URL.Path], string(b))
		api.mu.Unlock()
		paused := exportWatchView("paused")
		paused.OpenCase = &detector.WatchCaseRef{CaseID: "NW-43", State: "detected", Matches: 47}
		cases := []detector.WatchCaseRef{{CaseID: "NW-42", State: "resolved", Matches: 3}, *paused.OpenCase}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/watches/preview":
			json.NewEncoder(w).Encode(detector.WatchPreviewResponse{
				Scopes: []detector.ScopeView{{Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production", Observations: 815},
					{Source: "fictionalco-api", Service: "fictionalco-api", Environment: "staging", Observations: 12}},
				InScope: 815, WatchedSeen: 0, ExcludedTotal: 2,
				Excluded: []detector.OperationView{{Operation: "GET /api/v1/hotels/:hotelId/guests", Observations: 812},
					{Operation: "GET /health", Observations: 3}},
			})
		case "POST /v1/watches":
			var req detector.AddWatchRequest
			json.Unmarshal(b, &req)
			v := exportWatchView("observe_only")
			v.CredentialRef, v.RouteOnly = req.CredentialRef, req.RouteOnly
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(v)
		case "GET /v1/watches":
			last := at("03:41:52")
			v := exportWatchView("enabled")
			v.LastInScopeAt, v.OpenCase = &last, paused.OpenCase
			// The latest test page went to Slack. A page, a case file and
			// two evidence notices wait, and a release would send each
			// under its approval.
			v.TestPage, v.TestPageRoute = 12, "slack"
			v.DeliveryWarning = &detector.DeliveryWarning{Code: "recipients_changed", HeldPages: 1, HeldCaseFiles: 1, HeldNotices: 2,
				Text:            "The notifier refused a page. Send a new test page.",
				PageRelease:     &detector.ReleaseTarget{Route: "slack", TestPage: 9},
				CaseFileRelease: &detector.ReleaseTarget{Route: "resend", TestPage: 11},
				NoticeRelease:   &detector.ReleaseTarget{Route: "slack", TestPage: 9}}
			api.mu.Lock()
			if api.noBacklog {
				v.DeliveryWarning = nil
			}
			api.mu.Unlock()
			json.NewEncoder(w).Encode(detector.WatchList{
				Watches: []detector.WatchView{v, exportWatchView("disconnected")},
				Rules: []detector.RuleView{{Signal: "integration_read_surge", Paging: "pages at once", When: "500 or more"},
					{Signal: "unusual_integration_activity", Paging: "pages when the triage needs a person", When: "a new region"}},
				EvaluatedThrough: 860, LatestObservation: 861,
			})
		case "POST /v1/watches/W-1/test-page":
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"watch_id": "W-1", "delivery_id": 12, "status": "pending", "attempts": 0}`)
		case "GET /v1/test-page/12":
			io.WriteString(w, `{"delivery_id": 12, "status": "accepted", "provider": "resend", "provider_ref": "re_9", "attempts": 1}`)
		case "POST /v1/watches/W-1/mode":
			var req struct{ Mode string }
			json.Unmarshal(b, &req)
			switch req.Mode {
			case "enabled":
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error": "enabling needs an accepted test page on the delivery route: W-1 has no test page yet"}`)
			default:
				json.NewEncoder(w).Encode(detector.WatchReceipt{Watch: paused, PreviousMode: "enabled", Changed: true,
					By: "sara", At: at("10:00:00"), Cases: cases, PendingPages: 1, LateMatches: 1})
			}
		case "POST /v1/watches/W-1/question":
			var req struct{ Question string }
			json.Unmarshal(b, &req)
			v := exportWatchView("enabled")
			v.Question = req.Question
			json.NewEncoder(w).Encode(v)
		case "POST /v1/watches/W-1/disconnection":
			gone := exportWatchView("disconnected")
			json.NewEncoder(w).Encode(detector.WatchReceipt{Watch: gone, PreviousMode: "observe_only", Changed: true,
				By: "sara", At: at("10:05:00"), Cases: cases})
		case "POST /v1/watches/W-1/case-files":
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"error": "enabling needs an accepted test page on the delivery route: test page 12 went to route slack; `+
				`case files need a test page on route resend"}`)
		case "POST /v1/watches/W-1/release":
			enabled := exportWatchView("enabled")
			json.NewEncoder(w).Encode(detector.WatchReceipt{Watch: enabled, PreviousMode: "enabled", Changed: true,
				By: "sara", At: at("10:10:00"), Cases: cases, Released: 1})
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"error": "Not Found"}`)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("NIGHTWATCH_URL", srv.URL)
	t.Setenv("NIGHTWATCH_TOKEN", testOperatorToken)
	return api
}

func runWatchCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(append([]string{"watch"}, args...), &out, &out)
	if strings.Contains(out.String(), testOperatorToken) {
		t.Errorf("watch %v printed the operator token", args)
	}
	return out.String(), err
}

func wantLines(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(out, l) {
			t.Errorf("output lacks %q:\n%s", l, out)
		}
	}
}

// localWatchFile is the watch file that a real investigate run saves: the
// import label as source and service, and no environment.
func localWatchFile(t *testing.T, credential string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "watch.json")
	rule := inquiry.Rule{Source: "local-app", Service: "local-app", Operation: exportOperation, Credential: credential,
		Outcome: observe.OutcomeSuccess}
	if err := inquiry.SaveWatch(path, inquiry.WatchPreview{Rule: rule}, 3); err != nil {
		t.Fatal(err)
	}
	return path
}

// watch add binds the file's rule to the live app and environment in one
// confirmed step. It keeps the credential and the operation, and the
// preview shows the operations that the watch leaves out.
func TestWatchAddBindsTheLiveApp(t *testing.T) {
	api := newWatchAPI(t)
	for _, credential := range []string{"int_7f3a", ""} {
		path := localWatchFile(t, credential)
		out, err := runWatchCLI(t, "add", path, "-app", "fictionalco-api", "-environment", "production", "-by", "jon", "-yes")
		if err != nil {
			t.Fatal(err)
		}
		want := detector.AddWatchRequest{Actor: "jon", Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production",
			Operation: exportOperation, CredentialRef: credential, RouteOnly: credential == "", Outcome: "success", MappingVersion: 3}
		for _, route := range []string{"/v1/watches/preview", "/v1/watches"} {
			bodies := api.body(route)
			var got detector.AddWatchRequest
			if err := json.Unmarshal([]byte(bodies[len(bodies)-1]), &got); err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("%s request = %+v, want %+v", route, got, want)
			}
		}
		wantLines(t, out,
			"Watch preview", "Not added yet",
			"File       watch.json, mapping version 3. It names local-app, with no environment",
			"Binding    fictionalco-api in production, as the live feed names it",
			"every other app and environment, such as fictionalco-api in staging (12).",
			"2 other operations of fictionalco-api in production: GET /api/v1/hotels/:hotelId/guests (812), GET /health (3).",
			"Feed       815 observations of fictionalco-api in production so far, 0 for the watched operation.",
			"nothing pages until a test page succeeds and you enable the watch.",
			"Added W-1 in observe-only mode, by jon at 2026-12-27 09:10:00 UTC.",
			"Next       nightwatch watch test W-1, then nightwatch watch enable W-1")
		if credential != "" {
			wantLines(t, out, "When       credential int_7f3a successfully calls "+exportOperation, "Excluded   Other credentials, failed requests")
		} else {
			wantLines(t, out, "When       any caller (route only) successfully calls "+exportOperation, "Scope      Route only.")
		}
		if strings.Index(out, "Watch preview") > strings.Index(out, "Added W-1") {
			t.Errorf("the watch was added before the preview:\n%s", out)
		}
	}
}

// The file from a real investigate run, bound with watch add to a real
// the detector, matches the production export from the live feed and never
// the same export in staging.
func TestWatchHandoffFromInvestigate(t *testing.T) {
	store, err := cases.Open(context.Background(), filepath.Join(t.TempDir(), "nightwatch.db"),
		cases.Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://nightwatch.example/cases"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	clk := clock.NewFake(at("09:10:00"))
	w := detector.New(config.Config{Operator: config.Operator{Token: testOperatorToken}},
		detector.Deps{Store: store, Clock: clk, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	srv := httptest.NewServer(w.OperatorHandler())
	defer srv.Close()
	t.Setenv("NIGHTWATCH_URL", srv.URL)
	t.Setenv("NIGHTWATCH_TOKEN", testOperatorToken)

	out, err := runWatchCLI(t, "add", localWatchFile(t, "int_7f3a"), "-app", "fictionalco-api", "-environment", "production", "-yes")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	wantLines(t, out, "Feed       No observation yet.", "Added W-1 in observe-only mode")

	export := func(id, env string) observe.Observation {
		return observe.Observation{Source: "fictionalco-api", Service: "fictionalco-api", Environment: env, Time: at("03:41:20"),
			RequestID: id, Operation: exportOperation, Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: "int_7f3a"}
	}
	if _, err := store.RecordObservations(context.Background(), "fictionalco-feed",
		[]observe.Observation{export("s-1", "staging"), export("p-1", "production")}, clk.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EvaluateWatches(context.Background(), clk.Now(), 100); err != nil {
		t.Fatal(err)
	}
	incs, err := store.Incidents(context.Background())
	if err != nil || len(incs) != 1 || incs[0].WatchMatches != 1 || incs[0].Fingerprint.Key.Environment != "production" {
		t.Errorf("incidents = %+v, %v; want one production case with 1 match", incs, err)
	}
}

func TestWatchAddNeedsConfirmation(t *testing.T) {
	api := newWatchAPI(t)
	path := localWatchFile(t, "int_7f3a")

	// The file names the import label local-app, which no live feed uses.
	_, err := runWatchCLI(t, "add", path, "-environment", "production", "-yes")
	if err == nil || !strings.Contains(err.Error(), "pass the app as the live feed names it, such as -app fictionalco-api") {
		t.Errorf("a local label without -app: %v", err)
	}
	if got := api.body("/v1/watches/preview"); len(got) != 0 {
		t.Errorf("a local label reached the API: %q", got)
	}

	if _, err := runWatchCLI(t, "add", path, "-app", "fictionalco-api"); err == nil || !strings.Contains(err.Error(), "-environment production") {
		t.Errorf("a file without an environment: %v", err)
	}
	var script bytes.Buffer
	err = watchAdd([]string{path, "-app", "fictionalco-api", "-environment", "production"}, session{out: &script}, &script, &script)
	if err == nil || !strings.Contains(err.Error(), "nothing added; confirm the binding with -yes") || !strings.Contains(script.String(), "Binding") {
		t.Errorf("without a terminal and -yes: %v\n%s", err, script.String())
	}
	for _, answer := range []string{"n\n", "\n"} {
		var buf bytes.Buffer
		s := session{interactive: true, in: bufio.NewReader(strings.NewReader(answer)), out: &buf}
		if err := watchAdd([]string{path, "-app", "fictionalco-api", "-environment", "production"}, s, &buf, &buf); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "Add this watch in observe-only mode? [y/N]") || !strings.Contains(buf.String(), "No watch added.") {
			t.Errorf("answer %q:\n%s", answer, buf.String())
		}
	}
	var buf bytes.Buffer
	s := session{interactive: true, in: bufio.NewReader(strings.NewReader("y\n")), out: &buf}
	if err := watchAdd([]string{path, "-app", "fictionalco-api", "-environment", "production"}, s, &buf, &buf); err != nil {
		t.Fatal(err)
	}
	if got := api.body("/v1/watches"); len(got) != 1 {
		t.Errorf("adds = %d, want only the confirmed one", len(got))
	}
	if _, err := runWatchCLI(t, "add", filepath.Join(t.TempDir(), "missing.json"), "-yes"); err == nil {
		t.Error("added a missing file")
	}
}

func TestWatchList(t *testing.T) {
	newWatchAPI(t)
	out, err := runWatchCLI(t, "list")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out,
		"credential int_7f3a successfully calls "+exportOperation+" on fictionalco-api in production",
		"NW-43, 47 matches", "2026-12-27 03:41 UTC", "none yet", "disconnected",
		"Delivery warning for W-1: The notifier refused a page. Send a new test page.",
		"Other alert rules that are on:", "integration_read_surge", "pages when the triage needs a person",
		"Evaluation: the watches have read 860 of 861 stored observations.",
		"Coverage: see nightwatch coverage.")
}

func TestWatchTestAndEnable(t *testing.T) {
	api := newWatchAPI(t)
	out, err := runWatchCLI(t, "test", "W-1", "-notifier-config", "../../deploy/notifier.example.json", "-wait", "5s")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "  To:   you@example.com", "The detector queued test page 12 for W-1",
		"resend accepted the test page (delivery 12, receipt re_9)", "Enable the watch with nightwatch watch enable W-1.")
	if got := api.body("/v1/watches/W-1/test-page"); len(got) != 1 {
		t.Errorf("test page requests = %q", got)
	}

	// W-1 has a held page, a held case file and two held evidence notices,
	// and stdin is no terminal. The Slack test page covers the page and the
	// notices, so enabling shows all three kinds and needs a choice.
	out, err = runWatchCLI(t, "enable", "W-1", "-notifier-config", example)
	if err == nil || !strings.Contains(err.Error(), "send the 1 page and the 2 evidence notices to the newly approved recipients") ||
		!strings.Contains(err.Error(), "-keep-private") {
		t.Errorf("enable with a backlog and no choice: %v", err)
	}
	wantLines(t, out, "1 page of W-1 waits, private, in the outbox.",
		"  A release sends it through route slack, to the recipients that test page 12 reached.",
		"    The notifier config has no slack section",
		"1 case file of W-1 waits, private, in the outbox.",
		"  This action keeps it private: test page 12 did not go to route resend, and only an email test page approves case files.",
		"2 evidence notices of W-1 wait, private, in the outbox.",
		"  A release sends them through route slack, to the recipients that test page 12 reached.",
		"  Each one names the operation and counts of requests without caller identity from before the current approval. "+
			"-keep-private keeps each one private. If the watch is still degraded, the new recipients get one current notice instead.")
	if got := api.body("/v1/watches/W-1/mode"); len(got) != 0 {
		t.Errorf("mode requests = %q, want none before a choice", got)
	}
	_, err = runWatchCLI(t, "enable", "W-1", "-keep-private", "-notifier-config", example)
	if err == nil || !strings.Contains(err.Error(), "no test page yet") || !strings.Contains(err.Error(), "nightwatch watch test W-1") {
		t.Errorf("enable without a test page: %v", err)
	}
	if got := api.body("/v1/watches/W-1/mode"); len(got) != 1 || !strings.Contains(got[0], `"mode":"enabled"`) ||
		!strings.Contains(got[0], `"release":false`) {
		t.Errorf("mode requests = %q", got)
	}
	if _, err := runWatchCLI(t, "enable", "W-1", "-keep-private", "-release"); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Errorf("enable with both choices: %v", err)
	}

	out, err = runWatchCLI(t, "test", "W-1", "-route", "resend", "-notifier-config", "../../deploy/notifier.example.json", "-wait", "5s")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "through the notifier's resend route:", "  To:   you@example.com", "nightwatch watch case-files W-1")
	if got := api.body("/v1/watches/W-1/test-page"); len(got) != 2 || !strings.Contains(got[1], `"route":"resend"`) {
		t.Errorf("test page requests = %q", got)
	}
	if _, err := runWatchCLI(t, "test", "W-1", "-route", "Pager!"); err == nil || !strings.Contains(err.Error(), "resend, slack or the name of a channel") {
		t.Errorf("test on an unknown route: %v", err)
	}
	// A case-file approval never sends the page, and the Slack test page
	// covers no case file, so it asks nothing.
	out, err = runWatchCLI(t, "case-files", "W-1", "-release", "-notifier-config", example)
	if err == nil || !strings.Contains(err.Error(), "route resend") || !strings.Contains(err.Error(), "nightwatch watch test W-1 -route resend") {
		t.Errorf("case files with a Slack test page: %v", err)
	}
	wantLines(t, out, "  This action keeps it private: a case-file approval never sends pages.",
		"  This action keeps it private: test page 12 did not go to route resend",
		"  This action keeps them private: a case-file approval never sends evidence notices.")
	if got := api.body("/v1/watches/W-1/case-files"); len(got) != 1 || !strings.Contains(got[0], `"release":true`) {
		t.Errorf("case-file requests = %q", got)
	}

	// A release shows each kind and needs a choice when stdin is no
	// terminal. It sends only the kinds that the flags name.
	out, err = runWatchCLI(t, "release", "W-1", "-notifier-config", example)
	if err == nil || !strings.Contains(err.Error(), "pass -pages, -case-files, -notices or a mix") {
		t.Errorf("release without a choice: %v", err)
	}
	wantLines(t, out, "  A release sends it through route slack, to the recipients that test page 9 reached.",
		"  A release sends it through route resend, to the recipients that test page 11 reached.", "    To:   you@example.com",
		"  A release sends them through route slack, to the recipients that test page 9 reached.")
	if got := api.body("/v1/watches/W-1/release"); len(got) != 0 {
		t.Errorf("release requests = %q, want none before a choice", got)
	}
	out, err = runWatchCLI(t, "release", "W-1", "-case-files", "-notifier-config", example)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "Released   1 held page, case file or evidence notice now goes to the current recipients.")
	if got := api.body("/v1/watches/W-1/release"); len(got) != 1 || !strings.Contains(got[0], `"pages":false,"case_files":true,"notices":false`) {
		t.Errorf("release requests = %q, want the case files only", got)
	}
	// In a terminal, a release asks about each kind that it can send.
	var prompts bytes.Buffer
	s := session{interactive: true, in: bufio.NewReader(strings.NewReader("n\nn\ny\n")), out: &prompts}
	var buf bytes.Buffer
	if err := watchRelease([]string{"W-1", "-notifier-config", example}, s, &buf, &buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prompts.String(), "Release the 2 evidence notices? [y/N]") {
		t.Errorf("prompts = %q, want a question about the evidence notices", prompts.String())
	}
	if got := api.body("/v1/watches/W-1/release"); len(got) != 2 || !strings.Contains(got[1], `"pages":false,"case_files":false,"notices":true`) {
		t.Errorf("release requests = %q, want the evidence notices only", got)
	}
	if _, err := runWatchCLI(t, "enable", "NW-42"); err == nil || !strings.Contains(err.Error(), "W-3") {
		t.Errorf("enable NW-42: %v", err)
	}
	if got := api.body("/v1/watches/NW-42/mode"); len(got) != 0 {
		t.Errorf("a bad ID reached the API: %q", got)
	}
}

func TestWatchPauseAndDisconnectReceipts(t *testing.T) {
	newWatchAPI(t)
	out, err := runWatchCLI(t, "pause", "W-1", "-by", "sara")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "W-1 is paused, by sara at 2026-12-27 10:00:00 UTC.",
		"Stopped    Matching and paging for this watch.",
		"Late       1 match stored before this change, recorded first in enabled mode.",
		"Not seen   Matches that arrive while the watch is paused. Matches stored before the pause still count,",
		"Stays      The watch record, so its cases keep their scope.",
		"           Case NW-42: resolved, 3 matches.", "           Case NW-43: detected, 47 matches.",
		"The log feed and its observations. The feed keeps running; see nightwatch coverage.",
		"Pending    The outbox still sends 1 page of this watch.",
		"Resume     nightwatch watch observe W-1, or nightwatch watch enable W-1 to page")

	out, err = runWatchCLI(t, "disconnect", "W-1")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "W-1 is disconnected, by sara at 2026-12-27 10:05:00 UTC.",
		"Stopped    Matching for this watch for good. It was not paging.",
		"Case NW-43: detected, 47 matches.", "The audit log.",
		"Again      To watch this rule again, add its file again: nightwatch watch add FILE")
	if strings.Contains(out, "Pending") {
		t.Errorf("a receipt without pending pages names them:\n%s", out)
	}
}

// Enabling asks about the held pages and case files only when some wait.
func TestWatchEnableAsksOnlyWithBacklog(t *testing.T) {
	api := newWatchAPI(t)
	var prompts, out bytes.Buffer
	s := session{interactive: true, in: bufio.NewReader(strings.NewReader("y\n")), out: &prompts}
	args := []string{"W-1", "-notifier-config", example}
	if err := watchApprove("enable", args, s, &out, &out); err == nil || !strings.Contains(err.Error(), "no test page yet") {
		t.Fatalf("enable = %v", err)
	}
	if !strings.Contains(out.String(), "1 page of W-1 waits, private, in the outbox.") ||
		!strings.Contains(prompts.String(), "Send the 1 page and the 2 evidence notices to the newly approved recipients too? [y/N]") {
		t.Errorf("output %q, prompts %q; want the backlog and the question", out.String(), prompts.String())
	}
	if got := api.body("/v1/watches/W-1/mode"); len(got) != 1 || !strings.Contains(got[0], `"release":true`) {
		t.Errorf("mode requests = %q, want the release that the answer chose", got)
	}

	api.mu.Lock()
	api.noBacklog = true
	api.mu.Unlock()
	prompts.Reset()
	out.Reset()
	s = session{interactive: true, in: bufio.NewReader(strings.NewReader("")), out: &prompts}
	if err := watchApprove("enable", args, s, &out, &out); err == nil || !strings.Contains(err.Error(), "no test page yet") {
		t.Fatalf("enable = %v", err)
	}
	if prompts.Len() != 0 || strings.Contains(out.String(), "private") {
		t.Errorf("output %q, prompts %q; want no question without a backlog", out.String(), prompts.String())
	}
	if got := api.body("/v1/watches/W-1/mode"); len(got) != 2 || !strings.Contains(got[1], `"release":false`) {
		t.Errorf("mode requests = %q", got)
	}
}

// The enable receipt says which recipients the consent covers and how many
// held pages now go out. A pause receipt says that held pages wait.
func TestWatchReceiptsNameRecipientApproval(t *testing.T) {
	enabled := exportWatchView("enabled")
	var out bytes.Buffer
	printWatchReceipt(&out, detector.WatchReceipt{Watch: enabled, PreviousMode: "enabled", Changed: true, By: "sara",
		At: at("10:00:00"), Released: 1, TestPage: &detector.TestPageResponse{DeliveryID: 12, Status: "accepted",
			Provider: "resend", ProviderRef: "re_9", Route: "resend", RecipientVersion: "0123456789abcdef0123456789abcdef"},
		Recovery: &detector.RecoveryView{HeldSince: at("07:47:00"), UnpagedSeconds: 2*3600 + 13*60, TestPages: 1, RecoveryActions: 2},
		Alerting: &detector.AlertingView{Wakes: []string{"A match pages the approved recipients once per case.",
			"A notice goes to them when 12 of the last 30 successful requests to POST /v1/exports lack caller identity."},
			Check: "A gap from the first successful request without caller identity sends no message. Check nightwatch coverage for it."}})
	wantLines(t, out.String(), "Wakes you  A match pages the approved recipients once per case. A notice goes to them when 12 of the "+
		"last 30 successful requests to POST /v1/exports lack caller identity.",
		"Check      A gap from the first successful request without caller identity sends no message. Check nightwatch coverage for it.",
		"Test page  12, accepted by resend (receipt re_9)",
		"Recipients The ones that test page 12 reached on route resend. After a change of recipients, send a new test page and approve again.",
		"Released   1 held page, case file or evidence notice now goes to the current recipients.",
		"Recovery   Paging was off for 2h 13m, since 2026-12-27 07:47:00 UTC. Recovery took 2 actions: 1 test page and this enabling.")

	// With a held backlog, the choice about it is one more action.
	out.Reset()
	printWatchReceipt(&out, detector.WatchReceipt{Watch: enabled, PreviousMode: "enabled", Changed: true, By: "sara",
		At: at("10:00:00"), Recovery: &detector.RecoveryView{HeldSince: at("09:58:30"), UnpagedSeconds: 90, TestPages: 1,
			BacklogChoice: "keep_private", RecoveryActions: 3}})
	wantLines(t, out.String(), "Recovery   Paging was off for 1m, since 2026-12-27 09:58:30 UTC. Recovery took 3 actions: "+
		"1 test page, this enabling, and the choice to keep the held ones private.")

	paused := exportWatchView("paused")
	paused.DeliveryWarning = &detector.DeliveryWarning{Code: "recipients_changed", HeldPages: 1, Text: "The notifier refused a page."}
	out.Reset()
	printWatchReceipt(&out, detector.WatchReceipt{Watch: paused, PreviousMode: "enabled", Changed: true, By: "sara",
		At: at("10:00:00"), PendingPages: 1})
	wantLines(t, out.String(), "Warning    The notifier refused a page.",
		"Held       The outbox holds 1 page of this watch privately. The warning above names the next step.")
	if strings.Contains(out.String(), "still sends") {
		t.Errorf("the receipt says that a held page goes out:\n%s", out.String())
	}

	// A disconnect cancels what was held, so what still waits goes out.
	gone := exportWatchView("disconnected")
	out.Reset()
	printWatchReceipt(&out, detector.WatchReceipt{Watch: gone, PreviousMode: "enabled", Changed: true, By: "sara",
		At: at("10:05:00"), PendingPages: 1, Cancelled: 2})
	wantLines(t, out.String(), "Pending    The outbox still sends 1 page of this watch.",
		"Cancelled  2 pages and case files that waited for a new test page. A disconnected watch cannot get one.")
	if strings.Contains(out.String(), "Held") || strings.Contains(out.String(), "new test page and enabling") {
		t.Errorf("the disconnect receipt asks for a new test page:\n%s", out.String())
	}
}

func TestWatchUsage(t *testing.T) {
	if _, err := runWatchCLI(t); err == nil {
		t.Error("watch without a command succeeded")
	}
	if _, err := runWatchCLI(t, "mute", "W-1"); err == nil || !strings.Contains(err.Error(), `unknown command "mute"`) {
		t.Errorf("watch mute: %v", err)
	}
	t.Setenv("NIGHTWATCH_TOKEN", "")
	if _, err := runWatchCLI(t, "list"); err == nil || !strings.Contains(err.Error(), "NIGHTWATCH_TOKEN") {
		t.Errorf("list without a token: %v", err)
	}
}

// A channel shows as its name, connector and path, never its body.
func TestWatchTestOnAChannel(t *testing.T) {
	api := newWatchAPI(t)
	data, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(t.TempDir(), "notifier.json")
	channels := `{"channels": {"phone": {"type": "http", "connector": "chat-bot", "path": "/send", "body": {"to": "private-chat", "text": "{text}"}}},`
	if err := os.WriteFile(config, []byte(strings.Replace(string(data), "{", channels, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runWatchCLI(t, "test", "W-1", "-route", "phone", "-notifier-config", config, "-wait", "5s")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "through the notifier's phone route:", "  Channel phone: connector chat-bot, path /send")
	if strings.Contains(out, "private-chat") || strings.Contains(out, "case-files") {
		t.Errorf("output:\n%s", out)
	}
	if got := api.body("/v1/watches/W-1/test-page"); len(got) != 1 || !strings.Contains(got[0], `"route":"phone"`) {
		t.Errorf("test page requests = %q", got)
	}
	if got := describeNamedRoute(config, "pager"); len(got) != 1 || !strings.Contains(got[0], "has no channel pager") {
		t.Errorf("a missing channel = %q", got)
	}
}

func TestFailedTestPageSaysWhy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"delivery_id": 12, "status": "failed", "attempts": 1, "last_error": "the notifier config has no route pager"}`)
	}))
	defer srv.Close()
	c := &setup.TestPageClient{HTTP: noRedirectClient(), Base: srv.URL, Token: "t"}
	if _, err := c.Wait(context.Background(), 12, time.Second); err == nil || !strings.Contains(err.Error(), "failed after 1 attempt: the notifier config has no route pager") {
		t.Errorf("Wait() = %v", err)
	}
}

// The question may stand before or after the flags. -remove takes no text.
func TestWatchQuestion(t *testing.T) {
	api := newWatchAPI(t)
	const path = "/v1/watches/W-1/question"
	out, err := runWatchCLI(t, "question", "W-1", "Why now?", "-by", "sara")
	if err != nil || !strings.Contains(out, "W-1 asks: Why now?") || !strings.Contains(out, "goes to the model provider") {
		t.Errorf("question = %q, %v", out, err)
	}
	if out, err = runWatchCLI(t, "question", "-remove", "W-1"); err != nil || !strings.Contains(out, "W-1 has no question") {
		t.Errorf("remove = %q, %v", out, err)
	}
	if got := api.body(path); len(got) != 2 || !strings.Contains(got[0], `"actor":"sara"`) || !strings.Contains(got[0], `"question":"Why now?"`) ||
		strings.Contains(got[1], "question") {
		t.Errorf("bodies = %q", got)
	}
	for _, args := range [][]string{{"question", "W-1"}, {"question", "W-1", "Why?", "-remove"}, {"question", "W-1", "two", "texts"},
		{"question", "W-1", "a\nb"}, {"question"}} {
		if _, err := runWatchCLI(t, args...); err == nil {
			t.Errorf("%q passed", args)
		}
	}
	if n := len(api.body(path)); n != 2 {
		t.Errorf("a refused command reached the detector: %d requests", n)
	}
}

// The preview shows what a question starts, what it may cost and where it
// goes.
func TestWatchPreviewShowsTheQuestion(t *testing.T) {
	first, last := at("03:41:00"), at("03:42:00")
	p := detector.WatchPreviewResponse{DailyLimit: 10, DailyLimitAll: 20, Past: detector.PastMatchesView{Matches: 4, Days: 2, FirstAt: &first, LastAt: &last}}
	req := detector.AddWatchRequest{Service: "my-api", Environment: "production", Operation: exportOperation, CredentialRef: "k",
		Name: "Guest export", Question: "Why now?", Notify: "oncall"}
	var b bytes.Buffer
	printWatchPreview(&b, "watch.json", 1, inquiry.Rule{}, req, p)
	for _, want := range []string{"would have matched 4 requests on 2 days", "Goes to route oncall", "Why now?", "model provider",
		"does not know which routes the notifier has", "At most 10 investigations", "$1.00", "$30.00", "20 for all watches together", "$60.00", "Guest export"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the preview lacks %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	p.DailyLimit = 0
	printWatchPreview(&b, "watch.json", 1, inquiry.Rule{}, req, p)
	if !strings.Contains(b.String(), "rules-only mode") || strings.Contains(b.String(), "At most") {
		t.Errorf("the rules-only preview =\n%s", b.String())
	}
}

// watch check needs no detector. It says what the file does and what it
// could not check, and it refuses what the detector would refuse.
func TestWatchCheck(t *testing.T) {
	t.Setenv("NIGHTWATCH_URL", "http://127.0.0.1:1")
	t.Setenv("NIGHTWATCH_TOKEN", "")
	write := func(old, new string) string {
		file := `{"version": 1, "name": "Refused exports", "investigate": "Who asked?", "notify": "resend", "mapping_version": 1,
			"scope": {"source": "my-api", "service": "my-api", "environment": "production"},
			"rule": {"match": "exact_operation", "operation": "GET /v1/export", "route_only": true, "outcome": "denied", "count": 5, "within": "10m", "mode": "observe_only"}}`
		if !strings.Contains(file, old) {
			t.Fatalf("the file has no %s", old)
		}
		path := filepath.Join(t.TempDir(), "watch.json")
		if err := os.WriteFile(path, []byte(strings.Replace(file, old, new, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	out, err := runWatchCLI(t, "check", write("", ""))
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "App        my-api in production", "When       any caller (route only) calls GET /v1/export and is denied, 5 times within 10 minutes",
		"Question   Who asked?", "Test page  Goes to route resend", "The match that reaches the count opens a case",
		"Unchecked  The approved routes of the paired feed", "The routes of the notifier")
	if strings.Contains(out, "Warning") {
		t.Errorf("a warning about a good file:\n%s", out)
	}
	if out, err = runWatchCLI(t, "check", write("", ""), "-notifier-config", example); err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "-route.\n           From: Nightwatch <onboarding@resend.dev>\n           To:   you@example.com\nName")
	if strings.Contains(out, "The routes of the notifier") {
		t.Errorf("the check names a route as unchecked that it checked:\n%s", out)
	}
	for _, tt := range []struct{ old, new, want string }{
		{"/v1/export", "/v1/*", "The * is no wildcard"},
	} {
		if out, err = runWatchCLI(t, "check", write(tt.old, tt.new)); err != nil {
			t.Fatal(err)
		}
		wantLines(t, out, tt.want)
	}
	for _, tt := range []struct{ old, new, want string }{
		{`"source": "my-api"`, `"source": "other"`, "write the name of the Fly app in scope.source and leave scope.service out, or pass it as -app"},
		{`"service": "my-api", `, `"service": "", `, `scope.service is ""`},
		{`"denied"`, `"refused"`, "rule.outcome must be success, denied"},
		{"Refused exports", strings.Repeat("x", 61), "the name is longer than 60 characters"},
		{`"notify": "resend"`, `"notify": "On call"`, "notify must be empty"},
		{`"notify": "resend"`, `"notify": "fone"`, "notify names the route fone"},
		{`"production"`, `""`, "watch check: the watch file names no environment"},
	} {
		if _, err := runWatchCLI(t, "check", write(tt.old, tt.new), "-notifier-config", example); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %v, want %q", tt.new, err, tt.want)
		}
	}
}

// The CLI sends the detector the complete rule of a file that leaves out
// the defaults, and -app replaces the service with the source.
func TestWatchAddOfAShortFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch.json")
	file := `{"version": 1, "name": "Customer deleted", "scope": {"source": "my-api", "environment": "production"},
		"rule": {"operation": "DELETE /v1/customers/:id", "route_only": true}}`
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	api := newWatchAPI(t)
	for app, flags := range map[string][]string{"my-api": nil, "other-api": {"-app", "other-api"}} {
		if _, err := runWatchCLI(t, append([]string{"add", path, "-yes"}, flags...)...); err != nil {
			t.Fatal(err)
		}
		bodies := api.body("/v1/watches")
		var got detector.AddWatchRequest
		if err := json.Unmarshal([]byte(bodies[len(bodies)-1]), &got); err != nil {
			t.Fatal(err)
		}
		want := detector.AddWatchRequest{Source: app, Service: app, Environment: "production", Operation: "DELETE /v1/customers/:id",
			RouteOnly: true, Outcome: "success", MappingVersion: 1, Name: "Customer deleted"}
		if got != want {
			t.Errorf("%s: request = %+v, want %+v", app, got, want)
		}
	}
}

// watch add sends the outcome, the count and the time of the file, and the
// preview says what they mean.
func TestWatchAddWithACount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch.json")
	file := `{"version": 1, "mapping_version": 1, "scope": {"source": "my-api", "service": "my-api", "environment": "production"},
		"rule": {"match": "exact_operation", "operation": "GET /v1/export", "route_only": true, "outcome": "denied", "count": 5, "within": "10m", "mode": "observe_only"}}`
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	api := newWatchAPI(t)
	out, err := runWatchCLI(t, "add", path, "-yes")
	if err != nil {
		t.Fatal(err)
	}
	if body := api.body("/v1/watches")[0]; !strings.Contains(body, `"outcome":"denied","count":5,"within":"10m"`) {
		t.Errorf("request = %s", body)
	}
	wantLines(t, out, "When       any caller (route only) calls GET /v1/export and is denied, 5 times within 10 minutes",
		"Requests of all callers count together.", "Excluded   Requests that the rule does not count, and every other app",
		"The match that reaches the count opens a case")

	first, last := at("03:41:00"), at("03:42:00")
	p := detector.WatchPreviewResponse{CallerWarning: "No names.",
		Past: detector.PastMatchesView{Matches: 14, Days: 1, Reached: 2, FirstAt: &first, LastAt: &last}}
	count := 5
	req := detector.AddWatchRequest{Service: "my-api", Environment: "production", Operation: "GET /v1/export", CredentialRef: "k",
		Outcome: "denied", Count: &count, Within: 10}
	var b bytes.Buffer
	printWatchPreview(&b, "watch.json", 1, inquiry.Rule{}, req, p)
	wantLines(t, b.String(), "They reached 5 denied requests within 10 minutes 2 times, when each request counts once.", "Warning    No names.",
		"Excluded   Other credentials, requests that the rule does not count, and every other app and environment.")

	b.Reset()
	printWatchReceipt(&b, detector.WatchReceipt{Changed: true, Watch: detector.WatchView{WatchID: "W-1", Status: "enabled", Service: "my-api",
		Operation: "GET /v1/export", Outcome: "denied", Count: &count, Within: 10}})
	wantLines(t, b.String(), "When       any caller (route only) calls GET /v1/export on my-api and is denied, 5 times within 10 minutes",
		"The match that reaches the count pages the approved recipients once.")
}
