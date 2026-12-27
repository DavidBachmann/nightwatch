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
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

const exportOperation = "GET /api/v1/hotels/:hotelId/guests/export.csv"

func exportWatchView(status string) watchman.WatchView {
	return watchman.WatchView{
		WatchID: "W-1", Status: status, Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production",
		Operation: exportOperation, CredentialRef: "int_7f3a", Outcome: "success", MappingVersion: 3,
		AddedBy: "jon", AddedAt: at("09:10:00"),
	}
}

// watchAPI stands in for Watchman's watch routes. It records each request
// body by path.
type watchAPI struct {
	mu     sync.Mutex
	bodies map[string][]string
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
		paused.OpenCase = &watchman.WatchCaseRef{CaseID: "NW-43", State: "detected", Matches: 47}
		cases := []watchman.WatchCaseRef{{CaseID: "NW-42", State: "resolved", Matches: 3}, *paused.OpenCase}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/watches/preview":
			json.NewEncoder(w).Encode(watchman.WatchPreviewResponse{
				Scopes: []watchman.ScopeView{{Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production", Observations: 815},
					{Source: "fictionalco-api", Service: "fictionalco-api", Environment: "staging", Observations: 12}},
				InScope: 815, WatchedSeen: 0, ExcludedTotal: 2,
				Excluded: []watchman.OperationView{{Operation: "GET /api/v1/hotels/:hotelId/guests", Observations: 812},
					{Operation: "GET /health", Observations: 3}},
			})
		case "POST /v1/watches":
			var req watchman.AddWatchRequest
			json.Unmarshal(b, &req)
			v := exportWatchView("observe_only")
			v.CredentialRef, v.RouteOnly = req.CredentialRef, req.RouteOnly
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(v)
		case "GET /v1/watches":
			last := at("03:41:52")
			v := exportWatchView("enabled")
			v.LastInScopeAt, v.OpenCase = &last, paused.OpenCase
			v.DeliveryWarning = &watchman.DeliveryWarning{Code: "recipients_changed", HeldPages: 1,
				Text: "The notifier refused a page. Send a new test page."}
			json.NewEncoder(w).Encode(watchman.WatchList{
				Watches: []watchman.WatchView{v, exportWatchView("disconnected")},
				Rules: []watchman.RuleView{{Signal: "integration_read_surge", Paging: "pages at once", When: "500 or more"},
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
				json.NewEncoder(w).Encode(watchman.WatchReceipt{Watch: paused, PreviousMode: "enabled", Changed: true,
					By: "sara", At: at("10:00:00"), Cases: cases, PendingPages: 1, LateMatches: 1})
			}
		case "POST /v1/watches/W-1/disconnection":
			gone := exportWatchView("disconnected")
			json.NewEncoder(w).Encode(watchman.WatchReceipt{Watch: gone, PreviousMode: "observe_only", Changed: true,
				By: "sara", At: at("10:05:00"), Cases: cases})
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
		want := watchman.AddWatchRequest{Actor: "jon", Source: "fictionalco-api", Service: "fictionalco-api", Environment: "production",
			Operation: exportOperation, CredentialRef: credential, RouteOnly: credential == "", Outcome: "success", MappingVersion: 3}
		for _, route := range []string{"/v1/watches/preview", "/v1/watches"} {
			bodies := api.body(route)
			var got watchman.AddWatchRequest
			if err := json.Unmarshal([]byte(bodies[len(bodies)-1]), &got); err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("%s request = %+v, want %+v", route, got, want)
			}
		}
		wantLines(t, out,
			"Watch preview", "Not added yet",
			"File       watch.json, mapping version 3. It names local-app, with no environment, from the investigation",
			"Binding    fictionalco-api · production, as the live feed names it",
			"every other app and environment, such as fictionalco-api · staging (12).",
			"2 other operations of fictionalco-api · production: GET /api/v1/hotels/:hotelId/guests (812), GET /health (3).",
			"Feed       815 observations of fictionalco-api · production so far, 0 for the watched operation.",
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
// Watchman, matches the production export from the live feed and never
// the same export in staging.
func TestWatchHandoffFromInvestigate(t *testing.T) {
	store, err := cases.Open(context.Background(), filepath.Join(t.TempDir(), "nightwatch.db"),
		cases.Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://nightwatch.example/cases"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	clk := clock.NewFake(at("09:10:00"))
	w := watchman.New(config.Config{Operator: config.Operator{Token: testOperatorToken}},
		watchman.Deps{Store: store, Clock: clk, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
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
		"credential int_7f3a successfully calls "+exportOperation+" on fictionalco-api · production",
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
	wantLines(t, out, "  To:   you@example.com", "Watchman queued test page 12 for W-1",
		"resend accepted the test page (delivery 12, receipt re_9)", "Enable the watch with nightwatch watch enable W-1.")
	if got := api.body("/v1/watches/W-1/test-page"); len(got) != 1 {
		t.Errorf("test page requests = %q", got)
	}

	_, err = runWatchCLI(t, "enable", "W-1")
	if err == nil || !strings.Contains(err.Error(), "no test page yet") || !strings.Contains(err.Error(), "nightwatch watch test W-1") {
		t.Errorf("enable without a test page: %v", err)
	}
	if got := api.body("/v1/watches/W-1/mode"); len(got) != 1 || !strings.Contains(got[0], `"mode":"enabled"`) {
		t.Errorf("mode requests = %q", got)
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

// The enable receipt says which recipients the consent covers and how many
// held pages now go out. A pause receipt says that held pages wait.
func TestWatchReceiptsNameRecipientApproval(t *testing.T) {
	enabled := exportWatchView("enabled")
	var out bytes.Buffer
	printWatchReceipt(&out, watchman.WatchReceipt{Watch: enabled, PreviousMode: "enabled", Changed: true, By: "sara",
		At: at("10:00:00"), Released: 1, TestPage: &watchman.TestPageResponse{DeliveryID: 12, Status: "accepted",
			Provider: "resend", ProviderRef: "re_9", Route: "resend", RecipientVersion: "0123456789abcdef0123456789abcdef"}})
	wantLines(t, out.String(), "Test page  12, accepted by resend (receipt re_9)",
		"Recipients The ones that test page 12 reached on route resend. After a change of recipients, send a new test page and enable again.",
		"Released   1 waiting page or case file now goes to these recipients.")

	paused := exportWatchView("paused")
	paused.DeliveryWarning = &watchman.DeliveryWarning{Code: "recipients_changed", HeldPages: 1, Text: "The notifier refused a page."}
	out.Reset()
	printWatchReceipt(&out, watchman.WatchReceipt{Watch: paused, PreviousMode: "enabled", Changed: true, By: "sara",
		At: at("10:00:00"), PendingPages: 1})
	wantLines(t, out.String(), "Warning    The notifier refused a page.",
		"Pending    The outbox holds 1 page of this watch until a new test page and enabling.")
	if strings.Contains(out.String(), "still sends") {
		t.Errorf("the receipt says that a held page goes out:\n%s", out.String())
	}

	gone := exportWatchView("disconnected")
	gone.DeliveryWarning = paused.DeliveryWarning
	out.Reset()
	printWatchReceipt(&out, watchman.WatchReceipt{Watch: gone, PreviousMode: "enabled", Changed: true, By: "sara",
		At: at("10:05:00"), PendingPages: 1, Cancelled: 2})
	wantLines(t, out.String(), "Pending    The outbox still sends 1 page of this watch.",
		"Cancelled  2 pages and case files that waited for a new test page. A disconnected watch cannot get one.")
	if strings.Contains(out.String(), "until a new test page and enabling") {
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
