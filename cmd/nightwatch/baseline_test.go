package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// baselineAPI serves a baseline case, the case list and a history import,
// and keeps the history requests it received.
func baselineAPI(t *testing.T) *[]*http.Request {
	t.Helper()
	var history []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testOperatorToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/feeds/" + pairApp + "/history":
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			history = append(history, r)
			first, last := at("00:10:00"), at("06:14:55")
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(watchman.HistoryResponse{Feed: pairApp, ImportID: 1, Lines: 425, Accepted: 423,
				Stored: 420, Duplicates: 1, Skipped: 2, Cutoff: at("07:10:00"), Spans: 2, First: &first, Last: &last})
		case "/v1/incidents":
			json.NewEncoder(w).Encode(map[string]any{"incidents": []watchman.IncidentSummary{{
				CaseID: "NW-43", StatusLabel: "DETECTED", Severity: "critical", Title: "Volume surge against the baseline",
				OpenedAt: at("07:16:00"),
				Baseline: &watchman.BaselineSummary{Feed: "nw-demo", Kind: "volume_surge", Operation: "GET /v1/records",
					CredentialRef: "cred_vendor", WindowStart: at("07:10:00"), WindowEnd: at("07:15:00"), Period: "1h0m0s",
					Windows: 1, Members: 859},
			}}})
		case "/v1/incidents/NW-43":
			json.NewEncoder(w).Encode(watchman.CaseView{
				CaseID: "NW-43", Title: "Volume surge against the baseline", State: "detected", StatusLabel: "DETECTED",
				Severity: "critical", Signal: "baseline_volume_surge", Service: "nw-demo", Environment: "production",
				CredentialRef: "cred_vendor", NextStep: "Check the facts of the break.",
				Baseline: &watchman.BaselineCaseView{Feed: "nw-demo", Kind: "volume_surge", Operation: "GET /v1/records",
					CredentialRef: "cred_vendor", Period: "1h0m0s", Members: 859,
					Windows: []watchman.BaselineWindowView{{Start: at("07:10:00"), End: at("07:15:00"), Kind: "volume_surge", Members: 859}},
					Text:    "859 successful requests for GET /v1/records come from credential cred_vendor.\n\n  2026-12-27 06:10   60\x1b[2J\n"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("NIGHTWATCH_URL", srv.URL)
	t.Setenv("NIGHTWATCH_TOKEN", testOperatorToken)
	return &history
}

// Markers in lines that must never leave the operator's computer.
const (
	bearerMarker   = "nw-bearer-marker-91c2"
	rejectedMarker = "nw-rejected-marker-91c2"
	exportMarker   = "key_export_marker_91c2"
)

// pairedForHistory pairs the guest list of the investigate handoff only,
// and returns the config and an export with three marked lines: an
// approved line with an unmapped bearer header, a rejected line and a line
// on the unapproved export route.
func pairedForHistory(t *testing.T) (configPath, export string) {
	t.Helper()
	clean := writeExport(t)
	mappingPath := savedHandoff(t, clean)
	configPath = writeConfig(t)
	f := pairFlags(mappingPath, clean, configPath)
	f.routes = usualRoute
	if err := pairFeed(context.Background(), f, session{}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		t.Fatal(err)
	}
	ms := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC).UnixMilli()
	data = fmt.Appendf(data, `{"event":"http.completed","time":%d,"reqId":"r-bearer","method":"GET","route":%q,"res":{"statusCode":200},"keyId":"key_1","authorization":"Bearer %s"}`+"\n",
		ms, usualRoute, bearerMarker)
	data = fmt.Appendf(data, `{"event":"http.completed","time":%d,"reqId":%q,"method":"GET","route":%q,"res":{"statusCode":"abc"},"keyId":"key_1"}`+"\n",
		ms+1, rejectedMarker, usualRoute)
	data = fmt.Appendf(data, `{"event":"http.completed","time":%d,"reqId":"r-export","method":"GET","route":%q,"res":{"statusCode":200},"keyId":%q}`+"\n",
		ms+2, exportRoute, exportMarker)
	export = filepath.Join(t.TempDir(), "history.jsonl")
	if err := os.WriteFile(export, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath, export
}

// The export stays on the operator's computer: the command reads it with
// the feed's approved mapping and routes, previews what it sends and what
// it leaves out, and sends only approved observations.
func TestHistoryImportSendsOnlyApprovedObservations(t *testing.T) {
	history := baselineAPI(t)
	configPath, export := pairedForHistory(t)
	var out, preview bytes.Buffer
	if err := run([]string{"history", "import", export, "-feed", pairApp, "-config", configPath, "-by", "jon", "-yes"}, &out, &preview); err != nil {
		t.Fatalf("history import: %v\n%s", err, preview.String())
	}
	for _, want := range []string{
		`fictionalco-api in production +Import history: preview`,
		`To +the feed fictionalco-api at http://127\.0\.0\.1:\d+\n`,
		`Period +2026-12-03 02:10:00 UTC to 2026-12-10 03:00:00 UTC\n`,
		`Send +2381 completions on the approved routes\n`,
		`Exclude +21 lines on other routes: counted, never sent\n +1 lines rejected for a missing or invalid field: never sent\n`,
		`No raw line, path, header or other field leaves this computer\.`,
	} {
		if !regexp.MustCompile(want).MatchString(preview.String()) {
			t.Errorf("the preview does not match %q:\n%s", want, preview.String())
		}
	}
	if len(*history) != 1 {
		t.Fatalf("history requests = %d", len(*history))
	}
	r := (*history)[0]
	body, _ := io.ReadAll(r.Body)
	if r.Method != http.MethodPost || r.URL.Query().Get("actor") != "jon" || r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("request = %s %s %s", r.Method, r.URL, r.Header.Get("Content-Type"))
	}
	for _, never := range []string{bearerMarker, rejectedMarker, exportMarker, "Bearer", "authorization", "export.csv", "tenant", "t_1"} {
		if bytes.Contains(body, []byte(never)) {
			t.Errorf("the request holds %q", never)
		}
	}
	var up watchman.HistoryUpload
	if err := json.Unmarshal(body, &up); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath, watchmanEnv)
	if err != nil {
		t.Fatal(err)
	}
	f := cfg.Feeds[0]
	binding, err := feed.BindingDigest(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
	if err != nil {
		t.Fatal(err)
	}
	if up.Binding != binding || len(up.Observations) != 2381 {
		t.Fatalf("upload: binding %q, %d observations", up.Binding, len(up.Observations))
	}
	for _, o := range up.Observations {
		if o.Operation != "GET "+usualRoute || o.CredentialRef != "key_1" || o.TenantRef != "" || o.UnapprovedRoute {
			t.Fatalf("sent %+v", o)
		}
	}
	for _, want := range []string{
		"Stored 420 completions from 2026-12-27 00:10:00 UTC to 2026-12-27 06:14:55 UTC as the history of fictionalco-api.",
		"423 sent, 1 duplicates, 0 conflicts.",
		"2 completions at or after 2026-12-27 07:10:00 UTC were skipped: the live feed covers that time.",
		"The export has 2 stretches. The baseline counts the holes between them as not observed.",
		"It never opens a case, matches a watch or verifies the feed.",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

// Declining sends nothing, and without a terminal the command needs -yes.
// A mapping other than the approved one, or a feed that the config does
// not pair, stops the command before it reads the export.
func TestHistoryImportAsksFirst(t *testing.T) {
	history := baselineAPI(t)
	configPath, export := pairedForHistory(t)
	flags := historyFlags{feed: pairApp, configPath: configPath}
	s, _ := scripted("n")
	var preview bytes.Buffer
	if err := importHistory(context.Background(), export, flags, s, io.Discard, &preview); err != nil {
		t.Fatal(err)
	}
	if len(*history) != 0 || !strings.Contains(preview.String(), "Nothing was sent.") {
		t.Errorf("declining sent %d requests:\n%s", len(*history), preview.String())
	}
	if err := importHistory(context.Background(), export, flags, session{}, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "run again with -yes") || len(*history) != 0 {
		t.Errorf("without a terminal: err = %v, %d requests", err, len(*history))
	}

	other := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(other, []byte(`{"version": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flags historyFlags
		want  string
	}{
		{historyFlags{feed: pairApp, configPath: configPath, mappingPath: other, yes: true}, "is not the mapping that the feed fictionalco-api approved"},
		{historyFlags{feed: "other", configPath: configPath, yes: true}, "pairs no feed named other"},
	} {
		if err := importHistory(context.Background(), export, tc.flags, session{}, io.Discard, io.Discard); err == nil ||
			!strings.Contains(err.Error(), tc.want) {
			t.Errorf("err = %v, want %q", err, tc.want)
		}
	}
	for _, args := range [][]string{{"history"}, {"history", "import", export}, {"history", "export", export, "-feed", "x"}} {
		if err := run(args, io.Discard, io.Discard); err == nil {
			t.Errorf("run(%q) succeeded", args)
		}
	}
	if len(*history) != 0 {
		t.Errorf("history requests = %d", len(*history))
	}
}

func TestIncidentsListBaselineCases(t *testing.T) {
	baselineAPI(t)
	var out bytes.Buffer
	if err := run([]string{"incidents"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`NW-43 +DETECTED +critical +Volume surge against the baseline`,
		`BASELINE CASE +FEED +BREAK +LATEST WINDOW +PERIOD +WINDOWS +MEMBERS`,
		`NW-43 +nw-demo +volume_surge of credential cred_vendor on GET /v1/records +2026-12-27 07:10 to 07:15 UTC +1h0m0s +1 +859`,
		`nightwatch inspect CASE shows the checked facts of a baseline case\.`,
	} {
		if !regexp.MustCompile(want).MatchString(out.String()) {
			t.Errorf("output does not match %q:\n%s", want, out.String())
		}
	}
}

func TestInspectBaselineCase(t *testing.T) {
	baselineAPI(t)
	var out bytes.Buffer
	if err := run([]string{"inspect", "NW-43"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"critical baseline_volume_surge of feed nw-demo, nw-demo/production",
		"Break      volume_surge of credential cred_vendor on GET /v1/records, feed\n           nw-demo",
		"Windows    1, compared with earlier windows 1h0m0s apart: 2026-12-27 07:10 to\n           07:15 UTC, 859 members",
		"Members    859",
		"Checked case of the latest window",
		"  859 successful requests for GET /v1/records come from credential cred_vendor.",
		"    2026-12-27 06:10   60",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.ContainsRune(out.String(), 0x1b) {
		t.Error("inspect passed an escape character to the terminal")
	}

	out.Reset()
	if err := run([]string{"inspect", "NW-43", "-markdown"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "## Baseline") || !strings.Contains(out.String(), "    859 successful requests for GET /v1/records") {
		t.Errorf("markdown:\n%s", out.String())
	}
}

func TestCoverageShowsTheBaseline(t *testing.T) {
	start, end, failed := at("07:10:00"), at("07:15:00"), at("06:15:00")
	coverageAPI(t, watchman.CoverageResponse{Feeds: []watchman.FeedCoverage{
		{Name: "nw-demo", FlyApp: "nw-demo", Environment: "production", StateLabel: "Receiving requests",
			Counts: watchman.FeedCounts{Stored: 420, Excluded: 3},
			Baseline: watchman.BaselineReport{State: watchman.BaselineLearning, Window: "5m0s", Period: "1h0m0s",
				LastWindowStart: &start, LastWindowEnd: &end, LastHeadline: "volume_surge", OrdinaryPriors: 2,
				FullyObservedPriors: 4, PriorWindows: 7, NeededPriors: 3,
				Learning: []cases.BaselineLearning{{Operation: "GET /v1/records", Credential: "cred_vendor", Ordinary: 2, Successful: 859}},
				BreadthUnknown: &cases.BaselineUnknownBreadth{WindowStart: start, WindowEnd: end, Operation: "GET /v1/records",
					Credential: "cred_vendor", WithoutRefs: 10}}},
		{Name: "api", FlyApp: "fictionalco-api", Environment: "production", StateLabel: "Receiving requests",
			Baseline: watchman.BaselineReport{State: watchman.BaselineImpaired, Reason: cases.BaselineVerifyFailed, Window: "10m0s",
				Period: "24h0m0s", LastWindowStart: &start, LastWindowEnd: &end, LastHeadline: "volume_surge", OrdinaryPriors: 7,
				FullyObservedPriors: 7, PriorWindows: 7, NeededPriors: 3, FailedWindows: 2, LastFailedAt: &failed,
				Warning: "The next baseline window starts after the current time.",
				BreadthUnknown: &cases.BaselineUnknownBreadth{WindowStart: start, WindowEnd: end, Operation: "GET /v1/items",
					NoCredential: true, WithoutRefs: 1}}},
		{Name: "web", FlyApp: "fictionalco-web", Environment: "production", StateLabel: "Receiving requests",
			Baseline: watchman.BaselineReport{State: watchman.BaselineImpaired, Reason: cases.BaselineTooManyBreaks, Window: "10m0s",
				Period: "24h0m0s", OrdinaryPriors: 7, PriorWindows: 7, NeededPriors: 3, TruncatedWindows: 1, LastTruncatedAt: &failed,
				DroppedBreaks: 2}},
	}})
	var out bytes.Buffer
	if err := run([]string{"coverage"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`OTHER APPS +DROPPED +EXCLUDED\n`, `nw-demo +0 +420 +0 +0 +0 +0 +0 +0 +0 +3\n`,
		`BASELINE OF +STATE +WINDOW +PERIOD +LAST EVALUATED WINDOW +ORDINARY PRIORS +LAST HEADLINE`,
		`nw-demo +still learning +5m0s +1h0m0s +2026-12-27 07:10 to 07:15 UTC +2 of 7, 3 needed +volume_surge`,
		`api +impaired +10m0s +24h0m0s +2026-12-27 07:10 to 07:15 UTC +7 of 7, 3 needed +volume_surge`,
		`Baseline of nw-demo is still learning for GET /v1/records by cred_vendor \(2 of 3 ordinary windows\)\. A surge there needs only the floor\.`,
		`Breadth of nw-demo was last unknown in 2026-12-27 07:10 to 07:15 UTC for GET /v1/records by cred_vendor: ` +
			`10 completions carry no record refs, so the detector could not compare distinct records\.`,
		`Breadth of api was last unknown in 2026-12-27 07:10 to 07:15 UTC for GET /v1/items without a credential: ` +
			`1 completion carries no record refs`,
		`Baseline of api is impaired: the case of its last window failed its check, so it opened no case\.`,
		`2 windows of api failed their check, the last at 2026-12-27 06:15:00 UTC\.`,
		`Baseline of api: The next baseline window starts after the current time\.`,
		`Baseline of web is impaired: its last window held 2 more breaks than one window opens cases for\.`,
		`1 windows of web dropped breaks, the last at 2026-12-27 06:15:00 UTC\.`,
	} {
		if !regexp.MustCompile(want).MatchString(out.String()) {
			t.Errorf("output does not match %q:\n%s", want, out.String())
		}
	}
}

// New-route detection is a separate opt-in. Its preview shows each
// excluded operation as the feed would store it, with {unknown} for each
// part that no accepted template holds, and counts the lines whose route
// carried a value. It never shows a route word that the owner did not
// accept.
func TestPairFeedDetectNewRoutesPreview(t *testing.T) {
	export := writeExport(t)
	mappingPath := savedHandoff(t, export)
	data, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/api/v1/customers/acme/orders", "/api/v1/items/acme"} {
		data = fmt.Appendf(data, `{"event":"http.completed","time":%d,"reqId":"r-%s","method":"GET","route":%q,"res":{"statusCode":200},"keyId":"key_1"}`+"\n",
			time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC).UnixMilli(), route, route)
	}
	if err := os.WriteFile(export, data, 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := writeConfig(t)
	f := pairFlags(mappingPath, export, configPath)
	f.routes, f.detectNewRoutes = usualRoute, true
	var stderr bytes.Buffer
	if err := pairFeed(context.Background(), f, session{}, io.Discard, &stderr); err != nil {
		t.Fatalf("pair-feed: %v\n%s", err, stderr.String())
	}
	for _, want := range []string{
		`Other +lines on another route template: stored as unapproved, so the baseline can see a new operation\.`,
		`GET /api/v1/items/:itemId/\{unknown\} +20 completions in the export, stored as unapproved\n`,
		`GET /api/v1/\{unknown\}/\{unknown\}/\{unknown\} +1 completions in the export, stored as unapproved\n`,
		`1 completions in the export carry a value where an accepted template has a placeholder: counted only\n`,
	} {
		if !regexp.MustCompile(want).MatchString(stderr.String()) {
			t.Errorf("the preview does not match %q:\n%s", want, stderr.String())
		}
	}
	for _, never := range []string{"acme", "customers", "export.csv"} {
		if strings.Contains(stderr.String(), never) {
			t.Errorf("the preview shows %q:\n%s", never, stderr.String())
		}
	}
	cfg, err := config.Load(configPath, watchmanEnv)
	if err != nil {
		t.Fatal(err)
	}
	if f := cfg.Feeds[0]; !f.DetectNewRoutes || len(f.AllowedRoutes) != 1 {
		t.Errorf("paired feed = %+v", f)
	}
}
