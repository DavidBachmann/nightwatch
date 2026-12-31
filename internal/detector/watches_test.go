package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	watchApp    = "fictionalco-api"
	guestsOp    = "GET /api/v1/hotels/:hotelId/guests"
	exportOp    = "GET /api/v1/hotels/:hotelId/guests/export.csv"
	vendorKey   = "int_7f3a"
	tenantValue = "hotel_042"
)

var exportAt = time.Date(2026, 12, 28, 3, 41, 20, 0, time.UTC)

// addWatchBody is the rule that investigate -save-watch proposes for the
// export, as watch add sends it.
func addWatchBody(edit ...func(map[string]any)) string {
	body := map[string]any{
		"actor": "jon", "source": watchApp, "service": watchApp, "environment": "production",
		"operation": exportOp, "credential_ref": vendorKey, "route_only": false, "outcome": "success", "mapping_version": 3,
	}
	for _, f := range edit {
		f(body)
	}
	return string(rawJSON(body))
}

// runObservations returns n completions of op by cred, 10 ms apart from at.
func runObservations(prefix string, n int, op, cred string, at time.Time) []observe.Observation {
	out := make([]observe.Observation, n)
	for i := range out {
		out[i] = observe.Observation{
			Source: watchApp, Service: watchApp, Environment: "production", Time: at.Add(time.Duration(i) * 10 * time.Millisecond),
			RequestID: fmt.Sprintf("%s-%d", prefix, i), Operation: op, Status: 200, Outcome: observe.OutcomeSuccess,
			CredentialRef: cred, IntegrationRef: "analytics-vendor", TenantRef: tenantValue,
		}
	}
	return out
}

func (h *harness) recordObservations(obs []observe.Observation) cases.RecordResult {
	h.t.Helper()
	r, err := h.store.RecordObservations(ctx, "fictionalco-feed", obs, h.clock.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

// mustOperator sends an operator request with the token and checks the
// status.
func (h *harness) mustOperator(method, path, body string, want int) string {
	h.t.Helper()
	status, _, got := h.operatorCall(method, path, "bearer "+operatorToken, body)
	if status != want {
		h.t.Fatalf("%s %s = %d %s, want %d", method, path, status, got, want)
	}
	return got
}

// enableExportWatch adds the export watch, sends its test page through the
// outbox and enables it.
func (h *harness) enableExportWatch() {
	h.t.Helper()
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted)
	h.w.deliverDue(ctx)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, http.StatusOK)
}

// The meet-point test. The feed stores 812 ordinary reads, then one export
// read and 46 repeats. The evidence service is down and the investigator
// fails every call, and the watch loop restarts between the first export
// and its repeats.
func TestWatchMeetPoint(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			h := newHarness(t, alwaysAccept)
			h.evidence.setDown(true)
			if enabled {
				h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
				body := h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"mode": "enabled"}`, http.StatusConflict)
				if !strings.Contains(body, "no test page yet") {
					t.Errorf("refusal = %s", body)
				}
				h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted)
				h.w.deliverDue(ctx)
				h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, http.StatusOK)
			} else {
				h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
			}

			h.recordObservations(runObservations("read", 812, guestsOp, vendorKey, exportAt.Add(-20*time.Second)))
			h.w.evaluateWatches(ctx)
			if incs := h.incidents(); len(incs) != 0 {
				t.Fatalf("the ordinary reads opened %d cases", len(incs))
			}
			h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
			h.w.evaluateWatches(ctx)

			// A new process: its own store connection and the detector.
			store, err := cases.Open(ctx, h.dbPath, cases.Options{CaseIDStart: 42, Destination: "primary",
				CaseLinkBase: h.cfg.Notifier.CaseLinkBase})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			restarted := New(h.cfg, Deps{Store: store, Notifier: h.w.notifier, Investigator: h.w.investigator,
				Evidence: h.w.evidence, Clock: h.clock, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
			h.recordObservations(runObservations("repeat", 46, exportOp, vendorKey, exportAt.Add(time.Second)))
			restarted.evaluateWatches(ctx)
			restarted.deliverDue(ctx)
			restarted.dispatchDue(ctx)
			h.dispatch()

			incs := h.incidents()
			if len(incs) != 1 || incs[0].WatchMatches != 47 {
				t.Fatalf("incidents = %+v; want one case with 47 matches", incs)
			}
			v := h.caseJSON("/v1/incidents/NW-42")
			last := exportAt.Add(time.Second + 450*time.Millisecond)
			if v.Watch == nil || v.Watch.WatchID != "W-1" || v.Watch.Matches != 47 || !v.Watch.FirstMatchAt.Equal(exportAt) ||
				!v.Watch.LastMatchAt.Equal(last) || v.Watch.Operation != exportOp || v.Watch.CredentialRef != vendorKey ||
				v.Watch.RouteOnly || v.Watch.Service != watchApp || v.Watch.Environment != "production" {
				t.Errorf("case view watch = %+v", v.Watch)
			}
			if v.EvidenceError != "" || v.NextStep != "Check who made the matching requests and whether they were expected. "+
				"Resolve the case when you know. The next match then opens a new case." || v.Title != "Watch matched" {
				t.Errorf("case view = evidence error %q, next step %q, title %q", v.EvidenceError, v.NextStep, v.Title)
			}
			if calls := h.investigator.received(); len(calls) != 0 {
				t.Errorf("investigator calls = %d, want none", len(calls))
			}

			_, msgs := h.notifier.calls()
			var pages []string
			for _, m := range msgs {
				if m.Kind == "" {
					pages = append(pages, m.Symptom)
				}
			}
			if !enabled {
				if len(msgs) != 0 || v.Severity != "moderate" || len(v.Deliveries) != 0 {
					t.Errorf("observe only: notifier messages = %+v, severity %s; want none, moderate", msgs, v.Severity)
				}
				return
			}
			want := "Watch W-1 matched.\n1 match for " + exportOp + " on fictionalco-api (production), at 03:41:20 UTC on 2026-12-28."
			if len(pages) != 1 || pages[0] != want {
				t.Fatalf("pages = %q, want one: %q", pages, want)
			}
			if strings.Contains(pages[0], vendorKey) || strings.Contains(pages[0], tenantValue) {
				t.Errorf("the page names a credential or tenant: %q", pages[0])
			}
			if len(v.Deliveries) != 1 || v.Deliveries[0].Status != "accepted" || v.Severity != "critical" {
				t.Errorf("case deliveries = %+v, severity %s", v.Deliveries, v.Severity)
			}
		})
	}
}

// The Run loop evaluates the watches on its own.
func TestRunEvaluatesWatches(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.enableExportWatch()
	h.recordObservations(runObservations("export", 3, exportOp, vendorKey, exportAt))
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		h.w.Run(runCtx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, msgs := h.notifier.calls(); len(msgs) == 2 {
			if incs := h.incidents(); len(incs) != 1 || incs[0].WatchMatches != 3 {
				t.Errorf("incidents = %+v", incs)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the watch page never went out")
}

// A watch added after the feed stored observations starts after them.
func TestWatchAddedLaterIgnoresHistory(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.recordObservations(runObservations("past", 47, exportOp, vendorKey, exportAt))
	h.enableExportWatch()
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	if incs := h.incidents(); len(incs) != 0 {
		t.Errorf("incidents = %d, want none for the past", len(incs))
	}
	if _, msgs := h.notifier.calls(); len(msgs) != 1 || msgs[0].Kind != "test" {
		t.Errorf("notifier messages = %+v, want only the test page", msgs)
	}
	var list WatchList
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodGet, "/v1/watches", "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	if list.EvaluatedThrough != 47 || list.LatestObservation != 47 {
		t.Errorf("progress = %d of %d, want 47 of 47", list.EvaluatedThrough, list.LatestObservation)
	}
}

func TestWatchRoutesNeedOperatorToken(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/v1/watches"}, {http.MethodPost, "/v1/watches"}, {http.MethodPost, "/v1/watches/W-1/test-page"},
		{http.MethodPost, "/v1/watches/W-1/mode"}, {http.MethodPost, "/v1/watches/W-1/disconnection"},
	} {
		for _, auth := range []string{"", "bearer wrong", "basic " + operatorToken} {
			if status, _, _ := h.operatorCall(route.method, route.path, auth, addWatchBody()); status != http.StatusUnauthorized {
				t.Errorf("%s %s with %q = %d, want 401", route.method, route.path, auth, status)
			}
		}
	}
	status, header, _ := h.operatorCall(http.MethodDelete, "/v1/watches", "bearer "+operatorToken, "")
	if status != http.StatusMethodNotAllowed || header.Get("Allow") != "GET, POST" {
		t.Errorf("DELETE /v1/watches = %d with Allow %q", status, header.Get("Allow"))
	}
	if status, _, _ := h.operatorCall(http.MethodGet, "/v1/watches/W-1/mode", "bearer "+operatorToken, ""); status != http.StatusMethodNotAllowed {
		t.Errorf("GET mode = %d, want 405", status)
	}
	ws, err := h.store.Watches(ctx)
	if err != nil || len(ws) != 0 {
		t.Errorf("watches = %d, %v; want none", len(ws), err)
	}
}

func TestAddWatchChecksTheRule(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	for name, tc := range map[string]struct {
		body   string
		status int
	}{
		"route only with a credential":  {addWatchBody(func(b map[string]any) { b["route_only"] = true }), http.StatusUnprocessableEntity},
		"no credential, not route only": {addWatchBody(func(b map[string]any) { b["credential_ref"] = "" }), http.StatusUnprocessableEntity},
		"a raw path":                    {addWatchBody(func(b map[string]any) { b["operation"] = "GET /api/v1/hotels/42/guests" }), http.StatusUnprocessableEntity},
		"a lower-case method":           {addWatchBody(func(b map[string]any) { b["operation"] = "get /items" }), http.StatusUnprocessableEntity},
		"an unknown outcome":            {addWatchBody(func(b map[string]any) { b["outcome"] = "refused" }), http.StatusUnprocessableEntity},
		"a count without a time":        {addWatchBody(func(b map[string]any) { b["count"] = 5 }), http.StatusUnprocessableEntity},
		"a time without a count":        {addWatchBody(func(b map[string]any) { b["within"] = "10m" }), http.StatusUnprocessableEntity},
		"a count of zero":               {addWatchBody(func(b map[string]any) { b["count"] = 0 }), http.StatusUnprocessableEntity},
		"a time in seconds":             {addWatchBody(func(b map[string]any) { b["count"], b["within"] = 5, "90s" }), http.StatusUnprocessableEntity},
		"no mapping version":            {addWatchBody(func(b map[string]any) { b["mapping_version"] = 0 }), http.StatusUnprocessableEntity},
		"a bad actor":                   {addWatchBody(func(b map[string]any) { b["actor"] = "jon doe" }), http.StatusUnprocessableEntity},
		"a source with a newline":       {addWatchBody(func(b map[string]any) { b["source"] = "api\n" }), http.StatusUnprocessableEntity},
		"no environment":                {addWatchBody(func(b map[string]any) { b["environment"] = "" }), http.StatusUnprocessableEntity},
		"no service":                    {addWatchBody(func(b map[string]any) { b["service"] = "" }), http.StatusUnprocessableEntity},
		"an unknown field":              {addWatchBody(func(b map[string]any) { b["mode"] = "enabled" }), http.StatusBadRequest},
		"no body":                       {"", http.StatusUnprocessableEntity},
	} {
		if status, _, body := h.operatorCall(http.MethodPost, "/v1/watches", "bearer "+operatorToken, tc.body); status != tc.status {
			t.Errorf("%s: %d %s, want %d", name, status, body, tc.status)
		}
	}
	if ws, _ := h.store.Watches(ctx); len(ws) != 0 {
		t.Fatalf("watches = %+v, want none", ws)
	}

	var v WatchView
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)), &v); err != nil {
		t.Fatal(err)
	}
	if v.WatchID != "W-1" || v.Status != "observe_only" || v.AddedBy != "jon" || v.MappingVersion != 3 || v.RouteOnly || v.LastInScopeAt != nil {
		t.Errorf("added watch = %+v", v)
	}
	if body := h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusConflict); !strings.Contains(body, "W-1 already holds this rule") {
		t.Errorf("duplicate = %s", body)
	}
	for _, path := range []string{"/v1/watches/W-9/mode", "/v1/watches/1/mode", "/v1/watches/W-0/mode"} {
		if status, _, _ := h.operatorCall(http.MethodPost, path, "bearer "+operatorToken, `{"mode": "paused"}`); status != http.StatusNotFound {
			t.Errorf("POST %s = %d, want 404", path, status)
		}
	}
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"mode": "loud"}`, http.StatusUnprocessableEntity)
}

// A pause and a disconnect answer with what stopped and what stays.
func TestWatchReceipts(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.enableExportWatch()
	h.recordObservations(runObservations("export", 2, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)

	var paused WatchReceipt
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode",
		`{"actor": "sara", "mode": "paused"}`, http.StatusOK)), &paused); err != nil {
		t.Fatal(err)
	}
	if !paused.Changed || paused.PreviousMode != "enabled" || paused.Watch.Status != "paused" || paused.By != "sara" ||
		len(paused.Cases) != 1 || paused.Cases[0] != (WatchCaseRef{CaseID: "NW-42", State: "detected", Matches: 2}) ||
		paused.PendingPages != 1 || paused.Watch.OpenCase == nil || paused.Watch.OpenCase.CaseID != "NW-42" {
		t.Errorf("pause receipt = %+v", paused)
	}

	var gone WatchReceipt
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches/W-1/disconnection",
		`{"actor": "sara"}`, http.StatusOK)), &gone); err != nil {
		t.Fatal(err)
	}
	if !gone.Changed || gone.PreviousMode != "paused" || gone.Watch.Status != "disconnected" || gone.Watch.DisconnectedBy != "sara" ||
		len(gone.Cases) != 1 {
		t.Errorf("disconnect receipt = %+v", gone)
	}
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"mode": "enabled"}`, http.StatusConflict)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", ``, http.StatusConflict)

	var list WatchList
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodGet, "/v1/watches", "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Watches) != 1 || list.Watches[0].Status != "disconnected" || len(list.Rules) != 2 ||
		list.Rules[0].Signal != "integration_read_surge" || list.Rules[1].Signal != "unusual_integration_activity" ||
		!strings.Contains(list.Rules[0].When, "for the 1 credential with a baseline") {
		t.Errorf("list = %+v", list)
	}
}

// inspect shows the stored facts of a watch case in every view, without
// the evidence service.
func TestWatchCaseViews(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(func(b map[string]any) {
		b["credential_ref"], b["route_only"] = "", true
	}), http.StatusCreated)
	h.recordObservations(runObservations("export", 47, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	_, before := h.evidence.registered()

	v := h.caseJSON("/v1/incidents/NW-42")
	if v.Watch == nil || !v.Watch.RouteOnly || v.Watch.Matches != 47 || v.Watch.Status != "observe_only" {
		t.Fatalf("watch = %+v", v.Watch)
	}
	var term, md strings.Builder
	RenderTerminal(&term, v)
	RenderMarkdown(&md, v)
	page := h.mustOperatorPage("/cases/NW-42")
	matches := "47, first 2026-12-28 03:41:20 UTC, last 2026-12-28 03:41:20 UTC, by completion time"
	rule := "any caller (route only) successfully calls " + exportOp + " on fictionalco-api in production"
	for name, text := range map[string]string{"terminal": term.String(), "markdown": md.String(), "page": page} {
		// The terminal wraps lines, and Markdown escapes the underscores.
		flat := strings.Join(strings.Fields(strings.ReplaceAll(text, `\_`, "_")), " ")
		if !strings.Contains(flat, matches) || !strings.Contains(flat, rule) || !strings.Contains(flat, "W-1, observe only") {
			t.Errorf("%s view lacks the watch facts:\n%s", name, text)
		}
	}
	if _, after := h.evidence.registered(); len(after) != len(before) {
		t.Errorf("the watch case views called the evidence service %d times", len(after)-len(before))
	}

	var list struct {
		Incidents []IncidentSummary `json:"incidents"`
	}
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodGet, "/v1/incidents", "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Incidents) != 1 || list.Incidents[0].WatchID != "W-1" || list.Incidents[0].WatchMatches != 47 ||
		list.Incidents[0].StatusLabel != "DETECTED" {
		t.Errorf("incident list = %+v", list.Incidents)
	}
}

// After a resolution, a distinct repeat opens a new case and pages while
// the evidence service is down and the investigator fails. An identical
// replay is a duplicate and pages nothing.
func TestDistinctRepeatPagesWithoutInference(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.evidence.setDown(true)
	h.enableExportWatch()
	exp := runObservations("sl-28-822", 1, exportOp, vendorKey, exportAt)
	h.recordObservations(exp)
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	h.mustOperator(http.MethodPost, "/v1/incidents/NW-42/resolution", `{"reason": "the vendor checked it"}`, http.StatusOK)

	if r := h.recordObservations(exp); r != (cases.RecordResult{Duplicates: 1}) {
		t.Errorf("replay = %+v, want a duplicate", r)
	}
	h.recordObservations(runObservations("sl-29-101", 1, exportOp, vendorKey, exportAt.Add(24*time.Hour)))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	h.dispatch()

	_, msgs := h.notifier.calls()
	var pages []string
	for _, m := range msgs {
		if m.Kind == "" {
			pages = append(pages, m.CaseID)
		}
	}
	if strings.Join(pages, " ") != "NW-42 NW-43" {
		t.Errorf("pages went to %v, want NW-42 then NW-43", pages)
	}
	if calls := h.investigator.received(); len(calls) != 0 {
		t.Errorf("investigator calls = %d, want none", len(calls))
	}
}

// A match whose observation later conflicts leaves the definitive count,
// and the case says so.
func TestLaterConflictShowsInCase(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.enableExportWatch()
	h.recordObservations(runObservations("export", 2, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	read := runObservations("export", 1, guestsOp, vendorKey, exportAt)
	if r := h.recordObservations(read); r != (cases.RecordResult{Conflicts: 1}) {
		t.Fatalf("second copy = %+v, want a conflict", r)
	}
	v := h.caseJSON("/v1/incidents/NW-42")
	if v.Watch == nil || v.Watch.Matches != 1 || v.Watch.LaterConflicted != 1 {
		t.Fatalf("watch = %+v; want 1 match and 1 later conflicted", v.Watch)
	}
	var term strings.Builder
	RenderTerminal(&term, v)
	if flat := strings.Join(strings.Fields(term.String()), " "); !strings.Contains(flat, "1 match later conflicted: the count leaves it out, and the times include it") {
		t.Errorf("terminal view:\n%s", term.String())
	}
	if len(v.Deliveries) != 1 || v.Deliveries[0].Status != "accepted" {
		t.Errorf("deliveries = %+v; the sent page stays", v.Deliveries)
	}
	var list WatchList
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodGet, "/v1/watches", "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	if w := list.Watches[0]; w.Conflicts != 1 || w.OpenCase == nil || w.OpenCase.Matches != 1 || w.OpenCase.Conflicted != 1 {
		t.Errorf("watch in the list = %+v", w)
	}
}

func TestPreviewWatchRoute(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	obs := runObservations("read", 4, guestsOp, vendorKey, exportAt)
	staging := runObservations("staging", 2, exportOp, vendorKey, exportAt)
	for i := range staging {
		staging[i].Environment = "staging"
	}
	h.recordObservations(append(obs, staging...))
	var p WatchPreviewResponse
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches/preview", addWatchBody(), http.StatusOK)), &p); err != nil {
		t.Fatal(err)
	}
	if p.Existing != "" || p.InScope != 4 || p.WatchedSeen != 0 || p.ExcludedTotal != 1 || len(p.Excluded) != 1 ||
		p.Excluded[0] != (OperationView{guestsOp, 4}) || len(p.Scopes) != 2 {
		t.Errorf("preview = %+v", p)
	}
	if ws, _ := h.store.Watches(ctx); len(ws) != 0 {
		t.Errorf("the preview added a watch: %+v", ws)
	}
	h.mustOperator(http.MethodPost, "/v1/watches/preview", addWatchBody(func(b map[string]any) { b["environment"] = "" }),
		http.StatusUnprocessableEntity)
}

func (h *harness) mustOperatorPage(path string) string {
	h.t.Helper()
	status, _, body := h.operatorCall(http.MethodGet, path, "basic "+operatorToken, "")
	if status != http.StatusOK {
		h.t.Fatalf("GET %s = %d", path, status)
	}
	return body
}
