package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

const testOperatorToken = "operator-token-for-tests"

func at(hhmm string) time.Time {
	t, err := time.Parse("2006-01-02 15:04:05", "2026-12-27 "+hhmm)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func demoCase() watchman.CaseView {
	return watchman.CaseView{
		CaseID: "NW-42", Title: "Suspected integration credential misuse", State: "needs_human", StatusLabel: "HUMAN REVIEW",
		Severity: "critical", Signal: "integration_read_surge", Service: "analytics", Environment: "demo",
		IntegrationRef: "analytics-sync", CredentialRef: "cred-17", FirstSeen: at("03:41:00"),
		Impact:       "Pausing the connection will delay analytics updates.",
		NextStep:     "Review suspension and rotation with the integration owner.",
		Verification: "verified",
		Report:       &report.Report{Assessment: report.AssessmentSuspectedMisuse, Summary: "Summary."},
		Timeline: []watchman.TimelineEntry{
			{At: at("03:42:10"), Source: "Detector", Text: "Opened the case: critical integration_read_surge."},
			{At: at("03:42:12"), Source: "Notifier", Text: "Page 1: accepted by slack."},
			{At: at("03:43:06"), Source: "analytics-sync", EvidenceID: "E1", Status: "ok",
				Text: "analytics-sync made 859 requests in the signal window against a baseline of 12, from 3 regions against 1 expected."},
			{At: at("03:43:11"), Source: "Access ledger", EvidenceID: "E6", Status: "ok",
				Text: "Successful responses returned 84291 distinct records in 84291 rows."},
			{At: at("03:44:02"), Source: "Scheduler\x1b[2J", EvidenceID: "E5", Status: "ok", Text: "No matching sync\x1b]0;x\x07 or approved backfill."},
		},
		Unknowns: []string{"Who sent the requests.", "Whether the caller kept the returned data."},
	}
}

// operatorAPI serves the demo case and checks the token on every request.
func operatorAPI(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testOperatorToken {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error": "missing or invalid operator token"}`))
			return
		}
		switch r.URL.Path {
		case "/v1/incidents/NW-42/acknowledgements":
			json.NewEncoder(w).Encode(watchman.ActionResponse{CaseID: "NW-42", State: "resolved", By: "dana", At: at("03:45:00")})
		case "/v1/incidents/NW-42":
			json.NewEncoder(w).Encode(demoCase())
		case "/v1/incidents":
			json.NewEncoder(w).Encode(map[string]any{"incidents": []watchman.IncidentSummary{{
				CaseID: "NW-42", StatusLabel: "HUMAN REVIEW", Severity: "critical", Title: "Suspected integration credential misuse",
				IntegrationRef: "analytics-sync", OpenedAt: at("03:42:10"),
			}}})
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error": "Not Found"}`))
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("NIGHTWATCH_URL", srv.URL)
	t.Setenv("NIGHTWATCH_TOKEN", testOperatorToken)
	return srv
}

func TestInspect(t *testing.T) {
	operatorAPI(t)
	var out, errOut bytes.Buffer
	if err := run([]string{"inspect", "NW-42"}, &out, &errOut); err != nil {
		t.Fatalf("inspect: %v\n%s", err, errOut.String())
	}
	want := `NW-42   Suspected integration credential misuse          HUMAN REVIEW
        critical integration_read_surge on analytics-sync (cred-17), analytics/demo

03:42   Detector             Opened the case: critical integration_read_surge.
        Notifier             Page 1: accepted by slack.
03:43   analytics-sync       E1 analytics-sync made 859 requests in the signal
                             window against a baseline of 12, from 3 regions
                             against 1 expected.
        Access ledger        E6 Successful responses returned 84291 distinct
                             records in 84291 rows.
03:44   Scheduler [2J        E5 No matching sync ]0;x or approved backfill.

Unknown    Who sent the requests.
           Whether the caller kept the returned data.
Decision   Review suspension and rotation with the integration owner.
Impact     Pausing the connection will delay analytics updates.
`
	if got := out.String(); got != want {
		t.Errorf("inspect output:\n%s\nwant:\n%s", got, want)
	}
	if strings.ContainsRune(out.String(), 0x1b) {
		t.Error("inspect passed an escape character to the terminal")
	}
}

func TestInspectFormats(t *testing.T) {
	operatorAPI(t)
	var out bytes.Buffer
	if err := run([]string{"inspect", "NW-42", "-json"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var v watchman.CaseView
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.CaseID != "NW-42" || len(v.Timeline) != 5 {
		t.Errorf("inspect -json = %+v, %v", v, err)
	}

	out.Reset()
	if err := run([]string{"inspect", "-markdown", "NW-42"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "# NW-42 Suspected integration credential misuse\n") {
		t.Errorf("inspect -markdown = %.200s", out.String())
	}

	for _, args := range [][]string{{"inspect"}, {"inspect", "NW-42", "-json", "-markdown"}, {"inspect", "NW-42", "extra"}} {
		if err := run(args, io.Discard, io.Discard); err == nil {
			t.Errorf("run(%q) succeeded, want an error", args)
		}
	}
	if err := run([]string{"inspect", "NW-7"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Errorf("unknown case: %v, want HTTP 404", err)
	}
}

func TestInspectOCSF(t *testing.T) {
	operatorAPI(t)
	var out bytes.Buffer
	if err := run([]string{"inspect", "-ocsf", "NW-42"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var event struct {
		ClassUID        int `json:"class_uid"`
		FindingInfoList []struct {
			UID string `json:"uid"`
		} `json:"finding_info_list"`
		Metadata struct {
			Product struct {
				Version string `json:"version"`
			} `json:"product"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(out.Bytes(), &event); err != nil || event.ClassUID != 2005 ||
		len(event.FindingInfoList) != 1 || event.FindingInfoList[0].UID != "NW-42" || event.Metadata.Product.Version != version {
		t.Errorf("inspect -ocsf = %s, %v; want an Incident Finding for NW-42 from version %s", out.String(), err, version)
	}
	if !strings.HasPrefix(out.String(), "{\n  \"class_uid\": 2005,\n") || !strings.HasSuffix(out.String(), "}\n") {
		t.Errorf("inspect -ocsf is not indented JSON with a final newline:\n%s", out.String())
	}

	for _, args := range [][]string{
		{"inspect", "NW-42", "-ocsf", "-json"},
		{"inspect", "-markdown", "NW-42", "-ocsf"},
		{"inspect", "-ocsf", "-json", "-markdown", "NW-42"},
	} {
		out.Reset()
		err := run(args, &out, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "choose one of -json, -markdown and -ocsf") || out.Len() != 0 {
			t.Errorf("run(%q) = %v with output %q; want the flag conflict error and no output", args, err, out.String())
		}
	}
}

func TestIncidentsAndToken(t *testing.T) {
	operatorAPI(t)
	var out bytes.Buffer
	if err := run([]string{"incidents"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "NW-42   HUMAN REVIEW   critical") {
		t.Errorf("incidents output:\n%s", out.String())
	}

	t.Setenv("NIGHTWATCH_TOKEN", "wrong")
	if err := run([]string{"incidents"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "invalid operator token") {
		t.Errorf("wrong token: %v", err)
	}
	t.Setenv("NIGHTWATCH_TOKEN", "")
	if err := run([]string{"inspect", "NW-42"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "NIGHTWATCH_TOKEN") {
		t.Errorf("missing token: %v", err)
	}
	if err := run([]string{"resolve", "NW-42"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "-reason is required") {
		t.Errorf("resolve without reason: %v", err)
	}
}

// A repeat acknowledgement of a resolved case returns the first one; the
// message must not claim that the investigation continues.
func TestAcknowledgeResolvedCase(t *testing.T) {
	operatorAPI(t)
	var out bytes.Buffer
	if err := run([]string{"acknowledge", "NW-42"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if want := "NW-42 is acknowledged by dana at 2026-12-27 03:45:00 UTC. The case is resolved.\n"; out.String() != want {
		t.Errorf("acknowledge output = %q, want %q", out.String(), want)
	}
}
