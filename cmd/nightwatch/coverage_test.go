package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

func coverageAPI(t *testing.T, resp watchman.CoverageResponse) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testOperatorToken || r.URL.Path != "/v1/coverage" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error": "missing or invalid operator token"}`))
			return
		}
		json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("NIGHTWATCH_URL", srv.URL)
	t.Setenv("NIGHTWATCH_TOKEN", testOperatorToken)
}

func TestCoverage(t *testing.T) {
	lost := int64(3)
	end := at("03:41:02")
	check := at("03:45:00")
	const check1 = "stored and read back; private evidence check not built yet"
	coverageAPI(t, watchman.CoverageResponse{
		Feeds: []watchman.FeedCoverage{
			{
				Name: "api", FlyApp: "fictionalco-api", Environment: "production", State: "connected_activity_unverified",
				StateLabel: "Connected, activity unverified", Connected: true, LastSubscriptionCheck: &check, LastMessage: &check,
				FirstVerifiedRequest: &end, FirstRequestCheck: check1, EvidenceAck: "not built",
				Counts: watchman.FeedCounts{Messages: 12, Stored: 9, Duplicates: 1, Conflicts: 1, Ignored: 1},
				Gaps: []watchman.GapReport{
					{Reason: "queue_full", Start: at("03:41:00"), End: &end, Lost: &lost},
					{Reason: "disconnected", Start: at("03:30:00")},
				},
			},
			{
				Name: "web", FlyApp: "fictionalco-web", Environment: "production", State: "coverage_impaired",
				StateLabel: "Coverage impaired", LastError: "auth_failed", FirstRequestCheck: check1, EvidenceAck: "not built",
			},
		},
		LastPage: &watchman.PageReport{CaseID: "NW-42", Status: "accepted", Attempts: 1, At: at("03:42:12")},
		DeliveryWarnings: []watchman.WatchDeliveryWarning{{WatchID: "W-1", DeliveryWarning: watchman.DeliveryWarning{
			Code: "recipients_changed", HeldPages: 1, Text: "The notifier refused a page. Send a new test page."}}},
	})
	var stdout, stderr bytes.Buffer
	if err := run([]string{"coverage"}, &stdout, &stderr); err != nil {
		t.Fatalf("coverage: %v\n%s", err, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		`Last page: accepted for NW-42 at 2026-12-27 03:42:12 UTC \(attempts: 1\)\nDelivery warning for W-1: The notifier refused a page\. Send a new test page\.`,
		`fictionalco-api \(production\) +Connected, activity unverified +2026-12-27 03:45 UTC`,
		`Coverage impaired \(auth_failed\) +never +never +never +never +not built`,
		`FIRST VERIFIED\*`, `not built\n`, `\* First verified: stored and read back; private evidence check not built yet\.`,
		`FEED +MESSAGES +STORED +DUPLICATES +CONFLICTS`, `api +12 +9 +1 +1 +1`,
		`queue_full +2026-12-27 03:41:00 UTC +2026-12-27 03:41:02 UTC +3`,
		`disconnected +2026-12-27 03:30:00 UTC +open +unknown`,
		`An empty case list is not proof of safety\.`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("output does not match %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "LINES IN") {
		t.Errorf("output keeps the old column name:\n%s", out)
	}
}

func TestCoverageWithoutFeeds(t *testing.T) {
	coverageAPI(t, watchman.CoverageResponse{Feeds: []watchman.FeedCoverage{}})
	var stdout, stderr bytes.Buffer
	if err := run([]string{"coverage"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "Last page: none yet") || !strings.Contains(out, "No live feed is paired") || !strings.Contains(out, "proves nothing") {
		t.Errorf("output = %q", out)
	}
}

func TestIncidentsEmptyListIsNoProof(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"incidents": []}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("NIGHTWATCH_URL", srv.URL)
	t.Setenv("NIGHTWATCH_TOKEN", testOperatorToken)
	var stdout, stderr bytes.Buffer
	if err := run([]string{"incidents"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "not proof of safety") || !strings.Contains(stdout.String(), "nightwatch coverage") {
		t.Errorf("output = %q", stdout.String())
	}
}
