package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

func TestCoverageShowsWatchEvidence(t *testing.T) {
	gapStart, gapEnd, ok := at("03:45:10"), at("03:52:40"), at("03:40:00")
	const degraded = "18 of the last 20 successful requests to GET /v1/records lack caller identity (90%). The feed is connected, " +
		"but this watch cannot tell whether the watched credential made those requests. Check the application's authentication logging."
	check := func(state string, missing, window int, needs bool, start, end *time.Time) []watchman.EvidenceCheckReport {
		pct := 0
		if window > 0 {
			pct = missing * 100 / window
		}
		return []watchman.EvidenceCheckReport{{Condition: "caller_identity", State: state, Missing: missing, Window: window,
			MissingPercent: pct, WindowSize: 20, NeedsIdentity: needs, DegradedMissing: 10, RecoveredMissing: 2, Since: &ok,
			LastGapStart: start, LastGapEnd: end}}
	}
	degradedCheck := check("degraded", 18, 20, true, &gapStart, nil)
	degradedCheck[0].Text = degraded
	coverageAPI(t, watchman.CoverageResponse{
		Feeds: []watchman.FeedCoverage{{Name: "api", FlyApp: "fictionalco-api", Environment: "production",
			State: "receiving_requests", StateLabel: "Receiving requests", Connected: true}},
		WatchEvidence: []watchman.WatchEvidenceReport{
			{WatchID: "W-1", Status: "enabled", Operation: "GET /v1/records", State: "degraded", HeldNotices: 1, Checks: degradedCheck},
			{WatchID: "W-2", Status: "observe_only", Operation: "GET /v1/guests", State: "ok", Checks: check("ok", 3, 20, true, &gapStart, &gapEnd)},
			{WatchID: "W-3", Status: "enabled", Operation: "POST /v1/exports", State: "unknown", Checks: check("unknown", 0, 0, true, nil, nil)},
			{WatchID: "W-4", Status: "enabled", Operation: "GET /v1/health", State: "ok", Checks: check("ok", 18, 20, false, nil, nil)},
		},
	})
	var stdout, stderr bytes.Buffer
	if err := run([]string{"coverage"}, &stdout, &stderr); err != nil {
		t.Fatalf("coverage: %v\n%s", err, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		`Last page: none yet\nEvidence warning for W-1: ` + regexp.QuoteMeta(degraded) + ` The notice waits with the watch's held pages\.\n\n`,
		`\n\nWATCH +STATUS +OPERATION +EVIDENCE +WITHOUT CALLER IDENTITY +LAST GAP\n`,
		`W-1 +enabled +GET /v1/records +degraded +18 of the last 20 \(90%\) +since 2026-12-27 03:45 UTC\n`,
		`W-2 +observe_only +GET /v1/guests +ok +3 of the last 20 \(15%\) +2026-12-27 03:45 UTC to 2026-12-27 03:52 UTC\n`,
		`W-3 +enabled +POST /v1/exports +unknown +no successful request yet +none\n`,
		`W-4 +enabled +GET /v1/health +ok +18 of the last 20 \(90%\), not needed +none\n`,
		`A watch for one credential is degraded at 10 of its last 20 successful requests without caller identity, ` +
			`and it recovers at 2 or fewer\.\n\nAn empty case list`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("output does not match %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "Evidence warning"); n != 1 {
		t.Errorf("output has %d evidence warnings, want 1:\n%s", n, out)
	}
}

// Without a paired feed, coverage still warns about a degraded watch, and
// it skips the table.
func TestCoverageWarnsWithoutFeeds(t *testing.T) {
	coverageAPI(t, watchman.CoverageResponse{Feeds: []watchman.FeedCoverage{}, WatchEvidence: []watchman.WatchEvidenceReport{
		{WatchID: "W-1", Status: "enabled", Operation: "GET /v1/records", State: "degraded",
			Checks: []watchman.EvidenceCheckReport{{Condition: "caller_identity", State: "degraded", Missing: 10, Window: 10,
				NeedsIdentity: true, Text: "The last 10 successful requests to GET /v1/records lack caller identity."}}},
	}})
	var stdout, stderr bytes.Buffer
	if err := run([]string{"coverage"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "Evidence warning for W-1: The last 10 successful requests to GET /v1/records lack caller identity.\n"+
		"No live feed is paired") || strings.Contains(out, "WATCH ") {
		t.Errorf("output = %q", out)
	}
}
