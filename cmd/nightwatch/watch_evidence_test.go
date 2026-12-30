package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

func TestCoverageShowsWatchEvidence(t *testing.T) {
	gapStart, gapEnd, ok := at("03:45:10"), at("03:52:40"), at("03:40:00")
	missingStart, missingEnd := at("03:44:00"), at("03:55:00")
	const degraded = "18 of the last 20 successful requests to GET /v1/records lack caller identity (90%). The feed is connected, " +
		"but this watch cannot tell whether the watched credential made those requests. Check the application's authentication logging."
	const gap = "1 of the last 1 successful requests to POST /v1/exports lacks caller identity (100%). " +
		"The gap started at 2026-12-27 03:44 UTC. This watch cannot tell whether the watched credential made that request. " +
		"Check the application's authentication logging now."
	check := func(state string, missing, window int, needs bool, start, end, mStart, mEnd *time.Time) []detector.EvidenceCheckReport {
		pct := 0
		if window > 0 {
			pct = missing * 100 / window
		}
		return []detector.EvidenceCheckReport{{Condition: "caller_identity", State: state, Missing: missing, Window: window,
			MissingPercent: pct, WindowSize: 20, NeedsIdentity: needs, DegradedMissing: 10, RecoveredMissing: 2, Since: &ok,
			LastGapStart: start, LastGapEnd: end, MissingStart: mStart, MissingEnd: mEnd}}
	}
	degradedCheck := check("degraded", 18, 20, true, &gapStart, nil, &missingStart, nil)
	degradedCheck[0].Text = degraded
	gapCheck := check("gap", 1, 1, true, nil, nil, &missingStart, nil)
	gapCheck[0].Text = gap
	coverageAPI(t, detector.CoverageResponse{
		Feeds: []detector.FeedCoverage{{Name: "api", FlyApp: "fictionalco-api", Environment: "production",
			State: "receiving_requests", StateLabel: "Receiving requests", Connected: true}},
		WatchEvidence: []detector.WatchEvidenceReport{
			{WatchID: "W-1", Status: "enabled", Operation: "GET /v1/records", State: "degraded", HeldNotices: 1, Checks: degradedCheck},
			{WatchID: "W-2", Status: "observe_only", Operation: "GET /v1/guests", State: "ok",
				Checks: check("ok", 0, 20, true, &gapStart, &gapEnd, &missingStart, &missingEnd)},
			{WatchID: "W-3", Status: "enabled", Operation: "POST /v1/exports", State: "gap", Checks: gapCheck},
			{WatchID: "W-4", Status: "enabled", Operation: "GET /v1/health", State: "ok", Checks: check("ok", 18, 20, false, nil, nil, nil, nil)},
			{WatchID: "W-5", Status: "enabled", Operation: "GET /v1/rooms", State: "unknown",
				Checks: check("unknown", 0, 0, true, nil, nil, nil, nil)},
		},
	})
	var stdout, stderr bytes.Buffer
	if err := run([]string{"coverage"}, &stdout, &stderr); err != nil {
		t.Fatalf("coverage: %v\n%s", err, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		`Last page: none yet\nEvidence warning for W-1: ` + regexp.QuoteMeta(degraded) +
			` Its notices wait, private, with its held pages\. nightwatch watch list names the next step\.\n` +
			`Evidence gap for W-3: ` + regexp.QuoteMeta(gap) + `\n\n`,
		`\n\nWATCH +STATUS +OPERATION +EVIDENCE +WITHOUT CALLER IDENTITY +LAST GAP +LAST DEGRADED\n`,
		`W-1 +enabled +GET /v1/records +degraded +18 of the last 20 \(90%\) +since 2026-12-27 03:44 UTC +since 2026-12-27 03:45 UTC\n`,
		`W-2 +observe_only +GET /v1/guests +ok +0 of the last 20 \(0%\) +2026-12-27 03:44 UTC to 2026-12-27 03:55 UTC +` +
			`2026-12-27 03:45 UTC to 2026-12-27 03:52 UTC\n`,
		`W-3 +enabled +POST /v1/exports +gap +1 of the last 1 \(100%\) +since 2026-12-27 03:44 UTC +none\n`,
		`W-4 +enabled +GET /v1/health +ok +18 of the last 20 \(90%\), not needed +none +none\n`,
		`W-5 +enabled +GET /v1/rooms +unknown +no successful request yet +none +none\n`,
		`A watch for one credential shows a gap at its first successful request without caller identity\. ` +
			`The gap closes when none of its last 20 lacks it\. The watch is degraded at 10 of its last 20, ` +
			`and its warning threshold clears at 2 or fewer\.\n\nAn empty case list`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("output does not match %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "Evidence warning"); n != 1 {
		t.Errorf("output has %d evidence warnings, want 1:\n%s", n, out)
	}
	if n := strings.Count(out, "Evidence gap"); n != 1 {
		t.Errorf("output has %d evidence gaps, want 1:\n%s", n, out)
	}
}

// A gap that opened before the detector recorded gap times shows without its
// start.
func TestCoverageShowsAGapWithoutItsStart(t *testing.T) {
	c := detector.EvidenceCheckReport{Condition: "caller_identity", State: "gap", Missing: 2, Window: 20, NeedsIdentity: true}
	if got := gapText(c); got != "open, start not recorded" {
		t.Errorf("gapText = %q", got)
	}
	c.State = "ok"
	if got := gapText(c); got != "none" {
		t.Errorf("gapText of an ok check = %q", got)
	}
}

// Without a paired feed, coverage still warns about a degraded watch, and
// it skips the table.
func TestCoverageWarnsWithoutFeeds(t *testing.T) {
	coverageAPI(t, detector.CoverageResponse{Feeds: []detector.FeedCoverage{}, WatchEvidence: []detector.WatchEvidenceReport{
		{WatchID: "W-1", Status: "enabled", Operation: "GET /v1/records", State: "degraded",
			Checks: []detector.EvidenceCheckReport{{Condition: "caller_identity", State: "degraded", Missing: 10, Window: 10,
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
