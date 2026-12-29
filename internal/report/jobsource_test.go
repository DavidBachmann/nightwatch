package report

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A match_jobs answer with the code job_source_not_connected sets the flag.
// Any other missing answer does not.
func TestBuildFactsMarksAMissingJobSource(t *testing.T) {
	notConnected := item("E2", ToolMatchJobs, time.Time{}, time.Time{}, "missing", "none", "{}")
	notConnected.ErrorCode = CodeJobSourceNotConnected
	f := BuildFacts(probeSignal(), []EvidenceItem{notConnected})
	if !f.JobSourceMissing || f.Jobs != nil || !slices.Contains(f.Missing, ToolMatchJobs) || !slices.Contains(f.EvidenceIDs, "E2") {
		t.Errorf("facts = %+v, want a missing job source, no jobs fact and E2 citable", f)
	}

	other := item("E2", ToolMatchJobs, time.Time{}, time.Time{}, "missing", "none", "{}")
	other.ErrorCode = "evidence_unavailable"
	if f := BuildFacts(probeSignal(), []EvidenceItem{other}); f.JobSourceMissing {
		t.Error("a store failure counts as a missing job source")
	}
	wrongTool := item("E2", ToolSummarizeExposure, time.Time{}, time.Time{}, "missing", "none", "{}")
	wrongTool.ErrorCode = CodeJobSourceNotConnected
	if f := BuildFacts(probeSignal(), []EvidenceItem{wrongTool}); f.JobSourceMissing {
		t.Error("another tool's code counts as a missing job source")
	}
}

// Without a job source, the rule-based report says that approval is
// unknown. It never subtracts the baseline from the count to claim a
// number of unexplained or unapproved requests.
func TestDeterministicWithoutJobSource(t *testing.T) {
	f := attackFacts()
	f.Signal.ObservedRequests, f.Signal.ExpectedRequests = 512, 12
	f.Jobs, f.JobSourceMissing = nil, true
	f.Missing = []string{ToolMatchJobs}
	f.EvidenceIDs = []string{"E1", "E2", "E3", "E4"}
	r := Deterministic(f)
	if ps := Validate(r, f); ps != nil {
		t.Fatalf("problems = %v\nreport = %+v", ps, r)
	}
	if r.Assessment != AssessmentInsufficientEvidence || r.RecommendedAction.Type != ActionPreserveAndEscalate {
		t.Errorf("assessment %s, action %s; want insufficient_evidence and escalation", r.Assessment, r.RecommendedAction.Type)
	}
	if !strings.HasPrefix(r.Summary, ApprovalUnknown) || !slices.Contains(r.Unknowns, ApprovalUnknown) {
		t.Errorf("summary %q, unknowns %v; want %q in both", r.Summary, r.Unknowns, ApprovalUnknown)
	}
	texts := []string{r.Summary, r.RecommendedAction.Rationale}
	for _, o := range r.Observations {
		texts = append(texts, o.Text)
	}
	for _, h := range r.Hypotheses {
		texts = append(texts, h.Text, h.WouldDistinguish)
	}
	texts = append(texts, r.Unknowns...)
	excess := regexp.MustCompile(`\b` + strconv.Itoa(512-12) + `\b`)
	for _, text := range texts {
		if excess.MatchString(text) || strings.Contains(text, "scheduler has not reported") {
			t.Errorf("text %q claims an excess count or a late scheduler", text)
		}
	}
}
