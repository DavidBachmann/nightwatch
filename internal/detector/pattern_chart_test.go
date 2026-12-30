package detector

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// vendorRows are the evidence of a vendor key's surge without job history,
// as an expert.v7 investigator gathers it: match_jobs answers that no job
// source is connected, and the investigator chooses compare_response_shape
// in its second turn. The usual reads of 20 records go on through 500
// single-record reads in seconds 20 to 29.
func vendorRows() []client.OperatorEvidence {
	notConnected := func(r *client.OperatorEvidence) {
		r.Status, r.Coverage, r.ErrorCode = "missing", "none", report.CodeJobSourceNotConnected
		r.Strict = rawJSON(map[string]any{})
		r.Gaps = []client.Gap{{Code: report.CodeJobSourceNotConnected, Detail: "No job history is connected."}}
	}
	return []client.OperatorEvidence{signalRow(),
		with(ledgerRow(2, report.ToolMatchJobs, v7(1, "required"), 2*time.Second), notConnected),
		ledgerRow(3, report.ToolCompareActivity, v7(1, "required"), 2*time.Second),
		ledgerRow(4, report.ToolSummarizeExposure, v7(2, "required"), 6*time.Second),
		ledgerRow(5, report.ToolCheckAdvisory, v7(2, "required"), 6*time.Second),
		shapeRow(6, v7(2, "optional"), continuing),
	}
}

// vendorRecord is the vendor key's baseline case. The detector's check at
// detection found no job source, so the page went out at once. With
// reported, the investigator's report passed the detector's check.
func vendorRecord(t *testing.T, reported bool) cases.CaseRecord {
	t.Helper()
	rec := surgeRecord(cases.JobPending, claimed(invAt.Add(time.Second)))
	fp := &rec.Incident.Fingerprint
	fp.Signal, fp.Operation, fp.Key.CredentialRef = detect.BaselineVolumeSurge, "GET /v1/records", "partner-analytics"
	rec.Jobs[0].Signal.Signal, rec.Jobs[0].Signal.Operation, rec.Jobs[0].Signal.Key = fp.Signal, fp.Operation, fp.Key
	rec.DetectionCheck = &cases.SchedulerCheck{Stage: cases.StageDetection, CheckedAt: invAt, EvidenceID: "E7",
		Status: cases.CheckNotConnected, Requests: 512, Reads: 512}
	p := &rec.Deliveries[0]
	p.Status, p.TriageHold, p.TriageReason, p.TriageDecidedAt = cases.DeliveryAccepted, cases.TriageReleased, cases.TriageNoJobSource, invAt
	rec.Audit = append(rec.Audit, cases.AuditEntry{At: invAt.Add(time.Second), Action: cases.AuditDeliveryResult, Target: p.Key(),
		Result: "accepted"})
	if !reported {
		return rec
	}
	rows := vendorRows()
	s, ok := factsSignalOf(rows, rec.Jobs[0].Signal)
	if !ok {
		t.Fatal("the vendor rows have no signal")
	}
	rep := report.Deterministic(report.BuildFacts(s, evidenceItems(rows)))
	rep.Source = report.SourceModel
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	rec.Incident.State = cases.StateNeedsHuman
	rec.Jobs[0].Status = cases.JobDone
	rec.Jobs[0].Result = &cases.JobResult{Attempt: 1, Status: investigator.StatusReported, Report: raw, DisplayedReport: raw,
		Verification: cases.Verified, ReceivedAt: invAt.Add(14 * time.Second), ResponseModel: "claude-opus-5-5"}
	return rec
}

// vendorInvestigation is the vendor case's investigation, as the case page
// builds it.
func vendorInvestigation(t *testing.T, reported bool) *Investigation {
	t.Helper()
	rec, rows := vendorRecord(t, reported), vendorRows()
	return casePageOf(rec, buildCaseView(rec, rows, false), rows, spriteNames{investigator: "nw-investigator"}).Investigation
}

// The chart's header names the credential, the route and the window, and
// a partial answer says why in fixed text.
func TestPatternNamesItsWindow(t *testing.T) {
	p := vendorInvestigation(t, false).Pattern
	if p == nil || p.Credential != "partner-analytics" || p.Operation != "GET /v1/records" || !p.WindowStart.Equal(sigStart) ||
		p.Partial || p.PartialText != "" || p.Verified {
		t.Fatalf("pattern = %+v", p)
	}
	for _, tt := range []struct {
		name  string
		gaps  []string
		wants string
	}{
		{"receipts behind", []string{"receipts_behind"},
			"The receipt feed may not have delivered every response yet. The chart shows only the responses that it counted."},
		{"rows and earlier window", []string{"earlier_window_empty", "row_count_missing"},
			"Some responses had no row count. The earlier window held no response. The chart shows only the responses that it counted."},
		{"another gap", []string{"window_clamped"}, "The evidence service gave a partial answer. The chart shows only the responses that it counted."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rows := vendorRows()
			rows[len(rows)-1].Coverage = "partial"
			for _, c := range tt.gaps {
				rows[len(rows)-1].Gaps = append(rows[len(rows)-1].Gaps, client.Gap{Code: c})
			}
			p := running(t, rows[1:]...).Pattern
			if p == nil || !p.Partial || p.PartialText != tt.wants {
				t.Errorf("pattern = %+v, want partial with %q", p, tt.wants)
			}
		})
	}
}

// Without job history, the handoff keeps a neutral title, leads with the
// case's count and the usual count, says that approval is unknown, and
// shows the checked pattern. It gives no receipt count.
func TestHandoffWithoutJobHistory(t *testing.T) {
	inv := vendorInvestigation(t, true)
	h := inv.Handoff
	if h == nil {
		t.Fatal("no handoff")
	}
	if h.Title != "Unusual use of an integration key" || h.Sentence != "512 successful reads in one minute. Usually 12. "+report.ApprovalUnknown ||
		h.Pattern != inv.Pattern.Text || h.Checked != patternChecked ||
		h.ActionLabel == "" || len(h.Hypotheses) == 0 || h.Unknown == "" {
		t.Errorf("handoff = %+v", h)
	}
	if len(h.Counts) != 1 || h.Counts[0].ID != "handoff-requests" {
		t.Errorf("counts = %+v, want the requests alone", h.Counts)
	}
	for _, text := range []string{inv.Detector, h.Title, h.Sentence, h.Pattern, h.Checked} {
		for _, unwanted := range []string{"matched", "unexplained", "of 512"} {
			if strings.Contains(text, unwanted) {
				t.Errorf("%q says %q without job history", text, unwanted)
			}
		}
	}
}

// The case page's lead and report line say that approval is unknown, and
// never count receipts, as the case file does.
func TestCaseHeaderWithoutJobHistory(t *testing.T) {
	rec, rows := vendorRecord(t, true), vendorRows()
	p := casePageOf(rec, buildCaseView(rec, rows, false), rows, spriteNames{})
	var ids, labels []string
	for _, c := range p.Counts {
		ids, labels = append(ids, c.ID+"="+c.Value), append(labels, c.Label)
	}
	if strings.Join(ids, " ") != "count-requests=512 count-usual=12 count-approval=unknown" ||
		strings.Join(labels, ", ") != "successful reads in one minute, usual for one minute, approval" ||
		p.Lead.Source != "The detector's own count of the case window. "+report.ApprovalUnknown || p.Lead.Note != "" {
		t.Errorf("lead = %+v", p.Lead)
	}
	if !p.JobSourceMissing {
		t.Error("the view does not mark the missing job source")
	}

	// The detector's own check alone marks it too, for a view without evidence.
	if v := buildCaseView(rec, nil, true); !v.JobSourceMissing {
		t.Error("the view without evidence does not mark the missing job source")
	}
	rec.DetectionCheck.Status = statusOK
	if v := buildCaseView(rec, nil, true); v.JobSourceMissing {
		t.Error("a view with a scheduler check that answered marks a missing job source")
	}
}

// The served scripts carry the chart and the data attributes that test
// scripts wait for.
func TestPatternChartScript(t *testing.T) {
	h := newHarness(t, alwaysAccept, withLive)
	for _, path := range []string{"/live.js", "/assets/case.js"} {
		_, _, script := h.operatorCall(http.MethodGet, path, "basic "+operatorToken, "")
		for _, want := range []string{`withID(make("section", "inv-pattern"), "inv-pattern")`, `"data-pattern"`, `"data-verified"`,
			`"data-partial"`, `"inv-pattern-summary"`, "revealDelay = 1500", `setAttribute("data-pattern", "full")`} {
			if !strings.Contains(script, want) {
				t.Errorf("%s lacks %s", path, want)
			}
		}
	}
}

// testdata/pattern_chart.html draws the vendor case's chart from the JSON
// that the case page gets, with the real stylesheet and script. Open it in
// a browser at 1920x1080 for the full stage, or at 960x540 for a quarter
// of that screen. Add ?running to see the chart before the report.
func TestPatternChartPage(t *testing.T) {
	fixture := map[string]any{"updated_at": invAt.Add(20 * time.Second), "running": vendorInvestigation(t, false),
		"reported": vendorInvestigation(t, true)}
	raw, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "pattern_chart.html", `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Response pattern test page</title>
<link rel="stylesheet" href="../assets/nightwatch.css">
<style>
body.page-live { padding: 24px; }
#investigation { height: calc(100vh - 48px); }
</style>
</head>
<body class="page-live has-investigation">
<section id="investigation" class="card inv" aria-label="Investigation"></section>
<script src="../assets/investigation.js"></script>
<script>
var fixture = `+string(raw)+`;
var region = document.getElementById("investigation");
var inv = location.search.indexOf("running") >= 0 ? fixture.running : fixture.reported;
nwInvestigation.render(region, inv, "/cases/NW-42", fixture.updated_at);
nwInvestigation.attrs(region, inv);
</script>
</body>
</html>
`)
}
