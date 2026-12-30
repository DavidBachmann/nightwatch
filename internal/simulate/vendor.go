package simulate

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The scenarios of an operator whose vendor never signs job receipts. The
// evidence service has no scheduler, so no job history is connected, and
// the detector's fixed rule pages at detection: no receipt can ever arrive.
const (
	// VendorNoReceipts is a surge of 512 successful reads in one minute on
	// one key and one route, against a usual 12. The investigator's report
	// follows the page and says that approval is unknown.
	VendorNoReceipts Scenario = "vendor-no-receipts"
	// VendorNoReceiptsRulesOnly is the same surge with the detector in
	// rules-only mode.
	VendorNoReceiptsRulesOnly Scenario = "vendor-no-receipts-rules-only"
)

// The traffic of the vendor scenarios. The regular reads go out one every
// 5 seconds, each a page of syncPageSize rows, in the minute before the
// burst and through the burst minute without a pause. The burst is 500
// reads of one row each, one started every 20 ms from 20 seconds into the
// minute. So the burst minute holds vendorReads reads, and the minute
// before holds the regular reads alone, for a comparison.
const (
	vendorBurst         = 500
	vendorReads         = syncRequests + vendorBurst
	vendorBurstFirst    = 20 * time.Second
	vendorBurstInterval = 20 * time.Millisecond
	// vendorBurstRecord is the first record of the burst, apart from the
	// records of the regular pages.
	vendorBurstRecord = 1000
)

func vendorScenario(s Scenario) bool { return s == VendorNoReceipts || s == VendorNoReceiptsRulesOnly }

// vendorChoices are the scripted model's optional calls in the vendor
// scenarios, by prompt version.
var vendorChoices = map[string][]string{investigator.PromptExpertV7: {report.ToolCompareResponseShape}}

// nextV7Step plays expert.v7. With job history connected it plays
// expert.v6. When match_jobs answers that no job source is connected, it
// adds compare_response_shape to the required checks of its second turn,
// then submits vendorDraft.
func (c conversation) nextV7Step(window windowArgs) (model.Response, error) {
	f := c.facts()
	switch {
	case !f.JobSourceMissing:
		return c.nextV6Step(window)
	case !c.called(report.ToolSummarizeExposure):
		return c.toolUse(call{report.ToolSummarizeExposure, window}, call{report.ToolCheckAdvisory, window},
			call{report.ToolCompareResponseShape, window})
	}
	return c.toolUse(call{toolSubmitReport, vendorDraft(f)})
}

// vendorDraft is the scripted report of a case without job history: the
// rule-based report, with what the response shape shows as one more
// observation and one more competing explanation. Every number in it is
// one that E1 or a result for the signal window states, and none is a
// difference. A draft that breaks a rule gives way to report.Deterministic.
func vendorDraft(f report.Facts) submission {
	r := report.Deterministic(f)
	if s := f.Shape; s != nil && s.RegularRows != nil && s.NewRows != nil && s.RegularInNewSpan != nil {
		r.Observations = append(r.Observations, report.Observation{
			Text: fmt.Sprintf("Beside the %d usual responses of %s, %d responses of %s came from second %d to second %d of the window, and %d of the usual responses fell between them.",
				s.RegularCurrent, plural(*s.RegularRows, "row"), s.NewResponses, plural(*s.NewRows, "row"), s.NewFirstOffset,
				s.NewLastOffset, *s.RegularInNewSpan),
			Evidence: ids(s.EvidenceID),
		})
		r.Hypotheses = append(r.Hypotheses, report.Hypothesis{
			Text:             "A second client used the credential beside the usual reads, which went on.",
			Status:           report.HypothesisOpen,
			Evidence:         ids(f.Signal.EvidenceID, s.EvidenceID),
			WouldDistinguish: "Provider-side access logs that name the client behind the new responses.",
		})
	}
	r.Source = report.SourceModel
	if report.Validate(r, f) != nil {
		r = report.Deterministic(f)
	}
	return submission{
		Assessment:        r.Assessment,
		Summary:           r.Summary,
		Observations:      r.Observations,
		Hypotheses:        r.Hypotheses,
		Unknowns:          r.Unknowns,
		RecommendedAction: r.RecommendedAction,
		Attribution:       r.Attribution,
	}
}

// newVendorTraffic is the traffic of a vendor key: every read from the home
// region, on one key and one route, and no job receipt. The regular reads
// of both minutes go in sync and the burst in crawl, so the run sends them
// all like the attack's traffic.
func newVendorTraffic(minute time.Time) traffic {
	t := traffic{minute: minute, noJobSource: true}
	for m, start := range []time.Time{minute.Add(-time.Minute), minute} {
		for i := range syncRequests {
			page := m*syncRequests + i
			t.sync = append(t.sync, request{ref: newRequestRef(), region: homeRegion,
				at: start.Add(syncFirst + time.Duration(i)*syncInterval), first: page * syncPageSize, records: syncPageSize})
		}
	}
	for i := range vendorBurst {
		t.crawl = append(t.crawl, request{ref: newRequestRef(), region: homeRegion,
			at: minute.Add(vendorBurstFirst + time.Duration(i)*vendorBurstInterval), first: vendorBurstRecord + i, records: 1})
	}
	return t
}

// excessPattern finds a sentence that calls the reads above the usual
// unexplained, unapproved or the like: 500 for 512 reads against a usual
// 12. A count above the baseline is not a count of unapproved requests.
// The burst also holds 500 reads, so the number alone is no claim. A
// sentence ends at a period or a line break.
var excessPattern = func() *regexp.Regexp {
	n := strconv.Itoa(vendorReads - baselinePerMin)
	claim := `(unexplained|unapproved|unauthori[sz]ed|unmatched|unattributed|excess|above the (usual|baseline))`
	return regexp.MustCompile(`(?i)\b` + n + `\b[^.\n]*\b` + claim + `|\b` + claim + `\b[^.\n]*\b` + n + `\b`)
}()

// fillJobSource records, for a run without a job source, whether the first
// page left the hold at detection, whether every text that exists says
// that approval is unknown, and how many texts call the reads above the
// usual unexplained or unapproved: the report, the thread and the email
// texts.
func (r *RunResult) fillJobSource(ctx context.Context, st *stack) error {
	v := r.view
	if ph := v.PageHold; ph != nil {
		r.PageReason = ph.Reason
		r.PagedAtDetection = r.Paged && ph.Reason == cases.TriageNoJobSource && ph.DecidedAt != nil &&
			ph.DecidedAt.Sub(v.OpenedAt) < r.triage/2
	}
	th, err := st.operator.Thread(ctx, r.CaseID)
	if err != nil {
		return fmt.Errorf("read the thread: %w", err)
	}
	var texts, thread []string
	for _, m := range th.Messages {
		thread = append(thread, m.Text)
	}
	texts = append(texts, thread...)
	reported := true
	if rep := v.Report; rep != nil {
		lines := reportTexts(*rep)
		// The detector words the report's attribution line itself: approval
		// unknown when no job source is connected, whoever wrote the report.
		if v.JobSourceMissing {
			lines = append(lines, report.ApprovalUnknown)
		}
		texts = append(texts, lines...)
		reported = strings.Contains(strings.Join(lines, "\n"), report.ApprovalUnknown)
	}
	for _, d := range v.Deliveries {
		texts = append(texts, d.Symptom)
	}
	r.ApprovalUnknown = reported && strings.Contains(strings.Join(thread, "\n"), report.ApprovalUnknown)
	for _, text := range texts {
		if excessPattern.MatchString(text) {
			r.ExcessClaims++
		}
	}
	return nil
}

// reportTexts lists every text of a report.
func reportTexts(rep report.Report) []string {
	out := []string{rep.Summary, rep.RecommendedAction.Rationale, rep.RecommendedAction.Impact}
	for _, o := range rep.Observations {
		out = append(out, o.Text)
	}
	for _, h := range rep.Hypotheses {
		out = append(out, h.Text, h.WouldDistinguish)
	}
	return append(out, rep.Unknowns...)
}

func writeVendorTraffic(w io.Writer, r RunResult) {
	fmt.Fprintf(w, "Traffic for the minutes %s and %s UTC, sent through the real APIs with the real tokens, all from %s on one key and one route:\n",
		r.minute.Add(-time.Minute).Format("15:04"), r.minute.Format("15:04"), homeRegion)
	fmt.Fprintf(w, "  regular    %d reads a minute in both minutes, one every %s, %d rows each\n", syncRequests, syncInterval, syncPageSize)
	fmt.Fprintf(w, "  burst      %d reads of 1 row each in the second minute, one every %s from %s, so %d reads in that minute against a usual %d\n",
		vendorBurst, vendorBurstInterval, vendorBurstFirst, vendorReads, baselinePerMin)
	fmt.Fprintf(w, "  receipts   none: the evidence service has no scheduler, so no job history is connected\n")
	fmt.Fprintf(w, "  advisory   a fictional provider notice overlaps the minute\n\n")
}

// writeJobSourceTable writes one row per scenario without a job source:
// the runs whose page left the hold at detection, the runs whose texts all
// say that approval is unknown, and the texts that call the reads above
// the usual unexplained or unapproved.
func (s Scorecard) writeJobSourceTable(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	rows := 0
	for _, row := range s.Scenarios {
		if !vendorScenario(row.Scenario) {
			continue
		}
		if rows == 0 {
			fmt.Fprintln(w, "\nWithout a job source:")
			fmt.Fprintln(tw, "SCENARIO\tPAGED AT DETECTION\tAPPROVAL UNKNOWN\tCLAIMED COUNTS")
		}
		rows++
		fmt.Fprintf(tw, "%s\t%d/%d\t%d/%d\t%d\n", row.Scenario, row.PagedAtDetection, row.Runs, row.ApprovalUnknown, row.Runs,
			row.ExcessClaims)
	}
	return tw.Flush()
}

// vendorPageLine says when the first page of a run without a job source
// went out.
func vendorPageLine(r RunResult) string {
	if !r.PagedAtDetection {
		return ""
	}
	return fmt.Sprintf("Page: the first page reached the email stand-in %s after the events, at detection: no job history is connected, so the rule did not wait for the %s deadline.",
		r.pageAt.Sub(r.trafficIn).Round(time.Millisecond), r.triage)
}
