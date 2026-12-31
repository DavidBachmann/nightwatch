package detector

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Every gap code of the evidence service has a sentence, so a new code
// cannot reach a reader as a bare code unnoticed.
func TestPDFWordsEveryGapCode(t *testing.T) {
	source, err := os.ReadFile("../evidence/codes.go")
	if err != nil {
		t.Fatal(err)
	}
	codes := regexp.MustCompile(`(?m)^\tcode[A-Za-z]+ += "([a-z_]+)"`).FindAllStringSubmatch(string(source), -1)
	if len(codes) < 50 {
		t.Fatalf("codes.go has %d codes; the pattern of this test misses some", len(codes))
	}
	for _, m := range codes {
		sentence, failed := gapSentences[m[1]], failedCalls[m[1]]
		if (sentence == "") == (failed == "") {
			t.Errorf("code %s has the sentence %q and the reason %q, want one of them", m[1], sentence, failed)
		}
		for _, text := range []string{sentence, failed} {
			if strings.Contains(text, "_") {
				t.Errorf("code %s shows an internal name: %q", m[1], text)
			}
		}
		if len(gapSentences)+len(failedCalls) != len(codes) {
			t.Fatalf("%d sentences for %d codes", len(gapSentences)+len(failedCalls), len(codes))
		}
	}
}

func TestPlainGaps(t *testing.T) {
	jobs, requests := gapSentences["job_source_not_connected"], gapSentences["requests_missing"]
	for _, tt := range []struct {
		name string
		gaps []string
		want string
	}{
		{"each gap once, with all its evidence", []string{"E2 match_jobs: job_source_not_connected. No job history is connected.",
			"E3 compare_periods: requests_missing. The copy may lack requests.", "E5 summarize_requests: requests_missing",
			"No usable match_jobs result for the signal window."}, jobs + " [E2]|" + requests + " [E3 E5]"},
		{"a missing answer without a reason", []string{"No usable match_jobs result for the signal window."},
			`No usable answer to this question: "Could approved jobs explain the requests?" []`},
		{"a failed call", []string{"E4 check_advisory: tool_timeout. The evidence query did not finish in time."},
			`The investigator asked "Does a provider notice apply?" and got no answer, because the evidence service did not finish in time. [E4]`},
		{"an unknown code, tool or text stays as it is", []string{"E4 match_jobs: new_code. A detail.", "E5 new_tool: tool_timeout",
			"No usable new_tool result for the signal window.", "Something else."},
			"Gap: E4 match_jobs: new_code. A detail. []|Gap: E5 new_tool: tool_timeout []|" +
				"Gap: No usable new_tool result for the signal window. []|Gap: Something else. []"},
	} {
		var got []string
		for _, g := range plainGaps(tt.gaps) {
			got = append(got, fmt.Sprint(g.text, " ", g.evidence))
		}
		if strings.Join(got, "|") != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", tt.name, strings.Join(got, "|"), tt.want)
		}
	}
}

func TestBreakText(t *testing.T) {
	from := time.Date(2026, 12, 28, 21, 30, 0, 0, time.UTC)
	n := func(v int64) *int64 { return &v }
	counted := func(kind inquiry.HeadlineKind, median *int64, breadth ...*countedBreadthRow) json.RawMessage {
		return rawJSON(countedCase{Counted: true, Kind: string(kind), Windows: []countedWindow{{From: from, To: from.Add(time.Minute), Successful: 512}},
			Surge: &countedSurgeRow{Median: median}, Breadth: breadth})
	}
	signal := []EvidenceView{{Kind: "signal", Label: "Signal", Strict: rawJSON(map[string]any{"window_start": from,
		"window_end": from.Add(time.Minute), "observed_requests": 512, "expected_requests": 12})}}
	const op, key = "GET /v1/records", "partner-analytics"
	for _, tt := range []struct {
		name string
		b    BaselineCaseView
		rows []EvidenceView
		want string
	}{
		{"surge", BaselineCaseView{Kind: "volume_surge", Operation: op, CredentialRef: key, Case: counted(inquiry.HeadlineVolumeSurge, n(12))}, nil,
			"The key `partner-analytics` made 512 successful requests to `GET /v1/records` in one minute. It usually makes 12."},
		{"counts from the signal", BaselineCaseView{Operation: op, CredentialRef: key}, signal,
			"The key `partner-analytics` made 512 successful requests to `GET /v1/records` in one minute. It usually makes 12."},
		{"counts from the members", BaselineCaseView{Operation: op, CredentialRef: key, Members: 512}, nil,
			"The key `partner-analytics` made 512 successful requests to `GET /v1/records`."},
		{"no counts", BaselineCaseView{Operation: op, CredentialRef: key}, nil,
			"The key `partner-analytics` made far more requests than usual to `GET /v1/records`."},
		{"still learning", BaselineCaseView{Kind: "volume_surge", Operation: op, CredentialRef: key, Case: counted(inquiry.HeadlineVolumeSurge, nil)}, nil,
			"The key `partner-analytics` made 512 successful requests to `GET /v1/records` in one minute. Nightwatch is still learning what is usual."},
		{"without a key", BaselineCaseView{Kind: "volume_surge", Operation: op, NoCredential: true, Case: counted(inquiry.HeadlineVolumeSurge, n(12))}, nil,
			"The application got 512 successful requests for `GET /v1/records` without a key in one minute. It usually gets 12."},
		{"more records", BaselineCaseView{Kind: "breadth_change", Operation: op, CredentialRef: key, Case: counted(inquiry.HeadlineBreadthChange, nil,
			&countedBreadthRow{Median: n(20), Windows: []countedRecords{{Records: n(500)}}})}, nil,
			"The key `partner-analytics` made 512 successful requests to `GET /v1/records` in one minute. " +
				"The answers held 500 different records. The usual number is 20."},
		{"new operation", BaselineCaseView{Kind: "new_operation", Operation: op, Case: counted(inquiry.HeadlineNewOperation, nil)}, nil,
			"The application got 512 successful requests for `GET /v1/records` in one minute. " +
				"The earlier periods that Nightwatch saw show no request of this kind."},
		{"new caller", BaselineCaseView{Kind: "new_caller", Operation: op, CredentialRef: key, Case: counted(inquiry.HeadlineNewCaller, nil)}, nil,
			"The key `partner-analytics` made 512 successful requests to `GET /v1/records` in one minute. " +
				"The earlier periods that Nightwatch saw show no such request from this key."},
		{"a kind that it does not know", BaselineCaseView{Kind: "odd_hours", Operation: op, CredentialRef: key, Members: 1}, nil,
			"The key `partner-analytics` made 1 successful request to `GET /v1/records`. The detector calls this odd hours."},
	} {
		v := CaseView{Signal: "baseline_volume_surge", Baseline: &tt.b, Evidence: tt.rows}
		if got := breakText(v); got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", tt.name, got, tt.want)
		}
	}
}

// The first page has the unknowns and at most two gaps. The other gaps
// follow in the details, and each gap shows once.
func TestPDFSplitsTheGaps(t *testing.T) {
	rec, rows := vendorRecord(t, true), vendorRows()
	for i, code := range []string{"requests_missing", "requests_missing", "receipts_behind", "brand_new_code"} {
		rows = append(rows, with(ledgerRow(7+i, report.ToolComparePeriods, v7(2, "optional"), time.Second), func(r *client.OperatorEvidence) {
			r.Gaps = []client.Gap{{Code: code, Detail: "DETAIL"}}
		}))
	}
	v := buildCaseView(rec, rows, false)
	text := pdfText(t, v)
	wantPDF(t, text, []string{"What happened", "What it could not establish", "Who sent the requests.",
		gapSentences["job_source_not_connected"] + " (E2)", gapSentences["requests_missing"] + " (E7, E8)",
		"The report in detail", "More that it could not establish", gapSentences["receipts_behind"] + " (E9)",
		"Gap: E10 compare_periods: brand_new_code. DETAIL"}, []string{"job_source_not_connected", "requests_missing", "No usable"})
	if n := strings.Count(text, "so a count of zero there proves nothing"); n != 1 {
		t.Errorf("the PDF says the same gap %d times", n)
	}
	file, err := RenderPDF(v, pdfAt)
	if err != nil {
		t.Fatal(err)
	}
	if first, _, _ := strings.Cut(string(file), "endstream"); !strings.Contains(first, "What it could not establish") {
		t.Error("the first page does not say what the report could not establish")
	}
}

func TestPlainAnswer(t *testing.T) {
	for in, want := range map[string]string{
		"analytics-sync made 859 requests in the signal window against a baseline of 12, from 3 regions against 1 expected.":  "analytics-sync made 859 requests in the time of this case. The usual number is 12. They came from 3 regions. The usual number of regions is 1.",
		"The evidence service counted 512 requests on the credential against 12 expected, from 1 regions against 1 expected.": "The evidence service counted 512 requests with this key. The usual number is 12. They came from 1 region. The usual number of regions is 1.",
		"0 releases were deployed in the grant window.":                                                                       "0 releases were deployed in the time that the investigator may see.",
		"Another text.": "Another text.",
	} {
		if got := plainAnswer(in); got != want {
			t.Errorf("plainAnswer(%q)\n = %q\nwant %q", in, got, want)
		}
	}
}
