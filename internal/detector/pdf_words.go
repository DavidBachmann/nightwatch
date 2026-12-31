package detector

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// breakCounts are the numbers of a baseline break. Usual is nil while the
// detector does not know what is usual.
type breakCounts struct {
	seen         int64
	usual        *int64
	learning     bool
	window       time.Duration
	records      *int64
	usualRecords *int64
}

// countsOfBreak reads the counts of the latest window from the case that
// the detector stored with it. Without that case, the counts come from the
// signal's evidence, or from the requests that the case holds.
func countsOfBreak(v CaseView) (breakCounts, bool) {
	b := v.Baseline
	type interval struct {
		From time.Time `json:"from"`
		To   time.Time `json:"to"`
	}
	var c struct {
		Counted  bool     `json:"counted"`
		Window   interval `json:"window"`
		Headline struct {
			Subset string `json:"subset"`
		} `json:"headline"`
		Facts []struct {
			Subset string         `json:"subset"`
			Metric inquiry.Metric `json:"metric"`
			Window *interval      `json:"window"`
			Value  *int64         `json:"value"`
		} `json:"facts"`
		Windows []countedWindow     `json:"windows"`
		Surge   *countedSurgeRow    `json:"surge"`
		Breadth []countedBreadthRow `json:"breadth"`
	}
	var n breakCounts
	found := false
	surge := breakKind(v) == inquiry.HeadlineVolumeSurge
	switch {
	case json.Unmarshal(b.Case, &c) != nil:
	case c.Counted && len(c.Windows) > 0:
		w := c.Windows[0]
		n.seen, n.window, found = w.Successful, w.To.Sub(w.From), true
		if c.Surge != nil {
			n.usual = c.Surge.Median
		}
		if len(c.Breadth) > 0 && len(c.Breadth[0].Windows) > 0 && !surge {
			n.records, n.usualRecords = c.Breadth[0].Windows[0].Records, c.Breadth[0].Median
		}
	case !c.Counted:
		n.window = c.Window.To.Sub(c.Window.From)
		for _, f := range c.Facts {
			if f.Subset != c.Headline.Subset || f.Value == nil {
				continue
			}
			switch f.Metric {
			case inquiry.MetricSuccessful:
				if f.Window != nil && f.Window.From.Equal(c.Window.From) && f.Window.To.Equal(c.Window.To) {
					n.seen, found = *f.Value, true
				}
			case inquiry.MetricPriorMedian:
				n.usual = f.Value
			case inquiry.MetricDistinctRecordsRead:
				n.records = f.Value
			case inquiry.MetricPriorMedianRecords:
				n.usualRecords = f.Value
			}
		}
	}
	if found {
		n.learning = surge && n.usual == nil
		return n, true
	}
	for _, e := range v.Evidence {
		var s struct {
			From     time.Time `json:"window_start"`
			To       time.Time `json:"window_end"`
			Observed int64     `json:"observed_requests"`
			Expected int64     `json:"expected_requests"`
		}
		if e.Kind == evidenceKindTool || e.Label != "Signal" || json.Unmarshal(e.Strict, &s) != nil || s.Observed == 0 {
			continue
		}
		n = breakCounts{seen: s.Observed, window: s.To.Sub(s.From)}
		// The signal has 0 when nobody knows the usual count.
		if s.Expected > 0 {
			n.usual = &s.Expected
		}
		return n, true
	}
	return breakCounts{seen: int64(b.Members)}, b.Members > 0
}

// breakKind is the kind of the latest break. A view without the stored
// windows still has the signal, such as baseline_volume_surge.
func breakKind(v CaseView) inquiry.HeadlineKind {
	if v.Baseline.Kind != "" {
		return inquiry.HeadlineKind(v.Baseline.Kind)
	}
	for kind, signal := range baselineSignals {
		if string(signal) == v.Signal {
			return kind
		}
	}
	return ""
}

// quoted marks a value as code. A value with a backquote stays as it is.
func quoted(s string) string {
	if s == "" || strings.Contains(s, "`") {
		return s
	}
	return "`" + s + "`"
}

// breakText says what a baseline saw, for a reader who does not know what a
// baseline is: who called what, how often, and what is usual.
func breakText(v CaseView) string {
	b := v.Baseline
	op := quoted(b.Operation)
	if op == "" {
		op = "the application"
	}
	who, it := "The application got ", "It usually gets "
	to := " for " + op
	switch {
	case b.CredentialRef != "":
		who, it, to = "The key "+quoted(b.CredentialRef)+" made ", "It usually makes ", " to "+op
	case b.NoCredential:
		to += " without a key"
	}
	kind := breakKind(v)
	n, ok := countsOfBreak(v)
	count := "requests"
	if ok {
		count = countOf(int(n.seen), "successful request")
	} else if kind == inquiry.HeadlineVolumeSurge {
		count = "far more requests than usual"
	}
	in := ""
	if span := windowWords(n.window); ok && span != "" {
		in = " in " + span
	}
	text := who + count + to + in + "."
	switch kind {
	case inquiry.HeadlineVolumeSurge:
		switch {
		case n.usual != nil:
			text += " " + it + thousands(int(*n.usual)) + "."
		case n.learning:
			text += " Nightwatch is still learning what is usual."
		}
	case inquiry.HeadlineBreadthChange:
		if n.records != nil {
			text += " The answers held " + countOf(int(*n.records), "different record") + "."
		} else {
			text += " The answers held more different records than usual."
		}
		if n.usualRecords != nil {
			text += " The usual number is " + thousands(int(*n.usualRecords)) + "."
		}
	case inquiry.HeadlineNewOperation:
		text += " The earlier periods that Nightwatch saw show no request of this kind."
	case inquiry.HeadlineNewCaller, inquiry.HeadlineCallerChange:
		text += " The earlier periods that Nightwatch saw show no such request from this key."
	default:
		if kind != "" {
			text += " The detector calls this " + strings.ReplaceAll(string(kind), "_", " ") + "."
		}
	}
	return text
}

// gapSentences word the gap codes of the evidence service. A code of a call
// that got no answer has its reason in failedCalls.
var gapSentences = map[string]string{
	"job_source_not_connected":     "No job history is connected, so nobody can tell from here whether a planned job made these requests.",
	"requests_missing":             "The logs may not hold every request of the earlier days, so a count of zero there proves nothing.",
	"window_clamped":               "The investigator asked about more time than it may see. The answer covers only the time that it may see.",
	"time_clamped":                 "The investigator asked about a time that it may not see. The answer is about the nearest time that it may see.",
	"scheduler_coverage_partial":   "The job history covers only a part of the time. A job that it has not reported yet can still explain some requests.",
	"scheduler_coverage_none":      "The job history does not cover this time, so nobody can tell whether a planned job made these requests.",
	"record_refs_missing":          "Some answers of the application do not say which records they held. The number of different records is unknown, and the row count can count one record twice.",
	"row_count_missing":            "Some answers of the application do not say how many rows they held. The row count leaves them out.",
	"no_prior_release":             "The deployment history shows no release before this time.",
	"no_advisory":                  "No notice from a provider names this integration.",
	"several_advisories_apply":     "More than one provider notice covers this time. The answer describes the one that covers most of it.",
	"link_missing":                 "The gateway or the job system has no record that ties the request to a job.",
	"link_conflicting":             "The gateway or the job system has more than one record for the request or its job, so nobody can tell which job sent it.",
	"principal_mismatch":           "The records of the gateway and of the job system name different users or keys, so they do not tie the request to a job.",
	"operation_mismatch":           "The gateway names another operation for the request than this case does, so its record does not tie the request to a job.",
	"time_mismatch":                "The times in the records of the gateway, the application and the job system do not fit together. So they do not tie the request to a job.",
	"request_not_found":            "The application's records do not hold the request of this case, so nothing ties it to a job.",
	"history_coverage_partial":     "The change history of the key covers only a part of the time. A later change of its owner may be missing.",
	"history_coverage_none":        "The change history of the key does not cover this time, so the list of its owners may lack entries.",
	"earlier_window_empty":         "The records show no successful answer in the earlier period. That can mean a quiet period or lost records.",
	"earlier_window_short":         "The earlier period in the comparison is shorter, because the investigator may not see all of it.",
	"receipts_behind":              "The newest record of an answer is older than the end of the period, so some answers may still be missing.",
	"session_record_refs_missing":  "Some answers in this session do not say which records they held. The number of different records is unknown, and the row count can count one record twice.",
	"session_source_silent":        "The application has not confirmed its session records for this time. Missing records can look like zero sessions.",
	"session_records_behind":       "The application has sent its session records for only a part of this time. Later sessions and requests may be missing.",
	"session_delivery_interrupted": "The application restarted or lost session records during this time, so some may be missing.",
	"new_operation_unknown":        "For some operations, nobody can tell whether they are new for the account, because its earlier session records are not complete.",
}

// failedCalls say why a question of the investigator got no answer.
var failedCalls = map[string]string{
	"grant_invalid":                "its permission for this case was not valid",
	"grant_expired":                "its permission for this case had ended",
	"grant_lifetime_too_long":      "its permission for this case was valid for too long",
	"unknown_tool":                 "the evidence service does not know the question",
	"invalid_body":                 "the evidence service could not read the question",
	"invalid_args":                 "the question had a wrong or a missing value",
	"case_mismatch":                "its permission was for another case",
	"case_not_found":               "the evidence service does not know this case",
	"role_not_allowed":             "its role may not ask questions",
	"tool_not_granted":             "it may not ask this question in this case",
	"budget_exhausted":             "it had used all of its questions",
	"window_outside_grant":         "the question was about a time that it may not see",
	"credential_not_in_case":       "the question named a key that is not the key of this case",
	"integration_not_in_case":      "the question named an integration that is not the one of this case",
	"identity_not_found":           "no history of this key exists",
	"credential_not_configured":    "nobody has set up what is usual and allowed for this key",
	"deployment_history_not_found": "no deployment history of this application exists",
	"source_not_configured":        "no source for this evidence is connected",
	"tool_timeout":                 "the evidence service did not finish in time",
	"evidence_unavailable":         "the evidence service did not answer or could not store the call",
	"job_not_linked":               "nothing ties the request of this case to that job",
	"case_request_unknown":         "this case does not name one request",
	"case_without_credential":      "this case is about failed sign-ins and names no key",
	"case_not_sign_in":             "only a case about failed sign-ins has this evidence",
	"session_not_in_window":        "no session with this ID started in the time of this case",
	"session_source_not_bound":     "no source of session records is connected for this application",
	"case_not_watch":               "only a case that a watch opened has this evidence",
	"case_is_watch":                "a case that a watch opened does not have this evidence",
	"request_set_missing":          "the detector stored no copy of the requests of this case",
	"unknown_period":               "the question named a period that the stored requests do not have",
	"unknown_group_by":             "the question asked for a grouping that does not exist",
	"unknown_operation":            "the stored requests hold no request for the operation in the question",
	"unknown_caller":               "the stored requests hold no caller with the ID in the question",
	"unknown_outcome":              "the question named an outcome that does not exist",
	"unknown_filter":               "the question used a filter that the stored requests do not have",
}

var (
	gapPattern     = regexp.MustCompile(`^(E[0-9]+) (\S*): ([a-z_]+)(?:\. .*)?$`)
	missingPattern = regexp.MustCompile(`^No usable (\S+) result for the signal window\.$`)
)

// plainGap is one gap in plain words, with the evidence that shows it.
type plainGap struct {
	text     string
	evidence []string
}

// plainGaps words the gaps of a view and says each only once. A gap that it
// does not know shows as it is.
func plainGaps(gaps []string) []plainGap {
	var out []plainGap
	add := func(text, evidence string) {
		i := slices.IndexFunc(out, func(g plainGap) bool { return g.text == text })
		if i < 0 {
			i, out = len(out), append(out, plainGap{text: text})
		}
		if evidence != "" && !slices.Contains(out[i].evidence, evidence) {
			out[i].evidence = append(out[i].evidence, evidence)
		}
	}
	noJobs := false
	for _, g := range gaps {
		if m := gapPattern.FindStringSubmatch(g); m != nil {
			_, tool := callQuestions[m[2]]
			tool = tool || m[2] == report.ToolMatchJobs
			if text := gapSentences[m[3]]; text != "" {
				noJobs = noJobs || m[3] == report.CodeJobSourceNotConnected
				add(text, m[1])
				continue
			}
			if why := failedCalls[m[3]]; why != "" && tool {
				add(fmt.Sprintf("The investigator asked %q and got no answer, because %s.", callQuestion(m[2], 0), why), m[1])
				continue
			}
		}
		if m := missingPattern.FindStringSubmatch(g); m != nil {
			_, tool := callQuestions[m[1]]
			switch {
			case m[1] == report.ToolMatchJobs && noJobs:
				// The missing job history says it.
				continue
			case tool || m[1] == report.ToolMatchJobs:
				add(fmt.Sprintf("No usable answer to this question: %q", callQuestion(m[1], 0)), "")
				continue
			}
		}
		add("Gap: "+g, "")
	}
	return out
}

var signalCountPattern = regexp.MustCompile(`^(.+) made (\d+) requests in the signal window against a baseline of (\d+)(?:, from (\d+) regions(?: against (\d+) expected)?)?\.$`)

var activityPattern = regexp.MustCompile(`^The evidence service counted (\d+) requests on the credential(?: in the signal window)? against (\d+) expected, from (\d+) regions against (\d+) expected\.$`)

// answerWords replace the internal words in the detector's fixed texts about
// the answers of the evidence service.
var answerWords = strings.NewReplacer(
	"in the grant window", "in the time that the investigator may see",
	"distinct record", "different record",
	"curated provider advisory for this integration overlaps the window", "notice from the provider of this integration covers this time",
	"The scheduler has reported", "The job system has reported",
	"The scheduler has not reported", "The job system has not reported",
	"Signed job receipts account", "Signed records of planned jobs account",
	"for only part of the window", "for only a part of the time",
	"for the window", "for this time",
	"Scheduler coverage is complete.", "The job history is complete.",
	"above the baseline", "above the usual number",
)

// plainAnswer words one of the detector's fixed texts about the evidence.
func plainAnswer(s string) string {
	regions := func(seen, usual string) string {
		if seen == "" || seen == "0" {
			return ""
		}
		text := " They came from " + seen + " regions."
		if seen == "1" {
			text = " They came from 1 region."
		}
		if usual != "" {
			text += " The usual number of regions is " + usual + "."
		}
		return text
	}
	if m := signalCountPattern.FindStringSubmatch(s); m != nil {
		return m[1] + " made " + m[2] + " requests in the time of this case. The usual number is " + m[3] + "." + regions(m[4], m[5])
	}
	if m := activityPattern.FindStringSubmatch(s); m != nil {
		return "The evidence service counted " + m[1] + " requests with this key. The usual number is " + m[2] + "." + regions(m[3], m[4])
	}
	return answerWords.Replace(s)
}

// baselineWords replace the internal words in the detector's own text about a
// baseline. The first entry that matches wins.
var baselineWords = strings.NewReplacer(
	"The detector counted this window in SQL: it and its seven prior windows hold ",
	"This period was too busy for a full check, so the detector only counted its requests. This period and the seven earlier ones hold ",
	" rows, more than baseline.max_rows (", " requests, more than the limit for a full check (",
	"No checked case stands behind these counts, and no caller check ran.", "The detector did not check each request, and it did not compare the callers.",
	" in SQL. No checked case stands behind these counts.", ". It only counted them. It did not check each attempt.",
	"record refs", "record IDs",
	"observed prior windows", "earlier periods that Nightwatch saw", "observed prior window", "earlier period that Nightwatch saw",
	"prior windows", "earlier periods", "prior window", "earlier period",
	"completion lines", "log lines of finished requests", "completion line", "log line of a finished request",
	"completions", "finished requests",
	"The breadth rule compares the distinct records", "The detector compares the different records",
	"make no breadth claim", "do not show whether the requests read more records than usual",
	"breadth threshold", "threshold for different records",
	"distinct records", "different records",
)

// ruleWords do the same for the texts about the first alert and the fixed
// rule.
var ruleWords = strings.NewReplacer(
	"At detection, a fixed rule would page: ", "When the case opened, the fixed rule called for an alert: ",
	"At detection, a fixed rule would not page: ", "When the case opened, the fixed rule called for no alert: ",
	"At the decision, a fixed rule would page: ", "At the last check, the fixed rule called for an alert: ",
	"At the decision, a fixed rule would not page: ", "At the last check, the fixed rule called for no alert: ",
	"The fixed rule paged without waiting for the deadline.", "The fixed rule sent the alert without waiting for the deadline.",
	"with complete scheduler coverage", "and the job history is complete",
	"scheduler coverage is partial", "the job history covers only a part of the time",
	"scheduler coverage is none", "the job history does not cover the time",
	"scheduler coverage", "the coverage of the job history",
	"approval of the case requests is unknown", "nobody can tell whether the requests were approved",
	"case requests", "requests of the case",
	"signed job receipts", "signed records of a planned job", "signed job receipt", "signed record of a planned job",
	"response receipts", "records of an answer", "response receipt", "record of an answer",
	"Sent at once after triage.", "Sent at once.",
	"The page ", "The alert ", "No page", "No alert",
)

const pdfRuleNote = "The fixed rule belongs to the detector, and it decides whether a waiting alert goes out. " +
	"The investigator's report never decides that. The last check is the one just before the alert went out or was dropped."

// pdfBaselineStep is baselineNextStep for a reader who does not know what a
// break is.
const pdfBaselineStep = "Check whether the application and its callers should do this. Resolve the case when you know."

// coverageWords say how much of the asked time an answer covers.
func coverageWords(coverage string) string {
	switch report.Coverage(coverage) {
	case report.CoveragePartial:
		return "The data behind this answer is not complete."
	case report.CoverageNone:
		return "There is no data behind this answer."
	}
	return "Coverage is " + coverage + "."
}

// jobCoverageWords say how much of the time the job history covers.
func jobCoverageWords(coverage string) string {
	switch report.Coverage(coverage) {
	case report.CoverageComplete:
		return "The job history is complete."
	case report.CoveragePartial:
		return "The job history covers only a part of the time."
	case report.CoverageNone:
		return "The job history does not cover the time."
	}
	return "How much of the time the job history covers is " + orUnknown(coverage) + "."
}
