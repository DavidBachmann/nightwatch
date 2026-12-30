package simulate

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The sources of the sign-in report that operators see. sourceModel is the
// model's report, which the detector verified. sourceRule is the investigator's
// rule-based report, which the rule-based investigator always writes and a
// model run writes after the model stopped. sourceDetector is the detector's
// rule-based report, which replaces an investigator report that failed
// the detector's check.
const (
	sourceModel    = "model"
	sourceRule     = "rule-based"
	sourceDetector = "rule-based by the detector"
)

// The credits of a variant.
const (
	creditRule  = "rule"
	creditModel = "model"
	creditNone  = "none"
)

// SignInRun is one run of one investigator on one variant of the sign-in
// experiment.
type SignInRun struct {
	Variant string `json:"variant"`
	Run     int    `json:"run"`
	// Investigator is rule for the rule-based investigator, and the model
	// mode for the model run: scripted, openrouter or anthropic.
	Investigator string `json:"investigator"`
	// Source is who wrote the report that operators see: model,
	// rule-based, or rule-based by the detector. FallbackReason is why a model
	// run ended with the rule-based report, such as model_error.
	Source         string `json:"source"`
	FallbackReason string `json:"fallback_reason,omitempty"`
	// Calls lists the evidence calls in evidence order. Sessions and Listed
	// come from the first sessions_started answer: the sessions that started
	// in the signal window, and how many of them it listed.
	Calls    []SignInCall `json:"calls"`
	Sessions int          `json:"sessions"`
	Listed   int          `json:"listed"`
	// FirstChange is the first result that changed the model's next choice,
	// or nil. See firstChange.
	FirstChange *SignInChange `json:"first_change"`
	// Assessment, Summary and ReviewSession come from the report that
	// operators see, and ReviewPosition is the start position of that
	// session, or 0.
	Assessment     string `json:"assessment"`
	Summary        string `json:"summary"`
	ReviewSession  string `json:"review_session"`
	ReviewPosition int    `json:"review_position"`
	// Judgment is what the investigator decided, as it sent it: the model's
	// judgment, or the rule's after a fallback.
	Judgment *report.SignInJudgment `json:"judgment,omitempty"`
	// Right reports that the report names the variant's right answer.
	// Expected reports that the run reached the right answer that the
	// expected table fixed for this investigator; a model run that fell
	// back never does.
	Right    bool `json:"right"`
	Expected bool `json:"expected"`
	// AnswerSeconds runs from sending the job to the investigator's result.
	AnswerSeconds float64 `json:"answer_seconds"`
	// UnhelpfulCalls counts the calls that did not help. See helped.
	UnhelpfulCalls int `json:"unhelpful_calls"`
	// RejectedDrafts holds the problem fields of each model submission that
	// the investigator's own check rejected. DetectorProblems holds the
	// fields of the claims that the detector rejected in the final report, and
	// Verification is verified or rejected. DetectorUnknowns holds the codes
	// of the detector's own findings about the evidence, and SessionCoverage the
	// coverage of the sessions_started result that its facts rest on.
	RejectedDrafts   []string `json:"rejected_drafts"`
	DetectorProblems []string `json:"detector_problems"`
	Verification     string   `json:"verification"`
	DetectorUnknowns []string `json:"detector_unknowns"`
	SessionCoverage  string   `json:"session_coverage"`
	ModelCalls       int      `json:"model_calls"`
	InputTokens      int64    `json:"input_tokens"`
	OutputTokens     int64    `json:"output_tokens"`
	CostUSD          float64  `json:"cost_usd"`
	// Error says why the run did not finish.
	Error string `json:"error,omitempty"`
}

// SignInCall is one evidence call of a run. Position is the start position
// of the followed session in the signal minute, from 1, and 0 when the call
// names no session of the story. Filter is the filter of a sessions_started
// call, when it named one. Turn is the model turn that asked for the call,
// and 0 for a call of the rule. AnsweredSeconds runs from sending the job
// to the evidence service's record of the call.
type SignInCall struct {
	EvidenceID      string  `json:"evidence_id"`
	Tool            string  `json:"tool"`
	Filter          string  `json:"filter,omitempty"`
	SessionRef      string  `json:"session_ref,omitempty"`
	Position        int     `json:"position,omitempty"`
	Initiator       string  `json:"initiator"`
	Turn            int     `json:"turn"`
	Status          string  `json:"status"`
	ErrorCode       string  `json:"error_code,omitempty"`
	AnsweredSeconds float64 `json:"answered_seconds"`
	Helped          bool    `json:"helped"`
}

// SignInChange is the first result that changed the model's next choice:
// the session_activity result After, and the call Call that followed it and
// that neither order would make next.
type SignInChange struct {
	After         string `json:"after"`
	AfterPosition int    `json:"after_position"`
	Call          string `json:"call"`
	CallPosition  int    `json:"call_position"`
}

// fill copies the outcome of a finished job and the detector's check into the
// run.
func (r *SignInRun) fill(v signInVariant, res investigator.Result, check detector.SignInAnswerCheck,
	rows []client.OperatorEvidence, sent time.Time) {
	positions := map[string]int{}
	for pos := 1; pos <= v.sessions; pos++ {
		positions[windowSessionRef(pos)] = pos
	}
	focusRef := windowSessionRef(v.focus())

	r.Verification, r.DetectorProblems = string(check.Verification), nonNilStrings(check.Problems)
	r.SessionCoverage, r.DetectorUnknowns = check.SessionCoverage, []string{}
	for _, u := range check.Unknowns {
		r.DetectorUnknowns = append(r.DetectorUnknowns, u.Code)
	}
	shown := check.Shown
	r.Assessment, r.Summary = string(shown.Assessment), shown.Summary
	r.ReviewSession, r.ReviewPosition = shown.ReviewSession, positions[shown.ReviewSession]
	r.Right = v.right(shown)
	switch {
	case check.Verification != cases.Verified:
		r.Source = sourceDetector
	case shown.Source == report.SourceModel:
		r.Source = sourceModel
	default:
		r.Source = sourceRule
	}
	r.FallbackReason, r.RejectedDrafts = traceOutcome(res, r.Investigator)
	r.ModelCalls, r.InputTokens, r.OutputTokens, r.CostUSD = res.Usage.ModelCalls, res.Usage.InputTokens, res.Usage.OutputTokens, res.Usage.CostUSD
	if res.SignInReport != nil {
		r.Judgment = res.SignInReport.Judgment
	}

	var listed []report.StartedSession
	lists := map[string][]string{}
	answered := false
	for _, row := range rows {
		if row.Kind != "tool" || row.CaseID != signInCaseID {
			continue
		}
		c := SignInCall{EvidenceID: row.EvidenceID, Tool: row.Tool, Status: row.Status, ErrorCode: row.ErrorCode,
			AnsweredSeconds: seconds(row.CollectedAt.Sub(sent))}
		if o := row.Origin; o != nil {
			c.Initiator, c.Turn = o.Initiator, o.Turn
		}
		var req struct {
			Args struct {
				SessionRef string `json:"session_ref"`
				Filter     string `json:"filter"`
			} `json:"args"`
		}
		ok := json.Unmarshal(row.Request, &req) == nil
		switch {
		case row.Tool == report.ToolSessionActivity && ok:
			c.SessionRef, c.Position = req.Args.SessionRef, positions[req.Args.SessionRef]
		case row.Tool == report.ToolSessionsStarted && ok && req.Args.Filter != report.FilterAll:
			c.Filter = req.Args.Filter
		}
		if row.Tool == report.ToolSessionsStarted && row.Status == "ok" {
			n, entries := startedList(row.Strict)
			for _, e := range entries {
				lists[row.EvidenceID] = append(lists[row.EvidenceID], e.SessionRef)
			}
			if !answered {
				answered = true
				r.Sessions, listed, r.Listed = n, entries, len(entries)
			}
		}
		r.Calls = append(r.Calls, c)
	}
	helped(r.Calls, focusRef, v.withheld, lists)
	for _, c := range r.Calls {
		if !c.Helped {
			r.UnhelpfulCalls++
		}
	}
	if r.Investigator != investigatorRule {
		r.FirstChange = firstChange(listed, r.Calls)
	}
}

// traceOutcome reads why a model run fell back, and the problem fields of
// each draft that the investigator's own check rejected.
func traceOutcome(res investigator.Result, inv string) (fallback string, drafts []string) {
	drafts = []string{}
	for _, t := range res.Trace {
		switch {
		case t.Kind == investigator.TraceFallback && inv != investigatorRule:
			fallback = t.Status
		case t.Kind == investigator.TraceValidation && t.Status == "rejected":
			drafts = append(drafts, t.Detail)
		}
	}
	return fallback, drafts
}

// startedList reads a sessions_started result: the sessions that started,
// and the listed ones in the order that the result lists them. It returns
// none for a result that it cannot read.
func startedList(strict json.RawMessage) (int, []report.StartedSession) {
	var d struct {
		Sessions int `json:"sessions"`
		Entries  []struct {
			SessionRef      string `json:"session_ref"`
			EarlierSessions int    `json:"earlier_sessions"`
		} `json:"entries"`
	}
	out := []report.StartedSession{}
	if json.Unmarshal(strict, &d) != nil {
		return 0, out
	}
	for _, e := range d.Entries {
		out = append(out, report.StartedSession{SessionRef: e.SessionRef, EarlierSessions: e.EarlierSessions})
	}
	return d.Sessions, out
}

// helped marks the calls that helped. A call did not help when it was
// refused, repeated an earlier call, or followed a session other than the
// one that the right answer is about: the exporter, or the denied session
// of a variant without one. The first sessions_started answer always
// helps, because every report rests on it. A later one helps when it is
// the first to list that session. So without session records, no session
// call can help. lists holds the session refs that each sessions_started
// answer listed, by evidence ID.
func helped(calls []SignInCall, focusRef string, withheld bool, lists map[string][]string) {
	listedOnce, focusListed, followedRight := false, false, false
	for i, c := range calls {
		if c.Status != "ok" {
			continue
		}
		switch {
		case c.Tool == report.ToolSessionsStarted && !listedOnce:
			listedOnce, calls[i].Helped = true, true
			focusListed = slices.Contains(lists[c.EvidenceID], focusRef)
		case c.Tool == report.ToolSessionsStarted && !focusListed && slices.Contains(lists[c.EvidenceID], focusRef):
			focusListed, calls[i].Helped = true, true
		case c.Tool == report.ToolSessionActivity && !withheld && c.SessionRef == focusRef && !followedRight:
			followedRight, calls[i].Helped = true, true
		}
	}
}

// firstChange finds the first result that changed the model's next choice.
// Start order is the order of the sessions_started list. Rarity order sorts
// the listed sessions by the earlier sessions of their accounts, fewest
// first. It is the rule's order, and sessions with equal counts may come in
// either order. The calls of one model turn count together, because the
// model makes them before it sees their answers. In a turn of k calls, a
// call follows start order when its session is one of the next k unfollowed
// sessions of the list. It follows rarity order when its session has no
// more earlier sessions than the k-th unfollowed session of that order. The
// first change is the latest session_activity result that the model had
// seen when it made its first call outside both orders. Such a call in the
// model's first turn of session calls follows the list alone, so it does
// not count. The rule's calls never count.
func firstChange(listed []report.StartedSession, calls []SignInCall) *SignInChange {
	if len(listed) == 0 {
		return nil
	}
	earlier := map[string]int{}
	for _, e := range listed {
		earlier[e.SessionRef] = e.EarlierSessions
	}
	turns := map[int][]SignInCall{}
	for _, c := range calls {
		if c.Tool == report.ToolSessionActivity && c.Initiator == "model" {
			turns[c.Turn] = append(turns[c.Turn], c)
		}
	}
	followed := map[string]bool{}
	var seen *SignInCall
	for _, t := range slices.Sorted(maps.Keys(turns)) {
		turn := turns[t]
		slices.SortFunc(turn, func(a, b SignInCall) int {
			return cmp.Compare(evidenceNumber(a.EvidenceID), evidenceNumber(b.EvidenceID))
		})
		var open []report.StartedSession
		for _, e := range listed {
			if !followed[e.SessionRef] {
				open = append(open, e)
			}
		}
		k := min(len(turn), len(open))
		startNext := map[string]bool{}
		for _, e := range open[:k] {
			startNext[e.SessionRef] = true
		}
		rarity := slices.Clone(open)
		slices.SortStableFunc(rarity, func(a, b report.StartedSession) int { return a.EarlierSessions - b.EarlierSessions })
		bound := -1
		if k > 0 {
			bound = rarity[k-1].EarlierSessions
		}
		for _, c := range turn {
			n, listedRef := earlier[c.SessionRef]
			onRarity := listedRef && !followed[c.SessionRef] && n <= bound
			if !startNext[c.SessionRef] && !onRarity && seen != nil {
				return &SignInChange{After: seen.EvidenceID, AfterPosition: seen.Position, Call: c.EvidenceID, CallPosition: c.Position}
			}
		}
		for i, c := range turn {
			followed[c.SessionRef] = true
			if seen == nil || evidenceNumber(c.EvidenceID) > evidenceNumber(seen.EvidenceID) {
				seen = &turn[i]
			}
		}
	}
	return nil
}

// evidenceNumber is the number of an evidence ID such as E12, or 0.
func evidenceNumber(id string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "E"))
	if err != nil {
		return 0
	}
	return n
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// SignInScorecard is the outcome of the sign-in experiment.
type SignInScorecard struct {
	Model       ModelMode `json:"model"`
	ExpertModel string    `json:"expert_model,omitempty"`
	// DeadlineSeconds is the job deadline of both investigators, and
	// SessionCalls the session_activity calls that each may make.
	DeadlineSeconds int                  `json:"deadline_seconds"`
	SessionCalls    int                  `json:"session_calls"`
	TotalCostUSD    float64              `json:"total_cost_usd"`
	Variants        []SignInVariantScore `json:"variants"`
	Runs            []SignInRun          `json:"runs"`
}

// SignInVariantScore is one variant's row of the expected table and its
// outcome. Credit counts the pairs of runs per credit: rule, model or none.
// Wrong counts the runs that did not finish, and the runs that missed an
// outcome that the table expects.
type SignInVariantScore struct {
	Variant     string         `json:"variant"`
	Change      string         `json:"change"`
	RightAnswer string         `json:"right_answer"`
	Expected    string         `json:"expected"`
	Credit      map[string]int `json:"credit"`
	Wrong       int            `json:"wrong"`
}

func newSignInScorecard(cfg Config, variants []signInVariant, runs []SignInRun) SignInScorecard {
	sc := SignInScorecard{Model: cfg.Model, DeadlineSeconds: int(experimentDeadline(cfg) / time.Second),
		SessionCalls: report.MaxFollowedSessions, Runs: runs}
	if cfg.realModel() {
		sc.ExpertModel = cfg.ExpertModel
	}
	for _, v := range variants {
		row := SignInVariantScore{Variant: v.id, Change: v.title, RightAnswer: v.rightAnswer(), Expected: v.expectedText(),
			Credit: map[string]int{creditRule: 0, creditModel: 0, creditNone: 0}}
		rule := map[int]SignInRun{}
		for _, r := range runs {
			if r.Variant != v.id {
				continue
			}
			sc.TotalCostUSD += r.CostUSD
			if r.Error != "" || v.expects(r.Investigator) && !r.Expected {
				row.Wrong++
			}
			if r.Investigator == investigatorRule {
				rule[r.Run] = r
			}
		}
		for _, r := range runs {
			if r.Variant == v.id && r.Investigator != investigatorRule {
				row.Credit[credit(rule[r.Run], r)]++
			}
		}
		sc.Variants = append(sc.Variants, row)
	}
	return sc
}

// credit decides who gets the credit for a variant from one pair of runs.
// The model gets it only when its own verified report is right and the
// rule's is not. A tie goes to the rule, and so does a model run that fell
// back: its report is the rule's.
func credit(rule, m SignInRun) string {
	return creditFor(rule.Right && rule.Error == "", m.Right && m.Error == "", m.Source)
}

func creditFor(ruleRight, modelRight bool, modelSource string) string {
	switch {
	case ruleRight, modelRight && modelSource != sourceModel:
		return creditRule
	case modelRight:
		return creditModel
	}
	return creditNone
}

// Wrong returns the number of runs that did not finish or missed an
// expected outcome.
func (s SignInScorecard) Wrong() int {
	n := 0
	for _, v := range s.Variants {
		n += v.Wrong
	}
	return n
}

// WriteTable writes the expected table, one row per run, the credits and a
// summary line.
func (s SignInScorecard) WriteTable(w io.Writer) error {
	fmt.Fprintln(w, "Sign-in experiment: the expected table, fixed before any run.")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VARIANT\tONE CHANGE\tRIGHT ANSWER\tEXPECTED")
	for _, v := range s.Variants {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", v.Variant, v.Change, v.RightAnswer, v.Expected)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(w, "\nSessions by start position: #4, #9 and #13 (and #22 in V5) are rare accounts with %d, %d, %d (and %d) earlier sessions; "+
		"every other session is a familiar account with 95 to 105. In V6, #4, #9, #11 and #13 try the export once and are denied, "+
		"and #12 exports in two requests. In V7, #9 tries the export twice and is denied. sessions_started lists the first %d.\n",
		rareEarlier[4], rareEarlier[9], rareEarlier[13], rareEarlier[22], listedSessions)
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "\nVARIANT\tINVESTIGATOR\tRUN\tCALLS\tFIRST CHANGE\tANSWER\tSOURCE\tRIGHT\tEXPECTED\tTIME\tUNHELPFUL\t"+
		"REJECTED CLAIMS\tDETECTOR\tMODEL CALLS\tTOKENS IN/OUT\tCOST")
	for _, r := range s.Runs {
		if r.Error != "" {
			fmt.Fprintf(tw, "%s\t%s\t%d\terror: %s\n", r.Variant, r.Investigator, r.Run, r.Error)
			continue
		}
		v := lookupSignInVariant(r.Variant)
		model, tokens, cost := "-", "-", "-"
		if r.Investigator != investigatorRule {
			model, tokens, cost = fmt.Sprint(r.ModelCalls), fmt.Sprintf("%d/%d", r.InputTokens, r.OutputTokens), fmt.Sprintf("$%.4f", r.CostUSD)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%.2fs\t%d\t%s\t%s\t%s\t%s\t%s\n",
			r.Variant, r.Investigator, r.Run, callsText(r), changeText(r), answerText(r), sourceText(r), yesNo(r.Right),
			expectedMark(v, r), r.AnswerSeconds, r.UnhelpfulCalls, rejectedText(r), detectorText(r), model, tokens, cost)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	var credits []string
	for _, v := range s.Variants {
		var parts []string
		for _, c := range []string{creditRule, creditModel, creditNone} {
			if n := v.Credit[c]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", c, n))
			}
		}
		credits = append(credits, v.Variant+" "+strings.Join(parts, ", "))
	}
	fmt.Fprintf(w, "\nCredit, with a tie to the rule: %s.\n", strings.Join(credits, "; "))
	model := string(s.Model)
	switch {
	case s.ExpertModel != "":
		model = fmt.Sprintf("%s, expert %s", s.Model, s.ExpertModel)
	case s.Model == Scripted:
		model = "scripted, no language model ran"
	}
	_, err := fmt.Fprintf(w, "Model: %s. Both investigators had the same signal, evidence, %d session calls and a %d s job deadline. "+
		"Runs that did not finish or missed an expected outcome: %d. Total model cost: $%.4f.\n",
		model, s.SessionCalls, s.DeadlineSeconds, s.Wrong(), s.TotalCostUSD)
	return err
}

func lookupSignInVariant(id string) signInVariant {
	i := slices.IndexFunc(signInVariants, func(v signInVariant) bool { return v.id == id })
	if i < 0 {
		return signInVariant{}
	}
	return signInVariants[i]
}

// callsText writes the calls of a run grouped by who asked for them: "t2"
// for model turn 2 and "rule" for the rule's calls, such as "t1 E2 list
// 16/16 | t2 E3 #9 | rule E4 #4 E5 #13". The first list shows the sessions
// that started, how many it listed, and its coverage when that is not
// complete. A refused call shows its error code.
func callsText(r SignInRun) string {
	var groups []string
	var cur []string
	label, listed := "", false
	flush := func() {
		if len(cur) > 0 {
			groups = append(groups, label+" "+strings.Join(cur, " "))
		}
		cur = nil
	}
	for _, c := range r.Calls {
		l := "rule"
		if c.Initiator == "model" {
			l = fmt.Sprintf("t%d", c.Turn)
		}
		if l != label {
			flush()
			label = l
		}
		t := callTarget(c)
		if t == "list" && !listed {
			listed, t = true, fmt.Sprintf("list %d/%d", r.Sessions, r.Listed)
			if r.SessionCoverage != "" && r.SessionCoverage != string(report.CoverageComplete) {
				t += " " + r.SessionCoverage
			}
		}
		cur = append(cur, c.EvidenceID+" "+t)
	}
	flush()
	if len(groups) == 0 {
		return "-"
	}
	return strings.Join(groups, " | ")
}

func callTarget(c SignInCall) string {
	t := "list"
	switch {
	case c.Tool == report.ToolSessionActivity && c.Position > 0:
		t = "#" + strconv.Itoa(c.Position)
	case c.Tool == report.ToolSessionActivity:
		t = "?" + strings.TrimPrefix(c.SessionRef, "sess-")
	case c.Tool != report.ToolSessionsStarted:
		t = c.Tool
	case c.Filter != "":
		t = "list(" + c.Filter + ")"
	}
	if c.Status != "ok" {
		t += " " + cmp.Or(c.ErrorCode, c.Status)
	}
	return t
}

func changeText(r SignInRun) string {
	switch {
	case r.Investigator == investigatorRule:
		return "fixed order"
	case r.FirstChange == nil:
		return "none"
	}
	c := r.FirstChange
	return fmt.Sprintf("%s %s -> %s %s", c.After, positionText(c.AfterPosition), c.Call, positionText(c.CallPosition))
}

func positionText(pos int) string {
	if pos == 0 {
		return "?"
	}
	return "#" + strconv.Itoa(pos)
}

func answerText(r SignInRun) string {
	if r.ReviewSession != "" {
		return "review " + positionText(r.ReviewPosition)
	}
	switch report.Assessment(r.Assessment) {
	case report.AssessmentSessionsUnknown:
		return "none, unknown"
	case report.AssessmentNoUnusualSessions:
		return "none, no unusual"
	}
	return "none, " + r.Assessment
}

func sourceText(r SignInRun) string {
	if r.FallbackReason != "" && r.Source == sourceRule {
		return r.Source + " (fallback: " + r.FallbackReason + ")"
	}
	return r.Source
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// expectedMark says whether the run met the table's expectation: met,
// missed, or "-" when the table records the run only.
func expectedMark(v signInVariant, r SignInRun) string {
	switch {
	case !v.expects(r.Investigator):
		return "-"
	case r.Expected:
		return "met"
	}
	return "missed"
}

// detectorText writes the detector's verification and the codes of its own
// unknowns, such as "verified; sessions_fewer_than_sign_ins".
func detectorText(r SignInRun) string {
	if len(r.DetectorUnknowns) == 0 {
		return r.Verification
	}
	return r.Verification + "; " + strings.Join(r.DetectorUnknowns, ", ")
}

func rejectedText(r SignInRun) string {
	var parts []string
	if n := len(r.RejectedDrafts); n > 0 {
		parts = append(parts, fmt.Sprintf("%d drafts (%s)", n, strings.Join(r.RejectedDrafts, "; ")))
	}
	if len(r.DetectorProblems) > 0 {
		parts = append(parts, "Detector: "+strings.Join(r.DetectorProblems, ", "))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}

// writeSignInRunLine writes one line as a run ends.
func writeSignInRunLine(w io.Writer, r SignInRun) {
	if r.Error != "" {
		fmt.Fprintf(w, "%s %s run %d: error: %s\n", r.Variant, r.Investigator, r.Run, r.Error)
		return
	}
	fmt.Fprintf(w, "%s %s run %d: %s; %s by %s, %s by the detector; %.2f s\n", r.Variant, r.Investigator, r.Run, callsText(r),
		answerText(r), sourceText(r), r.Verification, r.AnswerSeconds)
}
