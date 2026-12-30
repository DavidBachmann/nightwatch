package replay

import (
	"fmt"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// maxTurn bounds the model turn of a call. A recipe allows a few turns.
const maxTurn = 32

var optionalActions = append([]string{""}, actionTypes...)

func (c *conv) investigation(f string, v *detector.Investigation) *Investigation {
	if v == nil {
		return nil
	}
	o := &Investigation{State: c.oneOf(f+".state", v.State, invStates), Question: c.fixed(f+".question", v.Question, questions),
		Runner: c.fixed(f+".runner", v.Runner, runners), Source: c.oneOf(f+".source", v.Source, sources), Batches: []Batch{},
		Calls: c.countInt(f+".calls", v.Calls), Chosen: c.countInt(f+".chosen", v.Chosen),
		PendingIcon: c.oneOf(f+".pending_icon", v.PendingIcon, pendingIcons), Awaiting: c.oneOf(f+".awaiting", v.Awaiting, awaitings),
		Topics: []Topic{}, Findings: v.Findings, Notes: []Note{}}
	w := statusWords[o.State]
	o.StatusLabel, o.StatusTone, o.RunnerText = w[0], w[1], runnerWords[o.State]
	if o.State == "dispatched" && o.PendingIcon == "circle" {
		o.RunnerText = "Queued"
	}
	o.Head = Head{Observed: c.countInt(f+".head.observed", v.Head.Observed), Usual: c.countPtr(f+".head.usual", v.Head.Usual)}
	o.Head.Text, o.Head.UsualText = headText(o.Head.Observed, o.Question == signInQuestion), headUsualText(o.Head.Usual)
	o.Detector = detectorText(o.Head)
	o.Hold = Hold{State: c.oneOf(f+".hold.state", v.Hold.State, holdStates),
		Label: c.fixed(f+".hold.label", currentWords(v.Hold.Label), holdLabels), Until: c.atPtr(f+".hold.until", v.Hold.Until),
		At: c.atPtr(f+".hold.at", v.Hold.At)}
	o.Hold.Text = holdText(o.Hold)
	if r := v.Rule; r != nil {
		o.Rule = &Rule{State: c.oneOf(f+".rule.state", r.State, ruleStates), Until: c.atPtr(f+".rule.until", r.Until)}
		o.Rule.Text = ruleText(*o.Rule)
	}
	// The detector's source text names why the model's report is missing. The
	// public frame says only that a rule-based report shows.
	if v.SourceText != "" {
		o.SourceText = sourceText(o.Source)
	}
	for i, b := range list(c, f+".batches", v.Batches) {
		o.Batches = append(o.Batches, c.batch(fmt.Sprintf("%s.batches[%d]", f, i), b, o.Head.Observed))
	}
	if v.Pending != "" {
		o.Pending = pendingText(*o)
	}
	for i, t := range list(c, f+".topics", v.Topics) {
		p := fmt.Sprintf("%s.topics[%d]", f, i)
		ot := Topic{ID: c.oneOf(p+".id", t.ID, topicIDs), Tone: c.oneOf(p+".tone", t.Tone, tones)}
		ot.Topic = topicLabels[ot.ID]
		if slices.Contains(verdicts, t.Verdict) || distinctRecords.MatchString(t.Verdict) {
			ot.Verdict = t.Verdict
		} else {
			c.fail(p+".verdict", "not one of the fixed verdicts")
		}
		o.Topics = append(o.Topics, ot)
	}
	o.Pattern = c.pattern(f+".pattern", v.Pattern)
	o.Sessions = c.sessions(f+".sessions", v.Sessions, o.Batches)
	o.Tree = c.tree(f+".tree", v.Tree)
	if pg := v.Page; pg != nil {
		o.Page = &InvestigationPage{State: c.oneOf(f+".page.state", pg.State, pageStates), Tone: c.oneOf(f+".page.tone", pg.Tone, tones),
			At: c.atPtr(f+".page.at", pg.At)}
		o.Page.Text = invPageText(*o.Page)
	}
	o.Handoff = c.handoff(f+".handoff", v.Handoff)
	return o
}

func (c *conv) batch(f string, b detector.InvestigationBatch, observed int) Batch {
	o := Batch{At: c.at(f+".at", b.At), Kind: c.oneOf(f+".kind", b.Kind, batchKinds), Turn: c.turn(f+".turn", b.Turn), Earlier: b.Earlier,
		Calls: []Call{}}
	for i, cl := range list(c, f+".calls", b.Calls) {
		p := fmt.Sprintf("%s.calls[%d]", f, i)
		oc := Call{Tool: c.oneOf(p+".tool", cl.Tool, tools), Result: c.oneOf(p+".result", cl.Result, callResults),
			EvidenceID: c.optionalEvidenceID(p+".evidence_id", cl.EvidenceID), At: c.at(p+".at", cl.At),
			Origin: c.oneOf(p+".origin", cl.Origin, callOrigins), Turn: c.turn(p+".turn", cl.Turn),
			Need: c.fixed(p+".need", cl.Need, callNeeds), Initiator: c.fixed(p+".initiator", cl.Initiator, callInitiators)}
		oc.Label, oc.Question = callLabel(oc.Tool, oc.Result), callQuestion(oc.Tool, observed)
		o.Calls = append(o.Calls, oc)
	}
	o.Heading = batchHeading(o)
	return o
}

func (c *conv) turn(f string, n int) int {
	if n < 0 || n > maxTurn {
		c.fail(f, "not a model turn")
		return 0
	}
	return n
}

func (c *conv) pattern(f string, p *detector.InvestigationPattern) *Pattern {
	if p == nil {
		return nil
	}
	o := &Pattern{EvidenceID: c.evidenceID(f+".evidence_id", p.EvidenceID), RegularRows: c.countPtr(f+".regular_rows", p.RegularRows),
		NewRows: c.countPtr(f+".new_rows", p.NewRows), Partial: p.Partial, Verified: p.Verified,
		WindowStart: c.at(f+".window_start", p.WindowStart), Credential: c.s.Names.Vendor}
	if p.IntervalSeconds < 1 || p.IntervalSeconds > 86400 {
		c.fail(f+".interval_seconds", "not a window length in seconds")
		return o
	}
	if p.BucketSeconds < 1 || p.BucketSeconds > p.IntervalSeconds {
		c.fail(f+".bucket_seconds", "not a bucket length within the window")
		return o
	}
	o.IntervalSeconds, o.BucketSeconds = p.IntervalSeconds, p.BucketSeconds
	o.EarlierRegular = c.offsets(f+".earlier_regular", p.EarlierRegular, o.IntervalSeconds)
	o.CurrentRegular = c.offsets(f+".current_regular", p.CurrentRegular, o.IntervalSeconds)
	o.NewPerSecond = [][2]int{}
	for i, b := range list(c, f+".new_per_second", p.NewPerSecond) {
		at := c.offsets(fmt.Sprintf("%s.new_per_second[%d]", f, i), b[:1], o.IntervalSeconds)
		o.NewPerSecond = append(o.NewPerSecond, [2]int{at[0], c.countInt(fmt.Sprintf("%s.new_per_second[%d]", f, i), b[1])})
	}
	k, q := p.Counts, f+".counts"
	o.Counts = PatternCounts{Responses: c.countInt(q+".responses", k.Responses), EarlierResponses: c.countInt(q+".earlier_responses", k.EarlierResponses),
		RegularEarlier: c.countInt(q+".regular_earlier", k.RegularEarlier), RegularCurrent: c.countInt(q+".regular_current", k.RegularCurrent),
		NewResponses: c.countInt(q+".new_responses", k.NewResponses), NewSpanSeconds: c.countInt(q+".new_span_seconds", k.NewSpanSeconds),
		RegularInNewSpan:        c.countPtr(q+".regular_in_new_span", k.RegularInNewSpan),
		RegularInNewSpanOffsets: c.offsets(q+".regular_in_new_span_offsets", k.RegularInNewSpanOffsets, o.IntervalSeconds)}
	if k.NewFirstOffset != nil && k.NewLastOffset != nil {
		first := c.offsets(q+".new_first_offset", []int{*k.NewFirstOffset}, o.IntervalSeconds)[0]
		last := c.offsets(q+".new_last_offset", []int{*k.NewLastOffset}, o.IntervalSeconds)[0]
		o.Counts.NewFirstOffset, o.Counts.NewLastOffset = &first, &last
	}
	o.Text = patternText(*o)
	if o.Partial {
		o.PartialText = patternPartial
	}
	return o
}

// offsets returns the offsets of l, each from 0 to interval seconds. It
// never returns nil, and holds one zero for each offset that fails.
func (c *conv) offsets(f string, l []int, interval int) []int {
	out := []int{}
	for i, s := range list(c, f, l) {
		if s < 0 || s > interval {
			c.fail(fmt.Sprintf("%s[%d]", f, i), "not an offset within the window")
			s = 0
		}
		out = append(out, s)
	}
	return out
}

func (c *conv) handoff(f string, h *detector.InvestigationHandoff) *Handoff {
	if h == nil {
		return nil
	}
	o := &Handoff{State: c.oneOf(f+".state", h.State, handoffStates), Title: c.fixed(f+".title", h.Title, handoffTitles),
		Assessment: c.oneOf(f+".assessment", h.Assessment, assessments), AssessmentLabel: c.fixed(f+".assessment_label", h.AssessmentLabel, assessLabels),
		Tone: c.oneOf(f+".tone", h.Tone, tones), Counts: []Count{}, Action: c.oneOf(f+".action", h.Action, optionalActions),
		CheckedTone: c.oneOf(f+".checked_tone", h.CheckedTone, append([]string{""}, tones...)), Hypotheses: []Hypothesis{}}
	for i, n := range list(c, f+".counts", h.Counts) {
		p := fmt.Sprintf("%s.counts[%d]", f, i)
		o.Counts = append(o.Counts, Count{ID: c.oneOf(p+".id", n.ID, countIDs), Value: c.countInt(p+".value", n.Value),
			Label: c.fixed(p+".label", n.Label, countLabels), Tone: c.oneOf(p+".tone", n.Tone, tones)})
	}
	// The caller words the action again once it knows the case's card;
	// see withRecommendation.
	o.Sentence, o.ActionLabel = handoffSentence(o.Counts), actionLabels[o.Action]
	if h.Checked != "" {
		o.Checked = c.fixed(f+".checked", currentWords(h.Checked), checkedTexts)
	}
	for i, x := range list(c, f+".hypotheses", h.Hypotheses) {
		p := fmt.Sprintf("%s.hypotheses[%d]", f, i)
		o.Hypotheses = append(o.Hypotheses, c.hypothesis(p, x.Status, x.Tone, x.Evidence))
	}
	if h.Differs != "" {
		o.Differs = differsText
	}
	if h.Limit != "" {
		o.Limit = report.SignInLimit
	}
	return o
}

// withRecommendation words the action of the investigation's handoff as
// the case's card cont offers it; see recommendation.
func withRecommendation(inv *Investigation, cont *Containment) {
	if inv != nil && inv.Handoff != nil {
		inv.Handoff.ActionLabel = recommendation(inv.Handoff.Action, cont)
	}
}

func (c *conv) hypothesis(f, status, tone string, evidence []string) Hypothesis {
	h := Hypothesis{Status: c.oneOf(f+".status", status, hypothesisState), Tone: c.oneOf(f+".tone", tone, tones),
		Evidence: c.evidenceIDs(f+".evidence", evidence)}
	h.StatusLabel = hypothesisLabels[h.Status]
	return h
}

func (c *conv) containment(f string, v *detector.ContainmentView) *Containment {
	if v == nil {
		return nil
	}
	o := &Containment{State: c.oneOf(f+".state", v.State, containStates), Action: c.oneOf(f+".action", v.Action, actionKinds),
		Title: c.fixed(f+".title", v.Title, containTitles), SessionRef: c.sessionRef(f+".session_ref", v.SessionRef, true),
		AccountRef: c.accountRef(f+".account_ref", v.AccountRef), Operation: c.operation(v.Operation), Application: c.s.Names.App,
		Affects: c.fixed(f+".affects", v.Affects, containAffects), OthersLabel: c.fixed(f+".others_label", v.OthersLabel, othersLabels),
		OtherKeys: c.fixed(f+".other_keys", v.OtherKeys, otherKeys), Note: c.fixed(f+".note", v.Note, containNotes),
		ProposedBy: c.oneOf(f+".proposed_by", v.ProposedBy, proposers),
		ApprovedAt: c.atPtr(f+".approved_at", v.ApprovedAt), ExpiresAt: c.atPtr(f+".expires_at", v.ExpiresAt),
		ExecutedAt: c.atPtr(f+".executed_at", v.ExecutedAt), Result: c.oneOf(f+".result", v.Result, containResults), Steps: []ContainmentStep{}}
	if s := v.AppStatus; s != nil {
		if *s < 100 || *s > 599 {
			c.fail(f+".app_status", "not an HTTP status")
		}
		st := *s
		o.AppStatus = &st
	}
	c.fixed(f+".approve_text", v.ApproveText, approveTexts)
	o.ActionText, o.ApproveText, o.ProposedText = actionText(o.Action, c.s.Names), approveText(o.Action), proposedText(o.ProposedBy)
	o.Title, o.Note = containTitle(o.State), containNote
	// A revoke's reversal comes from the detector's config, so the card shows
	// the fixed line of the action's kind. A public frame read back must
	// hold exactly that line.
	o.Reversal = containKinds[o.Action].reversal
	if c.s.local && v.Reversal != o.Reversal {
		c.fail(f+".reversal", "not the fixed reversal of the action")
	}
	e, p := v.Effect, f+".effect"
	o.Effect = ContainmentEffect{State: c.oneOf(p+".state", e.State, effectStates), Refused: c.count(p+".refused", e.Refused),
		SucceededAfter: c.count(p+".succeeded_after", e.SucceededAfter), OthersOK: c.count(p+".others_ok", e.OthersOK),
		Since: c.atPtr(p+".since", e.Since), At: c.atPtr(p+".at", e.At),
		SignInsRefused: c.count(p+".sign_ins_refused", e.SignInsRefused), SignInsSucceeded: c.count(p+".sign_ins_succeeded", e.SignInsSucceeded)}
	// The words of a reset subtract the sign-ins from their totals.
	switch oe := o.Effect; {
	case o.Action != resetKind && (oe.SignInsRefused > 0 || oe.SignInsSucceeded > 0):
		c.fail(p+".sign_ins_refused", "a count of sign-ins for an action that resets no account")
	case oe.SignInsRefused > oe.Refused:
		c.fail(p+".sign_ins_refused", "more than the refused requests and sign-ins")
	case oe.SignInsSucceeded > oe.SucceededAfter:
		c.fail(p+".sign_ins_succeeded", "more than the requests and sign-ins that succeeded")
	}
	o.Effect.Text, o.StatusText = effectText(*o), containStatusText(*o)
	for i, s := range list(c, f+".steps", v.Steps) {
		p := fmt.Sprintf("%s.steps[%d]", f, i)
		st := ContainmentStep{Name: c.oneOf(p+".name", s.Name, cstepNames), State: c.oneOf(p+".state", s.State, cstepStates),
			At: c.atPtr(p+".at", s.At)}
		st.Icon = cstepIcons[st.State]
		st.Label, st.Text = containStepWords(*o, st)
		o.Steps = append(o.Steps, st)
	}
	return o
}
