package detector

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
)

// The states of a stage: it works, the operator connected it but evidence
// is missing, the operator has not set it up, or the detector could not ask
// the evidence service.
const (
	StageWorks           = "works"
	StageMissingEvidence = "missing_evidence"
	StageNotSetUp        = "not_set_up"
	StageUnknown         = "unknown"
)

// stageRank orders the stage states from best to worst. A stage over
// several feeds takes the worst of them.
var stageRank = map[string]int{StageWorks: 0, StageMissingEvidence: 1, StageUnknown: 2, StageNotSetUp: 3}

// ProtectionStage is one stage of sign-in protection. Each stage gives more
// as the operator connects more, and needs the stages before it. Step
// counts from 1. Connects says what the operator connects for the stage.
// State is works, missing_evidence, not_set_up or unknown. Missing says
// what is missing, or is "" when nothing is. NextStep is the one step that
// enables the stage, or "" when it works.
type ProtectionStage struct {
	Step     int    `json:"step"`
	Connects string `json:"connects"`
	State    string `json:"state"`
	Missing  string `json:"missing"`
	NextStep string `json:"next_step"`
}

// ProtectionAction is the last containment action of a stage that ended:
// its case, its state (done or failed), what happened in fixed words, and
// when it ended. Label names the fact, such as "Last ended session".
type ProtectionAction struct {
	CaseID     string    `json:"case_id"`
	State      string    `json:"state"`
	Text       string    `json:"text"`
	FinishedAt time.Time `json:"finished_at"`
	Label      string    `json:"label"`
}

// What the operator connects for each stage of sign-in protection.
const (
	connectsDetection   = "Existing logs with the sign-in route and reliable outcomes"
	connectsSessions    = "Trusted session starts and later requests with opaque references"
	connectsImpact      = "Response counts and, where available, record references"
	connectsContainment = "A private, authorized integration with the application"
)

// sessionRunRecent is how long the page names a new delivery run of a
// session source. A case window across the start of the run has partial
// session coverage.
const sessionRunRecent = 24 * time.Hour

// protectionEvidenceTimeout bounds the evidence service's answer about a
// session source, so a slow service cannot hold the page.
const protectionEvidenceTimeout = 3 * time.Second

// signInSource is the session source of one sign-in feed, as the evidence
// service reports it. source is nil when the service did not answer.
type signInSource struct {
	feed, service, environment string
	source                     *client.SessionSource
}

// staged finishes a stage row: it sets the stage, and the intent and the
// evidence that the summary counts. A stage that is not set up is off,
// with unavailable evidence, so it never counts as needing evidence.
func staged(p Protection, step int, connects, state, missing, next string) Protection {
	p.Stage = &ProtectionStage{Step: step, Connects: connects, State: state, Missing: missing, NextStep: next}
	if p.Reason == "" {
		p.Reason = missing
	}
	switch state {
	case StageWorks:
		p.Evidence = EvidenceSufficient
	case StageNotSetUp:
		p.Intent, p.Evidence, p.CanPage = IntentOff, EvidenceUnavailable, false
	case StageUnknown:
		p.Evidence = EvidenceUnknown
	default:
		if p.Evidence == "" || p.Evidence == EvidenceSufficient {
			p.Evidence = EvidenceDegraded
		}
	}
	if next != "" {
		p.ImprovesWith = []string{next}
	}
	return p
}

// signInDetectionStage is the rule of failed sign-ins: the feeds that name
// a sign-in operation, whether each rule compares its windows with enough
// ordinary earlier ones, and the newest case.
func signInDetectionStage(f protectionFacts) Protection {
	p := Protection{ID: "sign_in_failures", Name: "Failed sign-in detection", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Do failed sign-ins on the sign-in route surge?"}
	if len(f.signIns) == 0 {
		next := pairFeed
		if len(f.feeds) > 0 {
			next = `Name the sign-in route in the sign_in section of feed ` + f.feeds[0].coverage.Name + `, such as "operation": ` +
				`"POST /auth/login".`
		}
		p.Inputs = []ProtectionInput{{Name: "Sign-in route", State: inputMissing, Text: "No paired feed names a sign-in operation."}}
		return staged(p, 1, connectsDetection, StageNotSetUp, "No paired feed names the app's sign-in route.", next)
	}
	if len(f.signIns) == 1 {
		p.Question = "Do failed sign-ins on " + f.signIns[0].operation + " surge?"
	}
	var as []assessment
	var evaluated []time.Time
	var next string
	for _, si := range f.signIns {
		p.Inputs = append(p.Inputs, ProtectionInput{Name: "Sign-in route of feed " + si.feed, State: inputOK,
			Text: "The detector counts every attempt on " + si.operation + ". A 401 or 403 is a failed sign-in, and a 2xx answer " +
				"a successful one."})
		a := signInRuleAssessment(si)
		in := ProtectionInput{Name: "Failed sign-ins of feed " + si.feed, State: inputOK, Text: a.reason}
		switch {
		case a.state == EvidenceSufficient:
		case a.state == EvidenceLearning:
			in.State = inputMissing
			next = cmp.Or(next, importOlder)
		default:
			in.State = inputMissing
			next = cmp.Or(next, "Open the Coverage page and fix what it names for feed "+si.feed+".")
		}
		p.Inputs = append(p.Inputs, in)
		as = append(as, a)
		evaluated = append(evaluated, si.evaluatedAt)
		if c := si.lastCase; c != nil && (p.LastCase == nil || c.OpenedAt.After(p.LastCase.OpenedAt)) {
			p.LastCase = c
		}
	}
	a := worst(as...)
	p.Evidence, p.Reason = a.state, a.reason
	p.LastEvaluated = latest(evaluated...)
	if a.state == EvidenceSufficient {
		return staged(p, 1, connectsDetection, StageWorks, "", "")
	}
	if a.state == EvidenceLearning {
		p.StillWorks = "Until then, a surge of failed sign-ins opens no case."
	}
	return staged(p, 1, connectsDetection, StageMissingEvidence, a.reason, next)
}

// sessionStage is session investigation: the investigator follows the
// sessions that started during a sign-in surge, from the session records
// of the source that the evidence service binds to the feed's app. It
// needs the investigator, a bound source, and delivery marks that are
// current.
func sessionStage(f protectionFacts) Protection {
	p := Protection{ID: "sign_in_sessions", Name: "Session investigation", Intent: IntentObserve,
		Question: "Which sessions started during a sign-in surge, and what did they do?"}
	if state, missing, next, ok := sessionPrerequisites(f); !ok {
		return staged(p, 2, connectsSessions, state, missing, next)
	}
	state, missing, next := StageWorks, "", ""
	var marks, notes []string
	var checked []time.Time
	for _, src := range f.sources {
		in, st, miss, step := sourceDelivery(src)
		p.Inputs = append(p.Inputs, in)
		if s := src.source; s != nil && s.MarkReceivedAt != nil {
			checked = append(checked, *s.MarkReceivedAt)
		}
		if s := src.source; st == StageWorks && s.InterruptedAt != nil && f.now.Sub(*s.InterruptedAt) < sessionRunRecent {
			notes = append(notes, fmt.Sprintf("Session source %s started a new delivery run at %s, after a restart or a loss. "+
				"A case window across that time has partial session coverage.", s.Source, shortTime(*s.InterruptedAt)))
			p.Inputs = append(p.Inputs, ProtectionInput{Name: "Delivery runs of " + s.Source, State: inputMissing, Text: notes[len(notes)-1]})
		}
		if stageRank[st] > stageRank[state] {
			state, missing, next = st, miss, step
		}
		if st == StageWorks {
			marks = append(marks, src.source.Source)
		}
	}
	p.LastEvaluated = latest(checked...)
	if state == StageWorks {
		p.Reason = fmt.Sprintf("Session source %s delivers its session records, so the investigator can follow the sessions of a "+
			"sign-in case.", andList(marks))
		missing = strings.Join(notes, " ")
	}
	return staged(p, 2, connectsSessions, state, missing, next)
}

// sessionPrerequisites says why session investigation cannot run yet, with
// the state, what is missing and the next step. ok is true when it can.
func sessionPrerequisites(f protectionFacts) (state, missing, next string, ok bool) {
	switch {
	case len(f.signIns) == 0:
		return StageNotSetUp, "Failed sign-in detection is not set up, so no sign-in case opens.",
			"Set up failed sign-in detection first.", false
	case f.rulesOnly:
		return StageNotSetUp, "notifier.triage_mode is rules, so no investigator follows the sessions of a sign-in case.",
			"Set notifier.triage_mode to agent, so the investigator follows the sessions of a sign-in case.", false
	}
	return "", "", "", true
}

// sourceDelivery says how the session source of one sign-in feed stands:
// its input, its state, what is missing and the next step.
func sourceDelivery(src signInSource) (ProtectionInput, string, string, string) {
	in := ProtectionInput{Name: "Session source of " + src.service + " in " + src.environment, State: inputMissing}
	s := src.source
	switch {
	case s == nil:
		in.State, in.Text = inputUnknown, "The evidence service did not answer."
		return in, StageUnknown, fmt.Sprintf("The evidence service did not answer, so the detector cannot tell whether a session source "+
			"is bound to %s in %s.", src.service, src.environment), "Check that the evidence service answers, then reload this page."
	case !s.Bound:
		in.Text = "No session source is bound."
		return in, StageNotSetUp, fmt.Sprintf("No session source is bound to the sessions of %s in %s.", src.service, src.environment),
			fmt.Sprintf("In the evidence config, give the app's receipt source a sessions block for %s in %s. Then send its "+
				"session starts and requests to POST /v1/sessions.", src.service, src.environment)
	case s.Delivery == "current":
		in.State, in.Text = inputOK, fmt.Sprintf("Session source %s has delivered every session record through %s.", s.Source,
			shortTime(*s.DeliveredThrough))
		return in, StageWorks, "", ""
	case s.DeliveredThrough != nil:
		in.Text = fmt.Sprintf("Session source %s has delivered its session records only through %s.", s.Source,
			shortTime(*s.DeliveredThrough))
		return in, StageMissingEvidence, in.Text + " A new sign-in case would have partial session coverage.",
			"Check that the app still sends its session records and a delivery mark every minute."
	}
	in.Text = fmt.Sprintf("Session source %s has sent no delivery mark.", s.Source)
	return in, StageMissingEvidence, in.Text + " Without one, missing session records cannot be told from zero sessions.",
		"Send a delivery mark with delivered_from and delivered_through at least once a minute."
}

// impactStage is impact assessment: what the app returned to the sessions
// of a sign-in surge. Distinct records need record refs on the session
// requests; row counts alone give rows with an unknown distinct count.
func impactStage(f protectionFacts) Protection {
	p := Protection{ID: "sign_in_impact", Name: "Impact assessment", Intent: IntentObserve,
		Question: "Which records did the sessions of a sign-in surge receive?"}
	if state, missing, next, ok := sessionPrerequisites(f); !ok {
		if state == StageNotSetUp && len(f.signIns) > 0 {
			missing, next = "Session investigation is not set up.", "Set up session investigation first."
		}
		return staged(p, 3, connectsImpact, state, missing, next)
	}
	state, missing, next := StageWorks, "", ""
	var listed []string
	var latestAt []time.Time
	for _, src := range f.sources {
		in, st, miss, step := sourceRecords(src)
		p.Inputs = append(p.Inputs, in)
		if s := src.source; s != nil && s.LatestRequestAt != nil {
			latestAt = append(latestAt, *s.LatestRequestAt)
		}
		if stageRank[st] > stageRank[state] {
			state, missing, next = st, miss, step
		}
		if st == StageWorks {
			listed = append(listed, in.Text)
		}
	}
	p.LastEvaluated = latest(latestAt...)
	if state == StageWorks {
		p.Reason = strings.Join(listed, " ")
	}
	if state == StageMissingEvidence && strings.Contains(missing, "listed no record refs") {
		p.StillWorks = "The impact still shows the rows that each session received, with an unknown distinct count."
	}
	return staged(p, 3, connectsImpact, state, missing, next)
}

// sourceRecords says whether the newest session requests of one sign-in
// feed's source listed their records.
func sourceRecords(src signInSource) (ProtectionInput, string, string, string) {
	in := ProtectionInput{Name: "Record refs of " + src.service + " in " + src.environment, State: inputMissing}
	s := src.source
	switch {
	case s == nil:
		in.State, in.Text = inputUnknown, "The evidence service did not answer."
		return in, StageUnknown, "The evidence service did not answer, so the detector cannot tell whether session requests list " +
			"their records.", "Check that the evidence service answers, then reload this page."
	case !s.Bound:
		in.Text = "No session source is bound."
		return in, StageNotSetUp, "Session investigation is not set up.", "Set up session investigation first."
	case s.Requests == 0:
		in.Text = "No session request has arrived yet."
		missing := fmt.Sprintf("No session request of %s has arrived yet, so the detector cannot tell whether requests list their "+
			"records.", s.Source)
		return in, StageMissingEvidence, missing, "Send each request that names a session to POST /v1/sessions, with its " +
			"row_count and its record_refs."
	case s.WithRecordRefs < s.Requests:
		in.Text = fmt.Sprintf("%s of the newest %s listed no record refs.", thousands(s.Requests-s.WithRecordRefs),
			countOf(s.Requests, "session request"))
		return in, StageMissingEvidence, in.Text + " For those, the impact shows rows, not distinct records.",
			"Send record_refs with every session request that returns records."
	}
	in.State = inputOK
	in.Text = fmt.Sprintf("All %s of %s listed their record refs.", countOf(s.Requests, "newest session request"), s.Source)
	if s.Requests == 1 {
		in.Text = fmt.Sprintf("The newest session request of %s listed its record refs.", s.Source)
	}
	return in, StageWorks, "", ""
}

// containmentStage is assisted containment of a session: a person approves
// ending the session in a sign-in case, the responder Sprite carries it
// out through the application's private route, and the detector checks the
// effect in the paired feed. On an application with account_reset, the
// case offers to end every session of the account and require a password
// reset instead, and the detector needs the account in the feed to check it.
// It never acts alone, so its intent is observe.
func containmentStage(f protectionFacts) Protection {
	p := Protection{ID: "invalidate_session", Name: "End sessions on approval", Intent: IntentObserve,
		Question: "Can a person end a session from a sign-in case, and see that it ended?"}
	if c := f.lastSessionAction; c != nil {
		label := "Last ended session"
		if c.Kind == actionsig.KindResetAccount {
			label = "Last account reset"
		}
		p.LastAction = &ProtectionAction{CaseID: cases.CaseID(c.IncidentID), State: string(c.State), Text: actionText(*c),
			FinishedAt: c.FinishedAt, Label: label}
		p.LastEvaluated = optionalTime(c.FinishedAt)
	}
	var apps []config.ContainmentApp
	resets := false
	for _, a := range f.containment.Apps {
		if a.Sessions {
			apps = append(apps, a)
			resets = resets || a.AccountReset
		}
	}
	if resets {
		p.Question = "Can a person end every session of an account and require a password reset from a sign-in case, and see the effect?"
	}
	switch {
	case !f.containment.Enabled():
		return staged(p, 4, connectsContainment, StageNotSetUp, "Containment is off, so a sign-in case only recommends a review.",
			"Turn on containment with nightwatch setup -containment.")
	case len(apps) == 0:
		return staged(p, 4, connectsContainment, StageNotSetUp,
			"The containment section lists no application with sessions set to true.",
			"Set sessions to true for the application in the containment section of the detector config.")
	}
	p.Inputs = []ProtectionInput{{Name: "Responder Sprite", State: inputOK, Text: "The detector can wake the responder."}}
	if !f.responder {
		p.Inputs[0] = ProtectionInput{Name: "Responder Sprite", State: inputMissing, Text: "The detector has no responder to wake."}
		return staged(p, 4, connectsContainment, StageNotSetUp, "No responder Sprite is configured, so the detector cannot end a session "+
			"that a person approved.", "Rerun nightwatch setup -containment to create the responder Sprite.")
	}
	var ready, missing, uncounted []string
	for _, a := range apps {
		in := ProtectionInput{Name: "Sessions of " + a.Name, State: inputOK}
		switch prefix := f.prefixes[a.Feed]; {
		case a.Feed == "":
			in.State, in.Text = inputMissing, "No paired feed names the sessions of this application."
		case prefix == "":
			in.State, in.Text = inputMissing, "Feed "+a.Feed+" names no session_prefix in its sign_in section, so no session matches."
		case a.AccountReset:
			in.Text = "A sign-in case of feed " + a.Feed + " can name a session whose ref starts with " + prefix + ". The case offers " +
				"to end every session of its account and require a password reset."
		default:
			in.Text = "A sign-in case of feed " + a.Feed + " can name a session whose ref starts with " + prefix + "."
		}
		if in.State == inputOK {
			ready = append(ready, a.Name)
		} else {
			missing = append(missing, a.Name)
		}
		p.Inputs = append(p.Inputs, in)
		if a.AccountReset && in.State == inputOK {
			acct := ProtectionInput{Name: "Accounts in feed " + a.Feed, State: inputOK,
				Text: "The feed names the account of each sign-in and session request, so the detector can count the effect of a reset."}
			if !f.accounts[a.Feed] {
				acct.State, acct.Text = inputMissing, "The mapping of feed "+a.Feed+" names no account, so the detector cannot count the "+
					"effect of a reset."
				uncounted = append(uncounted, a.Name)
			}
			p.Inputs = append(p.Inputs, acct)
		}
	}
	if len(missing) > 0 {
		if len(ready) > 0 {
			p.StillWorks = "A sign-in case can still offer to end a session of " + andList(ready) + "."
		}
		return staged(p, 4, connectsContainment, StageMissingEvidence, fmt.Sprintf("No sign-in case can name a session of %s.",
			andList(missing)), "Name the session_prefix in the sign_in section of the application's paired feed.")
	}
	_, _, _, ok := sessionPrerequisites(f)
	switch {
	case ok && slices.ContainsFunc(f.sources, func(s signInSource) bool { return s.source != nil && s.source.Bound }):
	case ok && slices.ContainsFunc(f.sources, func(s signInSource) bool { return s.source == nil }):
		return staged(p, 4, connectsContainment, StageUnknown, "The evidence service did not answer, so the detector cannot tell "+
			"whether a sign-in case can name a session to end.", "Check that the evidence service answers, then reload this page.")
	default:
		return staged(p, 4, connectsContainment, StageMissingEvidence, "No sign-in case can name a session to end, "+
			"because session investigation is not set up.", "Set up session investigation first.")
	}
	if len(uncounted) > 0 {
		p.StillWorks = "A person can still approve the reset, and the case shows the application's answer."
		return staged(p, 4, connectsContainment, StageMissingEvidence, fmt.Sprintf("The detector cannot count the effect of a reset "+
			"on %s, because the mapping of its feed names no account.", andList(uncounted)),
			"Add a trusted tenant_ref field with the account to the mapping of the application's feed, and pair the feed again.")
	}
	action := "ending a session"
	if resets {
		action = "ending every session of an account and requiring a password reset"
	}
	p.Reason = fmt.Sprintf("A person can approve %s in a sign-in case. The detector checks the effect in the paired feed of %s.", action,
		andList(ready))
	return staged(p, 4, connectsContainment, StageWorks, "", "")
}

// actionText says how a containment action ended, in fixed words.
func actionText(c cases.Containment) string {
	switch {
	case c.State == cases.ContainmentDone && c.Outcome != "":
		outcome, ok := cases.OutcomeWord(c.Outcome)
		if !ok {
			outcome = strings.ReplaceAll(c.Outcome, "_", " ")
		}
		return "The application accepted it: " + outcome + "."
	case c.State == cases.ContainmentDone:
		return "The application accepted it."
	case c.ErrorCode != "":
		return "It failed: " + strings.ReplaceAll(c.ErrorCode, "_", " ") + "."
	}
	return "It failed."
}

// sessionSourceOf asks the evidence service for the health of the session
// source of a sign-in feed's app. The source is nil when the service did
// not answer.
func (w *Detector) sessionSourceOf(ctx context.Context, cfg config.Feed) signInSource {
	src := signInSource{feed: cfg.Name, service: cfg.FlyApp, environment: cfg.Environment}
	ctx, cancel := context.WithTimeout(ctx, protectionEvidenceTimeout)
	defer cancel()
	s, err := w.evidence.SessionSource(ctx, cfg.FlyApp, cfg.Environment)
	if err != nil {
		w.log.Warn("the evidence service did not answer about the session source", "feed", cfg.Name, "err", err)
		return src
	}
	src.source = &s
	return src
}
