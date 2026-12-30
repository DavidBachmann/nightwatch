package detector

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/feed"
)

// currentSource is the health of the demo app's session source while it
// delivers: its newest mark 20 seconds old, and its three newest session
// requests all with record refs.
func currentSource(now time.Time) *client.SessionSource {
	at := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	return &client.SessionSource{Service: demoApp, Environment: "production", Bound: true, Source: "demo-app", Delivery: "current",
		DeliveredThrough: at(20 * time.Second), MarkReceivedAt: at(20 * time.Second), RunFrom: at(2 * time.Hour), Requests: 3,
		WithRecordRefs: 3, LatestRequestAt: at(30 * time.Second), CheckedAt: now}
}

// With a feed that names a sign-in operation, a bound session source that
// delivers, record refs on its requests and containment that lists the
// demo app's sessions, the four sign-in stages work. The first stage
// keeps the row of failed sign-ins and its last case, and the last one
// keeps the row that ends a session.
func TestSignInProtectionStages(t *testing.T) {
	s := signInViewCase(t, signInVerified)
	s.harness.evidence.setSessionSource(currentSource(s.clock.Now()))
	r, _ := s.protectionJSON()
	if r.Sections[0].ID != "sign_in" || r.Sections[0].Title != "Sign-in protection" {
		t.Fatalf("first section = %s %q, want the sign-in stages", r.Sections[0].ID, r.Sections[0].Title)
	}
	var ids []string
	for i, p := range r.Sections[0].Protections {
		ids = append(ids, p.ID)
		if p.Stage == nil || p.Stage.Step != i+1 || p.Stage.State != StageWorks || p.Stage.Missing != "" || p.Stage.NextStep != "" ||
			p.Evidence != EvidenceSufficient || len(p.ImprovesWith) != 0 {
			t.Errorf("stage %d = %+v, stage %+v", i+1, p, p.Stage)
		}
	}
	if want := []string{"sign_in_failures", "sign_in_sessions", "sign_in_impact", "invalidate_session"}; !slices.Equal(ids, want) {
		t.Errorf("stages = %q, want %q", ids, want)
	}
	p := findProtection(t, r, "sign_in_failures")
	if p.Intent != IntentPage || !p.CanPage || p.LastCase == nil || p.LastCase.CaseID != "NW-42" ||
		p.LastCase.Title != "Possible account takeover after a sign-in surge" ||
		p.Question != "Do failed sign-ins on POST /auth/login surge?" ||
		!strings.Contains(p.Reason, "compares the failed sign-ins of each window with 7 ordinary earlier windows") || p.LastEvaluated == nil ||
		p.Stage.Connects != connectsDetection {
		t.Errorf("detection = %+v", p)
	}
	sess := findProtection(t, r, "sign_in_sessions")
	if sess.Intent != IntentObserve || sess.LastEvaluated == nil || !sess.LastEvaluated.Equal(s.clock.Now().Add(-20*time.Second)) ||
		!strings.Contains(sess.Reason, "Session source demo-app delivers its session records") {
		t.Errorf("sessions = %+v", sess)
	}
	impact := findProtection(t, r, "sign_in_impact")
	if !strings.Contains(impact.Reason, "All 3 newest session requests of demo-app listed their record refs.") ||
		impact.LastEvaluated == nil || !impact.LastEvaluated.Equal(s.clock.Now().Add(-30*time.Second)) {
		t.Errorf("impact = %+v", impact)
	}
	inv := findProtection(t, r, "invalidate_session")
	if inv.Intent != IntentObserve || inv.CanPage || inv.Name != "End sessions on approval" || inv.LastAction != nil ||
		!strings.Contains(inv.Reason, "paired feed of Demo analytics API") || inv.LastEvaluated != nil {
		t.Errorf("containment = %+v", inv)
	}
	_, cookie := s.signIn("")
	_, page := s.sessionPage("/protection", cookie)
	for _, want := range []string{`<section id="section-sign_in" class="prot-section prot-stages"`,
		`id="protection-sign_in_failures" class="prot prot-stage" data-protection-id="sign_in_failures" data-intent="page" ` +
			`data-evidence="sufficient" data-stage="1" data-stage-state="works" data-next="false">`,
		`id="protection-invalidate_session"`, `data-stage="4" data-stage-state="works"`,
		`<p id="stages-summary" class="stages-summary">4 of 4 stages work. Each stage needs the ones before it.</p>`,
		`id="protection-sign_in_failures-last-case"><a class="ref" href="/cases/NW-42">NW-42</a>`,
		`<span id="protection-sign_in_sessions-missing">Nothing is missing.</span>`,
		`<span id="protection-sign_in_impact-next" class="stage-next">Nothing to do.</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("protection page lacks %s", want)
		}
	}
	if strings.Index(page, `id="section-sign_in"`) > strings.Index(page, `id="section-access"`) {
		t.Error("the sign-in stages do not lead the page")
	}
	for _, p := range r.Sections[0].Protections {
		requireNoCredentialWords(t, "stage "+p.ID, p.Name, p.Question, p.Reason, p.Stage.Connects)
	}
}

// After a person approved ending a session and the application accepted
// it, the containment stage names the last ended session and its time.
func TestSignInProtectionLastInvalidation(t *testing.T) {
	s := signInViewCase(t, signInInvalidated)
	s.harness.evidence.setSessionSource(currentSource(s.clock.Now()))
	r, _ := s.protectionJSON()
	inv := findProtection(t, r, "invalidate_session")
	a := inv.LastAction
	if a == nil || a.CaseID != "NW-42" || a.State != "done" || a.Text != "The application accepted it: ended." ||
		inv.LastEvaluated == nil || !inv.LastEvaluated.Equal(a.FinishedAt) {
		t.Fatalf("containment = %+v, last action %+v", inv, a)
	}
	_, cookie := s.signIn("")
	_, page := s.sessionPage("/protection", cookie)
	want := `<dt>Last ended session</dt><dd id="protection-invalidate_session-last-action" data-state="done">` +
		`<a class="ref" href="/cases/NW-42">NW-42</a>, ended <span class="data">` + shortTime(a.FinishedAt) +
		`</span>. The application accepted it: ended.</dd>`
	if !strings.Contains(page, want) {
		t.Errorf("protection page lacks %s", want)
	}
}

var stageNow = time.Date(2026, 12, 29, 20, 0, 0, 0, time.UTC)

// stageFacts are the facts of an installation with a ready sign-in rule,
// the investigator on, the session source src, and containment of the
// demo app's sessions with a responder and a session prefix.
func stageFacts(src *client.SessionSource) protectionFacts {
	receiving := FeedCoverage{Name: "api", State: string(feed.StateReceiving)}
	return protectionFacts{route: "primary", now: stageNow, feeds: []protectionFeed{{coverage: receiving}},
		signIns: []protectionSignIn{{feed: "api", operation: signInOp, coverage: receiving, evaluated: true, ordinary: 7, median: 1,
			threshold: 500}},
		sources:     []signInSource{{feed: "api", service: demoApp, environment: "production", source: src}},
		containment: config.Containment{Apps: []config.ContainmentApp{{App: demoApp, Name: "Demo", Feed: "api", Sessions: true}}},
		responder:   true, prefixes: map[string]string{"api": "sess-"}}
}

// stageRows returns each sign-in stage of f by its ID.
func stageRows(f protectionFacts) map[string]Protection {
	out := map[string]Protection{}
	for _, eval := range []func(protectionFacts) Protection{signInDetectionStage, sessionStage, impactStage, containmentStage} {
		p := finish(eval(f))
		out[p.ID] = p
	}
	return out
}

// Each stage says its state, what is missing and the one next step, from
// the facts alone. A stage that nobody set up is off, so the summary
// never counts it as needing evidence.
func TestSignInStageStates(t *testing.T) {
	ptr := func(t time.Time) *time.Time { return &t }
	behind := currentSource(stageNow)
	behind.Delivery, behind.DeliveredThrough = "behind", ptr(stageNow.Add(-10*time.Minute))
	silent := currentSource(stageNow)
	silent.Delivery, silent.DeliveredThrough, silent.MarkReceivedAt, silent.RunFrom = "silent", nil, nil, nil
	restarted := currentSource(stageNow)
	restarted.InterruptedAt = ptr(stageNow.Add(-2 * time.Hour))
	oldRestart := currentSource(stageNow)
	oldRestart.InterruptedAt = ptr(stageNow.Add(-30 * time.Hour))
	unlisted := currentSource(stageNow)
	unlisted.Requests, unlisted.WithRecordRefs = 1200, 400
	quiet := currentSource(stageNow)
	quiet.Requests, quiet.WithRecordRefs, quiet.LatestRequestAt = 0, 0, nil
	unbound := &client.SessionSource{Service: demoApp, Environment: "production"}

	noSignIn := stageFacts(nil)
	noSignIn.signIns, noSignIn.sources = nil, nil
	noFeed := noSignIn
	noFeed.feeds = nil
	rules := stageFacts(currentSource(stageNow))
	rules.rulesOnly = true
	learning := stageFacts(currentSource(stageNow))
	learning.signIns = []protectionSignIn{learning.signIns[0]}
	learning.signIns[0].learning, learning.signIns[0].ordinary = true, 2
	impaired := stageFacts(currentSource(stageNow))
	impaired.signIns = []protectionSignIn{impaired.signIns[0]}
	impaired.signIns[0].coverage = FeedCoverage{Name: "api", State: string(feed.StateImpaired)}
	off := stageFacts(currentSource(stageNow))
	off.containment = config.Containment{}
	noResponder := stageFacts(currentSource(stageNow))
	noResponder.responder = false
	noPrefix := stageFacts(currentSource(stageNow))
	noPrefix.prefixes = nil

	type want struct{ state, missing, next string }
	for name, tc := range map[string]struct {
		f    protectionFacts
		id   string
		want want
	}{
		"no feed": {noFeed, "sign_in_failures", want{StageNotSetUp, "No paired feed names the app's sign-in route.", pairFeed}},
		"no sign-in route": {noSignIn, "sign_in_failures", want{StageNotSetUp, "sign-in route",
			`sign_in section of feed api, such as "operation": "POST /auth/login".`}},
		"learning": {learning, "sign_in_failures", want{StageMissingEvidence, "has 2 of the 3 ordinary earlier windows", importOlder}},
		"impaired": {impaired, "sign_in_failures", want{StageMissingEvidence, "Feed api is impaired",
			"Open the Coverage page and fix what it names for feed api."}},
		"sessions, no rule": {noSignIn, "sign_in_sessions", want{StageNotSetUp, "no sign-in case opens", "Set up failed sign-in detection first."}},
		"rules only":        {rules, "sign_in_sessions", want{StageNotSetUp, "notifier.triage_mode is rules", "Set notifier.triage_mode to agent"}},
		"evidence down": {stageFacts(nil), "sign_in_sessions", want{StageUnknown, "The evidence service did not answer",
			"Check that the evidence service answers"}},
		"not bound": {stageFacts(unbound), "sign_in_sessions", want{StageNotSetUp,
			"No session source is bound to the sessions of " + demoApp + " in production.", "sessions block for " + demoApp + " in production"}},
		"silent": {stageFacts(silent), "sign_in_sessions", want{StageMissingEvidence, "Session source demo-app has sent no delivery mark.",
			"Send a delivery mark"}},
		"behind": {stageFacts(behind), "sign_in_sessions", want{StageMissingEvidence, "only through 29 Dec 19:50 UTC",
			"still sends its session records"}},
		"restarted":          {stageFacts(restarted), "sign_in_sessions", want{StageWorks, "started a new delivery run at 29 Dec 18:00 UTC", ""}},
		"restarted long ago": {stageFacts(oldRestart), "sign_in_sessions", want{StageWorks, "", ""}},
		"impact, not bound": {stageFacts(unbound), "sign_in_impact", want{StageNotSetUp, "Session investigation is not set up.",
			"Set up session investigation first."}},
		"impact, rules": {rules, "sign_in_impact", want{StageNotSetUp, "Session investigation is not set up.", "Set up session investigation first."}},
		"impact, down": {stageFacts(nil), "sign_in_impact", want{StageUnknown, "cannot tell whether session requests list their records",
			"Check that the evidence service answers"}},
		"no requests": {stageFacts(quiet), "sign_in_impact", want{StageMissingEvidence, "No session request of demo-app has arrived yet",
			"row_count and its record_refs"}},
		"rows only": {stageFacts(unlisted), "sign_in_impact", want{StageMissingEvidence,
			"800 of the newest 1,200 session requests listed no record refs.", "Send record_refs with every session request"}},
		"containment off": {off, "invalidate_session", want{StageNotSetUp, "Containment is off", "nightwatch setup -containment"}},
		"no responder": {noResponder, "invalidate_session", want{StageNotSetUp, "No responder Sprite is configured",
			"create the responder Sprite"}},
		"no prefix": {noPrefix, "invalidate_session", want{StageMissingEvidence, "No sign-in case can name a session of Demo.",
			"Name the session_prefix"}},
		"no investigation": {stageFacts(unbound), "invalidate_session", want{StageMissingEvidence,
			"because session investigation is not set up", "Set up session investigation first."}},
		"containment, down": {stageFacts(nil), "invalidate_session", want{StageUnknown, "cannot tell whether a sign-in case can name a session",
			"Check that the evidence service answers"}},
	} {
		p := stageRows(tc.f)[tc.id]
		st := p.Stage
		if st == nil || st.State != tc.want.state || (tc.want.missing == "") != (st.Missing == "") || !strings.Contains(st.Missing, tc.want.missing) ||
			(tc.want.next == "") != (st.NextStep == "") || !strings.Contains(st.NextStep, tc.want.next) {
			t.Errorf("%s: stage = %+v", name, st)
			continue
		}
		switch st.State {
		case StageNotSetUp:
			if p.Intent != IntentOff || p.Evidence != EvidenceUnavailable || p.CanPage {
				t.Errorf("%s: a stage that is not set up = %+v", name, p)
			}
		case StageUnknown:
			if p.Evidence != EvidenceUnknown {
				t.Errorf("%s: evidence = %s, want unknown", name, p.Evidence)
			}
		case StageMissingEvidence:
			if p.Evidence == EvidenceSufficient || !slices.Equal(p.ImprovesWith, []string{st.NextStep}) {
				t.Errorf("%s: a stage with missing evidence = %+v", name, p)
			}
		}
	}
	if p := stageRows(learning)["sign_in_failures"]; p.Evidence != EvidenceLearning || p.StillWorks == "" {
		t.Errorf("learning detection = %+v, want learning evidence", p)
	}
	if p := stageRows(stageFacts(unlisted))["sign_in_impact"]; !strings.Contains(p.StillWorks, "rows that each session received") {
		t.Errorf("rows-only impact = %+v, want what still works", p)
	}
	bare := noFeed
	bare.containment = config.Containment{}
	for _, p := range stageRows(bare) {
		if p.Intent != IntentOff {
			t.Errorf("without a feed or containment, stage %s = %+v, want off", p.ID, p)
		}
	}
}

// With account_reset, the containment stage says that a case ends every
// session of the account and requires a password reset. It works only
// when the feed names accounts, because only then can the detector count
// the effect. Its last action names the kind.
func TestSignInStageAccountReset(t *testing.T) {
	f := stageFacts(currentSource(stageNow))
	f.containment.Apps[0].AccountReset = true
	f.accounts = map[string]bool{"api": true}
	p := stageRows(f)["invalidate_session"]
	if p.Stage == nil || p.Stage.State != StageWorks || !strings.Contains(p.Question, "require a password reset") ||
		!strings.Contains(p.Reason, "ending every session of an account and requiring a password reset") {
		t.Fatalf("stage with the reset = %+v", p)
	}
	if i := slices.IndexFunc(p.Inputs, func(in ProtectionInput) bool { return in.Name == "Accounts in feed api" }); i < 0 ||
		p.Inputs[i].State != inputOK {
		t.Errorf("inputs = %+v, want the accounts of feed api", p.Inputs)
	}

	f.accounts = map[string]bool{}
	p = stageRows(f)["invalidate_session"]
	if p.Stage == nil || p.Stage.State != StageMissingEvidence || !strings.Contains(p.Stage.Missing, "cannot count the effect of a reset on Demo") ||
		!strings.Contains(p.Stage.NextStep, "tenant_ref") || p.StillWorks == "" {
		t.Errorf("stage without accounts in the feed = %+v", p.Stage)
	}

	f.lastSessionAction = &cases.Containment{IncidentID: 42, Kind: actionsig.KindResetAccount, State: cases.ContainmentDone,
		Outcome: actionsig.OutcomeReset, FinishedAt: stageNow}
	if a := stageRows(f)["invalidate_session"].LastAction; a == nil || a.Label != "Last account reset" ||
		a.Text != "The application accepted it: all sessions ended and a password reset required." {
		t.Errorf("last action = %+v", a)
	}
	f.lastSessionAction.Kind, f.lastSessionAction.Outcome = actionsig.KindInvalidateSession, actionsig.OutcomeInvalidated
	if a := stageRows(f)["invalidate_session"].LastAction; a == nil || a.Label != "Last ended session" {
		t.Errorf("last action of an invalidation = %+v", a)
	}
}

// The page marks the first stage that does not work as next, and its
// summary says so. The stages span the page, so the columns keep their
// sections.
func TestSignInStagesPage(t *testing.T) {
	f := stageFacts(&client.SessionSource{Service: demoApp, Environment: "production"})
	page := newProtectionPage(protections(f), "")
	sv := page.Stages
	if sv == nil || len(sv.Rows) != 4 || sv.Summary != "1 of 4 stages work. Next: session investigation." {
		t.Fatalf("stages = %+v", sv)
	}
	for i, r := range sv.Rows {
		if r.Next != (i == 1) || r.TimeLabel != "Last checked" {
			t.Errorf("row %d: next %v, time label %q", i+1, r.Next, r.TimeLabel)
		}
	}
	if r := sv.Rows[1]; r.StagePill.Label != "Not set up" || r.MissingText != r.Stage.Missing || r.NextText != r.Stage.NextStep {
		t.Errorf("session row = %+v", r)
	}
	if r := sv.Rows[0]; r.MissingText != "Nothing is missing." || r.NextText != "Nothing to do." || r.StagePill.Label != "Works" {
		t.Errorf("detection row = %+v", r)
	}
	for _, col := range page.Columns {
		for _, s := range col {
			if s.ID == stageSection {
				t.Error("the stages sit in a column too")
			}
		}
	}
	if got := len(page.Columns[0]); got != splitAfter {
		t.Errorf("first column holds %d sections, want %d", got, splitAfter)
	}
}
