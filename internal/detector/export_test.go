package detector

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// CaptureRunForReplay captures a real run of the detector through every stage
// into a new directory, for the replay tests of package detector_test,
// which can import the replay package. The run plants a marker that holds
// "zq" in each operator-only value that a test can set: the name of the
// live section, the Sprite names, the delivery destination, the case link
// base, the model ID, the model's summary, and the name and reason of the
// operator who acknowledges and resolves the case. planted lists the
// markers that the capture holds, and private the other operator-only
// strings of the harness.
func CaptureRunForReplay(t *testing.T) (dir string, planted, private []string) {
	t.Helper()
	const (
		liveName    = "Zq live key zq"
		invSprite   = "zq-investigator-zq"
		notifSprite = "zq-notifier-zq"
		destination = "zq-destination-zq"
		linkBase    = "https://zq-links.example/cases"
		model       = "zqmodel/zq-model-zq"
		summary     = "zq summary of the model zq"
		actor       = "dana.zq@ops.example"
		reason      = "zq reason of the operator zq"
	)
	p := newPagingHarness(t, []string{recordsRoute}, func(c *config.Config) {
		withLive(c)
		c.Live.DisplayName = liveName
		c.Investigator.Sprite, c.Notifier.Sprite = invSprite, notifSprite
		c.Notifier.Destination, c.Notifier.CaseLinkBase = destination, linkBase
	})
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 640, hourAt(7), time.Minute, unsigned)
	dir = filepath.Join(t.TempDir(), "capture")
	r := startCaptureRun(t, p, ctx, dir)

	p.clock.Advance(time.Second)
	r.step()
	p.evaluateAt(afterWindow(hourAt(7)))
	id := p.caseAt(hourAt(7)).Incident.ID
	r.step()
	if _, _, err := p.w.acknowledge(ctx, id, actor); err != nil {
		t.Fatal(err)
	}
	p.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		res := p.ev.investigate(job)
		res.ResponseModel, res.Usage.Model = model, model
		if res.Report != nil {
			res.Report.Summary = summary
		}
		p.clock.Advance(3 * time.Second)
		r.step()
		json.NewEncoder(w).Encode(res)
	})
	p.clock.Advance(3 * time.Second)
	p.dispatch()
	r.step()
	p.clock.Set(afterWindow(hourAt(7)).Add(2 * time.Minute))
	p.dispatch()
	p.w.deliverDue(ctx)
	r.step()
	if _, err := p.w.resolve(ctx, id, actor, reason); err != nil {
		t.Fatal(err)
	}
	for r.step() {
	}
	r.wait(t)
	r.requireCaptureClean(t, dir)
	planted = []string{liveName, invSprite, destination, model, summary, actor, reason}
	// The notifier Sprite shows only while a page goes out, and the case
	// link base only in a page, so this capture holds neither.
	private = []string{notifSprite, linkBase, operatorToken, feedPassword, spritesToken, evidenceToken, auditToken, demoApp, vendorCred,
		recordsRoute, demoRecordsOp, cred.CredentialRef, cred.IntegrationRef}
	return dir, planted, private
}

// The routes of the sign-in run, as the detector names its operations.
const (
	SignInLoginOp   = signInOp
	SignInAccountOp = "GET " + accountRoute
	SignInExportOp  = "GET " + customersExport
	VendorRecordsOp = demoRecordsOp
)

// CaptureSignInRunForReplay captures a real sign-in case of the detector into
// a new directory: ordinary sign-ins, a surge of failed ones, the
// investigator listing the sessions of the case window, then following
// three of them, and its report, which names the session that exported
// 847 records through an operation new for its account. An operator
// acknowledges and resolves the case. planted and private are as for
// CaptureRunForReplay; private also holds every route of the app.
func CaptureSignInRunForReplay(t *testing.T) (dir string, planted, private []string) {
	t.Helper()
	return captureSignInRun(t, true)
}

// CaptureSignInReviewForReplay is CaptureSignInRunForReplay without the
// resolution: the case ends awaiting human review, with its page accepted.
func CaptureSignInReviewForReplay(t *testing.T) (dir string, planted, private []string) {
	t.Helper()
	return captureSignInRun(t, false)
}

func captureSignInRun(t *testing.T, resolve bool) (dir string, planted, private []string) {
	t.Helper()
	const (
		liveName    = "Zq sign-in key zq"
		invSprite   = "zq-signin-investigator-zq"
		notifSprite = "zq-signin-notifier-zq"
		destination = "zq-signin-destination-zq"
		model       = "zqmodel/zq-signin-model-zq"
		actor       = "kim.zq@ops.example"
		reason      = "zq sign-in reason of the operator zq"
	)
	s := newSignInHarnessWith(t, func(c *config.Config) {
		c.Live.DisplayName = liveName
		c.Investigator.Sprite, c.Notifier.Sprite = invSprite, notifSprite
		c.Notifier.Destination = destination
	})
	h := s.harness
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 70)
	s.burst(atMinute(70), time.Minute, 2844, 3)
	s.load(s.keyReads(atMinute(70)))
	s.evaluateAt(atMinute(70))
	dir = filepath.Join(t.TempDir(), "capture")
	r := startCaptureOf(t, s.w, ctx, dir)
	r.step()

	s.evaluateThrough(atMinute(72))
	incs := s.baselineCases()
	if len(incs) != 1 {
		t.Fatalf("cases = %+v, want the sign-in case", incs)
	}
	id := incs[0].ID
	r.step()
	if _, _, err := s.w.acknowledge(ctx, id, actor); err != nil {
		t.Fatal(err)
	}
	r.step()

	rows := signInRows()
	start := h.clock.Now()
	for i := range rows {
		rows[i].CollectedAt = start.Add(time.Duration(2+i) * time.Second)
	}
	result := signInAnswer(investigator.StatusReported, signInModelReport(t))
	result["response_model"] = model
	result["usage"].(map[string]any)["model"] = model
	respond := answer(result)
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, req *http.Request) {
		h.evidence.setRows(rows[:2])
		h.clock.Set(start.Add(5 * time.Second))
		r.step()
		h.clock.Set(start.Add(8 * time.Second))
		r.step()
		h.evidence.setRows(rows)
		h.clock.Set(start.Add(11 * time.Second))
		r.step()
		h.clock.Set(start.Add(14 * time.Second))
		r.step()
		respond(n, job, w, req)
	})
	h.dispatch()
	r.step()
	h.w.deliverDue(ctx)
	h.clock.Advance(3 * time.Second)
	r.step()
	h.clock.Advance(20 * time.Second)
	r.step()
	planted = []string{liveName, invSprite, destination, model, actor}
	if resolve {
		if _, err := s.w.resolve(ctx, id, actor, reason); err != nil {
			t.Fatal(err)
		}
		planted = append(planted, reason)
	}
	for r.step() {
	}
	r.wait(t)
	r.requireCaptureClean(t, dir)
	private = []string{notifSprite, operatorToken, feedPassword, spritesToken, evidenceToken, auditToken, demoApp, vendorCred,
		recordsRoute, demoRecordsOp, signInRoute, accountRoute, customersExport, revokedCred, "anthropic/claude-opus-5.5", "fly-iad",
		"signin-16", "request_ref", "region_ref"}
	return dir, planted, private
}

// The states of a session containment that CaptureSessionContainmentForReplay
// shows, by their names in pages.
var SessionContainmentStates = []string{ContainmentProposed, ContainmentApproved, ContainmentDone, EffectVerified}

// OperatorPaths are the pages and JSON answers of the operator listener
// that CaptureSessionContainmentForReplay saves in each state.
var OperatorPaths = []string{"/", "/live", "/live.json", "/cases", "/cases/NW-42", "/cases/NW-42/live.json", "/coverage", "/protection",
	"/protection.json"}

// CaptureSessionContainmentForReplay captures a real sign-in case whose
// containment passes through every state: the detector proposes to end the
// export session, an operator approves it, the application accepts it,
// and the detector's own count verifies the effect. pages holds the visible
// text of the operator's case page in each state of
// SessionContainmentStates. answers holds the body of each path of
// OperatorPaths in each state, under the state, a space and the path.
// The first page goes out only after the effect, so the capture follows
// the containment to its end.
func CaptureSessionContainmentForReplay(t *testing.T) (dir string, pages, answers map[string]string) {
	t.Helper()
	s := newSignInHarness(t)
	s.w.containment = sessionContainment(demoApp)
	f := &fakeResponder{}
	s.w.responder = f
	h := s.harness
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 70)
	s.burst(atMinute(70), time.Minute, 2844, 3)
	s.load(s.keyReads(atMinute(70)))
	s.evaluateAt(atMinute(70))
	dir = filepath.Join(t.TempDir(), "capture")
	r := startCaptureOf(t, s.w, ctx, dir)
	r.step()

	s.evaluateThrough(atMinute(72))
	if incs := s.baselineCases(); len(incs) != 1 || incs[0].CaseID() != "NW-42" {
		t.Fatalf("cases = %+v, want the sign-in case NW-42", incs)
	}
	r.step()
	rows := signInRows()
	start := h.clock.Now()
	for i := range rows {
		rows[i].CollectedAt = start.Add(time.Duration(2+i) * time.Second)
	}
	h.evidence.setRows(rows)
	respond := answer(signInAnswer(investigator.StatusReported, signInModelReport(t)))
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, req *http.Request) {
		h.clock.Set(start.Add(9 * time.Second))
		respond(n, job, w, req)
	})
	h.dispatch()
	s.w.runContainment(ctx)

	_, cookie := s.signIn("")
	pages, answers = map[string]string{}, map[string]string{}
	show := func(state string) {
		r.step()
		_, page := s.sessionPage("/cases/NW-42", cookie)
		pages[state] = visibleText(page)
		for _, p := range OperatorPaths {
			status, body := s.sessionPage(p, cookie)
			if status != http.StatusOK {
				t.Fatalf("%s while the containment is %s = %d %s", p, state, status, body)
			}
			answers[state+" "+p] = body
		}
	}
	show(ContainmentProposed)
	session := signInSessionRef(signInExport)
	h.clock.Advance(20 * time.Second)
	if status, body := s.approveTarget("NW-42", session); status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, body)
	}
	show(ContainmentApproved)
	h.clock.Advance(2 * time.Second)
	at := h.clock.Now()
	f.result = actionsig.Result{Result: actionsig.ResultAccepted, AppStatus: 200, Outcome: actionsig.OutcomeInvalidated,
		InvalidatedAt: &at, Attempts: 1}
	s.w.runContainment(ctx)
	show(ContainmentDone)
	since := h.clock.Now().Add(effectGrace)
	obs := []observe.Observation{s.completion("GET "+accountRoute, "sess-00000000000b0001", 200, since.Add(2*time.Second))}
	for i := range 4 {
		obs = append(obs, s.completion("GET "+customersExport, session, 401, since.Add(time.Duration(i+1)*time.Second)))
	}
	s.load(obs)
	h.clock.Set(since.Add(10 * time.Second))
	show(EffectVerified)

	h.w.deliverDue(ctx)
	h.clock.Advance(3 * time.Second)
	for r.step() {
	}
	r.wait(t)
	r.requireCaptureClean(t, dir)
	return dir, pages, answers
}

// CaptureAccountResetForReplay captures a real sign-in case on an
// application with account_reset: the detector proposes to end every session
// of the export session's account and require a password reset, an
// operator approves the account, the application accepts the reset, and
// the detector's own count of the feed verifies the effect. The count grows
// in three steps: a refused request with the export session, a refused
// sign-in with the old password, and one more refused request. card holds
// the operator's card of the case page at the end, as /live.json of the
// case serves it.
func CaptureAccountResetForReplay(t *testing.T) (dir string, card *ContainmentView) {
	t.Helper()
	s := newSignInHarnessWith(t, func(c *config.Config) {
		m := &c.Feeds[0].Mapping
		m.Fields.TenantRef = "account_ref"
		m.TrustedFields = append(slices.Clone(m.TrustedFields), "account_ref")
	})
	s.w.containment = resetContainment(demoApp)
	f := &fakeResponder{}
	s.w.responder = f
	h := s.harness
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 70)
	s.burst(atMinute(70), time.Minute, 2844, 3)
	s.load(s.keyReads(atMinute(70)))
	s.evaluateAt(atMinute(70))
	dir = filepath.Join(t.TempDir(), "capture")
	r := startCaptureOf(t, s.w, ctx, dir)
	r.step()

	s.evaluateThrough(atMinute(72))
	if incs := s.baselineCases(); len(incs) != 1 || incs[0].CaseID() != "NW-42" {
		t.Fatalf("cases = %+v, want the sign-in case NW-42", incs)
	}
	r.step()
	rows := signInRows()
	start := h.clock.Now()
	for i := range rows {
		rows[i].CollectedAt = start.Add(time.Duration(2+i) * time.Second)
	}
	h.evidence.setRows(rows)
	respond := answer(signInAnswer(investigator.StatusReported, signInModelReport(t)))
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, req *http.Request) {
		h.clock.Set(start.Add(9 * time.Second))
		respond(n, job, w, req)
	})
	h.dispatch()
	s.w.runContainment(ctx)
	r.step()

	session, account := signInSessionRef(signInExport), signInAccountOf(signInExport)
	h.clock.Advance(20 * time.Second)
	if status, body := s.approveTarget("NW-42", account); status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, body)
	}
	r.step()
	h.clock.Advance(2 * time.Second)
	at := h.clock.Now()
	f.result = actionsig.Result{Result: actionsig.ResultAccepted, AppStatus: 200, Outcome: actionsig.OutcomeReset, ResetAt: &at, Attempts: 1}
	s.w.runContainment(ctx)
	r.step()
	since := h.clock.Now().Add(effectGrace)
	s.load([]observe.Observation{s.accountCompletion("GET "+accountRoute, "sess-00000000000b0001", "acct-0001", 200, since.Add(time.Second))})
	for i, o := range []observe.Observation{
		s.accountCompletion("GET "+customersExport, session, account, 401, since.Add(2*time.Second)),
		s.accountCompletion(signInOp, "", account, 403, since.Add(5*time.Second)),
		s.accountCompletion("GET "+customersExport, session, account, 401, since.Add(8*time.Second)),
	} {
		s.load([]observe.Observation{o})
		h.clock.Set(since.Add(time.Duration(3*i+3) * time.Second))
		r.step()
	}

	_, cookie := s.signIn("")
	status, body := s.sessionPage("/cases/NW-42/live.json", cookie)
	var v CaseLive
	if err := json.Unmarshal([]byte(body), &v); status != http.StatusOK || err != nil || v.Containment == nil {
		t.Fatalf("/cases/NW-42/live.json = %d %s, %v", status, body, err)
	}
	h.w.deliverDue(ctx)
	h.clock.Advance(3 * time.Second)
	for r.step() {
	}
	r.wait(t)
	r.requireCaptureClean(t, dir)
	return dir, v.Containment
}
