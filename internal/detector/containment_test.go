package detector

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const containmentFeed = "fictionalco-feed"

func containmentConfig(feed string) config.Containment {
	return config.Containment{
		Responder: config.Responder{URL: "http://127.0.0.1:1", Token: spritesToken, Timeout: config.Duration(time.Minute)},
		Apps: []config.ContainmentApp{{App: "nightwatch-demo", Name: "Demo analytics API", Feed: feed, Reversal: "Issue a new key",
			Credentials: []config.ContainmentCredential{{CredentialRef: cred.CredentialRef, Name: "analytics-sync"}}}},
	}
}

// fakeResponder stands in for the responder Sprite. It records each
// envelope and answers with result or err.
type fakeResponder struct {
	mu     sync.Mutex
	envs   []actionsig.Envelope
	result actionsig.Result
	err    error
}

func (f *fakeResponder) Run(_ context.Context, env actionsig.Envelope) (actionsig.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.envs = append(f.envs, env)
	return f.result, f.err
}

func (f *fakeResponder) calls() []actionsig.Envelope {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.envs)
}

// containmentHarness opens the demo spike with containment on and a fake
// responder that accepts every revoke. adjust changes the config after
// that.
func containmentHarness(t *testing.T, adjust ...func(*config.Config)) (*harness, *fakeResponder) {
	t.Helper()
	h := newHarness(t, alwaysAccept, append([]func(*config.Config){func(c *config.Config) { c.Containment = containmentConfig(containmentFeed) }},
		adjust...)...)
	f := &fakeResponder{}
	h.w.responder = f
	h.openSpike()
	at := h.clock.Now()
	f.result = actionsig.Result{Result: actionsig.ResultAccepted, AppStatus: 200, Outcome: actionsig.OutcomeRevoked, RevokedAt: &at, Attempts: 1}
	return h, f
}

// reportCase stores an answer whose shown report is rep, as the detector
// stores a checked answer.
func (h *harness) reportCase(rep report.Report, v cases.Verification, model string) {
	h.t.Helper()
	c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
	if err != nil || !ok {
		h.t.Fatalf("ClaimJob = %v, %v", ok, err)
	}
	if err := h.store.RecordJobResult(ctx, c, cases.JobOutcome{Status: "reported", Report: rawJSON(rep), Trace: json.RawMessage(`[]`),
		Usage: json.RawMessage(`{}`), DisplayedReport: rawJSON(rep), Verification: v, State: cases.StateNeedsHuman,
		Assessment: string(rep.Assessment), Confidence: "medium", ResponseModel: model,
		Symptom: "Investigation finished: suspected misuse of an integration credential. Human review needed."}, h.clock.Now()); err != nil {
		h.t.Fatal(err)
	}
}

// reportSignInCase stores a checked answer whose shown report is the
// sign-in report rep, as the detector stores one for a sign-in case.
func (h *harness) reportSignInCase(rep report.SignInReport, v cases.Verification, model string) {
	h.t.Helper()
	c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
	if err != nil || !ok {
		h.t.Fatalf("ClaimJob = %v, %v", ok, err)
	}
	if err := h.store.RecordJobResult(ctx, c, cases.JobOutcome{Status: "reported", Report: rawJSON(rep), Trace: json.RawMessage(`[]`),
		Usage: json.RawMessage(`{}`), DisplayedReport: rawJSON(rep), Verification: v, State: cases.StateNeedsHuman,
		Assessment: string(rep.Assessment), Confidence: "medium", ResponseModel: model}, h.clock.Now()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) containmentCard() *ContainmentView {
	h.t.Helper()
	return h.caseJSON("/v1/incidents/NW-42").Containment
}

func (h *harness) approve(credential string) (int, string) {
	h.t.Helper()
	status, _, body := h.operatorCall(http.MethodPost, "/v1/incidents/NW-42/containment/approval", "bearer "+operatorToken,
		fmt.Sprintf(`{"actor": "sara", "credential_ref": %q}`, credential))
	return status, body
}

func containmentRows(rec cases.CaseRecord) []string {
	var out []string
	for _, a := range rec.Audit {
		if strings.HasPrefix(a.Action, "containment.") {
			out = append(out, a.Actor+" "+a.Action)
		}
	}
	return out
}

// effectObservation is one live request of the demo feed.
func effectObservation(id, credential string, status int, at time.Time) observe.Observation {
	outcome := observe.OutcomeSuccess
	if status >= 400 {
		outcome = observe.OutcomeDenied
	}
	return observe.Observation{Source: "demo", Service: "demo", Environment: "production", Time: at, RequestID: id,
		Operation: "GET /v1/records", Status: status, Outcome: outcome, CredentialRef: credential, IntegrationRef: "analytics-sync"}
}

func TestProposalFor(t *testing.T) {
	ct := containmentConfig("")
	answered := func(rep *report.Report, v cases.Verification, model string) cases.CaseRecord {
		res := cases.JobResult{Verification: v, ResponseModel: model, ReceivedAt: invAt.Add(time.Minute)}
		if rep != nil {
			res.DisplayedReport = rawJSON(rep)
		}
		rec := doneRecord(cases.StateNeedsHuman, res)
		rec.Incident.Fingerprint.Key = cred
		return rec
	}
	model := modelReport()
	rule := modelReport()
	rule.Source = report.SourceDeterministic
	escalate := modelReport()
	escalate.RecommendedAction.Type = report.ActionPreserveAndEscalate
	observeOnly := modelReport()
	observeOnly.RecommendedAction.Type = report.ActionObserve

	if p := proposalFor(answered(model, cases.Verified, "anthropic/claude-opus-5.5"), ct, nil); p == nil || p.ProposedBy != ProposedByModel ||
		p.Model != "anthropic/claude-opus-5.5" || p.App != "nightwatch-demo" || p.CredentialRef != "cred-17" || p.TargetName != "analytics-sync" {
		t.Errorf("verified model report = %+v", p)
	}
	if p := proposalFor(answered(rule, cases.Rejected, "anthropic/claude-opus-5.5"), ct, nil); p == nil || p.ProposedBy != ProposedByRule || p.Model != "" {
		t.Errorf("rejected answer with the rule-based report = %+v, want a rule proposal without a model", p)
	}
	if p := proposalFor(answered(escalate, cases.Verified, ""), ct, nil); p == nil || p.ProposedBy != ProposedByModel || p.Model != "" {
		t.Errorf("escalation report = %+v", p)
	}
	for name, rec := range map[string]cases.CaseRecord{
		"observe":   answered(observeOnly, cases.Verified, ""),
		"unchecked": answered(model, cases.Unverified, ""),
		"no report": answered(nil, cases.Verified, ""),
	} {
		if p := proposalFor(rec, ct, nil); p != nil {
			t.Errorf("%s: proposal = %+v, want none", name, p)
		}
	}
	other := answered(model, cases.Verified, "")
	other.Incident.Fingerprint.Key.CredentialRef = "cred-18"
	closed := answered(model, cases.Verified, "")
	closed.Incident.State = cases.StateResolved
	watch := answered(model, cases.Verified, "")
	watch.Incident.Fingerprint.WatchID = 3
	elsewhere := answered(model, cases.Verified, "")
	elsewhere.Incident.Fingerprint.BaselineFeed = "other-feed"
	for name, rec := range map[string]cases.CaseRecord{"unlisted credential": other, "resolved": closed, "watch case": watch} {
		if p := proposalFor(rec, ct, nil); p != nil {
			t.Errorf("%s: proposal = %+v, want none", name, p)
		}
	}
	if p := proposalFor(elsewhere, containmentConfig("demo-feed"), nil); p != nil {
		t.Errorf("a case of another feed = %+v, want none", p)
	}
	if p := proposalFor(answered(model, cases.Verified, ""), config.Containment{}, nil); p != nil {
		t.Errorf("containment off = %+v, want none", p)
	}
}

// The whole path: the checked report proposes, a person approves through
// the API, the detector signs and wakes the responder, and its own count of
// the paired feed verifies the effect. The thread names the revoke time and
// the counts.
func TestContainmentEndToEnd(t *testing.T) {
	h, f := containmentHarness(t)
	if c := h.containmentCard(); c != nil {
		t.Fatalf("card before any report = %+v, want none", c)
	}
	h.reportCase(*modelReport(), cases.Verified, "anthropic/claude-opus-5.5")
	h.w.runContainment(ctx)
	c := h.containmentCard()
	if c == nil || c.State != ContainmentProposed || c.ProposedBy != ProposedByModel || c.Model == nil || *c.Model != "anthropic/claude-opus-5.5" ||
		c.ProposedText != "Proposed by the AI investigator (Claude Opus 5.5)" || c.ActionText != "Revoke key analytics-sync" ||
		c.Application != "Demo analytics API" || c.Affects != "One integration key. Every client that uses it." || c.OtherKeys != "No change" ||
		c.Reversal != "Issue a new key" || c.Note != "This does not undo what was already read." || !c.CanApprove || !c.CanCancel {
		t.Fatalf("proposed card = %+v", c)
	}
	if len(f.calls()) != 0 {
		t.Fatal("the responder ran before an approval")
	}

	if status, body := h.approve("cred-18"); status != http.StatusConflict || !strings.Contains(body, "target") {
		t.Errorf("approve another target = %d %s", status, body)
	}
	status, body := h.approve("cred-17")
	var resp ContainmentResponse
	if err := json.Unmarshal([]byte(body), &resp); status != http.StatusOK || err != nil || resp.State != "approved" ||
		resp.ApprovedBy != "sara" || !actionsig.ValidApprovalID(resp.ApprovalID) || resp.CaseVersion == 0 ||
		!resp.ExpiresAt.Equal(resp.ApprovedAt.Add(5*time.Minute)) {
		t.Fatalf("approve = %d %s", status, body)
	}
	if c := h.containmentCard(); c.State != ContainmentApproved || c.ApprovedBy == nil || *c.ApprovedBy != "sara" || c.CanApprove {
		t.Errorf("approved card = %+v", c)
	}

	h.clock.Advance(time.Second)
	h.w.runContainment(ctx)
	envs := f.calls()
	if len(envs) != 1 {
		t.Fatalf("responder calls = %d, want 1", len(envs))
	}
	pub := h.cfg.WakeSigning.PrivateKey.Public().(ed25519.PublicKey)
	act, err := actionsig.Open(envs[0], map[string]ed25519.PublicKey{h.cfg.WakeSigning.KeyID: pub}, h.clock.Now())
	if err != nil || act.App != "nightwatch-demo" || act.CredentialRef != "cred-17" || act.CaseID != "NW-42" ||
		act.ApprovalID != resp.ApprovalID || act.ExpiresAt.Sub(act.IssuedAt) != 2*time.Minute {
		t.Fatalf("signed action = %+v, %v", act, err)
	}
	h.w.runContainment(ctx)
	if len(f.calls()) != 1 {
		t.Error("a second tick ran the used approval again")
	}

	c = h.containmentCard()
	if c.State != ContainmentDone || c.AppStatus == nil || *c.AppStatus != 200 || c.ExecutedAt == nil || c.Effect.State != EffectPending ||
		c.Effect.Since == nil || !strings.Contains(c.StatusText, "Acceptance does not prove the effect") || c.CanApprove || c.CanCancel {
		t.Fatalf("done card = %+v", c)
	}
	since := *c.Effect.Since

	// After the grace, no request with the key yet.
	h.clock.Set(since)
	if c := h.containmentCard(); c.Effect.State != EffectUnverified || !strings.HasPrefix(c.Effect.Text, effectNoRequest) {
		t.Errorf("effect without requests = %+v", c.Effect)
	}
	h.recordObservations([]observe.Observation{
		effectObservation("before-grace", "cred-17", 200, since.Add(-time.Second)),
		effectObservation("refused-1", "cred-17", 401, since.Add(time.Second)),
		effectObservation("refused-2", "cred-17", 401, since.Add(2*time.Second)),
		effectObservation("booking-1", "cred-23", 200, since.Add(2*time.Second)),
		effectObservation("after-now", "cred-17", 200, since.Add(time.Hour)),
	})
	// The detector counts up to its own time, so a line stamped later waits.
	h.clock.Set(since.Add(10 * time.Second))
	c = h.containmentCard()
	if e := c.Effect; e.State != EffectVerified || e.Refused != 2 || e.SucceededAfter != 0 || e.OthersOK != 1 ||
		e.Text != fmt.Sprintf("Effect verified: 2 requests with this key refused since %s UTC, and none succeeded. Other keys: 1 request succeeded.",
			clockSecond(since)) {
		t.Errorf("verified effect = %+v", e)
	}
	v := h.caseJSON("/v1/incidents/NW-42")
	if !slices.ContainsFunc(v.Timeline, func(e TimelineEntry) bool { return strings.HasPrefix(e.Text, "Effect verified") }) ||
		!slices.ContainsFunc(v.Timeline, func(e TimelineEntry) bool {
			return e.Source == "sara" && strings.HasPrefix(e.Text, "Approved containment")
		}) {
		t.Errorf("timeline lacks the containment entries: %+v", v.Timeline)
	}

	th, _ := h.threadJSON("NW-42")
	last := th.Messages[len(th.Messages)-1]
	revoked := h.record(42).Containment.RevokedAt
	want := fmt.Sprintf("The analytics-sync key was revoked at %s UTC, on the approval of sara. From %s UTC, 2 requests using that key got "+
		"refused, and none succeeded. Requests with other keys still succeed: 1 request since then.", clockSecond(revoked), clockSecond(since))
	if last.ID != "NW-42/contained" || last.Kind != ThreadFollowUp || last.Text != want {
		t.Errorf("thread follow-up = %+v\nwant %q", last, want)
	}

	// A success with the key after the grace fails the effect.
	h.recordObservations([]observe.Observation{effectObservation("still-ok", "cred-17", 200, since.Add(3*time.Second))})
	if c := h.containmentCard(); c.Effect.State != EffectFailed || c.Effect.SucceededAfter != 1 ||
		!strings.HasPrefix(c.Effect.Text, "Effect failed: 1 request with this key still succeeded") {
		t.Errorf("failed effect = %+v", c.Effect)
	}
	if got := containmentRows(h.record(42)); !slices.Equal(got, []string{"Detector containment.proposed", "sara containment.approved",
		"Detector containment.executed"}) {
		t.Errorf("audit = %v", got)
	}
}

// demoLine returns base, a line of the demo app's log, with the fields of
// set replaced and its completion time at at.
func demoLine(t *testing.T, base []byte, at time.Time, set map[string]any) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(base, &m); err != nil {
		t.Fatal(err)
	}
	maps.Copy(m, set)
	m["time"] = at.Format(time.RFC3339Nano)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The booking app keeps booking after the revoke of the analytics key. Its
// lines reach the detector through the paired feed, so the effect counts them
// as another key that still succeeds, beside the refused read. A pairing
// without the booking route leaves them out, and the effect sees no other
// key.
func TestContainmentEffectCountsTheBookings(t *testing.T) {
	for _, tt := range []struct {
		name   string
		routes []string
		// stored counts the stored bookings, and othersOK those after the
		// grace.
		stored, othersOK int64
		others           string
	}{
		{"booking route paired", []string{"/v1/records", "/v1/bookings"}, 3, 2, "Other keys: 2 requests succeeded."},
		{"booking route left out", []string{"/v1/records"}, 0, 0, "No request by another key since then."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, lines := demoMapping(t)
			if m.Fields.CredentialRef != "credential_ref" {
				t.Fatalf("the demo mapping reads the credential from %q", m.Fields.CredentialRef)
			}
			// Containment needs the owner to trust the credential field.
			m.TrustedFields = []string{m.Fields.CredentialRef}
			srv := natstest.NewServer(t, flyOrg, feedPassword)
			paired := pairedFeed(demoApp, srv.URL(), m, tt.routes)
			h, _ := containmentHarness(t, withFeed(paired), func(c *config.Config) { c.Containment = containmentConfig(demoApp) })
			f := startLiveFeed(t, srv, h.store, paired)
			h.reportCase(*modelReport(), cases.Verified, "")
			h.w.runContainment(ctx)
			if status, body := h.approve("cred-17"); status != http.StatusOK {
				t.Fatalf("approve = %d %s", status, body)
			}
			h.clock.Advance(time.Second)
			h.w.runContainment(ctx)
			c := h.containmentCard()
			if c.State != ContainmentDone || c.Effect.Since == nil {
				t.Fatalf("card after the revoke = %+v", c)
			}
			since := *c.Effect.Since

			read := demoSuccess(t, lines)
			booking := func(at time.Time, ref string) []byte {
				return demoLine(t, read, at, map[string]any{"method": "POST", "route": "/v1/bookings", "credential_ref": "cred-23",
					"records": 0, "request_ref": ref})
			}
			for _, line := range [][]byte{
				booking(since.Add(-time.Second), "booking-before-grace"),
				demoLine(t, read, since.Add(time.Second), map[string]any{"status": 401, "outcome": "denied", "records": 0,
					"request_ref": "sync-after-revoke-01"}),
				booking(since.Add(30*time.Second), "booking-after-grace-1"),
				booking(since.Add(90*time.Second), "booking-after-grace-2"),
			} {
				f.send(t, line)
			}
			eventuallyTrue(t, "the feed reads every line", func() bool {
				st := liveStatus(t, h.store, demoApp)
				return st.Stored+st.Excluded == 4
			})
			var stored int64
			for _, o := range storedObservations(t, h.store) {
				if o.Operation == "POST /v1/bookings" && o.CredentialRef == "cred-23" && o.Outcome == observe.OutcomeSuccess {
					stored++
				}
			}
			if stored != tt.stored {
				t.Errorf("the feed stored %d bookings, want %d", stored, tt.stored)
			}

			h.clock.Set(since.Add(2 * time.Minute))
			e := h.containmentCard().Effect
			if e.State != EffectVerified || e.Refused != 1 || e.SucceededAfter != 0 || e.OthersOK != tt.othersOK ||
				!strings.HasSuffix(e.Text, tt.others) {
				t.Errorf("effect = %+v, want verified with 1 refused request and %d of other keys", e, tt.othersOK)
			}
		})
	}
}

func TestContainmentFormsAndCancel(t *testing.T) {
	h, f := containmentHarness(t)
	h.reportCase(*modelReport(), cases.Verified, "")
	h.w.runContainment(ctx)
	_, cookie := h.signIn("")
	_, page := h.sessionPage("/cases/NW-42", cookie)
	for _, want := range []string{`id="containment" class="containment"`, `data-containment="proposed"`, `data-proposed-by="model"`,
		`action="/cases/NW-42/containment/approval"`, `action="/cases/NW-42/containment/cancellation"`,
		`id="containment-target" type="hidden" name="credential_ref" value="cred-17"`, `id="containment-approve"`, `id="containment-cancel"`,
		`<dd id="containment-action">Revoke key analytics-sync</dd>`, `data-effect="pending"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the case page lacks %s", want)
		}
	}
	token := formToken(t, page)

	// A form without the target changes nothing.
	resp, page := h.postCaseForm("/cases/NW-42/containment/approval", cookie, url.Values{formTokenField: {token}})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(page, "The target changed since the page loaded") {
		t.Errorf("approval without a target = %d", resp.StatusCode)
	}
	resp, _ = h.postCaseForm("/cases/NW-42/containment/cancellation", cookie, url.Values{formTokenField: {token}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/cases/NW-42?done=containment-cancelled" {
		t.Fatalf("cancel = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, page = h.sessionPage("/cases/NW-42?done=containment-cancelled", cookie)
	if !strings.Contains(page, "You cancelled the containment review.") || !strings.Contains(page, `data-containment="none"`) {
		t.Error("the page after the cancel does not say so")
	}
	resp, page = h.postCaseForm("/cases/NW-42/containment/approval", cookie, url.Values{formTokenField: {token}, "credential_ref": {"cred-17"}})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(page, "The containment review is no longer open") {
		t.Errorf("approval after the cancel = %d", resp.StatusCode)
	}
	h.w.runContainment(ctx)
	if len(f.calls()) != 0 {
		t.Error("the responder ran after a cancel")
	}
	if got := containmentRows(h.record(42)); !slices.Equal(got, []string{"Detector containment.proposed", "web-ui containment.cancelled"}) {
		t.Errorf("audit = %v", got)
	}
	// A cross-origin form never acts.
	req, _ := http.NewRequest(http.MethodPost, h.operator.URL+"/cases/NW-42/containment/approval",
		strings.NewReader(url.Values{formTokenField: {token}, "credential_ref": {"cred-17"}}.Encode()))
	req.Header = withCookie(http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Origin": {"https://evil.example"},
		"Sec-Fetch-Site": {"cross-site"}}, cookie)
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin approval = %v, %v", r, err)
	}
}

// A form from the live view returns there, and the approval through it is
// the same as on the case page.
func TestContainmentFromTheLiveView(t *testing.T) {
	h, _ := containmentHarness(t)
	h.reportCase(*modelReport(), cases.Verified, "")
	h.w.runContainment(ctx)
	_, cookie := h.signIn("")
	_, page := h.sessionPage("/live", cookie)
	for _, want := range []string{`id="containment"`, `data-containment="none"`, `name="return" value="live"`, `id="containment-approve"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the live page lacks %s", want)
		}
	}
	resp, _ := h.postCaseForm("/cases/NW-42/containment/approval", cookie,
		url.Values{formTokenField: {formToken(t, page)}, "credential_ref": {"cred-17"}, "return": {"live"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/live" {
		t.Fatalf("approval from the live view = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if c := h.containmentCard(); c.State != ContainmentApproved || *c.ApprovedBy != webActor {
		t.Errorf("card = %+v", c)
	}
}

// The check at execution stops an expired approval, an approval on a case
// that closed, and a target that the config no longer lists. Nothing goes
// to the responder, and the card says why.
func TestContainmentExecutionRechecks(t *testing.T) {
	for _, tt := range []struct {
		name   string
		after  func(h *harness)
		status string
	}{
		{"expired", func(h *harness) { h.clock.Advance(5 * time.Minute) }, "the approval expired"},
		{"case closed", func(h *harness) { h.resolve("NW-42") }, "the case closed"},
		{"target removed", func(h *harness) {
			h.w.containment = config.Containment{Apps: []config.ContainmentApp{{App: "nightwatch-demo"}}}
		},
			"the target is no longer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, f := containmentHarness(t)
			h.reportCase(*modelReport(), cases.Verified, "")
			h.w.runContainment(ctx)
			if status, body := h.approve("cred-17"); status != http.StatusOK {
				t.Fatalf("approve = %d %s", status, body)
			}
			tt.after(h)
			h.w.executeContainment(ctx)
			if len(f.calls()) != 0 {
				t.Error("the responder ran")
			}
			rec := h.record(42)
			if c := rec.Containment; c.State != cases.ContainmentFailed || c.Result != cases.ContainmentNotRun {
				t.Errorf("containment = %+v", c)
			}
			if card := containmentCard(rec, containmentConfig(containmentFeed)); card == nil || card.State != ContainmentFailed ||
				!strings.Contains(card.StatusText, tt.status) || !strings.Contains(card.StatusText, "Nothing went out") {
				t.Errorf("card = %+v", card)
			}
		})
	}
}

// A refusal, an unknown outcome and a missing answer each show as a
// failure, never as success, and count no effect.
func TestResponderFailuresNeverReadAsSuccess(t *testing.T) {
	for _, tt := range []struct {
		name   string
		result actionsig.Result
		err    error
		state  string
		text   string
	}{
		{"unknown", actionsig.Result{Result: actionsig.ResultUnknown, StateRead: true, Attempts: 1}, nil, cases.ContainmentUnknown,
			"Outcome unknown"},
		{"refused", actionsig.Result{Result: actionsig.ResultRefused, AppStatus: 404, ErrorCode: actionsig.CodeUnknownCredential, Attempts: 1},
			nil, cases.ContainmentRefused, "Failed: the revoke was refused (HTTP 404) with unknown_credential"},
		{"no answer", actionsig.Result{}, errors.New("connection reset"), cases.ContainmentNoAnswer, "Outcome unknown"},
		{"responder refused", actionsig.Result{}, &responderError{status: 422, code: "expired"}, cases.ContainmentRefused,
			"Failed: the revoke was refused with expired"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, f := containmentHarness(t)
			f.result, f.err = tt.result, tt.err
			h.reportCase(*modelReport(), cases.Verified, "")
			h.w.runContainment(ctx)
			h.approve("cred-17")
			h.w.runContainment(ctx)
			c := h.containmentCard()
			if c.State != ContainmentFailed || c.Result != tt.state || !strings.Contains(c.StatusText, tt.text) ||
				c.Effect.State != EffectPending || c.Effect.Since != nil || !c.CanApprove {
				t.Errorf("card = %+v", c)
			}
		})
	}
}

func TestResponderClientSignsForTheResponder(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:1")
	pub := cfg.WakeSigning.PrivateKey.Public().(ed25519.PublicKey)
	clk := &fixedClock{t: minute}
	verifier, err := wakesig.NewVerifier(wakesig.AudienceResponder, map[string]ed25519.PublicKey{cfg.WakeSigning.KeyID: pub}, clk)
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/actions/run" || r.Header.Get("Authorization") != "Bearer "+spritesToken || verifier.Verify(r, body) != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			io.WriteString(w, `{"result":"accepted","app_status":200,"outcome":"revoked","state_read":false,"attempts":1}`)
		} else {
			io.WriteString(w, `{"status":"rejected","error_code":"unknown_app"}`)
		}
	}))
	t.Cleanup(srv.Close)
	cfg.Containment = containmentConfig("")
	cfg.Containment.Responder.URL = srv.URL
	c, err := newResponder(cfg, clk)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Run(ctx, actionsig.Envelope{KeyID: "detector-1", Payload: "x", Signature: "y"})
	if err != nil || res.Result != actionsig.ResultAccepted || res.AppStatus != 200 {
		t.Errorf("Run = %+v, %v", res, err)
	}
	status = http.StatusUnprocessableEntity
	var re *responderError
	if _, err := c.Run(ctx, actionsig.Envelope{KeyID: "detector-1", Payload: "x2", Signature: "y"}); !errors.As(err, &re) ||
		re.status != 422 || re.code != "unknown_app" {
		t.Errorf("Run on a refusal = %v", err)
	}
}

type fixedClock struct{ t time.Time }

func (c *fixedClock) Now() time.Time { return c.t }

// /live.json carries the fixed hook fields under case.containment, and
// null without a card.
func TestLiveContainmentShape(t *testing.T) {
	b, _ := json.Marshal(LiveCase{})
	var empty map[string]any
	json.Unmarshal(b, &empty)
	if v, ok := empty["containment"]; !ok || v != nil {
		t.Errorf("containment without a card = %v, %v; want null", v, ok)
	}
	at := minute
	since := minute.Add(time.Minute)
	b, _ = json.Marshal(LiveCase{Containment: &ContainmentView{State: ContainmentDone, ApprovedAt: &at,
		Effect: ContainmentEffect{State: EffectVerified, Since: &since}}})
	var full struct {
		Containment map[string]json.RawMessage `json:"containment"`
	}
	if err := json.Unmarshal(b, &full); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"state", "action", "target_name", "approved_by", "approved_at", "executed_at", "app_status", "effect",
		"proposed_by", "model"} {
		if _, ok := full.Containment[k]; !ok {
			t.Errorf("case.containment lacks %s", k)
		}
	}
	var effect map[string]json.RawMessage
	json.Unmarshal(full.Containment["effect"], &effect)
	for _, k := range []string{"state", "refused", "succeeded_after", "others_ok", "since"} {
		if _, ok := effect[k]; !ok {
			t.Errorf("case.containment.effect lacks %s", k)
		}
	}
}
