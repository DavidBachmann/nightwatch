package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

// stepStates returns the state of each step of the case, in order, as
// name=state pairs.
func stepStates(t *testing.T, c *LiveCase) string {
	t.Helper()
	if c == nil {
		t.Fatal("the view has no case")
	}
	if len(c.Steps) != len(liveStepNames) {
		t.Fatalf("steps = %+v, want one per name of %v", c.Steps, liveStepNames)
	}
	parts := make([]string, len(c.Steps))
	for i, s := range c.Steps {
		if s.Name != liveStepNames[i] {
			t.Fatalf("step %d = %q, want %q", i, s.Name, liveStepNames[i])
		}
		parts[i] = s.Name + "=" + s.State
	}
	return strings.Join(parts, " ")
}

func stepOf(c *LiveCase, name string) LiveStep {
	for _, s := range c.Steps {
		if s.Name == name {
			return s
		}
	}
	return LiveStep{}
}

// The case timeline fills in from the store's own records as the case
// unfolds: detection and the held page first, then the investigation, its
// evidence queries and the detector's check at detection, then the check at
// the decision and the accepted page, and last the operator's
// acknowledgement and resolution. A step that has not happened stays
// listed as pending.
func TestLiveStepsFollowTheUnexplainedCase(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, withLive)
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 600, hourAt(7), time.Minute, unsigned)
	p.evaluateAt(afterWindow(hourAt(7)))

	v, _ := p.liveJSON()
	if got, want := stepStates(t, v.Case), "surge=done hold=active investigator=active evidence=pending check=pending "+
		"page=pending resolution=pending"; got != want {
		t.Errorf("before the investigation: %s, want %s", got, want)
	}
	surge, hold := stepOf(v.Case, "surge"), stepOf(v.Case, "hold")
	if surge.At == nil || !surge.At.Equal(afterWindow(hourAt(7))) ||
		surge.Text != "660 successful in 07:10 to 07:15 UTC, usually 60. A surge needs 600." {
		t.Errorf("surge step = %+v", surge)
	}
	// No scheduler check is on record yet, so the step shows no deadline.
	if hold.Until != nil || hold.Short != "checking" || strings.Contains(hold.Text, "until") {
		t.Errorf("hold step = %+v, want it checking for job history", hold)
	}

	var running LiveView
	p.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		res := p.ev.investigate(job)
		p.clock.Advance(3 * time.Second)
		var err error
		if running, err = p.w.liveView(ctx); err != nil {
			t.Error(err)
		}
		json.NewEncoder(w).Encode(res)
	})
	p.clock.Advance(3 * time.Second)
	p.dispatch()
	if got, want := stepStates(t, running.Case), "surge=done hold=active investigator=active evidence=active check=active "+
		"page=pending resolution=pending"; got != want {
		t.Errorf("while the investigator runs: %s, want %s", got, want)
	}
	if e := stepOf(running.Case, "evidence"); e.Short != "6 queries" {
		t.Errorf("evidence step while running = %+v", e)
	}
	if c := stepOf(running.Case, "check"); !strings.HasPrefix(c.Text, "At detection: 60 match signed scheduler receipts. 600 are unexplained.") {
		t.Errorf("check step while running = %+v", c)
	}
	// The check at detection found a job source, so the hold shows its deadline.
	if hold := stepOf(running.Case, "hold"); hold.Until == nil || !hold.Until.Equal(afterWindow(hourAt(7)).Add(2*time.Minute)) ||
		!strings.Contains(hold.Text, "until 07:18:00 UTC") {
		t.Errorf("hold step while running = %+v, want the deadline of the held page", hold)
	}

	// The answer is in, and the page waits for the fixed rule until the
	// deadline.
	p.clock.Advance(3 * time.Second)
	p.w.deliverDue(ctx)
	v, _ = p.liveJSON()
	if got, want := stepStates(t, v.Case), "surge=done hold=active investigator=done evidence=done check=done page=pending "+
		"resolution=pending"; got != want {
		t.Errorf("after the answer: %s, want %s", got, want)
	}
	p.clock.Set(afterWindow(hourAt(7)).Add(2 * time.Minute))
	p.dispatch()
	p.w.deliverDue(ctx)
	v, _ = p.liveJSON()
	if got, want := stepStates(t, v.Case), "surge=done hold=done investigator=done evidence=done check=done page=done "+
		"resolution=pending"; got != want {
		t.Errorf("after the page: %s, want %s", got, want)
	}
	for name, tone := range map[string]string{"check": toneUnexplained, "page": toneHealthy, "hold": "plain"} {
		if s := stepOf(v.Case, name); s.Tone != tone || s.At == nil {
			t.Errorf("%s step = %+v, want tone %s with a time", name, s, tone)
		}
	}
	if pg := stepOf(v.Case, "page"); pg.Label != "Alert accepted" {
		t.Errorf("page step = %+v", pg)
	}

	id := v.Case.CaseID
	p.operatorCall(http.MethodPost, "/v1/incidents/"+id+"/acknowledgements", "bearer "+operatorToken, "")
	v, _ = p.liveJSON()
	if r := stepOf(v.Case, "resolution"); r.State != LiveStepActive || r.Label != "Acknowledged" || r.At == nil {
		t.Errorf("resolution step after the acknowledgement = %+v", r)
	}
	p.operatorCall(http.MethodPost, "/v1/incidents/"+id+"/resolution", "bearer "+operatorToken, `{"reason": "Key revoked."}`)
	v, _ = p.liveJSON()
	if r := stepOf(v.Case, "resolution"); r.State != LiveStepDone || r.Text != "By operator: Key revoked." {
		t.Errorf("resolution step after the resolution = %+v", r)
	}
}

// The last step says that the case stays open for review after an
// approved containment, in each state of the approved action. A proposed
// or cancelled action keeps the words of an open case, and an
// acknowledgement or a resolution keeps its own words.
func TestResolutionStepAfterAnApproval(t *testing.T) {
	at := time.Date(2026, 12, 30, 11, 24, 56, 0, time.UTC)
	const open, contained = "Open. No operator has acknowledged the case.", "Open. The case stays open for review after the approved containment."
	approved := func(s cases.ContainmentState) *cases.Containment { return &cases.Containment{State: s, ApprovedAt: at} }
	for _, tt := range []struct {
		name string
		inc  cases.Incident
		c    *cases.Containment
		want string
	}{
		{"no containment", cases.Incident{}, nil, open},
		{"proposed", cases.Incident{}, &cases.Containment{State: cases.ContainmentProposed}, open},
		{"failed before an approval", cases.Incident{}, &cases.Containment{State: cases.ContainmentFailed}, open},
		{"cancelled after the approval", cases.Incident{}, approved(cases.ContainmentCancelled), open},
		{"approved", cases.Incident{}, approved(cases.ContainmentApproved), contained},
		{"running", cases.Incident{}, approved(cases.ContainmentRunning), contained},
		{"done", cases.Incident{}, approved(cases.ContainmentDone), contained},
		{"failed after the approval", cases.Incident{}, approved(cases.ContainmentFailed), contained},
		{"acknowledged", cases.Incident{AcknowledgedAt: at, AcknowledgedBy: "sara"}, approved(cases.ContainmentDone),
			"By sara. The case stays open until someone resolves it."},
		{"resolved", cases.Incident{ResolvedAt: at, ResolvedBy: "sara", Resolution: "Session ended."}, approved(cases.ContainmentDone),
			"By sara: Session ended."},
	} {
		if s := resolutionStep(tt.inc, approvedContainment(tt.c)); s.Text != tt.want {
			t.Errorf("%s: resolution step %q, want %q", tt.name, s.Text, tt.want)
		}
	}
}

// When signed receipts explain every request, the detector drops the held
// page and resolves the case itself. The timeline marks the drop and the
// check in the color of explained activity, and never shows a page.
func TestLiveStepsShowAnExplainedDrop(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, withLive)
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 600, hourAt(7), time.Minute, signed)
	p.decideAt(afterWindow(hourAt(7)))

	v, _ := p.liveJSON()
	if got, want := stepStates(t, v.Case), "surge=done hold=done investigator=done evidence=done check=done page=done "+
		"resolution=done"; got != want {
		t.Errorf("after the drop: %s, want %s", got, want)
	}
	for name, tone := range map[string]string{"hold": toneExplained, "check": toneExplained, "page": toneExplained} {
		if s := stepOf(v.Case, name); s.Tone != tone {
			t.Errorf("%s step = %+v, want tone %s", name, s, tone)
		}
	}
	if pg := stepOf(v.Case, "page"); pg.Label != "Alert not sent" || v.Case.Page.State != "not_sent" {
		t.Errorf("page step = %+v, page %+v", pg, v.Case.Page)
	}
	if r := stepOf(v.Case, "resolution"); !strings.HasPrefix(r.Text, "By Detector: Explained by the fixed rule") {
		t.Errorf("resolution step = %+v", r)
	}
}

// The live page lists every step from the start, pending, with stable IDs
// and a data attribute per step that the script keeps current.
func TestLivePageListsEveryStep(t *testing.T) {
	h := newHarness(t, alwaysAccept, withLive)
	_, _, page := h.operatorCall(http.MethodGet, "/live", "basic "+operatorToken, "")
	for _, name := range liveStepNames {
		for _, want := range []string{fmt.Sprintf(`data-step-%s="pending"`, name), fmt.Sprintf(`id="step-%s" class="step" data-state="pending"`, name),
			fmt.Sprintf(`id="%s-label"`, name), fmt.Sprintf(`id="%s-at"`, name)} {
			if !strings.Contains(page, want) {
				t.Errorf("the live page lacks %s", want)
			}
		}
	}
	for _, want := range []string{`id="page"`, `id="investigator"`, `id="check"`, `id="coverage"`, `id="queries"`, `id="refused"`,
		`data-refused="0"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the live page lacks %s", want)
		}
	}
	for _, want := range []string{`state("step-" + n`, `state("refused"`, `"#" + q.evidence_id`} {
		if !strings.Contains(string(liveScript), want) {
			t.Errorf("live.js lacks %s", want)
		}
	}
}

// Requests of the followed credential that got no 2xx answer show with
// their status: in the current window, then for one more window, then not.
func TestLiveViewCountsRefusedRequests(t *testing.T) {
	b := newBaselineHarnessWith(t, []string{recordsRoute}, withLive)
	for h := range 7 {
		b.steady(hourAt(h), 5)
	}
	refused := func(id string, status int, at time.Time) {
		b.sendLine(fmt.Sprintf(`{"time":%q,"msg":"request.completed","method":"GET","route":%q,"status":%d,"request_id":%q,"credential":%q}`,
			at.Format(time.RFC3339Nano), recordsRoute, status, id, vendorCred))
	}
	b.clock.Set(hourAt(7).Add(time.Minute))
	if v, _ := b.liveJSON(); v.Refused != nil {
		t.Errorf("refused = %+v before any refusal", v.Refused)
	}
	refused("srv-r1", 401, hourAt(7).Add(10*time.Second))
	refused("srv-r2", 401, hourAt(7).Add(20*time.Second))
	// Another credential's refusal is not the followed one's.
	b.sendLine(fmt.Sprintf(`{"time":%q,"msg":"request.completed","method":"GET","route":%q,"status":401,"request_id":"srv-o1","credential":"cred_other"}`,
		hourAt(7).Add(30*time.Second).Format(time.RFC3339Nano), recordsRoute))
	v, _ := b.liveJSON()
	r := v.Refused
	if r == nil || r.Window != "current" || r.Requests != 2 || len(r.Statuses) != 1 || r.Statuses[0] != (LiveStatus{Status: 401, Requests: 2}) ||
		r.Text != "2 requests got 401 in this window, 07:10 to 07:15 UTC." {
		t.Fatalf("refused = %+v", r)
	}
	if v.Window.SuccessText != "0 of 2 got a 2xx answer." {
		t.Errorf("success text = %q", v.Window.SuccessText)
	}

	b.clock.Set(hourAt(7).Add(6 * time.Minute))
	refused("srv-r3", 503, hourAt(7).Add(40*time.Second))
	if r = mustLive(b).Refused; r == nil || r.Window != "last" ||
		r.Text != "3 requests got no 2xx answer in the last window, 07:10 to 07:15 UTC: 2 got 401, 1 got 503." {
		t.Errorf("refused in the next window = %+v", r)
	}
	b.clock.Set(hourAt(7).Add(11 * time.Minute))
	if r = mustLive(b).Refused; r != nil {
		t.Errorf("refused two windows later = %+v", r)
	}
}

func mustLive(b *baselineHarness) LiveView {
	v, _ := b.liveJSON()
	return v
}
