package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const recordsOp = "GET /v1/records"

// The log values of the evidence tests. Only the observations hold them:
// no notice, coverage answer or log line may hold one.
const (
	watchedCredential = "cred-marker-watched-7f3a"
	otherCredential   = "cred-marker-other-91c2"
	requestMarker     = "req-marker"
	tenantMarker      = "tenant-marker-0042"
	integrationMarker = "integration-marker-sync"
	regionMarker      = "region-marker-iad"
	instanceMarker    = "instance-marker-3e8"
)

var logMarkers = []string{"cred-marker", requestMarker, tenantMarker, integrationMarker, regionMarker, instanceMarker}

// degradedText returns the fixed text of the degraded notice, in the
// owner's words, for missing of the last window requests.
func degradedText(missing, window int) string {
	return fmt.Sprintf("Monitoring degraded - W-1\n\n%d of the last %d successful requests to GET /v1/records lack caller identity. "+
		"The feed is connected, but this watch cannot tell whether the watched credential made those requests. "+
		"Check the application's authentication logging.", missing, window)
}

// withheldDegradedText is the degraded notice under an approval that kept
// the backlog private, before any request after the approval.
const withheldDegradedText = "Monitoring degraded - W-1\n\nThis watch is degraded: recent successful requests to GET /v1/records " +
	"lack caller identity. This notice leaves out the counts and times from before your approval. " +
	"The feed is connected, but this watch cannot tell whether the watched credential made those requests. " +
	"Check the application's authentication logging."

// recoveredText returns the fixed text of the recovery notice at at, with
// missing of the last window requests still without caller identity.
func recoveredText(at time.Time, missing, window int) string {
	text := fmt.Sprintf("Warning threshold cleared - W-1\n\nThe warning threshold has cleared: at %s UTC, %d of the last %d "+
		"successful requests to GET /v1/records lacked caller identity. ", at.Format("2006-01-02 15:04"), missing, window)
	switch missing {
	case 1:
		text += "That request stays unattributed: this watch cannot tell whether the watched credential made it. "
	default:
		text += fmt.Sprintf("Those %d requests stay unattributed: this watch cannot tell whether the watched credential made them. ", missing)
	}
	return text + "The feed is connected. nightwatch coverage shows the gap until no recent request lacks caller identity."
}

// recordsWatchBody is a watch on GET /v1/records for the watched
// credential, or for any caller when routeOnly is set.
func recordsWatchBody(routeOnly bool) string {
	return addWatchBody(func(m map[string]any) {
		m["operation"], m["credential_ref"] = recordsOp, watchedCredential
		if routeOnly {
			m["credential_ref"], m["route_only"] = "", true
		}
	})
}

// markedCompletions returns n successful completions of GET /v1/records by
// cred, or without caller identity when cred is "". Every log value is a
// marker.
func markedCompletions(prefix string, n int, cred string, at time.Time) []observe.Observation {
	out := make([]observe.Observation, n)
	for i := range out {
		out[i] = observe.Observation{
			Source: watchApp, Service: watchApp, Environment: "production", Time: at.Add(time.Duration(i) * 10 * time.Millisecond),
			RequestID: fmt.Sprintf("%s-%s-%d", requestMarker, prefix, i), Operation: recordsOp, Status: 200,
			Outcome: observe.OutcomeSuccess, CredentialRef: cred, IntegrationRef: integrationMarker, TenantRef: tenantMarker,
			Region: regionMarker, Instance: instanceMarker,
		}
	}
	return out
}

// evidenceRun stores completions, then runs the watch evaluation, the
// evidence monitor and the delivery once, as the loops would.
func (h *harness) evidenceRun(obs []observe.Observation) {
	h.t.Helper()
	h.recordObservations(obs)
	h.w.evaluateWatches(ctx)
	h.w.monitorWatches(ctx)
	h.w.deliverDue(ctx)
}

// lossRounds stores rounds of 9 completions without caller identity and 1
// by cred, as evidenceRun does after each round.
func (h *harness) lossRounds(prefix string, rounds int, cred string, at time.Time) {
	h.t.Helper()
	for i := range rounds {
		start := at.Add(time.Duration(i) * time.Second)
		obs := markedCompletions(fmt.Sprintf("%s-%d-anon", prefix, i), 9, "", start)
		h.evidenceRun(append(obs, markedCompletions(fmt.Sprintf("%s-%d-named", prefix, i), 1, cred, start.Add(500*time.Millisecond))...))
	}
}

// coverageEvidence returns the coverage answer and the evidence of its one
// watch.
func (h *harness) coverageEvidence() (string, WatchEvidenceReport) {
	h.t.Helper()
	body := h.get("/v1/coverage")
	var cov CoverageResponse
	if err := json.Unmarshal([]byte(body), &cov); err != nil {
		h.t.Fatal(err)
	}
	if len(cov.WatchEvidence) != 1 || len(cov.WatchEvidence[0].Checks) != 1 {
		h.t.Fatalf("coverage evidence = %+v, want one watch with one check", cov.WatchEvidence)
	}
	return body, cov.WatchEvidence[0]
}

// watchNoticeCalls returns the watch notices that the provider accepted.
func watchNoticeCalls(calls []providerCall) []providerCall {
	return slices.DeleteFunc(slices.Clone(calls), func(c providerCall) bool {
		return !strings.HasPrefix(c.subject, "Monitoring ") && !strings.HasPrefix(c.subject, "Warning threshold cleared ")
	})
}

// pageCalls returns the pages that the provider accepted.
func pageCalls(calls []providerCall) []providerCall {
	return slices.DeleteFunc(slices.Clone(calls), func(c providerCall) bool { return !strings.HasPrefix(c.subject, "NW-") })
}

func requireEvidence(t *testing.T, when string, e WatchEvidenceReport, state cases.EvidenceState, missing, window int) {
	t.Helper()
	c := e.Checks[0]
	if e.WatchID != "W-1" || e.Operation != recordsOp || e.State != string(state) || c.Condition != cases.ConditionCallerIdentity ||
		c.State != string(state) || c.Missing != missing || c.Window != window || c.WindowSize != 20 || c.DegradedMissing != 10 ||
		c.RecoveredMissing != 2 {
		t.Errorf("%s: evidence = %+v, want %s with %d of %d", when, e, state, missing, window)
	}
}

// requireNoMarkers fails when a log value of the observations appears in
// a text. It never prints the text.
func requireNoMarkers(t *testing.T, texts map[string]string) {
	t.Helper()
	for name, text := range texts {
		for _, m := range logMarkers {
			if strings.Contains(text, m) {
				t.Errorf("%s holds the log value %q", name, m)
			}
		}
	}
}

// The owner's experiment, through the real watch and test-page workflow
// and the real notifier: an enabled watch on GET /v1/records for one
// credential, 5 requests by another credential, 5 and then 5 more without
// caller identity, 5 more after a restart, and then the watched
// credential. The watch warns once at the tenth request without identity
// and keeps quiet across the restart. The watched credential's first 5
// requests page but do not end the episode; a sustained run does, with one
// recovery notice. No notice, coverage answer or log line holds a log
// value.
func TestEvidenceWarnsWhenCallerIdentityDisappears(t *testing.T) {
	h, live := newLiveHarness(t)
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	h.testAndEnable()
	// The watch answers name the credential that the operator chose. The
	// coverage answers must not.
	body, e := h.coverageEvidence()
	answers := []string{body}
	if e.State != string(cases.EvidenceUnknown) {
		t.Errorf("evidence before any request = %+v", e)
	}

	at := exportAt
	h.evidenceRun(markedCompletions("other", 5, otherCredential, at))
	body, e = h.coverageEvidence()
	answers = append(answers, body)
	requireEvidence(t, "after 5 by another credential", e, cases.EvidenceOK, 0, 5)

	h.evidenceRun(markedCompletions("anon", 5, "", at.Add(time.Second)))
	h.evidenceRun(markedCompletions("anon-more", 4, "", at.Add(2*time.Second)))
	body, e = h.coverageEvidence()
	answers = append(answers, body)
	requireEvidence(t, "after 9 without identity", e, cases.EvidenceGap, 9, 14)
	if n := len(watchNoticeCalls(live.provider.recorded())); n != 0 {
		t.Fatalf("provider got %d watch notices before the tenth request", n)
	}

	h.evidenceRun(markedCompletions("anon-tenth", 1, "", at.Add(3*time.Second)))
	body, e = h.coverageEvidence()
	answers = append(answers, body)
	requireEvidence(t, "after the tenth without identity", e, cases.EvidenceDegraded, 10, 15)
	if c := e.Checks[0]; c.Since == nil || c.LastGapStart == nil || c.LastGapEnd != nil || c.Gaps != 1 || c.MissingPercent != 67 ||
		!strings.HasPrefix(c.Text, "10 of the last 15 successful requests to GET /v1/records lack caller identity (67%).") {
		t.Errorf("degraded check = %+v", c)
	}
	notices := watchNoticeCalls(live.provider.recorded())
	if len(notices) != 1 || notices[0].subject != "Monitoring degraded - W-1" || notices[0].text != degradedText(10, 15) ||
		!slices.Equal(notices[0].to, []string{firstPager}) {
		t.Fatalf("watch notices = %+v, want the degraded notice to the tested recipients", notices)
	}
	ns := ofKind(h.deliveries(), cases.KindNotice)
	if len(ns) != 1 || ns[0].Status != cases.DeliveryAccepted || ns[0].Route != "resend" || ns[0].RecipientVersion == "" {
		t.Errorf("notices = %+v, want one accepted on the tested route", ns)
	}
	if !strings.Contains(h.logs.String(), "watch evidence degraded") {
		t.Error("the detector log does not say that the watch is degraded")
	}

	// A restart while degraded keeps the state and sends nothing more.
	h.restartDetector()
	h.w.monitorWatches(ctx)
	h.w.checkApprovals(ctx)
	h.clock.Advance(time.Hour)
	h.w.deliverDue(ctx)
	body, e = h.coverageEvidence()
	answers = append(answers, body)
	requireEvidence(t, "after a restart", e, cases.EvidenceDegraded, 10, 15)
	h.evidenceRun(markedCompletions("anon-after", 5, "", at.Add(4*time.Second)))
	body, e = h.coverageEvidence()
	answers = append(answers, body)
	requireEvidence(t, "after 5 more without identity", e, cases.EvidenceDegraded, 15, 20)

	// The watched credential returns. Its first 5 requests page, and the
	// episode goes on.
	h.evidenceRun(markedCompletions("back", 5, watchedCredential, at.Add(5*time.Second)))
	calls := live.provider.recorded()
	if len(pageCalls(calls)) != 1 || len(watchNoticeCalls(calls)) != 1 {
		t.Fatalf("provider got %d pages and %d watch notices, want the page and still one notice", len(pageCalls(calls)),
			len(watchNoticeCalls(calls)))
	}
	body, e = h.coverageEvidence()
	answers = append(answers, body)
	requireEvidence(t, "after 5 by the watched credential", e, cases.EvidenceDegraded, 15, 20)

	// 13 more with identity leave 2 without it among the last 20.
	h.evidenceRun(markedCompletions("steady", 12, watchedCredential, at.Add(6*time.Second)))
	if n := len(watchNoticeCalls(live.provider.recorded())); n != 1 {
		t.Fatalf("provider got %d watch notices after 17 with identity, want 1", n)
	}
	last := markedCompletions("steady-last", 1, watchedCredential, at.Add(7*time.Second))
	h.evidenceRun(last)
	notices = watchNoticeCalls(live.provider.recorded())
	if len(notices) != 2 || notices[1].subject != "Warning threshold cleared - W-1" || notices[1].text != recoveredText(last[0].Time, 2, 20) ||
		!slices.Equal(notices[1].to, []string{firstPager}) {
		t.Fatalf("watch notices = %+v, want the recovery notice", notices)
	}
	if n := len(pageCalls(live.provider.recorded())); n != 1 {
		t.Errorf("provider got %d pages, want the one page of the open case", n)
	}
	body, e = h.coverageEvidence()
	answers = append(answers, body)
	requireEvidence(t, "after the sustained run", e, cases.EvidenceGap, 2, 20)
	if c := e.Checks[0]; c.LastGapStart == nil || c.LastGapEnd == nil || !c.LastGapEnd.Equal(last[0].Time) || c.Gaps != 1 {
		t.Errorf("gap history = %+v", c)
	}
	var cov CoverageResponse
	if err := json.Unmarshal([]byte(body), &cov); err != nil || cov.LastPage == nil || cov.LastPage.Status != "accepted" {
		t.Errorf("last page = %+v, %v", cov.LastPage, err)
	}

	texts := map[string]string{"the detector log": h.logs.String(), "the notifier log": live.logs.String()}
	for i, a := range answers {
		texts[fmt.Sprintf("coverage answer %d", i+1)] = a
	}
	for i, c := range watchNoticeCalls(live.provider.recorded()) {
		texts[fmt.Sprintf("watch notice %d", i+1)] = c.subject + "\n" + c.text
	}
	for _, d := range ofKind(h.deliveries(), cases.KindNotice) {
		texts["the stored notice "+d.Key()] = d.Symptom
	}
	requireNoMarkers(t, texts)
}

// Nine requests without caller identity and one by the watched
// credential, ten times, with the evidence service down and the
// investigator failing every call. The watch pages once for its case and
// warns once, and coverage shows the share of the window.
func TestIntermittentLossWarnsOnce(t *testing.T) {
	h, live := newLiveHarness(t)
	h.evidence.setDown(true)
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	h.testAndEnable()
	h.lossRounds("loss", 10, watchedCredential, exportAt)

	calls := live.provider.recorded()
	notices := watchNoticeCalls(calls)
	if len(notices) != 1 || notices[0].text != degradedText(10, 11) {
		t.Fatalf("watch notices = %+v, want one at the tenth request without identity", notices)
	}
	if n := len(pageCalls(calls)); n != 1 {
		t.Errorf("provider got %d pages, want the page of the case", n)
	}
	body, e := h.coverageEvidence()
	requireEvidence(t, "after 90 of 100 without identity", e, cases.EvidenceDegraded, 18, 20)
	if c := e.Checks[0]; c.MissingPercent != 90 || c.Gaps != 1 ||
		!strings.HasPrefix(c.Text, "18 of the last 20 successful requests to GET /v1/records lack caller identity (90%).") {
		t.Errorf("check = %+v", c)
	}
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("the investigator got %d calls, want none: a watch case needs no model", n)
	}
	requireNoMarkers(t, map[string]string{"the coverage answer": body, "the watch notice": notices[0].text})
}

// A route-only watch meets the same loss, with the evidence service down
// and the investigator failing every call. It matches any caller, so it
// never shows a gap, stays healthy and sends no watch notice, and every
// case it opens pages. It needs no extra setup or recovery action.
func TestRouteOnlyWatchStaysHealthyUnderLoss(t *testing.T) {
	h, live := newLiveHarness(t)
	h.evidence.setDown(true)
	h.failInvestigator()
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(true), http.StatusCreated)
	h.testAndEnable()
	h.evidenceRun(markedCompletions("first", 1, "", exportAt.Add(-time.Minute)))
	if _, e := h.coverageEvidence(); e.State != string(cases.EvidenceOK) || e.Checks[0].MissingStart != nil || e.Checks[0].Missing != 1 {
		t.Errorf("evidence after one request without identity = %+v, want ok without a gap", e)
	}
	h.lossRounds("loss", 10, otherCredential, exportAt)
	if n := len(pageCalls(live.provider.recorded())); n != 1 {
		t.Fatalf("provider got %d pages, want the page of the first case", n)
	}
	h.mustOperator(http.MethodPost, "/v1/incidents/NW-42/resolution", `{"actor": "jon", "reason": "Checked"}`, http.StatusOK)
	h.lossRounds("again", 10, otherCredential, exportAt.Add(time.Hour))

	calls := live.provider.recorded()
	if pages := pageCalls(calls); len(pages) != 2 || !strings.HasPrefix(pages[0].subject, "NW-42 ") || !strings.HasPrefix(pages[1].subject, "NW-43 ") {
		t.Errorf("pages = %+v, want one page for each of the two cases", pages)
	}
	if n := len(watchNoticeCalls(calls)); n != 0 {
		t.Errorf("provider got %d watch notices, want none", n)
	}
	_, e := h.coverageEvidence()
	c := e.Checks[0]
	if e.State != string(cases.EvidenceOK) || c.NeedsIdentity || c.Missing != 18 || c.Window != 20 || c.Gaps != 0 ||
		c.MissingStart != nil || !strings.Contains(c.Text, "The watch matches any caller, so it needs no caller identity.") {
		t.Errorf("evidence = %+v", e)
	}
	for _, d := range ofKind(h.deliveries(), cases.KindPage) {
		if d.Status != cases.DeliveryAccepted {
			t.Errorf("page %s is %s, want accepted", d.Key(), d.Status)
		}
	}
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("the investigator got %d calls, want none", n)
	}
}

// An observe-only watch shows the degraded state in coverage and sends
// nothing.
func TestObserveOnlyWatchShowsDegradedEvidence(t *testing.T) {
	h, live := newLiveHarness(t)
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	h.evidenceRun(markedCompletions("anon", 10, "", exportAt))
	_, e := h.coverageEvidence()
	requireEvidence(t, "observe-only", e, cases.EvidenceDegraded, 10, 10)
	if e.Status != WatchStatusObserveOnly {
		t.Errorf("status = %s", e.Status)
	}
	if n := len(live.provider.recorded()); n != 0 {
		t.Errorf("provider got %d messages, want none", n)
	}
	if ns := ofKind(h.deliveries(), cases.KindNotice); len(ns) != 0 {
		t.Errorf("notices = %+v, want none", ns)
	}
}

// The recipients change after the watch's test page, and the approval
// check finds it. The watch then degrades: its notice waits with its
// pages, and only the notice that asks for a new test page goes out. A
// new test page and enabling keep the old notice private, and the watch is
// still degraded, so the new recipients get one current notice. A release
// of notices sends the old one too.
func TestHeldWatchHoldsItsEvidenceNotice(t *testing.T) {
	h, live := newLiveHarness(t)
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	h.testAndEnable()
	live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
	h.w.checkApprovals(ctx)
	h.w.deliverDue(ctx)

	h.evidenceRun(markedCompletions("anon", 10, "", exportAt))
	h.clock.Advance(time.Hour)
	h.w.deliverDue(ctx)
	calls := live.provider.recorded()
	if len(calls) != 2 || !calls[1].isNotice() || len(watchNoticeCalls(calls)) != 0 {
		t.Fatalf("provider got %d messages, want the test page and the notice that asks for a new test page", len(calls))
	}
	_, e := h.coverageEvidence()
	requireEvidence(t, "while held", e, cases.EvidenceDegraded, 10, 10)
	if e.HeldNotices != 1 {
		t.Errorf("held notices = %d, want 1", e.HeldNotices)
	}
	ns := ofKind(h.deliveries(), cases.KindNotice)
	if len(ns) != 2 || ns[1].Status != cases.DeliveryPending || ns[1].Attempts != 0 {
		t.Errorf("notices = %+v, want the watch notice pending and never tried", ns)
	}

	_, r := h.reapprove("jon", false)
	if r.Recovery == nil || r.Recovery.BacklogChoice != cases.BacklogKeptPrivate || r.Released != 0 {
		t.Errorf("enable receipt = %+v, want the held notice kept private", r)
	}
	if dw := r.Watch.DeliveryWarning; dw == nil || dw.Code != cases.WarningHeldBacklog || dw.HeldNotices != 1 || dw.NoticeRelease == nil {
		t.Errorf("delivery warning after the new approval = %+v, want one held evidence notice", dw)
	}
	h.w.monitorWatches(ctx)
	h.w.deliverDue(ctx)
	notices := watchNoticeCalls(live.provider.recorded())
	if len(notices) != 1 || notices[0].text != withheldDegradedText || !slices.Equal(notices[0].to, []string{secondPager}) {
		t.Fatalf("watch notices = %+v, want one current degraded notice to the new recipients", notices)
	}
	if _, e := h.coverageEvidence(); e.HeldNotices != 1 {
		t.Errorf("held notices after the new approval = %d, want the old one", e.HeldNotices)
	}

	h.mustOperator(http.MethodPost, "/v1/watches/W-1/release", `{"actor": "jon", "notices": true}`, http.StatusOK)
	h.w.deliverDue(ctx)
	if notices := watchNoticeCalls(live.provider.recorded()); len(notices) != 2 || !slices.Equal(notices[1].to, []string{secondPager}) {
		t.Errorf("watch notices after the release = %+v, want the old one to the new recipients too", notices)
	}
	if _, e := h.coverageEvidence(); e.HeldNotices != 0 {
		t.Errorf("held notices after the release = %d", e.HeldNotices)
	}
}

// The recipients change after the degraded notice was queued and before
// it went out. The notifier refuses it and sends nothing. The notice waits,
// and one notice that asks for a new test page goes to the primary route.
func TestRefusedEvidenceNoticeWaits(t *testing.T) {
	h, live := newLiveHarness(t)
	h.mustOperator(http.MethodPost, "/v1/watches", recordsWatchBody(false), http.StatusCreated)
	h.testAndEnable()
	h.recordObservations(markedCompletions("anon", 10, "", exportAt))
	h.w.monitorWatches(ctx)
	live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
	h.w.deliverDue(ctx)
	h.clock.Advance(time.Hour)
	h.w.deliverDue(ctx)

	calls := live.provider.recorded()
	if len(calls) != 2 || !calls[1].isNotice() || len(watchNoticeCalls(calls)) != 0 {
		t.Fatalf("provider got %d messages, want the test page and the notice that asks for a new test page", len(calls))
	}
	if !strings.Contains(h.logs.String(), "notice held") || !strings.Contains(h.logs.String(), "error_code=recipients_changed") {
		t.Error("the detector log does not say that the watch notice waits")
	}
	list := h.get("/v1/watches")
	if dw := watchList(t, list).Watches[0].DeliveryWarning; dw == nil || dw.Code != cases.WarningRecipientsChanged {
		t.Errorf("delivery warning = %+v", dw)
	}
	if _, e := h.coverageEvidence(); e.HeldNotices != 1 || e.State != string(cases.EvidenceDegraded) {
		t.Errorf("evidence = %+v, want degraded with the notice held", e)
	}
}
