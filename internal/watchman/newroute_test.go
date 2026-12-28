package watchman

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
)

const guestsRoute = "/v1/:tenant/guests"

// The owner approved /v1/:tenant/guests and turned on new-route detection.
// The app logs a synthetic tenant in its route template field by mistake.
// Live intake and a history import count the lines as excluded, and no
// stored row, log, case, page, coverage or API response holds the tenant.
// A new route shape with the tenant is stored with {unknown} in its place
// and opens a new-operation case without it. A fresh completion on the
// approved route from the watched credential still matches the watch and
// pages.
func TestRouteValueStaysOutOfTheLiveBaseline(t *testing.T) {
	const tenant = "nwtenantmarker7f3a"
	b := newBaselineHarnessWith(t, []string{recordsRoute, guestsRoute}, func(c *config.Config) {
		c.Feeds[0].DetectNewRoutes = true
	})
	b.enableWatch(string(rawJSON(map[string]any{
		"actor": "jon", "source": demoApp, "service": demoApp, "environment": "production",
		"operation": "GET " + guestsRoute, "credential_ref": vendorCred, "route_only": false, "outcome": "success", "mapping_version": 1,
	})))
	for h := range 8 {
		b.steady(hourAt(h), 5)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	for i := range 3 {
		b.feed.send(t, vendorLine("/v1/"+tenant+"/guests", vendorCred, fmt.Sprintf("value-%d", i), hourAt(7).Add(time.Minute)))
	}
	eventuallyTrue(t, "the lines with a value are excluded", func() bool { return liveStatus(t, b.store, demoApp).Excluded == 3 })
	b.send("/v1/"+tenant+"/rooms", vendorCred, 2, hourAt(7).Add(2*time.Minute), time.Minute)

	var export bytes.Buffer
	for i := range 2 {
		export.Write(flyLine(t, demoApp, vendorLine("/v1/"+tenant+"/guests", vendorCred, fmt.Sprintf("hist-%d", i), hourAt(6))))
		export.WriteByte('\n')
	}
	if up := b.historyUpload(export.Bytes()); len(up.Observations) != 0 {
		t.Fatalf("the local reader kept %+v", up.Observations)
	}
	forged := HistoryUpload{Binding: b.historyUpload(nil).Binding, Observations: []HistoryObservation{{Time: hourAt(6),
		RequestID: "forged-1", Operation: "GET /v1/" + tenant + "/rooms", Status: 200, UnapprovedRoute: true}}}
	for _, route := range []string{"/v1/" + tenant + "/guests", "/v1/" + tenant + "/rooms", "/v1/{unknown}/" + tenant} {
		forged.Observations[0].Operation = "GET " + route
		status, body := b.postHistory(forged)
		if status != http.StatusUnprocessableEntity || !strings.Contains(body, "stores no completion on this route") || strings.Contains(body, tenant) {
			t.Errorf("a forged observation on %s = %d %s", route, status, body)
		}
	}

	b.evaluateAt(afterWindow(hourAt(7)))
	incs := b.baselineCases()
	if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineNewOperation ||
		incs[0].Fingerprint.Operation != "GET /v1/{unknown}/{unknown}" || incs[0].BaselineMembers != 2 {
		t.Fatalf("baseline cases = %+v, want one new operation without the tenant", incs)
	}
	if _, c := b.checked(incs[0].CaseID()); !c.Unapproved || string(c.Watch) != "null" {
		t.Errorf("checked case: unapproved %v, watch %s", c.Unapproved, c.Watch)
	}
	b.outboxFollowsSeverity()
	// The new operation's case has no credential, so it pages at once. Send
	// that page first, so the count below holds only the watch's page.
	b.w.deliverDue(ctx)
	before := len(b.pages())

	b.send(guestsRoute, vendorCred, 1, hourAt(7).Add(4*time.Minute), time.Second)
	b.w.evaluateWatches(ctx)
	b.w.deliverDue(ctx)
	if pages := b.pages(); len(pages) != before+1 {
		t.Errorf("pages = %v; the approved route matches the watch and pages once", pages)
	}
	if got := b.coverageJSON().Feeds[0].Counts.Excluded; got != 3 {
		t.Errorf("coverage shows %d excluded completions, want 3", got)
	}
	for _, o := range storedObservations(t, b.store) {
		if strings.Contains(o.Operation, tenant) {
			t.Errorf("stored %+v", o)
		}
	}

	var responses []string
	for _, path := range []string{"/v1/incidents", "/v1/coverage", "/v1/watches"} {
		_, _, body := b.operatorCall(http.MethodGet, path, "bearer "+operatorToken, "")
		responses = append(responses, body)
	}
	for _, inc := range b.incidents() {
		_, _, body := b.operatorCall(http.MethodGet, "/v1/incidents/"+inc.CaseID(), "bearer "+operatorToken, "")
		_, _, page := b.operatorCall(http.MethodGet, "/cases/"+inc.CaseID(), "basic "+operatorToken, "")
		responses = append(responses, body, page)
	}
	_, msgs := b.notifier.calls()
	_, exports := b.notifier.exported()
	b.investigator.mu.Lock()
	responses = append(responses, fmt.Sprintf("%+v %+v %+v", msgs, exports, b.investigator.calls))
	b.investigator.mu.Unlock()
	for _, r := range responses {
		if strings.Contains(r, tenant) {
			t.Errorf("a response or a connector call holds the tenant marker: %.400s", r)
		}
	}
	b.noMarkers(tenant)
}
