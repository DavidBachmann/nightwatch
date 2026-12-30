package detector

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// sessionPage opens a page with the session.
func (h *harness) sessionPage(path, cookie string) (int, string) {
	h.t.Helper()
	resp, page := h.pageCall(http.MethodGet, path, withCookie(navigate(), cookie), nil)
	return resp.StatusCode, page
}

// postCaseForm posts a case form from the detector's own page.
func (h *harness) postCaseForm(path, cookie string, form url.Values) (*http.Response, string) {
	h.t.Helper()
	return h.pageCall(http.MethodPost, path, h.sameOriginHeader(cookie), form)
}

// operatorAudit returns the acknowledgement and resolution rows of a case
// without their times.
func (h *harness) operatorAudit(id int64) []cases.AuditEntry {
	h.t.Helper()
	rec, err := h.store.CaseRecord(ctx, id)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []cases.AuditEntry
	for _, a := range rec.Audit {
		if a.Action == cases.AuditIncidentAcknowledged || a.Action == cases.AuditIncidentResolved {
			a.At, a.Sequence = time.Time{}, 0
			out = append(out, a)
		}
	}
	return out
}

// Acknowledge and Resolve on the case page call the same code as the API:
// the audit rows match those of the API with the web actor. Each action
// goes back to the case page, which shows the new state and a short
// confirmation.
func TestCaseActionsThroughTheBrowser(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	_, cookie := h.signIn("")
	status, page := h.sessionPage("/cases/NW-42", cookie)
	if status != http.StatusOK {
		t.Fatalf("GET /cases/NW-42 = %d", status)
	}
	for _, want := range []string{`id="acknowledge-form"`, `action="/cases/NW-42/acknowledgement"`, `id="acknowledge" class="button primary"`,
		`id="resolve-panel"`, `id="resolve" class="button secondary"`, `id="resolve-form"`, `action="/cases/NW-42/resolution"`,
		`id="resolve-reason" name="reason"`, `maxlength="500" required`, `id="resolve-submit"`, `data-acknowledged="false"`,
		`data-state="investigating"`, `data-refresh="on"`, `<script src="/assets/case.js" defer></script>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the open case page lacks %s", want)
		}
	}
	token := formToken(t, page)

	h.clock.Advance(time.Minute)
	resp, _ := h.postCaseForm("/cases/NW-42/acknowledgement", cookie, url.Values{formTokenField: {token}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/cases/NW-42?done=acknowledged" {
		t.Fatalf("acknowledge = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, page = h.sessionPage(resp.Header.Get("Location"), cookie)
	for _, want := range []string{`data-acknowledged="true"`, `id="case-message" class="flash" role="status"`, "You acknowledged the case.",
		`<div id="fact-acknowledged" class="fact"><dt>Acknowledged</dt><dd><span class="data">` + stamp(h.clock.Now()) + `</span> by web-ui</dd>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page after acknowledge lacks %s", want)
		}
	}
	if strings.Contains(page, `id="acknowledge"`) || !strings.Contains(page, `id="resolve-panel"`) {
		t.Error("after acknowledge the page must offer Resolve only")
	}
	// Only a fixed outcome name confirms anything.
	if _, page = h.sessionPage("/cases/NW-42?done=%3Cb%3Ex", cookie); strings.Contains(page, `id="case-message"`) {
		t.Error("an unknown outcome shows a message")
	}

	h.clock.Advance(time.Minute)
	reason := "Owner checked the reads and rotated the key"
	resp, _ = h.postCaseForm("/cases/NW-42/resolution", cookie, url.Values{formTokenField: {token}, "reason": {"  " + reason + " "}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/cases/NW-42?done=resolved" {
		t.Fatalf("resolve = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, page = h.sessionPage(resp.Header.Get("Location"), cookie)
	for _, want := range []string{`data-state="resolved"`, `data-refresh="off"`, "You resolved the case.",
		`<span class="data">` + stamp(h.clock.Now()) + `</span> by web-ui: ` + reason + `</dd>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page after resolve lacks %s", want)
		}
	}
	for _, gone := range []string{`id="resolve-panel"`, `id="acknowledge"`, `/assets/case.js`, `id="case-updated"`} {
		if strings.Contains(page, gone) {
			t.Errorf("the resolved case page still has %s", gone)
		}
	}

	// The API path with the same actor writes the same audit rows.
	api := newHarness(t, alwaysAccept)
	api.openSpike()
	api.mustOperator(http.MethodPost, "/v1/incidents/NW-42/acknowledgements", `{"actor": "web-ui"}`, http.StatusCreated)
	api.mustOperator(http.MethodPost, "/v1/incidents/NW-42/resolution", `{"actor": "web-ui", "reason": "`+reason+`"}`, http.StatusOK)
	if got, want := h.operatorAudit(42), api.operatorAudit(42); len(got) != 2 || !slices.Equal(got, want) {
		t.Errorf("audit through the page = %+v\nthrough the API = %+v", got, want)
	}

	// A resolved case refuses a second resolution with a message on its
	// page. A repeated acknowledgement keeps the first, as in the API, and
	// confirms nothing.
	resp, page = h.postCaseForm("/cases/NW-42/resolution", cookie, url.Values{formTokenField: {token}, "reason": {"again"}})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(page, `role="alert"`) ||
		!strings.Contains(page, "The case is already resolved. Nothing changed.") ||
		resp.Header.Get("Content-Security-Policy") != pageSecurityPolicy {
		t.Errorf("POST a second resolution = %d", resp.StatusCode)
	}
	resp, _ = h.postCaseForm("/cases/NW-42/acknowledgement", cookie, url.Values{formTokenField: {token}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/cases/NW-42" {
		t.Errorf("POST a second acknowledgement = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if n := len(h.operatorAudit(42)); n != 2 {
		t.Errorf("audit rows after the repeated actions = %d, want 2", n)
	}
	// A case resolved without an acknowledgement refuses one.
	other := newHarness(t, alwaysAccept)
	other.openSpike()
	other.mustOperator(http.MethodPost, "/v1/incidents/NW-42/resolution", `{"reason": "Checked"}`, http.StatusOK)
	_, otherCookie := other.signIn("")
	_, otherPage := other.sessionPage("/cases", otherCookie)
	resp, page = other.postCaseForm("/cases/NW-42/acknowledgement", otherCookie, url.Values{formTokenField: {formToken(t, otherPage)}})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(page, "The case is already resolved. Nothing changed.") {
		t.Errorf("POST an acknowledgement of a resolved case = %d", resp.StatusCode)
	}
	resp, page = h.postCaseForm("/cases/NW-7/acknowledgement", cookie, url.Values{formTokenField: {token}})
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(page, "Nightwatch has no case <span class=\"data\">NW-7</span>.") {
		t.Errorf("POST for an unknown case = %d", resp.StatusCode)
	}
}

// A resolution needs a reason within the API's limit. A refused reason
// opens the form again with the text and the problem.
func TestCaseResolveReason(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	_, cookie := h.signIn("")
	_, page := h.sessionPage("/cases/NW-42", cookie)
	token := formToken(t, page)
	long := strings.Repeat("é", maxReasonRunes+1)
	for _, tt := range []struct{ name, reason, message string }{
		{"empty", "", "Reason is required."},
		{"blank", "   ", "Reason is required."},
		{"too long", long, "Reason must be at most 500 characters."},
		{"control character", "done\x1b[2J", "Reason must not contain control or format characters."},
	} {
		resp, page := h.postCaseForm("/cases/NW-42/resolution", cookie, url.Values{formTokenField: {token}, "reason": {tt.reason}})
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(page, `<details id="resolve-panel" class="resolve" open>`) ||
			!strings.Contains(page, `aria-invalid="true"`) || !strings.Contains(page, tt.message) {
			t.Errorf("%s: POST = %d, want 422 with the form open and %q", tt.name, resp.StatusCode, tt.message)
		}
		if tt.name == "too long" && !strings.Contains(page, ">"+long+"</textarea>") {
			t.Errorf("%s: the form lost the reason", tt.name)
		}
	}
	if v := h.caseJSON("/v1/incidents/NW-42"); v.Resolved != nil {
		t.Errorf("a refused reason resolved the case: %+v", v.Resolved)
	}
	exact := strings.Repeat("é", maxReasonRunes)
	if resp, _ := h.postCaseForm("/cases/NW-42/resolution", cookie, url.Values{formTokenField: {token}, "reason": {exact}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a reason of exactly %d characters = %d", maxReasonRunes, resp.StatusCode)
	}
}

// The case forms pass only from the detector's own pages with the session's
// form token. HTTP Basic reads the page without forms, and a POST without
// a session goes to the sign-in page.
func TestCaseFormChecks(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	_, cookie := h.signIn("")
	_, page := h.sessionPage("/cases/NW-42", cookie)
	token := formToken(t, page)
	session := sessionCookie + "=" + cookie
	for _, path := range []string{"/cases/NW-42/acknowledgement", "/cases/NW-42/resolution"} {
		for _, tt := range []struct {
			name   string
			header http.Header
			token  string
		}{
			{"cross-site", http.Header{"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"navigate"}, "Origin": {"https://evil.example"}}, token},
			{"another origin", http.Header{"Origin": {"https://evil.example"}}, token},
			{"missing form token", http.Header{"Origin": {h.operator.URL}}, ""},
			{"wrong form token", http.Header{"Origin": {h.operator.URL}}, otherToken(token)},
		} {
			hd := tt.header.Clone()
			hd.Set("Cookie", session)
			form := url.Values{"reason": {"Checked"}}
			if tt.token != "" {
				form.Set(formTokenField, tt.token)
			}
			if resp, _ := h.pageCall(http.MethodPost, path, hd, form); resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s %s = %d, want 403", tt.name, path, resp.StatusCode)
			}
		}
		if status, _, _ := h.operatorCall(http.MethodGet, path, "basic "+operatorToken, ""); status != http.StatusMethodNotAllowed {
			t.Errorf("GET %s = %d, want 405", path, status)
		}
		hd := http.Header{"Origin": {h.operator.URL}, "Authorization": {"Basic " + basicToken()}}
		resp, _ := h.pageCall(http.MethodPost, path, hd, url.Values{formTokenField: {token}, "reason": {"Checked"}})
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/sign-in" {
			t.Errorf("POST %s with HTTP Basic = %d to %q, want the sign-in page", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	if v := h.caseJSON("/v1/incidents/NW-42"); v.Acknowledged != nil || v.Resolved != nil {
		t.Errorf("a refused form changed the case: %+v %+v", v.Acknowledged, v.Resolved)
	}

	status, _, page := h.operatorCall(http.MethodGet, "/cases/NW-42", "basic "+operatorToken, "")
	if status != http.StatusOK || !strings.Contains(page, `id="sign-in-to-act"`) ||
		!strings.Contains(page, `<a href="/sign-in?next=/cases/NW-42">Sign in</a> to acknowledge or resolve this case.`) {
		t.Errorf("GET /cases/NW-42 with HTTP Basic = %d, want the sign-in line", status)
	}
	for _, gone := range []string{`id="acknowledge"`, `id="resolve"`, `name="form_token"`, `<form`} {
		if strings.Contains(page, gone) {
			t.Errorf("the page with HTTP Basic has %s", gone)
		}
	}
	if strings.Contains(h.logs.String(), token) {
		t.Error("the form token reached the log")
	}
}

func basicToken() string {
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("anyone", operatorToken)
	return strings.TrimPrefix(req.Header.Get("Authorization"), "Basic ")
}

// countEvidenceReads counts the reads of the evidence list from now on.
func (h *harness) countEvidenceReads() *atomic.Int32 {
	var n atomic.Int32
	h.evidence.mu.Lock()
	h.evidence.listHook = func(*http.Request) { n.Add(1) }
	h.evidence.mu.Unlock()
	return &n
}

// caseLiveJSON reads a case's live.json as the page script does.
func (h *harness) caseLiveJSON(path, cookie string) (int, CaseLive) {
	h.t.Helper()
	hd := http.Header{"Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Site": {"same-origin"}, "Accept": {"application/json"}}
	if cookie != "" {
		hd.Set("Cookie", sessionCookie+"="+cookie)
	}
	resp, body := h.pageCall(http.MethodGet, path, hd, nil)
	var v CaseLive
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			h.t.Fatal(err)
		}
	}
	return resp.StatusCode, v
}

var dataKeyPattern = regexp.MustCompile(`data-key="([^"]+)"`)

// The case's live.json needs the session or the token, and holds what the
// page shows: the state, the counts, the page, the check, the timeline
// under the page's own keys, and the evidence rows.
func TestCaseLiveJSON(t *testing.T) {
	h := reportedCase(t, false)
	_, cookie := h.signIn("")
	if status, _ := h.caseLiveJSON("/cases/NW-42/live.json", ""); status != http.StatusUnauthorized {
		t.Errorf("live.json without a session = %d, want 401", status)
	}
	hd := http.Header{"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"cors"}, "Cookie": {sessionCookie + "=" + cookie}}
	if resp, _ := h.pageCall(http.MethodGet, "/cases/NW-42/live.json", hd, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site live.json = %d, want 403", resp.StatusCode)
	}
	if status, _, _ := h.operatorCall(http.MethodGet, "/cases/NW-42/live.json", "basic "+operatorToken, ""); status != http.StatusOK {
		t.Errorf("live.json with HTTP Basic = %d", status)
	}
	if status, _ := h.caseLiveJSON("/cases/NW-7/live.json", cookie); status != http.StatusNotFound {
		t.Errorf("live.json of an unknown case = %d, want 404", status)
	}
	for _, path := range []string{"/assets/case.js"} {
		if status, _, _ := h.operatorCall(http.MethodGet, path, "", ""); status != http.StatusUnauthorized {
			t.Errorf("GET %s without auth = %d, want 401", path, status)
		}
		status, header, script := h.operatorCall(http.MethodGet, path, "basic "+operatorToken, "")
		if status != http.StatusOK || header.Get("Content-Type") != "text/javascript; charset=utf-8" ||
			strings.Contains(script, "innerHTML") || strings.Contains(script, "style=") {
			t.Errorf("GET %s = %d %q", path, status, header.Get("Content-Type"))
		}
	}

	_, page := h.sessionPage("/cases/NW-42", cookie)
	status, v := h.caseLiveJSON("/cases/NW-42/live.json", cookie)
	if status != http.StatusOK {
		t.Fatalf("live.json = %d", status)
	}
	if v.CaseID != "NW-42" || v.State != "needs_human" || v.StateTone != toneUnexplained || v.StateLabel != "Human review" ||
		v.Page.State != pageAccepted || v.Page.Tone != toneHealthy || v.Check.Verification != "verified" || len(v.Check.Rules) != 2 ||
		!v.HasReport || v.Acknowledged != nil || v.Resolved != nil || !v.UpdatedAt.Equal(h.clock.Now()) {
		t.Errorf("live.json = %+v", v)
	}
	var ids []string
	for _, c := range v.Counts {
		ids = append(ids, c.ID)
	}
	if !slices.Equal(ids, []string{"count-requests", "count-matched", "count-unexplained", "count-coverage"}) || v.Counts[2].Value != "847" {
		t.Errorf("counts = %+v", v.Counts)
	}
	var keys []string
	for _, m := range dataKeyPattern.FindAllStringSubmatch(page, -1) {
		keys = append(keys, m[1])
	}
	var jsonKeys []string
	for _, e := range v.Timeline {
		jsonKeys = append(jsonKeys, e.Key)
	}
	if len(keys) == 0 || !slices.Equal(keys, jsonKeys) {
		t.Errorf("timeline keys of the page %v differ from live.json %v", keys, jsonKeys)
	}
	if len(v.Evidence) != 9 || v.Evidence[0].EvidenceID != "E1" || len(v.Evidence[0].Strict) == 0 || v.EvidenceError != "" {
		t.Errorf("evidence = %d rows, error %q", len(v.Evidence), v.EvidenceError)
	}
	for _, e := range v.Evidence {
		if !strings.Contains(page, `<tr id="`+e.EvidenceID+`">`) {
			t.Errorf("the page lacks the row of %s", e.EvidenceID)
		}
	}

	// After an acknowledgement live.json says so, and the page JSON never
	// holds the investigator's raw answer.
	h.mustOperator(http.MethodPost, "/v1/incidents/NW-42/acknowledgements", `{"actor": "dana"}`, http.StatusCreated)
	_, _, body := h.operatorCall(http.MethodGet, "/cases/NW-42/live.json", "basic "+operatorToken, "")
	if _, v = h.caseLiveJSON("/cases/NW-42/live.json", cookie); v.Acknowledged == nil || v.Acknowledged.By != "dana" {
		t.Errorf("acknowledged = %+v", v.Acknowledged)
	}
	if hasMarker(body) || strings.Contains(body, `"detail"`) {
		t.Errorf("live.json shows the investigator's raw answer: %.300s", body)
	}
}

// The evidence service audits every read, so the refreshes of a case page
// read it at most every two seconds while the case's job runs, and never
// when no job runs.
func TestCaseLiveJSONEvidenceReads(t *testing.T) {
	t.Run("no job runs", func(t *testing.T) {
		h := reportedCase(t, false)
		_, cookie := h.signIn("")
		reads := h.countEvidenceReads()
		h.sessionPage("/cases/NW-42", cookie)
		if n := reads.Load(); n != 1 {
			t.Fatalf("the page read the evidence %d times, want 1", n)
		}
		for range 5 {
			h.clock.Advance(3 * time.Second)
			if status, v := h.caseLiveJSON("/cases/NW-42/live.json", cookie); status != http.StatusOK || len(v.Evidence) != 9 {
				t.Fatalf("live.json = %d with %d rows", status, len(v.Evidence))
			}
		}
		if n := reads.Load(); n != 1 {
			t.Errorf("evidence reads after five refreshes = %d, want the page's 1", n)
		}
	})
	t.Run("job runs", func(t *testing.T) {
		h := newHarness(t, alwaysAccept)
		h.openSpike()
		h.evidence.setRows(demoRows(false))
		_, cookie := h.signIn("")
		reads := h.countEvidenceReads()
		h.sessionPage("/cases/NW-42", cookie)
		for i, step := range []struct {
			advance time.Duration
			want    int32
		}{{0, 1}, {time.Second, 1}, {time.Second, 2}, {500 * time.Millisecond, 2}, {1500 * time.Millisecond, 3}} {
			h.clock.Advance(step.advance)
			for range 3 {
				h.caseLiveJSON("/cases/NW-42/live.json", cookie)
			}
			if n := reads.Load(); n != step.want {
				t.Errorf("step %d: evidence reads = %d, want %d", i, n, step.want)
			}
		}
		// Once the job ends, one more read stores the final evidence.
		h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
		h.dispatch()
		before := reads.Load()
		for range 3 {
			h.clock.Advance(3 * time.Second)
			h.caseLiveJSON("/cases/NW-42/live.json", cookie)
		}
		if n := reads.Load() - before; n != 1 {
			t.Errorf("evidence reads after the job ended = %d, want 1", n)
		}
	})
}

// The cache of evidence reads holds at most maxCachedCases cases, and a
// new case drops the one that a page used least recently.
func TestCaseEvidenceCacheBound(t *testing.T) {
	var c caseEvidenceCache
	at := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	for id := range int64(maxCachedCases) {
		c.entry(id+1, at.Add(time.Duration(id)*time.Second))
	}
	c.entry(1, at.Add(time.Hour))
	c.entry(1000, at.Add(2*time.Hour))
	_, kept := c.byCase[1]
	_, dropped := c.byCase[2]
	if len(c.byCase) != maxCachedCases || !kept || dropped {
		t.Errorf("cache holds %d cases, case 1 %v, case 2 %v; want the least recently used case 2 dropped", len(c.byCase), kept, dropped)
	}
}

// The coverage page shows the feeds and the watches of GET /v1/coverage in
// tables, each state as a pill with a label, under the strict policy.
func TestCoveragePage(t *testing.T) {
	h := newHarness(t, alwaysAccept, func(c *config.Config) {
		web := feedConfig(t, feed.DefaultServer)
		web.Name, web.FlyApp = "web", "fictionalco-web"
		c.Feeds = []config.Feed{feedConfig(t, feed.DefaultServer), web}
	})
	if status, _, _ := h.operatorCall(http.MethodGet, "/coverage", "", ""); status != http.StatusUnauthorized {
		t.Errorf("GET /coverage without auth = %d, want 401", status)
	}
	if resp, _ := h.pageCall(http.MethodGet, "/coverage", navigate(), nil); resp.StatusCode != http.StatusSeeOther ||
		resp.Header.Get("Location") != "/sign-in?next=%2Fcoverage" {
		t.Errorf("navigation to /coverage without a session = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	now := h.clock.Now()
	f := feedConfig(t, feed.DefaultServer)
	binding, err := feed.BindingDigest(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
	if err != nil {
		t.Fatal(err)
	}
	st, err := h.store.StartFeed(ctx, "api", feedApp, "production", binding, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	st.Connected, st.LastCheckAt, st.LastMessageAt = true, now.Add(-5*time.Second), now.Add(-3*time.Second)
	st.Stored, st.FieldRejects = 1234, 7
	if err := h.store.SaveFeedStatus(ctx, st); err != nil {
		t.Fatal(err)
	}
	lost := int64(12)
	if _, err := h.store.SaveFeedGap(ctx, cases.FeedGap{Feed: "api", Reason: feed.GapDisconnected, Start: now.Add(-30 * time.Minute),
		End: now.Add(-29 * time.Minute), Lost: &lost}); err != nil {
		t.Fatal(err)
	}

	_, cookie := h.signIn("/coverage")
	resp, page := h.pageCall(http.MethodGet, "/coverage", withCookie(navigate(), cookie), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /coverage = %d", resp.StatusCode)
	}
	for _, want := range []string{`id="nav-coverage" href="/coverage" aria-current="page"`, `Feeds <span class="count-badge data">2</span>`,
		`<tr id="feed-api" data-state="waiting_for_first_request" data-reason="no_verified_request_yet">`,
		`<span class="pill tone-gap"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-gap"></use></svg><span>Waiting for first verified request</span></span>`,
		`<tr id="feed-web" data-state="coverage_impaired" data-reason="collector_not_started">`,
		`<span class="pill tone-unexplained"><svg class="icon" aria-hidden="true" focusable="false"><use href="#i-alert"></use></svg><span>Coverage impaired</span></span>`,
		`<td class="data num">1,234</td>`, `<td class="data num">7</td>`, "12 lines lost",
		`id="coverage-feeds"`, `id="coverage-gaps"`, `id="coverage-watches"`, `id="coverage-last-page"`,
		"No watch is running"} {
		if !strings.Contains(page, want) {
			t.Errorf("the coverage page lacks %s", want)
		}
	}
	if m := styleAttribute.FindString(page); m != "" || styleElement.MatchString(page) {
		t.Errorf("the coverage page has inline style: %s", m)
	}
	for _, tag := range scriptTag.FindAllString(page, -1) {
		if !strings.Contains(tag, ` src="`) {
			t.Errorf("the coverage page has an inline script: %s", tag)
		}
	}
	if resp.Header.Get("Content-Security-Policy") != pageSecurityPolicy || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("coverage headers = %v", resp.Header)
	}
	if strings.Contains(page, "fm2_") {
		t.Error("the coverage page holds the stream token")
	}

	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	h.evidenceRun(runObservations("anon", 2, exportOp, "", exportAt))
	_, page = h.sessionPage("/coverage", cookie)
	for _, want := range []string{`Watches <span class="count-badge data">1</span>`, `<tr id="watch-W-1" data-state="gap">`,
		`<td class="muted">observe only</td>`, `<span>Gap</span>`, `<td class="data num">2 of 2</td>`, "Open since"} {
		if !strings.Contains(page, want) {
			t.Errorf("the coverage page with a watch lacks %s", want)
		}
	}
	for _, value := range []string{vendorKey, tenantValue, "anon-0"} {
		if strings.Contains(page, value) {
			t.Errorf("the coverage page holds the log value %s", value)
		}
	}
}

func TestCoveragePageWithoutFeeds(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	status, _, page := h.operatorCall(http.MethodGet, "/coverage", "basic "+operatorToken, "")
	if status != http.StatusOK || !strings.Contains(page, "No feed is paired") || !strings.Contains(page, "No watch is running") ||
		strings.Contains(page, `id="sign-out"`) {
		t.Errorf("GET /coverage without feeds = %d", status)
	}
}

// A sign-in case page says under its title what happened, from its lead
// counts and its first window. Any other case, and a page without the
// count, shows no such line.
func TestSignInCaseSummary(t *testing.T) {
	start := time.Date(2026, 12, 30, 11, 22, 0, 0, time.UTC)
	windows := []BaselineWindowView{{Start: start.Add(time.Minute), End: start.Add(2 * time.Minute)}, {Start: start, End: start.Add(time.Minute)}}
	counts := []leadCount{{ID: "count-failed", Value: "2,845"}, {ID: "count-usual", Value: "1"}, {ID: "count-succeeded", Value: "16"}}
	for _, tt := range []struct {
		name     string
		baseline *BaselineCaseView
		counts   []leadCount
		want     string
	}{
		{"sign-in", &BaselineCaseView{SignIn: true, Windows: windows}, counts, "2,845 failed sign-ins in one minute. Usually 1."},
		{"one failed", &BaselineCaseView{SignIn: true, Windows: windows[1:]}, []leadCount{{ID: "count-failed", Value: "1"}},
			"1 failed sign-in in one minute."},
		{"no count yet", &BaselineCaseView{SignIn: true, Windows: windows}, []leadCount{{ID: "count-none", Value: "-"}}, ""},
		{"another baseline case", &BaselineCaseView{Windows: windows}, counts, ""},
		{"no baseline", nil, counts, ""},
	} {
		p := casePage{CaseView: CaseView{Baseline: tt.baseline}, Counts: tt.counts}
		if got := p.Summary(); got != tt.want {
			t.Errorf("%s: summary %q, want %q", tt.name, got, tt.want)
		}
	}
}
