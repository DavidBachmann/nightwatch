package detector

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/config"
)

func (h *harness) overviewPage() string {
	h.t.Helper()
	status, header, page := h.operatorCall(http.MethodGet, "/", "basic "+operatorToken, "")
	if status != http.StatusOK || header.Get("Content-Security-Policy") != pageSecurityPolicy {
		h.t.Fatalf("GET / = %d, policy %q\n%s", status, header.Get("Content-Security-Policy"), page)
	}
	return page
}

var healthCardPattern = regexp.MustCompile(`(?s)<article id="health-([a-z]+)" class="health-card" data-tone="([a-z]+)".*?</article>`)

// healthCards returns each health card's tone and markup by card ID.
func healthCards(t *testing.T, page string) map[string][2]string {
	t.Helper()
	out := map[string][2]string{}
	for _, m := range healthCardPattern.FindAllStringSubmatch(page, -1) {
		out[m[1]] = [2]string{m[2], m[0]}
	}
	for _, id := range []string{"feed", "baseline", "delivery", "investigator"} {
		if _, ok := out[id]; !ok {
			t.Fatalf("the overview lacks the %s card:\n%s", id, page)
		}
	}
	return out
}

func requireCard(t *testing.T, cards map[string][2]string, id, tone string, texts ...string) {
	t.Helper()
	c := cards[id]
	if c[0] != tone {
		t.Errorf("%s card tone = %s, want %s:\n%s", id, c[0], tone, c[1])
	}
	for _, s := range texts {
		if !strings.Contains(c[1], s) {
			t.Errorf("%s card lacks %q:\n%s", id, s, c[1])
		}
	}
}

// Without a paired feed or a followed credential, the overview says that
// the detector cannot fully see and how to fix each part. Nothing has paged or
// answered yet, so those cards stay neutral.
func TestOverviewWithoutAFeed(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	page := h.overviewPage()
	cards := healthCards(t, page)
	requireCard(t, cards, "feed", toneGap, "No paired feed", "nightwatch pair-feed")
	requireCard(t, cards, "baseline", toneNeutral, "Not running")
	requireCard(t, cards, "delivery", toneNeutral, "No page sent yet", "nightwatch test-page")
	requireCard(t, cards, "investigator", toneNeutral, "No answer yet")
	for _, want := range []string{`id="overall" class="pill tone-gap"`, "Cannot fully see", "The detector watches no paired feed yet. No open cases.",
		`id="no-open-cases"`, `id="followed" class="card followed" aria-labelledby="followed-title" data-configured="false"`,
		`Add a &#34;live&#34; section`, `id="nav-overview" href="/" aria-current="page"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the overview lacks %s", want)
		}
	}
}

// A detector without cases still shows the case list's header, and an
// empty state in place of the table. An empty list once skipped the whole
// page body.
func TestEmptyCaseList(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	_, cookie := h.signIn("")
	status, page := h.sessionPage("/cases", cookie)
	if status != http.StatusOK {
		t.Fatalf("GET /cases = %d", status)
	}
	for _, want := range []string{"<h1>Cases</h1>", `id="no-cases" class="empty-state"`, "No cases yet"} {
		if !strings.Contains(page, want) {
			t.Errorf("the empty case list lacks %s", want)
		}
	}
	if strings.Contains(page, `id="cases"`) {
		t.Error("the empty case list shows a table")
	}
}

// With a paired, verified feed the overview shows the baseline learning
// and then ready, the followed credential's window with its earlier
// periods, and a test page that the provider accepted.
func TestOverviewWithAFeed(t *testing.T) {
	b := newBaselineHarnessWith(t, []string{recordsRoute}, withLive)
	for h := range 7 {
		b.steady(hourAt(h), 5)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.steady(hourAt(7), 2)
	b.clock.Set(hourAt(7).Add(150 * time.Second))
	cards := healthCards(t, b.overviewPage())
	requireCard(t, cards, "feed", toneHealthy, "Receiving requests", "Verified by read-back since", "No gap recorded.")
	requireCard(t, cards, "baseline", toneGap, "Learning", "0 of the 3 ordinary earlier windows it needs",
		"It compares each 5-minute window with the same window in the 7 earlier hours.")

	b.evaluateAt(afterWindow(hourAt(7)))
	b.operatorCall(http.MethodPost, "/v1/test-page", "bearer "+operatorToken, "")
	b.w.deliverDue(ctx)
	page := b.overviewPage()
	cards = healthCards(t, page)
	requireCard(t, cards, "baseline", toneHealthy, "Ready", "7 of 7 earlier windows ordinary", "Last window 07:10 to 07:15 UTC.")
	requireCard(t, cards, "delivery", toneHealthy, "Test page accepted")
	for _, want := range []string{`id="overall" class="pill tone-healthy"`, "Watching " + demoApp + ". Receiving requests, verified by read-back.",
		`data-configured="true"`, `id="followed-title">Report sync key<`, `id="followed-chart"`, `id="open-live" class="button" href="/live"`,
		`class="bar now"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the overview lacks %s", want)
		}
	}
	if n := strings.Count(page, `<rect class="bar`); n != 8 {
		t.Errorf("the chart has %d bars, want 7 earlier periods and the window", n)
	}
}

// The overview lists only the cases that are not resolved, in the cases
// table, and a case that needs a person turns the summary red. The last
// answer and the accepted page show in their cards.
func TestOverviewOpenCases(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, withLive)
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 600, hourAt(7), time.Minute, signed)
	p.decideAt(afterWindow(hourAt(7)))
	page := p.overviewPage()
	if !strings.Contains(page, `id="no-open-cases"`) || strings.Contains(page, `data-case-id="NW-42"`) {
		t.Errorf("the explained, resolved case shows as open:\n%s", page)
	}

	p.sync(8, signed)
	p.reads(recordsRoute, vendorCred, 600, hourAt(8), time.Minute, unsigned)
	p.decideAt(afterWindow(hourAt(8)))
	page = p.overviewPage()
	for _, want := range []string{`<tr data-state="needs_human" data-case-id="NW-43">`, `id="case-NW-43" class="row-link" href="/cases/NW-43"`,
		`id="overall" class="pill tone-unexplained"`, "Needs a person", "1 open case needs a person."} {
		if !strings.Contains(page, want) {
			t.Errorf("the overview lacks %s", want)
		}
	}
	if strings.Contains(page, `data-case-id="NW-42"`) {
		t.Error("the overview lists the resolved case")
	}
	requireCard(t, healthCards(t, page), "delivery", toneHealthy, "Page accepted", "NW-43")
	// The detector's own check explained NW-42 at detection, so only NW-43 woke
	// the investigator.
	requireCard(t, healthCards(t, page), "investigator", toneHealthy, "Last answer verified", "On NW-43")
}

// The overview sits behind sign-in like every page, at "/" only.
func TestOverviewAuth(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	resp, _ := h.pageCall(http.MethodGet, "/", navigate(), nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/sign-in?next=%2F" {
		t.Errorf("GET / without a session = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if status, _, _ := h.operatorCall(http.MethodGet, "/", "", ""); status != http.StatusUnauthorized {
		t.Errorf("GET / from a script without the token = %d, want 401", status)
	}
	if status, _, _ := h.operatorCall(http.MethodGet, "/nothing-here", "basic "+operatorToken, ""); status != http.StatusNotFound {
		t.Errorf("GET /nothing-here = %d, want 404", status)
	}
	resp, cookie := h.signIn("")
	if resp.Header.Get("Location") != "/" {
		t.Errorf("sign-in without next goes to %q, want the overview", resp.Header.Get("Location"))
	}
	if resp, _ = h.pageCall(http.MethodGet, "/", withCookie(navigate(), cookie), nil); resp.StatusCode != http.StatusOK {
		t.Errorf("GET / with a session = %d", resp.StatusCode)
	}
}

// The version that the server passes in reaches the footer of every page.
func TestVersionInTheFooter(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	w := New(config.Config{Operator: config.Operator{Token: operatorToken}}, Deps{Store: h.store, Clock: h.clock,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "v1.4.2"})
	srv := httptest.NewServer(w.OperatorHandler())
	defer srv.Close()
	for _, path := range []string{"/", "/cases"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.SetBasicAuth("operator", operatorToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `<span class="data">Nightwatch v1.4.2</span>`) {
			t.Errorf("GET %s = %d without the version in the footer", path, resp.StatusCode)
		}
	}
}
