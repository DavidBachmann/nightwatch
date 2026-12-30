package detector

import (
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// pageCall sends a browser-like request to the operator listener and does
// not follow redirects. form, when set, is the POST body.
func (h *harness) pageCall(method, path string, header http.Header, form url.Values) (*http.Response, string) {
	h.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, h.operator.URL+path, body)
	if err != nil {
		h.t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// sameOriginHeader is what a browser sends with a form POST from
// the detector's own page.
func (h *harness) sameOriginHeader(cookie string) http.Header {
	hd := http.Header{"Origin": {h.operator.URL}}
	if cookie != "" {
		hd.Set("Cookie", sessionCookie+"="+cookie)
	}
	return hd
}

// signIn posts the operator token and returns the session cookie.
func (h *harness) signIn(next string) (*http.Response, string) {
	h.t.Helper()
	resp, _ := h.pageCall(http.MethodPost, "/sign-in", h.sameOriginHeader(""), url.Values{"token": {operatorToken}, "next": {next}})
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			return resp, c.Value
		}
	}
	return resp, ""
}

var formTokenPattern = regexp.MustCompile(`name="form_token" value="([^"]+)"`)

// formToken reads the form token from the Sign out form of a page.
func formToken(t *testing.T, page string) string {
	t.Helper()
	m := formTokenPattern.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("the page has no form token:\n%s", page)
	}
	return m[1]
}

func navigate() http.Header {
	return http.Header{"Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Site": {"none"}, "Accept": {"text/html"}}
}

func withCookie(hd http.Header, cookie string) http.Header {
	hd = hd.Clone()
	hd.Set("Cookie", sessionCookie+"="+cookie)
	return hd
}

// The right token starts a session and goes to next. The cookie is
// HttpOnly, SameSite=Lax and scoped to the whole origin, and the pages
// accept it in place of HTTP Basic, which still works.
func TestSignInStartsASession(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()

	resp, page := h.pageCall(http.MethodGet, "/sign-in?next=/cases/NW-42", navigate(), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `name="next" value="/cases/NW-42"`) ||
		!strings.Contains(page, `id="token"`) || resp.Header.Get("Content-Security-Policy") != pageSecurityPolicy {
		t.Fatalf("GET /sign-in = %d\n%s", resp.StatusCode, page)
	}

	resp, cookie := h.signIn("/cases/NW-42")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/cases/NW-42" || cookie == "" {
		t.Fatalf("sign-in = %d to %q, cookie %q", resp.StatusCode, resp.Header.Get("Location"), cookie)
	}
	set := resp.Header.Get("Set-Cookie")
	for _, want := range []string{"HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=43200"} {
		if !strings.Contains(set, want) {
			t.Errorf("Set-Cookie %q lacks %s", set, want)
		}
	}
	if strings.Contains(set, "Secure") {
		t.Errorf("Set-Cookie %q is Secure on a plain HTTP request", set)
	}
	if len(cookie) != 43 {
		t.Errorf("cookie length = %d, want 32 random bytes in base64url", len(cookie))
	}

	resp, page = h.pageCall(http.MethodGet, "/cases/NW-42", withCookie(navigate(), cookie), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `id="sign-out"`) {
		t.Errorf("GET /cases/NW-42 with the session = %d", resp.StatusCode)
	}
	// A signed-in browser that opens the sign-in page goes on to next.
	if resp, _ = h.pageCall(http.MethodGet, "/sign-in?next=/live", withCookie(navigate(), cookie), nil); resp.StatusCode != http.StatusSeeOther ||
		resp.Header.Get("Location") != "/live" {
		t.Errorf("GET /sign-in with a session = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// HTTP Basic still opens the pages, without a Sign out button.
	status, _, page := h.operatorCall(http.MethodGet, "/cases", "basic "+operatorToken, "")
	if status != http.StatusOK || strings.Contains(page, `id="sign-out"`) {
		t.Errorf("GET /cases with HTTP Basic = %d", status)
	}
	if strings.Contains(h.logs.String(), operatorToken) || strings.Contains(h.logs.String(), cookie) {
		t.Error("the token or the session reached the log")
	}
}

// A wrong token stays on the form with a message. Ten failures in a minute
// refuse every sign-in, also with the right token, until the minute ends.
func TestSignInLimitsFailures(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	for i := range signInFailures {
		resp, page := h.pageCall(http.MethodPost, "/sign-in", h.sameOriginHeader(""), url.Values{"token": {"wrong-token"}})
		if resp.StatusCode != http.StatusOK || !strings.Contains(page, "That is not the operator token.") ||
			len(resp.Cookies()) != 0 {
			t.Fatalf("wrong token %d = %d, cookies %v", i, resp.StatusCode, resp.Cookies())
		}
	}
	resp, page := h.pageCall(http.MethodPost, "/sign-in", h.sameOriginHeader(""), url.Values{"token": {operatorToken}})
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(page, "Too many failed sign-ins") || len(resp.Cookies()) != 0 {
		t.Fatalf("right token after %d failures = %d", signInFailures, resp.StatusCode)
	}
	h.clock.Advance(signInWindow)
	if resp, cookie := h.signIn(""); resp.StatusCode != http.StatusSeeOther || cookie == "" {
		t.Errorf("right token a minute later = %d", resp.StatusCode)
	}
	if !strings.Contains(h.logs.String(), "operator sign-in rejected") || strings.Contains(h.logs.String(), "wrong-token") {
		t.Error("the log must record each rejection without the token")
	}
}

// next names only the UI's own pages. Anything else, such as another host
// or a scheme, goes to the default page.
func TestSignInNext(t *testing.T) {
	for next, want := range map[string]string{
		"/": "/", "/cases": "/cases", "/live": "/live", "/coverage": "/coverage", "/cases/NW-42": "/cases/NW-42",
		"": defaultNext, "//evil.example": defaultNext, `/\evil.example`: defaultNext, "https://evil.example": defaultNext,
		"javascript:alert(1)": defaultNext, "/cases/../v1/incidents": defaultNext, "/v1/incidents": defaultNext,
		"/cases/NW-0": defaultNext, "/cases/NW-42/": defaultNext, "/cases?x=1": defaultNext, "/live.json": defaultNext,
		"/cases/NW-42\n": defaultNext, "cases": defaultNext,
	} {
		if got := localNext(next); got != want {
			t.Errorf("localNext(%q) = %q, want %q", next, got, want)
		}
	}
	h := newHarness(t, alwaysAccept)
	if resp, _ := h.signIn("//evil.example/cases"); resp.Header.Get("Location") != defaultNext {
		t.Errorf("sign-in with an open redirect goes to %q", resp.Header.Get("Location"))
	}
}

// A page without a session or the token sends a person to the sign-in
// page, and a script gets 401 JSON. Sign out and the end of the session
// both send the person back.
func TestSessionEnds(t *testing.T) {
	h := newHarness(t, alwaysAccept, withLive)
	h.openSpike()

	resp, _ := h.pageCall(http.MethodGet, "/cases/NW-42", navigate(), nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/sign-in?next=%2Fcases%2FNW-42" {
		t.Errorf("navigation without a session = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body := h.pageCall(http.MethodGet, "/live.json", http.Header{"Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Site": {"same-origin"}}, nil)
	if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") ||
		resp.Header.Get("WWW-Authenticate") != "" || !strings.Contains(body, `"error"`) {
		t.Errorf("script request without a session = %d %q, challenge %q", resp.StatusCode, body, resp.Header.Get("WWW-Authenticate"))
	}

	_, cookie := h.signIn("")
	_, page := h.pageCall(http.MethodGet, "/cases", withCookie(navigate(), cookie), nil)
	form := url.Values{formTokenField: {formToken(t, page)}}
	resp, _ = h.pageCall(http.MethodPost, "/sign-out", h.sameOriginHeader(cookie), form)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/sign-in" ||
		!strings.Contains(resp.Header.Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("sign-out = %d to %q, Set-Cookie %q", resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("Set-Cookie"))
	}
	if resp, _ = h.pageCall(http.MethodGet, "/cases", withCookie(navigate(), cookie), nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("GET /cases after sign-out = %d, want the sign-in page", resp.StatusCode)
	}

	_, cookie = h.signIn("")
	h.clock.Advance(sessionTTL - time.Second)
	if resp, _ = h.pageCall(http.MethodGet, "/live", withCookie(navigate(), cookie), nil); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /live a second before the session ends = %d", resp.StatusCode)
	}
	h.clock.Advance(time.Second)
	if resp, _ = h.pageCall(http.MethodGet, "/live", withCookie(navigate(), cookie), nil); resp.StatusCode != http.StatusSeeOther ||
		resp.Header.Get("Location") != "/sign-in?next=%2Flive" {
		t.Errorf("GET /live after the session ended = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// A form POST passes only from the detector's own pages and with the session's
// form token. The session cookie alone never suffices.
func TestFormPostChecks(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	_, cookie := h.signIn("")
	_, page := h.pageCall(http.MethodGet, "/cases", withCookie(navigate(), cookie), nil)
	token := formToken(t, page)
	session := http.Header{"Cookie": {sessionCookie + "=" + cookie}}

	tests := []struct {
		name   string
		header http.Header
		token  string
	}{
		{"cross-site", http.Header{"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"navigate"}, "Origin": {h.operator.URL}}, token},
		{"same-site", http.Header{"Sec-Fetch-Site": {"same-site"}}, token},
		{"another origin", http.Header{"Origin": {"https://evil.example"}}, token},
		{"null origin", http.Header{"Origin": {"null"}}, token},
		{"no origin", http.Header{}, token},
		{"missing form token", http.Header{"Origin": {h.operator.URL}}, ""},
		{"wrong form token", http.Header{"Origin": {h.operator.URL}}, otherToken(token)},
	}
	for _, tt := range tests {
		hd := tt.header.Clone()
		hd.Set("Cookie", session.Get("Cookie"))
		form := url.Values{}
		if tt.token != "" {
			form.Set(formTokenField, tt.token)
		}
		if resp, _ := h.pageCall(http.MethodPost, "/sign-out", hd, form); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: POST /sign-out = %d, want 403", tt.name, resp.StatusCode)
		}
	}
	if resp, _ := h.pageCall(http.MethodGet, "/cases", withCookie(navigate(), cookie), nil); resp.StatusCode != http.StatusOK {
		t.Errorf("the refused posts ended the session: GET /cases = %d", resp.StatusCode)
	}
	// Fetch Metadata decides over Origin, so a same-origin form passes.
	hd := http.Header{"Sec-Fetch-Site": {"same-origin"}, "Cookie": {sessionCookie + "=" + cookie}}
	if resp, _ := h.pageCall(http.MethodPost, "/sign-out", hd, url.Values{formTokenField: {token}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("same-origin POST /sign-out = %d", resp.StatusCode)
	}

	for name, hd := range map[string]http.Header{
		"cross-site": {"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"navigate"}},
		"no origin":  {},
	} {
		resp, _ := h.pageCall(http.MethodPost, "/sign-in", hd, url.Values{"token": {operatorToken}})
		if resp.StatusCode != http.StatusForbidden || len(resp.Cookies()) != 0 {
			t.Errorf("%s: POST /sign-in = %d", name, resp.StatusCode)
		}
	}
}

var (
	styleAttribute = regexp.MustCompile(`(?i)<[^>]*\sstyle\s*=`)
	styleElement   = regexp.MustCompile(`(?i)<style[\s>]`)
	scriptTag      = regexp.MustCompile(`(?i)<script[^>]*>`)
)

// Every page carries the strict policy, and its markup needs nothing that
// the policy refuses: no style attribute, no style element and no inline
// script.
func TestPagesNeedNoInlineCode(t *testing.T) {
	h := reportedCase(t, false, withLive)
	_, cookie := h.signIn("")
	for _, path := range []string{"/sign-in", "/", "/cases", "/cases/NW-42", "/live", "/coverage"} {
		hd := navigate()
		if path != "/sign-in" {
			hd = withCookie(hd, cookie)
		}
		resp, page := h.pageCall(http.MethodGet, path, hd, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", path, resp.StatusCode)
		}
		hdr := resp.Header
		if hdr.Get("Content-Security-Policy") != pageSecurityPolicy || hdr.Get("X-Content-Type-Options") != "nosniff" ||
			hdr.Get("Referrer-Policy") != "no-referrer" || hdr.Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s headers = %v", path, hdr)
		}
		if m := styleAttribute.FindString(page); m != "" {
			t.Errorf("GET %s has a style attribute: %s", path, m)
		}
		if styleElement.MatchString(page) {
			t.Errorf("GET %s has a style element", path)
		}
		for _, tag := range scriptTag.FindAllString(page, -1) {
			if !strings.Contains(tag, ` src="`) {
				t.Errorf("GET %s has an inline script: %s", path, tag)
			}
		}
	}
	for _, directive := range []string{"default-src 'none'", "style-src 'self'", "script-src 'self'", "connect-src 'self'",
		"img-src 'self'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'"} {
		if !strings.Contains(pageSecurityPolicy, directive+";") && !strings.HasSuffix(pageSecurityPolicy, directive) {
			t.Errorf("the policy lacks %s", directive)
		}
	}
	if strings.Contains(string(liveScript), "setAttribute(\"style\"") || strings.Contains(string(liveScript), "style=") {
		t.Error("live.js writes a style attribute")
	}
}

// The stylesheet and the page script need the session or the token. Only
// the sign-in part of the stylesheet, the tokens, the shell and the form,
// loads without one.
func TestStylesheetRoutes(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	for _, path := range []string{"/assets/nightwatch.css", "/assets/nightwatch.js"} {
		if status, _, _ := h.operatorCall(http.MethodGet, path, "", ""); status != http.StatusUnauthorized {
			t.Errorf("GET %s without auth = %d, want 401", path, status)
		}
	}
	status, header, script := h.operatorCall(http.MethodGet, "/assets/nightwatch.js", "basic "+operatorToken, "")
	if status != http.StatusOK || header.Get("Content-Type") != "text/javascript; charset=utf-8" ||
		!strings.Contains(script, "data-copy") || strings.Contains(script, "innerHTML") {
		t.Errorf("GET /assets/nightwatch.js = %d %q", status, header.Get("Content-Type"))
	}
	status, header, css := h.operatorCall(http.MethodGet, "/assets/nightwatch.css", "basic "+operatorToken, "")
	if status != http.StatusOK || header.Get("Content-Type") != "text/css; charset=utf-8" ||
		header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(css, "--surface: #ffffff;") ||
		!strings.Contains(css, ".count-grid") {
		t.Errorf("GET /assets/nightwatch.css = %d %q", status, header.Get("Content-Type"))
	}
	status, header, part := h.operatorCall(http.MethodGet, "/assets/sign-in.css", "", "")
	if status != http.StatusOK || header.Get("Content-Type") != "text/css; charset=utf-8" ||
		!strings.Contains(part, "--surface: #ffffff;") || !strings.Contains(part, ".sign-in") || strings.Contains(part, ".count-grid") ||
		!strings.HasPrefix(css, part) {
		t.Errorf("GET /assets/sign-in.css = %d, %d of %d bytes", status, len(part), len(css))
	}
}

// The logo loads without a session, because the browser asks for the
// favicon before sign-in. Another site may not load it.
func TestLogoRoutes(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	resp, body := h.pageCall(http.MethodGet, "/favicon.svg", http.Header{"Sec-Fetch-Site": {"same-origin"}, "Sec-Fetch-Mode": {"no-cors"}}, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/svg+xml" ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "public, max-age=86400" ||
		body != string(logo) || !strings.HasPrefix(body, "<svg ") {
		t.Errorf("GET /favicon.svg = %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"))
	}
	resp, _ = h.pageCall(http.MethodGet, "/favicon.svg", http.Header{"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"no-cors"}}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("GET /favicon.svg from another site = %d, want 403", resp.StatusCode)
	}
	resp, _ = h.pageCall(http.MethodGet, "/favicon.ico", nil, nil)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/favicon.svg" {
		t.Errorf("GET /favicon.ico = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = h.pageCall(http.MethodPost, "/favicon.svg", nil, nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /favicon.svg = %d, want 405", resp.StatusCode)
	}
}

// otherToken changes the first character of a form token, so the result
// never equals the token, whatever its first character is.
func otherToken(token string) string {
	if token[0] == 'x' {
		return "y" + token[1:]
	}
	return "x" + token[1:]
}

var pageTitleTag = regexp.MustCompile(`<title>([^<]*)</title>`)

// Each page title names the page, then the thing it shows, and ends with
// the product name. Every page links the logo as its icon.
func TestPageTitles(t *testing.T) {
	h := reportedCase(t, false, withLive)
	caseTitle := h.caseJSON("/v1/incidents/NW-42").Title
	_, signIn := h.pageCall(http.MethodGet, "/sign-in", navigate(), nil)
	pages := map[string]string{"/sign-in": signIn}
	want := map[string]string{
		"/sign-in":     "Sign in - Nightwatch",
		"/":            "Overview - Nightwatch",
		"/live":        "Live: Report sync key - Nightwatch",
		"/cases":       "Cases - Nightwatch",
		"/cases/NW-42": "NW-42: " + caseTitle + " - Nightwatch",
		"/coverage":    "Coverage - Nightwatch",
	}
	for path := range want {
		if path == "/sign-in" {
			continue
		}
		status, _, page := h.operatorCall(http.MethodGet, path, "basic "+operatorToken, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d", path, status)
		}
		pages[path] = page
	}
	for path, page := range pages {
		m := pageTitleTag.FindStringSubmatch(page)
		if m == nil || html.UnescapeString(m[1]) != want[path] {
			t.Errorf("GET %s has the title %q, want %q", path, m, want[path])
		}
		if !strings.Contains(page, `<link rel="icon" type="image/svg+xml" href="/favicon.svg">`) ||
			!strings.Contains(page, `<img class="logo" src="/favicon.svg" alt=""`) {
			t.Errorf("GET %s lacks the logo", path)
		}
	}

	h = newHarness(t, alwaysAccept)
	_, _, page := h.operatorCall(http.MethodGet, "/live", "basic "+operatorToken, "")
	if m := pageTitleTag.FindStringSubmatch(page); m == nil || m[1] != "Live - Nightwatch" {
		t.Errorf("GET /live without a followed credential has the title %q", m)
	}
}

// The pages name their controls and regions with stable IDs, and carry the
// real state in data attributes, so assistive tools and test scripts find
// them and wait for a state instead of a timer.
func TestPageIDsAndStates(t *testing.T) {
	h := reportedCase(t, false, withLive)
	_, page := h.pageCall(http.MethodGet, "/sign-in", navigate(), nil)
	for _, want := range []string{`id="token"`, `<label for="token">`, `id="sign-in"`, `id="sign-in-form"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the sign-in page lacks %s", want)
		}
	}

	_, cookie := h.signIn("")
	pages := map[string]string{}
	for _, path := range []string{"/", "/cases", "/cases/NW-42", "/live"} {
		resp, page := h.pageCall(http.MethodGet, path, withCookie(navigate(), cookie), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", path, resp.StatusCode)
		}
		pages[path] = page
		for _, want := range []string{`id="nav-overview"`, `id="nav-live"`, `id="nav-cases"`, `id="sign-out"`, `id="clock"`, `id="main"`} {
			if !strings.Contains(page, want) {
				t.Errorf("GET %s lacks %s", path, want)
			}
		}
	}
	v := h.caseJSON("/v1/incidents/NW-42")
	for path, wants := range map[string][]string{
		"/cases": {`<div class="table-scroll"><table id="cases"`, `<tr data-state="` + v.State + `" data-case-id="NW-42">`, `id="case-NW-42" class="row-link" href="/cases/NW-42"`,
			`id="nav-cases" href="/cases" aria-current="page"`},
		"/cases/NW-42": {`id="verdict">` + v.Title + `<`, `id="counts"`, `id="count-requests"`, `id="count-matched"`,
			`id="count-unexplained"`, `id="count-coverage"`, `<article id="case" class="case" data-state="` + v.State + `"`,
			`data-page="accepted"`, `id="page-state" data-page="accepted"`, `id="E1"`, `href="#E1"`,
			`id="copy-case-id" class="copy" type="button" data-copy="NW-42"`, `<script src="/assets/nightwatch.js" defer></script>`},
		"/": {`id="health"`, `id="health-feed"`, `id="open-cases"`, `id="followed"`, `id="overall"`,
			`id="nav-overview" href="/" aria-current="page"`},
		"/live": {`id="live"`, `data-fresh="waiting"`, `data-window="none"`, `data-case="none"`, `data-page="none"`,
			`data-investigator="none"`, `id="pinned"`, `id="pin-link"`, `id="count"`, `id="bars"`, `id="live-pill"`,
			`id="nav-live" href="/live" aria-current="page"`},
	} {
		for _, want := range wants {
			if !strings.Contains(pages[path], want) {
				t.Errorf("GET %s lacks %s", path, want)
			}
		}
	}
	for _, want := range []string{`state("fresh"`, `state("window"`, `state("case"`, `state("page"`, `state("investigator"`,
		`state("updated"`, `setAttribute("data-tone"`} {
		if !strings.Contains(string(liveScript), want) {
			t.Errorf("live.js does not keep %s current", want)
		}
	}
}
