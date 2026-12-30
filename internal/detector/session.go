package detector

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie = "nw_session"
	sessionTTL    = 12 * time.Hour
	// formTokenField is the hidden field that binds a form POST to the
	// session that rendered the form.
	formTokenField = "form_token"
	// signInFailures failed sign-ins within signInWindow refuse every
	// further sign-in until the oldest failure leaves the window.
	signInFailures = 10
	signInWindow   = time.Minute
	defaultNext    = "/"
	// pageSecurityPolicy allows only the detector's own stylesheet, script and
	// JSON requests, and forms that post back to the detector.
	pageSecurityPolicy = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; " +
		"frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
)

// session is one signed-in browser. formToken goes into every form that
// the session's pages render.
type session struct {
	expires   time.Time
	formToken string
}

// sessions holds the signed-in browsers in memory, so a restart signs
// everyone out. It keys each session by the SHA-256 of its cookie value,
// so the map never holds a value that works as a cookie. It also counts
// the recent failed sign-ins.
type sessions struct {
	mu       sync.Mutex
	byDigest map[[sha256.Size]byte]session
	failures []time.Time
}

// newSecret returns 32 random bytes as unpadded base64url.
func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// create starts a session and returns its cookie value. It drops the
// expired sessions first, so the map holds only live ones.
func (s *sessions) create(now time.Time) (string, error) {
	id, err := newSecret()
	if err != nil {
		return "", err
	}
	token, err := newSecret()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byDigest == nil {
		s.byDigest = map[[sha256.Size]byte]session{}
	}
	for k, v := range s.byDigest {
		if !now.Before(v.expires) {
			delete(s.byDigest, k)
		}
	}
	s.byDigest[sha256.Sum256([]byte(id))] = session{expires: now.Add(sessionTTL), formToken: token}
	return id, nil
}

// lookup returns the live session of a cookie value.
func (s *sessions) lookup(id string, now time.Time) (session, bool) {
	if id == "" || len(id) > 64 {
		return session{}, false
	}
	key := sha256.Sum256([]byte(id))
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.byDigest[key]
	if !ok {
		return session{}, false
	}
	if !now.Before(v.expires) {
		delete(s.byDigest, key)
		return session{}, false
	}
	return v, true
}

func (s *sessions) end(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byDigest, sha256.Sum256([]byte(id)))
}

// limited reports whether the failed sign-ins of the last minute reached
// the limit.
func (s *sessions) limited(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.failures[:0]
	for _, at := range s.failures {
		if now.Sub(at) < signInWindow {
			keep = append(keep, at)
		}
	}
	s.failures = keep
	return len(s.failures) >= signInFailures
}

func (s *sessions) fail(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, now)
}

// pageSession returns the session of the request's cookie.
func (w *Detector) pageSession(r *http.Request) (session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, false
	}
	return w.sessions.lookup(c.Value, w.clock.Now())
}

// setSessionCookie sets the cookie, or clears it for an empty value.
// SameSite=Lax lets the case link in a page email open the case with the
// session, since a click from a webmail tab is a cross-site navigation.
// Every POST checks its origin and its form token instead.
func setSessionCookie(rw http.ResponseWriter, r *http.Request, value string) {
	c := &http.Cookie{Name: sessionCookie, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: r.TLS != nil, MaxAge: int(sessionTTL / time.Second)}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(rw, c)
}

// sameOrigin reports whether a browser sent the request from the detector's
// own pages. Sec-Fetch-Site decides when the browser sends it. Otherwise
// the Origin must name the request's host. A request with neither header
// fails, so a form on another site can never pass.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" || site == "none"
	}
	u, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || u.Host == "" || u.Path != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// crossSiteSubresource reports a request that another site started and
// that is not a navigation, such as an image, a fetch or a script.
func crossSiteSubresource(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Site") == "cross-site" && r.Header.Get("Sec-Fetch-Mode") != "navigate"
}

// navigation reports a GET that a person opens in the browser, as opposed
// to a script's request. A browser without Fetch Metadata still asks for
// HTML.
func navigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// localNext returns next when it names one of the UI's own pages, and the
// default page otherwise. Only exact paths pass, so no host, scheme or
// backslash form can turn the redirect into one to another site.
func localNext(next string) string {
	switch {
	case next == "/" || next == "/cases" || next == "/live" || next == "/coverage" || next == "/protection":
		return next
	case strings.HasPrefix(next, "/cases/") && caseIDPath.MatchString(strings.TrimPrefix(next, "/cases/")):
		return next
	}
	return defaultNext
}

func signInPath(next string) string {
	return "/sign-in?next=" + url.QueryEscape(localNext(next))
}

// setPageHeaders sets the headers of every HTML page.
func setPageHeaders(rw http.ResponseWriter) {
	h := rw.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", pageSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

// pageHandler serves a page to a signed-in operator. s is the session, or
// nil for a request with HTTP Basic authentication.
type pageHandler func(rw http.ResponseWriter, r *http.Request, s *session)

// requirePage guards the HTML pages, their assets and their JSON. It
// takes the session cookie or the operator token as the HTTP Basic
// password. The browser sends the cookie to every request for the origin,
// also to one that another site starts. So a cross-site request passes
// only as a navigation, such as the case link in a page; an image, a fetch
// or a form from another site does not.
func (w *Detector) requirePage(next pageHandler) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if crossSiteSubresource(r) {
			w.log.Info("operator request rejected", "path", r.URL.Path, "status", http.StatusForbidden)
			http.Error(rw, "Open the case page directly.", http.StatusForbidden)
			return
		}
		var sp *session
		if s, ok := w.pageSession(r); ok {
			sp = &s
		} else if _, password, ok := r.BasicAuth(); !ok || !w.operatorToken(password) {
			w.refusePage(rw, r)
			return
		}
		if !allowMethod(rw, r, http.MethodGet) {
			return
		}
		setPageHeaders(rw)
		next(rw, r, sp)
	}
}

// refusePage answers a page request without a session or the token. A
// person's navigation goes to the sign-in page. A script gets 401 with
// JSON. The Basic challenge goes only to clients without Fetch Metadata,
// such as curl, so a browser's fetch never opens a password dialog.
func (w *Detector) refusePage(rw http.ResponseWriter, r *http.Request) {
	if navigation(r) {
		rw.Header().Set("Cache-Control", "no-store")
		http.Redirect(rw, r, signInPath(r.URL.Path), http.StatusSeeOther)
		return
	}
	w.log.Info("operator request rejected", "path", r.URL.Path, "status", http.StatusUnauthorized)
	if r.Header.Get("Sec-Fetch-Mode") == "" {
		rw.Header().Set("WWW-Authenticate", `Basic realm="Nightwatch", charset="UTF-8"`)
	}
	writeError(rw, http.StatusUnauthorized, "sign in at /sign-in, or send the operator token as the HTTP Basic password")
}

// requireForm guards a form POST of a signed-in operator: the request must
// come from the detector's own pages and carry the session's form token. The
// cookie alone never suffices, because SameSite=Lax still sends it to
// some requests that another site starts. A request without a live
// session goes to the sign-in page.
func (w *Detector) requireForm(next pageHandler) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if !allowMethod(rw, r, http.MethodPost) {
			return
		}
		if !w.checkFormOrigin(rw, r) {
			return
		}
		s, ok := w.pageSession(r)
		if !ok {
			setSessionCookie(rw, r, "")
			http.Redirect(rw, r, "/sign-in", http.StatusSeeOther)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.PostFormValue(formTokenField)), []byte(s.formToken)) != 1 {
			w.log.Info("operator form rejected", "path", r.URL.Path, "status", http.StatusForbidden, "reason", "form token")
			http.Error(rw, "The form is out of date. Reload the page and try again.", http.StatusForbidden)
			return
		}
		rw.Header().Set("Cache-Control", "no-store")
		next(rw, r, &s)
	}
}

// checkFormOrigin refuses a form POST from another origin and reads the
// form, at most 4 KiB. It answers the request itself and returns false
// when the form may not pass.
func (w *Detector) checkFormOrigin(rw http.ResponseWriter, r *http.Request) bool {
	if !sameOrigin(r) {
		w.log.Info("operator form rejected", "path", r.URL.Path, "status", http.StatusForbidden, "reason", "origin")
		http.Error(rw, "Send the form from Nightwatch's own pages.", http.StatusForbidden)
		return false
	}
	r.Body = http.MaxBytesReader(rw, r.Body, maxOperatorBody)
	if err := r.ParseForm(); err != nil {
		http.Error(rw, "The form could not be read.", http.StatusBadRequest)
		return false
	}
	return true
}

// signInView is the data of the sign-in page.
type signInView struct {
	Next    string
	Message string
}

// handleSignIn shows the sign-in form and checks the operator token. The
// form needs no token of its own: the origin check stops another site from
// posting it, and a forged sign-in could only sign a browser in as the
// one operator, with the token that the forger would need to know.
func (w *Detector) handleSignIn(rw http.ResponseWriter, r *http.Request) {
	if crossSiteSubresource(r) {
		w.log.Info("operator request rejected", "path", r.URL.Path, "status", http.StatusForbidden)
		http.Error(rw, "Open the sign-in page directly.", http.StatusForbidden)
		return
	}
	if !allowMethod(rw, r, http.MethodGet, http.MethodPost) {
		return
	}
	if r.Method == http.MethodGet {
		next := localNext(r.URL.Query().Get("next"))
		if _, ok := w.pageSession(r); ok {
			rw.Header().Set("Cache-Control", "no-store")
			http.Redirect(rw, r, next, http.StatusSeeOther)
			return
		}
		w.writeSignIn(rw, http.StatusOK, signInView{Next: next})
		return
	}
	if !w.checkFormOrigin(rw, r) {
		return
	}
	next := localNext(r.PostFormValue("next"))
	now := w.clock.Now()
	if w.sessions.limited(now) {
		w.log.Info("operator sign-in rejected", "status", http.StatusTooManyRequests, "reason", "too many failures")
		w.writeSignIn(rw, http.StatusTooManyRequests, signInView{Next: next,
			Message: "Too many failed sign-ins. Wait one minute, then try again."})
		return
	}
	if !w.operatorToken(r.PostFormValue("token")) {
		w.sessions.fail(now)
		w.log.Info("operator sign-in rejected", "status", http.StatusOK, "reason", "wrong token")
		w.writeSignIn(rw, http.StatusOK, signInView{Next: next, Message: "That is not the operator token."})
		return
	}
	id, err := w.sessions.create(now)
	if err != nil {
		w.log.Error("create session", "err", err)
		http.Error(rw, "The session could not be created.", http.StatusInternalServerError)
		return
	}
	w.log.Info("operator signed in")
	setSessionCookie(rw, r, id)
	rw.Header().Set("Cache-Control", "no-store")
	http.Redirect(rw, r, next, http.StatusSeeOther)
}

func (w *Detector) writeSignIn(rw http.ResponseWriter, status int, v signInView) {
	var b bytes.Buffer
	if err := renderPage(&b, "sign-in", w.shell(nil, "sign-in", "Sign in"), v); err != nil {
		w.log.Error("render page", "err", err)
		http.Error(rw, "The page could not be rendered.", http.StatusInternalServerError)
		return
	}
	setPageHeaders(rw)
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(status)
	rw.Write(b.Bytes())
}

// handleSignOut ends the session.
func (w *Detector) handleSignOut(rw http.ResponseWriter, r *http.Request, _ *session) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		w.sessions.end(c.Value)
	}
	setSessionCookie(rw, r, "")
	w.log.Info("operator signed out")
	http.Redirect(rw, r, "/sign-in", http.StatusSeeOther)
}
