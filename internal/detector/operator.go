package detector

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/cases"
)

const (
	maxOperatorBody = 4 << 10
	maxReasonRunes  = 500
	defaultActor    = "operator"
)

var (
	caseIDPath   = regexp.MustCompile(`^NW-([1-9][0-9]{0,17})$`)
	actorPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
)

// OperatorHandler returns the routes of the private operator listener. The
// API takes the operator token as a bearer token. The HTML pages take the
// session of the sign-in page, or the token as the password of HTTP Basic
// authentication with any user name, so scripts can read them.
//
//	GET  /v1/incidents
//	GET  /v1/incidents/{id}
//	GET  /v1/incidents/{id}/thread
//	POST /v1/incidents/{id}/acknowledgements
//	POST /v1/incidents/{id}/resolution
//	POST /v1/incidents/{id}/containment/approval
//	POST /v1/incidents/{id}/containment/cancellation
//	POST /v1/test-page
//	GET  /v1/test-page/{id}
//	GET  /v1/watches
//	POST /v1/watches
//	POST /v1/watches/preview
//	POST /v1/watches/{id}/test-page
//	POST /v1/watches/{id}/question
//	POST /v1/watches/{id}/mode
//	POST /v1/watches/{id}/disconnection
//	GET  /v1/coverage
//	POST /v1/feeds/{name}/history
//	GET  /sign-in
//	POST /sign-in
//	POST /sign-out
//	GET  /assets/sign-in.css
//	GET  /favicon.svg
//	GET  /favicon.ico
//	GET  /assets/nightwatch.css
//	GET  /assets/nightwatch.js
//	GET  /cases
//	GET  /cases/{id}
//	GET  /cases/{id}/live.json
//	POST /cases/{id}/acknowledgement
//	POST /cases/{id}/resolution
//	POST /cases/{id}/containment/approval
//	POST /cases/{id}/containment/cancellation
//	GET  /assets/case.js
//	GET  /coverage
//	GET  /protection
//	GET  /protection.json
//	GET  /live
//	GET  /live.json
//	GET  /live.js
//	GET  /
//
// The patterns carry no method, so authentication runs before the method
// check: a caller without the token learns nothing about the routes.
func (w *Detector) OperatorHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/incidents", w.requireBearer(http.MethodGet, w.handleListIncidents))
	mux.HandleFunc("/v1/incidents/{id}", w.requireBearer(http.MethodGet, w.handleGetIncident))
	mux.HandleFunc("/v1/incidents/{id}/thread", w.requireBearer(http.MethodGet, w.handleGetThread))
	mux.HandleFunc("/v1/incidents/{id}/acknowledgements", w.requireBearer(http.MethodPost, w.handleAcknowledge))
	mux.HandleFunc("/v1/incidents/{id}/resolution", w.requireBearer(http.MethodPost, w.handleResolve))
	mux.HandleFunc("/v1/incidents/{id}/containment/approval", w.requireBearer(http.MethodPost, w.handleContainmentAPI(true)))
	mux.HandleFunc("/v1/incidents/{id}/containment/cancellation", w.requireBearer(http.MethodPost, w.handleContainmentAPI(false)))
	mux.HandleFunc("/v1/test-page", w.requireBearer(http.MethodPost, w.handleTestPage))
	mux.HandleFunc("/v1/test-page/{id}", w.requireBearer(http.MethodGet, w.handleGetTestPage))
	mux.HandleFunc("/v1/watches", w.requireBearerMethods(map[string]http.HandlerFunc{
		http.MethodGet:  w.handleListWatches,
		http.MethodPost: w.handleAddWatch,
	}))
	mux.HandleFunc("/v1/watches/preview", w.requireBearer(http.MethodPost, w.handlePreviewWatch))
	mux.HandleFunc("/v1/watches/{id}/test-page", w.requireBearer(http.MethodPost, w.handleWatchTestPage))
	mux.HandleFunc("/v1/watches/{id}/question", w.requireBearer(http.MethodPost, w.handleWatchQuestion))
	mux.HandleFunc("/v1/watches/{id}/mode", w.requireBearer(http.MethodPost, w.handleWatchMode))
	mux.HandleFunc("/v1/watches/{id}/case-files", w.requireBearer(http.MethodPost, w.handleWatchCaseFiles))
	mux.HandleFunc("/v1/watches/{id}/release", w.requireBearer(http.MethodPost, w.handleWatchRelease))
	mux.HandleFunc("/v1/watches/{id}/disconnection", w.requireBearer(http.MethodPost, w.handleDisconnectWatch))
	mux.HandleFunc("/v1/coverage", w.requireBearer(http.MethodGet, w.handleCoverage))
	mux.HandleFunc("/v1/feeds/{name}/history", w.requireBearer(http.MethodPost, w.handleImportHistory))
	mux.HandleFunc("/sign-in", w.handleSignIn)
	mux.HandleFunc("/sign-out", w.requireForm(w.handleSignOut))
	mux.HandleFunc("/assets/sign-in.css", w.handleSignInStylesheet)
	mux.HandleFunc("/favicon.svg", w.handleLogo)
	mux.HandleFunc("/favicon.ico", w.handleFaviconICO)
	mux.HandleFunc("/assets/nightwatch.css", w.requirePage(w.handleStylesheet))
	mux.HandleFunc("/assets/nightwatch.js", w.requirePage(w.handlePageScript))
	mux.HandleFunc("/cases", w.requirePage(w.handleCasesPage))
	mux.HandleFunc("/cases/{id}", w.requirePage(w.handleCasePage))
	mux.HandleFunc("/live", w.requirePage(w.handleLivePage))
	mux.HandleFunc("/live.json", w.requirePage(w.handleLiveJSON))
	mux.HandleFunc("/live.js", w.requirePage(w.handleLiveScript))
	// Case actions, the case page's refresh and the coverage page.
	mux.HandleFunc("/cases/{id}/live.json", w.requirePage(w.handleCaseJSON))
	mux.HandleFunc("/cases/{id}/acknowledgement", w.requireForm(w.handleAcknowledgeForm))
	mux.HandleFunc("/cases/{id}/resolution", w.requireForm(w.handleResolveForm))
	mux.HandleFunc("/cases/{id}/containment/approval", w.requireForm(w.handleContainmentForm(true)))
	mux.HandleFunc("/cases/{id}/containment/cancellation", w.requireForm(w.handleContainmentForm(false)))
	mux.HandleFunc("/assets/case.js", w.requirePage(w.handleCaseScript))
	mux.HandleFunc("/coverage", w.requirePage(w.handleCoveragePage))
	// The protection page and its JSON.
	mux.HandleFunc("/protection", w.requirePage(w.handleProtectionPage))
	mux.HandleFunc("/protection.json", w.requirePage(w.handleProtectionJSON))
	// The overview matches "/" alone, so any other path still gets 404.
	mux.HandleFunc("/{$}", w.requirePage(w.handleOverviewPage))
	return mux
}

// operatorToken compares fixed-size digests in constant time.
func (w *Detector) operatorToken(token string) bool {
	if token == "" {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(digest[:], w.operatorDigest[:]) == 1
}

func (w *Detector) requireBearer(method string, next http.HandlerFunc) http.HandlerFunc {
	return w.requireBearerMethods(map[string]http.HandlerFunc{method: next})
}

// requireBearerMethods is requireBearer for a route with one handler per
// method.
func (w *Detector) requireBearerMethods(handlers map[string]http.HandlerFunc) http.HandlerFunc {
	methods := slices.Sorted(maps.Keys(handlers))
	return func(rw http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || !w.operatorToken(strings.TrimSpace(token)) {
			w.log.Info("operator request rejected", "path", r.URL.Path, "status", http.StatusUnauthorized)
			rw.Header().Set("WWW-Authenticate", "Bearer")
			writeError(rw, http.StatusUnauthorized, "missing or invalid operator token")
			return
		}
		if !allowMethod(rw, r, methods...) {
			return
		}
		rw.Header().Set("Cache-Control", "no-store")
		handlers[r.Method](rw, r)
	}
}

// allowMethod answers 405 for any method but the route's own. HEAD is
// refused too: it would make the evidence service record an operator read
// whose data never leaves.
func allowMethod(rw http.ResponseWriter, r *http.Request, methods ...string) bool {
	if !slices.Contains(methods, r.Method) {
		rw.Header().Set("Allow", strings.Join(methods, ", "))
		writeError(rw, http.StatusMethodNotAllowed, "use "+strings.Join(methods, " or "))
		return false
	}
	return true
}

// incidentID parses a case ID such as NW-42 from the path.
func incidentID(r *http.Request) (int64, bool) {
	m := caseIDPath.FindStringSubmatch(r.PathValue("id"))
	if m == nil {
		return 0, false
	}
	id, err := strconv.ParseInt(m[1], 10, 64)
	return id, err == nil
}

func (w *Detector) handleListIncidents(rw http.ResponseWriter, r *http.Request) {
	list, err := w.incidentList(r)
	if err != nil {
		writeError(rw, http.StatusServiceUnavailable, "incidents could not be read")
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"incidents": list})
}

// incidentList returns every incident, newest first.
func (w *Detector) incidentList(r *http.Request) ([]IncidentSummary, error) {
	incs, err := w.store.Incidents(r.Context())
	if err != nil {
		w.log.Error("read incidents", "err", err)
		return nil, err
	}
	baselines, err := w.store.BaselineSummaries(r.Context())
	if err != nil {
		w.log.Error("read baseline summaries", "err", err)
		return nil, err
	}
	list := make([]IncidentSummary, 0, len(incs))
	for _, inc := range slices.Backward(incs) {
		s := summarize(inc)
		if sum, ok := baselines[inc.ID]; ok && inc.Baseline() {
			summarizeBaseline(&s, inc, sum)
		}
		list = append(list, s)
	}
	return list, nil
}

func (w *Detector) handleGetIncident(rw http.ResponseWriter, r *http.Request) {
	v, status := w.operatorCase(r)
	if status != http.StatusOK {
		writeError(rw, status, http.StatusText(status))
		return
	}
	writeJSON(rw, http.StatusOK, v)
}

// operatorCase loads the case of the request path. The status says why
// there is no view.
func (w *Detector) operatorCase(r *http.Request) (CaseView, int) {
	id, ok := incidentID(r)
	if !ok {
		return CaseView{}, http.StatusNotFound
	}
	v, err := w.caseView(r.Context(), id)
	switch {
	case errors.Is(err, cases.ErrNotFound):
		return CaseView{}, http.StatusNotFound
	case err != nil:
		w.log.Error("read case", "case_id", cases.CaseID(id), "err", err)
		return CaseView{}, http.StatusServiceUnavailable
	}
	return v, http.StatusOK
}

// ActionResponse answers an acknowledgement or a resolution.
type ActionResponse struct {
	CaseID string    `json:"case_id"`
	State  string    `json:"state"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason,omitempty"`
	// ExportQueued reports that the case file goes to the export
	// destination.
	ExportQueued bool `json:"export_queued,omitempty"`
}

type actionRequest struct {
	Actor  string `json:"actor"`
	Reason string `json:"reason"`
}

// readAction reads an optional JSON body with an actor and a reason. It
// answers the request itself and returns false when the body is invalid.
func readAction(rw http.ResponseWriter, r *http.Request) (actionRequest, bool) {
	var req actionRequest
	if !readBody(rw, r, &req, "the body must be a JSON object with actor and reason") {
		return actionRequest{}, false
	}
	var ok bool
	if req.Actor, ok = checkActor(rw, req.Actor); !ok {
		return actionRequest{}, false
	}
	return req, true
}

// readBody decodes an optional JSON body of at most 4 KiB into dst and
// refuses unknown fields. It answers the request itself and returns false
// when the body is invalid. shape says what the body must be.
func readBody(rw http.ResponseWriter, r *http.Request, dst any, shape string) bool {
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, maxOperatorBody))
	if err != nil {
		writeError(rw, http.StatusRequestEntityTooLarge, "the body exceeds 4 KiB")
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(rw, http.StatusBadRequest, shape)
		return false
	}
	return true
}

// checkActor returns the actor for the audit log, or the default for an
// empty one. It answers the request itself and returns false when the
// actor is invalid.
func checkActor(rw http.ResponseWriter, actor string) (string, bool) {
	switch {
	case actor == "":
		return defaultActor, true
	case !actorPattern.MatchString(actor):
		writeError(rw, http.StatusUnprocessableEntity, "actor must be 1 to 64 letters, digits, '.', '_', '@' or '-'")
		return "", false
	}
	return actor, true
}

func (w *Detector) handleAcknowledge(rw http.ResponseWriter, r *http.Request) {
	id, ok := incidentID(r)
	if !ok {
		writeError(rw, http.StatusNotFound, "no such incident")
		return
	}
	req, ok := readAction(rw, r)
	if !ok {
		return
	}
	inc, created, err := w.acknowledge(r.Context(), id, req.Actor)
	if !w.actionError(rw, id, err) {
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(rw, status, ActionResponse{CaseID: inc.CaseID(), State: string(inc.State), By: inc.AcknowledgedBy, At: inc.AcknowledgedAt})
}

func (w *Detector) handleResolve(rw http.ResponseWriter, r *http.Request) {
	id, ok := incidentID(r)
	if !ok {
		writeError(rw, http.StatusNotFound, "no such incident")
		return
	}
	req, ok := readAction(rw, r)
	if !ok {
		return
	}
	if msg := checkReason(req.Reason); msg != "" {
		writeError(rw, http.StatusUnprocessableEntity, msg)
		return
	}
	inc, err := w.resolve(r.Context(), id, req.Actor, req.Reason)
	if !w.actionError(rw, id, err) {
		return
	}
	writeJSON(rw, http.StatusOK, ActionResponse{
		CaseID: inc.CaseID(), State: string(inc.State), By: inc.ResolvedBy, At: inc.ResolvedAt, Reason: inc.Resolution,
		ExportQueued: w.exportTo != "",
	})
}

// TestPageResponse is the state of one test page. Status is pending,
// accepted or failed, as in the page outbox. Route and RecipientVersion
// name the notifier route that sent it and the private version of that
// route's recipients, which enabling a watch approves. LastError says why
// the latest attempt failed.
type TestPageResponse struct {
	DeliveryID       int64  `json:"delivery_id"`
	Status           string `json:"status"`
	Provider         string `json:"provider,omitempty"`
	ProviderRef      string `json:"provider_ref,omitempty"`
	Route            string `json:"route,omitempty"`
	RecipientVersion string `json:"recipient_version,omitempty"`
	Attempts         int    `json:"attempts"`
	LastError        string `json:"last_error,omitempty"`
}

func testPageResponse(d cases.Delivery) TestPageResponse {
	return TestPageResponse{DeliveryID: d.ID, Status: string(d.Status), Provider: d.Provider, ProviderRef: d.ProviderRef,
		Route: d.Route, RecipientVersion: d.RecipientVersion, Attempts: d.Attempts, LastError: d.LastError}
}

// handleTestPage queues a test page through the outbox. The page text is
// fixed, so the request body carries nothing that the detector reads. A test
// page opens no incident and wakes no investigator.
func (w *Detector) handleTestPage(rw http.ResponseWriter, r *http.Request) {
	if _, err := io.Copy(io.Discard, http.MaxBytesReader(rw, r.Body, maxOperatorBody)); err != nil {
		writeError(rw, http.StatusRequestEntityTooLarge, "the body exceeds 4 KiB")
		return
	}
	d, err := w.store.QueueTestPage(r.Context(), w.clock.Now())
	if err != nil {
		w.log.Error("queue test page", "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the test page could not be queued")
		return
	}
	w.log.Info("test page queued", "delivery_id", d.ID, "status", d.Status)
	writeJSON(rw, http.StatusAccepted, testPageResponse(d))
}

func (w *Detector) handleGetTestPage(rw http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeError(rw, http.StatusNotFound, "no such test page")
		return
	}
	d, ok, err := w.store.TestPage(r.Context(), id)
	if err != nil {
		w.log.Error("read test page", "delivery_id", id, "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the test page could not be read")
		return
	}
	if !ok {
		writeError(rw, http.StatusNotFound, "no such test page")
		return
	}
	writeJSON(rw, http.StatusOK, testPageResponse(d))
}

// checkReason returns why a resolution reason is invalid, or "".
func checkReason(reason string) string {
	reason = strings.TrimSpace(reason)
	switch {
	case reason == "":
		return "reason is required"
	case !utf8.ValidString(reason):
		return "reason must be valid UTF-8"
	case utf8.RuneCountInString(reason) > maxReasonRunes:
		return "reason must be at most 500 characters"
	}
	for _, c := range reason {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "reason must not contain control or format characters"
		}
	}
	return ""
}

// actionError answers a failed operator action and returns false. It
// returns true when err is nil.
func (w *Detector) actionError(rw http.ResponseWriter, id int64, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, cases.ErrNotFound):
		writeError(rw, http.StatusNotFound, "no such incident")
	case errors.Is(err, cases.ErrResolved):
		writeError(rw, http.StatusConflict, "the incident is already resolved")
	default:
		w.log.Error("operator action", "case_id", cases.CaseID(id), "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the action was not stored")
	}
	return false
}

func (w *Detector) handleCasesPage(rw http.ResponseWriter, r *http.Request, s *session) {
	list, err := w.incidentList(r)
	if err != nil {
		http.Error(rw, "Incidents could not be read.", http.StatusServiceUnavailable)
		return
	}
	w.writePage(rw, "cases", w.shell(s, "cases", "Cases", crumb{Label: "Cases"}), list)
}

// writePage renders into a buffer first, so a template error never sends a
// half page.
func (w *Detector) writePage(rw http.ResponseWriter, name string, sh shell, data any) {
	w.writePageStatus(rw, http.StatusOK, name, sh, data)
}

func (w *Detector) writePageStatus(rw http.ResponseWriter, status int, name string, sh shell, data any) {
	var b bytes.Buffer
	if err := renderPage(&b, name, sh, data); err != nil {
		w.log.Error("render page", "err", err)
		http.Error(rw, "The page could not be rendered.", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(status)
	rw.Write(b.Bytes())
}
