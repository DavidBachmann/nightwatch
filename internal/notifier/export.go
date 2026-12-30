package notifier

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"
)

const (
	routeExport      = "/v1/export"
	maxExportContent = 1 << 20
	// maxExportBody fits the base64 form of maxExportContent and the other
	// fields.
	maxExportBody = 1536 << 10
)

// exportRequest is the body of POST /v1/export. Decoding drops every other
// field, so nothing in a request can choose an address, the subject or the
// body text. The case file of a watch case names the watch's approval when
// it is on route resend, and goes out only while the version matches.
type exportRequest struct {
	CaseID           string    `json:"case_id"`
	ResolvedAt       time.Time `json:"resolved_at"`
	CaseLink         string    `json:"case_link"`
	ContentBase64    string    `json:"content_base64"`
	Route            string    `json:"route"`
	RecipientVersion string    `json:"recipient_version"`
}

// caseFile holds a validated export. The templates show its exported
// fields. content is unexported, so no template can show it: the case file
// travels only as the attachment.
type caseFile struct {
	CaseID   string
	Resolved string
	CaseLink string
	FileName string
	content  []byte
}

// handleExport emails the case file of a resolved case. It uses the Resend
// section, whichever destination takes pages.
func (s *service) handleExport(w http.ResponseWriter, r *http.Request) {
	if !s.precheck(w, r, routeExport) {
		return
	}
	body, ok := s.readBody(w, r, routeExport, maxExportBody)
	if !ok {
		return
	}
	if !s.authenticate(w, r, routeExport, body) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !validIdempotencyKey(key) {
		s.reject(w, routeExport, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	var req exportRequest
	if err := json.Unmarshal(body, &req); err != nil {
		s.reject(w, routeExport, http.StatusBadRequest, "invalid_json")
		return
	}
	f, status, code := s.validateExport(req)
	if code != "" {
		s.reject(w, routeExport, status, code)
		return
	}
	var approved *approval
	if a := (approval{Route: req.Route, RecipientVersion: req.RecipientVersion}); a.Route != "" || a.RecipientVersion != "" {
		if code := approvalFormat(a); code != "" || a.Route != ProviderResend {
			s.reject(w, routeExport, http.StatusUnprocessableEntity, cmp.Or(code, "invalid_route"))
			return
		}
		approved = &a
	}
	// Without the resend section an approved case file gets the refusal
	// route_not_configured from sendOnce, which holds it in the detector.
	if s.cfg.Resend == nil && approved == nil {
		// The detector records only the error code, so the code names the
		// missing section.
		s.log.Error("export needs the resend section in the notifier config", "route", routeExport)
		writeJSON(w, http.StatusServiceUnavailable, rejectedResponse{Status: "unavailable", Provider: ProviderResend, ErrorCode: "resend_not_configured"})
		return
	}
	resendKey, ok := providerKey(key, approved)
	if !ok {
		s.reject(w, routeExport, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}

	attrs := []any{"case_id", f.CaseID, "bytes", len(f.content), "provider", ProviderResend}
	s.sendOnce(w, r, sendRequest{route: routeExport, noun: "case file email", key: key, provider: ProviderResend, approved: approved, attrs: attrs},
		func(base string) (string, error) { return s.emailCaseFile(r.Context(), base, f, resendKey) })
}

// validateExport checks every field. On failure it returns the status and a
// fixed error code that names the bad field.
func (s *service) validateExport(req exportRequest) (caseFile, int, string) {
	switch {
	case !caseIDPattern.MatchString(req.CaseID):
		return caseFile{}, http.StatusUnprocessableEntity, "invalid_case_id"
	case req.ResolvedAt.IsZero():
		return caseFile{}, http.StatusUnprocessableEntity, "invalid_resolved_at"
	case !s.validCaseLink(req.CaseLink):
		return caseFile{}, http.StatusUnprocessableEntity, "invalid_case_link"
	}
	// The encoded length check skips decoding a large body. It lets up to
	// two extra bytes through, so the decoded length is checked too.
	if len(req.ContentBase64) > base64.StdEncoding.EncodedLen(maxExportContent) {
		return caseFile{}, http.StatusRequestEntityTooLarge, "content_too_large"
	}
	content, err := base64.StdEncoding.Strict().DecodeString(req.ContentBase64)
	if err != nil || len(content) == 0 {
		return caseFile{}, http.StatusUnprocessableEntity, "invalid_content"
	}
	if len(content) > maxExportContent {
		return caseFile{}, http.StatusRequestEntityTooLarge, "content_too_large"
	}
	return caseFile{
		CaseID:   req.CaseID,
		Resolved: req.ResolvedAt.UTC().Format(shownTime),
		CaseLink: req.CaseLink,
		FileName: req.CaseID + ".md",
		content:  content,
	}, 0, ""
}

// emailCaseFile emails f to the configured recipients, with the case file as
// the one attachment, and returns the Resend email ID.
func (s *service) emailCaseFile(ctx context.Context, base string, f caseFile, key string) (string, error) {
	subject, err := render("case_file_subject", f)
	if err != nil {
		return "", err
	}
	text, err := render("case_file_text", f)
	if err != nil {
		return "", err
	}
	return s.postResend(ctx, base, resendEmail{
		From:    s.cfg.Resend.From,
		To:      s.cfg.Resend.To,
		Subject: subject,
		Text:    text,
		// Encoding the decoded bytes again drops any line breaks that the
		// request's base64 held.
		Attachments: []resendAttachment{{Filename: f.FileName, Content: base64.StdEncoding.EncodeToString(f.content)}},
	}, key)
}
