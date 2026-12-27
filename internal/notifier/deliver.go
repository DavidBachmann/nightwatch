package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"text/template"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	routeDeliver    = "/v1/deliver"
	maxDeliverBody  = 16 << 10
	maxSymptomRunes = 300
	maxUpdateNo     = 1_000_000
	maxCaseLink     = 2048
)

var caseIDPattern = regexp.MustCompile(`^NW-[1-9][0-9]{0,17}$`)

// severityLabels lists the severities that Watchman sends and their labels.
var severityLabels = map[string]string{
	"critical": "Critical",
	"moderate": "Moderate",
}

// deliverRequest is the body of POST /v1/deliver. Decoding drops every other
// field, so nothing in a request can choose the destination.
type deliverRequest struct {
	DeliveryID int64     `json:"delivery_id"`
	CaseID     string    `json:"case_id"`
	UpdateNo   int       `json:"update_no"`
	Severity   string    `json:"severity"`
	Symptom    string    `json:"symptom"`
	ObservedAt time.Time `json:"observed_at"`
	CaseLink   string    `json:"case_link"`
}

// page holds the validated fields that a template may show.
type page struct {
	CaseID   string
	UpdateNo int
	Severity string
	Symptom  string
	Observed string
	CaseLink string
}

// templates has one fixed template per message kind. Their text holds no
// '&', '<' or '>', so escaping the rendered Slack text escapes only the
// fields.
var templates = template.Must(template.New("").Option("missingkey=error").Parse(`
{{- define "slack" -}}
*{{.CaseID}} · {{.Severity}} · update {{.UpdateNo}}* · {{.Observed}}
{{.Symptom}}
Open the private case for evidence: {{.CaseLink}}
{{- end -}}

{{- define "email_subject" -}}
{{.CaseID}} · {{.Severity}} · update {{.UpdateNo}}
{{- end -}}

{{- define "email_text" -}}
{{.CaseID}} · {{.Severity}} · update {{.UpdateNo}} · {{.Observed}}
{{.Symptom}}

Open the private case for evidence: {{.CaseLink}}
The link needs operator sign-in. It carries no credential.
{{- end -}}
`))

func render(kind string, p page) (string, error) {
	var b strings.Builder
	if err := templates.ExecuteTemplate(&b, kind, p); err != nil {
		return "", err
	}
	return b.String(), nil
}

// slackEscaper escapes the characters that Slack mrkdwn treats as control
// characters.
var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func (s *service) handleDeliver(w http.ResponseWriter, r *http.Request) {
	if !s.precheck(w, r, routeDeliver) {
		return
	}
	body, ok := s.readBody(w, r, routeDeliver, maxDeliverBody)
	if !ok {
		return
	}
	if !s.authenticate(w, r, routeDeliver, body) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !validIdempotencyKey(key) {
		s.reject(w, routeDeliver, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	var req deliverRequest
	if err := json.Unmarshal(body, &req); err != nil {
		s.reject(w, routeDeliver, http.StatusBadRequest, "invalid_json")
		return
	}
	p, code := s.validate(req)
	if code != "" {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, code)
		return
	}

	provider := s.cfg.Primary
	attrs := []any{"case_id", p.CaseID, "update_no", p.UpdateNo, "delivery_id", req.DeliveryID, "provider", provider}
	if stored, found, busy := s.idempotency.begin(key); found {
		s.log.Info("page repeated; returning the stored receipt", attrs...)
		writeJSON(w, http.StatusOK, stored)
		return
	} else if busy {
		s.log.Info("page is already being delivered", attrs...)
		writeJSON(w, http.StatusConflict, rejectedResponse{Status: "rejected", Provider: provider, ErrorCode: "in_progress"})
		return
	}
	var accepted *acceptedResponse
	defer func() {
		if err := s.idempotency.finish(key, accepted); err != nil {
			// The page went out. Only a retry after a restart can repeat it.
			s.log.Error("receipt file did not take the receipt", append(attrs, "err", err)...)
		}
	}()

	base, err := s.gatewayBase(r.Context(), provider)
	if err != nil {
		s.unavailable(w, routeDeliver, provider, err)
		return
	}
	var ref string
	switch provider {
	case ProviderSlack:
		ref, err = s.postSlack(r.Context(), base, p)
	case ProviderResend:
		ref, err = s.sendEmail(r.Context(), base, p, key)
	}
	if err != nil {
		var pe *providerError
		if !errors.As(err, &pe) {
			pe = &providerError{code: "internal_error", retryable: true}
		}
		s.log.Warn("page failed", append(attrs, "error_code", pe.code, "retryable", pe.retryable)...)
		if refusedByGateway(pe.status) {
			s.markStale(provider, pe.status)
		}
		writeJSON(w, http.StatusBadGateway, failedResponse{Status: "failed", Provider: provider, ErrorCode: pe.code, Retryable: pe.retryable})
		return
	}
	accepted = &acceptedResponse{Status: "accepted", Provider: provider, ProviderRef: ref}
	s.log.Info("page accepted by provider", attrs...)
	writeJSON(w, http.StatusOK, accepted)
}

// validate checks every field and returns the page, or a fixed error code
// that names the bad field.
func (s *service) validate(req deliverRequest) (page, string) {
	label, knownSeverity := severityLabels[req.Severity]
	switch {
	case req.DeliveryID < 1:
		return page{}, "invalid_delivery_id"
	case !caseIDPattern.MatchString(req.CaseID):
		return page{}, "invalid_case_id"
	case req.UpdateNo < 1 || req.UpdateNo > maxUpdateNo:
		return page{}, "invalid_update_no"
	case !knownSeverity:
		return page{}, "invalid_severity"
	case !validSymptom(req.Symptom):
		return page{}, "invalid_symptom"
	case req.ObservedAt.IsZero():
		return page{}, "invalid_observed_at"
	case !s.validCaseLink(req.CaseLink):
		return page{}, "invalid_case_link"
	}
	return page{
		CaseID:   req.CaseID,
		UpdateNo: req.UpdateNo,
		Severity: label,
		Symptom:  req.Symptom,
		Observed: req.ObservedAt.UTC().Format("2006-01-02 15:04 UTC"),
		CaseLink: req.CaseLink,
	}, ""
}

// validSymptom accepts 1 to 300 characters of valid UTF-8. It rejects
// control and format characters, line and paragraph separators, private-use
// characters and noncharacters, so a symptom cannot break the message layout
// or hide text, for example with a direction override.
func validSymptom(s string) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxSymptomRunes {
		return false
	}
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) || noncharacter(r) {
			return false
		}
	}
	return true
}

// noncharacter reports whether r is one of the 66 Unicode noncharacters:
// U+FDD0 to U+FDEF, and the last two code points of every plane.
func noncharacter(r rune) bool {
	return r >= 0xFDD0 && r <= 0xFDEF || r&0xFFFE == 0xFFFE
}

// validCaseLink accepts a link that starts with the configured base URL,
// followed by plain path segments. It rejects a query, a fragment, percent
// escapes and dot segments, so the link cannot leave the case pages.
func (s *service) validCaseLink(link string) bool {
	if len(link) > maxCaseLink {
		return false
	}
	prefix := strings.TrimSuffix(s.cfg.CaseLinkBase, "/") + "/"
	rest, ok := strings.CutPrefix(link, prefix)
	if !ok || rest == "" {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, c := range []byte(seg) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~') {
				return false
			}
		}
	}
	return true
}

type slackMessage struct {
	Channel     string `json:"channel"`
	Text        string `json:"text"`
	LinkNames   bool   `json:"link_names"`
	UnfurlLinks bool   `json:"unfurl_links"`
	UnfurlMedia bool   `json:"unfurl_media"`
}

type slackResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
	TS    string `json:"ts"`
}

// slackRetryable lists the Slack error codes that a later attempt can fix.
var slackRetryable = map[string]bool{
	"ratelimited":         true,
	"rate_limited":        true,
	"internal_error":      true,
	"fatal_error":         true,
	"service_unavailable": true,
	"request_timeout":     true,
}

// postSlack posts p to the configured channel and returns the message ts.
// Slack answers HTTP 200 with ok false for most failures.
func (s *service) postSlack(ctx context.Context, base string, p page) (string, error) {
	text, err := render("slack", p)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(slackMessage{
		Channel: s.cfg.Slack.ChannelID,
		Text:    slackEscaper.Replace(text),
		// A name such as @channel in the text must not notify anyone.
		LinkNames: false,
		// The case page needs sign-in, so an unfurl attempt would only fail.
		UnfurlLinks: false,
		UnfurlMedia: false,
	})
	if err != nil {
		return "", err
	}
	resp, err := s.post(ctx, base+s.cfg.Slack.PostMessagePath, "application/json; charset=utf-8", body, nil)
	if err != nil {
		return "", err
	}
	if resp.status == http.StatusTooManyRequests {
		return "", &providerError{code: "ratelimited", retryable: true}
	}
	if resp.status != http.StatusOK {
		return "", httpFailure(resp.status, "")
	}
	var res slackResult
	if err := json.Unmarshal(resp.body, &res); err != nil {
		// The message may have been posted, so the outcome is uncertain.
		return "", &providerError{code: "bad_provider_response", retryable: true}
	}
	if !res.OK {
		code := errorCode(res.Error)
		if code == "" {
			code = "slack_error"
		}
		return "", &providerError{code: code, retryable: slackRetryable[code]}
	}
	if !validReceipt(res.TS) {
		return "", &providerError{code: "bad_provider_receipt", retryable: false}
	}
	return res.TS, nil
}

type resendEmail struct {
	From    string   `json:"from"`
	To      []string `json:"to"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
}

type resendResult struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// sendEmail emails p to the configured recipients and returns the Resend
// email ID. Resend keeps its own Idempotency-Key record, which also covers a
// retry after a Sprite restart.
func (s *service) sendEmail(ctx context.Context, base string, p page, key string) (string, error) {
	subject, err := render("email_subject", p)
	if err != nil {
		return "", err
	}
	text, err := render("email_text", p)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(resendEmail{From: s.cfg.Resend.From, To: s.cfg.Resend.To, Subject: subject, Text: text})
	if err != nil {
		return "", err
	}
	resp, err := s.post(ctx, base+s.cfg.Resend.EmailsPath, "application/json", body, http.Header{"Idempotency-Key": {key}})
	if err != nil {
		return "", err
	}
	var res resendResult
	jsonErr := json.Unmarshal(resp.body, &res)
	if resp.status != http.StatusOK {
		code := errorCode(res.Name)
		if code == "concurrent_idempotent_requests" {
			return "", &providerError{code: code, retryable: true}
		}
		return "", httpFailure(resp.status, code)
	}
	if jsonErr != nil {
		return "", &providerError{code: "bad_provider_response", retryable: true}
	}
	if !validReceipt(res.ID) {
		return "", &providerError{code: "bad_provider_receipt", retryable: false}
	}
	return res.ID, nil
}

// validReceipt accepts 1 to 128 visible ASCII characters, which Watchman
// stores as the provider reference.
func validReceipt(ref string) bool {
	if ref == "" || len(ref) > 128 {
		return false
	}
	for _, c := range []byte(ref) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
