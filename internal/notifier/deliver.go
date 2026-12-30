package notifier

import (
	"context"
	"encoding/json"
	"fmt"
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
	// shownTime is the layout of every time that a message shows.
	shownTime = "2006-01-02 15:04 UTC"
)

var caseIDPattern = regexp.MustCompile(`^NW-[1-9][0-9]{0,17}$`)

// severityLabels lists the severities that the detector sends and their labels.
var severityLabels = map[string]string{
	"critical": "Critical",
	"moderate": "Moderate",
}

// kindTest marks a test page. Its message is fixed text, so the request
// carries no text at all.
const kindTest = "test"

// kindNotice marks a notice: fixed text that names the watches which need
// a new test page. The request carries only the watch IDs.
const kindNotice = "notice"

// Bounds of a notice. The detector counts the watches beyond the listed ones.
const (
	maxNoticeWatches = 20
	maxMoreWatches   = 1_000_000
)

var watchIDPattern = regexp.MustCompile(`^W-[1-9][0-9]{0,17}$`)

// feedNamePattern is the pattern of a feed name in the detector's config.
var feedNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// maxBaselineWindow bounds the window of a baseline notice. The detector's
// baseline window is at most its period, which is at most 168 hours.
const maxBaselineWindow = 168 * time.Hour

// baselineReasons gives each reason of a baseline notice its fixed text.
var baselineReasons = map[string]string{
	"verify_failed":   "a case of the window failed its check, so it opened no case",
	"too_many_rows":   "the window held more rows than one evaluation may copy, so the detector counted it in SQL and checked no caller",
	"too_many_breaks": "the window held more breaks than one window opens cases for, so the detector dropped some of them",
}

// deliverRequest is the body of POST /v1/deliver. Decoding drops every other
// field, so nothing in a request can name a recipient. A page of a watch
// names the route and recipient version of the watch's accepted test page,
// and goes out only through that route and only while the version matches.
// A page without them goes to the primary route. A watch notice must name
// them.
type deliverRequest struct {
	Kind             string    `json:"kind"`
	DeliveryID       int64     `json:"delivery_id"`
	CaseID           string    `json:"case_id"`
	UpdateNo         int       `json:"update_no"`
	Severity         string    `json:"severity"`
	Symptom          string    `json:"symptom"`
	ObservedAt       time.Time `json:"observed_at"`
	CaseLink         string    `json:"case_link"`
	Route            string    `json:"route"`
	RecipientVersion string    `json:"recipient_version"`
	WatchIDs         []string  `json:"watch_ids"`
	MoreWatches      int       `json:"more_watches"`
	// Baseline is set on a baseline notice instead of WatchIDs.
	Baseline *baselineNoticeRequest `json:"baseline"`
	// Watch is set on a watch notice instead of WatchIDs.
	Watch *watchNoticeRequest `json:"watch"`
}

// baselineNoticeRequest is the window of a baseline notice as the detector
// sends it.
type baselineNoticeRequest struct {
	Feed        string    `json:"feed"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Reason      string    `json:"reason"`
}

// baselineNotice holds the validated fields of a baseline notice: the
// feed, the window as shown and the fixed text of the reason.
type baselineNotice struct {
	Feed, From, To, Reason string
}

// notice holds the validated fields of a notice.
type notice struct {
	Count int
	List  string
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
// fields. The case file templates show only the validated fields of a
// caseFile, never its content.
var templates = template.Must(template.New("").Option("missingkey=error").Parse(`
{{- define "slack" -}}
*{{.CaseID}} {{.Severity}}, update {{.UpdateNo}}* - {{.Observed}}
{{.Symptom}}
Open the private case for evidence: {{.CaseLink}}
{{- end -}}

{{- define "email_subject" -}}
{{.CaseID}} {{.Severity}} - {{.Symptom}}
{{- end -}}

{{- define "email_text" -}}
{{.CaseID}} {{.Severity}}, update {{.UpdateNo}} - {{.Observed}}
{{.Symptom}}

Open the private case for evidence: {{.CaseLink}}
The link needs operator sign-in. It carries no credential.
{{- end -}}

{{- define "test_subject" -}}
Nightwatch test page
{{- end -}}

{{- define "test_text" -}}
Nightwatch test page. No incident.
The detector, the notifier and the provider delivered this message. Nothing needs your attention.
{{- end -}}

{{- define "notice_subject" -}}
Nightwatch notice - {{.Count}} {{if eq .Count 1}}watch needs{{else}}watches need{{end}} a new test page
{{- end -}}

{{- define "notice_text" -}}
Nightwatch notice. No incident.
{{.Count}} {{if eq .Count 1}}watch does{{else}}watches do{{end}} not page until a new test page: {{.List}}.
For each watch W-n, run nightwatch watch test W-n, then nightwatch watch enable W-n.
{{- end -}}

{{- define "baseline_notice_subject" -}}
Nightwatch notice - the baseline of feed {{.Feed}} may have missed a break
{{- end -}}

{{- define "baseline_notice_text" -}}
Nightwatch notice. The baseline may have missed a break.
Feed {{.Feed}}, window {{.From}} to {{.To}}: {{.Reason}}.
A break in this window may have no checked case. Run nightwatch coverage to see the baseline of the feed.
{{- end -}}

{{- define "case_file_subject" -}}
{{.CaseID}} resolved - case file
{{- end -}}

{{- define "case_file_text" -}}
{{.CaseID}} resolved - {{.Resolved}}
The case is closed. The case file is attached as {{.FileName}}.

Open the private case: {{.CaseLink}}
The link needs operator sign-in. It carries no credential.
{{- end -}}
`))

func render(kind string, data any) (string, error) {
	var b strings.Builder
	if err := templates.ExecuteTemplate(&b, kind, data); err != nil {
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
	switch req.Kind {
	case "":
	case kindTest:
		s.deliverTest(w, r, req, key)
		return
	case kindNotice:
		s.deliverNotice(w, r, req, key)
		return
	default:
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, "invalid_kind")
		return
	}
	p, code := s.validate(req)
	if code != "" {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, code)
		return
	}
	a := approval{Route: req.Route, RecipientVersion: req.RecipientVersion}
	if code := approvalFormat(a); code != "" {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, code)
		return
	}

	provider, approved := s.cfg.Primary, (*approval)(nil)
	if a.Route != "" {
		provider, approved = a.Route, &a
	}
	resendKey, ok := providerKey(key, approved)
	if !ok {
		s.reject(w, routeDeliver, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	attrs := []any{"case_id", p.CaseID, "update_no", p.UpdateNo, "delivery_id", req.DeliveryID, "provider", provider}
	s.sendOnce(w, r, sendRequest{route: routeDeliver, noun: "page", key: key, provider: provider, approved: approved, attrs: attrs},
		func(base string) (string, error) {
			if provider == ProviderSlack {
				return s.postSlack(r.Context(), base, p)
			}
			return s.sendEmail(r.Context(), base, p, resendKey)
		})
}

// deliverNotice sends a fixed notice text through the primary provider,
// the route of every page that names no approval. It reads only the
// delivery ID and the watch IDs, or the window of a baseline notice, so a
// notice holds no case data. A watch notice goes through the watch's
// approval instead; see deliverWatchNotice.
func (s *service) deliverNotice(w http.ResponseWriter, r *http.Request, req deliverRequest, key string) {
	if req.Watch != nil {
		s.deliverWatchNotice(w, r, req, key)
		return
	}
	provider := s.cfg.Primary
	attrs := []any{"kind", kindNotice, "delivery_id", req.DeliveryID, "provider", provider}
	name, data, code := "notice", any(nil), ""
	if req.Baseline != nil {
		var b baselineNotice
		b, code = validBaselineNotice(req)
		name, data = "baseline_notice", b
		attrs = append(attrs, "reason", req.Baseline.Reason)
	} else {
		var n notice
		n, code = validNotice(req)
		data = n
		attrs = append(attrs, "watches", n.Count)
	}
	if code != "" {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, code)
		return
	}
	s.sendOnce(w, r, sendRequest{route: routeDeliver, noun: "notice", key: key, provider: provider, attrs: attrs},
		func(base string) (string, error) {
			text, err := render(name+"_text", data)
			if err != nil {
				return "", err
			}
			if provider == ProviderSlack {
				return s.postSlackText(r.Context(), base, text)
			}
			subject, err := render(name+"_subject", data)
			if err != nil {
				return "", err
			}
			return s.postResend(r.Context(), base, resendEmail{From: s.cfg.Resend.From, To: s.cfg.Resend.To, Subject: subject, Text: text}, key)
		})
}

// validBaselineNotice checks the fields of a baseline notice and returns
// it, or a fixed error code. A baseline notice names no watch.
func validBaselineNotice(req deliverRequest) (baselineNotice, string) {
	b := req.Baseline
	reason, known := baselineReasons[b.Reason]
	switch {
	case req.DeliveryID < 1:
		return baselineNotice{}, "invalid_delivery_id"
	case len(req.WatchIDs) > 0 || req.MoreWatches != 0:
		return baselineNotice{}, "invalid_watch_ids"
	case !feedNamePattern.MatchString(b.Feed):
		return baselineNotice{}, "invalid_feed"
	case b.WindowStart.IsZero() || !b.WindowEnd.After(b.WindowStart) || b.WindowEnd.Sub(b.WindowStart) > maxBaselineWindow:
		return baselineNotice{}, "invalid_window"
	case !known:
		return baselineNotice{}, "invalid_reason"
	}
	return baselineNotice{Feed: b.Feed, From: b.WindowStart.UTC().Format(shownTime), To: b.WindowEnd.UTC().Format(shownTime),
		Reason: reason}, ""
}

// validNotice checks the fields of a notice and returns it, or a fixed
// error code.
func validNotice(req deliverRequest) (notice, string) {
	if req.DeliveryID < 1 {
		return notice{}, "invalid_delivery_id"
	}
	if len(req.WatchIDs) == 0 || len(req.WatchIDs) > maxNoticeWatches || req.MoreWatches < 0 || req.MoreWatches > maxMoreWatches ||
		req.MoreWatches > 0 && len(req.WatchIDs) < maxNoticeWatches {
		return notice{}, "invalid_watch_ids"
	}
	for _, id := range req.WatchIDs {
		if !watchIDPattern.MatchString(id) {
			return notice{}, "invalid_watch_ids"
		}
	}
	list := strings.Join(req.WatchIDs, ", ")
	if req.MoreWatches > 0 {
		list += fmt.Sprintf(" and %d more", req.MoreWatches)
	}
	return notice{Count: len(req.WatchIDs) + req.MoreWatches, List: list}, ""
}

// deliverTest sends the fixed test text through the route that the request
// names, or through the primary provider. It reads only the delivery ID and
// the route from the request. Its receipt names the route and recipient
// version that a watch may then approve.
func (s *service) deliverTest(w http.ResponseWriter, r *http.Request, req deliverRequest, key string) {
	if req.DeliveryID < 1 {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, "invalid_delivery_id")
		return
	}
	provider := s.cfg.Primary
	switch req.Route {
	case "":
	case ProviderSlack, ProviderResend:
		if _, ok := s.versions[req.Route]; !ok {
			s.log.Info("request rejected", "route", routeDeliver, "status", http.StatusConflict, "error_code", codeRouteNotConfigured)
			writeJSON(w, http.StatusConflict, rejectedResponse{Status: "rejected", Provider: req.Route, ErrorCode: codeRouteNotConfigured})
			return
		}
		provider = req.Route
	default:
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, "invalid_route")
		return
	}
	attrs := []any{"kind", kindTest, "delivery_id", req.DeliveryID, "provider", provider}
	s.sendOnce(w, r, sendRequest{route: routeDeliver, noun: "test page", key: key, provider: provider, attrs: attrs},
		func(base string) (string, error) {
			text, err := render("test_text", nil)
			if err != nil {
				return "", err
			}
			if provider == ProviderSlack {
				return s.postSlackText(r.Context(), base, text)
			}
			subject, err := render("test_subject", nil)
			if err != nil {
				return "", err
			}
			return s.postResend(r.Context(), base, resendEmail{From: s.cfg.Resend.From, To: s.cfg.Resend.To, Subject: subject, Text: text}, key)
		})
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
		Observed: req.ObservedAt.UTC().Format(shownTime),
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
	return s.postSlackText(ctx, base, text)
}

// postSlackText posts rendered text to the configured channel and returns
// the message ts.
func (s *service) postSlackText(ctx context.Context, base, text string) (string, error) {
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
	From        string             `json:"from"`
	To          []string           `json:"to"`
	Subject     string             `json:"subject"`
	Text        string             `json:"text"`
	Attachments []resendAttachment `json:"attachments,omitempty"`
}

// resendAttachment is one file of an email. Resend derives the content type
// from the file name.
type resendAttachment struct {
	Filename string `json:"filename"`
	// Content is the file in standard base64.
	Content string `json:"content"`
}

type resendResult struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// sendEmail emails p to the configured recipients and returns the Resend
// email ID.
func (s *service) sendEmail(ctx context.Context, base string, p page, key string) (string, error) {
	subject, err := render("email_subject", p)
	if err != nil {
		return "", err
	}
	text, err := render("email_text", p)
	if err != nil {
		return "", err
	}
	return s.postResend(ctx, base, resendEmail{From: s.cfg.Resend.From, To: s.cfg.Resend.To, Subject: subject, Text: text}, key)
}

// postResend posts one email and returns the Resend email ID. Resend keeps
// its own Idempotency-Key record, which also covers a retry after a Sprite
// restart.
func (s *service) postResend(ctx context.Context, base string, email resendEmail, key string) (string, error) {
	body, err := json.Marshal(email)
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

// validReceipt accepts 1 to 128 visible ASCII characters, which the detector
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
