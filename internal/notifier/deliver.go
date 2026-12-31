package notifier

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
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
	maxSymptomLines = 3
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
	Kind             string      `json:"kind"`
	DeliveryID       int64       `json:"delivery_id"`
	CaseID           string      `json:"case_id"`
	UpdateNo         int         `json:"update_no"`
	Severity         string      `json:"severity"`
	Symptom          string      `json:"symptom"`
	ObservedAt       time.Time   `json:"observed_at"`
	CaseLink         string      `json:"case_link"`
	Archive          *archiveRef `json:"archive"`
	Route            string      `json:"route"`
	RecipientVersion string      `json:"recipient_version"`
	WatchIDs         []string    `json:"watch_ids"`
	MoreWatches      int         `json:"more_watches"`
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
	// Headline is the first line of the symptom, and Details the lines
	// after it, or "".
	Headline string
	Details  string
	Observed string
	CaseLink string
	// Proxied means that the link opens only on the computer that runs the
	// operator proxy. A chat on a phone then gets no link.
	Proxied bool
	// Archive is the link to the case in the archive, or nil. Unlike the
	// case link, it opens on every computer.
	Archive *archiveLink
	// Thread is the first message of the case in Slack, or "". The message
	// then replies to it. Only a copy sets it, or any page to Slack while
	// questions are on.
	Thread string
}

// templates has one fixed template per message kind. Their text holds no
// '&', '<' or '>', so escaping the rendered Slack text escapes only the
// fields. The case file templates show only the validated fields of a
// caseFile, never its content.
var templates = template.Must(template.New("").Option("missingkey=error").Parse(`
{{- define "slack" -}}
*{{.Severity}}:* {{template "page_body" .}}
{{- with .Archive}}
Open the case in {{.Label}}: {{.URL}}
{{- end}}
{{- if not .Proxied}}
Open the private case for evidence: {{.CaseLink}}
{{- end}}
{{- end -}}

{{- define "email_subject" -}}
{{.CaseID}} {{.Severity}}{{if gt .UpdateNo 1}}, update {{.UpdateNo}}{{end}} - {{.Headline}}
{{- end -}}

{{- define "page_name" -}}
{{.CaseID}}{{if gt .UpdateNo 1}} update {{.UpdateNo}}{{end}}
{{- end -}}

{{- define "page_body" -}}
{{.Headline}}
{{with .Details}}{{.}}
{{end}}{{template "page_name" .}} - {{.Observed}}
{{- end -}}

{{- define "page_text" -}}
{{.Severity}}: {{template "page_body" .}}
{{- end -}}

{{- define "email_links" -}}
{{with .Archive}}Open the case in {{.Label}}: {{.URL}}
Sign in to {{.Label}} with an account that can open it. The link grants no access.

To act on the case, open the private case{{end}}{{end -}}

{{- define "email_text" -}}
{{template "page_text" .}}

{{template "email_links" .}}{{if not .Archive}}Open the private case for evidence{{end}}{{if .Proxied}}, on the computer that runs the operator proxy{{end}}: {{.CaseLink}}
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

{{template "email_links" .}}{{if not .Archive}}Open the private case{{end}}{{if .Proxied}}, on the computer that runs the operator proxy{{end}}: {{.CaseLink}}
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

	to, approved := s.cfg.Primary, (*approval)(nil)
	if a.Route != "" {
		to, approved = a.Route, &a
	}
	callKey, ok := providerKey(key, approved)
	if !ok {
		s.reject(w, routeDeliver, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	attrs := []any{"case_id", p.CaseID, "update_no", p.UpdateNo, "delivery_id", req.DeliveryID}
	send := sendRequest{route: routeDeliver, noun: "page", key: key, to: to, approved: approved, attrs: attrs}
	if s.cfg.Questions && to == ProviderSlack {
		installation := installationOf(key, p.CaseID)
		if p.Thread = s.slackThread(installation, p.CaseID); p.Thread == "" {
			send.receipt = func(r *acceptedResponse) { s.keepThread(installation, p.CaseID, *r) }
		}
	}
	sent := s.sendOnce(w, r, send,
		func(base string) (string, error) { return s.senders[to].sendPage(r.Context(), base, p, callKey) })
	// A copy of a watch's page would go around the approval of its
	// recipients.
	if sent && approved == nil {
		s.copyPage(p, key, attrs)
	}
}

// deliverNotice sends a fixed notice text through the primary route,
// which takes every page that names no approval. It reads only the
// delivery ID and the watch IDs, or the window of a baseline notice, so a
// notice holds no case data. A watch notice goes through the watch's
// approval instead; see deliverWatchNotice.
func (s *service) deliverNotice(w http.ResponseWriter, r *http.Request, req deliverRequest, key string) {
	if req.Watch != nil {
		s.deliverWatchNotice(w, r, req, key)
		return
	}
	to := s.cfg.Primary
	attrs := []any{"kind", kindNotice, "delivery_id", req.DeliveryID}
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
	s.sendOnce(w, r, sendRequest{route: routeDeliver, noun: "notice", key: key, to: to, attrs: attrs},
		func(base string) (string, error) {
			m, err := fixedMessage(name, data)
			if err != nil {
				return "", err
			}
			return s.senders[to].send(r.Context(), base, m, key)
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
// names, or through the primary route. It reads only the delivery ID and
// the route from the request. Its receipt names the route and recipient
// version that a watch may then approve.
func (s *service) deliverTest(w http.ResponseWriter, r *http.Request, req deliverRequest, key string) {
	if req.DeliveryID < 1 {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, "invalid_delivery_id")
		return
	}
	to := s.cfg.Primary
	if req.Route != "" {
		to = req.Route
		if !validRoute(to) {
			s.reject(w, routeDeliver, http.StatusUnprocessableEntity, "invalid_route")
			return
		}
		if s.senders[to] == nil {
			s.log.Info("request rejected", "route", routeDeliver, "status", http.StatusConflict, "error_code", codeRouteNotConfigured)
			writeJSON(w, http.StatusConflict, refusal(to, "rejected", codeRouteNotConfigured))
			return
		}
	}
	attrs := []any{"kind", kindTest, "delivery_id", req.DeliveryID}
	s.sendOnce(w, r, sendRequest{route: routeDeliver, noun: "test page", key: key, to: to, attrs: attrs},
		func(base string) (string, error) {
			m, err := fixedMessage("test", nil)
			if err != nil {
				return "", err
			}
			return s.senders[to].send(r.Context(), base, m, key)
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
	headline, details, several := strings.Cut(req.Symptom, "\n")
	if several {
		headline = strings.TrimSuffix(headline, ".")
	}
	return page{
		CaseID:   req.CaseID,
		UpdateNo: req.UpdateNo,
		Severity: label,
		Headline: headline,
		Details:  details,
		Observed: req.ObservedAt.UTC().Format(shownTime),
		CaseLink: req.CaseLink,
		Proxied:  loopback(s.cfg.CaseLinkBase),
		Archive:  s.archiveLink(req.CaseID, req.Archive),
	}, ""
}

// loopback reports whether a URL names the computer that opens it.
func loopback(link string) bool {
	u, err := url.Parse(link)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
}

// validSymptom accepts 1 to 300 characters of valid UTF-8 in at most three
// lines, none of them empty. It rejects hidden characters, so a symptom
// cannot break the message layout or hide text.
func validSymptom(s string) bool {
	lines := strings.Split(s, "\n")
	return validText(s, maxSymptomRunes) && len(lines) <= maxSymptomLines && !slices.Contains(lines, "")
}

// validText accepts 1 to limit characters of valid UTF-8 without hidden ones
// other than line breaks.
func validText(s string, limit int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit &&
		!strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && hiddenRune(r) })
}

// hiddenRune reports control and format characters, such as a direction
// override, line and paragraph separators, private-use characters and
// noncharacters.
func hiddenRune(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) || noncharacter(r)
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
