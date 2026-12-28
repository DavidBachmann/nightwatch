package notifier

import (
	"net/http"
	"strings"
	"text/template"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// watchNoticeRequest is the evidence of one watch in a watch notice, as
// Watchman sends it: the watch ID, the operation template, the state, the
// counts of the window and the completion time of the request at which the
// state changed.
type watchNoticeRequest struct {
	WatchID   string    `json:"watch_id"`
	Operation string    `json:"operation"`
	State     string    `json:"state"`
	Missing   int       `json:"missing"`
	Window    int       `json:"window"`
	At        time.Time `json:"at"`
}

// The states of a watch notice.
const (
	watchDegraded  = "degraded"
	watchRecovered = "recovered"
)

const maxWatchWindow = 1_000_000

// watchNotice holds the validated fields of a watch notice. Slack marks
// the title and the operation for Slack's formatting; an email shows them
// as plain text.
type watchNotice struct {
	WatchID   string
	Operation string
	Degraded  bool
	Missing   int
	Window    int
	At        string
	Slack     bool
}

// watchNoticeTemplates hold the fixed text of a watch notice. Like the
// other templates, the text holds no '&', '<' or '>'.
var watchNoticeTemplates = template.Must(template.New("").Option("missingkey=error").Parse(`
{{- define "subject" -}}
Monitoring {{if .Degraded}}degraded{{else}}recovered{{end}} · {{.WatchID}}
{{- end -}}

{{- define "operation" -}}
{{if .Slack}}` + "`{{.Operation}}`" + `{{else}}{{.Operation}}{{end}}
{{- end -}}

{{- define "text" -}}
{{if .Slack}}*{{end}}Monitoring {{if .Degraded}}degraded{{else}}recovered{{end}} · {{.WatchID}}{{if .Slack}}*{{end}}

{{if .Degraded -}}
{{if eq .Missing .Window}}The last {{.Window}} successful requests{{else}}{{.Missing}} of the last {{.Window}} successful requests{{end}} to {{template "operation" .}} {{if eq .Missing 1}}lacks{{else}}lack{{end}} caller identity. The feed is connected, but this watch cannot tell whether the watched credential made those requests. Check the application's authentication logging.
{{- else -}}
Successful requests to {{template "operation" .}} carry caller identity again: at {{.At}}, {{if eq .Missing 0}}none{{else}}{{.Missing}}{{end}} of the last {{.Window}} lacked it. The feed is connected, and this watch can again tell whether the watched credential made a request.
{{- end}}
{{- end -}}
`))

func renderWatchNotice(name string, n watchNotice) (string, error) {
	var b strings.Builder
	if err := watchNoticeTemplates.ExecuteTemplate(&b, name, n); err != nil {
		return "", err
	}
	return b.String(), nil
}

// deliverWatchNotice sends the fixed text of a watch notice through the
// route that the watch's approval names, and only while the approval is
// current. It reads only the delivery ID, the watch fields and the
// approval from the request.
func (s *service) deliverWatchNotice(w http.ResponseWriter, r *http.Request, req deliverRequest, key string) {
	n, code := validWatchNotice(req)
	if code != "" {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, code)
		return
	}
	a := approval{Route: req.Route, RecipientVersion: req.RecipientVersion}
	if a.Route == "" {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, "invalid_route")
		return
	}
	if code := approvalFormat(a); code != "" {
		s.reject(w, routeDeliver, http.StatusUnprocessableEntity, code)
		return
	}
	resendKey, ok := providerKey(key, &a)
	if !ok {
		s.reject(w, routeDeliver, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	provider := a.Route
	n.Slack = provider == ProviderSlack
	attrs := []any{"kind", kindNotice, "delivery_id", req.DeliveryID, "watch_id", n.WatchID, "state", req.Watch.State, "provider", provider}
	s.sendOnce(w, r, sendRequest{route: routeDeliver, noun: "watch notice", key: key, provider: provider, approved: &a, attrs: attrs},
		func(base string) (string, error) {
			text, err := renderWatchNotice("text", n)
			if err != nil {
				return "", err
			}
			if provider == ProviderSlack {
				return s.postSlackText(r.Context(), base, text)
			}
			subject, err := renderWatchNotice("subject", n)
			if err != nil {
				return "", err
			}
			return s.postResend(r.Context(), base, resendEmail{From: s.cfg.Resend.From, To: s.cfg.Resend.To, Subject: subject, Text: text}, resendKey)
		})
}

// validWatchNotice checks the fields of a watch notice and returns it, or
// a fixed error code. The operation must be a route template, so a raw
// path with its values never reaches a message.
func validWatchNotice(req deliverRequest) (watchNotice, string) {
	wn := req.Watch
	n := watchNotice{WatchID: wn.WatchID, Operation: wn.Operation, Missing: wn.Missing, Window: wn.Window}
	switch {
	case req.DeliveryID < 1:
		return watchNotice{}, "invalid_delivery_id"
	case len(req.WatchIDs) > 0 || req.MoreWatches != 0 || req.Baseline != nil:
		return watchNotice{}, "invalid_watch_ids"
	case !watchIDPattern.MatchString(wn.WatchID):
		return watchNotice{}, "invalid_watch_id"
	case !observe.ValidOperation(wn.Operation):
		return watchNotice{}, "invalid_operation"
	case wn.Window < 1 || wn.Window > maxWatchWindow || wn.Missing < 0 || wn.Missing > wn.Window:
		return watchNotice{}, "invalid_counts"
	case wn.At.IsZero():
		return watchNotice{}, "invalid_at"
	}
	switch wn.State {
	case watchDegraded:
		if wn.Missing < 1 {
			return watchNotice{}, "invalid_counts"
		}
		n.Degraded = true
	case watchRecovered:
		if wn.Missing == wn.Window {
			return watchNotice{}, "invalid_counts"
		}
	default:
		return watchNotice{}, "invalid_state"
	}
	n.At = wn.At.UTC().Format(shownTime)
	return n, ""
}
