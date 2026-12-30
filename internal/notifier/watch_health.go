package notifier

import (
	"net/http"
	"strings"
	"text/template"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// watchNoticeRequest is the evidence of one watch in a watch notice, as
// the detector sends it: the watch ID, the operation template, the state, the
// counts of the window and the completion time of the request at which the
// state changed. SinceApproval means that the counts cover only requests
// after the approval of the recipients. Then a zero window means that the
// notice shows no counts, and a zero time that it shows no time.
type watchNoticeRequest struct {
	WatchID       string    `json:"watch_id"`
	Operation     string    `json:"operation"`
	State         string    `json:"state"`
	Outcome       string    `json:"outcome,omitempty"`
	Missing       int       `json:"missing"`
	Window        int       `json:"window"`
	At            time.Time `json:"at,omitzero"`
	SinceApproval bool      `json:"since_approval,omitempty"`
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
	// Requests names the requests that the counts are about.
	Requests      string
	Missing       int
	Window        int
	At            string
	SinceApproval bool
	// Whole is true for a recovery notice whose window holds no request
	// without caller identity and leaves nothing out. Only such a notice
	// says that monitoring recovered; any other one says that the warning
	// threshold cleared, also in its subject and its first line.
	Whole bool
	Slack bool
}

// watchNoticeTemplates hold the fixed text of a watch notice. Like the
// other templates, the text holds no '&', '<' or '>'.
var watchNoticeTemplates = template.Must(template.New("").Option("missingkey=error").Parse(`
{{- define "subject" -}}
{{if .Degraded}}Monitoring degraded{{else if .Whole}}Monitoring recovered{{else}}Warning threshold cleared{{end}} - {{.WatchID}}
{{- end -}}

{{- define "operation" -}}
{{if .Slack}}` + "`{{.Operation}}`" + `{{else}}{{.Operation}}{{end}}
{{- end -}}

{{- define "withheld" -}}
This notice leaves out the counts and times from before your approval.
{{- end -}}

{{- define "requests" -}}
{{if .SinceApproval}}the {{.Window}} {{.Requests}} to {{template "operation" .}} since your approval{{else}}the last {{.Window}} {{.Requests}} to {{template "operation" .}}{{end}}
{{- end -}}

{{- define "degraded" -}}
{{if eq .Window 0}}This watch is degraded: recent {{.Requests}} to {{template "operation" .}} lack caller identity. {{template "withheld" .}}
{{- else if and (eq .Missing .Window) (not .SinceApproval)}}The last {{.Window}} {{.Requests}} to {{template "operation" .}} lack caller identity.
{{- else}}{{.Missing}} of {{template "requests" .}} {{if eq .Missing 1}}lacks{{else}}lack{{end}} caller identity.
{{- end}} The feed is connected, but this watch cannot tell whether the watched credential made those requests. Check the application's authentication logging.
{{- end -}}

{{- define "recovered" -}}
{{if eq .Window 0}}The warning threshold has cleared for {{template "operation" .}}. {{template "withheld" .}}
{{- else}}The warning threshold has cleared: {{if .At}}at {{.At}}, {{end}}{{if eq .Missing 0}}none{{else}}{{.Missing}}{{end}} of {{template "requests" .}} lacked caller identity.
{{- if .SinceApproval}} This notice leaves out requests from before your approval.{{end}}
{{- if eq .Missing 1}} That request stays unattributed: this watch cannot tell whether the watched credential made it.
{{- else if gt .Missing 1}} Those {{.Missing}} requests stay unattributed: this watch cannot tell whether the watched credential made them.
{{- end}}
{{- end}}
{{- if .Whole}} The feed is connected, and this watch can again tell whether the watched credential made a request.
{{- else}} The feed is connected. nightwatch coverage shows the gap until no recent request lacks caller identity.
{{- end}}
{{- end -}}

{{- define "text" -}}
{{if .Slack}}*{{end}}{{template "subject" .}}{{if .Slack}}*{{end}}

{{if .Degraded}}{{template "degraded" .}}{{else}}{{template "recovered" .}}{{end}}
{{- end -}}
`))

func renderWatchNotice(name string, n watchNotice) (string, error) {
	var b strings.Builder
	if err := watchNoticeTemplates.ExecuteTemplate(&b, name, n); err != nil {
		return "", err
	}
	return b.String(), nil
}

// watchMessage renders the plain form and the Slack form of n.
func watchMessage(n watchNotice) (message, error) {
	subject, err := renderWatchNotice("subject", n)
	if err != nil {
		return message{}, err
	}
	text, err := renderWatchNotice("text", n)
	if err != nil {
		return message{}, err
	}
	n.Slack = true
	marked, err := renderWatchNotice("text", n)
	return message{subject: subject, text: text, marked: marked}, err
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
	callKey, ok := providerKey(key, &a)
	if !ok {
		s.reject(w, routeDeliver, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	attrs := []any{"kind", kindNotice, "delivery_id", req.DeliveryID, "watch_id", n.WatchID, "state", req.Watch.State}
	s.sendOnce(w, r, sendRequest{route: routeDeliver, noun: "watch notice", key: key, to: a.Route, approved: &a, attrs: attrs},
		func(base string) (string, error) {
			m, err := watchMessage(n)
			if err != nil {
				return "", err
			}
			return s.senders[a.Route].send(r.Context(), base, m, callKey)
		})
}

// validWatchNotice checks the fields of a watch notice and returns it, or
// a fixed error code. The operation must be a route template, so a raw
// path with its values never reaches a message.
func validWatchNotice(req deliverRequest) (watchNotice, string) {
	wn := req.Watch
	counted, err := requestset.NewTrigger(wn.Outcome, nil, 0)
	n := watchNotice{WatchID: wn.WatchID, Operation: wn.Operation, Requests: counted.Noun(2), Missing: wn.Missing, Window: wn.Window,
		SinceApproval: wn.SinceApproval}
	// Only a notice that keeps to the approval's boundary may leave out its
	// counts or its time.
	minWindow := 1
	if wn.SinceApproval {
		minWindow = 0
	}
	switch {
	case req.DeliveryID < 1:
		return watchNotice{}, "invalid_delivery_id"
	case len(req.WatchIDs) > 0 || req.MoreWatches != 0 || req.Baseline != nil:
		return watchNotice{}, "invalid_watch_ids"
	case !watchIDPattern.MatchString(wn.WatchID):
		return watchNotice{}, "invalid_watch_id"
	case !observe.ValidOperation(wn.Operation):
		return watchNotice{}, "invalid_operation"
	case err != nil:
		return watchNotice{}, "invalid_outcome"
	case wn.Window < minWindow || wn.Window > maxWatchWindow || wn.Missing < 0 || wn.Missing > wn.Window:
		return watchNotice{}, "invalid_counts"
	case wn.At.IsZero() && !wn.SinceApproval:
		return watchNotice{}, "invalid_at"
	}
	switch wn.State {
	case watchDegraded:
		if wn.Missing < 1 && wn.Window > 0 {
			return watchNotice{}, "invalid_counts"
		}
		n.Degraded = true
	case watchRecovered:
		if wn.Missing == wn.Window && !wn.SinceApproval {
			return watchNotice{}, "invalid_counts"
		}
	default:
		return watchNotice{}, "invalid_state"
	}
	if !wn.At.IsZero() {
		n.At = wn.At.UTC().Format(shownTime)
	}
	n.Whole = !n.Degraded && n.Missing == 0 && n.Window > 0 && !n.SinceApproval
	return n, ""
}
