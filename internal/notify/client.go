package notify

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// Limits on what the client reads from the notifier.
const (
	maxResponseBytes = 64 << 10
	// MaxExportBytes is the largest case file the notifier emails.
	MaxExportBytes = 1 << 20
	// KindTest marks a test page in Message.
	KindTest = "test"
	// KindNotice marks a notice in Message: fixed text that names the
	// watches which need a new test page.
	KindNotice = "notice"
	// MaxNoticeWatches is the most watch IDs that a notice lists.
	MaxNoticeWatches = 20
	// maxReceiptField bounds provider and provider_ref, which the outbox
	// stores.
	maxReceiptField = 128
	maxErrorCode    = 64
)

// The codes with which the notifier refuses an approval. It sent nothing,
// and it sends nothing under this approval until an operator approves its
// current recipients with a new test page.
const (
	CodeRecipientsChanged  = "recipients_changed"
	CodeRouteNotConfigured = "route_not_configured"
)

var routePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ValidRoute reports whether route has the form of a notifier route:
// slack, resend or the name of a channel. Only the notifier knows which
// routes exist.
func ValidRoute(route string) bool { return routePattern.MatchString(route) }

// StaleApprovalError means that the notifier refused a page or an approval
// check, because the approved route's recipients changed or the route is
// gone. Code is CodeRecipientsChanged or CodeRouteNotConfigured.
type StaleApprovalError struct {
	Route string
	Code  string
}

func (e *StaleApprovalError) Error() string {
	return fmt.Sprintf("the notifier refused the approval of route %s: %s", e.Route, e.Code)
}

// TakenError means that a channel's service answered a message with
// success, but without the receipt or ok value that the notifier config
// names. The message may have arrived, and the notifier never sends it
// again under the same key.
type TakenError struct{ Code string }

func (e *TakenError) Error() string {
	return "the service took the message, but the notifier cannot confirm it: " + e.Code
}

// StatusError is an answer of the notifier other than 200. Code is its error
// code, or "" without a usable one. Retryable means that the notifier says
// a later attempt can pass.
type StatusError struct {
	Status    int
	Code      string
	Retryable bool
}

func (e *StatusError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("notifier returned status %d", e.Status)
	}
	return fmt.Sprintf("notifier returned status %d, error code %s", e.Status, e.Code)
}

// Approval names the notifier route and the recipient version that an
// accepted test page reported. Neither reveals a recipient.
type Approval struct {
	Route            string `json:"route"`
	RecipientVersion string `json:"recipient_version"`
}

// Message is the request body of POST /v1/deliver. It carries only the
// fields of the fixed message template. A test page sets Kind to KindTest
// and only DeliveryID; the notifier then sends its own fixed text. A notice
// sets Kind to KindNotice, DeliveryID and the watch IDs, or Baseline or
// Watch instead of the watch IDs. A page of a watch, and a watch notice,
// name the watch's approval, and the notifier sends them only to the
// approved recipients.
type Message struct {
	Kind             string    `json:"kind,omitempty"`
	DeliveryID       int64     `json:"delivery_id"`
	CaseID           string    `json:"case_id"`
	UpdateNo         int       `json:"update_no"`
	Severity         string    `json:"severity"`
	Symptom          string    `json:"symptom"`
	ObservedAt       time.Time `json:"observed_at"`
	CaseLink         string    `json:"case_link"`
	Route            string    `json:"route,omitempty"`
	RecipientVersion string    `json:"recipient_version,omitempty"`
	// Archive asks for a link to the archive. Nil asks for none.
	Archive *ArchiveRef `json:"archive,omitempty"`
	// WatchIDs are at most 20 watch IDs of a notice, and MoreWatches
	// counts the rest.
	WatchIDs    []string `json:"watch_ids,omitempty"`
	MoreWatches int      `json:"more_watches,omitempty"`
	// Baseline is the window of a baseline notice.
	Baseline *BaselineNotice `json:"baseline,omitempty"`
	// Watch is the evidence of one watch in a watch notice.
	Watch *WatchNotice `json:"watch,omitempty"`
}

// BaselineNotice says that the baseline of a paired feed may have missed a
// break in one window. Reason is a fixed code: verify_failed,
// too_many_rows or too_many_breaks. It holds no case data.
type BaselineNotice struct {
	Feed        string    `json:"feed"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Reason      string    `json:"reason"`
}

// WatchNotice says whether one watch can tell who calls its operation.
// State is degraded or recovered. Outcome is the outcome of the requests that
// the counts are about, or "" for successful ones. Missing counts those
// without caller identity among the last Window, as they stood when the
// request at At completed. It names no credential and holds no case data.
// SinceApproval means that the counts cover only requests after the
// approval of the recipients. Then a zero Window means no counts, and a
// zero At no time.
type WatchNotice struct {
	WatchID       string    `json:"watch_id"`
	Operation     string    `json:"operation"`
	State         string    `json:"state"`
	Outcome       string    `json:"outcome,omitempty"`
	Missing       int       `json:"missing"`
	Window        int       `json:"window"`
	At            time.Time `json:"at,omitzero"`
	SinceApproval bool      `json:"since_approval,omitempty"`
}

// Export is the case file of a resolved case for POST /v1/export. The
// notifier emails it as an attachment to its configured recipients. The
// email shows only the case ID, the resolved time and the case link.
type Export struct {
	CaseID     string
	ResolvedAt time.Time
	CaseLink   string
	// Content is the Markdown case file.
	Content []byte
	// Approval is the approval of the case's watch on route resend, or the
	// zero value. With it, the notifier sends the case file only to the
	// approved recipients.
	Approval Approval
	// Archive asks for a link to the archive. Nil asks for none.
	Archive *ArchiveRef
}

type exportBody struct {
	CaseID           string      `json:"case_id"`
	ResolvedAt       time.Time   `json:"resolved_at"`
	CaseLink         string      `json:"case_link"`
	ContentBase64    string      `json:"content_base64"`
	Route            string      `json:"route,omitempty"`
	RecipientVersion string      `json:"recipient_version,omitempty"`
	Archive          *ArchiveRef `json:"archive,omitempty"`
}

// Receipt is the provider's acceptance of a message. Acceptance is not
// acknowledgement by a human. Route and RecipientVersion name the notifier
// route that sent it and the version of that route's recipients. An older
// notifier reports neither.
type Receipt struct {
	Provider         string
	ProviderRef      string
	Route            string
	RecipientVersion string
}

type response struct {
	Status           string `json:"status"`
	Provider         string `json:"provider"`
	ProviderRef      string `json:"provider_ref"`
	Route            string `json:"route"`
	RecipientVersion string `json:"recipient_version"`
	ErrorCode        string `json:"error_code"`
	Taken            bool   `json:"taken"`
	Retryable        bool   `json:"retryable"`
	// Handle and Link are only in the receipt of an archive file.
	Handle string `json:"handle"`
	Link   string `json:"link"`
	// The page is only in the answer of POST /v1/questions.
	QuestionsPage
}

// Signer signs a request for the notifier. *wakesig.Signer with the notifier
// audience implements it.
type Signer interface {
	Sign(req *http.Request, body []byte) error
}

// Client sends messages to the notifier Sprite.
type Client struct {
	url          string
	exportURL    string
	archiveURL   string
	checkURL     string
	questionsURL string
	answersURL   string
	token        string
	signer       Signer
	http         *http.Client
}

// NewClient returns a Client for the notifier at baseURL. The token is for the
// Sprite proxy, and signer proves to the notifier that the detector sent the
// request. timeout bounds each request, including reading the response.
func NewClient(baseURL, token string, signer Signer, timeout time.Duration) (*Client, error) {
	endpoint, err := url.JoinPath(baseURL, "v1", "deliver")
	if err != nil {
		return nil, fmt.Errorf("notifier URL: %w", err)
	}
	exportURL, err := url.JoinPath(baseURL, "v1", "export")
	if err != nil {
		return nil, fmt.Errorf("notifier URL: %w", err)
	}
	archiveURL, err := url.JoinPath(baseURL, "v1", "archive")
	if err != nil {
		return nil, fmt.Errorf("notifier URL: %w", err)
	}
	checkURL, err := url.JoinPath(baseURL, "v1", "recipients", "check")
	if err != nil {
		return nil, fmt.Errorf("notifier URL: %w", err)
	}
	questionsURL, err := url.JoinPath(baseURL, "v1", "questions")
	if err != nil {
		return nil, fmt.Errorf("notifier URL: %w", err)
	}
	answersURL, err := url.JoinPath(baseURL, "v1", "answers")
	if err != nil {
		return nil, fmt.Errorf("notifier URL: %w", err)
	}
	if signer == nil {
		return nil, errors.New("notifier client needs a request signer")
	}
	return &Client{
		url:          endpoint,
		exportURL:    exportURL,
		archiveURL:   archiveURL,
		checkURL:     checkURL,
		questionsURL: questionsURL,
		answersURL:   answersURL,
		token:        token,
		signer:       signer,
		http: &http.Client{
			Timeout: timeout,
			// A redirect could carry the bearer token to another host, so
			// the client reports it as an unexpected status instead.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Deliver sends m with key as its Idempotency-Key. The key must stay the
// same across retries of one logical delivery. A nil error means the
// notifier accepted the message.
func (c *Client) Deliver(ctx context.Context, key string, m Message) (Receipt, error) {
	body, err := json.Marshal(m)
	if err != nil {
		return Receipt{}, fmt.Errorf("encode message: %w", err)
	}
	return c.post(ctx, c.url, body, http.Header{"Idempotency-Key": {key}})
}

// Export sends the case file e with key as its Idempotency-Key, as Deliver
// does. A nil error means the provider accepted the email.
func (c *Client) Export(ctx context.Context, key string, e Export) (Receipt, error) {
	if len(e.Content) == 0 || len(e.Content) > MaxExportBytes {
		return Receipt{}, fmt.Errorf("export must hold 1 to %d bytes, not %d", MaxExportBytes, len(e.Content))
	}
	body, err := json.Marshal(exportBody{
		CaseID:           e.CaseID,
		ResolvedAt:       e.ResolvedAt,
		CaseLink:         e.CaseLink,
		ContentBase64:    base64.StdEncoding.EncodeToString(e.Content),
		Route:            e.Approval.Route,
		RecipientVersion: e.Approval.RecipientVersion,
		Archive:          e.Archive,
	})
	if err != nil {
		return Receipt{}, fmt.Errorf("encode export: %w", err)
	}
	return c.post(ctx, c.exportURL, body, http.Header{"Idempotency-Key": {key}})
}

// CheckApproval asks the notifier whether a's recipient version is still
// the version of a's route. A nil error means it is. A
// *StaleApprovalError means it is not, and any other error that the
// notifier did not answer.
func (c *Client) CheckApproval(ctx context.Context, a Approval) error {
	body, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("encode approval: %w", err)
	}
	r, err := c.send(ctx, c.checkURL, body, nil)
	if err != nil {
		return err
	}
	if r.Status != "current" || r.Route != a.Route || r.RecipientVersion != a.RecipientVersion {
		return errors.New("notifier answer does not confirm the approval")
	}
	return nil
}

// post sends one signed request and reads the notifier's receipt.
func (c *Client) post(ctx context.Context, endpoint string, body []byte, header http.Header) (Receipt, error) {
	r, err := c.send(ctx, endpoint, body, header)
	if err != nil {
		return Receipt{}, err
	}
	switch {
	case r.Status != "accepted":
		return Receipt{}, errors.New("notifier response is not an acceptance")
	case r.Provider == "" || r.ProviderRef == "":
		return Receipt{}, errors.New("notifier acceptance has no provider receipt")
	case len(r.Provider) > maxReceiptField || len(r.ProviderRef) > maxReceiptField:
		return Receipt{}, fmt.Errorf("notifier receipt field exceeds %d bytes", maxReceiptField)
	case (r.Route != "" || r.RecipientVersion != "") && !(ValidRoute(r.Route) && safeErrorCode(r.RecipientVersion)):
		return Receipt{}, errors.New("notifier receipt has a malformed route or recipient version")
	}
	return Receipt{Provider: r.Provider, ProviderRef: r.ProviderRef, Route: r.Route, RecipientVersion: r.RecipientVersion}, nil
}

// send sends one signed request and decodes the notifier's 200 answer.
func (c *Client) send(ctx context.Context, endpoint string, body []byte, header http.Header) (response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return response{}, fmt.Errorf("build request: %w", err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if err := c.signer.Sign(req, body); err != nil {
		return response{}, fmt.Errorf("sign request: %w", err)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return response{}, fmt.Errorf("post to notifier: %w", err)
	}
	defer func() {
		// Reading the rest of a small body lets the transport reuse the
		// connection.
		io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		resp.Body.Close()
	}()

	var r response
	if resp.StatusCode != http.StatusOK {
		// The error code, such as not_in_channel, tells the operator what to
		// fix. It lands in the delivery's last error.
		if json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&r) == nil && safeErrorCode(r.ErrorCode) {
			if resp.StatusCode == http.StatusConflict && (r.ErrorCode == CodeRecipientsChanged || r.ErrorCode == CodeRouteNotConfigured) {
				// Only a channel's refusal names the route, because its
				// provider is http.
				route := cmp.Or(r.Route, r.Provider)
				if !ValidRoute(route) {
					route = "unknown"
				}
				return response{}, &StaleApprovalError{Route: route, Code: r.ErrorCode}
			}
			if r.Taken {
				return response{}, &TakenError{Code: r.ErrorCode}
			}
			return response{}, &StatusError{Status: resp.StatusCode, Code: r.ErrorCode, Retryable: r.Retryable}
		}
		return response{}, &StatusError{Status: resp.StatusCode}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&r); err != nil {
		return response{}, fmt.Errorf("decode notifier response: %w", err)
	}
	return r, nil
}

// safeErrorCode accepts 1 to 64 lower-case letters, digits and underscores,
// so no other text from the response reaches the outbox.
func safeErrorCode(code string) bool {
	if code == "" || len(code) > maxErrorCode {
		return false
	}
	for _, c := range []byte(code) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
