package notify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Limits on what the client reads from the notifier.
const (
	maxResponseBytes = 64 << 10
	// MaxExportBytes is the largest case file the notifier emails.
	MaxExportBytes = 1 << 20
	// KindTest marks a test page in Message.
	KindTest = "test"
	// maxReceiptField bounds provider and provider_ref, which the outbox
	// stores.
	maxReceiptField = 128
	maxErrorCode    = 64
)

// Message is the request body of POST /v1/deliver. It carries only the
// fields of the fixed message template. A test page sets Kind to KindTest
// and only DeliveryID; the notifier then sends its own fixed text.
type Message struct {
	Kind       string    `json:"kind,omitempty"`
	DeliveryID int64     `json:"delivery_id"`
	CaseID     string    `json:"case_id"`
	UpdateNo   int       `json:"update_no"`
	Severity   string    `json:"severity"`
	Symptom    string    `json:"symptom"`
	ObservedAt time.Time `json:"observed_at"`
	CaseLink   string    `json:"case_link"`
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
}

type exportBody struct {
	CaseID        string    `json:"case_id"`
	ResolvedAt    time.Time `json:"resolved_at"`
	CaseLink      string    `json:"case_link"`
	ContentBase64 string    `json:"content_base64"`
}

// Receipt is the provider's acceptance of a message. Acceptance is not
// acknowledgement by a human.
type Receipt struct {
	Provider    string
	ProviderRef string
}

type response struct {
	Status      string `json:"status"`
	Provider    string `json:"provider"`
	ProviderRef string `json:"provider_ref"`
	ErrorCode   string `json:"error_code"`
}

// Signer signs a request for the notifier. *wakesig.Signer with the notifier
// audience implements it.
type Signer interface {
	Sign(req *http.Request, body []byte) error
}

// Client sends messages to the notifier Sprite.
type Client struct {
	url       string
	exportURL string
	token     string
	signer    Signer
	http      *http.Client
}

// NewClient returns a Client for the notifier at baseURL. The token is for the
// Sprite proxy, and signer proves to the notifier that Watchman sent the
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
	if signer == nil {
		return nil, errors.New("notifier client needs a request signer")
	}
	return &Client{
		url:       endpoint,
		exportURL: exportURL,
		token:     token,
		signer:    signer,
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
		CaseID:        e.CaseID,
		ResolvedAt:    e.ResolvedAt,
		CaseLink:      e.CaseLink,
		ContentBase64: base64.StdEncoding.EncodeToString(e.Content),
	})
	if err != nil {
		return Receipt{}, fmt.Errorf("encode export: %w", err)
	}
	return c.post(ctx, c.exportURL, body, http.Header{"Idempotency-Key": {key}})
}

// post sends one signed request and reads the notifier's answer.
func (c *Client) post(ctx context.Context, endpoint string, body []byte, header http.Header) (Receipt, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return Receipt{}, fmt.Errorf("build request: %w", err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if err := c.signer.Sign(req, body); err != nil {
		return Receipt{}, fmt.Errorf("sign request: %w", err)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return Receipt{}, fmt.Errorf("post to notifier: %w", err)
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
			return Receipt{}, fmt.Errorf("notifier returned status %d, error code %s", resp.StatusCode, r.ErrorCode)
		}
		return Receipt{}, fmt.Errorf("notifier returned status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&r); err != nil {
		return Receipt{}, fmt.Errorf("decode notifier response: %w", err)
	}
	switch {
	case r.Status != "accepted":
		return Receipt{}, errors.New("notifier response is not an acceptance")
	case r.Provider == "" || r.ProviderRef == "":
		return Receipt{}, errors.New("notifier acceptance has no provider receipt")
	case len(r.Provider) > maxReceiptField || len(r.ProviderRef) > maxReceiptField:
		return Receipt{}, fmt.Errorf("notifier receipt field exceeds %d bytes", maxReceiptField)
	}
	return Receipt{Provider: r.Provider, ProviderRef: r.ProviderRef}, nil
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
