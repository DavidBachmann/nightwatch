package notify

import (
	"bytes"
	"context"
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
	// maxReceiptField bounds provider and provider_ref, which the outbox
	// stores.
	maxReceiptField = 128
)

// Message is the request body of POST /v1/deliver. It carries only the
// fields of the fixed message template.
type Message struct {
	DeliveryID int64     `json:"delivery_id"`
	CaseID     string    `json:"case_id"`
	UpdateNo   int       `json:"update_no"`
	Severity   string    `json:"severity"`
	Symptom    string    `json:"symptom"`
	ObservedAt time.Time `json:"observed_at"`
	CaseLink   string    `json:"case_link"`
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
}

// Client sends messages to the notifier Sprite.
type Client struct {
	url   string
	token string
	http  *http.Client
}

// NewClient returns a Client for the notifier at baseURL. timeout bounds each
// request, including reading the response.
func NewClient(baseURL, token string, timeout time.Duration) (*Client, error) {
	endpoint, err := url.JoinPath(baseURL, "v1", "deliver")
	if err != nil {
		return nil, fmt.Errorf("notifier URL: %w", err)
	}
	return &Client{
		url:   endpoint,
		token: token,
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return Receipt{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Idempotency-Key", key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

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

	if resp.StatusCode != http.StatusOK {
		return Receipt{}, fmt.Errorf("notifier returned status %d", resp.StatusCode)
	}
	var r response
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
