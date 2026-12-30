package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// The test page route of the detector's operator API:
//
//	POST /v1/test-page        -> 202 {"delivery_id": 17, "status": "pending"}
//	GET  /v1/test-page/{id}   -> 200 {"delivery_id": 17, "status": "accepted",
//	                                  "provider": "resend", "provider_ref": "...", "attempts": 1}
//
// The status is pending, accepted or failed, as in the page outbox.
const (
	testPageTimeout  = 30 * time.Second
	testPagePoll     = 2 * time.Second
	testPageDeadline = 3 * time.Minute
	maxTestPageBody  = 64 << 10
)

// TestPage is the state of one test page delivery.
type TestPage struct {
	DeliveryID  int64  `json:"delivery_id"`
	Status      string `json:"status"`
	Provider    string `json:"provider"`
	ProviderRef string `json:"provider_ref"`
	Route       string `json:"route"`
	Attempts    int    `json:"attempts"`
	LastError   string `json:"last_error"`
}

// TestPageClient calls the test page route with the operator token.
type TestPageClient struct {
	HTTP *http.Client
	// Base is the operator API, such as http://localhost:18081 behind fly
	// proxy.
	Base  string
	Token string
	// Sleep waits between status reads. Nil means SleepContext.
	Sleep func(ctx context.Context, d time.Duration) error
}

func (c *TestPageClient) do(ctx context.Context, method, path string, body []byte) (TestPage, error) {
	ctx, cancel := context.WithTimeout(ctx, testPageTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.Base, "/")+path, rd)
	if err != nil {
		return TestPage{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return TestPage{}, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTestPageBody))
	if err != nil {
		return TestPage{}, fmt.Errorf("%s %s: read answer: %w", method, path, err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound && method == http.MethodPost:
		return TestPage{}, fmt.Errorf("POST %s answered HTTP 404: this detector has no test page route yet; deploy a newer Nightwatch", path)
	case resp.StatusCode == http.StatusUnauthorized:
		return TestPage{}, fmt.Errorf("%s %s answered HTTP 401: the detector refused the operator token", method, path)
	case resp.StatusCode/100 != 2:
		return TestPage{}, &APIError{Method: method, Path: path, Status: resp.StatusCode, Code: errorCode(data)}
	}
	var tp TestPage
	if err := json.Unmarshal(data, &tp); err != nil || tp.DeliveryID <= 0 {
		return TestPage{}, fmt.Errorf("%s %s: the answer is not a test page delivery", method, path)
	}
	return tp, nil
}

// Send queues one test page through the normal outbox.
func (c *TestPageClient) Send(ctx context.Context) (TestPage, error) {
	return c.do(ctx, http.MethodPost, "/v1/test-page", []byte(`{}`))
}

// Wait reads the delivery until the provider accepts it, it fails, or the
// deadline passes.
func (c *TestPageClient) Wait(ctx context.Context, id int64, deadline time.Duration) (TestPage, error) {
	sleep := c.Sleep
	if sleep == nil {
		sleep = SleepContext
	}
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	path := "/v1/test-page/" + url.PathEscape(strconv.FormatInt(id, 10))
	for {
		tp, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return TestPage{}, err
		}
		switch tp.Status {
		case "accepted":
			return tp, nil
		case "failed":
			if tp.LastError != "" {
				return tp, fmt.Errorf("the test page failed after %s: %s", plural(tp.Attempts, "attempt"), printable(tp.LastError, false))
			}
			return tp, fmt.Errorf("the test page failed after %d attempts; read the reason in the detector logs", tp.Attempts)
		}
		if err := sleep(ctx, testPagePoll); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				why := ""
				if tp.LastError != "" {
					why = ": " + printable(tp.LastError, false)
				}
				return tp, fmt.Errorf("no delivery receipt within %s; the page is still %s after %d attempts%s", deadline, printable(tp.Status, false), tp.Attempts, why)
			}
			return tp, err
		}
	}
}

// Receipt describes an accepted page without any secret.
func (tp TestPage) Receipt() string {
	by := printable(tp.Provider, false)
	if tp.Route != "" && tp.Route != tp.Provider {
		by = "the service of route " + printable(tp.Route, false)
	}
	return fmt.Sprintf("%s accepted the test page (delivery %d, receipt %s)", by, tp.DeliveryID, printable(tp.ProviderRef, false))
}

// testEmail sends the opt-in test page through the primary route, which is
// email by default. It never sends by surprise: it prints where the page
// goes and needs a yes first. A run with -yes sends it only with
// -test-email.
func (r *run) testEmail(ctx context.Context) error {
	if !r.opts.TestEmail && (!r.p.Interactive() || r.state.TestEmailReceipt != "") {
		return nil
	}
	cfg, err := notifier.LoadConfig(configPath(r.opts.Repo, "notifier"))
	if err != nil {
		return fmt.Errorf("setup: read the notifier config for the test email: %w", err)
	}
	email := cfg.Primary == notifier.ProviderResend
	noun := "test page"
	if email {
		noun = "test email"
	}
	r.say("\nSetup can send one %s through the notifier:", noun)
	for _, line := range cfg.Target(cfg.Primary) {
		r.say("  %s", line)
	}
	if email {
		r.say("The sender must be on a domain that you own and may send from.")
	}
	ok, err := r.p.Confirm(ctx, "Send the "+noun+"?", r.opts.TestEmail)
	if err != nil {
		return err
	}
	if !ok {
		r.say("no %s; send one later with nightwatch test-page", noun)
		return nil
	}
	token, err := readOperatorToken(r.tokenPath)
	if err != nil || token == "" {
		return fmt.Errorf("setup: read the operator token from %s: %v", r.tokenPath, err)
	}
	base, stop, err := r.deps.Fly.Proxy(ctx, r.n.detector(), operatorPort)
	if err != nil {
		return fmt.Errorf("setup: open fly proxy to %s: %w", r.n.detector(), err)
	}
	defer stop()
	c := &TestPageClient{HTTP: r.deps.HTTP, Base: base, Token: token, Sleep: r.deps.Sleep}
	tp, err := c.Send(ctx)
	if err != nil {
		return fmt.Errorf("setup: %s: %w", noun, err)
	}
	r.say("The detector queued test page %d; waiting for the delivery receipt", tp.DeliveryID)
	if tp, err = c.Wait(ctx, tp.DeliveryID, testPageDeadline); err != nil {
		return fmt.Errorf("setup: %s: %w", noun, err)
	}
	if email {
		r.say("%s. Check the inbox of %s.", tp.Receipt(), strings.Join(cfg.Resend.To, ", "))
	} else {
		r.say("%s. Check that it arrived.", tp.Receipt())
	}
	r.state.TestEmailReceipt = printable(tp.ProviderRef, false)
	if r.state.TestEmailReceipt == "" {
		r.state.TestEmailReceipt = "accepted"
	}
	return r.saveState()
}
