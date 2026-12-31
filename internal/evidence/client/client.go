package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// DefaultTimeout bounds one call. The evidence service bounds its own work
// per tool call by the same amount.
const DefaultTimeout = 10 * time.Second

// startTimeout bounds how long Wake waits for the evidence service, and
// retryPause is the pause between two tries of a call.
const (
	startTimeout = 30 * time.Second
	retryPause   = 500 * time.Millisecond
)

// MaxHistoryWait is the longest history_wait that the evidence service
// accepts: how long it may hold a repeated ownership_history call while the
// history is incomplete. The client gives that call this much more time.
const MaxHistoryWait = 60 * time.Second

// toolPath starts the path of every tool call.
const toolPath = "/v1/tools/"

// toolOwnershipHistory is the tool whose call the evidence service may hold.
const toolOwnershipHistory = "ownership_history"

// DefaultMaxResponseBytes bounds the response body that the client reads.
const DefaultMaxResponseBytes = 4 << 20

var (
	toolNamePattern  = regexp.MustCompile(`^[a-z_]{1,64}$`)
	errorCodePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)
	caseIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// Config configures a Client.
type Config struct {
	// BaseURL is the evidence service, such as
	// http://nightwatch-evidence.flycast:8080.
	BaseURL string
	// HTTPClient sends the requests. Nil means a client whose transport
	// uses no proxy. The client never follows redirects, whatever this
	// client's policy is.
	HTTPClient *http.Client
	// Timeout bounds one call. Zero means DefaultTimeout. An
	// ownership_history call gets MaxHistoryWait more.
	Timeout time.Duration
	// MaxResponseBytes bounds one response body. Zero means
	// DefaultMaxResponseBytes.
	MaxResponseBytes int64
}

// Client calls the evidence service. It is safe for concurrent use.
type Client struct {
	base    string
	token   string
	http    *http.Client
	timeout time.Duration
	maxBody int64
}

// New checks cfg and returns a client without a token. Use WithToken to add
// one.
func New(cfg Config) (*Client, error) {
	if err := checkBaseURL(cfg.BaseURL); err != nil {
		return nil, fmt.Errorf("evidence client: base URL %w", err)
	}
	hc := &http.Client{Transport: directTransport()}
	if cfg.HTTPClient != nil {
		copied := *cfg.HTTPClient
		hc = &copied
	}
	// A redirect would send the bearer token's request to another URL.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	c := &Client{
		base:    strings.TrimSuffix(cfg.BaseURL, "/"),
		http:    hc,
		timeout: cfg.Timeout,
		maxBody: cfg.MaxResponseBytes,
	}
	if c.timeout <= 0 {
		c.timeout = DefaultTimeout
	}
	if c.maxBody <= 0 {
		c.maxBody = DefaultMaxResponseBytes
	}
	return c, nil
}

// directTransport is a copy of the default transport without a proxy.
func directTransport() *http.Transport {
	t := &http.Transport{}
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		t = dt.Clone()
	}
	t.Proxy = nil
	return t
}

// WithToken returns a copy of c that sends token as its bearer token: a case
// grant for Tool, or the detector token for Signal, RequestSet and Evidence.
func (c *Client) WithToken(token string) *Client {
	copied := *c
	copied.token = token
	return &copied
}

// Envelope is the evidence service's answer to every tool call.
type Envelope struct {
	// Status is ok, missing, denied, ambiguous, timeout or invalid.
	Status string `json:"status"`
	// EvidenceID is empty when the service could not tie the call to a case.
	EvidenceID  string          `json:"evidence_id"`
	CollectedAt time.Time       `json:"collected_at"`
	Coverage    string          `json:"coverage"`
	Truncated   bool            `json:"truncated"`
	Data        json.RawMessage `json:"data"`
	Gaps        []Gap           `json:"gaps"`
	ErrorCode   string          `json:"error_code"`
}

// Gap names evidence that a result lacks. Detail is the service's fixed text
// for Code.
type Gap struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// StatusError is an HTTP response the client cannot use: an error from an
// ingest or operator route, a redirect, or a tool response that is not an
// envelope. Code is the service's error code when it sent one.
type StatusError struct {
	StatusCode int
	Code       string
}

func (e *StatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("evidence service answered HTTP %d (%s)", e.StatusCode, e.Code)
	}
	return fmt.Sprintf("evidence service answered HTTP %d", e.StatusCode)
}

// Wake waits until the evidence service answers its health check. The Fly
// proxy stops an idle evidence Machine, and it holds the request that starts
// it again. While the Machine stops or starts, a try can also end in 502, 503
// or a refused or reset connection, so Wake tries again. Every other failure
// ends the wait.
func (c *Client) Wake(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	for {
		status, raw, err := c.once(ctx, http.MethodGet, "/healthz", nil)
		switch {
		case err == nil && status == http.StatusOK:
			return nil
		case err == nil:
			err = statusError(status, raw)
			if status != http.StatusBadGateway && status != http.StatusServiceUnavailable {
				return err
			}
		case !connectionLost(err):
			return err
		}
		if !pause(ctx) {
			return err
		}
	}
}

// connectionLost reports a connection that the other side refused, reset or
// closed without an answer.
func connectionLost(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF)
}

// pause waits for retryPause. It returns false when ctx ends first.
func pause(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(retryPause):
		return true
	}
}

// Origin says which step of an investigator job asked for an evidence call.
type Origin struct {
	// Turn is the model turn that asked for the call, from 1. It is 0 for a
	// call that the model did not ask for.
	Turn int `json:"turn"`
	// Initiator is "model", or "fallback" for the deterministic report.
	Initiator string `json:"initiator"`
	// Need is "required" when the recipe enforces the tool and "optional"
	// when the model chose it. Stored rows of an earlier prompt also hold
	// "prescribed": the prompt named the call, but nothing enforced it.
	Need string `json:"need"`
	// Prompt is the prompt version of the job, such as "expert.v7".
	Prompt string `json:"prompt"`
}

// Tool calls one tool for a case. It returns the envelope whenever the
// service sends one, whatever the HTTP status, because a denied or invalid
// call is still an answer. An error means no envelope arrived.
func (c *Client) Tool(ctx context.Context, name, caseID string, args json.RawMessage) (Envelope, error) {
	return c.ToolWithOrigin(ctx, name, caseID, args, nil)
}

// ToolWithOrigin is Tool with the step of the job that asked for the call.
// The evidence service keeps the origin on the evidence row, and refuses
// the call when the origin breaks its rules. A nil origin sends none.
func (c *Client) ToolWithOrigin(ctx context.Context, name, caseID string, args json.RawMessage, origin *Origin) (Envelope, error) {
	if !toolNamePattern.MatchString(name) {
		return Envelope{}, errors.New("evidence client: tool name must be 1 to 64 lowercase letters or '_'")
	}
	if err := checkCaseID(caseID); err != nil {
		return Envelope{}, err
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	body, err := json.Marshal(struct {
		CaseID string          `json:"case_id"`
		Args   json.RawMessage `json:"args"`
		Origin *Origin         `json:"origin,omitempty"`
	}{caseID, args, origin})
	if err != nil {
		return Envelope{}, fmt.Errorf("evidence client: encode %s args: %w", name, err)
	}
	timeout := c.timeout
	if name == toolOwnershipHistory {
		timeout += MaxHistoryWait
	}
	status, raw, err := c.doWithin(ctx, timeout, http.MethodPost, toolPath+name, body)
	if err != nil {
		return Envelope{}, err
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Status == "" {
		return Envelope{}, &StatusError{StatusCode: status}
	}
	return env, nil
}

// Signal is the body of POST /v1/cases/{case_id}/signals: the window that
// opened a case.
type Signal struct {
	Code             string    `json:"code"`
	Service          string    `json:"service"`
	Environment      string    `json:"environment"`
	IntegrationRef   string    `json:"integration_ref"`
	CredentialRef    string    `json:"credential_ref"`
	WindowStart      time.Time `json:"window_start"`
	WindowEnd        time.Time `json:"window_end"`
	ObservedRequests int       `json:"observed_requests"`
	ExpectedRequests int       `json:"expected_requests"`
	RegionsObserved  int       `json:"regions_observed"`
	RegionsExpected  int       `json:"regions_expected"`
	// RequestRef and Operation name the one request that the signal is
	// about, such as an unexpected read. Operation alone names the operation
	// of a baseline break. They are private: only the operator projection
	// holds them, and link_request links only the request of RequestRef.
	RequestRef string `json:"request_ref,omitempty"`
	Operation  string `json:"operation,omitempty"`
	// Rule is what opened a watch case. It is missing for one successful
	// request, and for every other case.
	Rule requestset.Trigger `json:"rule,omitzero"`
}

// Signal registers a case signal and returns its evidence ID. The first
// signal of a case is E1. Posting the same signal again returns its ID.
func (c *Client) Signal(ctx context.Context, caseID string, s Signal) (string, error) {
	if err := checkCaseID(caseID); err != nil {
		return "", err
	}
	body, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("evidence client: encode signal: %w", err)
	}
	var out struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := c.call(ctx, http.MethodPost, "/v1/cases/"+caseID+"/signals", body, &out); err != nil {
		return "", err
	}
	if out.EvidenceID == "" {
		return "", errors.New("evidence client: signal response has no evidence_id")
	}
	return out.EvidenceID, nil
}

// RequestSet stores the frozen copy of requests of a watch case. Sending
// the same set again succeeds. Another set for the case is a *StatusError
// with the code request_set_conflict.
func (c *Client) RequestSet(ctx context.Context, caseID string, set requestset.Set) error {
	if err := checkCaseID(caseID); err != nil {
		return err
	}
	body, err := json.Marshal(set)
	if err != nil {
		return fmt.Errorf("evidence client: encode request set: %w", err)
	}
	status, raw, err := c.do(ctx, http.MethodPut, "/v1/cases/"+caseID+"/request-set", body)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return statusError(status, raw)
	}
	return nil
}

// RequestCheck is the body of POST /v1/cases/{case_id}/request-check: the
// request refs of a case's reads in the window, as the detector's own events
// list them.
type RequestCheck struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	RequestRefs []string  `json:"request_refs"`
}

// RequestCheckCounts says how many of the checked requests have a response
// receipt and how many a signed job receipt accounts for, with the
// scheduler coverage of the window.
type RequestCheckCounts struct {
	Requests    int    `json:"requests"`
	WithReceipt int    `json:"with_receipt"`
	Signed      int    `json:"signed"`
	Coverage    string `json:"coverage"`
}

// RequestCheckResult is the service's answer to a request check. It holds
// counts and the evidence ID of the stored check, never a request ref.
// Status is ok with the counts, or missing with ErrorCode
// job_source_not_connected and no counts when the service has no
// scheduler.
type RequestCheckResult struct {
	EvidenceID string             `json:"evidence_id"`
	Status     string             `json:"status"`
	ErrorCode  string             `json:"error_code,omitempty"`
	Coverage   string             `json:"coverage"`
	Data       RequestCheckCounts `json:"data"`
}

// CheckRequests asks which of the case's requests have a response receipt
// and a signed job receipt. Only the detector's token may call it.
func (c *Client) CheckRequests(ctx context.Context, caseID string, rc RequestCheck) (RequestCheckResult, error) {
	if err := checkCaseID(caseID); err != nil {
		return RequestCheckResult{}, err
	}
	body, err := json.Marshal(rc)
	if err != nil {
		return RequestCheckResult{}, fmt.Errorf("evidence client: encode request check: %w", err)
	}
	var out RequestCheckResult
	if err := c.call(ctx, http.MethodPost, "/v1/cases/"+caseID+"/request-check", body, &out); err != nil {
		return RequestCheckResult{}, err
	}
	return out, nil
}

// LinkCheck is the body of POST /v1/cases/{case_id}/link-check: the window
// of the case signal whose request the service links again. The request
// and its operation come from the stored signal, never from the caller.
type LinkCheck struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// LinkCheckResult is the service's answer to a link check. Status is ok or
// missing, with ErrorCode set for missing. LinkStatus is linked or a gap
// code. Job, Request and Operation are the real values, which only
// the detector's token gets; Job is empty unless the request is linked.
type LinkCheckResult struct {
	EvidenceID string `json:"evidence_id"`
	Status     string `json:"status"`
	ErrorCode  string `json:"error_code"`
	Data       struct {
		LinkStatus string `json:"link_status"`
		JobRef     string `json:"job_ref"`
	} `json:"data"`
	Request   string `json:"request"`
	Operation string `json:"operation"`
	Job       string `json:"job"`
}

// CheckLink asks the service to decide the link of the case's request again
// now. Only the detector's token may call it.
func (c *Client) CheckLink(ctx context.Context, caseID string, lc LinkCheck) (LinkCheckResult, error) {
	if err := checkCaseID(caseID); err != nil {
		return LinkCheckResult{}, err
	}
	body, err := json.Marshal(lc)
	if err != nil {
		return LinkCheckResult{}, fmt.Errorf("evidence client: encode link check: %w", err)
	}
	var out LinkCheckResult
	if err := c.call(ctx, http.MethodPost, "/v1/cases/"+caseID+"/link-check", body, &out); err != nil {
		return LinkCheckResult{}, err
	}
	return out, nil
}

// OperatorEvidence is one evidence row as the detector sees it: the strict
// projection that the investigator got and the operator projection beside
// it. Origin is nil for a signal row and for a call that carried no origin.
type OperatorEvidence struct {
	CaseID      string          `json:"case_id"`
	EvidenceID  string          `json:"evidence_id"`
	Kind        string          `json:"kind"`
	Tool        string          `json:"tool"`
	Status      string          `json:"status"`
	Coverage    string          `json:"coverage"`
	Truncated   bool            `json:"truncated"`
	ErrorCode   string          `json:"error_code"`
	Gaps        []Gap           `json:"gaps"`
	CollectedAt time.Time       `json:"collected_at"`
	GrantJTI    string          `json:"grant_jti"`
	Origin      *Origin         `json:"origin,omitempty"`
	Request     json.RawMessage `json:"request"`
	Strict      json.RawMessage `json:"strict"`
	Operator    json.RawMessage `json:"operator"`
}

// Evidence returns every evidence row of a case in order.
func (c *Client) Evidence(ctx context.Context, caseID string) ([]OperatorEvidence, error) {
	if err := checkCaseID(caseID); err != nil {
		return nil, err
	}
	var out struct {
		Evidence []OperatorEvidence `json:"evidence"`
	}
	if err := c.call(ctx, http.MethodGet, "/v1/cases/"+caseID+"/evidence", nil, &out); err != nil {
		return nil, err
	}
	return out.Evidence, nil
}

// SessionSource is the health of the session source that the evidence
// config binds to the sessions of a service in an environment. Bound is
// false when no source is bound. Delivery is current, behind or silent:
// whether the newest delivery mark is recent, old, or missing.
// InterruptedAt is the start of the newest delivery run when the source
// sent an earlier run that a clean restart does not join to it. Requests
// counts the newest session requests of the source, up to 1,000, and
// WithRecordRefs those that listed their records. It names no session,
// account or record.
type SessionSource struct {
	Service          string     `json:"service"`
	Environment      string     `json:"environment"`
	Bound            bool       `json:"bound"`
	Source           string     `json:"source"`
	Delivery         string     `json:"delivery"`
	DeliveredThrough *time.Time `json:"delivered_through"`
	MarkReceivedAt   *time.Time `json:"mark_received_at"`
	RunFrom          *time.Time `json:"run_from"`
	InterruptedAt    *time.Time `json:"interrupted_at"`
	Requests         int        `json:"requests"`
	WithRecordRefs   int        `json:"requests_with_record_refs"`
	LatestRequestAt  *time.Time `json:"latest_request_at"`
	CheckedAt        time.Time  `json:"checked_at"`
}

// SessionSource returns the health of the session source of a service in
// an environment.
func (c *Client) SessionSource(ctx context.Context, service, environment string) (SessionSource, error) {
	q := url.Values{"service": {service}, "environment": {environment}}
	var out SessionSource
	if err := c.call(ctx, http.MethodGet, "/v1/session-source?"+q.Encode(), nil, &out); err != nil {
		return SessionSource{}, err
	}
	return out, nil
}

// call sends a request to an ingest or operator route and decodes a 200
// answer into dst. Other statuses become a *StatusError with the service's
// error code; its message is dropped, because it may quote the request.
func (c *Client) call(ctx context.Context, method, path string, body []byte, dst any) error {
	status, raw, err := c.do(ctx, method, path, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return statusError(status, raw)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("evidence client: decode %s response: %w", path, err)
	}
	return nil
}

// statusError keeps only a plain error code of an answer.
func statusError(status int, raw []byte) *StatusError {
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(raw, &e)
	if !errorCodePattern.MatchString(e.Code) {
		e.Code = ""
	}
	return &StatusError{StatusCode: status, Code: e.Code}
}

// do sends one request and returns the status and the body. A redirect is a
// *StatusError.
func (c *Client) do(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	return c.doWithin(ctx, c.timeout, method, path, body)
}

// doWithin is do with its own bound on the call. Within that bound, it sends
// the request again when the Fly proxy could not hand it over.
func (c *Client) doWithin(ctx context.Context, timeout time.Duration, method, path string, body []byte) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		status, raw, err := c.once(ctx, method, path, body)
		if err != nil || !proxyFailed(status, raw, path) || !pause(ctx) {
			return status, raw, err
		}
	}
}

// proxyFailed reports an answer of the Fly proxy that a retry may cure. The
// evidence service answers its own 503 with a JSON body, and that answer
// goes to the caller at once. A 503 of the proxy means that it had no
// running Machine, so the service never saw the request. After a 502, the
// service may have seen it. A tool call spends the grant's budget and can
// wait on a repeat, so it is not sent again then. Every other request is
// safe to send twice: a signal and a request set are stored once, and a
// repeated check only adds a row to the case.
func proxyFailed(status int, raw []byte, path string) bool {
	switch {
	case json.Valid(raw):
		return false
	case status == http.StatusServiceUnavailable:
		return true
	}
	return status == http.StatusBadGateway && !strings.HasPrefix(path, toolPath)
}

// once sends one request.
func (c *Client) once(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, r)
	if err != nil {
		return 0, nil, fmt.Errorf("evidence client: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("evidence client: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("evidence client: read %s response: %w", path, err)
	}
	if int64(len(raw)) > c.maxBody {
		return 0, nil, fmt.Errorf("evidence client: %s response is larger than %d bytes", path, c.maxBody)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, nil, &StatusError{StatusCode: resp.StatusCode}
	}
	return resp.StatusCode, raw, nil
}

func checkCaseID(id string) error {
	if !caseIDPattern.MatchString(id) {
		return errors.New("evidence client: case ID must be 1 to 64 letters, digits, '-' or '_'")
	}
	return nil
}

// checkBaseURL accepts an absolute http or https URL without credentials,
// query or fragment.
func checkBaseURL(raw string) error {
	if raw == "" {
		return errors.New("is required")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return errors.New("does not parse")
	case u.Scheme != "http" && u.Scheme != "https", u.Host == "":
		return fmt.Errorf("%q must be an absolute http or https URL", raw)
	case u.User != nil:
		return errors.New("must not hold credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return fmt.Errorf("%q must not have a query or fragment", raw)
	}
	return nil
}
