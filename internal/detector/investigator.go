package detector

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
	"time"

	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

// maxResultBytes bounds the investigator's answer. A report, its trace and
// its usage take a few kilobytes.
const maxResultBytes = 1 << 20

var errorCodePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// codeJobRunning is the investigator's answer when it still runs a job with
// the same job ID.
const codeJobRunning = "job_running"

// statusError is an investigator answer other than 200. Code is the
// investigator's error code when it sent a safe one.
type statusError struct {
	status int
	code   string
}

func (e *statusError) Error() string {
	if e.code != "" {
		return fmt.Sprintf("investigator returned status %d, error code %s", e.status, e.code)
	}
	return fmt.Sprintf("investigator returned status %d", e.status)
}

// jobRunning reports a 409 job_running answer.
func jobRunning(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.status == http.StatusConflict && se.code == codeJobRunning
}

// requestSigner signs a request for one Sprite. *wakesig.Signer implements
// it.
type requestSigner interface {
	Sign(req *http.Request, body []byte) error
}

// investigatorClient sends jobs to the investigator Sprite's POST
// /v1/jobs/run. The request stays open while the job runs, which keeps the
// Sprite awake.
type investigatorClient struct {
	url     string
	token   string
	signer  requestSigner
	http    *http.Client
	timeout time.Duration
}

// newInvestigatorClient returns a client for the investigator at baseURL.
// The token is for the Sprite proxy, and signer proves to the investigator
// that the detector sent the request. timeout bounds each call, including
// reading the answer.
func newInvestigatorClient(baseURL, token string, signer requestSigner, timeout time.Duration) (*investigatorClient, error) {
	endpoint, err := url.JoinPath(baseURL, "v1", "jobs", "run")
	if err != nil {
		return nil, fmt.Errorf("investigator URL: %w", err)
	}
	if signer == nil {
		return nil, errors.New("investigator client needs a request signer")
	}
	return &investigatorClient{
		url:    endpoint,
		token:  token,
		signer: signer,
		http: &http.Client{
			// A redirect could carry the bearer token to another host, so
			// the client reports it as an unexpected status instead.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		timeout: timeout,
	}, nil
}

// Run sends one job and returns the investigator's result. Every error is
// fixed text or a transport error, so no response text reaches the caller.
func (c *investigatorClient) Run(ctx context.Context, job investigator.Job) (investigator.Result, error) {
	body, err := json.Marshal(job)
	if err != nil {
		return investigator.Result{}, fmt.Errorf("encode job: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return investigator.Result{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if err := c.signer.Sign(req, body); err != nil {
		return investigator.Result{}, fmt.Errorf("sign request: %w", err)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return investigator.Result{}, fmt.Errorf("post to investigator: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResultBytes+1))
	if err != nil {
		return investigator.Result{}, fmt.Errorf("read investigator answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			ErrorCode string `json:"error_code"`
		}
		se := &statusError{status: resp.StatusCode}
		if json.Unmarshal(raw, &e) == nil && errorCodePattern.MatchString(e.ErrorCode) {
			se.code = e.ErrorCode
		}
		return investigator.Result{}, se
	}
	if len(raw) > maxResultBytes {
		return investigator.Result{}, fmt.Errorf("investigator answer exceeds %d bytes", maxResultBytes)
	}
	var res investigator.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		return investigator.Result{}, errors.New("investigator answer is not a JSON result")
	}
	return res, nil
}
