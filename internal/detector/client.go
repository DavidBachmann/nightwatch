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
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
)

const (
	operatorClientTimeout = 30 * time.Second
	maxOperatorResponse   = 8 << 20
)

// OperatorClient calls the operator API. The CLI uses it.
type OperatorClient struct {
	base  string
	token string
	http  *http.Client
}

// NewOperatorClient returns a client for the operator API at baseURL, such
// as http://localhost:18081 behind fly proxy.
func NewOperatorClient(baseURL, token string) (*OperatorClient, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("operator URL %q must be an absolute http or https URL", baseURL)
	}
	if token == "" {
		return nil, errors.New("the operator token is empty")
	}
	return &OperatorClient{
		base:  strings.TrimSuffix(baseURL, "/"),
		token: token,
		http: &http.Client{
			Timeout: operatorClientTimeout,
			// A redirect could carry the operator token to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Incidents returns every incident, newest first.
func (c *OperatorClient) Incidents(ctx context.Context) ([]IncidentSummary, error) {
	var out struct {
		Incidents []IncidentSummary `json:"incidents"`
	}
	raw, err := c.do(ctx, http.MethodGet, "/v1/incidents", nil)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode incidents: %w", err)
	}
	return out.Incidents, nil
}

// Coverage returns what the detector can see of each paired feed.
func (c *OperatorClient) Coverage(ctx context.Context) (CoverageResponse, error) {
	raw, err := c.do(ctx, http.MethodGet, "/v1/coverage", nil)
	if err != nil {
		return CoverageResponse{}, err
	}
	var out CoverageResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return CoverageResponse{}, fmt.Errorf("decode coverage: %w", err)
	}
	return out, nil
}

// Incident returns the case view and the JSON it came in.
func (c *OperatorClient) Incident(ctx context.Context, caseID string) (CaseView, json.RawMessage, error) {
	if !caseIDPath.MatchString(caseID) {
		return CaseView{}, nil, fmt.Errorf("case ID %q must look like NW-42", caseID)
	}
	raw, err := c.do(ctx, http.MethodGet, "/v1/incidents/"+caseID, nil)
	if err != nil {
		return CaseView{}, nil, err
	}
	var v CaseView
	if err := json.Unmarshal(raw, &v); err != nil {
		return CaseView{}, nil, fmt.Errorf("decode case: %w", err)
	}
	return v, raw, nil
}

// Thread returns the chat thread of the case.
func (c *OperatorClient) Thread(ctx context.Context, caseID string) (Thread, error) {
	if !caseIDPath.MatchString(caseID) {
		return Thread{}, fmt.Errorf("case ID %q must look like NW-42", caseID)
	}
	var t Thread
	err := c.doJSON(ctx, http.MethodGet, "/v1/incidents/"+caseID+"/thread", nil, &t)
	return t, err
}

// Acknowledge records that actor has seen the case. An empty actor means
// the server's default.
func (c *OperatorClient) Acknowledge(ctx context.Context, caseID, actor string) (ActionResponse, error) {
	return c.action(ctx, caseID, "acknowledgements", actionRequest{Actor: actor})
}

// Resolve closes the case with a reason.
func (c *OperatorClient) Resolve(ctx context.Context, caseID, actor, reason string) (ActionResponse, error) {
	return c.action(ctx, caseID, "resolution", actionRequest{Actor: actor, Reason: reason})
}

func (c *OperatorClient) action(ctx context.Context, caseID, route string, req actionRequest) (ActionResponse, error) {
	if !caseIDPath.MatchString(caseID) {
		return ActionResponse{}, fmt.Errorf("case ID %q must look like NW-42", caseID)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return ActionResponse{}, err
	}
	raw, err := c.do(ctx, http.MethodPost, "/v1/incidents/"+caseID+"/"+route, body)
	if err != nil {
		return ActionResponse{}, err
	}
	var out ActionResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return ActionResponse{}, fmt.Errorf("decode answer: %w", err)
	}
	return out, nil
}

// ImportHistory stores approved observations, which the operator read from
// a log export, as the history of the paired feed. An empty actor means the
// server's default.
func (c *OperatorClient) ImportHistory(ctx context.Context, feed, actor string, h HistoryUpload) (HistoryResponse, error) {
	path := "/v1/feeds/" + url.PathEscape(feed) + "/history"
	if actor != "" {
		path += "?" + url.Values{"actor": {actor}}.Encode()
	}
	var out HistoryResponse
	err := c.doJSON(ctx, http.MethodPost, path, h, &out)
	return out, err
}

// do sends one request and returns the body of a 2xx answer. Other answers
// become an error with the server's message.
func (c *OperatorClient) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, r)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOperatorResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read answer: %w", err)
	}
	if len(raw) > maxOperatorResponse {
		return nil, fmt.Errorf("answer exceeds %d bytes", maxOperatorResponse)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return nil, fmt.Errorf("%s %s: %s (HTTP %d)", method, path, printable(clip(e.Error, maxValueRunes)), resp.StatusCode)
		}
		return nil, fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return raw, nil
}

// Watches returns the watches, the other alert rules that are on and how
// far the watch evaluation has read.
func (c *OperatorClient) Watches(ctx context.Context) (WatchList, error) {
	var out WatchList
	return out, c.doJSON(ctx, http.MethodGet, "/v1/watches", nil, &out)
}

// AddWatch stores a watch in observe-only mode.
func (c *OperatorClient) AddWatch(ctx context.Context, req AddWatchRequest) (WatchView, error) {
	var out WatchView
	return out, c.doJSON(ctx, http.MethodPost, "/v1/watches", req, &out)
}

// PreviewWatch reports what the rule meets in the store, without adding
// it.
func (c *OperatorClient) PreviewWatch(ctx context.Context, req AddWatchRequest) (WatchPreviewResponse, error) {
	var out WatchPreviewResponse
	return out, c.doJSON(ctx, http.MethodPost, "/v1/watches/preview", req, &out)
}

// WatchTestPage asks the detector to send one test page for the watch, through
// route or, when route is "", through the primary route. GET
// /v1/test-page/{delivery_id} then reads its receipt.
func (c *OperatorClient) WatchTestPage(ctx context.Context, watchID, route, actor string) (WatchTestPageResponse, error) {
	var out WatchTestPageResponse
	return out, c.watchAction(ctx, watchID, "test-page", watchActionRequest{Actor: actor, Route: route}, &out)
}

// SetWatchQuestion sets or replaces the watch's question, or removes it when
// question is "".
func (c *OperatorClient) SetWatchQuestion(ctx context.Context, watchID, question, actor string) (WatchView, error) {
	var out WatchView
	return out, c.watchAction(ctx, watchID, "question", watchActionRequest{Actor: actor, Question: question}, &out)
}

// SetWatchMode moves the watch to observe_only, enabled or paused. For
// enabled, release also sends the held pages and case files on under the
// new approval.
func (c *OperatorClient) SetWatchMode(ctx context.Context, watchID, mode string, release bool, actor string) (WatchReceipt, error) {
	var out WatchReceipt
	return out, c.watchAction(ctx, watchID, "mode", watchActionRequest{Actor: actor, Mode: mode, Release: release}, &out)
}

// ApproveCaseFiles approves the email recipients of the watch's case files
// with its latest test page on route resend. release also sends the held
// case files on.
func (c *OperatorClient) ApproveCaseFiles(ctx context.Context, watchID string, release bool, actor string) (WatchReceipt, error) {
	var out WatchReceipt
	return out, c.watchAction(ctx, watchID, "case-files", watchActionRequest{Actor: actor, Release: release}, &out)
}

// ReleaseHeld sends the watch's held deliveries of the asked kinds on under
// its current approvals.
func (c *OperatorClient) ReleaseHeld(ctx context.Context, watchID string, kinds cases.ReleaseKinds, actor string) (WatchReceipt, error) {
	var out WatchReceipt
	return out, c.watchAction(ctx, watchID, "release",
		watchActionRequest{Actor: actor, Pages: kinds.Pages, CaseFiles: kinds.CaseFiles, Notices: kinds.Notices}, &out)
}

// DisconnectWatch stops the watch for good.
func (c *OperatorClient) DisconnectWatch(ctx context.Context, watchID, actor string) (WatchReceipt, error) {
	var out WatchReceipt
	return out, c.watchAction(ctx, watchID, "disconnection", watchActionRequest{Actor: actor}, &out)
}

func (c *OperatorClient) watchAction(ctx context.Context, watchID, route string, req watchActionRequest, out any) error {
	if !watchIDPath.MatchString(watchID) {
		return fmt.Errorf("watch ID %q must look like W-3", watchID)
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/watches/"+watchID+"/"+route, req, out)
}

// doJSON sends in as the JSON body, unless it is nil, and decodes a 2xx
// answer into out.
func (c *OperatorClient) doJSON(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	raw, err := c.do(ctx, method, path, body)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode answer of %s %s: %w", method, path, err)
	}
	return nil
}
