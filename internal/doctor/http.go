package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// maxBody bounds the response bodies that the checks read.
const maxBody = 1 << 20

type reply struct {
	status int
	header http.Header
	body   []byte
}

// send sends one request under its own timeout and reads at most limit
// bytes of the response body. prepare may set headers and sign the request.
func (r *run) send(timeout time.Duration, method, url string, body []byte, limit int64, prepare func(*http.Request) error) (reply, error) {
	ctx, cancel := context.WithTimeout(r.ctx, timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return reply{}, fmt.Errorf("build request: %w", err)
	}
	if prepare != nil {
		if err := prepare(req); err != nil {
			return reply{}, err
		}
	}
	resp, err := r.deps.HTTP.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return reply{status: resp.StatusCode, header: resp.Header}, fmt.Errorf("read response: %w", err)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: b}, nil
}

func withHeaders(h map[string]string) func(*http.Request) error {
	return func(req *http.Request) error {
		for k, v := range h {
			req.Header.Set(k, v)
		}
		return nil
	}
}

// statusOK reports whether body is a JSON object whose status is "ok", the
// health answer of every Nightwatch service.
func statusOK(body []byte) bool {
	var v struct {
		Status string `json:"status"`
	}
	return json.Unmarshal(body, &v) == nil && v.Status == "ok"
}

// rejection returns the error code of a Nightwatch service's rejection
// body, {"status":"rejected","error_code":"..."}.
func rejection(body []byte) (string, bool) {
	var v struct {
		Status    string `json:"status"`
		ErrorCode string `json:"error_code"`
	}
	if json.Unmarshal(body, &v) != nil || v.Status != "rejected" || v.ErrorCode == "" {
		return "", false
	}
	return v.ErrorCode, true
}
