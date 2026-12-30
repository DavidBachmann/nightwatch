package capture

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	requestTimeout = 10 * time.Second
	maxBody        = 8 << 20
	// basicUser is the HTTP Basic user name. Watchman reads only the
	// password.
	basicUser = "nightwatch"
)

// stopError stops the capture with a stop reason.
type stopError struct {
	reason string
	text   string
}

func (e *stopError) Error() string { return e.text }

// checkBaseURL accepts an absolute https URL, or an http URL whose host is
// a loopback address. The URL never appears in an error, because a user
// name or password in it would.
func checkBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("the operator URL must be an absolute http or https URL")
	}
	if u.User != nil {
		return nil, errors.New("the operator URL must not hold a user name or a password")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the operator URL must not have a query or a fragment")
	}
	if u.Scheme == "http" && !loopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("plain http goes only to a loopback address such as 127.0.0.1, and %s is not one; use https", u.Hostname())
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u, nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// loopbackOnly refuses a connection to an address that is not loopback. A
// name such as localhost can resolve to any address, so the check runs on
// the address that the dialer connects to.
func loopbackOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("plain http goes only to a loopback address, and %s is not one", host)
	}
	return nil
}

// client sends the capture's GET requests to the operator listener.
type client struct {
	base  string
	token string
	// basic is the Authorization value, kept to check that no answer
	// holds it.
	basic string
	http  *http.Client
}

func newClient(base *url.URL, token string) *client {
	dialer := &net.Dialer{Timeout: requestTimeout}
	if base.Scheme == "http" {
		dialer.Control = loopbackOnly
	}
	return &client{
		base:  base.String(),
		token: token,
		basic: base64.StdEncoding.EncodeToString([]byte(basicUser + ":" + token)),
		http: &http.Client{
			Timeout: requestTimeout,
			// A redirect could carry the token to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				// The token goes to the operator URL and nowhere else, so
				// no proxy from the environment applies.
				Proxy:               nil,
				DialContext:         dialer.DialContext,
				ForceAttemptHTTP2:   true,
				TLSHandshakeTimeout: requestTimeout,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     time.Minute,
			},
		},
	}
}

// answer is one HTTP answer with its whole body.
type answer struct {
	status int
	body   []byte
}

// get sends one GET request with the token as the HTTP Basic password. A
// redirect, a 401 and an answer that holds the token return a stopError.
// A failed request or a body over maxBody returns another error.
func (c *client) get(ctx context.Context, path string) (answer, error) {
	return c.send(ctx, path, false)
}

// getBearer is get for the operator API. It sends the token as a bearer
// token and asks for JSON.
func (c *client) getBearer(ctx context.Context, path string) (answer, error) {
	return c.send(ctx, path, true)
}

func (c *client) send(ctx context.Context, path string, bearer bool) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return answer{}, fmt.Errorf("GET %s: %w", path, err)
	}
	if bearer {
		req.Header.Set("Authorization", "Bearer "+c.token)
	} else {
		req.SetBasicAuth(basicUser, c.token)
	}
	if bearer || strings.HasSuffix(path, ".json") {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// A url.Error repeats the whole URL. The path is enough.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return answer{}, fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode/100 == 3:
		return answer{}, &stopError{reason: StopError,
			text: fmt.Sprintf("GET %s answered HTTP %d, a redirect, and the capture follows no redirect", path, resp.StatusCode)}
	case resp.StatusCode == http.StatusUnauthorized:
		return answer{}, &stopError{reason: StopUnauthorized,
			text: fmt.Sprintf("GET %s answered 401: Watchman refused the operator token", path)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return answer{}, fmt.Errorf("GET %s: read the answer: %w", path, err)
	}
	if len(body) > maxBody {
		return answer{}, fmt.Errorf("GET %s: the answer exceeds %d bytes", path, maxBody)
	}
	if bytes.Contains(body, []byte(c.token)) || bytes.Contains(body, []byte(c.basic)) {
		return answer{}, &stopError{reason: StopError,
			text: fmt.Sprintf("the answer to GET %s holds the operator token, so the capture does not save it", path)}
	}
	return answer{status: resp.StatusCode, body: body}, nil
}

func (c *client) close() { c.http.CloseIdleConnections() }
