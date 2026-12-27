package feed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultServer is Fly's log stream. Only the private network reaches it.
const DefaultServer = "nats://[fdaa::3]:4223"

const (
	// DefaultMaxPayload matches the longest line that observe decodes.
	DefaultMaxPayload = 1 << 20
	// maxControlLine bounds one protocol line, such as INFO or MSG.
	maxControlLine = 32 << 10
	// maxDiscard is the largest message that the client skips over. A
	// larger one ends the connection.
	maxDiscard = 64 << 20

	defaultPingInterval = 30 * time.Second
	defaultDialTimeout  = 10 * time.Second
	defaultMinBackoff   = time.Second
	defaultMaxBackoff   = 30 * time.Second
)

// Codes of a NATSError. They are safe to log and to show.
const (
	CodeDialFailed       = "dial_failed"
	CodeConnectionLost   = "connection_lost"
	CodeStale            = "stale_connection"
	CodeHandshakeTimeout = "handshake_timeout"
	CodeProtocol         = "protocol_error"
	CodeAuthFailed       = "auth_failed"
	CodePermissionDenied = "permission_denied"
	CodeServerError      = "server_error"
	CodeTLSRequired      = "tls_required"
	CodePayloadTooLarge  = "payload_too_large"
)

// NATSError is a failed or lost connection. It carries a fixed code and,
// for network failures, the network error. It never holds the password or
// text from the server.
type NATSError struct {
	Code string
	Err  error
}

func (e *NATSError) Error() string {
	if e.Err != nil {
		return "nats: " + e.Code + ": " + e.Err.Error()
	}
	return "nats: " + e.Code
}

func (e *NATSError) Unwrap() error { return e.Err }

// ErrorCode returns the code of a NATSError in err, or CodeConnectionLost.
func ErrorCode(err error) string {
	var ne *NATSError
	if errors.As(err, &ne) {
		return ne.Code
	}
	return CodeConnectionLost
}

// ParseServer checks a nats:// URL and returns its host and port. The
// client speaks plain TCP only, and credentials come from the config.
func ParseServer(raw string) (string, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil, u.Scheme != "nats", u.Host == "":
		return "", errors.New("must be a nats:// URL with a host and a port, such as " + DefaultServer)
	case u.User != nil:
		return "", errors.New("must not contain credentials; token_env names the password")
	case (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "", errors.New("must not contain a path, a query or a fragment")
	case u.Port() == "":
		return "", errors.New("must name a port, such as " + DefaultServer)
	}
	return u.Host, nil
}

// NATSOptions configure a subscription to one subject. Zero durations and
// sizes take the defaults.
type NATSOptions struct {
	// Server is a nats:// URL.
	Server   string
	User     string
	Password string
	Subject  string
	// Name is the client name that the server shows.
	Name         string
	MaxPayload   int
	PingInterval time.Duration
	DialTimeout  time.Duration
	MinBackoff   time.Duration
	MaxBackoff   time.Duration
}

// String leaves the password out.
func (o NATSOptions) String() string {
	return fmt.Sprintf("{server %s, user %s, subject %s}", o.Server, o.User, o.Subject)
}

// GoString makes %#v leave the password out too.
func (o NATSOptions) GoString() string { return o.String() }

// EventKind says what happened on the subscription.
type EventKind int

const (
	// EventSubscribed means the server answered a PING sent after the SUB,
	// so it accepted the subscription.
	EventSubscribed EventKind = iota
	// EventChecked means a later PING round trip confirmed the connection.
	EventChecked
	// EventMessage carries one message of the subject.
	EventMessage
	// EventOversize means a message was longer than MaxPayload. The
	// client skipped it.
	EventOversize
	// EventDisconnected means a connection failed or ended. Err holds a
	// NATSError.
	EventDisconnected
)

// Event is one thing that happened on the subscription.
type Event struct {
	Kind    EventKind
	Subject string
	// Payload belongs to the handler.
	Payload []byte
	// Size is the length of an oversize message.
	Size int
	Err  error
}

// NATSClient holds one subscription on a core NATS server and reconnects
// after every failure until its context ends.
type NATSClient struct {
	opts   NATSOptions
	addr   string
	handle func(Event)
}

// NewNATSClient returns a client that calls handle for every event, one at
// a time, on the goroutine that runs Run. handle must return quickly: the
// server drops a client that reads too slowly.
func NewNATSClient(opts NATSOptions, handle func(Event)) (*NATSClient, error) {
	addr, err := ParseServer(opts.Server)
	if err != nil {
		return nil, fmt.Errorf("nats server %w", err)
	}
	if !validSubject(opts.Subject) {
		return nil, errors.New("nats subject must be dot-separated tokens without spaces")
	}
	if opts.MaxPayload <= 0 {
		opts.MaxPayload = DefaultMaxPayload
	}
	if opts.PingInterval <= 0 {
		opts.PingInterval = defaultPingInterval
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultDialTimeout
	}
	if opts.MinBackoff <= 0 {
		opts.MinBackoff = defaultMinBackoff
	}
	if opts.MaxBackoff < opts.MinBackoff {
		opts.MaxBackoff = max(defaultMaxBackoff, opts.MinBackoff)
	}
	return &NATSClient{opts: opts, addr: addr, handle: handle}, nil
}

func validSubject(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for tok := range strings.SplitSeq(s, ".") {
		if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
			return false
		}
	}
	return true
}

// Run connects, subscribes and reads until ctx ends, and then returns
// ctx's error. After a failure it waits with exponential backoff and
// connects again. A confirmed subscription resets the backoff.
func (c *NATSClient) Run(ctx context.Context) error {
	failures := 0
	for {
		subscribed, err := c.session(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.handle(Event{Kind: EventDisconnected, Err: err})
		if subscribed {
			failures = 0
		}
		failures++
		timer := time.NewTimer(c.backoff(failures))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// backoff doubles from MinBackoff up to MaxBackoff, with jitter in its
// upper half, so many collectors do not reconnect at once.
func (c *NATSClient) backoff(failures int) time.Duration {
	d := c.opts.MinBackoff
	for i := 1; i < failures && d < c.opts.MaxBackoff; i++ {
		d *= 2
	}
	d = min(d, c.opts.MaxBackoff)
	return d/2 + rand.N(d/2+1)
}

// connectInfo is the CONNECT payload. Verbose stays off, so the server
// sends no +OK; headers stay off, so it sends MSG, not HMSG.
type connectInfo struct {
	Verbose      bool   `json:"verbose"`
	Pedantic     bool   `json:"pedantic"`
	TLSRequired  bool   `json:"tls_required"`
	User         string `json:"user"`
	Pass         string `json:"pass"`
	Name         string `json:"name"`
	Lang         string `json:"lang"`
	Version      string `json:"version"`
	Protocol     int    `json:"protocol"`
	Echo         bool   `json:"echo"`
	Headers      bool   `json:"headers"`
	NoResponders bool   `json:"no_responders"`
}

// serverInfo holds the INFO fields that the client checks.
type serverInfo struct {
	TLSRequired bool `json:"tls_required"`
}

// subscriptionID is the client's only subscription.
const subscriptionID = "1"

// session runs one connection until it fails. subscribed reports whether
// the server confirmed the subscription on it.
func (c *NATSClient) session(ctx context.Context) (subscribed bool, err error) {
	dialer := net.Dialer{Timeout: c.opts.DialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return false, &NATSError{Code: CodeDialFailed, Err: err}
	}
	defer conn.Close()
	stopOnCancel := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopOnCancel()

	// The watchdog closes a connection that stays silent. Every line read
	// resets it. While subscribed, a PING every PingInterval keeps a
	// healthy server talking.
	var stale atomic.Bool
	watchdog := time.AfterFunc(c.opts.DialTimeout, func() {
		stale.Store(true)
		conn.Close()
	})
	defer watchdog.Stop()

	s := &natsSession{conn: conn, r: bufio.NewReaderSize(conn, maxControlLine), maxPayload: c.opts.MaxPayload}
	defer func() {
		if err != nil && stale.Load() {
			code := CodeStale
			if !subscribed {
				code = CodeHandshakeTimeout
			}
			err = &NATSError{Code: code}
		}
	}()

	line, err := s.readLine()
	if err != nil {
		return false, err
	}
	op, rest := splitOp(line)
	if op != "INFO" {
		return false, &NATSError{Code: CodeProtocol}
	}
	var info serverInfo
	if json.Unmarshal([]byte(rest), &info) != nil {
		return false, &NATSError{Code: CodeProtocol}
	}
	if info.TLSRequired {
		return false, &NATSError{Code: CodeTLSRequired}
	}
	connect, err := json.Marshal(connectInfo{
		User: c.opts.User, Pass: c.opts.Password, Name: c.opts.Name,
		Lang: "go", Version: "nightwatch", Protocol: 1,
	})
	if err != nil {
		return false, &NATSError{Code: CodeProtocol}
	}
	var hello bytes.Buffer
	hello.WriteString("CONNECT ")
	hello.Write(connect)
	hello.WriteString("\r\nSUB " + c.opts.Subject + " " + subscriptionID + "\r\nPING\r\n")
	if err := s.write(hello.Bytes()); err != nil {
		return false, err
	}

	pingDone := make(chan struct{})
	defer close(pingDone)
	for {
		line, err := s.readLine()
		if err != nil {
			return subscribed, err
		}
		// Until the PONG to our PING confirms the subscription, the
		// handshake keeps its first deadline: server PINGs or messages do
		// not extend it.
		if subscribed {
			watchdog.Reset(2 * c.opts.PingInterval)
		}
		op, rest := splitOp(line)
		switch op {
		case "MSG":
			ev, err := s.readMessage(rest)
			if err != nil {
				return subscribed, err
			}
			c.handle(ev)
		case "PING":
			if err := s.write([]byte("PONG\r\n")); err != nil {
				return subscribed, err
			}
		case "PONG":
			if subscribed {
				c.handle(Event{Kind: EventChecked})
				continue
			}
			subscribed = true
			watchdog.Reset(2 * c.opts.PingInterval)
			go s.pingEvery(c.opts.PingInterval, pingDone)
			c.handle(Event{Kind: EventSubscribed})
		case "+OK", "INFO":
		case "-ERR":
			return subscribed, &NATSError{Code: serverErrorCode(rest)}
		default:
			return subscribed, &NATSError{Code: CodeProtocol}
		}
	}
}

// natsSession is one connection. Writes come from the reading goroutine
// and from the pinger, so they share a lock.
type natsSession struct {
	conn       net.Conn
	r          *bufio.Reader
	maxPayload int
	mu         sync.Mutex
}

func (s *natsSession) write(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.conn.Write(b); err != nil {
		return &NATSError{Code: CodeConnectionLost, Err: err}
	}
	return nil
}

func (s *natsSession) pingEvery(interval time.Duration, done <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			if s.write([]byte("PING\r\n")) != nil {
				return
			}
		}
	}
}

// readLine returns one protocol line without its line ending.
func (s *natsSession) readLine() (string, error) {
	line, err := s.r.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", &NATSError{Code: CodeProtocol}
	case err != nil:
		return "", &NATSError{Code: CodeConnectionLost, Err: err}
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// readMessage reads the payload of MSG <subject> <sid> [reply-to] <size>.
// CONNECT asks for no headers, so an HMSG never gets here: the read loop
// refuses it as a protocol error. The size is checked against the bounds
// before anything is allocated.
func (s *natsSession) readMessage(args string) (Event, error) {
	f := strings.Fields(args)
	if (len(f) != 3 && len(f) != 4) || f[1] != subscriptionID {
		return Event{}, &NATSError{Code: CodeProtocol}
	}
	size, err := strconv.Atoi(f[len(f)-1])
	switch {
	case err != nil || size < 0:
		return Event{}, &NATSError{Code: CodeProtocol}
	case size > maxDiscard:
		return Event{}, &NATSError{Code: CodePayloadTooLarge}
	}
	subject := f[0]
	if size > s.maxPayload {
		if _, err := io.CopyN(io.Discard, s.r, int64(size)+2); err != nil {
			return Event{}, &NATSError{Code: CodeConnectionLost, Err: err}
		}
		return Event{Kind: EventOversize, Subject: subject, Size: size}, nil
	}
	buf := make([]byte, size+2)
	if _, err := io.ReadFull(s.r, buf); err != nil {
		return Event{}, &NATSError{Code: CodeConnectionLost, Err: err}
	}
	if buf[size] != '\r' || buf[size+1] != '\n' {
		return Event{}, &NATSError{Code: CodeProtocol}
	}
	return Event{Kind: EventMessage, Subject: subject, Payload: buf[:size:size]}, nil
}

// splitOp splits a protocol line into its upper-case operation and the
// rest. Operations are case-insensitive, and a space or a tab separates
// the parts.
func splitOp(line string) (string, string) {
	op, rest := line, ""
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		op, rest = line[:i], line[i+1:]
	}
	return strings.ToUpper(op), strings.TrimSpace(rest)
}

// serverErrorCode maps a -ERR text to a fixed code, so no server text
// reaches a log.
func serverErrorCode(text string) string {
	t := strings.ToLower(text)
	switch {
	case strings.Contains(t, "authorization"), strings.Contains(t, "authentication"):
		return CodeAuthFailed
	case strings.Contains(t, "permissions violation"):
		return CodePermissionDenied
	case strings.Contains(t, "stale connection"):
		return CodeStale
	case strings.Contains(t, "maximum payload"):
		return CodePayloadTooLarge
	}
	return CodeServerError
}
