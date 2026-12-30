package site

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// sendHead writes the head of one request on a new connection, with no
// body, and returns the connection.
func sendHead(t *testing.T, addr, head string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, head); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestTheServerKeepsAtMostMaxConnsOpen(t *testing.T) {
	addr := startServer(t, loadTestSite(t), Options{MaxConns: 2})
	// Two connections that send nothing hold both slots.
	var idle []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		idle = append(idle, c)
	}
	// The kernel accepts the third connection, but the server does not
	// read it while two are open.
	third := sendHead(t, addr, "GET /live HTTP/1.1\r\nHost: replay.test\r\nConnection: close\r\n\r\n")
	third.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	br := bufio.NewReader(third)
	if _, err := http.ReadResponse(br, nil); !isTimeout(err) {
		t.Fatalf("the third connection got %v while two were open, want no answer", err)
	}
	idle[0].Close()
	third.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("after one connection closed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("after one connection closed, GET /live = %d", resp.StatusCode)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestARequestBodyIsRefusedWithoutReadingIt(t *testing.T) {
	addr := startServer(t, loadTestSite(t), Options{})
	for _, tt := range []struct {
		name, head string
		want       int
	}{
		{"GET with a length", "GET /live HTTP/1.1\r\nHost: replay.test\r\nContent-Length: 1000000\r\n\r\n", http.StatusBadRequest},
		{"HEAD with a length", "HEAD /live HTTP/1.1\r\nHost: replay.test\r\nContent-Length: 10\r\n\r\n", http.StatusBadRequest},
		{"GET with chunks", "GET /live HTTP/1.1\r\nHost: replay.test\r\nTransfer-Encoding: chunked\r\n\r\n", http.StatusBadRequest},
		{"POST with a length", "POST /live HTTP/1.1\r\nHost: replay.test\r\nContent-Length: 1000000\r\n\r\n", http.StatusMethodNotAllowed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The body never comes. A server that waits for it holds the
			// answer until its 10-second read limit.
			conn := sendHead(t, addr, tt.head)
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			method, _, _ := strings.Cut(tt.head, " ")
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
			if err != nil {
				t.Fatalf("no answer before the body: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != tt.want || !resp.Close {
				t.Errorf("status %d, close %v; want %d and a closed connection", resp.StatusCode, resp.Close, tt.want)
			}
			checkSecurityHeaders(t, tt.name, resp.Header)
		})
	}
}

func TestEveryAnswerCountsInTheBandwidthCap(t *testing.T) {
	s := loadTestSite(t)
	page := len(s.files["/live"].body)
	// A clock that stands still refills nothing between two waits.
	frozen := clock.NewFake(time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC))
	for _, tt := range []struct {
		name, method, target string
		header               http.Header
		want                 int
	}{
		{"a page", "GET", "/live", http.Header{}, headerCost + page},
		{"a HEAD of a page", "HEAD", "/live", http.Header{}, headerCost},
		{"a 304", "GET", "/live", http.Header{"If-None-Match": {`"` + s.files["/live"].sha256 + `"`}}, headerCost},
		{"a 404", "GET", "/nope", http.Header{}, headerCost + len(notFoundBody)},
		{"a HEAD of a 404", "HEAD", "/nope", http.Header{}, headerCost},
		{"a 405", "POST", "/live", http.Header{}, headerCost + len(methodBody)},
		{"the health path", "GET", "/healthz", http.Header{}, headerCost + len(healthBody)},
	} {
		h := newHandler(s, Options{BytesPerSecond: 1 << 20, Clock: frozen})
		before := h.limit.tokens
		h.ServeHTTP(newMemWriter(), &http.Request{Method: tt.method, RequestURI: tt.target, Header: tt.header})
		if got := int(before - h.limit.tokens); got != tt.want {
			t.Errorf("%s: the cap counted %d bytes, want %d", tt.name, got, tt.want)
		}
	}

	h := newHandler(s, Options{MaxConcurrent: 1, BytesPerSecond: 1 << 20, Clock: frozen})
	h.slots <- struct{}{}
	before := h.limit.tokens
	w := newMemWriter()
	h.ServeHTTP(w, &http.Request{Method: "GET", RequestURI: "/live", Header: http.Header{}})
	if w.code != http.StatusServiceUnavailable || int(before-h.limit.tokens) != headerCost+len(busyBody) {
		t.Errorf("a 503: status %d, the cap counted %v bytes, want %d", w.code, before-h.limit.tokens, headerCost+len(busyBody))
	}
}

func TestACancelledWaitGivesItsBytesBack(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC))
	var waits []time.Duration
	l := &byteLimiter{rate: 100, burst: 100, tokens: 100, now: c.Now, sleep: func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return ctx.Err()
	}}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	l.wait(context.Background(), 100) // the bucket is empty now
	if err := l.wait(cancelled, 1000); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait = %v, want the cancel", err)
	}
	c.Advance(time.Second)
	// Without the bytes of the cancelled wait, the bucket is full again.
	if err := l.wait(context.Background(), 100); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 1 {
		t.Errorf("waits = %v, want only the cancelled one", waits)
	}
}

func TestTheLogKeepsAtMostItsLinesInASecond(t *testing.T) {
	var buf syncBuffer
	c := clock.NewFake(time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC))
	h := newHandler(loadTestSite(t), Options{Log: slog.New(slog.NewJSONHandler(&buf, nil)), Clock: c})
	get := func() {
		h.ServeHTTP(newMemWriter(), &http.Request{Method: "GET", RequestURI: "/nope", Header: http.Header{}})
	}
	for range maxLogLines + 10 {
		get()
	}
	if n := strings.Count(buf.String(), "\n"); n != maxLogLines {
		t.Fatalf("%d requests in one second gave %d lines, want %d", maxLogLines+10, n, maxLogLines)
	}
	c.Advance(time.Second)
	get()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != maxLogLines+2 {
		t.Fatalf("lines = %d, want %d", len(lines), maxLogLines+2)
	}
	var note map[string]any
	if err := json.Unmarshal([]byte(lines[maxLogLines]), &note); err != nil {
		t.Fatal(err)
	}
	if note["msg"] != "requests not logged" || note["count"] != float64(10) {
		t.Errorf("the line after the second = %v, want 10 requests not logged", note)
	}
	if !strings.Contains(lines[maxLogLines+1], `"msg":"request"`) {
		t.Errorf("the last line = %s, want the request", lines[maxLogLines+1])
	}
}
