package feed

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
)

const (
	testUser     = "acme-org"
	testPassword = "FlyV1 fm2_test-password-do-not-log"
)

type natsRun struct {
	events chan Event
	cancel context.CancelFunc
	// done closes when Run returns, and err holds what it returned.
	done chan struct{}
	err  error
}

func startClient(t *testing.T, opts NATSOptions) *natsRun {
	t.Helper()
	if opts.User == "" {
		opts.User = testUser
	}
	if opts.Password == "" {
		opts.Password = testPassword
	}
	if opts.Subject == "" {
		opts.Subject = "logs.fictionalco-api.>"
	}
	if opts.MinBackoff == 0 {
		opts.MinBackoff, opts.MaxBackoff = 5*time.Millisecond, 20*time.Millisecond
	}
	if opts.DialTimeout == 0 {
		opts.DialTimeout = 2 * time.Second
	}
	r := &natsRun{events: make(chan Event, 1000), done: make(chan struct{})}
	c, err := NewNATSClient(opts, func(ev Event) { r.events <- ev })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() {
		r.err = c.Run(ctx)
		close(r.done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
	return r
}

// next returns the next event of a kind, skipping others.
func (r *natsRun) next(t *testing.T, kind EventKind) Event {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev := <-r.events:
			if ev.Kind == kind {
				return ev
			}
		case <-timeout:
			t.Fatalf("no event of kind %d", kind)
		}
	}
}

func TestNATSSubscribesAndReceives(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	r := startClient(t, NATSOptions{Server: srv.URL()})
	r.next(t, EventSubscribed)

	payloads := []string{`{"a":1}`, "", "line with\r\ninside", `{"b":2}`}
	for i, p := range payloads {
		if n := srv.Publish(fmt.Sprintf("logs.fictionalco-api.fra.m%d", i), []byte(p)); n != 1 {
			t.Fatalf("publish reached %d clients", n)
		}
	}
	if n := srv.Publish("logs.other-api.fra.m1", []byte("x")); n != 0 {
		t.Fatalf("a message for another app reached %d clients", n)
	}
	for i, p := range payloads {
		ev := r.next(t, EventMessage)
		if ev.Subject != fmt.Sprintf("logs.fictionalco-api.fra.m%d", i) || string(ev.Payload) != p {
			t.Errorf("message %d = %s %q, want %q", i, ev.Subject, ev.Payload, p)
		}
	}
}

func TestNATSAnswersPingsAndChecks(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	r := startClient(t, NATSOptions{Server: srv.URL(), PingInterval: 20 * time.Millisecond})
	r.next(t, EventSubscribed)
	r.next(t, EventChecked)
	srv.SendRaw("PING\r\n")
	r.next(t, EventChecked)
}

func TestNATSReconnectsAfterADrop(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	r := startClient(t, NATSOptions{Server: srv.URL()})
	r.next(t, EventSubscribed)
	srv.Drop()
	ev := r.next(t, EventDisconnected)
	if ErrorCode(ev.Err) != CodeConnectionLost {
		t.Errorf("code = %s, want %s", ErrorCode(ev.Err), CodeConnectionLost)
	}
	r.next(t, EventSubscribed)
	srv.Publish("logs.fictionalco-api.fra.m1", []byte("after"))
	if ev := r.next(t, EventMessage); string(ev.Payload) != "after" {
		t.Errorf("payload = %q", ev.Payload)
	}
	if n := srv.Authenticated(); n != 2 {
		t.Errorf("connections = %d, want 2", n)
	}
}

func TestNATSDetectsAStaleConnection(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	r := startClient(t, NATSOptions{Server: srv.URL(), PingInterval: 20 * time.Millisecond})
	r.next(t, EventSubscribed)
	srv.SetSilent(true)
	if ev := r.next(t, EventDisconnected); ErrorCode(ev.Err) != CodeStale {
		t.Errorf("code = %s, want %s", ErrorCode(ev.Err), CodeStale)
	}
}

func TestNATSHandshakeTimeout(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	srv.SetSilent(true)
	r := startClient(t, NATSOptions{Server: srv.URL(), DialTimeout: 50 * time.Millisecond})
	if ev := r.next(t, EventDisconnected); ErrorCode(ev.Err) != CodeHandshakeTimeout {
		t.Errorf("code = %s, want %s", ErrorCode(ev.Err), CodeHandshakeTimeout)
	}
}

func TestNATSSkipsAnOversizeMessage(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	r := startClient(t, NATSOptions{Server: srv.URL(), MaxPayload: 8})
	r.next(t, EventSubscribed)
	srv.Publish("logs.fictionalco-api.fra.m1", []byte("0123456789"))
	srv.Publish("logs.fictionalco-api.fra.m1", []byte("short"))
	if ev := r.next(t, EventOversize); ev.Size != 10 || ev.Payload != nil {
		t.Errorf("oversize event = %+v", ev)
	}
	if ev := r.next(t, EventMessage); string(ev.Payload) != "short" {
		t.Errorf("message after the oversize one = %q", ev.Payload)
	}
}

// TestNATSRefusesHostileSizes sends lines that once crashed or bloated the
// client. Each must end the connection with a code, allocate nothing large
// and leave the client reconnecting.
func TestNATSRefusesHostileSizes(t *testing.T) {
	for _, tc := range []struct {
		name, line, code string
	}{
		{"header message", "HMSG logs.fictionalco-api.x 1 1125899906842624 1125899906842629\r\n", CodeProtocol},
		{"header message of 300 MB", "HMSG logs.fictionalco-api.x 1 300000000 300000005\r\n", CodeProtocol},
		{"huge message", "MSG logs.fictionalco-api.x 1 1125899906842629\r\n", CodePayloadTooLarge},
		{"size beyond int", "MSG logs.fictionalco-api.x 1 99999999999999999999999\r\n", CodeProtocol},
		{"negative size", "MSG logs.fictionalco-api.x 1 -5\r\n", CodeProtocol},
		{"another subscription", "MSG logs.fictionalco-api.x 2 5\r\nhello\r\n", CodeProtocol},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := natstest.NewServer(t, testUser, testPassword)
			r := startClient(t, NATSOptions{Server: srv.URL()})
			r.next(t, EventSubscribed)
			srv.SendRaw(tc.line)
			if ev := r.next(t, EventDisconnected); ErrorCode(ev.Err) != tc.code {
				t.Errorf("code = %s, want %s", ErrorCode(ev.Err), tc.code)
			}
			r.next(t, EventSubscribed)
		})
	}
}

func TestNATSAcceptsTabsAsSeparators(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	r := startClient(t, NATSOptions{Server: srv.URL()})
	r.next(t, EventSubscribed)
	srv.SendRaw("MSG\tlogs.fictionalco-api.fra.m1\t1\t5\r\nhello\r\n")
	if ev := r.next(t, EventMessage); string(ev.Payload) != "hello" || ev.Subject != "logs.fictionalco-api.fra.m1" {
		t.Errorf("message = %+v", ev)
	}
}

// TestNATSHandshakeIgnoresServerPings keeps a server that never answers our
// PING but sends its own. Only the PONG to our PING confirms the
// subscription, so the handshake must still time out.
func TestNATSHandshakeIgnoresServerPings(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	srv.SetSilent(true)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				srv.SendRaw("PING\r\n")
			}
		}
	}()
	r := startClient(t, NATSOptions{Server: srv.URL(), DialTimeout: 100 * time.Millisecond})
	if ev := r.next(t, EventDisconnected); ErrorCode(ev.Err) != CodeHandshakeTimeout {
		t.Errorf("code = %s, want %s", ErrorCode(ev.Err), CodeHandshakeTimeout)
	}
}

func TestNATSFailuresNeverShowThePassword(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*natstest.Server)
		pass  string
		code  string
	}{
		{"wrong password", nil, testPassword + "-wrong", CodeAuthFailed},
		{"subscription refused", func(s *natstest.Server) {
			s.SetAfterSub("-ERR 'Permissions Violation for Subscription to \"logs.fictionalco-api.>\" " + testPassword + "'")
		}, "", CodePermissionDenied},
		{"server wants TLS", func(s *natstest.Server) { s.SetInfo(`INFO {"tls_required":true}`) }, "", CodeTLSRequired},
		{"not a NATS server", func(s *natstest.Server) { s.SetInfo("HTTP/1.1 400 Bad Request") }, "", CodeProtocol},
		{"unknown server error", func(s *natstest.Server) { s.SetAfterSub("-ERR 'Something " + testPassword + "'") }, "", CodeServerError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := natstest.NewServer(t, testUser, testPassword)
			if tc.setup != nil {
				tc.setup(srv)
			}
			r := startClient(t, NATSOptions{Server: srv.URL(), Password: tc.pass})
			ev := r.next(t, EventDisconnected)
			if ErrorCode(ev.Err) != tc.code {
				t.Errorf("code = %s, want %s (%v)", ErrorCode(ev.Err), tc.code, ev.Err)
			}
			for _, text := range []string{ev.Err.Error(), fmt.Sprintf("%+v", ev), fmt.Sprintf("%#v", ev.Err)} {
				if strings.Contains(text, "fm2_") {
					t.Errorf("error output holds the password: %s", text)
				}
			}
			// It keeps trying until the context ends.
			r.next(t, EventDisconnected)
		})
	}
}

func TestNATSDialFailureAndCancel(t *testing.T) {
	srv := natstest.NewServer(t, testUser, testPassword)
	url := srv.URL()
	srv.Close()
	r := startClient(t, NATSOptions{Server: url, MinBackoff: time.Hour, MaxBackoff: time.Hour})
	ev := r.next(t, EventDisconnected)
	var ne *NATSError
	if !errors.As(ev.Err, &ne) || ne.Code != CodeDialFailed {
		t.Fatalf("err = %v, want %s", ev.Err, CodeDialFailed)
	}
	r.cancel()
	select {
	case <-r.done:
		if !errors.Is(r.err, context.Canceled) {
			t.Errorf("Run returned %v, want context.Canceled", r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return during its backoff")
	}
}

func TestNATSOptionsHideThePassword(t *testing.T) {
	o := NATSOptions{Server: DefaultServer, User: testUser, Password: testPassword, Subject: "logs.a.>"}
	for _, text := range []string{fmt.Sprint(o), fmt.Sprintf("%v", o), fmt.Sprintf("%+v", o), fmt.Sprintf("%#v", o)} {
		if strings.Contains(text, "fm2_") {
			t.Errorf("options print the password: %s", text)
		}
	}
}

func TestParseServer(t *testing.T) {
	if addr, err := ParseServer(DefaultServer); err != nil || addr != "[fdaa::3]:4223" {
		t.Errorf("ParseServer(default) = %q, %v", addr, err)
	}
	for _, bad := range []string{"", "tls://host:4222", "nats://host", "nats://u:p@host:4222", "nats://host:4222/x",
		"nats://host:4222?x=1", "http://host:4222", "host:4222"} {
		if _, err := ParseServer(bad); err == nil {
			t.Errorf("ParseServer(%q) succeeded", bad)
		} else if strings.Contains(err.Error(), "p@") {
			t.Errorf("ParseServer(%q) error repeats credentials: %v", bad, err)
		}
	}
}

func TestBackoffGrowsToItsCap(t *testing.T) {
	c := &NATSClient{opts: NATSOptions{MinBackoff: time.Second, MaxBackoff: 8 * time.Second}}
	for failures, max := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 4: 8 * time.Second, 10: 8 * time.Second} {
		for range 20 {
			if d := c.backoff(failures); d < max/2 || d > max {
				t.Errorf("backoff(%d) = %v, want between %v and %v", failures, d, max/2, max)
			}
		}
	}
}
