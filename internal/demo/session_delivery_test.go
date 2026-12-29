package demo

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// A delivery mark never reaches past the start of a request that may still
// queue a record, and a lost record starts a new run after its time.
func TestSessionDeliveryMarks(t *testing.T) {
	clk := clock.NewFake(appNow)
	d := newSessionDelivery(clk)
	at := func(s int) time.Time { return appNow.Add(time.Duration(s) * time.Second) }
	check := func(name string, batch []sessionRecord, from, through time.Time) {
		t.Helper()
		f, th := d.mark(batch)
		if !f.Equal(from) || !th.Equal(through) {
			t.Errorf("%s: mark = %s to %s, want %s to %s", name, f, th, from, through)
		}
	}
	check("nothing open", nil, appNow, appNow)

	clk.Set(at(1))
	open, started := d.begin()
	clk.Set(at(5))
	check("a request in flight", nil, appNow, at(1))
	rec := sessionRecord{started: &sessionStartedJSON{StartedAt: started}, delivery: open}
	check("its record in the batch", []sessionRecord{rec}, appNow, at(5))

	clk.Set(at(6))
	none, _ := d.begin()
	d.done(none)
	check("a request without a record", nil, appNow, at(6))

	clk.Set(at(7))
	queued, _ := d.begin()
	clk.Set(at(8))
	d.lost(queued)
	check("a record that the queue lost", nil, at(8), at(8))

	// On a clock that did not move, the new run starts just after the lost
	// record, so no mark covers it.
	same, _ := d.begin()
	d.lost(same)
	check("a record lost at once", nil, at(8).Add(time.Nanosecond), at(8).Add(time.Nanosecond))

	clk.Set(at(9))
	refused, refusedAt := d.begin()
	clk.Set(at(10))
	batch := []sessionRecord{{request: &sessionRequest{ObservedAt: refusedAt}, delivery: refused}}
	check("a record on its way", batch, at(8).Add(time.Nanosecond), at(10))
	d.rejected(batch)
	check("a batch that the evidence service refused", nil, at(10), at(10))

	if d.heartbeatDue() {
		t.Error("a heartbeat is due right after a mark")
	}
	clk.Set(at(10).Add(sessionHeartbeat))
	if !d.heartbeatDue() {
		t.Errorf("no heartbeat is due %s after the last mark", sessionHeartbeat)
	}
}

// The session emitter sends a batch without records when no record went
// out for sessionHeartbeat by the app's clock, and every batch carries the
// delivery mark.
func TestSessionHeartbeat(t *testing.T) {
	c := &collector{t: t}
	cfg := testAppConfig(c.watchman().URL, c.evidence().URL)
	cfg.Accounts = testAccounts()
	opts := testAppOptions()
	opts.Emitter.FlushInterval = 5 * time.Millisecond
	clk := clock.NewFake(appNow)
	a := newApp(cfg, opts, clk, slog.New(slog.NewTextHandler(io.Discard, nil)))
	base, stop := startApp(t, a)
	batches := func() []sessionBatchJSON {
		c.mu.Lock()
		defer c.mu.Unlock()
		return append([]sessionBatchJSON(nil), c.batches...)
	}
	waitFor := func(n int) []sessionBatchJSON {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			if got := batches(); len(got) >= n {
				return got
			}
			if time.Now().After(deadline) {
				t.Fatalf("the evidence stand-in has %d session batches, want %d", len(batches()), n)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	mark := func(b sessionBatchJSON, from, through time.Time) {
		t.Helper()
		if !b.DeliveredFrom.Equal(from) || !b.DeliveredThrough.Equal(through) {
			t.Errorf("mark = %s to %s, want %s to %s", b.DeliveredFrom, b.DeliveredThrough, from, through)
		}
	}

	time.Sleep(30 * time.Millisecond)
	if n := len(batches()); n != 0 {
		t.Fatalf("%d batches before a heartbeat was due", n)
	}
	clk.Advance(sessionHeartbeat)
	b := waitFor(1)[0]
	if len(b.Sessions)+len(b.Requests) != 0 {
		t.Errorf("heartbeat holds records: %+v", b)
	}
	mark(b, appNow, appNow.Add(sessionHeartbeat))

	clk.Advance(5 * time.Second)
	signInAs(t, base, "demo-user-07", passwordSeven)
	b = waitFor(2)[1]
	if len(b.Sessions) != 1 || !b.Sessions[0].StartedAt.Equal(clk.Now()) {
		t.Errorf("batch = %+v, want the sign-in's session", b)
	}
	mark(b, appNow, clk.Now())

	time.Sleep(30 * time.Millisecond)
	if n := len(batches()); n != 2 {
		t.Errorf("%d batches before the next heartbeat was due, want 2", n)
	}
	clk.Advance(sessionHeartbeat)
	mark(waitFor(3)[2], appNow, clk.Now())
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if a.sessionRecords.Dropped() != 0 {
		t.Errorf("dropped %d session records", a.sessionRecords.Dropped())
	}
}

// The run ends cleanly only after stop, and only while no request holds
// its time open.
func TestSessionDeliveryEnd(t *testing.T) {
	clk := clock.NewFake(appNow)
	d := newSessionDelivery(clk)
	clk.Advance(time.Second)
	if _, _, ok := d.end(); ok {
		t.Error("the run ended before the app stopped")
	}
	open, _ := d.begin()
	d.stop()
	if _, _, ok := d.end(); ok {
		t.Error("the run ended while a request held its time open")
	}
	d.done(open)
	clk.Advance(time.Second)
	if from, through, ok := d.end(); !ok || !from.Equal(appNow) || !through.Equal(clk.Now()) {
		t.Errorf("end = %s to %s, %v; want %s to %s", from, through, ok, appNow, clk.Now())
	}
}

// A graceful stop flushes the session records and then sends one batch
// without records that ends the run cleanly. Its mark runs from the start
// of the app to the app's time at the stop, after the last request.
func TestGracefulStopEndsTheSessionRun(t *testing.T) {
	c := &collector{t: t}
	cfg := testAppConfig(c.watchman().URL, c.evidence().URL)
	cfg.Accounts = testAccounts()
	clk := clock.NewFake(appNow)
	a := newApp(cfg, testAppOptions(), clk, slog.New(slog.NewTextHandler(io.Discard, nil)))
	base, stop := startApp(t, a)

	clk.Advance(time.Second)
	sess := signInAs(t, base, "demo-user-07", passwordSeven)
	clk.Advance(time.Second)
	last := clk.Now()
	if status, _ := sessionGet(t, base, "/v1/customers/export", sess.SessionToken); status != http.StatusOK {
		t.Fatalf("export = %d", status)
	}
	clk.Advance(3 * time.Second)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	batches := append([]sessionBatchJSON(nil), c.batches...)
	c.mu.Unlock()
	if len(batches) != 2 {
		t.Fatalf("%d session batches, want the records and the clean end", len(batches))
	}
	records, end := batches[0], batches[1]
	if records.CleanEnd || len(records.Sessions) != 1 || len(records.Requests) != 1 || !records.Requests[0].ObservedAt.Equal(last) {
		t.Errorf("first batch = clean end %v with %d sessions and %d requests, want the session and its export",
			records.CleanEnd, len(records.Sessions), len(records.Requests))
	}
	if !end.CleanEnd || len(end.Sessions)+len(end.Requests) != 0 || !end.DeliveredFrom.Equal(appNow) ||
		!end.DeliveredThrough.Equal(clk.Now()) || end.DeliveredThrough.Before(last) {
		t.Errorf("last batch = clean end %v with %d records, mark %s to %s; want a clean end from %s to %s",
			end.CleanEnd, len(end.Sessions)+len(end.Requests), end.DeliveredFrom, end.DeliveredThrough, appNow, clk.Now())
	}
}

// acceptSignal is a listener that reports each connection it accepts.
type acceptSignal struct {
	net.Listener
	accepted chan struct{}
}

func (l acceptSignal) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted <- struct{}{}
	}
	return c, err
}

// A session flush that fails leaves the run without a clean end. So does a
// stop that cuts off a request: a sign-in that is still sending its body
// holds its time open, and a request that is still sending its headers
// makes the server's shutdown time out before any handler runs.
func TestStopWithoutACleanEnd(t *testing.T) {
	const (
		headers = "POST /auth/login HTTP/1.1\r\nHost: demo\r\nContent-Type: application/json\r\n"
		body    = headers + "Content-Length: 100\r\n\r\n{"
	)
	for _, tt := range []struct {
		name string
		// status is the stand-in's answer to a batch with records.
		status int
		// partial is the start of a request that is still arriving at the
		// stop, or "" for none.
		partial string
	}{
		{"a batch refused for good", http.StatusUnprocessableEntity, ""},
		{"a service unavailable until the flush timeout", http.StatusServiceUnavailable, ""},
		{"a sign-in still sending its body", 0, body},
		{"a request still sending its headers", 0, headers},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &collector{t: t}
			var mu sync.Mutex
			var seen []sessionBatchJSON
			c.sessionStatus = func(b sessionBatchJSON) int {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, b)
				if len(b.Sessions)+len(b.Requests) > 0 {
					return tt.status
				}
				return 0
			}
			cfg := testAppConfig(c.watchman().URL, c.evidence().URL)
			cfg.Accounts = testAccounts()
			opts := testAppOptions()
			opts.Emitter.FlushTimeout = 200 * time.Millisecond
			opts.ShutdownTimeout = 100 * time.Millisecond
			a := newApp(cfg, opts, clock.NewFake(appNow), slog.New(slog.NewTextHandler(io.Discard, nil)))
			inner, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ln := acceptSignal{Listener: inner, accepted: make(chan struct{}, 4)}
			base, stop := startAppOn(t, a, ln)
			signInAs(t, base, "demo-user-07", passwordSeven)
			<-ln.accepted
			if tt.partial != "" {
				openTimes := func() int {
					a.delivery.mu.Lock()
					defer a.delivery.mu.Unlock()
					return len(a.delivery.open)
				}
				// The queued record of the first sign-in holds its time
				// open too, until the flush.
				queued := openTimes()
				conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				fmt.Fprint(conn, tt.partial)
				<-ln.accepted
				if tt.partial == body {
					waitUntil(t, "the second sign-in holds its time open", func() bool { return openTimes() == queued+1 })
				}
			}
			if err := stop(); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(seen) == 0 {
				t.Fatal("no session batch reached the stand-in")
			}
			for i, b := range seen {
				if b.CleanEnd {
					t.Errorf("batch %d of %d, with %d records, ends the run cleanly", i+1, len(seen), len(b.Sessions)+len(b.Requests))
				}
			}
		})
	}
}

// waitUntil polls cond for up to 3 seconds.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
