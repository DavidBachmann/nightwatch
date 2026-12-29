package demo

import (
	"io"
	"log/slog"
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
