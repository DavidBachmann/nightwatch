package setup

import (
	"context"
	"strings"
	"testing"
)

// bookingTokens returns the booking token of each app that holds one.
func (h *harness) bookingTokens() map[string]string {
	h.fly.mu.Lock()
	defer h.fly.mu.Unlock()
	out := map[string]string{}
	for app, vals := range h.fly.secrets {
		if v, ok := vals[envBookingToken]; ok {
			out[app] = v
		}
	}
	return out
}

// checkBookingTokens checks that the demo app and the sync job hold the
// same booking token and no other app holds one. It returns the token.
func checkBookingTokens(t *testing.T, h *harness) string {
	t.Helper()
	got := h.bookingTokens()
	demo, sync := got["nightwatch-demo"], got["nightwatch-demo-sync"]
	if len(got) != 2 || len(demo) < 32 || demo != sync {
		apps := make([]string, 0, len(got))
		for app := range got {
			apps = append(apps, app)
		}
		t.Fatalf("booking token on %v, same on both demo apps %v; want one token on nightwatch-demo and nightwatch-demo-sync", apps, demo == sync)
	}
	return demo
}

// dropBookingToken removes the booking token from the apps, as on an
// installation from before the booking app.
func (h *harness) dropBookingToken(apps ...string) {
	h.fly.mu.Lock()
	defer h.fly.mu.Unlock()
	for _, app := range apps {
		delete(h.fly.secrets[app], envBookingToken)
	}
}

// A first run with the demo generates the booking token, names it in the
// plan, and gives the same value to the demo app and the sync job. A rerun
// keeps it.
func TestBookingTokenOnAFirstRun(t *testing.T) {
	h := withConnectors(newHarness(t))
	out, err := h.run(context.Background(), yesWith(func(o *Options) { o.Demo = on() }), Auto{})
	if err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	for _, want := range []string{
		"nightwatch-demo: NIGHTWATCH_DEMO_INTEGRATION_TOKEN, NIGHTWATCH_DEMO_BOOKING_TOKEN, ",
		"nightwatch-demo-sync: NIGHTWATCH_DEMO_INTEGRATION_TOKEN, NIGHTWATCH_DEMO_BOOKING_TOKEN, ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan lacks %q", want)
		}
	}
	token := checkBookingTokens(t, h)
	checkNoSecretLeaks(t, h, out)

	before := len(h.fly.mutations())
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	if m := h.fly.mutations()[before:]; len(m) != 0 {
		t.Errorf("the rerun changed %q", m)
	}
	if l := planLine(out, "exists  secrets"); l == "" {
		t.Errorf("secrets plan line = %q, want exists", planLine(out, "change  secrets"))
	}
	if checkBookingTokens(t, h) != token {
		t.Error("the rerun replaced the booking token")
	}
}

// An installation from before the booking app gets the booking token on a
// rerun: one new value on both demo apps, every other secret kept, and a
// deploy of only those two apps. When only one app has a token, Fly cannot
// show its value, so a new token goes to both.
func TestBookingTokenOnAnExistingInstall(t *testing.T) {
	for _, tt := range []struct {
		name string
		drop []string
		plan string
	}{
		{"neither app", []string{"nightwatch-demo", "nightwatch-demo-sync"},
			"change  secrets: add a new NIGHTWATCH_DEMO_BOOKING_TOKEN to nightwatch-demo and nightwatch-demo-sync; keep every other secret"},
		{"only the demo app", []string{"nightwatch-demo-sync"},
			"change  secrets: nightwatch-demo-sync lacks NIGHTWATCH_DEMO_BOOKING_TOKEN, so a new one goes to nightwatch-demo and nightwatch-demo-sync; keep every other secret"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := deployed(t)
			old := checkBookingTokens(t, h)
			h.dropBookingToken(tt.drop...)
			h.fly.mu.Lock()
			others := maps2(h.fly.secrets)
			h.fly.mu.Unlock()
			start := len(h.ev.all())

			out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if l := planLine(out, "change  secrets"); l != tt.plan {
				t.Errorf("secrets plan line = %q\nwant %q", l, tt.plan)
			}
			evs := h.ev.all()[start:]
			if countPrefix(evs, "fly secrets import") != 2 ||
				countPrefix(evs, "fly secrets import nightwatch-demo NIGHTWATCH_DEMO_BOOKING_TOKEN") != 1 ||
				countPrefix(evs, "fly secrets import nightwatch-demo-sync NIGHTWATCH_DEMO_BOOKING_TOKEN") != 1 {
				t.Errorf("imports after the run: %q", evs)
			}
			if checkBookingTokens(t, h) == old {
				t.Error("the run reused the old booking token")
			}
			h.fly.mu.Lock()
			for app, vals := range others {
				for name, v := range vals {
					if name != envBookingToken && h.fly.secrets[app][name] != v {
						t.Errorf("%s %s changed; setup must keep every other secret", app, name)
					}
				}
			}
			h.fly.mu.Unlock()
			for app, n := range map[string]int{"nightwatch-demo": 1, "nightwatch-demo-sync": 1, "nightwatch-detector": 0, "nightwatch-evidence": 0} {
				if got := countPrefix(evs, "fly deploy --app "+app+" "); got != n {
					t.Errorf("%s deployed %d times, want %d; events: %q", app, got, n, evs)
				}
			}
			checkNoSecretLeaks(t, h, out)

			// The next run finds the token on both apps and keeps it.
			token := checkBookingTokens(t, h)
			before := len(h.fly.mutations())
			if out, err := h.run(context.Background(), Options{Yes: true}, Auto{}); err != nil {
				t.Fatalf("third run: %v\n%s", err, out)
			}
			if m := h.fly.mutations()[before:]; len(m) != 0 {
				t.Errorf("the third run changed %q", m)
			}
			if checkBookingTokens(t, h) != token {
				t.Error("the third run replaced the booking token")
			}
		})
	}
}

// A run that adds both the operator token and the booking token says so in
// one plan line and stages each where it belongs.
func TestBookingAndOperatorTokensTogether(t *testing.T) {
	h := deployed(t)
	h.dropBookingToken("nightwatch-demo", "nightwatch-demo-sync")
	h.fly.mu.Lock()
	delete(h.fly.secrets["nightwatch-detector"], envOperatorToken)
	h.fly.mu.Unlock()
	start := len(h.ev.all())

	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l := planLine(out, "change  secrets")
	if !strings.HasPrefix(l, "change  secrets: add NIGHTWATCH_OPERATOR_TOKEN to nightwatch-detector from ") ||
		!strings.HasSuffix(l, "; add a new NIGHTWATCH_DEMO_BOOKING_TOKEN to nightwatch-demo and nightwatch-demo-sync; keep every other secret") {
		t.Errorf("secrets plan line = %q", l)
	}
	evs := h.ev.all()[start:]
	assertOrder(t, evs, []string{
		"fly secrets import nightwatch-detector NIGHTWATCH_OPERATOR_TOKEN",
		"fly secrets import nightwatch-demo NIGHTWATCH_DEMO_BOOKING_TOKEN",
		"fly secrets import nightwatch-demo-sync NIGHTWATCH_DEMO_BOOKING_TOKEN",
	})
	if n := countPrefix(evs, "fly secrets import"); n != 3 {
		t.Errorf("imports after the run: %q", evs)
	}
	checkBookingTokens(t, h)
	checkNoSecretLeaks(t, h, out)
}
