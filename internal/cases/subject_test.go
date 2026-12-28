package cases

import (
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
)

// TestCaseSubject opens a case on one read and checks that the case names
// that read only when its event names an operation and the case holds no
// other read.
func TestCaseSubject(t *testing.T) {
	open := func(t *testing.T, events []ingest.Event) *Store {
		t.Helper()
		s := openStore(t, demo)
		ingestAll(t, s, events, minute)
		if _, err := s.EvaluateWindow(ctx, windowID(t, s, minute), minute.Add(70*time.Second), fire(detect.UnusualActivity)); err != nil {
			t.Fatal(err)
		}
		return s
	}
	guestRead := read("guest-2", minute.Add(15*time.Second), "region-9", "success")
	guestRead.Operation = "GET /v1/guests/{id}"

	s := open(t, []ingest.Event{guestRead, read("failed", minute.Add(20*time.Second), "region-9", "failure")})
	got, ok, err := s.CaseSubject(ctx, 42)
	if err != nil || !ok || got != (CaseSubject{RequestRef: "req-guest-2", Operation: "GET /v1/guests/{id}"}) {
		t.Errorf("CaseSubject() = %+v, %v, %v; want the guest read", got, ok, err)
	}

	for name, events := range map[string][]ingest.Event{
		"no operation": {read("guest-2", minute.Add(15*time.Second), "region-9", "success")},
		"two reads":    {guestRead, read("thumb-2", minute.Add(20*time.Second), "region-9", "success")},
	} {
		s := open(t, events)
		if got, ok, err := s.CaseSubject(ctx, 42); err != nil || ok {
			t.Errorf("%s: CaseSubject() = %+v, %v, %v; want none", name, got, ok, err)
		}
	}
}
