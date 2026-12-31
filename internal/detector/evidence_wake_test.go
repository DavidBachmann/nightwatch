package detector

import (
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

// sleepyEvidence puts a Fly proxy in front of the evidence stub. While the
// service sleeps, a health check starts it and gets 503 once; every other
// request to a sleeping service fails.
type sleepyEvidence struct {
	next http.Handler

	mu     sync.Mutex
	asleep bool
	wakes  int
	missed []string
}

func sleepEvidence(h *harness) *sleepyEvidence {
	s := &sleepyEvidence{next: h.evidence.srv.Config.Handler, asleep: true}
	h.evidence.srv.Config.Handler = s
	return s
}

func (s *sleepyEvidence) sleep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asleep = true
}

func (s *sleepyEvidence) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	asleep, health := s.asleep, r.URL.Path == "/healthz"
	switch {
	case asleep && health:
		s.asleep = false
		s.wakes++
	case asleep:
		s.missed = append(s.missed, r.Method+" "+r.URL.Path)
	}
	s.mu.Unlock()
	switch {
	case asleep:
		w.WriteHeader(http.StatusServiceUnavailable)
	case health:
		w.Write([]byte(`{"status":"ok"}`))
	default:
		s.next.ServeHTTP(w, r)
	}
}

// The evidence service sleeps before the case and again during the long
// investigation. The detector starts it both times, so the case keeps its
// investigation on the first attempt and its report is checked.
func TestAnInvestigationSurvivesASleepingEvidenceService(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	s := sleepEvidence(h)
	reply := answer(modelAnswer("reported", attackReport()))
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		s.sleep()
		reply(n, job, w, r)
	})
	h.clock.Advance(time.Second)
	h.dispatch()

	j := h.record(42).Jobs[0]
	if j.Status != cases.JobDone || j.Attempts != 1 || j.Result == nil || j.Result.Verification != cases.Verified {
		t.Errorf("job = %+v, want a verified result from attempt 1", j)
	}
	if s.wakes != 2 || len(s.missed) != 0 {
		t.Errorf("wakes = %d, requests to the sleeping service = %q; want 2 and none", s.wakes, s.missed)
	}
}

// A sleeping evidence service does not release a held page early, as a
// failed signal does.
func TestAHeldPageSurvivesASleepingEvidenceService(t *testing.T) {
	h := heldHarness(t, false)
	h.evidence.setRows(demoRows(false))
	s := sleepEvidence(h)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	h.requireNoPageSent("after the evidence service started")
	if rec := h.record(42); rec.DetectionCheck == nil || rec.DetectionCheck.Status != statusOK || len(h.investigator.received()) != 1 {
		t.Errorf("detection check = %+v, investigator calls = %d; want an answered check and one call",
			rec.DetectionCheck, len(h.investigator.received()))
	}
	if s.wakes != 1 || len(s.missed) != 0 {
		t.Errorf("wakes = %d, requests to the sleeping service = %q; want 1 and none", s.wakes, s.missed)
	}
}
