package evidence

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

func questionSignal() signalJSON {
	sg := watchSignal(watchCaller)
	sg.Code = signalQuestion
	return sg
}

func questionSet() requestset.Set {
	s := watchSet(watchCaller)
	s.Question = true
	for i := range s.Rows {
		s.Rows[i].Records, s.Rows[i].Region = nil, "fra"
	}
	s.Periods = append(s.Periods, requestset.Period{Start: demoMinute.Add(time.Minute), End: demoMinute.Add(2 * time.Minute), Coverage: requestset.Complete})
	return s
}

// A question is a case of its own with its own kind of copy, which can be
// larger than the one of a watch and goes away after an hour.
func TestQuestionSet(t *testing.T) {
	h := newHarness(t)
	const first, second = "NW-70-Q1-1", "NW-70-Q1-2"
	h.watchedCase(watchCaller)
	for _, id := range []string{first, second} {
		if got := h.postSignal(id, questionSignal()); got != "E1" {
			t.Fatalf("signal = %s", got)
		}
	}
	for name, tc := range map[string]struct {
		id  string
		set requestset.Set
	}{"the copy of a watch": {first, watchSet(watchCaller)}, "a question's copy for a watch": {watchCase, questionSet()}} {
		if status, body := h.putSet(tc.id, tc.set); status != http.StatusUnprocessableEntity || !strings.Contains(body, codeCaseNotWatch) {
			t.Errorf("%s = %d %s", name, status, body)
		}
	}

	big := questionSet()
	for i := len(big.Rows); i < requestset.MaxQuestionRows; i++ {
		row := big.Rows[0]
		row.Tenant = strings.Repeat("t", 80)
		big.Rows = append(big.Rows, row)
	}
	big.Periods[0].Total, big.Periods[0].Watched = len(big.Rows), len(big.Rows)
	if status, body := h.putSet(first, big); status != http.StatusNoContent {
		t.Fatalf("a big set = %d %s", status, body)
	}

	token := h.watchGrant(first)
	args := map[string]any{"group_by": "rows", "filter": map[string]any{"region": "fra"}}
	if res := h.tool(token, first, toolComparePeriods, args); res.Status != statusDenied || res.ErrorCode != codeWindowOutsideGrant {
		t.Errorf("a grant that ends before the copy = %s", res.Raw)
	}

	h.clock.Advance(questionSetKept + time.Second)
	if status, body := h.putSet(second, questionSet()); status != http.StatusNoContent {
		t.Fatalf("the next set = %d %s", status, body)
	}
	var kept string
	if err := h.svc.store.read.QueryRow(`SELECT group_concat(case_id) FROM question_sets`).Scan(&kept); err != nil || kept != second {
		t.Errorf("kept copies = %q, %v", kept, err)
	}
	if status, _ := h.putSet(watchCase, watchSet(watchCaller)); status != http.StatusNoContent {
		t.Error("the copy of the watch case is gone")
	}
}

func TestQuestionSignal(t *testing.T) {
	h := newHarness(t)
	for name, edit := range map[string]func(*signalJSON){
		"no key":        func(s *signalJSON) { s.CredentialRef = "" },
		"a rule":        func(s *signalJSON) { s.Rule = requestset.Trigger{Count: 2, Within: 5} },
		"a long window": func(s *signalJSON) { s.WindowStart = s.WindowEnd.Add(-maxQuestionWindow - time.Minute) },
		"no operation":  func(s *signalJSON) { s.Operation = "" },
	} {
		sg := questionSignal()
		edit(&sg)
		if status, body := h.do("POST", "/v1/cases/NW-71/signals", testDetectorToken, sg); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s, want 422", name, status, body)
		}
	}
}
