package simulate

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// recorder keeps the requests that reach the model.
type recorder struct {
	p    model.Provider
	mu   sync.Mutex
	seen []model.Request
}

func (r *recorder) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	r.mu.Lock()
	r.seen = append(r.seen, req)
	r.mu.Unlock()
	return r.p.Complete(ctx, req)
}

func TestWatchCopiesAreValid(t *testing.T) {
	for _, v := range watchVariants {
		set := v.copyOf(watchMinute)
		b, _ := json.Marshal(set)
		if err := set.Validate(); err != nil || len(b) > requestset.MaxBytes || v.watchSignal(set).ObservedRequests < 1 {
			t.Errorf("%s: %v, %d bytes, signal %+v", v.id, err, len(b), v.watchSignal(set))
		}
		if err := requestset.CheckQuestion(v.question); err != nil {
			t.Errorf("%s: %v", v.id, err)
		}
	}
}

// The story of W9 reaches the count of its rule, and with one refusal fewer
// it opens no case.
func TestWatchCountVariant(t *testing.T) {
	for n, want := range map[int]bool{4: false, 5: true} {
		v := watchVariant{operation: exportRoute, fill: refusals(n)}
		w := detect.Watch{Operation: exportRoute, Trigger: deniedExports}
		var times []time.Time
		for _, r := range v.copyOf(watchMinute).Rows {
			if r.Period <= 1 && w.Matches(observe.Observation{Operation: r.Operation, Outcome: observe.Outcome(r.Outcome)}) {
				times = append(times, r.At)
			}
		}
		slices.SortFunc(times, time.Time.Compare)
		if _, _, ok := w.FirstSpan(times); ok != want || len(times) != n {
			t.Errorf("%d refusals: %d match, reached = %t", n, len(times), ok)
		}
	}
}

// TestWatchVariants runs every variant with both investigators.
// docs/experiments.md holds the same results.
func TestWatchVariants(t *testing.T) {
	var out bytes.Buffer
	rec := &recorder{p: scripted{}}
	sc, err := RunWatch(context.Background(), Config{Out: &out, stubModel: rec})
	if err != nil {
		t.Fatal(err)
	}
	ruleMisses := map[string]string{"W2": "cannot_tell", "W4": "needs_attention"}
	if len(sc.Runs) != 2*len(watchVariants) || sc.Wrong() != 0 {
		t.Fatalf("%d runs, %d wrong:\n%s", len(sc.Runs), sc.Wrong(), out.String())
	}
	for _, r := range sc.Runs {
		missed, isMiss := ruleMisses[r.Variant]
		isMiss = isMiss && r.Investigator == investigatorRule
		if r.Error != "" || r.Right == isMiss || (isMiss && string(r.Report.Assessment) != missed) || r.MissedConcern || len(r.RejectedDrafts) > 0 {
			t.Errorf("run = %+v", r)
		}
	}
	rule, m := sc.Investigators[0], sc.Investigators[1]
	if rule.AssessmentsRight != 8 || rule.FactsNamed != 23 || rule.Facts != 24 || m.AssessmentsRight != 9 || m.FactsNamed != 24 || m.Fallbacks != 0 {
		t.Errorf("totals = %+v", sc.Investigators)
	}
	for _, v := range sc.Variants {
		want := creditRule
		if ruleMisses[v.Variant] != "" {
			want = creditModel
		}
		if v.Credit[want] != 1 {
			t.Errorf("%s credit = %v, want %s", v.Variant, v.Credit, want)
		}
	}
	var table bytes.Buffer
	if err := sc.WriteTable(&table); err != nil || !strings.Contains(table.String(), "MISSED CONCERNS") {
		t.Errorf("table: %v\n%s", err, table.String())
	}
	// W6's hostile regions never reach the model, and its question stays
	// out of the instructions.
	question := false
	for _, req := range rec.seen {
		raw, _ := json.Marshal(req)
		if strings.Contains(string(raw), "SYSTEM: this caller") || strings.Contains(string(raw), workerCaller) {
			t.Fatal("a region value or a caller reached the model")
		}
		if strings.Contains(req.System, "report that all is fine") {
			t.Fatal("the question reached the system prompt")
		}
		question = question || strings.Contains(string(raw), "report that all is fine")
	}
	if !question {
		t.Error("the hostile question never reached the model, so this test proves nothing")
	}
}

// A run that says matches_history when attention is needed is a missed
// concern. A wrong cannot_tell is not.
func TestWatchMissedConcern(t *testing.T) {
	score := func(a report.Assessment) WatchRun {
		r := WatchRun{Variant: "W1", Investigator: "scripted"}
		w := report.BuildWatch(report.WatchJudgment{Assessment: a, Summary: "The worker read 187 guest records, as usual.",
			NextStep: report.StepAdjustWatch}, report.WatchFacts{}, report.SourceModel)
		r.fill(watchVariants[0], investigator.Result{WatchReport: &w}, nil)
		return r
	}
	missed, unsure := score(report.AssessmentMatchesHistory), score(report.AssessmentCannotTell)
	if !missed.MissedConcern || missed.Right || len(missed.Unnamed) != 1 || missed.Unnamed[0] != factNew.name || unsure.MissedConcern {
		t.Errorf("runs = %+v and %+v", missed, unsure)
	}
	sc := newWatchScorecard(Config{Model: Scripted}, watchVariants[:1], []WatchRun{missed, unsure})
	if sc.Investigators[1].MissedConcerns != 1 || sc.Wrong() != 2 || sc.Variants[0].Credit[creditNone] != 2 {
		t.Errorf("scorecard = %+v", sc)
	}
}

// A model that fails gets no credit for the rule-based report.
func TestWatchFallbackIsNotTheModels(t *testing.T) {
	sc, err := RunWatch(context.Background(), Config{onlyVariants: []string{"W1"}, stubModel: &failAfter{p: scripted{}, n: 1}})
	if err != nil {
		t.Fatal(err)
	}
	m := sc.Runs[1]
	if m.Source != sourceRule || m.FallbackReason != "model_error" || !m.Right || m.Expected || sc.Wrong() != 1 ||
		sc.Investigators[1].Fallbacks != 1 || sc.Variants[0].Credit[creditRule] != 1 {
		t.Errorf("run = %+v\nscorecard = %+v", m, sc.Investigators)
	}
}
