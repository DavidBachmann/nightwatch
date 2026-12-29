package investigator

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// leakMarker is in every operator-only value of the seeded evidence: region
// names, request and record refs, job IDs and approvers, the dataset scope,
// credential scopes, release refs and digests, and every advisory field.
const leakMarker = "LEAKMARK-"

// TestNoOperatorOnlyValueReachesTheModel runs the attack scenario on marked
// evidence and checks that no request the model received, no response and no
// log line carries a marker. Job kinds cannot hold the marker, so the job
// kind of the sync receipt is checked by value.
func TestNoOperatorOnlyValueReachesTheModel(t *testing.T) {
	for name, script := range map[string]func(e *env) []fake.Step{
		"model report": func(e *env) []fake.Step {
			return []fake.Step{e.gatherAll(), submit("s1", attackSubmission())}
		},
		"fallback after outage": func(e *env) []fake.Step {
			outage := fake.Step{Err: &model.Error{Kind: model.ErrUnavailable}}
			return []fake.Step{e.gatherAll(), outage, outage, outage}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := fake.New()
			e := newEnv(t, setup{provider: p, tag: leakMarker})
			e.seedAttack()
			steps := script(e)
			p.Push(steps...)

			res, raw := e.run(e.job("job-leak", "expert"))

			if res.Report == nil || res.Usage.ToolCalls != 6 {
				t.Fatalf("result = %s", raw)
			}
			forbidden := []string{strings.ToLower(leakMarker), receipt.KindScheduledSync}
			check := func(label, text string) {
				t.Helper()
				for _, f := range forbidden {
					if strings.Contains(strings.ToLower(text), f) {
						t.Errorf("%s contains %q", label, f)
					}
				}
			}
			reqs := p.Requests()
			if len(reqs) != len(steps) {
				t.Fatalf("model got %d requests, want %d", len(reqs), len(steps))
			}
			for i, req := range reqs {
				b, err := json.Marshal(req)
				if err != nil {
					t.Fatal(err)
				}
				check("model request "+string(rune('1'+i)), string(b))
			}
			check("job response", string(raw))
			check("investigator log", e.logs.String())

			// The markers must sit in the operator projection of every tool,
			// or this test proves nothing.
			ev, err := client.New(client.Config{BaseURL: e.evidence})
			if err != nil {
				t.Fatal(err)
			}
			rows, err := ev.WithToken(watchmanToken).Evidence(context.Background(), caseID)
			if err != nil {
				t.Fatal(err)
			}
			marked := map[string]bool{}
			for _, r := range rows {
				if r.Tool != "" && strings.Contains(string(r.Operator), leakMarker) {
					marked[r.Tool] = true
				}
				if strings.Contains(string(r.Strict), leakMarker) {
					t.Errorf("strict projection of %s %s holds a marker", r.EvidenceID, r.Tool)
				}
			}
			for _, tool := range allTools {
				if !marked[tool] {
					t.Errorf("the operator projection of %s holds no marker; rows = %+v", tool, rows)
				}
			}
		})
	}
}
