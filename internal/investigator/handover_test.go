package investigator

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// flowchartModel plays the owner's flowchart with report.FlowchartNext and
// submits the rule-based report over the results it read. It records every
// request as JSON.
type flowchartModel struct {
	signal Signal

	mu       sync.Mutex
	requests []string
}

func (m *flowchartModel) Complete(_ context.Context, req model.Request) (model.Response, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return model.Response{}, err
	}
	m.mu.Lock()
	m.requests = append(m.requests, string(raw))
	m.mu.Unlock()

	seen := readSeen(req)
	f := seenFacts(m.signal, seen)
	calls := func(c report.FlowchartCall) int {
		n := 0
		for _, r := range seen {
			var a jobRefArgs
			var w windowArgs
			switch {
			case r.tool != c.Tool:
			case c.Tool == toolJobActivity:
				if json.Unmarshal(r.args, &a) == nil && a.JobRef == c.JobRef {
					n++
				}
			case json.Unmarshal(r.args, &w) == nil && w.WindowStart.Equal(c.WindowStart) && w.WindowEnd.Equal(c.WindowEnd):
				n++
			}
		}
		return n
	}
	id := fmt.Sprintf("c%d", len(seen)+1)
	var tc model.ToolCall
	switch next, ok := report.FlowchartNext(f, calls); {
	case !ok:
		r := report.DeterministicAccess(f)
		tc = call(id, toolSubmitAccessReport, accessSubmission{Assessment: r.Assessment, Summary: r.Summary,
			Observations: r.Observations, Hypotheses: r.Hypotheses, Unknowns: r.Unknowns, MissingEvidence: r.MissingEvidence,
			RecommendedAction: r.RecommendedAction, Link: r.Link, JobActivity: r.JobActivity, Focus: r.Focus})
	case next.Tool == toolJobActivity:
		tc = call(id, next.Tool, jobRefArgs{JobRef: next.JobRef})
	default:
		tc = call(id, next.Tool, windowArgs{WindowStart: next.WindowStart.UTC(), WindowEnd: next.WindowEnd.UTC()})
	}
	return model.Response{ToolCalls: []model.ToolCall{tc}, StopReason: model.StopToolUse, Model: expertModel,
		Usage: model.Usage{InputTokens: 1000, OutputTokens: 200}}, nil
}

// handoverVariant is one variant of the handover experiment.
type handoverVariant struct {
	name  string
	story story
	// homeOnly keeps every request of the approved hour in the baseline
	// region; otherwise the jobs move to fly-ams at minute -18.
	homeOnly bool
	// handovers lists the minutes before the signal at which a handover
	// took effect.
	handovers []int
	// noGrant leaves ownership_history out of the grant.
	noGrant bool
}

// loadHour posts the credential's work in the approved hour and the change
// records of the variant. Owners and change refs start with tag.
func (e *env) loadHour(v handoverVariant) {
	e.t.Helper()
	var receipts []map[string]any
	for m := -60; m <= -2; m += 2 {
		region := "fly-iad"
		switch {
		case m > -21 && m < -18:
			continue
		case m >= -18 && !v.homeOnly:
			region = "fly-ams"
		}
		receipts = append(receipts, map[string]any{
			"request_ref": fmt.Sprintf("%sreq-hour-%d", e.tag, -m), "credential_ref": accessCredential, "integration_ref": "thumbnail-worker",
			"region_ref": region, "observed_at": e.minute.Add(time.Duration(m) * time.Minute), "outcome": "success",
			"record_refs": []string{e.tag + "upload-rec-hour"},
		})
	}
	e.postEvidence("/v1/receipts", receiptToken, map[string]any{"receipts": receipts})

	now := time.Now().UTC().Add(-time.Second)
	records := []receipt.ChangeRecord{{Kind: receipt.ChangeCheckpoint, ChangeRef: "chk-1", EffectiveAt: now}}
	for i, m := range v.handovers {
		records = append(records, receipt.ChangeRecord{Kind: receipt.ChangeHandover, ChangeRef: fmt.Sprintf("chg-%d", i+1),
			EffectiveAt: e.minute.Add(time.Duration(-m) * time.Minute), FromOwner: e.tag + "team-media", ToOwner: e.tag + "team-guests"})
	}
	for i, r := range records {
		r.Installation, r.Environment, r.CredentialRef, r.Sequence = e.tag+"nw-demo", "demo", accessCredential, int64(i+1)
		r.ChangeRef = e.tag + r.ChangeRef
		r.CoverageThrough, r.SignedAt = now, now
		env, err := receipt.SignChangeRecord(changesKey, r)
		if err != nil {
			e.t.Fatal(err)
		}
		e.postEvidence("/v1/changes", changesToken, env)
	}
}

// handoverJob is the access job of a variant.
func (e *env) handoverJob(jobID string, v handoverVariant) Job {
	e.t.Helper()
	job := e.accessJob(jobID)
	if v.noGrant {
		token, err := grant.Mint([]byte(grantKey), grant.Claims{
			CaseID: accessCaseID, Role: "investigator", Tools: []string{toolLinkRequest, toolJobActivity, toolCompareActivity},
			WindowStart: e.minute.Add(-time.Hour), WindowEnd: e.minute.Add(time.Minute),
			ExpiresAt: time.Now().Add(10 * time.Minute), JTI: "jti-" + jobID,
		})
		if err != nil {
			e.t.Fatal(err)
		}
		job.Grant = token
	}
	return job
}

// TestAccessHandoverExperiment runs the owner's flowchart as the model and
// the shipped fallback on the same variants. Only the change record, the
// grant or the read's region differs between them. The flowchart narrows
// the focus where a handover record exists or can rule one out; the
// fallback never calls ownership_history, so its focus stays
// missing_evidence. Every report passes the investigator's check.
func TestAccessHandoverExperiment(t *testing.T) {
	for _, c := range []struct {
		v              handoverVariant
		calls          []string
		focus          report.FocusKind
		review         int
		fallbackCalls  []string
		fallbackFocus  report.FocusKind
		fallbackReview int
	}{
		{handoverVariant{name: "no handover", story: storyNewRegion},
			[]string{"link_request:ok", "compare_activity:ok", "ownership_history:ok"}, report.FocusUnexplained, 61,
			[]string{"link_request:ok", "compare_activity:ok"}, report.FocusMissingEvidence, 61},
		{handoverVariant{name: "handover before the region change", story: storyNewRegion, handovers: []int{20}},
			[]string{"link_request:ok", "compare_activity:ok", "ownership_history:ok"}, report.FocusHandover, 21,
			[]string{"link_request:ok", "compare_activity:ok"}, report.FocusMissingEvidence, 61},
		{handoverVariant{name: "handover after the region change", story: storyNewRegion, handovers: []int{10}},
			[]string{"link_request:ok", "compare_activity:ok", "ownership_history:ok"}, report.FocusUnexplained, 61,
			[]string{"link_request:ok", "compare_activity:ok"}, report.FocusMissingEvidence, 61},
		{handoverVariant{name: "history not granted", story: storyNewRegion, handovers: []int{20}, noGrant: true},
			[]string{"link_request:ok", "compare_activity:ok", "ownership_history:denied"}, report.FocusMissingEvidence, 61,
			[]string{"link_request:ok", "compare_activity:ok"}, report.FocusMissingEvidence, 61},
		{handoverVariant{name: "no new region", story: storyNoGateway, homeOnly: true, handovers: []int{20}},
			[]string{"link_request:ok", "compare_activity:ok"}, report.FocusMissingEvidence, 61,
			[]string{"link_request:ok", "compare_activity:ok"}, report.FocusMissingEvidence, 61},
		{handoverVariant{name: "linked", story: storyLinked, handovers: []int{20}},
			[]string{"link_request:ok", "job_activity:ok"}, report.FocusJobScope, 61,
			[]string{"link_request:ok", "job_activity:ok"}, report.FocusJobScope, 61},
	} {
		t.Run(c.v.name, func(t *testing.T) {
			m := &flowchartModel{}
			e, _ := newAccessEnv(t, m, "", c.v.story)
			m.signal = e.accessSignal()
			e.loadHour(c.v)
			res, raw := e.run(e.handoverJob("job-flowchart", c.v))
			r := res.AccessReport
			if res.Status != StatusReported || r == nil || r.Source != report.SourceModel {
				t.Fatalf("flowchart result = %s", raw)
			}
			if got := evidenceCalls(res); !slices.Equal(got, c.calls) {
				t.Errorf("flowchart calls = %v, want %v", got, c.calls)
			}
			if r.Focus.Kind != c.focus || r.Focus.ReviewMinutes() != c.review {
				t.Errorf("flowchart focus = %+v (%d minutes), want %s for %d minutes", r.Focus, r.Focus.ReviewMinutes(), c.focus, c.review)
			}
			if c.focus == report.FocusHandover && r.Focus.ChangeRef != "H1" {
				t.Errorf("handover focus names %q, want H1", r.Focus.ChangeRef)
			}

			fb, _ := newAccessEnv(t, nil, "", c.v.story)
			fb.loadHour(c.v)
			fres, fraw := fb.run(fb.handoverJob("job-fallback", c.v))
			fr := fres.AccessReport
			if fr == nil || fr.Source != report.SourceDeterministic || fr.Assessment != r.Assessment ||
				fr.RecommendedAction.Type != r.RecommendedAction.Type {
				t.Fatalf("fallback result = %s", fraw)
			}
			if got := evidenceCalls(fres); !slices.Equal(got, c.fallbackCalls) {
				t.Errorf("fallback calls = %v, want %v", got, c.fallbackCalls)
			}
			if fr.Focus.Kind != c.fallbackFocus || fr.Focus.ReviewMinutes() != c.fallbackReview {
				t.Errorf("fallback focus = %+v, want %s for %d minutes", fr.Focus, c.fallbackFocus, c.fallbackReview)
			}
		})
	}
}

// TestNoHandoverValueReachesTheModel puts a marker in every owner and
// change ref. No model request, job response or log line may hold one, and
// no region name reaches the model: only refs such as H1, P1 and R1 do.
func TestNoHandoverValueReachesTheModel(t *testing.T) {
	m := &flowchartModel{}
	e, _ := newAccessEnv(t, m, leakMarker, storyNewRegion)
	m.signal = e.accessSignal()
	v := handoverVariant{story: storyNewRegion, handovers: []int{20}}
	e.loadHour(v)
	res, raw := e.run(e.handoverJob("job-leak-handover", v))
	if res.AccessReport == nil || res.AccessReport.Focus.Kind != report.FocusHandover {
		t.Fatalf("result = %s", raw)
	}
	m.mu.Lock()
	reqs := slices.Clone(m.requests)
	m.mu.Unlock()
	check := func(label, text string) {
		t.Helper()
		for _, leak := range []string{strings.ToLower(leakMarker), "fly-ams", "fly-iad", "team-"} {
			if strings.Contains(strings.ToLower(text), leak) {
				t.Errorf("%s holds %q", label, leak)
			}
		}
	}
	for i, r := range reqs {
		check(fmt.Sprintf("model request %d", i+1), r)
	}
	if !strings.Contains(reqs[len(reqs)-1], `"handover_ref":"H1"`) || !strings.Contains(reqs[len(reqs)-1], `"to_owner_ref":"P2"`) {
		t.Error("the model never saw the handover refs, so this test proves nothing")
	}
	check("job response", string(raw))
	check("investigator log", e.logs.String())

	ev, err := client.New(client.Config{BaseURL: e.evidence})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ev.WithToken(watchmanToken).Evidence(context.Background(), accessCaseID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rows, func(r client.OperatorEvidence) bool {
		return r.Tool == toolOwnershipHistory && strings.Contains(string(r.Operator), leakMarker+"team-guests")
	}) {
		t.Error("the operator projection of ownership_history holds no marker")
	}
}

// TestHistoryViewKeepsOnlyRefs feeds the ownership_history view values that
// are not opaque refs, and a field that the view does not name. The view
// drops them.
func TestHistoryViewKeepsOnlyRefs(t *testing.T) {
	v, ok := dataView(toolOwnershipHistory, json.RawMessage(`{"handovers":1,"entries":[{"handover_ref":"chg-7",
		"at":"2026-12-27T03:21:00Z","from_owner_ref":"team-media","to_owner_ref":"P2","change_ref":"chg-7"}]}`))
	b, _ := json.Marshal(v)
	if !ok || strings.Contains(string(b), "chg-7") || strings.Contains(string(b), "team-media") || !strings.Contains(string(b), `"to_owner_ref":"P2"`) {
		t.Errorf("history view = %s", b)
	}
	v, ok = dataView(toolCompareActivity, json.RawMessage(`{"observed_requests":3,"new_region_refs":["fly-ams","R1"],
		"first_new_region_at":"2026-12-27T03:23:00Z","regions":[{"region":"fly-ams"}]}`))
	b, _ = json.Marshal(v)
	if !ok || strings.Contains(string(b), "fly-ams") || !strings.Contains(string(b), `"first_new_region_at":"2026-12-27T03:23:00Z"`) {
		t.Errorf("activity view = %s", b)
	}
}
