package setup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Without job receipts, the evidence config has no scheduler, and the sync
// job's config has no signing key and no evidence service to post to.
func TestRenderWithoutJobReceipts(t *testing.T) {
	repo := testRepo(t)
	for _, receipts := range []bool{true, false} {
		v := testRenderValues(true)
		v.jobReceipts = receipts
		out, err := renderConfigs(repo, v)
		if err != nil {
			t.Fatal(err)
		}
		var evidence, sync map[string]any
		if err := json.Unmarshal(out["evidence"], &evidence); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(out["demo-sync"], &sync); err != nil {
			t.Fatal(err)
		}
		_, scheduler := evidence["scheduler"]
		_, key := sync["scheduler_key_env"]
		_, post := sync["evidence"]
		if scheduler != receipts || key != receipts || post != receipts {
			t.Errorf("job receipts %v: evidence scheduler %v, sync key %v, sync evidence %v; want all %v",
				receipts, scheduler, key, post, receipts)
		}
	}
}

// A run without the demo connects no job source. With the demo, job
// receipts stay on unless the flag turns them off, and a rerun keeps that
// choice.
func TestJobReceiptsChoice(t *testing.T) {
	scheduler := func(h *harness) bool {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(h.repo, "deploy", "generated", "evidence.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		_, ok := doc["scheduler"]
		return ok
	}
	run := func(h *harness, o Options) {
		t.Helper()
		o.Yes, o.Email = true, "ops@nightwatch.test"
		o.ExpertModel, o.GuardModel = "deepseek/deepseek-v4.1-flash-1214", "deepseek/deepseek-v4.1-flash-1214"
		if out, err := h.run(context.Background(), o, Auto{}); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	newRun := func() *harness {
		h := newHarness(t)
		h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
		h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
		return h
	}

	h := newRun()
	run(h, Options{})
	if scheduler(h) {
		t.Error("a run without the demo connects a scheduler")
	}

	h = newRun()
	run(h, Options{Demo: new(true)})
	if !scheduler(h) {
		t.Error("a demo run without the flag has no scheduler")
	}
	run(h, Options{JobReceipts: new(false)})
	if scheduler(h) {
		t.Error("-job-receipts=false kept the scheduler")
	}
	run(h, Options{})
	if scheduler(h) {
		t.Error("a rerun without the flag lost the earlier choice")
	}
	run(h, Options{JobReceipts: new(true)})
	if !scheduler(h) {
		t.Error("-job-receipts did not bring the scheduler back")
	}
}
