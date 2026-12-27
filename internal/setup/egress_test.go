package setup

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

const (
	investigatorRules = `[{"action":"allow","domain":"sprite.internal"},{"action":"allow","domain":"nightwatch-evidence.internal"},{"action":"deny","domain":"*"}]`
	notifierRules     = `[{"action":"allow","domain":"sprite.internal"},{"action":"deny","domain":"*"}]`
)

// policyJSON returns the rules that the fake holds for a Sprite.
func policyJSON(h *harness, sprite string) string {
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	b, _ := json.Marshal(h.api.policies[sprite])
	return string(b)
}

func setPolicy(h *harness, sprite, rules string) {
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	var v []any
	if err := json.Unmarshal([]byte(rules), &v); err != nil {
		h.t.Fatal(err)
	}
	h.api.policies[sprite] = v
}

func parseRules(t *testing.T, rules string) []doctor.EgressRule {
	t.Helper()
	var out []doctor.EgressRule
	if err := json.Unmarshal([]byte(rules), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// recorded reports whether the state file names rules as setup's own for
// the Sprite.
func recorded(t *testing.T, h *harness, sprite, rules string) bool {
	t.Helper()
	state, err := loadState(h.repo)
	if err != nil {
		t.Fatal(err)
	}
	want := parseRules(t, rules)
	return slices.ContainsFunc(state.Egress[sprite], func(o []doctor.EgressRule) bool { return doctor.SameEgressRules(o, want) })
}

// existingSprites gives the fake both Sprites, as an earlier setup run
// leaves them, so the plan reads their policies.
func existingSprites(h *harness) {
	for name, label := range map[string]string{"nightwatch-investigator": LabelInvestigator, "nightwatch-notifier": LabelNotifier} {
		h.api.sprites[name] = &Sprite{Name: name, URL: "https://" + name + "-abcd.sprites.app", Labels: []string{label},
			URLSettings: urlSettings{Auth: "sprite"}, Status: "running"}
	}
}

func planLine(out, prefix string) string {
	for _, l := range planSection(out) {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

func withConnectors(h *harness) *harness {
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	return h
}

var yes = Options{Yes: true, Email: "ops@nightwatch.test"}

func TestEgressPolicyPlanApplyAndNoOp(t *testing.T) {
	h := withConnectors(newHarness(t))
	// The API echoes empty fields that setup never sent. They must not make
	// the next run see a policy that setup did not write.
	h.api.storePolicy = func(rules []any) []any {
		for _, r := range rules {
			r.(map[string]any)["methods"] = []any{}
			r.(map[string]any)["paths"] = nil
		}
		return rules
	}
	out, err := h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	want := "create  egress policy on nightwatch-investigator: deny every domain except sprite.internal and nightwatch-evidence.internal"
	if l := planLine(out, "create  egress policy on nightwatch-investigator"); l != want {
		t.Errorf("plan line = %q, want %q", l, want)
	}
	if !strings.Contains(out, "set the egress policy of nightwatch-notifier: deny every domain except sprite.internal\n") {
		t.Errorf("output lacks the apply line:\n%s", out)
	}
	if !recorded(t, h, "nightwatch-investigator", investigatorRules) || !recorded(t, h, "nightwatch-notifier", notifierRules) {
		t.Error("the state does not record the rules that setup wrote")
	}

	// The notifier loses its policy. The next run plans one create, with
	// the restart warning, writes it, and wakes the Sprite.
	h.api.mu.Lock()
	delete(h.api.policies, "nightwatch-notifier")
	h.api.mu.Unlock()
	before := len(h.fly.mutations())
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	want = "create  egress policy on nightwatch-notifier: deny every domain except sprite.internal; the first rules restart the Sprite"
	if l := planLine(out, "create  egress policy on nightwatch-notifier"); l != want {
		t.Errorf("plan line = %q, want %q", l, want)
	}
	if l := planLine(out, "exists  egress policy on nightwatch-investigator"); l != "exists  egress policy on nightwatch-investigator: only sprite.internal and nightwatch-evidence.internal" {
		t.Errorf("plan line = %q", l)
	}
	wantChanges := []string{"api set egress policy nightwatch-notifier " + notifierRules, "sprites exec nightwatch-notifier true"}
	if got := h.fly.mutations()[before:]; !slices.Equal(got, wantChanges) {
		t.Errorf("second run changed %q, want %q", got, wantChanges)
	}

	// A third run finds the right policies and writes nothing.
	before = len(h.fly.mutations())
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("third run: %v\n%s", err, out)
	}
	if got := h.fly.mutations()[before:]; len(got) != 0 {
		t.Errorf("third run changed %q", got)
	}
	if !strings.Contains(out, "Everything exists. Nothing to change.") {
		t.Errorf("third run:\n%s", out)
	}
}

func TestForeignEgressPolicyStops(t *testing.T) {
	t.Run("before the first run", func(t *testing.T) {
		h := newHarness(t)
		existingSprites(h)
		setPolicy(h, "nightwatch-investigator", `[{"include":"defaults"}]`)
		out, err := h.run(context.Background(), yes, Auto{})
		if err == nil {
			t.Fatalf("setup accepted a foreign egress policy:\n%s", out)
		}
		for _, want := range []string{
			"stop    egress policy on nightwatch-investigator: see below",
			"the Sprite nightwatch-investigator already has an egress policy that setup did not write: [{\"include\":\"defaults\"}]",
			"fly sprites network-policy reset -o personal nightwatch-investigator",
			"That restarts the Sprite from its files, ends its sessions and asks first.",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
		if m := h.fly.mutations(); len(m) != 0 {
			t.Errorf("setup changed something: %q", m)
		}
		if got := policyJSON(h, "nightwatch-investigator"); got != `[{"include":"defaults"}]` {
			t.Errorf("policy = %s", got)
		}
	})
	t.Run("after a deployment", func(t *testing.T) {
		h := deployed(t)
		setPolicy(h, "nightwatch-notifier", `[{"domain":"sprite.internal","action":"allow"},{"domain":"api.resend.com","action":"allow"}]`)
		before := len(h.fly.mutations())
		out, err := h.run(context.Background(), yes, Auto{})
		if err == nil || !strings.Contains(out, "egress policy that setup did not write") {
			t.Fatalf("err = %v\n%s", err, out)
		}
		if got := h.fly.mutations()[before:]; len(got) != 0 {
			t.Errorf("setup changed something: %q", got)
		}
	})
	t.Run("an unreadable policy", func(t *testing.T) {
		h := newHarness(t)
		existingSprites(h)
		h.api.policyStatus = 503
		out, err := h.run(context.Background(), yes, Auto{})
		if err == nil || !strings.Contains(out, "cannot read the egress policy of the Sprite nightwatch-investigator") {
			t.Fatalf("err = %v\n%s", err, out)
		}
		if m := h.fly.mutations(); len(m) != 0 {
			t.Errorf("setup changed something: %q", m)
		}
	})
}

func TestEgressPolicyReplacesItsOwnOlderRules(t *testing.T) {
	h := deployed(t)
	const older = `[{"domain":"*","action":"deny"}]`
	setPolicy(h, "nightwatch-investigator", older)
	state, err := loadState(h.repo)
	if err != nil {
		t.Fatal(err)
	}
	state.Egress["nightwatch-investigator"] = [][]doctor.EgressRule{parseRules(t, older)}
	if err := state.save(h.repo); err != nil {
		t.Fatal(err)
	}

	before := len(h.fly.mutations())
	out, err := h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "change  egress policy on nightwatch-investigator: replace the rules that setup wrote before: deny every domain except sprite.internal and nightwatch-evidence.internal"
	if l := planLine(out, "change  egress policy"); l != want {
		t.Errorf("plan line = %q, want %q", l, want)
	}
	wantChanges := []string{"api set egress policy nightwatch-investigator " + investigatorRules, "sprites exec nightwatch-investigator true"}
	if got := h.fly.mutations()[before:]; !slices.Equal(got, wantChanges) {
		t.Errorf("changes = %q, want %q", got, wantChanges)
	}
	if !recorded(t, h, "nightwatch-investigator", investigatorRules) || !recorded(t, h, "nightwatch-investigator", older) {
		t.Error("the state lost a rule set")
	}
}

func TestEgressPolicySetDuringTheRunStops(t *testing.T) {
	h := withConnectors(newHarness(t))
	// The plan found no Sprites, so the first read is the one right before
	// the write. Someone sets a policy just then.
	h.api.onPolicyRead = func(n int, s *fakeSprites) {
		if n == 1 {
			s.policies["nightwatch-investigator"] = []any{map[string]any{"include": "ai-apis"}}
		}
	}
	out, err := h.run(context.Background(), yes, Auto{})
	if err == nil || !strings.Contains(err.Error(), "egress policy that setup did not write") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if n := countPrefix(h.ev.all(), "api set egress policy"); n != 0 {
		t.Errorf("setup wrote %d egress policies", n)
	}
}

// TestEgressPolicyThatTheAPIChangesStops covers an API that stores the rules
// in another form. Setup says so, and keeps saying so on later runs instead
// of calling the result someone else's policy.
func TestEgressPolicyThatTheAPIChangesStops(t *testing.T) {
	h := withConnectors(newHarness(t))
	h.api.storePolicy = func(rules []any) []any { return rules[1:] }
	accurate := "the Sprites API accepted the egress policy of nightwatch-investigator, but it now holds " +
		`[{"action":"allow","domain":"nightwatch-evidence.internal"},{"action":"deny","domain":"*"}]`
	out, err := h.run(context.Background(), yes, Auto{})
	if err == nil || !strings.Contains(err.Error(), accurate) {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if n := countPrefix(h.ev.all(), "api set egress policy nightwatch-notifier"); n != 0 {
		t.Error("setup went on after the failed read-back")
	}
	stored := `[{"action":"allow","domain":"nightwatch-evidence.internal"},{"action":"deny","domain":"*"}]`
	if !recorded(t, h, "nightwatch-investigator", investigatorRules) || !recorded(t, h, "nightwatch-investigator", stored) {
		t.Error("the state does not record both the sent rules and the stored rules")
	}

	out, err = h.run(context.Background(), yes, Auto{})
	if err == nil || !strings.Contains(err.Error(), accurate) || strings.Contains(out, "did not write") {
		t.Fatalf("second run: err = %v\n%s", err, out)
	}
	if l := planLine(out, "change  egress policy on nightwatch-investigator"); l == "" {
		t.Errorf("the second run does not plan a change:\n%s", out)
	}

	h.api.storePolicy = nil
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("third run, with the API fixed: %v\n%s", err, out)
	}
	if got := policyJSON(h, "nightwatch-investigator"); got != investigatorRules {
		t.Errorf("policy = %s", got)
	}
}

func TestEgressPolicyRecordSurvivesAFailedReadBack(t *testing.T) {
	h := withConnectors(newHarness(t))
	// Read 1 comes right before the write, read 2 is the read-back.
	h.api.onPolicyRead = func(n int, s *fakeSprites) {
		s.policyStatus = 0
		if n == 2 {
			s.policyStatus = 503
		}
	}
	out, err := h.run(context.Background(), yes, Auto{})
	if err == nil || !strings.Contains(err.Error(), "cannot read it back") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if !recorded(t, h, "nightwatch-investigator", investigatorRules) {
		t.Error("the state does not record the rules that setup sent")
	}
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	if l := planLine(out, "exists  egress policy on nightwatch-investigator"); l == "" {
		t.Errorf("the second run does not see its own policy:\n%s", out)
	}
	if n := countPrefix(h.ev.all(), "api set egress policy nightwatch-investigator"); n != 1 {
		t.Errorf("setup wrote the investigator's policy %d times, want once", n)
	}
}

func TestEgressPolicyRecordedWhenItExists(t *testing.T) {
	h := deployed(t)
	state, err := loadState(h.repo)
	if err != nil {
		t.Fatal(err)
	}
	state.Egress = nil
	if err := state.save(h.repo); err != nil {
		t.Fatal(err)
	}
	before := len(h.fly.mutations())
	out, err := h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := h.fly.mutations()[before:]; len(got) != 0 {
		t.Errorf("setup changed %q", got)
	}
	if !recorded(t, h, "nightwatch-investigator", investigatorRules) || !recorded(t, h, "nightwatch-notifier", notifierRules) {
		t.Error("an exists plan did not record the rules")
	}
}

// The live API cold-restarts a Sprite on its first rules, and the policy
// route answers 503 sprite_unavailable until the Sprite runs again. Setup
// must wait for the Sprite before it reads the policy back.
func TestEgressReadBackWaitsForTheRestart(t *testing.T) {
	h := withConnectors(newHarness(t))
	existingSprites(h)
	h.api.restartOnFirstRules = true
	out, err := h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	assertOrder(t, h.ev.all(), []string{
		"api set egress policy nightwatch-investigator",
		"sprites exec nightwatch-investigator true",
		"api set egress policy nightwatch-notifier",
		"sprites exec nightwatch-notifier true",
	})
	if !strings.Contains(out, "set the egress policy of nightwatch-investigator") {
		t.Errorf("no confirmation of the investigator's policy:\n%s", out)
	}
}

func TestEgressPolicyWaitsForTheSprite(t *testing.T) {
	h := withConnectors(newHarness(t))
	existingSprites(h)
	h.api.sprites["nightwatch-investigator"].Status = "cold"
	out, err := h.run(context.Background(), yes, Auto{})
	if err == nil || !strings.Contains(err.Error(), "the Sprite nightwatch-investigator did not run again within 1m30s after its egress policy changed (its status is cold)") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if n := countPrefix(h.ev.all(), "sprites exec nightwatch-investigator true"); n != wakeTries {
		t.Errorf("woke the Sprite %d times, want %d", n, wakeTries)
	}
	if n := countPrefix(h.ev.all(), "sprites push"); n != 0 {
		t.Errorf("setup pushed %d files to a Sprite that is not running", n)
	}

	// Once the Sprite runs, the next run finds its own policy and goes on.
	h.api.sprites["nightwatch-investigator"].Status = "running"
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	if l := planLine(out, "exists  egress policy on nightwatch-investigator"); l == "" {
		t.Errorf("plan:\n%s", out)
	}
}
