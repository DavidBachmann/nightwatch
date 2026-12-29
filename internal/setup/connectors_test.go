package setup

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

var ntf = connectorRole{display: "Resend", query: "resend", providers: []string{"resend"},
	sprite: spriteRole{"notifier", "nw-notifier", LabelNotifier}}

func TestClassifyConnector(t *testing.T) {
	tests := []struct {
		name string
		body string
		want connectorVerdict
		says string
	}{
		{"none", `{"connections": []}`, connectorMissing, ""},
		{"someone else's", `{"connections": [{"id": "c1", "provider": "resend", "access_policy": {"sprite_labels": ["other"]}}]}`, connectorMissing, ""},
		{"another provider", `{"connections": [{"id": "c1", "provider": "slack_bot", "access_policy": {"sprite_labels": ["nightwatch-notifier"]}}]}`, connectorMissing, ""},
		{"no policy", `{"connections": [{"id": "c1", "provider": "resend"}]}`, connectorMissing, ""},
		{"exact label", `{"connections": [{"id": "c1", "provider": "resend", "access_policy": {"sprite_labels": ["nightwatch-notifier"]}}]}`, connectorExact, ""},
		{"dashboard prefix", `{"connections": [{"id": "c1", "provider": "resend", "sprite_count": 1, "access_policy": {"name_prefix": "nw-notifier"}}]}`, connectorPrefix, ""},
		{"dashboard prefix that two Sprites match", `{"connections": [{"id": "c1", "provider": "resend", "sprite_count": 2, "access_policy": {"name_prefix": "nw-notifier"}}]}`, connectorWrong,
			"2 Sprites match it, not 1. Another Sprite can use the key"},
		{"dashboard prefix that no Sprite matches", `{"connections": [{"id": "c1", "provider": "resend", "sprite_count": 0, "access_policy": {"name_prefix": "nw-notifier"}}]}`, connectorWrong,
			"0 Sprites match it, not 1"},
		{"dashboard prefix without a count", `{"connections": [{"id": "c1", "provider": "resend", "access_policy": {"name_prefix": "nw-notifier"}}]}`, connectorWrong,
			"did not say how many Sprites"},
		{"allow all", `{"connections": [{"id": "c1", "provider": "resend", "access_policy": {"allow_all": true}}]}`, connectorWrong,
			"allows every Sprite in the organization"},
		{"short prefix", `{"connections": [{"id": "c1", "provider": "resend", "access_policy": {"name_prefix": "nw-"}}]}`, connectorWrong,
			`uses the name prefix "nw-", which must be exactly "nw-notifier"`},
		{"extra label", `{"connections": [{"id": "c1", "provider": "resend", "access_policy": {"sprite_labels": ["nightwatch-notifier", "team"]}}]}`, connectorMissing, ""},
		{"label and prefix", `{"connections": [{"id": "c1", "provider": "resend", "access_policy": {"name_prefix": "nw-", "sprite_labels": ["nightwatch-notifier"]}}]}`, connectorWrong,
			`uses the name prefix "nw-"`},
		{"two connections", `{"connections": [{"id": "c1", "provider": "resend", "access_policy": {"sprite_labels": ["nightwatch-notifier"]}},
			{"id": "c2", "provider": "resend", "access_policy": {"name_prefix": "nw-notifier"}}]}`, connectorWrong, "2 Resend connections admit nw-notifier (c1, c2)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, _, why := classifyConnector(listFrom(t, tt.body), ntf, []string{LabelNotifier}, 1)
			if v != tt.want {
				t.Fatalf("verdict = %d, want %d (%s)", v, tt.want, why)
			}
			if !strings.Contains(why, tt.says) {
				t.Errorf("why = %q, want %q", why, tt.says)
			}
		})
	}
}

// Before setup creates its Sprite, a name prefix equal to the Sprite's name
// may match no Sprite. One match is another Sprite's.
func TestClassifyPrefixBeforeTheSpriteExists(t *testing.T) {
	body := func(n int) string {
		return fmt.Sprintf(`{"connections": [{"id": "c1", "provider": "resend", "sprite_count": %d, "access_policy": {"name_prefix": "nw-notifier"}}]}`, n)
	}
	if v, _, why := classifyConnector(listFrom(t, body(0)), ntf, []string{LabelNotifier}, 0); v != connectorPrefix {
		t.Errorf("count 0: verdict %d (%s), want the switch", v, why)
	}
	if v, _, why := classifyConnector(listFrom(t, body(1)), ntf, []string{LabelNotifier}, 0); v != connectorWrong || !strings.Contains(why, "1 Sprites match it, not 0") {
		t.Errorf("count 1: verdict %d (%s), want a refusal", v, why)
	}
}

// The plan runs before setup creates its Sprite, so another Sprite whose
// name starts with the prefix looks like the only match. The switch must
// wait until that Sprite is gone, or it cuts the Sprite off.
func TestLabelSwitchSparesAnotherSprite(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_openrouter", "openrouter", map[string]any{"name_prefix": "nightwatch-investigator"})
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.sprites["nightwatch-investigator-old"] = &Sprite{Name: "nightwatch-investigator-old"}
	h.api.onList = func(n int, s *fakeSprites) {
		if n == 4 {
			delete(s.sprites, "nightwatch-investigator-old")
			s.ev.add("operator deletes nightwatch-investigator-old")
		}
	}
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "2 Sprites match it, not 1") {
		t.Errorf("no refusal while two Sprites matched:\n%s", out)
	}
	assertOrder(t, h.ev.all(), []string{
		"operator deletes nightwatch-investigator-old",
		`api patch connection conn_openrouter {"access_policy":{"sprite_labels":["nightwatch-investigator"]}}`,
	})
}

// A connector that appears with the wrong policy is rejected and
// explained, once, and setup keeps waiting until the operator fixes it.
func TestWrongConnectorPolicyIsRejected(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.onList = func(n int, s *fakeSprites) {
		switch n {
		case 3:
			s.addConn("conn_resend", "resend", map[string]any{"allow_all": true})
		case 6:
			for _, c := range s.conns {
				if c["id"] == "conn_resend" {
					c["access_policy"] = labels(LabelNotifier)
				}
			}
		}
	}
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "rejected: the Resend connection conn_resend allows every Sprite in the organization; give it access for nightwatch-notifier only. " +
		"Fix it in the Sprites dashboard; setup checks again every 5 seconds."
	if strings.Count(out, want) != 1 {
		t.Errorf("want the rejection once:\n%s", out)
	}
	if !strings.Contains(out, "the Resend connection conn_resend admits only Sprites with the label nightwatch-notifier") {
		t.Errorf("output:\n%s", out)
	}
	for _, e := range h.ev.all() {
		if strings.HasPrefix(e, "api patch connection") {
			t.Errorf("setup changed a connector that allows every Sprite: %s", e)
		}
	}
}

// A connector that the plan already finds with a wrong policy shows as
// manual, with the reason.
func TestWrongPolicyInThePlan(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_resend", "resend", map[string]any{"name_prefix": "nightwatch-"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &fakePrompter{t: t,
		answers: map[string]string{"App prefix": "", "Alert email address": "ops@nightwatch.test", "Sender address": ""},
		confirm: map[string]bool{"Deploy the demo app": true, "Turn on assisted containment": false, "Apply this plan?": false},
	}
	out, _ := h.run(ctx, Options{}, p)
	want := `manual  connector Resend for nightwatch-notifier: rejected: the Resend connection conn_resend uses the name prefix "nightwatch-", which must be exactly "nightwatch-notifier"`
	if !strings.Contains(out, want) {
		t.Errorf("plan lacks %q:\n%s", want, out)
	}
}

// Without a yes, setup leaves the dashboard's name prefix in place and
// goes on; the doctor then warns.
func TestDeclinedLabelSwitch(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.onList = func(n int, s *fakeSprites) {
		if n == 3 {
			s.addConn("conn_resend", "resend", map[string]any{"name_prefix": "nightwatch-notifier"})
		}
	}
	p := firstRunPrompter(t)
	p.confirm["Switch it to the label"] = false
	p.confirm["Send the test email?"] = false
	out, err := h.run(context.Background(), Options{}, p)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "setup leaves the name prefix; the doctor warns about it") {
		t.Errorf("output:\n%s", out)
	}
	for _, e := range h.ev.all() {
		if strings.HasPrefix(e, "api patch connection") {
			t.Errorf("setup switched the policy without a yes: %s", e)
		}
	}
}

// A name prefix that the plan finds is switched after the one plan
// confirmation, then checked.
func TestPlannedLabelSwitch(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_openrouter", "openrouter", map[string]any{"name_prefix": "nightwatch-investigator"})
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "change  connector OpenRouter for nightwatch-investigator: switch conn_openrouter from the name prefix nightwatch-investigator to the label nightwatch-investigator") {
		t.Errorf("plan:\n%s", out)
	}
	assertOrder(t, h.ev.all(), []string{`api patch connection conn_openrouter {"access_policy":{"sprite_labels":["nightwatch-investigator"]}}`})
	if strings.Count(strings.Join(h.ev.all(), "\n"), "api patch connection") != 1 {
		t.Error("want exactly one switch")
	}
}

// A switch that the API accepts but does not apply ends with an error, not
// a loop.
func TestSwitchThatDoesNotTakeEffect(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", map[string]any{"name_prefix": "nightwatch-investigator"})
	h.api.onList = func(n int, s *fakeSprites) {
		for _, c := range s.conns {
			if c["id"] == "conn_openrouter" {
				c["access_policy"] = map[string]any{"name_prefix": "nightwatch-investigator"}
			}
		}
	}
	_, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "the Sprites API accepted the switch, but conn_openrouter still uses the name prefix") {
		t.Errorf("err = %v", err)
	}
}

func TestSafeURL(t *testing.T) {
	for u, want := range map[string]bool{
		"https://fly.io/dashboard/x/sprites/connectors/new?type=resend&sprite=a": true,
		"http://fly.io/x":            false,
		"javascript:alert(1)":        false,
		"https://fly.io/\x1b[31mred": false,
		"https://":                   false,
		"":                           false,
	} {
		if got := safeURL(u); got != want {
			t.Errorf("safeURL(%q) = %v", u, got)
		}
	}
}
