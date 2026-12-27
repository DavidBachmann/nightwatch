package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func sampleReport() Report {
	return Report{Role: RoleInvestigator, Checks: []Check{
		{Name: "wake key", Status: Pass, Detail: "key watchman-1 holds a valid Ed25519 public key"},
		{Name: "model path", Status: Warn, Detail: "prefix differs", NextStep: `set model.path_prefix to "/api/v1"`},
		{Name: "evidence route", Status: Fail, Detail: "cannot open TCP\nto x\x1b[31m", NextStep: "fix the connector"},
	}}
}

func TestParseRole(t *testing.T) {
	for _, s := range []string{"investigator", "notifier", "watchman", "org"} {
		if r, err := ParseRole(s); err != nil || string(r) != s {
			t.Errorf("ParseRole(%q) = %q, %v", s, r, err)
		}
	}
	for _, s := range []string{"", "Watchman", "evidence"} {
		if _, err := ParseRole(s); err == nil {
			t.Errorf("ParseRole(%q) has no error", s)
		}
	}
}

func TestWriteText(t *testing.T) {
	var b bytes.Buffer
	if err := sampleReport().WriteText(&b); err != nil {
		t.Fatal(err)
	}
	want := `nightwatch doctor -role investigator
PASS  wake key: key watchman-1 holds a valid Ed25519 public key
WARN  model path: prefix differs
      next: set model.path_prefix to "/api/v1"
FAIL  evidence route: cannot open TCP to x[31m
      next: fix the connector
1 passed, 1 warned, 1 failed
`
	if b.String() != want {
		t.Errorf("text =\n%s\nwant\n%s", b.String(), want)
	}
}

func TestWriteJSON(t *testing.T) {
	var b bytes.Buffer
	if err := sampleReport().WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Role   string           `json:"role"`
		OK     *bool            `json:"ok"`
		Checks []map[string]any `json:"checks"`
	}
	dec := json.NewDecoder(&b)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Role != "investigator" || got.OK == nil || *got.OK || len(got.Checks) != 3 {
		t.Fatalf("report = %+v", got)
	}
	if _, ok := got.Checks[0]["next_step"]; ok {
		t.Error("a passing check has a next_step field")
	}
	if got.Checks[1]["status"] != "WARN" || got.Checks[1]["next_step"] != `set model.path_prefix to "/api/v1"` {
		t.Errorf("warning = %+v", got.Checks[1])
	}

	b.Reset()
	if err := (Report{Role: RoleOrg}).WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"ok": true`) || !strings.Contains(b.String(), `"checks": []`) {
		t.Errorf("empty report = %s", b.String())
	}
}

func TestFailed(t *testing.T) {
	r := sampleReport()
	if !r.Failed() {
		t.Error("a report with a failure did not fail")
	}
	r.Checks = r.Checks[:2]
	if r.Failed() {
		t.Error("a report with only a warning failed")
	}
}

func TestRunConfigErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	broken := writeConfig(t, map[string]any{"listen_addr": 8080, "notifier": 5})
	for _, role := range []Role{RoleInvestigator, RoleNotifier, RoleWatchman, RoleOrg} {
		for _, path := range []string{missing, broken} {
			r := Run(context.Background(), Options{Role: role, ConfigPath: path}, Deps{})
			if len(r.Checks) != 1 || r.Checks[0].Name != "config" || r.Checks[0].Status != Fail {
				t.Errorf("%s with %s: checks = %+v, want one config failure", role, filepath.Base(path), r.Checks)
			}
		}
	}
}

func TestRunUnknownRole(t *testing.T) {
	r := Run(context.Background(), Options{Role: "evidence"}, Deps{})
	if !r.Failed() || r.Checks[0].Name != "role" {
		t.Errorf("checks = %+v", r.Checks)
	}
}

func TestDefaultConfigPath(t *testing.T) {
	cases := map[Role]string{
		RoleInvestigator: "/home/sprite/nightwatch/current/investigator.json",
		RoleNotifier:     "/home/sprite/nightwatch/current/notifier.json",
		RoleWatchman:     "/etc/nightwatch/watchman.json",
		RoleOrg:          "deploy/generated/notifier.json",
	}
	for role, want := range cases {
		if got := DefaultConfigPath(role); got != want {
			t.Errorf("DefaultConfigPath(%s) = %q, want %q", role, got, want)
		}
	}
}
