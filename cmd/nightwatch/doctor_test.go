package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "nightwatch dev go") {
		t.Errorf("version output = %q", out.String())
	}
}

func TestDoctorFlags(t *testing.T) {
	for _, args := range [][]string{
		{"doctor"},
		{"doctor", "-role", "evidence"},
		{"doctor", "-role", "org", "extra"},
	} {
		var out, errOut bytes.Buffer
		if err := run(args, &out, &errOut); err == nil {
			t.Errorf("run(%q) has no error", args)
		}
		if out.Len() != 0 {
			t.Errorf("run(%q) wrote a report: %s", args, out.String())
		}
	}
}

// These runs fail before any network call: the org role without a token,
// and a role whose config file is missing.
func TestDoctorExitAndJSON(t *testing.T) {
	t.Setenv("SPRITES_TOKEN", "")
	var out, errOut bytes.Buffer
	notifierConfig := filepath.Join("..", "..", "deploy", "notifier.example.json")
	err := run([]string{"doctor", "-role", "org", "-config", notifierConfig, "-json"}, &out, &errOut)
	if err == nil || err.Error() != "doctor: 1 of 1 checks failed" {
		t.Errorf("err = %v, want one failed check", err)
	}
	var report struct {
		Role   string `json:"role"`
		OK     bool   `json:"ok"`
		Checks []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("stdout is not one JSON report: %v\n%s", err, out.String())
	}
	if report.Role != "org" || report.OK || len(report.Checks) != 1 || report.Checks[0].Status != "FAIL" {
		t.Errorf("report = %+v", report)
	}

	out.Reset()
	missing := filepath.Join(t.TempDir(), "investigator.json")
	err = run([]string{"doctor", "-role", "investigator", "-config", missing}, &out, &errOut)
	if err == nil || !strings.Contains(out.String(), "FAIL  config: read config:") {
		t.Errorf("err = %v, output:\n%s", err, out.String())
	}
	if _, statErr := os.Stat(missing); !os.IsNotExist(statErr) {
		t.Error("the doctor created the config file")
	}
}
