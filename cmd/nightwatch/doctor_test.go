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

// The org role lists the demo app's addresses with the fly on PATH. A stub
// stands in for fly, and PATH holds nothing else, so the real fly never runs.
func TestDoctorOrgChecksTheDemoAppAddresses(t *testing.T) {
	dir := t.TempDir()
	stub := "#!/bin/sh\n" +
		`[ "$*" = "ips list --app acme-demo --json" ] || exit 2` + "\n" +
		`echo '[{"Address": "fdaa:0:1a2b:0:1::7", "Type": "private_v6"}, {"Address": "66.241.124.10", "Type": "shared_v4"}]'` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "fly"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("SPRITES_TOKEN", "")
	var out, errOut bytes.Buffer
	notifierConfig := filepath.Join("..", "..", "deploy", "notifier.example.json")
	err := run([]string{"doctor", "-role", "org", "-config", notifierConfig, "-demo-app", "acme-demo"}, &out, &errOut)
	if err == nil || err.Error() != "doctor: 2 of 3 checks failed" {
		t.Errorf("err = %v, want the token and the public address to fail", err)
	}
	for _, want := range []string{
		"PASS  demo app flycast address: the traffic generators reach acme-demo at http://acme-demo.flycast (fdaa:0:1a2b:0:1::7)\n",
		"FAIL  demo app public addresses: acme-demo has the public IP addresses 66.241.124.10 (shared_v4)",
		"next: check them with fly ips list -a acme-demo, then release each one: fly ips release 66.241.124.10 -a acme-demo\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, out.String())
		}
	}
}
