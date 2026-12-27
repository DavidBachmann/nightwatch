package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInvestigatorCheckValidatesTheConfig(t *testing.T) {
	var stdout, stderr bytes.Buffer
	example := filepath.Join("..", "..", "deploy", "investigator.example.json")
	if err := run([]string{"investigator", "-check", "-config", example}, &stdout, &stderr); err != nil {
		t.Fatalf("check of the example config: %v", err)
	}
	if !strings.Contains(stdout.String(), "valid") {
		t.Errorf("stdout = %q", stdout.String())
	}

	broken := filepath.Join(t.TempDir(), "investigator.json")
	if err := os.WriteFile(broken, []byte(`{"evidence_base_url": "not a url"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"investigator", "-check", "-config", broken}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "evidence_base_url") {
		t.Errorf("check of a broken config = %v", err)
	}
}
