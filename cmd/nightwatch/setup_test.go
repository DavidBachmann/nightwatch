package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// These runs fail before setup calls anything. PATH is empty, so no fly
// binary can run even if one did.
func TestSetupFlagErrors(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for args, want := range map[string]string{
		"extra":                                           "setup: unexpected argument \"extra\"",
		"-sprites-token-actions proxy,exec":               "token action \"exec\" is not allowed",
		"-sprites-token-actions start":                    "must include proxy",
		"-prefix Bad_Prefix":                              "-prefix",
		"-email two@x.test,three@x.test":                  "-email",
		"-investigator-sprite a--b":                       "-investigator-sprite",
		"-notifier-sprite same -investigator-sprite same": "two different Sprites",
	} {
		var out, errOut bytes.Buffer
		err := runSetup(strings.Fields(args), &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("setup %s: err = %v, want %q", args, err, want)
		}
		if strings.Contains(out.String(), "Checking the fly CLI") {
			t.Errorf("setup %s reached the fly checks", args)
		}
	}
}

func TestTestPage(t *testing.T) {
	const token = "operator-token-for-tests"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/test-page":
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"delivery_id": 12, "status": "pending"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/test-page/12":
			io.WriteString(w, `{"delivery_id": 12, "status": "accepted", "provider": "resend", "provider_ref": "re_9", "attempts": 1}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("NIGHTWATCH_URL", srv.URL)

	t.Setenv("NIGHTWATCH_TOKEN", "")
	var out bytes.Buffer
	if err := runTestPage(nil, &out, &out); err == nil || !strings.Contains(err.Error(), "NIGHTWATCH_TOKEN") {
		t.Errorf("without a token: %v", err)
	}

	t.Setenv("NIGHTWATCH_TOKEN", token)
	out.Reset()
	if err := runTestPage([]string{"-notifier-config", "../../deploy/notifier.example.json"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"  From: Nightwatch <onboarding@resend.dev>\n  To:   you@example.com\n",
		"The detector queued test page 12", "resend accepted the test page (delivery 12, receipt re_9)",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if i, j := strings.Index(out.String(), "From:"), strings.Index(out.String(), "queued"); i < 0 || j < i {
		t.Errorf("the sender comes after the send:\n%s", out.String())
	}
	if strings.Contains(out.String(), token) {
		t.Error("the output holds the operator token")
	}

	out.Reset()
	if err := runTestPage([]string{"-notifier-config", filepath.Join(t.TempDir(), "missing.json")}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "The sender and recipients are unknown here") {
		t.Errorf("no note about the unknown recipients:\n%s", out.String())
	}
}
