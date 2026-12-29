package demo

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// Each minute of the plan holds 14 attempts inside its own slots, one with
// a wrong password, with one or two account reads, for each account in
// turn.
func TestSignInPlan(t *testing.T) {
	m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
	const minutes, accounts = 600, 3
	wrong, reads := 0, map[int]int{}
	perAccount := make([]int, accounts)
	for m := range minutes {
		minute := m0.Add(time.Duration(m) * time.Minute)
		plan := signInPlan(minute, accounts)
		if len(plan) != signInsPerMinute {
			t.Fatalf("minute %d plans %d attempts, want %d", m, len(plan), signInsPerMinute)
		}
		wrongInMinute := 0
		for i, at := range plan {
			slot := minute.Add(time.Duration(i) * signInSlot)
			if at.at.Before(slot) || !at.at.Before(slot.Add(signInSlot/2)) {
				t.Fatalf("minute %d attempt %d at %s, outside the first half of its slot", m, i, at.at.Format("15:04:05.000"))
			}
			if at.wrongPassword {
				wrongInMinute++
			}
			reads[at.reads]++
			perAccount[at.account]++
		}
		if wrongInMinute != 1 {
			t.Fatalf("minute %d plans %d wrong passwords, want 1", m, wrongInMinute)
		}
		wrong += wrongInMinute
	}
	if wrong != minutes || len(reads) != 2 || reads[1] == 0 || reads[2] == 0 {
		t.Errorf("%d wrong passwords, reads %v", wrong, reads)
	}
	for i, n := range perAccount {
		if n != minutes*signInsPerMinute/accounts {
			t.Errorf("account %d has %d attempts, want %d", i, n, minutes*signInsPerMinute/accounts)
		}
	}
	// The plan of a minute does not change.
	if a, b := signInPlan(m0, accounts), signInPlan(m0, accounts); a[5] != b[5] {
		t.Error("two plans of one minute differ")
	}
}

// The sign-in client signs in 14 times a minute against the real app, once
// a minute with a wrong password, reads the account after each successful
// sign-in and never asks for the export.
func TestSyncSignsIn(t *testing.T) {
	var appLogs syncBuffer
	_, _, base, _, _, _ := accountApp(t, &appLogs)
	cfg := SyncConfig{TargetURL: base, Token: integrationToken, CredentialRef: "cred-17", DatasetScope: "analytics.records",
		SignInAccounts: []SignInAccount{
			{Username: "demo-user-01", PasswordEnv: "TEST_PASSWORD_01", Password: passwordOne},
			{Username: "demo-user-02", PasswordEnv: "TEST_PASSWORD_02"},
			{Username: "demo-user-07", PasswordEnv: "TEST_PASSWORD_07", Password: passwordSeven},
		}}
	m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &listWaiter{fakeWaiter: &fakeWaiter{Fake: clock.NewFake(m0.Add(-25 * time.Second)), stopAt: m0.Add(3 * time.Minute), cancel: cancel}}
	var jobLogs syncBuffer
	j := newSyncJob(cfg, w, slog.New(slog.NewJSONHandler(&jobLogs, nil)))
	sent := &spyTransport{}
	j.client = &http.Client{Transport: sent, Timeout: 5 * time.Second}

	accounts := j.signInAccounts()
	if len(accounts) != 2 {
		t.Fatalf("usable accounts = %d, want 2", len(accounts))
	}
	j.signIns(ctx, accounts)
	j.wg.Wait()

	// The last wait reached the stop time and sent nothing.
	if len(w.until) != 3*signInsPerMinute+1 {
		t.Fatalf("the client waited %d times, want %d", len(w.until), 3*signInsPerMinute+1)
	}
	perMinute := map[time.Time]int{}
	for _, at := range w.until[:3*signInsPerMinute] {
		perMinute[at.Truncate(time.Minute)]++
	}
	wantReads := 0
	for m := range 3 {
		minute := m0.Add(time.Duration(m) * time.Minute)
		if perMinute[minute] != signInsPerMinute {
			t.Errorf("minute %s has %d attempts, want %d", minute.Format("15:04"), perMinute[minute], signInsPerMinute)
		}
		for _, at := range signInPlan(minute, len(accounts)) {
			if !at.wrongPassword {
				wantReads += at.reads
			}
		}
	}

	logins := completedLines(t, appLogs.String(), "/auth/login")
	outcomes := map[string]int{}
	for _, l := range logins {
		outcomes[l["outcome"].(string)]++
	}
	if len(logins) != 42 || outcomes["success"] != 39 || outcomes["denied"] != 3 {
		t.Errorf("the app logged %d sign-ins with outcomes %v, want 39 success and 3 denied", len(logins), outcomes)
	}
	reads := completedLines(t, appLogs.String(), "/v1/account")
	for _, l := range reads {
		if l["outcome"] != "success" || !sessionRefPattern.MatchString(l["credential_ref"].(string)) {
			t.Errorf("account read = %v", l)
		}
	}
	if len(reads) != wantReads {
		t.Errorf("the app logged %d account reads, want %d", len(reads), wantReads)
	}
	if n := len(sent.requests("GET /v1/customers/export")); n != 0 {
		t.Errorf("the client asked for the export %d times", n)
	}
	for _, r := range sent.requests("POST /auth/login") {
		if r.requestID != "" || r.token != "" {
			t.Errorf("a sign-in carried a request ID or a bearer token: %+v", r)
		}
	}
	text := jobLogs.String()
	for _, secret := range []string{passwordOne, passwordSeven, "demo-user-0", "session_token"} {
		if strings.Contains(text, secret) {
			t.Errorf("the job log holds %q", secret)
		}
	}
	if n := len(jsonLines(t, text, "sign-in")); n != 42 {
		t.Errorf("the job logged %d sign-ins, want 42", n)
	}
}

// Without sign-in accounts, or without a password for any of them, the job
// sends no sign-in and says so once.
func TestSyncWithoutSignIns(t *testing.T) {
	for _, tt := range []struct {
		name     string
		accounts []SignInAccount
		level    string
		reason   string
		skipped  int
	}{
		{"no accounts", nil, "INFO", "sign_in_accounts is not set", 0},
		{"no passwords", []SignInAccount{{Username: "demo-user-01", PasswordEnv: "NIGHTWATCH_DEMO_PASSWORD_01"}}, "WARN", "no sign-in account has a password", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"records":[]}`)) }))
			t.Cleanup(api.Close)
			cfg := SyncConfig{TargetURL: api.URL, Token: integrationToken, CredentialRef: "cred-17", DatasetScope: "analytics.records",
				SignInAccounts: tt.accounts}
			m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			w := &fakeWaiter{Fake: clock.NewFake(m0.Add(-25 * time.Second)), stopAt: m0.Add(time.Minute), cancel: cancel}
			var logs syncBuffer
			j := newSyncJob(cfg, w, slog.New(slog.NewJSONHandler(&logs, nil)))
			sent := &spyTransport{}
			j.client = &http.Client{Transport: sent, Timeout: 5 * time.Second}
			if err := j.run(ctx); err != nil {
				t.Fatal(err)
			}
			lines := jsonLines(t, logs.String(), "sync job sends no sign-ins")
			if len(lines) != 1 || lines[0]["level"] != tt.level || lines[0]["reason"] != tt.reason {
				t.Errorf("lines about sign-ins = %v", lines)
			}
			skipped := jsonLines(t, logs.String(), "sign-in account skipped")
			if len(skipped) != tt.skipped || (tt.skipped > 0 && skipped[0]["reason"] != "environment variable NIGHTWATCH_DEMO_PASSWORD_01 is unset or empty") {
				t.Errorf("skipped lines = %v", skipped)
			}
			if n := len(sent.requests("POST /auth/login")); n != 0 {
				t.Errorf("the job sent %d sign-ins", n)
			}
		})
	}
}
