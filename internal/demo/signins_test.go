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

// Each rare account signs in once per interval, 80 to 120 percent of the
// interval after its last sign-in, and reads the account once with the
// right password. Minutes that the plan cuts at their boundaries lose and
// repeat no attempt.
func TestRareSignInPlan(t *testing.T) {
	m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
	for _, tt := range []struct {
		interval time.Duration
		accounts int
		minutes  int
	}{
		{defaultRareSignInInterval, 4, 48 * 60},
		{minRareSignInInterval, 3, 6 * 60},
		{90 * time.Minute, 1, 24 * 60},
	} {
		last := make([]time.Time, tt.accounts)
		count := make([]int, tt.accounts)
		for m := range tt.minutes {
			minute := m0.Add(time.Duration(m) * time.Minute)
			plan := rareSignInPlan(minute, tt.accounts, tt.interval)
			for i, at := range plan {
				if at.at.Before(minute) || !at.at.Before(minute.Add(time.Minute)) || (i > 0 && at.at.Before(plan[i-1].at)) {
					t.Fatalf("interval %s minute %s: attempt %d at %s is outside the minute or out of order",
						tt.interval, minute.Format("15:04"), i, at.at.Format("15:04:05.000"))
				}
				if !at.rare || at.wrongPassword || at.reads != 1 {
					t.Fatalf("interval %s: attempt %+v, want a rare sign-in with the right password and one read", tt.interval, at)
				}
				if prev := last[at.account]; !prev.IsZero() {
					if gap := at.at.Sub(prev); gap < tt.interval*8/10 || gap > tt.interval*12/10 {
						t.Fatalf("interval %s: account %d signed in %s after its last sign-in", tt.interval, at.account, gap)
					}
				}
				last[at.account] = at.at
				count[at.account]++
			}
		}
		for k, n := range count {
			if want := int(time.Duration(tt.minutes) * time.Minute / tt.interval); n < want-1 || n > want+1 {
				t.Errorf("interval %s: account %d signed in %d times in %d minutes, want about %d", tt.interval, k, n, tt.minutes, want)
			}
		}
	}
	a, b := rareSignInPlan(m0, 4, time.Minute), rareSignInPlan(m0, 4, time.Minute)
	if len(a) == 0 || len(a) != len(b) || a[0] != b[0] {
		t.Error("two rare plans of one minute differ")
	}
}

// With rare accounts, the client still signs in 14 times a minute as the
// familiar accounts, once a minute with a wrong password. It also signs in
// as each rare account that has a password about once per interval, with
// the right password, and reads that account once. It never asks for the
// export.
func TestSyncSignsInAsRareAccounts(t *testing.T) {
	var appLogs syncBuffer
	_, _, base, _, _, _ := accountApp(t, &appLogs)
	// A short interval keeps the test to a few minutes and few connections.
	const interval, minutes = minRareSignInInterval, 5
	cfg := SyncConfig{TargetURL: base, Token: integrationToken, CredentialRef: "cred-17", DatasetScope: "analytics.records",
		SignInAccounts: []SignInAccount{{Username: "demo-user-01", PasswordEnv: "TEST_PASSWORD_01", Password: passwordOne}},
		RareSignInAccounts: []SignInAccount{
			{Username: "demo-user-02", PasswordEnv: "TEST_PASSWORD_02"},
			{Username: "demo-user-07", PasswordEnv: "TEST_PASSWORD_07", Password: passwordSeven},
		},
		RareSignInInterval: Duration(interval)}
	m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &listWaiter{fakeWaiter: &fakeWaiter{Fake: clock.NewFake(m0.Add(-25 * time.Second)), stopAt: m0.Add(minutes * time.Minute), cancel: cancel}}
	var jobLogs syncBuffer
	j := newSyncJob(cfg, w, slog.New(slog.NewJSONHandler(&jobLogs, nil)))
	sent := &spyTransport{}
	j.client = &http.Client{Transport: sent, Timeout: 5 * time.Second}

	rare := usableAccounts(cfg.RareSignInAccounts)
	if len(rare) != 1 || rare[0].Username != "demo-user-07" {
		t.Fatalf("usable rare accounts = %+v", rare)
	}
	j.signIns(ctx, usableAccounts(cfg.SignInAccounts), rare)
	j.wg.Wait()

	wantRare := 0
	for m := range minutes {
		wantRare += len(rareSignInPlan(m0.Add(time.Duration(m)*time.Minute), 1, interval))
	}
	if wantRare < minutes-1 || wantRare > minutes+1 {
		t.Fatalf("the plan holds %d rare sign-ins in %d minutes, want about %d", wantRare, minutes, minutes)
	}
	// The last wait reached the stop time and sent nothing.
	if len(w.until) != minutes*signInsPerMinute+wantRare+1 {
		t.Errorf("the client waited %d times, want %d", len(w.until), minutes*signInsPerMinute+wantRare+1)
	}
	familiar, wrong := 0, 0
	var rareLines []map[string]any
	for _, l := range jsonLines(t, jobLogs.String(), "sign-in") {
		switch {
		case l["rare"] == true:
			rareLines = append(rareLines, l)
		case l["wrong_password"] == true:
			familiar++
			wrong++
		default:
			familiar++
		}
	}
	if familiar != minutes*signInsPerMinute || wrong != minutes {
		t.Errorf("the job logged %d familiar sign-ins with %d wrong passwords, want %d and %d",
			familiar, wrong, minutes*signInsPerMinute, minutes)
	}
	if len(rareLines) != wantRare {
		t.Errorf("the job logged %d rare sign-ins, want %d", len(rareLines), wantRare)
	}
	for _, l := range rareLines {
		if l["status"] != float64(http.StatusOK) || l["wrong_password"] != false || l["account_reads"] != float64(1) {
			t.Errorf("rare sign-in = %v, want status 200 with the right password and one account read", l)
		}
	}
	if n := len(sent.requests("GET /v1/customers/export")); n != 0 {
		t.Errorf("the client asked for the export %d times", n)
	}
	if strings.Contains(jobLogs.String(), passwordSeven) || strings.Contains(jobLogs.String(), "demo-user-07") {
		t.Error("the job log names a rare account or its password")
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

	accounts := usableAccounts(cfg.SignInAccounts)
	if len(accounts) != 2 {
		t.Fatalf("usable accounts = %d, want 2", len(accounts))
	}
	j.signIns(ctx, accounts, nil)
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
