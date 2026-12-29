package demo

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/grant"
)

// TestSessionsAgainstTheRealEvidenceService sends the app's session records
// to the real evidence service. Its decoder must accept them, and its
// session tools must count them for a sign-in case.
func TestSessionsAgainstTheRealEvidenceService(t *testing.T) {
	evURL := startEvidence(t)

	// The sessions and the signal window must share one wall-clock minute.
	if left := time.Until(time.Now().Truncate(time.Minute).Add(time.Minute)); left < 10*time.Second {
		time.Sleep(left + 100*time.Millisecond)
	}
	minute := time.Now().UTC().Truncate(time.Minute)

	c := &collector{t: t, serverNow: time.Now}
	cfg := testAppConfig(c.watchman().URL, evURL)
	cfg.Accounts = testAccounts()
	a := newApp(cfg, testAppOptions(), clock.System{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	base, stop := startApp(t, a)

	// An earlier session reads the account. A later one of the same account
	// exports its records and reads the account. A wrong password and an
	// unknown token leave no session record.
	earlier := signInAs(t, base, "demo-user-07", passwordSeven)
	if status, _ := sessionGet(t, base, "/v1/account", earlier.SessionToken); status != http.StatusOK {
		t.Fatalf("account read = %d", status)
	}
	if resp, _ := login(t, base, loginBody("demo-user-07", "not-the-password"), nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d", resp.StatusCode)
	}
	later := signInAs(t, base, "demo-user-07", passwordSeven)
	for _, path := range []string{"/v1/customers/export", "/v1/account"} {
		if status, _ := sessionGet(t, base, path, later.SessionToken); status != http.StatusOK {
			t.Fatalf("%s = %d", path, status)
		}
	}
	if status, _ := sessionGet(t, base, "/v1/account", "not-a-session-token"); status != http.StatusUnauthorized {
		t.Fatalf("unknown token = %d", status)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n := a.sessionRecords.Dropped(); n != 0 {
		t.Fatalf("dropped %d session records; the real decoder rejected a batch", n)
	}

	ctx := context.Background()
	caseID := "NW-SIGNIN"
	signal := map[string]any{
		"code": "baseline_sign_in_failures", "service": "analytics", "environment": "demo",
		"integration_ref": "", "credential_ref": "", "operation": "POST /auth/login",
		"window_start": minute, "window_end": minute.Add(time.Minute),
		"observed_requests": 1, "expected_requests": 1, "regions_observed": 1, "regions_expected": 1,
	}
	if err := postJSON(ctx, http.DefaultClient, evURL+"/v1/cases/"+caseID+"/signals", contractWatchmanToken, signal, nil); err != nil {
		t.Fatalf("signal: %v", err)
	}
	token, err := grant.Mint([]byte(contractGrantKey), grant.Claims{
		CaseID: caseID, Role: "investigator", Tools: []string{"sessions_started", "session_activity"},
		WindowStart: minute, WindowEnd: minute.Add(time.Minute), ExpiresAt: time.Now().Add(5 * time.Minute), JTI: "contract-signin",
	})
	if err != nil {
		t.Fatal(err)
	}
	tool := func(name string, args, data any) {
		t.Helper()
		var out struct {
			Status string          `json:"status"`
			Data   json.RawMessage `json:"data"`
		}
		if err := postJSON(ctx, http.DefaultClient, evURL+"/v1/tools/"+name, token, map[string]any{"case_id": caseID, "args": args}, &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if out.Status != "ok" {
			t.Fatalf("%s: status %s: %s", name, out.Status, out.Data)
		}
		if err := json.Unmarshal(out.Data, data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	var started struct {
		Sessions int `json:"sessions"`
		Entries  []struct {
			SessionRef      string `json:"session_ref"`
			AccountRef      string `json:"account_ref"`
			EarlierSessions int    `json:"earlier_sessions"`
		} `json:"entries"`
	}
	tool("sessions_started", map[string]any{}, &started)
	if started.Sessions != 2 || len(started.Entries) != 2 || started.Entries[0].SessionRef != earlier.SessionRef ||
		started.Entries[1].SessionRef != later.SessionRef || started.Entries[1].AccountRef != "acct-0007" ||
		started.Entries[0].EarlierSessions != 0 || started.Entries[1].EarlierSessions != 1 {
		t.Errorf("sessions_started = %+v", started)
	}

	type operation struct {
		Requests        int  `json:"requests"`
		Success         int  `json:"success"`
		Rows            int  `json:"rows"`
		DistinctRecords *int `json:"distinct_records"`
	}
	var activity struct {
		Requests          int         `json:"requests"`
		Operations        []operation `json:"operations"`
		EarlierSessions   int         `json:"earlier_sessions"`
		EarlierOperations []struct {
			Sessions int `json:"sessions"`
			Requests int `json:"requests"`
		} `json:"earlier_operations"`
	}
	tool("session_activity", map[string]any{"session_ref": later.SessionRef}, &activity)
	if activity.Requests != 2 || len(activity.Operations) != 2 || activity.EarlierSessions != 1 ||
		len(activity.EarlierOperations) != 1 || activity.EarlierOperations[0].Requests != 1 {
		t.Fatalf("session_activity = %+v", activity)
	}
	export, account := activity.Operations[0], activity.Operations[1]
	if export.Requests != 1 || export.Success != 1 || export.Rows != 847 || export.DistinctRecords == nil || *export.DistinctRecords != 847 {
		t.Errorf("export group = %+v", export)
	}
	if account.Rows != 0 || account.DistinctRecords == nil || *account.DistinctRecords != 0 {
		t.Errorf("account group = %+v", account)
	}
}
