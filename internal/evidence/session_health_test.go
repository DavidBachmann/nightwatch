package evidence

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

const sessionSourcePath = "/v1/session-source?service=analytics&environment=demo"

func (h *harness) sessionSourceHealth(path string) (sessionSourceHealthJSON, string) {
	h.t.Helper()
	status, body := h.do("GET", path, testDetectorToken, nil)
	if status != http.StatusOK {
		h.t.Fatalf("GET %s = %d %s", path, status, body)
	}
	var got sessionSourceHealthJSON
	if err := json.Unmarshal(body, &got); err != nil {
		h.t.Fatal(err)
	}
	return got, string(body)
}

// Only the detector's token reads the health of a session source, and both
// query parameters must pass the field checks.
func TestSessionSourceHealthNeedsDetector(t *testing.T) {
	h := signInHarness(t)
	for _, tc := range []struct {
		name, path, token string
		status            int
		code              string
	}{
		{"no token", sessionSourcePath, "", http.StatusUnauthorized, "unauthenticated"},
		{"receipt token", sessionSourcePath, testReceiptToken, http.StatusForbidden, "wrong_caller"},
		{"no service", "/v1/session-source?environment=demo", testDetectorToken, http.StatusBadRequest, codeInvalidQuery},
		{"no environment", "/v1/session-source?service=analytics", testDetectorToken, http.StatusBadRequest, codeInvalidQuery},
		{"long service", "/v1/session-source?environment=demo&service=" + strings.Repeat("a", maxFieldBytes+1), testDetectorToken,
			http.StatusBadRequest, codeInvalidQuery},
	} {
		status, body := h.do("GET", tc.path, tc.token, nil)
		if status != tc.status || !strings.Contains(string(body), `"code":"`+tc.code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", tc.name, status, body, tc.status, tc.code)
		}
	}
	if status, _ := h.do("POST", sessionSourcePath, testDetectorToken, nil); status != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want 405", status)
	}
}

// The health of the bound session source follows its delivery marks and
// its newest session requests: silent before the first mark, current,
// behind once the newest mark is older than the lag, and interrupted when
// a new run starts. A service without a session source is not bound. The
// answer names no session, account or record, and its read writes no
// audit row.
func TestSessionSourceHealth(t *testing.T) {
	h := signInHarness(t, twoSessionSources)
	if got, _ := h.sessionSourceHealth("/v1/session-source?service=billing&environment=demo"); got.Bound || got.Source != "" ||
		got.Delivery != "" || got.Service != "billing" || got.Environment != "demo" {
		t.Errorf("unbound service = %+v", got)
	}
	got, _ := h.sessionSourceHealth(sessionSourcePath)
	if !got.Bound || got.Source != "demo-app" || got.Delivery != deliverySilent || got.DeliveredThrough != nil ||
		got.RunFrom != nil || got.InterruptedAt != nil || got.Requests != 0 || got.LatestRequestAt != nil ||
		!got.CheckedAt.Equal(h.clock.Now()) {
		t.Errorf("before the first mark = %+v", got)
	}

	now := h.clock.Now()
	from, at := now.Add(-time.Hour), now.Add(-time.Minute)
	h.postSessions(sessionBatchJSON{
		Sessions: []sessionStartedJSON{started(1, "acct-0007", at)},
		Requests: []sessionRequestJSON{
			sessionRequest(1, "req-1", opAccount, outcomeSuccess, at, 0, true),
			sessionRequest(1, "req-2", opExport, outcomeSuccess, at.Add(time.Second), 3, true),
			sessionRequest(1, "req-3", opExport, outcomeSuccess, at.Add(2*time.Second), 5, false),
		},
		DeliveredFrom: &from, DeliveredThrough: &at})
	h.postSessionsAs(bookingsReceiptToken, sessionBatchJSON{
		Requests: []sessionRequestJSON{sessionRequest(9, "other-1", opExport, outcomeSuccess, at, 2, false)}})

	got, body := h.sessionSourceHealth(sessionSourcePath)
	if got.Delivery != deliveryCurrent || got.DeliveredThrough == nil || !got.DeliveredThrough.Equal(at) || got.RunFrom == nil ||
		!got.RunFrom.Equal(from) || got.InterruptedAt != nil || got.MarkReceivedAt == nil || !got.MarkReceivedAt.Equal(now) ||
		got.Requests != 3 || got.WithRecordRefs != 2 || got.LatestRequestAt == nil || !got.LatestRequestAt.Equal(at.Add(2*time.Second)) {
		t.Errorf("current = %+v", got)
	}
	for _, private := range []string{"sess-", "acct-", "req-", "rec-", opExport} {
		if strings.Contains(body, private) {
			t.Errorf("the answer holds %q: %s", private, body)
		}
	}

	h.clock.Advance(sessionDeliveryLag + time.Second)
	if got, _ := h.sessionSourceHealth(sessionSourcePath); got.Delivery != deliveryBehind || !got.DeliveredThrough.Equal(at) {
		t.Errorf("after the lag = %+v, want behind", got)
	}

	restart := h.clock.Now().Add(-10 * time.Second)
	h.markDelivered(restart, h.clock.Now())
	got, _ = h.sessionSourceHealth(sessionSourcePath)
	if got.Delivery != deliveryCurrent || got.RunFrom == nil || !got.RunFrom.Equal(restart) || got.InterruptedAt == nil ||
		!got.InterruptedAt.Equal(restart) || !got.DeliveredThrough.Equal(h.clock.Now()) {
		t.Errorf("after a new run = %+v, want current and interrupted at %s", got, restart)
	}

	var reads int
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM audit WHERE role = 'operator'`).Scan(&reads); err != nil || reads != 0 {
		t.Errorf("operator audit rows = %d, %v; want none", reads, err)
	}
}
