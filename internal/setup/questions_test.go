package setup

import (
	"context"
	"os"
	"strings"
	"testing"
)

// The notifier's switch turns questions on in the detector, and leaves no
// trace when it goes.
func TestQuestionsReachTheDetector(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_slack", "slack_bot", labels(LabelNotifier))
	for _, tc := range []struct {
		changes string
		on      bool
	}{
		{`{"slack": {"channel_id": "C0123456789"}, "copy_to": "slack", "questions": true}`, true},
		{`{"slack": {"channel_id": "C0123456789"}, "copy_to": "slack"}`, false},
	} {
		writeNotifier(t, h.repo, tc.changes)
		if out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{}); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		b, err := os.ReadFile(configPath(h.repo, "detector"))
		if err != nil {
			t.Fatal(err)
		}
		if on := strings.Contains(string(b), `"questions": true`); on != tc.on || strings.Contains(string(b), "questions") != tc.on {
			t.Errorf("%s: questions in the detector config = %t", tc.changes, on)
		}
	}
}
