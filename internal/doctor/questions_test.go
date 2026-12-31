package doctor

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

func TestSlackHistory(t *testing.T) {
	const name = "slack channel history"
	run := func(status int, body string, questions bool) Check {
		w := notifierWorld()
		w.res.lookups["slack_bot"] = lookup("slack_bot", connector.MatchConnected, "http://sprite.internal/v1/gateway/slack_bot/c1/api")
		w.gw.connections = append(w.gw.connections, gatewayEntry("slack_bot", "c1"))
		rest := w.h.hosts["sprite.internal"]
		w.h.hosts["sprite.internal"] = func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.RequestURI() == "/v1/gateway/slack_bot/c1/api/conversations.history?channel=C0123456789&limit=1" {
				rw.WriteHeader(status)
				io.WriteString(rw, body)
				return
			}
			rest(rw, r)
		}
		patch := map[string]any{"slack": slackSection, "copy_to": "slack"}
		if questions {
			patch["questions"] = true
		}
		return byName(t, w.run(t, RoleNotifier, patch))[name]
	}
	if c := run(200, `{"ok": true, "messages": [{"text": "private words"}]}`, true); c.Status != Pass || strings.Contains(c.Detail, "private words") {
		t.Errorf("check = %+v", c)
	}
	for body, want := range map[string]string{`{"ok": false, "error": "channel_not_found"}`: "channel_not_found", `private words`: "an unknown error"} {
		if c := run(200, body, true); c.Status != Fail || !strings.Contains(c.Detail, want) || !strings.Contains(c.NextStep, "does not cover private channels") {
			t.Errorf("%s = %+v", body, c)
		}
	}
	if c := run(429, "", true); c.Status != Fail || !strings.Contains(c.Detail, "429") {
		t.Errorf("HTTP 429 = %+v", c)
	}
	if c := run(200, `{"ok": true}`, false); c.Status != "" {
		t.Errorf("without questions = %+v", c)
	}
}
