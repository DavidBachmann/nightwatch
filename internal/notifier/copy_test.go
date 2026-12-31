package notifier

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	alertKey  = "inst/NW-42/1/primary"
	updateKey = "inst/NW-42/2/primary"
)

func copyToSlack(c *Config, _ *deps) { c.Primary, c.CopyTo = ProviderResend, ProviderSlack }

func isSlack(c gatewayCall) bool { return strings.HasSuffix(c.path, "/chat.postMessage") }

// bothOK answers as Resend and as Slack. The nth call gets the ts n.
func bothOK(n int, c gatewayCall, w http.ResponseWriter) {
	if isSlack(c) {
		fmt.Fprintf(w, `{"ok": true, "ts": "%d.0"}`, n)
		return
	}
	io.WriteString(w, `{"id": "`+emailID+`"}`)
}

func (h *harness) slackCopies() []slackMessage {
	h.t.Helper()
	h.svc.copies.Wait()
	var out []slackMessage
	for _, c := range h.gateway.recorded() {
		if !isSlack(c) {
			continue
		}
		var m slackMessage
		if err := json.Unmarshal(c.body, &m); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func update(m map[string]any) { m["update_no"], m["symptom"] = 2, "Investigation finished." }

// The primary route goes first and answers the detector. The copy has the
// text of its own route, and the update replies to the alert, also after a
// restart. A repeated key sends nothing.
func TestCopyAfterThePrimary(t *testing.T) {
	h := newHarness(t, bothOK, copyToSlack, withBox)
	alert := pageBody(t, func(m map[string]any) { m["archive"] = map[string]string{} })
	status, resp := h.deliver(alert, alertKey)
	if status != http.StatusOK || resp["provider"] != "resend" {
		t.Fatalf("answer = %d %v", status, resp)
	}
	copies := h.slackCopies()
	if calls := h.gateway.recorded(); len(calls) != 2 || isSlack(calls[0]) || len(copies) != 1 {
		t.Fatalf("calls = %v, want the email and then Slack", h.paths())
	}
	if c := copies[0]; c.ThreadTS != "" || c.Channel != channelID || !strings.HasPrefix(c.Text, "*Critical:* ") ||
		!strings.Contains(c.Text, "\nOpen the case in Box: https://app.box.com/folder/"+folderID) {
		t.Errorf("copy = %+v", c)
	}
	if status, _ := h.deliver(alert, alertKey); status != http.StatusOK {
		t.Errorf("repeat = %d", status)
	}
	h.restart()
	h.deliver(alert, alertKey)
	h.deliver(pageBody(t, update), updateKey)
	copies = h.slackCopies()
	if len(copies) != 2 || copies[1].ThreadTS != "2.0" || !copies[1].ReplyBroadcast || copies[0].ReplyBroadcast {
		t.Errorf("copies = %+v, want the update as a reply to 2.0", copies)
	}
}

// Another case, another installation, another channel and an old alert each
// start a message of their own.
func TestCopyThreadIsOfOneCase(t *testing.T) {
	h := newHarness(t, bothOK, copyToSlack)
	h.deliver(pageBody(t, nil), alertKey)
	h.deliver(pageBody(t, func(m map[string]any) {
		m["case_id"], m["case_link"] = "NW-4", "https://nightwatch.example/cases/NW-4"
	}), "inst/NW-4/1/primary")
	h.deliver(pageBody(t, update), "other/NW-42/2/primary")
	h.slackCopies()
	h.cfg.Slack = &Slack{ChannelID: "C0OTHER0000"}
	h.restart()
	h.deliver(pageBody(t, update), updateKey)
	h.slackCopies()
	h.clock.Advance(idempotencyTTL)
	h.deliver(pageBody(t, update), "inst/NW-42/3/primary")
	copies := h.slackCopies()
	if len(copies) != 5 {
		t.Fatalf("copies = %+v", copies)
	}
	for i, c := range copies {
		if c.ThreadTS != "" {
			t.Errorf("copy %d replies to %s", i, c.ThreadTS)
		}
	}
}

// A copy that fails leaves the answer as it is, one line in the log and no
// second attempt. The update then starts the thread.
func TestCopyFails(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter){
		"slack_error": func(w http.ResponseWriter) { io.WriteString(w, `{"ok": false, "error": "not_in_channel"}`) },
		"http":        func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(n int, c gatewayCall, w http.ResponseWriter) {
				if n == 2 {
					answer(w)
					return
				}
				bothOK(n, c, w)
			}, copyToSlack)
			body := pageBody(t, nil)
			for range 2 {
				if status, resp := h.deliver(body, alertKey); status != http.StatusOK || resp["provider"] != "resend" {
					t.Errorf("answer = %d %v", status, resp)
				}
			}
			if n := len(h.slackCopies()); n != 1 {
				t.Errorf("%d attempts for one copy", n)
			}
			if n := strings.Count(h.logs.String(), "copy of the page failed"); n != 1 {
				t.Errorf("%d log lines about the copy", n)
			}
			h.deliver(pageBody(t, update), updateKey)
			h.slackCopies()
			h.deliver(pageBody(t, func(m map[string]any) { m["update_no"] = 3 }), "inst/NW-42/3/primary")
			if c := h.slackCopies(); len(c) != 3 || c[1].ThreadTS != "" || c[2].ThreadTS != "4.0" {
				t.Errorf("copies = %+v", c)
			}
		})
	}
	h := newHarness(t, bothOK, copyToSlack)
	delete(h.resolver.lookups, "slack_bot")
	h.deliver(pageBody(t, nil), alertKey)
	if h.svc.copies.Wait(); !strings.Contains(h.logs.String(), "error_code=connector_not_connected") {
		t.Error("the log does not say that the connector is missing")
	}
}

// Slack hangs. The detector has its answers at once, and the copies keep
// their order.
func TestCopyHangs(t *testing.T) {
	release := make(chan struct{})
	h := newHarness(t, func(n int, c gatewayCall, w http.ResponseWriter) {
		if isSlack(c) {
			<-release
		}
		bothOK(n, c, w)
	}, copyToSlack)
	begin := time.Now()
	if status, _ := h.deliver(pageBody(t, nil), alertKey); status != http.StatusOK {
		t.Errorf("answer = %d", status)
	}
	for len(h.gateway.recorded()) < 2 {
		time.Sleep(time.Millisecond)
	}
	if status, _ := h.deliver(pageBody(t, update), updateKey); status != http.StatusOK {
		t.Errorf("update = %d", status)
	}
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("the answers took %s", took)
	}
	close(release)
	if c := h.slackCopies(); len(c) != 2 || c[0].ThreadTS != "" || c[1].ThreadTS != "2.0" {
		t.Errorf("copies = %+v, want the update as a reply", c)
	}
}

// No copy goes out for a page of a watch, for any other kind of message, for
// a page that the primary route did not take, or without copy_to.
func TestNoCopy(t *testing.T) {
	h := newHarness(t, bothOK, copyToSlack)
	watch := func(m map[string]any) {
		m["route"], m["recipient_version"] = ProviderResend, h.svc.versions[ProviderResend]
	}
	test, _ := json.Marshal(map[string]any{"kind": "test", "delivery_id": 8})
	notice, _ := json.Marshal(map[string]any{"kind": "notice", "delivery_id": 9, "watch_ids": []string{"W-1"}})
	for i, body := range [][]byte{pageBody(t, watch), test, notice} {
		if status, resp := h.deliver(body, fmt.Sprint("k", i)); status != http.StatusOK {
			t.Errorf("message %d = %d %v", i, status, resp)
		}
	}
	if status, _ := h.export(exportBody(t, nil), exportKey); status != http.StatusOK {
		t.Errorf("case file = %d", status)
	}
	if c := h.slackCopies(); len(c) != 0 {
		t.Errorf("copies = %+v", c)
	}

	h = newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) }, copyToSlack)
	h.deliver(pageBody(t, nil), alertKey)
	if c := h.slackCopies(); len(c) != 0 {
		t.Errorf("copies of a page that is not out = %+v", c)
	}

	h = newHarness(t, bothOK, func(c *Config, _ *deps) { c.Primary = ProviderResend })
	h.deliver(pageBody(t, nil), alertKey)
	if c := h.slackCopies(); len(c) != 0 {
		t.Errorf("copies without copy_to = %+v", c)
	}
}

func TestCopyToConfig(t *testing.T) {
	for to, want := range map[string]string{"": "", ProviderResend: "", "phone": "", ProviderSlack: "another route than primary",
		"pager": `copy_to "pager" is not configured`, ProviderArchive: `copy_to "archive" is not configured`} {
		cfg := testConfig()
		cfg.CopyTo = to
		cfg.Channels = map[string]Channel{"phone": {Type: "http", Connector: "c", Path: "/a", Body: json.RawMessage(`{"t": "{text}"}`)}}
		cfg.Archive = &Archive{Type: "box", FolderID: folderID}
		err := cfg.withDefaults().validate()
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("copy_to %q: %v, want %q", to, err, want)
		}
	}
}
