package simulate

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// A surge pages by email, and the channel gets a copy. Without a job source
// the page goes out at detection.
func TestSurgeIsCopiedToAChannel(t *testing.T) {
	t.Parallel()
	phone := &phone{status: http.StatusOK}
	st, err := startStack(t.Context(), stackOptions{provider: offline{}, models: standInModels(offlineModelID), costCap: 1,
		deadline: time.Minute, triageDeadline: 20 * time.Second, noScheduler: true, rulesOnly: true, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		channels: map[string]notifier.Channel{"phone": {Type: "http", Connector: "telegram-bot", Path: "/sendMessage",
			Body: json.RawMessage(`{"chat_id": "123456", "text": "{text}"}`), Receipt: "/result/message_id"}},
		channel: phone, copyTo: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.stop()
	if err := st.send(t.Context(), newVendorTraffic(time.Now().UTC().Add(-3*time.Minute).Truncate(time.Minute)), false); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(liveWait); len(phone.sent(http.StatusOK)) == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	mails, copies := st.gateway.emails(), phone.sent(0)
	if len(mails) != 1 || len(copies) != 1 || !strings.HasPrefix(mails[0].Text, copies[0].Text) {
		t.Errorf("emails = %+v and copies %+v, want one of each with the same alert", mails, copies)
	}
}
