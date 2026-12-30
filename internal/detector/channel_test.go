package detector

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// phone is a channel whose service answers like the provider stand-in.
func phone(chat string) notifier.Channel {
	return notifier.Channel{Type: "http", Connector: "chat-bot", Path: "/send",
		Body: json.RawMessage(`{"channel": "` + chat + `", "text": "{title}\n{text}\n{link}"}`), OK: "/ok", Receipt: "/ts"}
}

func phoneIsPrimary(chat string) func(*notifier.Config) {
	return func(c *notifier.Config) {
		c.Primary, c.Resend, c.Slack = "phone", nil, nil
		c.Channels = map[string]notifier.Channel{"phone": phone(chat)}
	}
}

func TestWatchPagesThroughAChannel(t *testing.T) {
	h, live := newLiveHarness(t)
	addPhone := func(chat string) func(*notifier.Config) {
		return func(c *notifier.Config) { c.Channels = map[string]notifier.Channel{"phone": phone(chat)} }
	}
	live.start(live.config(h, addPhone(slackChannel)))
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	test := func(want int) {
		t.Helper()
		answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon", "route": "phone"}`, http.StatusAccepted))
		h.w.deliverDue(ctx)
		answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, want))
	}
	test(http.StatusOK)
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)

	calls := live.provider.recorded()
	if len(calls) != 2 || !strings.HasSuffix(calls[1].path, "/send") || calls[1].channel != slackChannel ||
		!strings.HasPrefix(calls[1].text, "NW-42 ") || !strings.HasSuffix(calls[1].text, "/cases/NW-42") {
		t.Fatalf("provider calls = %d, want the test page and the page through the channel", len(calls))
	}
	page := ofKind(h.deliveries(), cases.KindPage)[0]
	if page.Status != cases.DeliveryAccepted || page.Provider != "http" || page.Route != "phone" || page.ProviderRef == "" {
		t.Errorf("page = %+v", page)
	}
	if v := h.caseJSON("/v1/incidents/NW-42"); v.Deliveries[0].Provider != "http" {
		t.Errorf("case delivery = %+v", v.Deliveries[0])
	}

	// Another body can name another person, so the next page waits.
	h.resolve("NW-42")
	live.start(live.config(h, addPhone(secondChannel)))
	h.recordObservations(runObservations("again", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	list := h.get("/v1/watches")
	answers = append(answers, list)
	dw := watchList(t, list).Watches[0].DeliveryWarning
	if dw == nil || dw.Code != cases.WarningRecipientsChanged || dw.HeldPages != 1 || !strings.Contains(dw.Text, "The recipients of route phone changed") {
		t.Errorf("warning = %+v, want one held page", dw)
	}
	for _, c := range live.provider.recorded() {
		if c.channel == secondChannel {
			t.Error("a message went to the unapproved chat")
		}
	}

	// A test page to a removed channel fails at once and says why.
	live.start(live.config(h, nil))
	test(http.StatusConflict)
	tests := ofKind(h.deliveries(), cases.KindTest)
	last := tests[len(tests)-1]
	if last.Status != cases.DeliveryFailed || last.Attempts != 1 || !strings.Contains(last.LastError, "the notifier config has no route phone") {
		t.Errorf("test page = %+v, want a failure at the first attempt", last)
	}
	requireNoRecipients(t, h, live, answers)
}

// A removed channel holds the page of its watch.
func TestRemovedChannelHoldsThePage(t *testing.T) {
	h, live := newLiveHarness(t)
	live.start(live.config(h, phoneIsPrimary(slackChannel)))
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	h.testAndEnable()
	live.start(live.config(h, nil))
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	dw := watchList(t, h.get("/v1/watches")).Watches[0].DeliveryWarning
	if dw == nil || dw.Code != cases.WarningRouteNotConfigured || dw.HeldPages != 1 || !strings.Contains(dw.Text, "Route phone is no longer") {
		t.Errorf("warning = %+v, want one held page", dw)
	}
	calls := live.provider.recorded()
	if len(calls) != 2 || !calls[1].isNotice() {
		t.Errorf("provider got %d messages, want the test page and the notice by email", len(calls))
	}
}

func TestPrimaryChannelTakesBuiltInPagesAndNotices(t *testing.T) {
	live := newLiveNotifier(t)
	h := newHarness(t, alwaysAccept, func(c *config.Config) { c.Notifier.URL = live.proxy.URL })
	live.clock = h.clock
	live.start(live.config(h, phoneIsPrimary(slackChannel)))
	h.queueSurgePage()
	h.w.deliverDue(ctx)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	h.testAndEnable()
	live.start(live.config(h, phoneIsPrimary(secondChannel)))
	h.w.checkApprovals(ctx)
	h.w.deliverDue(ctx)

	var got []string
	for _, c := range live.provider.recorded() {
		first, _, _ := strings.Cut(c.text, "\n")
		got = append(got, first)
	}
	if len(got) != 3 || !strings.HasPrefix(got[0], "NW-42 ") || got[1] != "Nightwatch test page" || !strings.HasPrefix(got[2], "Nightwatch notice - 1 watch needs") {
		t.Errorf("messages = %q, want the page, the test page and the notice", got)
	}
	for _, d := range h.deliveries() {
		if d.Status != cases.DeliveryAccepted || d.Route != "phone" {
			t.Errorf("delivery = %+v, want it accepted on route phone", d)
		}
	}
}

func TestMalformedRouteOfATestPage(t *testing.T) {
	h, _ := newLiveHarness(t)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon", "route": "Phone 1"}`, http.StatusUnprocessableEntity)
	if n := len(h.deliveries()); n != 0 {
		t.Errorf("deliveries = %d, want none", n)
	}
}

// The service takes each message, but the receipt pointer is wrong. Nothing
// goes out twice, and no page says that nobody got the message.
func TestChannelWithAWrongReceiptPointer(t *testing.T) {
	h, live := newLiveHarness(t)
	live.start(live.config(h, func(c *notifier.Config) {
		phoneIsPrimary(slackChannel)(c)
		ch := c.Channels["phone"]
		ch.Receipt = "/wrong"
		c.Channels["phone"] = ch
	}))
	h.queueSurgePage()
	h.w.deliverDue(ctx)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted)
	h.w.deliverDue(ctx)
	for _, d := range h.deliveries() {
		if d.Attempts != 1 || !d.MayHaveArrived() || !strings.Contains(d.LastError, "bad_provider_receipt") {
			t.Errorf("delivery = %+v, want it unconfirmed after one attempt", d)
		}
	}
	card, err := h.w.deliveryCard(ctx)
	if err != nil || card.Pill != "Unconfirmed" {
		t.Errorf("card = %+v, %v", card, err)
	}
	rec := h.record(h.incidents()[0].ID)
	d, ok := firstPage(rec.Deliveries)
	for name, text := range map[string]string{"overview": strings.Join(card.Lines, " "), "case": investigationPage(rec, "").Text, "live": pageStep(rec, d, ok).Text} {
		if !strings.Contains(text, "may have arrived") || strings.Contains(text, "No person") {
			t.Errorf("%s = %q", name, text)
		}
	}

	// A corrected config gets a new test page, not the failed one.
	live.start(live.config(h, phoneIsPrimary(slackChannel)))
	h.testAndEnable()
	if n := len(live.provider.recorded()); n != 3 {
		t.Errorf("provider got %d messages, want 3", n)
	}
}

func TestDeliveryViewNamesTheChannel(t *testing.T) {
	for want, d := range map[string]cases.Delivery{
		"phone": {Provider: "http", Route: "phone"}, "slack": {Provider: "slack", Route: "slack"}, "resend": {Provider: "resend"},
	} {
		if got := deliveryView(d, nil).Service(); got != want {
			t.Errorf("Service() = %q, want %q", got, want)
		}
	}
}

func TestCaseFileWarningWithoutTheResendSection(t *testing.T) {
	w := cases.Watch{ID: 1, FilesVersion: "v", FilesRefused: cases.WarningRouteNotConfigured}
	text := deliveryWarning(w, cases.WarningCaseFilesRefused, heldCounts{caseFiles: 1}).Text
	if !strings.Contains(text, "has no resend section") || !strings.Contains(text, "Add the resend section") || strings.Contains(text, "recipients changed") {
		t.Errorf("warning = %q", text)
	}
}
