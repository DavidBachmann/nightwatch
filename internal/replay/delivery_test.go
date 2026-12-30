package replay

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// A case view's deliveries become the emails of the public case: each page
// and case file with its state, the time of the provider's answer from its
// Notifier line in the timeline, and fixed words. A page that another
// provider accepted, a test page and a notice stay out, and so does every
// address, provider reference, error and message text. Read back as the
// renderer reads it, the public case converts to the same emails.
func TestDeliveriesBecomeTheEmailsOfTheCase(t *testing.T) {
	var v detector.CaseView
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	at := func(s int) time.Time { return fixtureTime.Add(time.Duration(s) * time.Second) }
	delivery := func(kind string, n int, status string, holds ...string) detector.DeliveryView {
		return detector.DeliveryView{UpdateNo: n, Kind: kind, Destination: "zq-destination-zq", Status: status, Symptom: "zq symptom zq",
			Attempts: 3, Provider: "zq-provider-zq", ProviderRef: "zq-ref-zq", LastError: "zq error zq", Holds: append([]string{}, holds...)}
	}
	v.Deliveries = []detector.DeliveryView{delivery("page", 1, "accepted"), delivery("page", 2, "accepted"), delivery("page", 3, "failed"),
		delivery("page", 4, "pending", "triage"), delivery("page", 5, "pending"), delivery("page", 6, "dropped"),
		delivery("export", 7, "accepted"), delivery("test", 8, "accepted"), delivery("notice", 9, "accepted")}
	line := func(s int, source, text string) detector.TimelineEntry {
		return detector.TimelineEntry{At: at(s), Source: source, Text: text, Status: "zq status zq"}
	}
	v.Timeline = []detector.TimelineEntry{
		line(1, "Detector", "Page 1 held until the deadline: zq reason zq."),
		line(4, "Notifier", "Page 1: accepted by "+cases.ExportRoute+"; the receipt names no recipient version, so the notifier did not check it."),
		line(9, "Notifier", "Page 2: accepted by other on route other."),
		line(10, "Notifier", "Page 3: uncertain, retry scheduled: zq timeout zq"),
		line(20, "Notifier", "Page 3: failed: zq error zq"),
		line(25, "dana.zq@ops.example", "Approved containment: zq."),
		line(30, "Notifier", "Case file export: accepted by "+cases.ExportRoute+"."),
		line(31, "Notifier", "Page 8: accepted by "+cases.ExportRoute+"."),
	}
	c, err := PublicCase(v, fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	ptr := func(s int) *time.Time {
		t := at(s)
		return &t
	}
	email := func(kind string, n int, status string, answered *time.Time, label, words string, holds ...string) Delivery {
		return Delivery{Kind: kind, UpdateNo: n, Status: status, Holds: append([]string{}, holds...), At: answered, Label: label,
			Recipient: "The on-call address", StatusText: words}
	}
	want := []Delivery{
		email("page", 1, "accepted", ptr(4), "Critical alert", "Accepted by the email provider."),
		email("page", 3, "failed", ptr(20), "Critical alert update", "Failed. No person got it."),
		email("page", 4, "pending", nil, "Critical alert update", "Held. No email went out yet.", "triage"),
		email("page", 5, "pending", nil, "Critical alert update", "Sending. No answer from the email provider yet."),
		email("page", 6, "dropped", nil, "Critical alert update", "Not sent. The detector's check found no reason to page."),
		email("export", 7, "accepted", ptr(30), "Case file", "Accepted by the email provider."),
	}
	if !reflect.DeepEqual(c.Deliveries, want) {
		got, _ := json.MarshalIndent(c.Deliveries, "", " ")
		t.Errorf("deliveries:\n%s", got)
	}
	if b := mustJSON(c); bytes.Contains(b, []byte("zq")) || bytes.Contains(b, []byte(cases.ExportRoute)) {
		t.Errorf("the public case holds a private value: %s", b)
	}

	back, err := caseViewOf(c)
	if err != nil {
		t.Fatal(err)
	}
	local := fixtureScope
	local.local = true
	again, err := PublicCase(back, local)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.Deliveries, c.Deliveries) {
		t.Errorf("the emails read back convert to\n%+v\nnot\n%+v", again.Deliveries, c.Deliveries)
	}

	for _, tt := range []struct {
		name   string
		change func(*detector.CaseView)
		field  string
	}{
		{"an unknown state", func(v *detector.CaseView) { v.Deliveries[0].Status = "zqsecretzq" }, "deliveries[0].status"},
		{"an unknown kind", func(v *detector.CaseView) { v.Deliveries[0].Kind = "zqsecretzq" }, "deliveries[0].kind"},
		{"no update number", func(v *detector.CaseView) { v.Deliveries[0].UpdateNo = 0 }, "deliveries[0].update_no"},
		{"an unknown hold", func(v *detector.CaseView) { v.Deliveries[3].Holds = []string{"zqsecretzq"} }, "deliveries[3].holds[0]"},
		{"an answer outside the replay", func(v *detector.CaseView) { v.Timeline[1].At = fixtureTime.AddDate(1, 0, 0) }, "timeline[1].at"},
	} {
		w := v
		w.Deliveries = append([]detector.DeliveryView{}, v.Deliveries...)
		w.Timeline = append([]detector.TimelineEntry{}, v.Timeline...)
		tt.change(&w)
		var fe *FieldError
		if _, err := PublicCase(w, fixtureScope); !errors.As(err, &fe) || fe.Field != tt.field || strings.Contains(err.Error(), "zq") {
			t.Errorf("%s: error = %v, want a problem with %s", tt.name, err, tt.field)
		}
	}
}

// A case page lists the emails as they stood at its moment: an answer
// after that moment still shows as sending, without a time.
func TestCasePageListsTheEmailsAtItsMoment(t *testing.T) {
	answered := fixtureTime.Add(30 * time.Second)
	d := Delivery{Kind: "page", UpdateNo: 1, Status: "accepted", Holds: []string{}, At: &answered, Label: "Critical alert",
		Recipient: recipientText}
	d.StatusText = deliveryStatusText(d)
	v := Case{CaseID: "NW-42", Deliveries: []Delivery{d}}
	for _, tt := range []struct {
		at   time.Time
		want detector.DemoEmail
	}{
		{answered.Add(-time.Second), detector.DemoEmail{Time: "-", What: "Critical alert", To: "The on-call address",
			Status: "Sending. No answer from the email provider yet."}},
		{answered, detector.DemoEmail{Time: "09:00:30 UTC", What: "Critical alert", To: "The on-call address",
			Status: "Accepted by the email provider."}},
	} {
		dc, err := demoCase(v, nil, publishNames, tt.at)
		if err != nil {
			t.Fatal(err)
		}
		if len(dc.Emails) != 1 || dc.Emails[0] != tt.want {
			t.Errorf("at %s: emails %+v, want %+v", tt.at.Format("15:04:05"), dc.Emails, tt.want)
		}
	}
}

// The card's Reversal line is the fixed line of the action's kind. The
// view's own line, which may come from the detector's config, never shows. A
// public frame read back must hold exactly the fixed line of its action.
func TestTheCardShowsTheFixedReversal(t *testing.T) {
	var v detector.CaseLive
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	local := fixtureScope
	local.local = true
	for kind, want := range map[string]string{"revoke_credential": "Issue a new key.", "invalidate_session": "The account can sign in again.",
		"reset_account": "The account owner sets a new password."} {
		v.Containment.Action = kind
		cl, err := PublicCaseLive(v, fixtureScope)
		if err != nil {
			t.Fatal(err)
		}
		if cl.Containment.Reversal != want {
			t.Errorf("%s: reversal %q, want %q", kind, cl.Containment.Reversal, want)
		}
		var back detector.CaseLive
		if err := into(&back, cl); err != nil {
			t.Fatal(err)
		}
		if _, err := PublicCaseLive(back, local); err != nil {
			t.Errorf("%s: the frame read back fails: %v", kind, err)
		}
		for _, other := range []string{"", "Issue a new key", "The account can sign in again.", "Issue a new key.",
			"The account owner sets a new password.", "zq private zq"} {
			if other == want {
				continue
			}
			back.Containment.Reversal = other
			var fe *FieldError
			if _, err := PublicCaseLive(back, local); !errors.As(err, &fe) || fe.Field != "containment.reversal" {
				t.Errorf("%s: reversal %q read back: error = %v", kind, other, err)
			}
		}
	}
}
