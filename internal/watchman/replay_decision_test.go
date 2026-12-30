package watchman_test

import (
	"html"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/replay"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// A captured run whose operator approved ending a session hands that
// approval to the visitor. The timeline's decision stands before the
// approval and names the button and the session. The case page and the
// live view hold the visitor's button and no form, and the approval entry
// carries the visitor's words.
func TestReplayHandsTheApprovalToTheVisitor(t *testing.T) {
	dir, _, _ := watchman.CaptureSessionContainmentForReplay(t)
	routes := []string{watchman.SignInAccountOp, watchman.SignInExportOp}
	rs := renderRun(t, dir, replay.Names{App: "Booking API", Vendor: "Northwind Data"}, routes)
	d := rs.tl.Decision
	if d == nil {
		t.Fatal("the timeline holds no decision")
	}
	if d.Label != "End this session" || d.Target != "Session 16" || d.Href != "/cases/NW-42#containment" || d.At >= d.ApprovedAt ||
		d.PlayMS <= 0 || d.PlayMS >= rs.tl.PlayMS {
		t.Errorf("decision = %+v", *d)
	}
	for _, p := range []string{"/cases/NW-42", "/live"} {
		page := string(rs.files[p])
		if !strings.Contains(page, `<button id="containment-decide-button" class="button danger" type="button">`) {
			t.Errorf("%s lacks the visitor's button", p)
		}
		if strings.Contains(page, "<form") {
			t.Errorf("%s holds a form", p)
		}
	}
	act := html.UnescapeString(string(rs.files["/"]))
	want := `data-visitor="You approved ending Session 16. In the live run, an operator approved at ` + d.ApprovedAt[11:19] + ` UTC."`
	if !strings.Contains(act, want) {
		t.Errorf("the approval entry lacks %s", want)
	}
}
