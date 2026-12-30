package watchman_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/replay"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

var (
	// oldNameLine matches a line that names the detector by its old name.
	// Class names, ids and JSON keys say watchman in lower case, so they
	// never match.
	oldNameLine = regexp.MustCompile(`[^\n]*\bWatchman\b[^\n]*`)
	// readerAttribute matches an attribute that a reader or a screen
	// reader gets as text.
	readerAttribute = regexp.MustCompile(`\b(?:aria-label|title|alt|placeholder)="([^"]*)"`)
)

// requireNoOldName fails for each line of the texts that says Watchman.
func requireNoOldName(t *testing.T, where string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		for _, line := range oldNameLine.FindAllString(text, -1) {
			t.Errorf("%s says %q", where, strings.TrimSpace(line))
		}
	}
}

// attributeTexts returns the values of the attributes of a page that a
// reader gets as text.
func attributeTexts(page string) []string {
	var out []string
	for _, m := range readerAttribute.FindAllStringSubmatch(page, -1) {
		out = append(out, m[1])
	}
	return out
}

// The always-on part of Nightwatch is the detector wherever a person
// reads about it. The operator's case page, Live, Overview, Cases,
// Coverage and Protection say "the detector" in every state of a session
// containment, and so do their JSON answers and every page, frame and
// Activity entry of the replay site of that run. Its scripts and
// stylesheets, which a visitor can open too, never say Watchman.
func TestPagesNameTheDetector(t *testing.T) {
	dir, pages, answers := watchman.CaptureSessionContainmentForReplay(t)
	for _, state := range watchman.SessionContainmentStates {
		requireNoOldName(t, "the case page while the containment is "+state, pages[state])
		for _, p := range watchman.OperatorPaths {
			body := answers[state+" "+p]
			where := p + " while the containment is " + state
			requireNoOldName(t, where, readerTexts(t, p, []byte(body))...)
			requireNoOldName(t, where, attributeTexts(body)...)
		}
	}
	if live := answers[watchman.EffectVerified+" /live"]; !strings.Contains(live, `<span class="tb-clock-label">Detector</span>`) {
		t.Error("the top bar of the live page does not label its clock Detector")
	}

	routes := []string{watchman.SignInAccountOp, watchman.SignInExportOp}
	rs := renderRun(t, dir, replay.Names{App: "Booking API", Vendor: "Northwind Data"}, routes)
	var assets int
	for p, b := range rs.files {
		if strings.HasPrefix(p, "/assets/") {
			assets++
			requireNoOldName(t, p, string(b))
			continue
		}
		requireNoOldName(t, p, readerTexts(t, p, b)...)
		requireNoOldName(t, p, attributeTexts(string(b))...)
	}
	if assets == 0 {
		t.Error("the replay site holds no assets")
	}
	act := string(rs.files["/"])
	for _, want := range []string{`<span class="activity-source">Detector</span>`,
		`<p class="activity-text">The detector opened <span class="case-id">NW-42</span>`} {
		if !strings.Contains(act, want) {
			t.Errorf("Activity lacks %q", want)
		}
	}
	if strings.Contains(act, "always runs") {
		t.Error("Activity says what the detector is")
	}
}
