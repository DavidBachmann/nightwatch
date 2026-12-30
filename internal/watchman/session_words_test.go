package watchman_test

import (
	"bytes"
	"encoding/json"
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/replay"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

var (
	// invalidateLine matches a line that says invalidate, invalidated or
	// invalidation.
	invalidateLine = regexp.MustCompile(`(?i)[^\n]*invalidat[^\n]*`)
	// pageMarkup matches the markup of a page and the parts that hold no
	// text for a reader.
	pageMarkup = regexp.MustCompile(`(?s)<script.*?</script>|<style.*?</style>|<svg.*?</svg>|<[^>]+>`)
)

// readerTexts returns the texts of a file of a site that a reader can see:
// the text of a page without its markup, or each string of a JSON file
// apart from the values of action, which are enum values such as
// invalidate_session. The assets hold no text for a reader.
func readerTexts(t *testing.T, path string, b []byte) []string {
	t.Helper()
	switch {
	case strings.HasPrefix(path, "/assets/"):
		return nil
	case bytes.HasPrefix(b, []byte("<!doctype html>")):
		return []string{html.UnescapeString(pageMarkup.ReplaceAllString(string(b), "\n"))}
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%s is neither a page nor JSON: %v", path, err)
	}
	var out []string
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch v := v.(type) {
		case string:
			if key != "action" {
				out = append(out, v)
			}
		case []any:
			for _, e := range v {
				walk(key, e)
			}
		case map[string]any:
			for k, e := range v {
				walk(k, e)
			}
		}
	}
	walk("", v)
	return out
}

// A session containment says "end" wherever a person reads about it. The
// operator's case page says it in each state of the containment, and so
// does every page, frame and Activity entry of the replay site of that
// run. No text says invalidate; only the enum value invalidate_session
// stays in the data, where no reader sees it.
func TestSessionContainmentSaysEnd(t *testing.T) {
	dir, pages, _ := watchman.CaptureSessionContainmentForReplay(t)
	shows := map[string]string{
		watchman.ContainmentProposed: "End this session",
		watchman.ContainmentApproved: "sara approved ending the session at",
		watchman.ContainmentDone:     "The application accepted the instruction to end the session at",
		watchman.EffectVerified:      "Effect verified: 4 requests with this session refused since",
	}
	for _, state := range watchman.SessionContainmentStates {
		text := pages[state]
		if !strings.Contains(text, shows[state]) {
			t.Errorf("the case page while the containment is %s lacks %q", state, shows[state])
		}
		for _, line := range invalidateLine.FindAllString(text, -1) {
			t.Errorf("the case page while the containment is %s says %q", state, strings.TrimSpace(line))
		}
	}

	routes := []string{watchman.SignInAccountOp, watchman.SignInExportOp}
	rs := renderRun(t, dir, replay.Names{App: "Booking API", Vendor: "Northwind Data"}, routes)
	for p, b := range rs.files {
		for _, text := range readerTexts(t, p, b) {
			for _, line := range invalidateLine.FindAllString(text, -1) {
				t.Errorf("%s says %q", p, strings.TrimSpace(line))
			}
		}
	}
	act := html.UnescapeString(string(rs.files["/"]))
	for _, want := range []string{"An operator approved ending Session 16.",
		"The application accepted the instruction to end Session 16. Acceptance does not prove the effect.",
		"The detector saw 4 requests with Session 16 refused after the application ended it, and none succeeded."} {
		if !strings.Contains(act, want) {
			t.Errorf("Activity lacks %q", want)
		}
	}
}
