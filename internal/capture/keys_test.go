package capture

import (
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/offline"
)

// An answer of an older capture gets the keys of today's views, and every
// other byte stays: values with the old text, keys that only contain it,
// and the spacing.
func TestCurrentKeysRenamesOnlyOldKeys(t *testing.T) {
	old := `{"watchman":"Watchman found 3 sign-ins","source":"watchman","handoff":{"watchman_unknowns" :` +
		` [{"code":"watchman"}], "watchman_words":"watchman_words:"},"list":["watchman", "watchman_unknowns"],` +
		`"note":"\"watchman\": 1","watchman_note":"x","Watchman_Words":"y","watch\u006dan_unknowns":[]}`
	want := `{"detector":"Watchman found 3 sign-ins","source":"watchman","handoff":{"detector_unknowns" :` +
		` [{"code":"watchman"}], "detector_words":"watchman_words:"},"list":["watchman", "watchman_unknowns"],` +
		`"note":"\"watchman\": 1","watchman_note":"x","detector_words":"y","detector_unknowns":[]}`
	for _, format := range []string{FormatV1, FormatV2} {
		if got := string(CurrentKeys(format, []byte(old))); got != want {
			t.Errorf("%s:\n got %s\nwant %s", format, got, want)
		}
	}
	if got := string(CurrentKeys(Format, []byte(old))); got != old {
		t.Errorf("the current format changed the answer: %s", got)
	}
}

// A strict decode into types with today's keys reads an older answer once
// its keys are current, and refuses it before.
func TestCurrentKeysLetsTheStrictDecodeRead(t *testing.T) {
	type handoff struct {
		Unknowns []string `json:"detector_unknowns"`
		Words    string   `json:"detector_words"`
	}
	type view struct {
		Detector string  `json:"detector"`
		Handoff  handoff `json:"handoff"`
	}
	old := []byte(`{"watchman": "counted", "handoff": {"watchman_unknowns": ["a"], "watchman_words": "w"}}`)
	var v view
	if err := offline.Decode(old, &v); err == nil {
		t.Fatal("the strict decode read the old keys")
	}
	if err := offline.Decode(CurrentKeys(FormatV2, old), &v); err != nil {
		t.Fatal(err)
	}
	if v.Detector != "counted" || len(v.Handoff.Unknowns) != 1 || v.Handoff.Words != "w" {
		t.Errorf("view = %+v", v)
	}
}

// Text that is not valid JSON comes back without a panic, and a string
// without its end stops the rename.
func TestCurrentKeysOnBrokenText(t *testing.T) {
	for _, in := range []string{``, `"`, `{"watchman`, `{"a\`, `{"watchman" `} {
		if got := string(CurrentKeys(FormatV2, []byte(in))); got != in {
			t.Errorf("%q became %q", in, got)
		}
	}
	if got := string(CurrentKeys(FormatV2, []byte(`{"watchman":1,"b":"`))); got != `{"detector":1,"b":"` {
		t.Errorf("a key before a broken string = %q", got)
	}
}
