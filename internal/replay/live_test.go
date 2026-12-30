package replay

import (
	"testing"
	"time"
)

// The last step of the live view says that the case stays open for
// review after an approved containment. Without an approval, or once an
// operator acknowledged the case, it keeps its own words.
func TestLiveResolutionStepAfterAnApproval(t *testing.T) {
	approvedAt := time.Date(2026, 12, 20, 11, 24, 56, 0, time.UTC)
	for _, tt := range []struct {
		name        string
		step        Step
		containment *Containment
		text, short string
	}{
		{"approved", Step{Name: "resolution", State: "pending"}, &Containment{State: "done", ApprovedAt: &approvedAt},
			"Open. The case stays open for review after the approved containment.", "open"},
		{"proposed", Step{Name: "resolution", State: "pending"}, &Containment{State: "proposed"}, "", "-"},
		{"no containment", Step{Name: "resolution", State: "pending"}, nil, "", "-"},
		{"acknowledged", Step{Name: "resolution", State: "active", Label: "Acknowledged"}, &Containment{State: "done", ApprovedAt: &approvedAt},
			"An operator acknowledged the case.", "acknowledged"},
	} {
		text, short := stepText(tt.step, &LiveCase{Containment: tt.containment})
		if text != tt.text || short != tt.short {
			t.Errorf("%s: step text %q, %q; want %q, %q", tt.name, text, short, tt.text, tt.short)
		}
	}
}
