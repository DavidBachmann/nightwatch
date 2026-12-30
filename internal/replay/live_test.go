package replay

import (
	"testing"
	"time"
)

// The last step of the live view says that the case stays open for
// review after an approved containment, and after an approved end of a
// session, that the password still works. After a reset that the detector
// verified, it says that the old password no longer works; before that,
// it says only that the case stays open. Without an approval, or once an
// operator acknowledged the case, it keeps its own words.
func TestLiveResolutionStepAfterAnApproval(t *testing.T) {
	approvedAt := time.Date(2026, 12, 20, 11, 24, 56, 0, time.UTC)
	for _, tt := range []struct {
		name        string
		step        Step
		containment *Containment
		text, short string
	}{
		{"approved revoke", Step{Name: "resolution", State: "pending"},
			&Containment{State: "done", Action: "revoke_credential", ApprovedAt: &approvedAt},
			"Open. The case stays open for review after the approved containment.", "open"},
		{"approved end of a session", Step{Name: "resolution", State: "pending"},
			&Containment{State: "approved", Action: "invalidate_session", ApprovedAt: &approvedAt},
			"The password still works. The case stays open for review.", "open"},
		{"verified reset", Step{Name: "resolution", State: "pending"},
			&Containment{State: "done", Action: "reset_account", ApprovedAt: &approvedAt, Effect: ContainmentEffect{State: "verified", Refused: 1}},
			"The old password no longer works. The case stays open for review.", "open"},
		{"reset before its effect", Step{Name: "resolution", State: "pending"},
			&Containment{State: "done", Action: "reset_account", ApprovedAt: &approvedAt, Effect: ContainmentEffect{State: "pending"}},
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
