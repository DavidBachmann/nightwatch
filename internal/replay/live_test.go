package replay

import (
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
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

// Until the current attempt's first evidence query, every place that shows
// the job says that the investigator is starting: the step, the region's
// status and its pending line. The runner says whether the job waits in
// the queue or the detector woke the investigator.
func TestTheInvestigatorStartsInOneWord(t *testing.T) {
	woken := time.Date(2026, 12, 30, 11, 23, 11, 0, time.UTC)
	for _, tt := range []struct {
		name        string
		li          LiveInvestigator
		text, short string
	}{
		{"queued", LiveInvestigator{State: "queued"}, "Starting. The job waits in the queue.", "starting"},
		{"woken", LiveInvestigator{State: "running", Since: &woken, QueriesFrom: "evidence_service"},
			"Woken at 11:23:11 UTC. The investigator has not asked for evidence yet.", "starting"},
		{"an earlier attempt's query", LiveInvestigator{State: "running", Since: &woken, QueriesFrom: "evidence_service",
			Queries: []Query{{At: woken.Add(-time.Minute)}}}, "Woken at 11:23:11 UTC. The investigator has not asked for evidence yet.",
			"starting"},
		{"working", LiveInvestigator{State: "running", Since: &woken, QueriesFrom: "evidence_service",
			Queries: []Query{{At: woken.Add(7 * time.Second)}}}, "Working since 11:23:11 UTC.", "working"},
	} {
		tt.li.Text = investigatorText(tt.li)
		text, short := stepText(Step{Name: "investigator", State: "active"}, &LiveCase{Investigator: tt.li})
		if text != tt.text || short != tt.short {
			t.Errorf("%s: step %q, %q; want %q, %q", tt.name, text, short, tt.text, tt.short)
		}
	}
	for _, tt := range []struct{ icon, runner, pending string }{
		{"circle", "Queued", "Starting. The job waits in the queue."},
		{"working", "Woken", "Starting. The investigator has not asked for evidence yet."},
	} {
		c, err := newConv(fixtureScope)
		if err != nil {
			t.Fatal(err)
		}
		inv := c.investigation("investigation", &detector.Investigation{State: "dispatched", Question: signInQuestion,
			Runner: runners[0], Source: "", Pending: "-", PendingIcon: tt.icon})
		if inv.StatusLabel != "Starting" || inv.RunnerText != tt.runner || inv.Pending != tt.pending {
			t.Errorf("%s: status %q, runner %q, pending %q", tt.icon, inv.StatusLabel, inv.RunnerText, inv.Pending)
		}
	}
}
