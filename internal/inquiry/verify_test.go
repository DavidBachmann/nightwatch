package inquiry

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Verify rejects a case whose facts, subsets or claims differ from what the
// store gives.
func TestVerifyRejectsTamperedCase(t *testing.T) {
	t.Parallel()
	k := example().scaled(60, 7)
	s := newStore(t)
	base := investigate(t, s, k.observations(), Question{Window: k.window(), Focus: k.changed})
	head := base.Headline.Subset
	index := func(c *Case, subset string, m Metric, w Interval) int {
		for i, f := range c.Facts {
			if f.Subset == subset && f.Metric == m && f.Window.equal(w) {
				return i
			}
		}
		t.Fatalf("no %s fact for %s", m, subset)
		return -1
	}
	for _, tc := range []struct {
		name   string
		tamper func(c *Case)
		want   string
	}{
		{"focus count", func(c *Case) {
			*c.Facts[index(c, head, MetricSuccessful, c.Window)].Value = 48
		}, "says 48 (complete), the store gives 7"},
		{"prior count, the other side of the comparison", func(c *Case) {
			*c.Facts[index(c, head, MetricSuccessful, c.Window.Prior(3))].Value = 5
		}, "the store gives 0"},
		{"unrecorded records shown as zero", func(c *Case) {
			f := &c.Facts[index(c, head, MetricDistinctRecords, c.Window)]
			f.Value, f.Coverage = i64(0), CoverageComplete
		}, "the store gives no value (not_recorded)"},
		{"fact moved to another window", func(c *Case) {
			i := index(c, head, MetricSuccessful, c.Window)
			c.Facts[i].Window = c.Window.Prior(8)
		}, "differs from the stored evidence"},
		{"fact from another subset", func(c *Case) {
			c.Facts[index(c, head, MetricSuccessful, c.Window)].Subset = windowSubset
		}, "differs from the stored evidence"},
		{"novelty claim", func(c *Case) {
			c.Headline.Novel = false
		}, "do not follow from the facts"},
		{"headline subset", func(c *Case) {
			c.Headline.Subset = windowSubset
		}, "only the focus subset counts its operation"},
		{"operation subset", func(c *Case) {
			c.Headline.Operation = c.Headline.Subset
		}, "the operation subset of the headline is wrong"},
		{"unit of one count", func(c *Case) {
			c.Facts[index(c, head, MetricSuccessful, c.Window)].Unit = UnitCompletionLines
		}, "is in completion_lines, but the identity rule gives requests"},
		{"stored focus", func(c *Case) {
			c.Focus = "GET /other"
		}, "the focus, operator or rules differ from the store"},
		{"listed tenants", func(c *Case) {
			c.Tenants = append(c.Tenants, "hotel_999")
		}, "the listed tenants differ"},
		{"subset selector", func(c *Case) {
			c.Subsets[1].Selector.Credential = "someone_else"
		}, "differs from the store"},
		{"dropped finding", func(c *Case) {
			c.Findings = c.Findings[:len(c.Findings)-1]
		}, "do not follow from the facts"},
		{"finding evidence", func(c *Case) {
			c.Findings[1].Evidence = c.Findings[1].Evidence[1:]
		}, "do not follow from the facts"},
		{"unapproved remainder", func(c *Case) {
			c.Authorization.Unknown = c.Authorization.Matched
		}, "do not follow from the facts"},
		{"dropped prior fact", func(c *Case) {
			i := index(c, head, MetricSuccessful, c.Window.Prior(7))
			c.Facts = append(c.Facts[:i], c.Facts[i+1:]...)
		}, fmt.Sprintf("case has %d facts, store %d", len(base.Facts)-1, len(base.Facts))},
		{"watch widened to every caller", func(c *Case) {
			c.Watch.Rule.Credential = ""
		}, "watch rule does not match"},
		{"another case", func(c *Case) {
			c.ID = "C9"
		}, "the store has no case C9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := clone(base)
			tc.tamper(c)
			err := s.Verify(context.Background(), c)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
	if err := s.Verify(context.Background(), base); err != nil {
		t.Errorf("the untouched case fails: %v", err)
	}
}

// In a run without confirmed unique request IDs, a single count that
// claims to be in requests fails, even when its value is right.
func TestVerifyChecksTheUnit(t *testing.T) {
	t.Parallel()
	k := example().scaled(60, 7)
	obs := k.unsure()
	in := info(obs, false)
	in.PossibleOverlaps = 1
	s := newStore(t)
	c := investigateWith(t, s, obs, in, Question{Window: k.window(), Focus: k.changed})
	changed := clone(c)
	n := 0
	for i, f := range changed.Facts {
		if f.Subset == c.Headline.Subset && f.Metric == MetricSuccessful && f.Window.equal(c.Window) {
			if f.Unit != UnitCompletionLines || f.int() != 8 {
				t.Fatalf("fact %s = %d %s, want 8 completion lines", f.ID, f.int(), f.Unit)
			}
			changed.Facts[i].Unit = UnitRequests
			n++
		}
	}
	if n != 1 {
		t.Fatalf("changed %d facts, want 1", n)
	}
	err := s.Verify(context.Background(), changed)
	if err == nil || !strings.Contains(err.Error(), "is in requests, but the identity rule gives completion_lines") {
		t.Errorf("err = %v, want a unit mismatch", err)
	}
}

// Verify catches a case built from a selector whose membership no longer
// matches: here, a case checked against a store with other observations.
func TestVerifyRejectsCaseFromAnotherStore(t *testing.T) {
	t.Parallel()
	_, c := exampleCase(t, "app", true)
	other, _ := exampleCase(t, "ordinary", true)
	if err := other.Verify(context.Background(), clone(c)); err == nil {
		t.Error("a case verified against another store's observations")
	}
}

// The store refuses to change a snapshot, a subset or evidence after the
// fact.
func TestStoreIsAppendOnly(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	c := investigate(t, s, smallObservations([]night{{20, map[string]int{"GET /a": 3, "GET /b": 2}}}, "k1"),
		Question{Window: smallWindow, Focus: "GET /b"})
	ctx := context.Background()
	for _, stmt := range []string{
		`UPDATE observations SET outcome = 'denied' WHERE snapshot_id = 1`,
		`DELETE FROM observations WHERE snapshot_id = 1`,
		`UPDATE evidence SET value = 0`,
		`DELETE FROM evidence`,
		`UPDATE subsets SET members = 0`,
		`DELETE FROM subset_members`,
		`UPDATE cases SET window_start = ''`,
		`DELETE FROM snapshot_seals`,
		`INSERT INTO observations (snapshot_id, seq, service, environment, time, request_id, id_scope, operation, status,
			outcome, region, instance, credential_ref, integration_ref, tenant_ref, records_listed)
			VALUES (1, 99999, '', 'prod', '` + dbTime(c.Window.From.Add(time.Minute)) + `', 'late', '', 'GET /x', 200,
			'success', '', '', '', '', '', 0)`,
		`INSERT INTO subset_members (case_id, ref, seq) VALUES ('` + c.ID + `', 'S2', 1)`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err == nil {
			t.Errorf("store accepted: %s", strings.Fields(stmt)[0]+" "+strings.Fields(stmt)[1]+" "+strings.Fields(stmt)[2])
		}
	}
	if err := s.Verify(ctx, c); err != nil {
		t.Errorf("verify after refused changes: %v", err)
	}
}
