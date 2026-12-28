package config

import (
	"strings"
	"testing"
	"time"
)

func withBaseline(section string) string {
	return strings.Replace(minimal, "{", `{"baseline": `+section+`,`, 1)
}

func TestBaselineDefaults(t *testing.T) {
	cfg, err := parse([]byte(minimal), demoEnv)
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Baseline
	if time.Duration(b.Window) != 10*time.Minute || time.Duration(b.Period) != 24*time.Hour ||
		time.Duration(b.Allowance) != time.Minute || b.SurgeFactor != 10 || b.SurgeFloor != 500 || b.BreadthFactor != 5 ||
		b.BreadthFloor != 50 || b.MaxRows != 20_000 {
		t.Errorf("baseline = %+v, want the defaults", b)
	}
	// A section with some settings keeps the defaults of the others.
	cfg, err = parse([]byte(withBaseline(`{"window": "5m", "period": "1h"}`)), demoEnv)
	if err != nil {
		t.Fatal(err)
	}
	if b := cfg.Baseline; time.Duration(b.Window) != 5*time.Minute || time.Duration(b.Period) != time.Hour || b.SurgeFloor != 500 {
		t.Errorf("baseline = %+v", b)
	}
	if got := (FeedBaseline{}).OrDefaults(); got != (FeedBaseline{Window: DefaultBaselineWindow, Period: DefaultBaselinePeriod,
		SurgeFactor: DefaultSurgeFactor, SurgeFloor: DefaultSurgeFloor, BreadthFactor: DefaultBreadthFactor,
		BreadthFloor: DefaultBreadthFloor, MaxRows: DefaultBaselineMaxRows}) {
		t.Errorf("OrDefaults = %+v", got)
	}
}

func TestBaselineRejects(t *testing.T) {
	for _, tc := range []struct {
		section, want string
	}{
		{`{"window": "30s"}`, "baseline.window must be whole seconds and at least 1m"},
		{`{"window": "7m", "period": "1h"}`, "baseline.period must be a whole number of windows"},
		{`{"window": "10m", "period": "5m"}`, "baseline.period must be a whole number of windows"},
		{`{"period": "336h"}`, "baseline.period must be a whole number of windows, from baseline.window to 168h"},
		{`{"allowance": "2h"}`, "baseline.allowance must be between 0s and 1h"},
		{`{"surge_factor": 0}`, "baseline.surge_factor must be between 1 and 1000"},
		{`{"surge_floor": -1}`, "baseline.surge_floor must be between 1 and 1000000000"},
		{`{"breadth_factor": 1001}`, "baseline.breadth_factor must be between 1 and 1000"},
		{`{"breadth_floor": -1}`, "baseline.breadth_floor must be between 1 and 1000000000"},
		{`{"max_rows": 99}`, "baseline.max_rows must be between 100 and"},
		{`{"window": "5m", "unknown": 1}`, "unknown field"},
	} {
		_, err := parse([]byte(withBaseline(tc.section)), demoEnv)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("baseline %s: err = %v, want %q", tc.section, err, tc.want)
		}
	}
}
