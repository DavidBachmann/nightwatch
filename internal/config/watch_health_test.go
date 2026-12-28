package config

import (
	"strings"
	"testing"
)

func withWatchHealth(section string) string {
	return strings.Replace(minimal, "{", `{"watch_health": `+section+`,`, 1)
}

func TestWatchHealthDefaults(t *testing.T) {
	cfg, err := parse([]byte(minimal), demoEnv)
	if err != nil {
		t.Fatal(err)
	}
	want := WatchHealth{Window: 20, DegradedMissing: 10, RecoveredMissing: 2}
	if cfg.WatchHealth != want {
		t.Errorf("watch_health = %+v, want %+v", cfg.WatchHealth, want)
	}
	// A section with some settings keeps the defaults of the others, and
	// a recovered count of 0 stays 0.
	cfg, err = parse([]byte(withWatchHealth(`{"window": 50, "recovered_missing": 0}`)), demoEnv)
	if err != nil {
		t.Fatal(err)
	}
	if want := (WatchHealth{Window: 50, DegradedMissing: 10}); cfg.WatchHealth != want || cfg.WatchHealth.OrDefaults() != want {
		t.Errorf("watch_health = %+v, want %+v", cfg.WatchHealth, want)
	}
	if got := (WatchHealth{}).OrDefaults(); got != (WatchHealth{Window: DefaultHealthWindow, DegradedMissing: DefaultDegradedMissing,
		RecoveredMissing: DefaultRecoveredMissing}) {
		t.Errorf("OrDefaults = %+v", got)
	}
}

func TestWatchHealthRejects(t *testing.T) {
	for _, tc := range []struct {
		section, want string
	}{
		{`{"window": 1}`, "watch_health.window must be between 2 and 1000"},
		{`{"window": 1001}`, "watch_health.window must be between 2 and 1000"},
		{`{"window": 8}`, "watch_health.degraded_missing must be between 1 and watch_health.window"},
		{`{"degraded_missing": 0}`, "watch_health.degraded_missing must be between 1 and watch_health.window"},
		{`{"recovered_missing": 10}`, "watch_health.recovered_missing must be at least 0 and below watch_health.degraded_missing"},
		{`{"recovered_missing": -1}`, "watch_health.recovered_missing must be at least 0"},
		{`{"missing_identity": 3}`, "unknown field"},
	} {
		_, err := parse([]byte(withWatchHealth(tc.section)), demoEnv)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("watch_health %s: err = %v, want %q", tc.section, err, tc.want)
		}
	}
}
