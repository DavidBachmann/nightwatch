package config

import "fmt"

// WatchHealth configures the evidence monitor of the watches, in the
// "watch_health" section. The monitor judges the latest Window
// completions of a watch's operation with the outcome of its rule. A watch that names a credential is
// degraded once DegradedMissing of them lack caller identity, and it
// recovers only once RecoveredMissing or fewer lack it.
type WatchHealth struct {
	Window           int `json:"window"`
	DegradedMissing  int `json:"degraded_missing"`
	RecoveredMissing int `json:"recovered_missing"`
}

// Defaults of the watch_health section. Half of the window degrades a
// watch, so 9 of every 10 requests without caller identity degrade it
// after 10 of them. A tenth of the window or less recovers it, so a burst
// of a few requests with caller identity does not end an episode.
const (
	DefaultHealthWindow     = 20
	DefaultDegradedMissing  = 10
	DefaultRecoveredMissing = 2
)

const maxHealthWindow = 1000

// OrDefaults returns h, or the defaults for a config that did not come
// from Load and has no watch_health section. A loaded section always holds
// a window, and a recovered count of 0 is a valid setting.
func (h WatchHealth) OrDefaults() WatchHealth {
	if h == (WatchHealth{}) {
		return WatchHealth{Window: DefaultHealthWindow, DegradedMissing: DefaultDegradedMissing, RecoveredMissing: DefaultRecoveredMissing}
	}
	return h
}

func (h WatchHealth) problems() []error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	if h.Window < 2 || h.Window > maxHealthWindow {
		add("watch_health.window must be between 2 and %d", maxHealthWindow)
		return problems
	}
	if h.DegradedMissing < 1 || h.DegradedMissing > h.Window {
		add("watch_health.degraded_missing must be between 1 and watch_health.window")
	}
	if h.RecoveredMissing < 0 || h.RecoveredMissing >= h.DegradedMissing {
		add("watch_health.recovered_missing must be at least 0 and below watch_health.degraded_missing")
	}
	return problems
}
