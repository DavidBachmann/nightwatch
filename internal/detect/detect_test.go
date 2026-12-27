package detect

import (
	"slices"
	"testing"
	"time"
)

func TestEvaluate(t *testing.T) {
	demo := &Baseline{ExpectedPerMinute: 12, ExpectedRegions: []string{"region-1"}}
	busy := &Baseline{ExpectedPerMinute: 60, ExpectedRegions: []string{"region-1"}}
	empty := &Baseline{}
	home := []string{"region-1"}

	tests := []struct {
		name     string
		reads    int
		regions  []string
		baseline *Baseline
		want     Signal
	}{
		{"499 reads stay below the absolute minimum", 499, home, demo, ""},
		{"500 reads with baseline 12 is a surge", 500, home, demo, ReadSurge},
		{"119 reads with baseline 12 is below both thresholds", 119, home, demo, ""},
		{"120 reads with baseline 12 is ten times normal but below 500", 120, home, demo, ""},
		{"599 reads with baseline 60 is below ten times normal", 599, home, busy, ""},
		{"600 reads with baseline 60 is a surge", 600, home, busy, ReadSurge},
		{"demo spike of 847 reads from three regions is a surge only", 847, []string{"region-1", "region-2", "region-3"}, demo, ReadSurge},
		{"new region without surge is unusual activity", 20, []string{"region-1", "region-3"}, demo, UnusualActivity},
		{"expected region at normal volume fires nothing", 12, home, demo, ""},
		{"a baseline with no regions approves no region", 3, home, empty, UnusualActivity},
		{"a baseline of zero reads uses the absolute minimum alone", 500, home, empty, ReadSurge},
		{"without a baseline no region is unusual", 20, []string{"region-5"}, nil, ""},
		{"without a baseline 499 reads is no surge", 499, home, nil, ""},
		{"without a baseline 500 reads is a surge", 500, []string{"region-5"}, nil, ReadSurge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, fired := Evaluate(Window{Reads: tt.reads, Regions: tt.regions}, tt.baseline)
			if got != tt.want || fired != (tt.want != "") {
				t.Errorf("Evaluate() = %q, %v; want %q", got, fired, tt.want)
			}
		})
	}
}

func TestSignalSeverity(t *testing.T) {
	if got := ReadSurge.Severity(); got != Critical {
		t.Errorf("ReadSurge severity = %q, want critical", got)
	}
	if got := UnusualActivity.Severity(); got != Moderate {
		t.Errorf("UnusualActivity severity = %q, want moderate", got)
	}
}

func TestSignalTechniques(t *testing.T) {
	tests := []struct {
		signal Signal
		want   []string
	}{
		{ReadSurge, []string{"T1550.001", "T1119"}},
		{UnusualActivity, []string{"T1550.001"}},
		{"unknown_rule", nil},
	}
	for _, tt := range tests {
		got := tt.signal.Techniques()
		var ids []string
		for _, tech := range got {
			ids = append(ids, tech.ID)
			if tech.Name == "" {
				t.Errorf("%s: technique %s has no name", tt.signal, tech.ID)
			}
		}
		if !slices.Equal(ids, tt.want) {
			t.Errorf("%s techniques = %v, want %v", tt.signal, ids, tt.want)
		}
	}
	// A caller that edits its list must not change the next caller's.
	ReadSurge.Techniques()[0].ID = "edited"
	if got := ReadSurge.Techniques()[0].ID; got != "T1550.001" {
		t.Errorf("after an edit, the first technique is %q", got)
	}
}

func TestCompleteBefore(t *testing.T) {
	minute := time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)
	lateness := 10 * time.Second
	tests := []struct {
		name     string
		now      time.Time
		complete bool
	}{
		{"during the minute", minute.Add(30 * time.Second), false},
		{"at minute end, inside the lateness allowance", minute.Add(time.Minute), false},
		{"just before the allowance ends", minute.Add(70*time.Second - time.Millisecond), false},
		{"when the allowance ends", minute.Add(70 * time.Second), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			complete := !minute.After(CompleteBefore(tt.now, lateness))
			if complete != tt.complete {
				t.Errorf("complete = %v, want %v", complete, tt.complete)
			}
		})
	}
}

func TestMinuteStart(t *testing.T) {
	in := time.Date(2026, 12, 27, 4, 41, 25, 500, time.FixedZone("UTC+1", 3600))
	want := time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)
	if got := MinuteStart(in); !got.Equal(want) || got.Location() != time.UTC {
		t.Errorf("MinuteStart() = %v, want %v", got, want)
	}
}
