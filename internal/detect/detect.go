package detect

import (
	"slices"
	"time"
)

// Thresholds for the integration_read_surge rule.
const (
	SurgeMinReads   = 500
	SurgeMultiplier = 10
)

// CredentialKey identifies one monitored credential. Windows, baselines and
// incident fingerprints all group by it.
type CredentialKey struct {
	Service        string
	Environment    string
	IntegrationRef string
	CredentialRef  string
}

// Window is the activity of one credential during one UTC minute. Reads
// counts successful reads only.
type Window struct {
	Key         CredentialKey
	MinuteStart time.Time
	Reads       int
	Regions     []string
}

// End returns the end of the window's minute.
func (w Window) End() time.Time { return w.MinuteStart.Add(time.Minute) }

// MinuteStart returns the start of the UTC minute that contains t.
func MinuteStart(t time.Time) time.Time { return t.UTC().Truncate(time.Minute) }

// CompleteBefore returns the latest minute start whose window is complete at
// now. A window is complete once now reaches its end plus the lateness
// allowance.
func CompleteBefore(now time.Time, lateness time.Duration) time.Time {
	return now.Add(-time.Minute - lateness)
}

// Baseline is the fixed normal activity of one credential.
type Baseline struct {
	ExpectedPerMinute int
	ExpectedRegions   []string
}

// Signal names a rule. It is also the signal family in an incident
// fingerprint.
type Signal string

const (
	ReadSurge       Signal = "integration_read_surge"
	UnusualActivity Signal = "unusual_integration_activity"
)

// Severity is how urgent a signal is.
type Severity string

const (
	Critical Severity = "critical"
	Moderate Severity = "moderate"
)

// Severity returns the severity of the rule that produces s.
func (s Signal) Severity() Severity {
	switch s {
	case ReadSurge, BaselineNewOperation, BaselineVolumeSurge, BaselineSignInFailures:
		return Critical
	}
	return Moderate
}

// Technique is a MITRE ATT&CK technique, with the ID and name that ATT&CK
// v20.2 gives it.
type Technique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Each rule maps to the narrowest techniques that its signal supports.
var (
	// The monitored credential is an integration's API token, so its use by
	// anyone but the integration is this technique.
	applicationAccessToken = Technique{ID: "T1550.001", Name: "Use Alternate Authentication Material: Application Access Token"}
	// A read rate of ten times the baseline points to scripted reads. The
	// signal does not tell which kind of repository holds the data.
	automatedCollection = Technique{ID: "T1119", Name: "Automated Collection"}
)

// Techniques returns the ATT&CK techniques that the rule behind s watches
// for. They describe the rule, not a finding about a case.
func (s Signal) Techniques() []Technique {
	switch s {
	case ReadSurge:
		return []Technique{applicationAccessToken, automatedCollection}
	case UnusualActivity:
		return []Technique{applicationAccessToken}
	}
	return nil
}

// Evaluate applies the fixed rules to a complete window. It returns at most one
// signal, because a read surge takes precedence over unusual activity in the
// same window. A nil baseline means the credential has none: only the
// absolute surge minimum applies, and no region counts as unusual, because
// nothing is known to be normal.
func Evaluate(w Window, b *Baseline) (Signal, bool) {
	if b == nil {
		if w.Reads >= SurgeMinReads {
			return ReadSurge, true
		}
		return "", false
	}
	if w.Reads >= SurgeMinReads && w.Reads >= SurgeMultiplier*b.ExpectedPerMinute {
		return ReadSurge, true
	}
	for _, region := range w.Regions {
		if !slices.Contains(b.ExpectedRegions, region) {
			return UnusualActivity, true
		}
	}
	return "", false
}
