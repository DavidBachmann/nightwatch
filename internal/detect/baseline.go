package detect

// Baseline signals. A baseline case opens when a paired feed's traffic in
// one window no longer matches the same window one period, two periods
// and so on earlier. Package inquiry finds the break and checks its facts.
// The rules name no ATT&CK technique: a change from a baseline says what
// changed, not how.
const (
	BaselineNewOperation Signal = "baseline_new_operation"
	BaselineVolumeSurge  Signal = "baseline_volume_surge"
	BaselineBreadth      Signal = "baseline_breadth"
	BaselineNewCaller    Signal = "baseline_new_caller"
	BaselineCallerChange Signal = "baseline_caller_change"
)
