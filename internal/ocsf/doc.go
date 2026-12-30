// Package ocsf turns a case view into an OCSF Incident Finding (class_uid
// 2005, category Findings) for a SIEM or a data lake. The event follows OCSF
// schema 1.10.0 with no profiles.
//
// Code sets every value. The lifecycle comes from the case state and the
// acknowledgement: an unacknowledged case is New, an acknowledged case is In
// Progress, and a resolved case is Resolved. The verdict and the confidence
// come from the detector's check, so they appear only when the detector checked the
// answer. The ATT&CK techniques are those of the rule that opened the case.
// They describe the rule, not a finding about the case.
//
// The event holds only text that the detector shows to operators: the case
// title, the evidence IDs with their source labels, and the summary and the
// recommendation of a report that passed the detector's check. A rejected or an
// unchecked answer adds no report text. The event never holds evidence data,
// operator names or the resolution reason. Nightwatch fields without an OCSF
// attribute go in unmapped.
package ocsf
