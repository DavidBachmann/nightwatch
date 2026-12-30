package report

// CodeJobSourceNotConnected is the error code of a match_jobs result, and
// of the detector's request check, when the evidence service has no scheduler.
// No signed job history exists then, so approval is unknown: the requests
// are observed, never shown to be approved or unapproved.
const CodeJobSourceNotConnected = "job_source_not_connected"

// ApprovalUnknown is the fixed sentence for a case without a job source.
const ApprovalUnknown = "Approval unknown. No job history connected."
