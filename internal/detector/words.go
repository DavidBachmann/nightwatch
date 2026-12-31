package detector

import (
	"fmt"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// noun is what the case counts: reads for a read rule or an operation that
// reads, requests otherwise.
func noun(rec cases.CaseRecord) string {
	if rec.Incident.Fingerprint.Signal == detect.ReadSurge {
		return "read"
	}
	op := rec.Incident.Fingerprint.Operation
	if len(rec.Jobs) > 0 && rec.Jobs[0].Signal != nil && rec.Jobs[0].Signal.Operation != "" {
		op = rec.Jobs[0].Signal.Operation
	}
	if strings.HasPrefix(op, "GET ") {
		return "read"
	}
	return "request"
}

func countOf(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return thousands(n) + " " + noun + "s"
}

// thousands writes a count for a person, with a comma between groups of
// three digits, such as 2,844. JSON fields keep their numbers.
func thousands(n int) string { return cases.Thousands(int64(n)) }

// spanText says how long a window is, such as "one minute" or
// "5 minutes".
func spanText(d time.Duration) string {
	switch {
	case d == time.Minute:
		return "one minute"
	case d == time.Hour:
		return "one hour"
	case d%time.Hour == 0:
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	return fmt.Sprintf("%d minutes", d/time.Minute)
}

// signalCount says the count that a job froze and the usual count, such as
// "512 successful reads in one minute. Usually 12." A sign-in failure case
// counts failed sign-ins. A signal without a window length has the
// one-minute window of WindowEnd.
func signalCount(s *cases.JobSignal, noun string) string {
	counted := "successful " + noun
	if s.Signal == detect.BaselineSignInFailures {
		counted = "failed sign-in"
	}
	return fmt.Sprintf("%s in %s. Usually %s.", countOf(s.Reads, counted), spanText(s.WindowEnd().Sub(s.WindowStart)),
		thousands(s.ExpectedRequests))
}
