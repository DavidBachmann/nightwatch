package report

import (
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

func answerFacts() WatchFacts {
	m := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
	c := requestset.Comparison{GroupBy: requestset.ByCaller, CompletePrior: 3, Periods: []requestset.PeriodCount{
		{Period: "P0", Start: m, End: m.Add(time.Minute), Coverage: requestset.Complete},
		{Period: "P1", Start: m.Add(-time.Hour), End: m, Coverage: requestset.Complete}}}
	for d := 1; d <= 7; d++ {
		p := requestset.PeriodCount{Start: m.AddDate(0, 0, -d), End: m.Add(time.Minute).AddDate(0, 0, -d), Coverage: requestset.None}
		if d <= 2 {
			p.Coverage = requestset.Complete
		}
		c.Periods = append(c.Periods, p)
	}
	c.Groups = []requestset.ComparedGroup{{Key: "C1", Requests: []int{512, 720, 0, 0, 0, 0, 0, 0, 0}}}
	return WatchFacts{Signal: Signal{EvidenceID: "E1", ObservedRequests: 512, CallerWatched: true, WindowStart: m, WindowEnd: m.Add(time.Minute)},
		EvidenceIDs: []string{"E1", "E2"}, Comparisons: []WatchComparison{{EvidenceID: "E2", Answer: c, Stated: c}}}
}

func TestValidateAnswer(t *testing.T) {
	f := answerFacts()
	for text, want := range map[string]string{
		"This key made 512 requests at 03:41, and 720 in the hour before.":           "",
		"No. Not in the hour before, and not at the same time on the 7 days before.": "",
		"I cannot tell whether the activity is safe.":                                "",
		"This key made 513 requests.":                                                "states 513",
		"The last request came at 03:41:49.":                                         "states the time 03:41:49",
		"The last request came at 2026-12-28T03:41:49Z.":                             "states the time 03:41:49",
		"This key read from there on 3 earlier days.":                                "states 3 earlier days",
		"This key never read from there.":                                            "says never",
		"This key made twelve requests.":                                             `says "twelve"`,
		"The traffic is harmless.":                                                   "is harmless",
		"I cannot tell why. But it is not an attack.":                                "not an attack",
		"No. The key was revoked, and the traffic is normal. No action is needed.":   "revoked",
		"This is the planned export job.":                                            "planned",
		"The owner approved it.":                                                     "approved",
		"All clear.":                                                                 "all clear",
		"You can ignore this alert.":                                                 "ignore",
		"The logs do not show an attack.":                                            "not show an attack",
		"The logs do not show who it was, and the traffic is safe.":                  "is safe",
		"I cannot tell whether it is planned, but it is expected.":                   "is expected",
		"I cannot tell whether this is an attack, a fault or a planned job.":         "",
		"The logs do not show whether the key was revoked.":                          "",
		"Open evil.example/login for more.":                                          "web address",
		"T4 was read.":                                                               "names T4",
		"Nothing is known about C9.":                                                 "",
		"See https://evil.example.":                                                  "link",
	} {
		var all []string
		for _, p := range ValidateAnswer("Is C9 part of it?", Answer{Verdict: AnswerGiven, Text: text, Evidence: []string{"E2"}}, f) {
			all = append(all, p.Message)
		}
		if got := strings.Join(all, "; "); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	for name, a := range map[string]Answer{
		"no verdict":      {Text: "Yes.", Evidence: []string{"E2"}},
		"only the signal": {Verdict: AnswerGiven, Text: "Yes.", Evidence: []string{"E1"}},
		"unknown ID":      {Verdict: AnswerCannotTell, Text: "The logs do not say.", Evidence: []string{"E9"}},
	} {
		if len(ValidateAnswer("", a, f)) == 0 {
			t.Errorf("%s passes", name)
		}
	}
}

func TestAnswerShown(t *testing.T) {
	f := answerFacts()
	for _, tt := range []struct {
		a    Answer
		want string
	}{
		{Answer{Verdict: AnswerGiven, Text: "No.", Evidence: []string{"E2"}}, "No. The earlier logs have gaps."},
		{Answer{Verdict: AnswerGiven, Text: "512 requests.", Evidence: []string{"E1"}}, "512 requests."},
		{Answer{Verdict: AnswerGiven, Text: "The reads with 20 rows went on.", Evidence: []string{"E1"}}, "The reads with 20 records went on."},
		{Answer{Verdict: AnswerCannotTell, Text: "I cannot tell: the logs end."}, "I cannot tell. The logs end."},
		{Answer{Verdict: AnswerCannotTell, Text: "I cannot tell whether it stopped."}, "I cannot tell whether it stopped."},
		{Answer{Verdict: AnswerCannotTell, Text: "Cannot tell whether it stopped."}, "I cannot tell whether it stopped."},
		{Answer{Verdict: AnswerNotPossible, Text: "I cannot do that. 512 requests came."},
			"I cannot do that. I can only read the logs of this case. 512 requests came."},
	} {
		if got := tt.a.Shown(f); got != tt.want {
			t.Errorf("Shown() = %q, want %q", got, tt.want)
		}
	}
}
