package requestset

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Any is the outcome of a trigger that counts every request. No request has
// it as its own outcome.
const Any = "any"

// The bounds of a trigger.
const (
	MaxCount  = 1000
	MaxWithin = Minutes(60)
)

const success = "success"

// Trigger says which requests a watch counts by their outcome, and how many
// of them within what time open a case. The zero Trigger is the default: one
// successful request. NewTrigger returns the zero Trigger for that rule, so
// equal rules are equal values.
type Trigger struct {
	Outcome string  `json:"outcome"`
	Count   int     `json:"count"`
	Within  Minutes `json:"within,omitzero"`
}

// Minutes is a time in whole minutes. Its text is a duration such as 10m.
type Minutes int

// MarshalText returns a duration such as 10m.
func (m Minutes) MarshalText() ([]byte, error) { return fmt.Appendf(nil, "%dm", int(m)), nil }

// UnmarshalText reads a duration such as 10m or 1h. A text that is no
// positive number of whole minutes gives -1, which NewTrigger refuses with
// the valid values.
func (m *Minutes) UnmarshalText(b []byte) error {
	d, err := time.ParseDuration(string(b))
	if *m = Minutes(d / time.Minute); err != nil || d <= 0 || d%time.Minute != 0 {
		*m = -1
	}
	return nil
}

// NewTrigger checks the fields of a rule as an operator writes them. An
// empty outcome is success, and a nil count is 1. Each error says what is
// valid.
func NewTrigger(outcome string, count *int, within Minutes) (Trigger, error) {
	t := Trigger{Outcome: cmp.Or(outcome, success), Count: 1, Within: within}
	if count != nil {
		t.Count = *count
	}
	switch {
	case t.Outcome != Any && !slices.Contains(Outcomes, t.Outcome):
		return Trigger{}, fmt.Errorf("outcome must be %s or %s", strings.Join(Outcomes, ", "), Any)
	case t.Count < 1 || t.Count > MaxCount:
		return Trigger{}, fmt.Errorf("count must be 1 to %d", MaxCount)
	case within < 0 || within > MaxWithin:
		return Trigger{}, fmt.Errorf("within must be a time in whole minutes from 1m to %dm, such as 10m", MaxWithin)
	case t.Several() && within == 0:
		return Trigger{}, errors.New("within is missing: a count of more than 1 needs it, such as 10m")
	case !t.Several() && within != 0:
		return Trigger{}, errors.New("within needs a count of more than 1")
	case t == Trigger{Outcome: success, Count: 1}:
		return Trigger{}, nil
	}
	return t, nil
}

// Check reports why t is not a value that NewTrigger returns.
func (t Trigger) Check() error {
	if t == (Trigger{}) {
		return nil
	}
	got, err := NewTrigger(t.Outcome, &t.Count, t.Within)
	if err == nil && got != t {
		err = errors.New("a rule with the default values must be left out")
	}
	return err
}

// Fields are the arguments with which NewTrigger returns t. The count is nil
// for one request.
func (t Trigger) Fields() (outcome string, count *int, within Minutes) {
	if t.Several() {
		count = &t.Count
	}
	return cmp.Or(t.Outcome, success), count, t.Within
}

// Several reports whether one request is not enough to open a case.
func (t Trigger) Several() bool { return t.Count > 1 }

// Counts reports whether t counts a request with this outcome.
func (t Trigger) Counts(outcome string) bool {
	return t.Outcome == Any || outcome == cmp.Or(t.Outcome, success)
}

// Filter is the outcome that a Filter needs to select the requests that t
// counts: "" when t counts every outcome.
func (t Trigger) Filter() string {
	if t.Outcome == Any {
		return ""
	}
	return cmp.Or(t.Outcome, success)
}

// Noun names n requests that t counts, such as "denied requests".
func (t Trigger) Noun(n int) string {
	noun := "requests"
	if n == 1 {
		noun = "request"
	}
	switch t.Outcome {
	case Any:
		return noun
	case "client_error":
		return noun + " with a client error"
	case "server_error":
		return noun + " with a server error"
	}
	return strings.ReplaceAll(t.Filter(), success, "successful") + " " + noun
}

// Requests counts requests that t counts, such as "5 denied requests".
func (t Trigger) Requests(n int) string { return fmt.Sprintf("%d %s", n, t.Noun(n)) }

// Reach says what opens a case, such as "5 denied requests within 10
// minutes".
func (t Trigger) Reach() string {
	if !t.Several() {
		return t.Requests(1)
	}
	return t.Requests(t.Count) + " within " + t.span()
}

func (t Trigger) span() string {
	if t.Within == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", t.Within)
}

// Sentence says when a watch matches: caller makes call, which is an
// operation and perhaps its app.
func (t Trigger) Sentence(caller, call string) string {
	text := caller + " calls " + call
	switch t.Outcome {
	case "", success:
		text = caller + " successfully calls " + call
	case "denied":
		text += " and is denied"
	case "client_error":
		text += " and gets a client error"
	case "server_error":
		text += " and gets a server error"
	case Any:
		text += ", with any outcome"
	}
	if t.Several() {
		text += fmt.Sprintf(", %d times within %s", t.Count, t.span())
	}
	return text
}

// FirstMinute names the first period of a Set.
func (t Trigger) FirstMinute() string {
	if t.Several() {
		return "the minute that reached the count"
	}
	return "the minute of the first match"
}

// Reopens says what opens the next case after a resolve.
func (t Trigger) Reopens() string {
	if t.Several() {
		return "The next " + t.Reach() + " then open a new case."
	}
	return "The next match then opens a new case."
}
