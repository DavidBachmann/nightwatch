// Package profile sums up a few days of one app's requests for the person who
// connects the app: who calls what, and which checks of the detector these
// days make possible. It counts every request and estimates nothing.
//
// A summary names real callers. It is for the operator's terminal and must
// never go to a model or a public page.
package profile

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	// maxListed bounds the busiest operations of a summary.
	maxListed = 3
	maxName   = 72
	// maxShift is the longest working day, in hours, that a summary calls
	// certain hours.
	maxShift = 6
	day      = 24 * time.Hour
)

// Rules are the settings of the detector's comparison.
type Rules struct {
	Window, Period time.Duration
	// MaxRows is the most requests that one full comparison reads. Above it,
	// the detector looks for no new caller.
	MaxRows int
	// SurgeFloor is the fewest requests in a window that count as a surge.
	SurgeFloor int
}

// Surge says what the detector notices from the first day on.
func (r Rules) Surge() string {
	return "Far more requests than usual, from " + cases.Thousands(int64(r.SurgeFloor)) + " in " + Duration(r.Window)
}

// Profile counts one stretch of requests.
type Profile struct {
	rules       Rules
	first, last time.Time
	requests    int
	operations  map[string]*operation
	callers     map[string]*caller
	// windows counts the requests of each window, and hours holds each hour
	// with a request.
	windows map[time.Time]int
	hours   map[time.Time]bool
	// holes are the times without a request that are longer than a window. The
	// detector does not count them as seen.
	holes []inquiry.Interval
}

type operation struct {
	requests, unnamed int
	callers           map[string]bool
}

type caller struct {
	requests int
	days     map[time.Time]bool
	hours    [24]bool
}

// New counts requests, which must be in the order of their time and not
// empty.
func New(obs []observe.Observation, rules Rules) *Profile {
	p := &Profile{rules: rules, first: obs[0].Time, last: obs[len(obs)-1].Time, requests: len(obs), operations: map[string]*operation{},
		callers: map[string]*caller{}, windows: map[time.Time]int{}, hours: map[time.Time]bool{}}
	before := p.first
	for _, o := range obs {
		if o.Time.Sub(before) > rules.Window {
			p.holes = append(p.holes, inquiry.Interval{From: before, To: o.Time})
		}
		before = o.Time
		p.windows[o.Time.Truncate(rules.Window)]++
		p.hours[o.Time.Truncate(time.Hour)] = true
		op := p.operations[o.Operation]
		if op == nil {
			op = &operation{callers: map[string]bool{}}
			p.operations[o.Operation] = op
		}
		op.requests++
		if o.CredentialRef == "" {
			op.unnamed++
			continue
		}
		op.callers[o.CredentialRef] = true
		c := p.callers[o.CredentialRef]
		if c == nil {
			c = &caller{days: map[time.Time]bool{}}
			p.callers[o.CredentialRef] = c
		}
		c.requests++
		c.days[o.Time.Truncate(day)] = true
		c.hours[o.Time.Hour()] = true
	}
	return p
}

// Summary says in at most 12 lines what the requests show, and which checks
// work in the 24 hours from now on. stored says that the detector holds these
// requests. Without them it still learns.
func (p *Profile) Summary(now time.Time, stored bool) string {
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	line := func(head, format string, args ...any) {
		fmt.Fprintf(tw, "%s\t%s\n", head, fmt.Sprintf(format, args...))
	}
	const minute = "2006-01-02 15:04"
	callers := "no named caller"
	if n := len(p.callers); n > 0 {
		callers = count(n, "caller")
	}
	line("Sees", "%s on %s by %s", count(p.requests, "request"), count(len(p.operations), "operation"), callers)
	line("", "from %s to %s UTC", p.first.UTC().Format(minute), p.last.UTC().Format(minute))
	busiest := slices.Sorted(maps.Keys(p.operations))
	slices.SortStableFunc(busiest, func(a, b string) int { return cmp.Compare(p.operations[b].requests, p.operations[a].requests) })
	for _, name := range busiest[:min(maxListed, len(busiest))] {
		op, who := p.operations[name], ", none with a caller"
		if len(op.callers) > 0 {
			who = " by " + count(len(op.callers), "caller")
		}
		line("", "%s: %s%s", printable(name), count(op.requests, "request"), who)
	}

	busy := p.busyWindows()
	novel := "A new caller or a new operation on these routes"
	if len(p.callers) == 0 || busy > 0 {
		novel = "A new operation on these routes"
	}
	need := "up to " + Duration(inquiry.MinPriorWindows*p.rules.Period) + " of steady traffic"
	ready := p.readyHours(now)
	if !stored {
		ready = 0
	} else {
		line("Catches now", "%s.", p.rules.Surge())
	}
	switch ready {
	case 0:
		line("Still learns", "%s. That takes %s.", novel, need)
	case 24:
		line("", "%s, at each of the next 24 hours.", novel)
	default:
		line("", "%s, at %d of the next 24 hours.", novel, ready)
		line("Still learns", "The same for the other hours. That takes %s.", need)
	}
	if busy > 0 && len(p.callers) > 0 {
		line("Too busy", "Nightwatch looks for no new caller while the traffic is this high: %s of the last day", count(busy, "window"))
		line("", "had too many requests for it. See \"Busy apps\" in docs/usual.md.")
	}
	if all := int(p.last.Truncate(time.Hour).Sub(p.first.Truncate(time.Hour))/time.Hour) + 1; len(p.hours) < all {
		line("Quiet hours", "%s of %s have no request in the logs.", cases.Thousands(int64(all-len(p.hours))), count(all, "hour"))
	}
	if len(p.callers) == 0 {
		line("No caller", "No request names its caller, so Nightwatch cannot notice a new one.")
	} else if name := slices.MaxFunc(busiest, func(a, b string) int { return p.operations[a].unnamed - p.operations[b].unnamed }); p.operations[name].unnamed > 0 {
		line("No caller", "Some requests do not name their caller, most of them on %s (%s).", printable(name),
			cases.Thousands(int64(p.operations[name].unnamed)))
	}
	if name, from, to := p.shift(); name != "" {
		line("Hours", "%s works only from %02d:00 to %02d:00 UTC, seen on %s.", printable(name), from, to, count(len(p.callers[name].days), "day"))
	}
	tw.Flush()
	return b.String()
}

// readyHours counts the hours from now on in which every window has enough
// earlier windows, as the detector counts them: inside the requests, with no
// hole in them and with a request in them.
func (p *Profile) readyHours(now time.Time) int {
	ready := 0
	from := now.Truncate(time.Hour)
	for hour := range 24 {
		enough := true
		start := from.Add(time.Duration(hour) * time.Hour)
		for at := start.Truncate(p.rules.Window); at.Before(start.Add(time.Hour)); at = at.Add(p.rules.Window) {
			earlier := 0
			for k := range inquiry.PriorDays {
				if p.observed(at.Add(-time.Duration(k+1) * p.rules.Period)) {
					earlier++
				}
			}
			enough = enough && earlier >= inquiry.MinPriorWindows
		}
		if enough {
			ready++
		}
	}
	return ready
}

func (p *Profile) observed(at time.Time) bool {
	end := at.Add(p.rules.Window)
	return !at.Before(p.first) && !end.After(p.last) && p.windows[at] > 0 &&
		!slices.ContainsFunc(p.holes, func(h inquiry.Interval) bool { return h.From.Before(end) && at.Before(h.To) })
}

// busyWindows counts the windows of the last day whose comparison needs more
// than MaxRows requests.
func (p *Profile) busyWindows() int {
	n := 0
	for at := p.last.Truncate(p.rules.Window); at.After(p.last.Add(-day)); at = at.Add(-p.rules.Window) {
		rows := 0
		for k := range inquiry.PriorDays + 1 {
			rows += p.windows[at.Add(-time.Duration(k)*p.rules.Period)]
		}
		if rows > p.rules.MaxRows {
			n++
		}
	}
	return n
}

// shift returns the busiest caller that works only at certain hours of the
// day, and those hours. The app must be active at most other hours too:
// otherwise the hours are the app's, and say nothing about the caller.
func (p *Profile) shift() (found string, from, to int) {
	var active [24]int
	for h := range p.hours {
		active[h.Hour()]++
	}
	for _, name := range slices.Sorted(maps.Keys(p.callers)) {
		c := p.callers[name]
		if len(c.days) < inquiry.MinPriorWindows || found != "" && c.requests <= p.callers[found].requests {
			continue
		}
		// The longest run of idle hours ends where the work starts.
		longest, start, idle := 0, 0, 0
		for h := range 48 {
			if !c.hours[h%24] {
				idle++
				continue
			}
			if idle > longest && h >= 24 {
				longest, start = idle, h%24
			}
			idle = 0
		}
		others := 0
		for h := range longest {
			if active[(start+24-longest+h)%24] >= inquiry.MinPriorWindows {
				others++
			}
		}
		if longest >= 24-maxShift && others > longest/2 {
			found, from, to = name, start, (start+24-longest)%24
		}
	}
	return found, from, to
}

// Duration writes a length of time in its largest whole unit, such as
// "3 days" or "30 minutes".
func Duration(d time.Duration) string {
	switch {
	case d >= day && d%day == 0:
		return count(int(d/day), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return count(int(d/time.Hour), "hour")
	}
	return count(int(d.Round(time.Minute)/time.Minute), "minute")
}

func count(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return cases.Thousands(int64(n)) + " " + noun
}

// printable escapes every character that could change the terminal or hide
// text, and shortens a long name.
func printable(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n++; n > maxName {
			b.WriteString("...")
			break
		}
		if unicode.IsPrint(r) && r != unicode.ReplacementChar {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
	}
	return b.String()
}
