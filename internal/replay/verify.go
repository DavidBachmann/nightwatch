package replay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The renderer trusts a public file beyond its hash only after verify. A
// public file passes only in the canonical form that the publisher writes,
// and a public frame only when the converter, given the frame read back
// into the detector's view, writes the same frame again, byte for byte. So
// every value of the frame meets the converter's checks: the patterns,
// the fixed sets and labels, the span of the times, the route list, and
// every sentence that a template builds from the typed values. A field
// that the converter always leaves empty must be empty. The publisher
// runs the same check on its own output before it writes.

// verify checks a public replay that loadPublic read: each frame and case
// view, the index against the frames, the case of every frame, the windows
// of the live frames, the end of the run, and the sign-in story.
func (p *public) verify(routes Routes) error {
	idx := p.idx
	p.names = Names{App: idx.App, Vendor: idx.Vendor}
	if err := p.names.Check(); err != nil {
		return fmt.Errorf("index.json: %w", err)
	}
	if !caseIDPattern.MatchString(idx.CaseID) {
		return errors.New("index.json names no case")
	}
	if p.pm.CaseID != idx.CaseID {
		return errors.New("public-manifest.json and index.json name other cases")
	}
	if len(idx.Views) > limits.caseViews {
		return fmt.Errorf("index.json names more than %d case views", limits.caseViews)
	}
	entries, err := p.entries()
	if err != nil {
		return err
	}
	if idx.StartedAt.IsZero() || idx.EndedAt.Before(idx.StartedAt) {
		return errors.New("index.json: the run has no time span")
	}
	// The capture's own times only widen the span of the public times, so
	// they must lie near the detector's.
	if cf, ct := idx.CapturedFrom, idx.CapturedTo; cf.IsZero() != ct.IsZero() || ct.Before(cf) ||
		!cf.IsZero() && (cf.Before(idx.StartedAt.Add(-lookBack)) || ct.After(idx.EndedAt.Add(lookBack))) {
		return errors.New("index.json: the capture's times do not lie near the run")
	}
	scope := Scope{Names: p.names, Routes: routes, local: true}
	scope.From, scope.To = span(idx.StartedAt, idx.EndedAt, idx.CapturedFrom, idx.CapturedTo)
	var rules *RuleComparison
	viewed := false
	for _, e := range entries {
		switch {
		case e.view != nil:
			name := viewFile(e.seq)
			if e.view.CaseID != idx.CaseID {
				return fmt.Errorf("%s: case_id: not the case of the replay", name)
			}
			if !slices.Contains(viewReasons, e.reason) {
				return fmt.Errorf("index.json: the reason of %s is not a known reason", name)
			}
			v, err := caseViewOf(*e.view)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			again, err := PublicCase(v, scope)
			if err := sameAs(name, *e.view, again, err); err != nil {
				return err
			}
			rules, viewed = e.view.RuleComparison, true
		case e.live != nil:
			name := liveFile(e.seq)
			if lc := e.live.Case; lc != nil && lc.CaseID != idx.CaseID {
				return fmt.Errorf("%s: case.case_id: not the case of the replay", name)
			}
			var v detector.LiveView
			if err := into(&v, *e.live); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			again, err := PublicLive(v, scope)
			if err := sameAs(name, *e.live, again, err); err != nil {
				return err
			}
			if lc := e.live.Case; lc != nil && lc.Title != caseTitle(idx.Kind == signInSignal, p.names) {
				return fmt.Errorf("%s: case.title: not the title of the case's signal", name)
			}
		default:
			name := caseFile(e.seq)
			if e.frame.CaseID != idx.CaseID {
				return fmt.Errorf("%s: case_id: not the case of the replay", name)
			}
			var v detector.CaseLive
			if err := into(&v, *e.frame); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			again, err := PublicCaseLive(v, scope)
			withRules(&again, rules)
			if err := sameAs(name, *e.frame, again, err); err != nil {
				return err
			}
		}
	}
	if !viewed {
		return errors.New("the public replay holds no case view")
	}
	want := buildIndex(idx.CaseID, p.names, entries)
	want.Incomplete, want.CapturedFrom, want.CapturedTo = idx.Incomplete, idx.CapturedFrom, idx.CapturedTo
	if a, b := mustJSON(idx), mustJSON(want); !bytes.Equal(a, b) {
		return fmt.Errorf("index.json: %s does not match the frames", diffPath(a, b))
	}
	if err := checkWindows(entries); err != nil {
		return err
	}
	if err := p.checkReview(entries); err != nil {
		return err
	}
	if _, why := endState(entries); !idx.Incomplete && why != "" {
		return fmt.Errorf("index.json calls the run complete, but %s", why)
	}
	if err := checkStory(entries); err != nil {
		return err
	}
	if err := checkWork(entries); err != nil {
		return err
	}
	p.run = entries
	return nil
}

// checkWindows refuses a live frame that shows a window, a closed window
// or a refusal count from before the case's window, which Publish leaves
// out.
func checkWindows(entries []publicEntry) error {
	start, ok := caseWindowStart(entries)
	if !ok {
		return nil
	}
	for _, e := range entries {
		l, field := e.live, ""
		switch {
		case l == nil:
		case l.Window != nil && earlier(l.Window.Start, l.Window.End, start):
			field = "window"
		case l.Closed != nil && earlier(l.Closed.Start, l.Closed.End, start):
			field = "closed"
		case l.Refused != nil && earlier(l.Refused.Start, l.Refused.End, start):
			field = "refused"
		}
		if field != "" {
			return fmt.Errorf("%s: %s: a period before the case's window", liveFile(e.seq), field)
		}
	}
	return nil
}

// checkReview checks the counts of the manifest's review notes: each is a
// count, and the live frames that show the case are the ones counted.
func (p *public) checkReview(entries []publicEntry) error {
	r := p.pm.Review
	for _, n := range []int{r.OtherCaseStripped, r.CaseShown, r.EarlierDropped, r.EarlierTrimmed} {
		if n < 0 || n > maxCount {
			return errors.New("public-manifest.json holds a review count that is not a count")
		}
	}
	shown := 0
	for _, e := range entries {
		if e.live != nil && e.live.Case != nil {
			shown++
		}
	}
	if shown != r.CaseShown {
		return errors.New("public-manifest.json counts other live frames with the case than the replay holds")
	}
	return nil
}

// entries lists the frames and case views that the index names, in the
// order of their seq. The index must name each file of the manifest once,
// by the name that its seq gives, and number the files from 1 without a
// gap.
func (p *public) entries() ([]publicEntry, error) {
	var out []publicEntry
	named := map[string]bool{"index.json": true}
	name := func(file, want string) error {
		if file != want {
			return fmt.Errorf("index.json names a file that does not match its seq, where %s belongs", want)
		}
		if named[file] {
			return fmt.Errorf("index.json names %s twice", file)
		}
		named[file] = true
		return nil
	}
	missing := func(file string) error {
		return fmt.Errorf("index.json names %s, which public-manifest.json does not list", file)
	}
	for _, f := range p.idx.Frames {
		switch f.Surface {
		case SurfaceLive:
			if err := name(f.File, liveFile(f.Seq)); err != nil {
				return nil, err
			}
			l, ok := p.live[f.File]
			if !ok {
				return nil, missing(f.File)
			}
			out = append(out, publicEntry{seq: f.Seq, live: &l})
		case SurfaceCase:
			if err := name(f.File, caseFile(f.Seq)); err != nil {
				return nil, err
			}
			c, ok := p.cases[f.File]
			if !ok {
				return nil, missing(f.File)
			}
			out = append(out, publicEntry{seq: f.Seq, frame: &c})
		default:
			return nil, errors.New("index.json names a surface that the replay does not know")
		}
	}
	for _, v := range p.idx.Views {
		if err := name(v.File, viewFile(v.Seq)); err != nil {
			return nil, err
		}
		c, ok := p.views[v.File]
		if !ok {
			return nil, missing(v.File)
		}
		out = append(out, publicEntry{seq: v.Seq, reason: v.Reason, view: &c})
	}
	slices.SortFunc(out, func(a, b publicEntry) int { return a.seq - b.seq })
	for i, e := range out {
		if e.seq != i+1 {
			return nil, fmt.Errorf("index.json does not number its %d files from 1 without a gap", len(out))
		}
	}
	if len(named) != len(p.pm.Files) {
		return nil, errors.New("public-manifest.json lists a file that index.json does not name")
	}
	return out, nil
}

// caseViewOf reads a public case view back into the detector's case view, so
// that PublicCase can convert it again. The report and the operation have
// other shapes there. The answer to a public delivery goes back into a
// Notifier line of the timeline, at its time. A public delivery is an
// email, so its line names the email route as the provider that accepted
// it.
func caseViewOf(c Case) (detector.CaseView, error) {
	r := c.Report
	c.Report = nil
	var v detector.CaseView
	if err := into(&v, c); err != nil {
		return v, err
	}
	if r != nil {
		rep := &report.Report{Assessment: report.Assessment(r.Assessment), Source: report.Source(r.Source),
			RecommendedAction: report.Action{Type: report.ActionType(r.RecommendedAction)}}
		if a := r.Attribution; a != nil {
			rep.Attribution = report.Attribution{MatchedRequests: a.MatchedRequests, UnmatchedRequests: a.UnmatchedRequests,
				Coverage: report.Coverage(a.Coverage)}
		}
		for _, h := range r.Hypotheses {
			rep.Hypotheses = append(rep.Hypotheses, report.Hypothesis{Status: report.HypothesisStatus(h.Status), Evidence: h.Evidence})
		}
		v.Report = rep
	}
	if v.Baseline != nil {
		v.Baseline.Operation = c.Operation
	}
	// A public session list goes back into the strict projection of the
	// evidence row that the report cites.
	if s := c.SignIn; s != nil && s.List != nil && len(s.SessionsEvidence) == 1 {
		for i := range v.Evidence {
			if v.Evidence[i].EvidenceID == s.SessionsEvidence[0] {
				v.Evidence[i].Strict = mustJSON(s.List)
			}
		}
	}
	for _, d := range c.Deliveries {
		if d.At == nil {
			continue
		}
		result := d.Status
		if d.Status == string(cases.DeliveryAccepted) {
			result += " by " + cases.ExportRoute
		}
		line := fmt.Sprintf("Page %d: %s.", d.UpdateNo, result)
		if d.Kind == string(cases.KindExport) {
			line = "Case file export: " + result + "."
		}
		v.Timeline = append(v.Timeline, detector.TimelineEntry{At: *d.At, Source: "Notifier", Text: line})
	}
	return v, nil
}

// sameAs checks that the converter wrote got from the view of want, and
// that got is want. The error names the first field that differs, never
// its value.
func sameAs(name string, want, got any, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if a, b := mustJSON(want), mustJSON(got); !bytes.Equal(a, b) {
		return fmt.Errorf("%s: %s is not what the converter writes", name, diffPath(a, b))
	}
	return nil
}

// diffPath returns the JSON path of the first value that differs between
// a and b, such as case.investigation.batches[0].heading. Both are JSON of
// a public type, so the path holds only names of that type.
func diffPath(a, b []byte) string {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return "a value"
	}
	if p := firstDiff(x, y, ""); p != "" {
		return p
	}
	return "a value"
}

func firstDiff(x, y any, at string) string {
	here := at
	if here == "" {
		here = "the file"
	}
	switch xv := x.(type) {
	case map[string]any:
		yv, ok := y.(map[string]any)
		if !ok {
			return here
		}
		var keys []string
		for k := range xv {
			keys = append(keys, k)
		}
		for k := range yv {
			if _, ok := xv[k]; !ok {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			next := k
			if at != "" {
				next = at + "." + k
			}
			if p := firstDiff(xv[k], yv[k], next); p != "" {
				return p
			}
		}
		return ""
	case []any:
		yv, ok := y.([]any)
		if !ok || len(xv) != len(yv) {
			return here
		}
		for i := range xv {
			if p := firstDiff(xv[i], yv[i], at+"["+strconv.Itoa(i)+"]"); p != "" {
				return p
			}
		}
		return ""
	}
	if reflect.DeepEqual(x, y) {
		return ""
	}
	return here
}

// checkStory checks that the sign-in story of the frames and of the case
// views' reports holds together: each session belongs to one account and
// has one place in the list, the replay-local names count from 1 without
// a gap, a shown report names at most one session to review, and each
// session that it names is one that the investigator followed.
func checkStory(entries []publicEntry) error {
	accounts, places := map[string]string{}, map[string]int{}
	sessionNames, accountNames := map[string]bool{}, map[string]bool{}
	pair := func(name, session, account string, place int) error {
		if account != "" {
			accountNames[account] = true
		}
		if session == "" {
			return nil
		}
		sessionNames[session] = true
		if a, ok := accounts[session]; ok && a != "" && account != "" && a != account {
			return fmt.Errorf("%s: %s belongs to two accounts", name, session)
		}
		if account != "" {
			accounts[session] = account
		}
		if q, ok := places[session]; ok && place > 0 && q != place {
			return fmt.Errorf("%s: %s has two places in the list", name, session)
		}
		if place > 0 {
			places[session] = place
		}
		return nil
	}
	for _, e := range entries {
		var name string
		var inv *Investigation
		var cont *Containment
		var signIn *SignIn
		switch {
		case e.view != nil:
			name, cont, signIn = viewFile(e.seq), e.view.Containment, e.view.SignIn
		case e.live != nil:
			name = liveFile(e.seq)
			if lc := e.live.Case; lc != nil {
				inv, cont = lc.Investigation, lc.Containment
			}
		default:
			name, inv, cont = caseFile(e.seq), e.frame.Investigation, e.frame.Containment
		}
		if cont != nil {
			if err := pair(name, cont.SessionRef, cont.AccountRef, 0); err != nil {
				return err
			}
		}
		if signIn != nil {
			for _, f := range signIn.Followed {
				if err := pair(name, f.SessionRef, f.AccountRef, 0); err != nil {
					return err
				}
			}
			if signIn.List != nil {
				for _, le := range signIn.List.Entries {
					if err := pair(name, le.SessionRef, le.AccountRef, 0); err != nil {
						return err
					}
				}
			}
		}
		if inv == nil {
			continue
		}
		if s := inv.Sessions; s != nil {
			for _, m := range s.Marks {
				if err := pair(name, m.SessionRef, m.AccountRef, m.Position); err != nil {
					return err
				}
			}
			for _, st := range s.Steps {
				for _, b := range st.Branches {
					if err := pair(name, b.SessionRef, b.Account, b.Position); err != nil {
						return err
					}
				}
			}
		}
		if t := inv.Tree; t != nil {
			review := 0
			for _, b := range t.Branches {
				account := b.Account
				if account == unknownAccount {
					account = ""
				}
				if err := pair(name, b.SessionRef, account, b.Position); err != nil {
					return err
				}
				if b.Review {
					review++
				}
				if inv.Sessions != nil && !followed(inv.Sessions, b.SessionRef) {
					return fmt.Errorf("%s: the shown report names %s, which the investigator did not follow", name, b.SessionRef)
				}
			}
			if review > 1 {
				return fmt.Errorf("%s: the shown report names %d sessions to review", name, review)
			}
		}
	}
	if !countsFromOne(sessionNames, "Session") || !countsFromOne(accountNames, "Account") {
		return errors.New("the replay-local names of the sessions or the accounts do not count from 1 without a gap")
	}
	return nil
}

// followed reports a session that a follow-up call followed, or that the
// list marks as followed.
func followed(s *Sessions, session string) bool {
	for _, m := range s.Marks {
		if m.SessionRef == session && m.Followed {
			return true
		}
	}
	for _, st := range s.Steps {
		for _, b := range st.Branches {
			if b.SessionRef == session {
				return true
			}
		}
	}
	return false
}

// countsFromOne reports names that are exactly "noun 1" to "noun n".
func countsFromOne(names map[string]bool, noun string) bool {
	for i := 1; i <= len(names); i++ {
		if !names[noun+" "+strconv.Itoa(i)] {
			return false
		}
	}
	return true
}
