package replay

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// listing is what the sessions_started list said about one session when
// the investigator read it.
type listing struct {
	requests int
	flagged  string
}

var listedKey = regexp.MustCompile(`^entries\[([0-9]{1,4})\]\.(session_ref|requests_so_far|new_operation_so_far)$`)

// listedSessions reads each sessions_started list by evidence ID. A
// detector older than the request counts in the session marks still keeps
// them in that evidence, so a capture of such a detector can show the
// clues that the investigator saw. The case views hold the whole list. A
// case frame's row stops after a fixed number of fields, so it serves only
// when no view holds the list. Only an entry with a valid ref, a count and
// a known flag counts.
func listedSessions(items []item) map[string]map[string]listing {
	out := map[string]map[string]listing{}
	for _, it := range items {
		if it.view == nil {
			continue
		}
		for _, e := range it.view.Evidence {
			if e.Tool != "sessions_started" || e.Status != "ok" || out[e.EvidenceID] != nil {
				continue
			}
			var strict struct {
				Entries []struct {
					SessionRef        string `json:"session_ref"`
					RequestsSoFar     *int   `json:"requests_so_far"`
					NewOperationSoFar string `json:"new_operation_so_far"`
				} `json:"entries"`
			}
			if json.Unmarshal(e.Strict, &strict) != nil {
				continue
			}
			list := map[string]listing{}
			for _, en := range strict.Entries {
				if en.RequestsSoFar == nil || *en.RequestsSoFar < 0 || !report.ValidSessionRef(en.SessionRef) ||
					en.NewOperationSoFar == "" || !slices.Contains(flagSet, en.NewOperationSoFar) {
					continue
				}
				list[en.SessionRef] = listing{requests: *en.RequestsSoFar, flagged: en.NewOperationSoFar}
			}
			out[e.EvidenceID] = list
		}
	}
	for _, it := range items {
		if it.frame == nil {
			continue
		}
		for _, e := range it.frame.Evidence {
			if e.Tool != "sessions_started" || e.Status != "ok" || out[e.EvidenceID] != nil {
				continue
			}
			type partial struct {
				ref, requests, flagged string
			}
			entries := map[string]*partial{}
			for _, f := range e.Strict {
				m := listedKey.FindStringSubmatch(f.Key)
				if m == nil {
					continue
				}
				p := entries[m[1]]
				if p == nil {
					p = &partial{}
					entries[m[1]] = p
				}
				switch m[2] {
				case "session_ref":
					p.ref = f.Value
				case "requests_so_far":
					p.requests = f.Value
				case "new_operation_so_far":
					p.flagged = f.Value
				}
			}
			list := map[string]listing{}
			for _, p := range entries {
				n, err := strconv.Atoi(p.requests)
				if err != nil || n < 0 || !report.ValidSessionRef(p.ref) || p.flagged == "" || !slices.Contains(flagSet, p.flagged) {
					continue
				}
				list[p.ref] = listing{requests: n, flagged: p.flagged}
			}
			out[e.EvidenceID] = list
		}
	}
	return out
}

// fillListed gives each session mark without a count or a flag the values
// of its list. A mark that has either keeps its own values.
func fillListed(inv *detector.Investigation, listed map[string]map[string]listing) {
	if inv == nil || inv.Sessions == nil {
		return
	}
	list := listed[inv.Sessions.EvidenceID]
	for i := range inv.Sessions.Marks {
		m := &inv.Sessions.Marks[i]
		if m.Requests != nil || m.Flagged != "" {
			continue
		}
		if l, ok := list[m.SessionRef]; ok {
			n := l.requests
			m.Requests, m.Flagged = &n, l.flagged
		}
	}
}
