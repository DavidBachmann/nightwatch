package replay

// The page scripts read some fields that a public frame never holds: the
// link of the live view's case, the text of a hypothesis, the detector's words
// on a case page and the projections of an evidence row. The site's copy
// of each frame adds them with fixed empty values, and the link built
// from the replay's checked case ID, so no public file can fill them.

// siteLive is a frame of the live view as the site serves it.
type siteLive struct {
	Live
	Case *siteLiveCase `json:"case"`
}

type siteLiveCase struct {
	LiveCase
	Link          string             `json:"link"`
	Investigation *siteInvestigation `json:"investigation"`
}

type siteInvestigation struct {
	Investigation
	Handoff *siteHandoff `json:"handoff"`
}

type siteHandoff struct {
	Handoff
	Hypotheses []siteHypothesis `json:"hypotheses"`
}

type siteHypothesis struct {
	Hypothesis
	Text string `json:"text"`
}

// siteCase is a case frame as the site serves it. UpdatedText names the
// frame's time, so the case page names a moment of the run and promises
// no refresh.
type siteCase struct {
	CaseLive
	UpdatedText   string             `json:"updated_text"`
	CountNote     string             `json:"count_note"`
	NextStep      string             `json:"next_step"`
	Rationale     string             `json:"rationale"`
	Impact        string             `json:"impact"`
	Gaps          []string           `json:"gaps"`
	Unknowns      []string           `json:"unknowns"`
	Timeline      []struct{}         `json:"timeline"`
	Evidence      []siteEvidence     `json:"evidence"`
	Investigation *siteInvestigation `json:"investigation"`
}

type siteEvidence struct {
	EvidenceRow
	ErrorCode string     `json:"error_code"`
	Strict    []struct{} `json:"strict"`
	Operator  []struct{} `json:"operator"`
}

// siteLiveOf is the site's copy of a frame of the live view. caseID is
// the replay's case, which verify checked against the frame.
func siteLiveOf(l Live, caseID string) siteLive {
	s := siteLive{Live: l}
	if l.Case != nil {
		s.Case = &siteLiveCase{LiveCase: *l.Case, Link: "/cases/" + caseID, Investigation: siteInvestigationOf(l.Case.Investigation)}
	}
	return s
}

// siteCaseOf is the site's copy of a case frame.
func siteCaseOf(c CaseLive) siteCase {
	s := siteCase{CaseLive: c, UpdatedText: updatedText(c.UpdatedAt), Gaps: []string{}, Unknowns: []string{}, Timeline: []struct{}{},
		Evidence: []siteEvidence{}, Investigation: siteInvestigationOf(c.Investigation)}
	for _, e := range c.Evidence {
		s.Evidence = append(s.Evidence, siteEvidence{EvidenceRow: e, Strict: []struct{}{}, Operator: []struct{}{}})
	}
	return s
}

func siteInvestigationOf(inv *Investigation) *siteInvestigation {
	if inv == nil {
		return nil
	}
	s := &siteInvestigation{Investigation: *inv}
	if h := inv.Handoff; h != nil {
		s.Handoff = &siteHandoff{Handoff: *h, Hypotheses: []siteHypothesis{}}
		for _, x := range h.Hypotheses {
			s.Handoff.Hypotheses = append(s.Handoff.Hypotheses, siteHypothesis{Hypothesis: x})
		}
	}
	return s
}
