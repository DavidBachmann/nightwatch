package watchman

import (
	"context"
	"net/http"
)

// protectionPage is the data of the protection page: what
// GET /protection.json returns, set out for a person. Columns hold the
// sections in page order; a wide screen shows the two columns side by
// side.
type protectionPage struct {
	Summary ProtectionSummary
	Counts  []summaryCount
	Columns [][]protectionSectionView
	Note    string
}

// summaryCount is one count of the summary line, such as "8 active".
type summaryCount struct {
	ID    string
	Value int
	Label string
}

// protectionSectionView is one section of the page.
type protectionSectionView struct {
	ID    string
	Title string
	Icon  string
	Rows  []protectionRow
}

// protectionRow is one protection with the pills, icons and texts that
// its row and its details show.
type protectionRow struct {
	Protection
	Icon         string
	IntentPill   statusPill
	EvidencePill statusPill
	Evaluated    string
	Pages        string
	InputViews   []protectionInputView
}

// protectionInputView is one input with its icon: a check, a gap or an
// open circle for unknown.
type protectionInputView struct {
	ProtectionInput
	Icon string
}

// sectionIcons are the icons of the sections and their rows. rowIcons
// give a row another icon than its section's.
var (
	sectionIcons = map[string]string{
		"access": "key", "data": "database", "evidence_health": "feed", "approved_work": "check-circle", "watches": "eye",
		"response": "shield",
	}
	rowIcons = map[string]string{"sign_in_failures": "shield"}
)

// splitAfter is the number of sections in the first column.
const splitAfter = 2

func intentPill(intent string) statusPill {
	switch intent {
	case IntentPage:
		return statusPill{toneNeutral, "send", "Page"}
	case IntentObserve:
		return statusPill{toneNeutral, "eye", "Observe"}
	}
	return statusPill{"off", "circle", "Off"}
}

// evidencePill colors an evidence state. Green marks sufficient evidence,
// amber a baseline that still learns, and coral a connected source that
// lost something. A source that nobody connected is no failure, so it
// stays grey.
func evidencePill(evidence string) statusPill {
	switch evidence {
	case EvidenceSufficient:
		return statusPill{toneHealthy, "check-circle", "Sufficient"}
	case EvidenceLearning:
		return statusPill{toneGap, "progress", "Learning"}
	case EvidenceDegraded:
		return statusPill{toneUnexplained, "alert", "Degraded"}
	case EvidenceUnavailable:
		return statusPill{toneNeutral, "circle", "Unavailable"}
	}
	return statusPill{toneNeutral, "gap", "Unknown"}
}

func inputIcon(state string) string {
	switch state {
	case inputOK:
		return "check"
	case inputMissing:
		return "gap"
	}
	return "circle"
}

// pagesText says whether a protection can page, and through which route.
func pagesText(p Protection) string {
	switch {
	case p.CanPage:
		return "Yes, through route " + p.Route + "."
	case p.Intent == IntentPage && p.Evidence == EvidenceUnavailable:
		return "Not now: it lacks the evidence it needs to find anything."
	case p.Intent == IntentPage:
		return "Not now: no current approval covers its page."
	case p.Intent == IntentObserve:
		return "No. It shows what it finds and pages nobody."
	}
	return "No. It is off."
}

func newProtectionPage(r ProtectionResponse, note string) protectionPage {
	p := protectionPage{Summary: r.Summary, Counts: summaryCounts(r.Summary), Columns: [][]protectionSectionView{{}, {}}, Note: note}
	for i, s := range r.Sections {
		sv := protectionSectionView{ID: s.ID, Title: s.Title, Icon: sectionIcons[s.ID]}
		for _, pr := range s.Protections {
			icon := sv.Icon
			if i, ok := rowIcons[pr.ID]; ok {
				icon = i
			}
			row := protectionRow{Protection: pr, Icon: icon, IntentPill: intentPill(pr.Intent),
				EvidencePill: evidencePill(pr.Evidence), Evaluated: "Never", Pages: pagesText(pr)}
			if pr.LastEvaluated != nil {
				row.Evaluated = shortTime(*pr.LastEvaluated)
			}
			for _, in := range pr.Inputs {
				row.InputViews = append(row.InputViews, protectionInputView{ProtectionInput: in, Icon: inputIcon(in.State)})
			}
			sv.Rows = append(sv.Rows, row)
		}
		col := 0
		if i >= splitAfter {
			col = 1
		}
		p.Columns[col] = append(p.Columns[col], sv)
	}
	return p
}

// summaryCounts are the counts of the summary line, which reads such as
// "8 active - 2 observing - 4 need evidence".
func summaryCounts(s ProtectionSummary) []summaryCount {
	need := "need evidence"
	if s.NeedsEvidence == 1 {
		need = "needs evidence"
	}
	return []summaryCount{{"summary-active", s.Active, "active"}, {"summary-observing", s.Observing, "observing"},
		{"summary-needs-evidence", s.NeedsEvidence, need}}
}

func (w *Watchman) protectionResponse(ctx context.Context) (ProtectionResponse, error) {
	f, err := w.protectionFacts(ctx)
	if err != nil {
		return ProtectionResponse{}, err
	}
	return protections(f), nil
}

func (w *Watchman) handleProtectionJSON(rw http.ResponseWriter, r *http.Request, _ *session) {
	resp, err := w.protectionResponse(r.Context())
	if err != nil {
		w.log.Error("read the protections", "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the protections could not be read")
		return
	}
	writeJSON(rw, http.StatusOK, resp)
}

func (w *Watchman) handleProtectionPage(rw http.ResponseWriter, r *http.Request, s *session) {
	resp, err := w.protectionResponse(r.Context())
	if err != nil {
		w.log.Error("read the protections", "err", err)
		http.Error(rw, "The protections could not be read.", http.StatusServiceUnavailable)
		return
	}
	w.writePage(rw, "protection", w.shell(s, "protection", "Protection", crumb{Label: "Protection"}),
		newProtectionPage(resp, w.protectionBaselineNote()))
}
