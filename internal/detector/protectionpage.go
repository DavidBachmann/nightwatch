package detector

import (
	"context"
	"fmt"
	"net/http"
)

// protectionPage is the data of the protection page: what
// GET /protection.json returns, set out for a person. Stages is the
// section of sign-in stages, which spans the page above the others.
// Columns hold the other sections in page order; a wide screen shows the
// two columns side by side.
type protectionPage struct {
	Summary ProtectionSummary
	Counts  []summaryCount
	Stages  *protectionSectionView
	Columns [][]protectionSectionView
	Note    string
}

// summaryCount is one count of the summary line, such as "8 active".
type summaryCount struct {
	ID    string
	Value int
	Label string
}

// protectionSectionView is one section of the page. Summary says how many
// stages of a stage section work, and which one is next.
type protectionSectionView struct {
	ID      string
	Title   string
	Icon    string
	Rows    []protectionRow
	Summary string
}

// protectionRow is one protection with the pills, icons and texts that
// its row and its details show. A stage row also has its state pill, its
// missing part and next step in words, and Next marks the first stage
// that does not work.
type protectionRow struct {
	Protection
	Icon         string
	IntentPill   statusPill
	EvidencePill statusPill
	Evaluated    string
	TimeLabel    string
	Pages        string
	InputViews   []protectionInputView
	StagePill    statusPill
	MissingText  string
	NextText     string
	Next         bool
}

// protectionInputView is one input with its icon: a check, a gap or an
// open circle for unknown.
type protectionInputView struct {
	ProtectionInput
	Icon string
}

// sectionIcons are the icons of the sections and their rows. A stage row
// shows its step in place of an icon.
var sectionIcons = map[string]string{
	"access": "key", "data": "database", "evidence_health": "feed", "approved_work": "check-circle", "watches": "eye",
	"response": "shield",
}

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

// stagePill colors a stage state. A stage that nobody set up is no
// failure, so it stays grey, as unavailable evidence does.
func stagePill(state string) statusPill {
	switch state {
	case StageWorks:
		return statusPill{toneHealthy, "check-circle", "Works"}
	case StageMissingEvidence:
		return statusPill{toneGap, "gap", "Missing evidence"}
	case StageUnknown:
		return statusPill{toneNeutral, "gap", "Not known"}
	}
	return statusPill{toneNeutral, "circle", "Not set up"}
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
	placed := 0
	for _, s := range r.Sections {
		sv := protectionSectionView{ID: s.ID, Title: s.Title, Icon: sectionIcons[s.ID]}
		for _, pr := range s.Protections {
			sv.Rows = append(sv.Rows, protectionRowOf(pr, sv.Icon))
		}
		if s.ID == stageSection {
			stageSummary(&sv)
			p.Stages = &sv
			continue
		}
		col := 0
		if placed >= splitAfter {
			col = 1
		}
		p.Columns[col] = append(p.Columns[col], sv)
		placed++
	}
	return p
}

// stageSection is the section of the sign-in stages.
const stageSection = "sign_in"

func protectionRowOf(pr Protection, icon string) protectionRow {
	row := protectionRow{Protection: pr, Icon: icon, IntentPill: intentPill(pr.Intent), EvidencePill: evidencePill(pr.Evidence),
		Evaluated: "Never", TimeLabel: "Last evaluated", Pages: pagesText(pr)}
	if pr.LastEvaluated != nil {
		row.Evaluated = shortTime(*pr.LastEvaluated)
	}
	for _, in := range pr.Inputs {
		row.InputViews = append(row.InputViews, protectionInputView{ProtectionInput: in, Icon: inputIcon(in.State)})
	}
	if st := pr.Stage; st != nil {
		row.TimeLabel, row.StagePill, row.MissingText, row.NextText = "Last checked", stagePill(st.State), st.Missing, st.NextStep
		if row.MissingText == "" {
			row.MissingText = "Nothing is missing."
		}
		if row.NextText == "" {
			row.NextText = "Nothing to do."
		}
	}
	return row
}

// stageSummary marks the first stage that does not work as the next one,
// and says how many stages work.
func stageSummary(sv *protectionSectionView) {
	works := 0
	next := -1
	for i, r := range sv.Rows {
		switch {
		case r.Stage.State == StageWorks:
			works++
		case next < 0:
			next = i
		}
	}
	sv.Summary = fmt.Sprintf("%d of %d stages work.", works, len(sv.Rows))
	if next >= 0 {
		sv.Rows[next].Next = true
		sv.Summary += " Next: " + lowerFirst(sv.Rows[next].Name) + "."
	}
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

func (w *Detector) protectionResponse(ctx context.Context) (ProtectionResponse, error) {
	f, err := w.protectionFacts(ctx)
	if err != nil {
		return ProtectionResponse{}, err
	}
	return protections(f), nil
}

func (w *Detector) handleProtectionJSON(rw http.ResponseWriter, r *http.Request, _ *session) {
	resp, err := w.protectionResponse(r.Context())
	if err != nil {
		w.log.Error("read the protections", "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the protections could not be read")
		return
	}
	writeJSON(rw, http.StatusOK, resp)
}

func (w *Detector) handleProtectionPage(rw http.ResponseWriter, r *http.Request, s *session) {
	resp, err := w.protectionResponse(r.Context())
	if err != nil {
		w.log.Error("read the protections", "err", err)
		http.Error(rw, "The protections could not be read.", http.StatusServiceUnavailable)
		return
	}
	w.writePage(rw, "protection", w.shell(s, "protection", "Protection", crumb{Label: "Protection"}),
		newProtectionPage(resp, w.protectionBaselineNote()))
}
