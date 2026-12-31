package detector

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
)

// caseScript refreshes an open case page from its live.json.
//
//go:embed assets/case.js
var caseScript []byte

// maxCachedCases bounds the cases whose last evidence read the case pages
// keep.
const maxCachedCases = 64

// caseCheck is the detector's check of a case, as the case page shows it.
type caseCheck struct {
	// Verification is verified, rejected or unverified, or empty before
	// any answer.
	Verification string `json:"verification"`
	// Rules are the texts of the fixed rule's comparison, and RuleNote
	// explains them. Both are empty before the detector's scheduler check.
	Rules    []string    `json:"rules"`
	RuleNote string      `json:"rule_note"`
	Notes    []checkNote `json:"notes"`
}

// checkNote is one warning under the check: a label, a text, and
// optional data that the page sets in monospace after the text.
type checkNote struct {
	Label string `json:"label"`
	Text  string `json:"text"`
	Data  string `json:"data,omitempty"`
}

func caseCheckOf(v CaseView) caseCheck {
	c := caseCheck{Verification: v.Verification, Rules: []string{}, Notes: []checkNote{}}
	if rc := v.RuleComparison; rc != nil {
		c.Rules, c.RuleNote = rc.Texts(), ruleNote
	}
	if v.Verification == string(cases.Rejected) {
		c.Notes = append(c.Notes, checkNote{Label: "Rejected.", Text: "The detector rejected the investigator's answer, because it " +
			"does not match the evidence. This page shows the deterministic report, built from the evidence alone. Fields that failed: ",
			Data: strings.Join(v.Problems, ", ")})
	}
	if v.Notice != "" {
		c.Notes = append(c.Notes, checkNote{Label: "Not checked.", Text: v.Notice})
	}
	if dw := v.DeliveryWarning; dw != nil {
		c.Notes = append(c.Notes, checkNote{Label: "Page held.", Text: dw.Text})
	}
	return c
}

// caseEvent is one timeline entry as the case page shows it. Key stays the
// same for the same entry in every refresh, so the page adds only new
// entries.
type caseEvent struct {
	Key        string `json:"key"`
	Time       string `json:"time"`
	Source     string `json:"source"`
	Icon       string `json:"icon"`
	Text       string `json:"text"`
	EvidenceID string `json:"evidence_id,omitempty"`
	Status     string `json:"status,omitempty"`
}

func caseEventsOf(timeline []TimelineEntry) []caseEvent {
	out := make([]caseEvent, 0, len(timeline))
	seen := map[uint64]int{}
	for _, e := range timeline {
		h := fnv.New64a()
		fmt.Fprintf(h, "%d\x00%s\x00%s\x00%s\x00%s", e.At.UnixNano(), e.Source, e.Text, e.EvidenceID, e.Status)
		sum := h.Sum64()
		seen[sum]++
		out = append(out, caseEvent{Key: fmt.Sprintf("%016x-%d", sum, seen[sum]), Time: longTime(e.At), Source: e.Source,
			Icon: sourceIcon(e.Source), Text: clip(e.Text, maxShownRunes), EvidenceID: e.EvidenceID, Status: e.Status})
	}
	return out
}

// caseEvidenceCache holds the last evidence read of each case that a case
// page shows, so the refreshes of the pages do not each ask the evidence
// service, which audits every read.
type caseEvidenceCache struct {
	mu     sync.Mutex
	byCase map[int64]*cachedEvidence
}

// cachedEvidence is one case's last read. final marks a read after the
// case's job ended: the evidence cannot change then.
type cachedEvidence struct {
	mu    sync.Mutex
	read  bool
	at    time.Time
	used  time.Time
	rows  []client.OperatorEvidence
	down  bool
	final bool
}

// entry returns the cache entry of a case. A full cache drops the entry
// that a page used least recently.
func (c *caseEvidenceCache) entry(id int64, now time.Time) *cachedEvidence {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byCase == nil {
		c.byCase = map[int64]*cachedEvidence{}
	}
	e, ok := c.byCase[id]
	if !ok {
		if len(c.byCase) >= maxCachedCases {
			var oldest *int64
			var at time.Time
			for k, v := range c.byCase {
				if oldest == nil || v.used.Before(at) {
					oldest, at = &k, v.used
				}
			}
			delete(c.byCase, *oldest)
		}
		e = &cachedEvidence{}
		c.byCase[id] = e
	}
	e.used = now
	return e
}

// readsEvidence reports whether a case's evidence is in the evidence
// service. A watch case and a baseline case without a job keep their facts
// in the store.
func readsEvidence(rec cases.CaseRecord) bool {
	return len(rec.Jobs) > 0 || rec.Watch == nil && !rec.Incident.Baseline()
}

func jobRuns(rec cases.CaseRecord) bool {
	return slices.ContainsFunc(rec.Jobs, func(j cases.JobRecord) bool { return j.Status == cases.JobPending })
}

// casePageView reads the case and its evidence, as caseView does, keeps
// the evidence for the page's refreshes, and returns the case page.
func (w *Detector) casePageView(ctx context.Context, id int64) (casePage, error) {
	rec, err := w.store.CaseRecord(ctx, id)
	if err != nil {
		return casePage{}, err
	}
	if !readsEvidence(rec) {
		return casePageOf(rec, w.withContainment(ctx, rec, buildCaseView(rec, nil, false)), nil, w.sprites), nil
	}
	rows, err := w.evidence.Evidence(ctx, rec.Incident.CaseID())
	if err != nil {
		w.log.Warn("evidence service did not answer for the case view", "case_id", rec.Incident.CaseID(), "err", err)
	}
	now := w.clock.Now()
	e := w.caseEv.entry(id, now)
	e.mu.Lock()
	e.read, e.at, e.rows, e.down, e.final = true, now, rows, err != nil, err == nil && !jobRuns(rec)
	e.mu.Unlock()
	return casePageOf(rec, w.withContainment(ctx, rec, buildCaseView(rec, rows, err != nil)), rows, w.sprites), nil
}

// refreshEvidence returns the case's evidence for a refresh of its page.
// It reads the evidence service at most every liveEvidenceEvery while the
// case's job runs, and once more after the job ends. Otherwise it returns
// the stored read.
func (w *Detector) refreshEvidence(ctx context.Context, rec cases.CaseRecord, now time.Time) ([]client.OperatorEvidence, bool) {
	e := w.caseEv.entry(rec.Incident.ID, now)
	e.mu.Lock()
	defer e.mu.Unlock()
	runs := jobRuns(rec)
	if e.read && (e.final || runs && now.Sub(e.at) < liveEvidenceEvery) {
		return e.rows, e.down
	}
	caseID := rec.Incident.CaseID()
	rctx, cancel := context.WithTimeout(ctx, liveEvidenceTimeout)
	defer cancel()
	rows, err := w.evidence.Evidence(rctx, caseID)
	if err != nil {
		w.log.Warn("evidence service did not answer for the case page", "case_id", caseID, "err", err)
	}
	e.read, e.at, e.rows, e.down, e.final = true, now, rows, err != nil, err == nil && !runs
	return e.rows, e.down
}

// CaseLive answers GET /cases/{id}/live.json: the parts of the case page
// that change while the case is open. Every text in it is one that the
// case page shows.
type CaseLive struct {
	CaseID       string          `json:"case_id"`
	State        string          `json:"state"`
	StateLabel   string          `json:"state_label"`
	StateTone    string          `json:"state_tone"`
	StateIcon    string          `json:"state_icon"`
	Acknowledged *OperatorAction `json:"acknowledged"`
	Resolved     *OperatorAction `json:"resolved"`
	// Counts lead the page. CountSource, CountEvidenceID and CountNote
	// say where they come from and what they leave out.
	Counts          []liveLeadCount `json:"counts"`
	CountSource     string          `json:"count_source"`
	CountEvidenceID string          `json:"count_evidence_id"`
	CountNote       string          `json:"count_note"`
	Page            liveCasePage    `json:"page"`
	NextStep        string          `json:"next_step"`
	Rationale       string          `json:"rationale"`
	Impact          string          `json:"impact"`
	Check           caseCheck       `json:"check"`
	// HasReport reports a checked report, which the page shows after a
	// reload.
	HasReport bool        `json:"has_report"`
	Gaps      []string    `json:"gaps"`
	Unknowns  []string    `json:"unknowns"`
	Timeline  []caseEvent `json:"timeline"`
	// EvidenceError says why the evidence list is empty when the evidence
	// service did not answer.
	EvidenceError string             `json:"evidence_error"`
	Evidence      []liveEvidenceItem `json:"evidence"`
	UpdatedAt     time.Time          `json:"updated_at"`
	// Investigation is the investigator's work on the case, as on the
	// live view, or nil for a case without a job.
	Investigation *Investigation `json:"investigation"`
	// Containment is the case's containment card, or nil.
	Containment *ContainmentView `json:"containment"`
	// Archive is the state of the case's PDF in the archive, or nil.
	Archive *ArchiveView `json:"archive,omitempty"`
}

type liveLeadCount struct {
	ID    string `json:"id"`
	Value string `json:"value"`
	Label string `json:"label"`
	Tone  string `json:"tone"`
}

// liveCasePage is the state of the case's first page.
type liveCasePage struct {
	State string `json:"state"`
	Label string `json:"label"`
	Tone  string `json:"tone"`
	Hold  string `json:"hold"`
}

// liveEvidenceItem is one evidence row of the case page, with its
// projections flattened as the page shows them.
type liveEvidenceItem struct {
	EvidenceID string      `json:"evidence_id"`
	Label      string      `json:"label"`
	Tool       string      `json:"tool"`
	Collected  string      `json:"collected"`
	Status     string      `json:"status"`
	Coverage   string      `json:"coverage"`
	Truncated  bool        `json:"truncated"`
	ErrorCode  string      `json:"error_code"`
	Strict     []liveField `json:"strict"`
	Operator   []liveField `json:"operator"`
}

type liveField struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func liveFields(fs []field) []liveField {
	out := make([]liveField, 0, len(fs))
	for _, f := range fs {
		out = append(out, liveField(f))
	}
	return out
}

func (w *Detector) handleCaseScript(rw http.ResponseWriter, _ *http.Request, _ *session) {
	rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	rw.Write(investigationScript)
	rw.Write(containmentScript)
	rw.Write(caseScript)
}

func (w *Detector) handleCaseJSON(rw http.ResponseWriter, r *http.Request, _ *session) {
	id, ok := incidentID(r)
	if !ok {
		writeError(rw, http.StatusNotFound, "no such case")
		return
	}
	rec, err := w.store.CaseRecord(r.Context(), id)
	switch {
	case errors.Is(err, cases.ErrNotFound):
		writeError(rw, http.StatusNotFound, "no such case")
		return
	case err != nil:
		w.log.Error("read case", "case_id", cases.CaseID(id), "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the case could not be read")
		return
	}
	now := w.clock.Now()
	var rows []client.OperatorEvidence
	down := false
	if readsEvidence(rec) {
		rows, down = w.refreshEvidence(r.Context(), rec, now)
	}
	v := w.withContainment(r.Context(), rec, buildCaseView(rec, rows, down))
	writeJSON(rw, http.StatusOK, caseLiveOf(casePageOf(rec, v, rows, w.sprites), now))
}

func caseLiveOf(p casePage, now time.Time) CaseLive {
	st := p.Badge()
	l := CaseLive{CaseID: p.CaseID, State: p.State, StateLabel: st.Label, StateTone: st.Tone, StateIcon: st.Icon,
		Acknowledged: p.Acknowledged, Resolved: p.Resolved, Counts: []liveLeadCount{}, CountSource: p.Lead.Source,
		CountEvidenceID: p.Lead.EvidenceID, CountNote: p.Lead.Note,
		Page:     liveCasePage{State: p.Page, Label: pageStateLabels[p.Page], Tone: pageTone(p.Page)},
		NextStep: p.NextStep, Rationale: clip(p.Rationale, maxShownRunes), Impact: clip(p.Impact, maxShownRunes),
		Check: p.Check, Timeline: p.Events, EvidenceError: p.EvidenceError, Evidence: []liveEvidenceItem{}, UpdatedAt: now.UTC()}
	l.HasReport = p.Report != nil
	l.Investigation = p.Investigation
	l.Containment = p.Containment
	l.Archive = p.Archive
	l.Gaps = p.Gaps
	for _, u := range p.Unknowns {
		l.Unknowns = append(l.Unknowns, clip(u, maxShownRunes))
	}
	if l.Unknowns == nil {
		l.Unknowns = []string{}
	}
	for _, c := range p.Counts {
		l.Counts = append(l.Counts, liveLeadCount(c))
	}
	if ph := p.PageHold; ph != nil {
		l.Page.Hold = PageHoldText(*ph)
	}
	for _, e := range p.Evidence {
		l.Evidence = append(l.Evidence, liveEvidenceItem{EvidenceID: e.EvidenceID, Label: e.Label, Tool: e.Tool,
			Collected: e.CollectedAt.UTC().Format("15:04:05"), Status: e.Status, Coverage: e.Coverage, Truncated: e.Truncated,
			ErrorCode: e.ErrorCode, Strict: liveFields(fields(e.Strict)), Operator: liveFields(fields(e.Operator))})
	}
	return l
}
