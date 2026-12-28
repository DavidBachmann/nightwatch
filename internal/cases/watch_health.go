package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// EvidenceState is what a condition of the evidence monitor found for one
// watch.
type EvidenceState string

const (
	// EvidenceUnknown: no successful completion of the watch's operation
	// has arrived yet.
	EvidenceUnknown EvidenceState = "unknown"
	// EvidenceOK: the logs hold the evidence that the watch needs.
	EvidenceOK EvidenceState = "ok"
	// EvidenceDegraded: the logs lack the evidence that the watch needs,
	// so the watch cannot reliably detect a match.
	EvidenceDegraded EvidenceState = "degraded"
	// EvidenceGap: the watch needs the evidence, and at least one
	// completion of its window lacks it, while the watch is not degraded.
	// It shows from the first such completion and sends no notice. Only
	// WatchEvidence reports it: the stored state stays ok.
	EvidenceGap EvidenceState = "gap"
)

// ConditionCallerIdentity is the evidence that a watch which names a
// credential needs: caller identity on the successful completions of its
// operation. A route-only watch matches any caller, so this condition
// never degrades it.
const ConditionCallerIdentity = "caller_identity"

// AuditWatchEvidence records a change of a watch's evidence state.
const AuditWatchEvidence = "watch.evidence"

// HealthSettings are the thresholds of the evidence monitor. A condition
// judges the latest Window successful completions of a watch's operation.
// A watch is degraded once DegradedMissing of them fail the condition, and
// a degraded watch recovers only once RecoveredMissing or fewer fail it.
// Between the two, the watch keeps its state, so an occasional failure or
// pass does not start or end an episode.
type HealthSettings struct {
	Window           int
	DegradedMissing  int
	RecoveredMissing int
}

func (h HealthSettings) problem() string {
	switch {
	case h.Window < 1:
		return "the window holds no completion"
	case h.DegradedMissing < 1 || h.DegradedMissing > h.Window:
		return "the degraded count is outside the window"
	case h.RecoveredMissing < 0 || h.RecoveredMissing >= h.DegradedMissing:
		return "the recovered count is not below the degraded count"
	}
	return ""
}

// healthCondition is one row of the monitor's table: evidence that a watch
// needs from its feed. countText names what the condition counts in its
// window. needed reports whether a watch needs the evidence at all: a
// watch that does not never degrades and never has a gap. start returns
// the observation ID after which the condition starts to read for a watch
// that it has not read yet. read applies the condition to the observations
// after the record's cursor.
type healthCondition struct {
	code      string
	countText string
	needed    func(w Watch) bool
	start     func(ctx context.Context, tx *sql.Tx, w Watch, set HealthSettings) (int64, error)
	read      func(ctx context.Context, tx *sql.Tx, w Watch, rec EvidenceRecord, set HealthSettings) (evidenceRead, error)
}

// healthConditions is the monitor's table. A new condition joins it with a
// code of its own, and the monitor keeps a record per watch and condition.
var healthConditions = []healthCondition{
	{
		code:      ConditionCallerIdentity,
		countText: "successful completions lack caller identity",
		needed:    needsCallerIdentity,
		start:     startCallerIdentity,
		read:      readCallerIdentity,
	},
}

// evidenceStep is one change of a condition's state, at the completion
// whose time is since. missing and window are the counts of the window
// after that completion.
type evidenceStep struct {
	state           EvidenceState
	missing, window int
	since           time.Time
	// id is the observation ID of the completion, and shown and
	// shownMissing are the counts of the window after the approval
	// boundary.
	id                  int64
	shown, shownMissing int
}

// evidenceRead is what one read of a condition found: its changes of state
// in ID order, its window, the bounds of its latest gap and its cursor
// afterwards.
type evidenceRead struct {
	steps                    []evidenceStep
	recent                   string
	missingStart, missingEnd time.Time
	gapMissing, shown        int
	cursor                   int64
}

// EvidenceRecord is what one condition of the monitor last found for one
// watch. A zero time means none.
type EvidenceRecord struct {
	WatchID   int64
	Condition string
	State     EvidenceState
	// Missing counts the completions of the window that fail the
	// condition, and Window the completions in it.
	Missing int
	Window  int
	// Since is the completion time of the completion at which the
	// condition found its state.
	Since time.Time
	// GapStart and GapEnd bound the latest degraded episode, as completion
	// times. GapEnd is zero while the episode lasts. Gaps counts the
	// episodes.
	GapStart time.Time
	GapEnd   time.Time
	Gaps     int
	// MissingStart and MissingEnd bound the latest gap, as completion
	// times: the latest time in which the window held a completion that
	// fails the condition. MissingEnd is zero while the gap lasts. A watch
	// that does not need the evidence keeps both zero.
	MissingStart time.Time
	MissingEnd   time.Time
	// GapMissing counts the completions of the latest gap that fail the
	// condition. Later completions never lower it.
	GapMissing int
	// Noticed is true while the degraded notice of the current episode is
	// queued.
	Noticed bool
	// recent holds one character per completion of the window, oldest
	// first: '1' when it fails the condition.
	recent string
	cursor int64
	// shownAfter is the approval boundary: the highest observation ID when
	// an approval of new recipients kept the backlog private, or 0. shown
	// counts the latest completions of the window after it, and
	// shownMissing the ones among them that fail the condition. sinceID is
	// the observation ID of the completion at Since.
	shownAfter          int64
	shown, shownMissing int
	sinceID             int64
}

func (r *EvidenceRecord) setRecent(recent string, shown int) {
	r.recent, r.Window, r.Missing = recent, len(recent), strings.Count(recent, "1")
	r.shown = min(shown, len(recent))
	r.shownMissing = strings.Count(recent[len(recent)-r.shown:], "1")
}

// EvidenceChange is one change of a watch's evidence state that a
// MonitorWatches call recorded.
type EvidenceChange struct {
	WatchID   int64
	Condition string
	State     EvidenceState
	Missing   int
	Window    int
	Since     time.Time
}

// EvidenceReview is what one MonitorWatches call did.
type EvidenceReview struct {
	Changes []EvidenceChange
	// Notices are the notices that it queued.
	Notices []Delivery
	// Cancelled counts the held notices of disconnected watches that it
	// cancelled.
	Cancelled int
}

// healthBatch bounds the completions that one condition reads for one
// watch in one MonitorWatches call. The next call goes on from there.
const healthBatch = 5000

// evidenceRowsSQL selects the completions that count as evidence: the
// successful, live and approved ones that hold no conflict, as a watch
// match needs.
const evidenceRowsSQL = `outcome = 'success' AND conflict = 0 AND unapproved = 0 AND history_id IS NULL`

// MonitorWatches applies each condition of the monitor's table to each
// connected watch in observe-only or enabled mode, in one transaction. A
// condition reads the watch's new completions in ID order and records its
// window, state and cursor. When an enabled watch is degraded, it queues
// one notice for the episode, and when the episode ends, one recovery
// notice. Both go through the watch's page approval, and the outbox holds
// them as it holds the watch's pages, until an operator releases them. An
// observe-only watch gets the state without notices. The call also cancels
// the held notices of disconnected watches.
func (s *Store) MonitorWatches(ctx context.Context, now time.Time, set HealthSettings) (EvidenceReview, error) {
	if p := set.problem(); p != "" {
		return EvidenceReview{}, fmt.Errorf("monitor watches: %s", p)
	}
	// Most ticks of an installation without watches find nothing to do, so
	// a read checks that before the write transaction.
	var busy bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM watches WHERE mode IN ('observe_only', 'enabled')
			AND disconnected_at = '') OR EXISTS (SELECT 1 FROM deliveries WHERE watch_id IS NOT NULL AND status = 'pending')`).Scan(&busy); err != nil {
		return EvidenceReview{}, fmt.Errorf("monitor watches: %w", err)
	}
	if !busy {
		return EvidenceReview{}, nil
	}
	var r EvidenceReview
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		watches, err := activeWatches(ctx, tx)
		if err != nil {
			return err
		}
		for _, w := range watches {
			for _, c := range healthConditions {
				if err := s.monitorWatch(ctx, tx, w, c, set, now, &r); err != nil {
					return err
				}
			}
		}
		r.Cancelled, err = s.cancelWatchNotices(ctx, tx, now)
		return err
	})
	if err != nil {
		return EvidenceReview{}, fmt.Errorf("monitor watches: %w", err)
	}
	return r, nil
}

// monitorWatch applies condition c to watch w, records each change and
// queues the notices that the changes call for.
func (s *Store) monitorWatch(ctx context.Context, tx *sql.Tx, w Watch, c healthCondition, set HealthSettings, now time.Time, r *EvidenceReview) error {
	rec, found, err := evidenceRecord(ctx, tx, w.ID, c.code)
	if err != nil {
		return err
	}
	if !found {
		if rec.cursor, err = c.start(ctx, tx, w, set); err != nil {
			return err
		}
	}
	before := rec
	read, err := c.read(ctx, tx, w, rec, set)
	if err != nil {
		return err
	}
	// The first read of a watch reports only where it ends: the
	// completions before it are history, not changes.
	if !found && len(read.steps) > 1 {
		read.steps = read.steps[len(read.steps)-1:]
	}
	for _, st := range read.steps {
		switch {
		case st.state == EvidenceDegraded:
			rec.GapStart, rec.GapEnd, rec.Gaps = st.since, time.Time{}, rec.Gaps+1
		case rec.State == EvidenceDegraded:
			rec.GapEnd = st.since
		}
		rec.State, rec.Missing, rec.Window, rec.Since = st.state, st.missing, st.window, st.since
		rec.sinceID, rec.shown, rec.shownMissing = st.id, st.shown, st.shownMissing
		r.Changes = append(r.Changes, EvidenceChange{WatchID: w.ID, Condition: c.code, State: st.state, Missing: st.missing,
			Window: st.window, Since: st.since})
		if err := appendAudit(ctx, tx, now, AuditWatchEvidence, w.WatchID(),
			fmt.Sprintf("%s %s: %d of the last %d %s", c.code, st.state, st.missing, st.window, c.countText)); err != nil {
			return err
		}
		if err := s.respondToEvidence(ctx, tx, w, &rec, now, r); err != nil {
			return err
		}
	}
	rec.setRecent(read.recent, read.shown)
	rec.MissingStart, rec.MissingEnd, rec.GapMissing = read.missingStart, read.missingEnd, read.gapMissing
	rec.cursor = read.cursor
	// A watch that an operator enabled while it was degraded gets the
	// episode's notice now.
	if err := s.respondToEvidence(ctx, tx, w, &rec, now, r); err != nil {
		return err
	}
	if found && rec == before {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO watch_health (watch_id, condition, state, recent, since, gap_start, gap_end,
			gaps, missing_start, missing_end, gap_missing, shown, since_id, cursor, noticed, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (watch_id, condition) DO UPDATE SET state = excluded.state, recent = excluded.recent,
			since = excluded.since, gap_start = excluded.gap_start, gap_end = excluded.gap_end, gaps = excluded.gaps,
			missing_start = excluded.missing_start, missing_end = excluded.missing_end, gap_missing = excluded.gap_missing,
			shown = excluded.shown, since_id = excluded.since_id, cursor = excluded.cursor,
			noticed = excluded.noticed, updated_at = excluded.updated_at`,
		rec.WatchID, rec.Condition, rec.State, rec.recent, optionalTimeText(rec.Since), optionalTimeText(rec.GapStart),
		optionalTimeText(rec.GapEnd), rec.Gaps, optionalTimeText(rec.MissingStart), optionalTimeText(rec.MissingEnd),
		rec.GapMissing, rec.shown, rec.sinceID, rec.cursor, rec.Noticed, formatTime(now)); err != nil {
		return fmt.Errorf("record the evidence of %s: %w", w.WatchID(), err)
	}
	return nil
}

func optionalTimeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t)
}

// respondToEvidence queues the notice that rec calls for: the degraded
// notice of the episode once, while w is enabled, and a recovery notice
// after a degraded notice, also when w is in observe-only mode by then.
//
// After an approval of new recipients that kept the backlog private, a
// notice shows only what the new recipients may see: the counts of the
// completions after the approval, and the time only when its completion
// came after the approval. While the window still holds earlier
// completions, the notice says that its counts cover only the requests
// since the approval. A degraded notice whose later completions all carry
// caller identity shows no counts, and no counts is also what a notice
// shows before any later completion.
func (s *Store) respondToEvidence(ctx context.Context, tx *sql.Tx, w Watch, rec *EvidenceRecord, now time.Time, r *EvidenceReview) error {
	n := WatchNotice{WatchID: w.WatchID(), Condition: rec.Condition, Operation: w.Rule.Operation, Missing: rec.Missing,
		Window: rec.Window, At: rec.Since}
	if rec.shownAfter > 0 {
		if rec.sinceID <= rec.shownAfter {
			n.At = time.Time{}
		}
		if rec.shown < rec.Window {
			n.Missing, n.Window, n.SinceApproval = rec.shownMissing, rec.shown, true
		}
	}
	switch {
	case rec.State == EvidenceDegraded && !rec.Noticed && w.Mode == WatchEnabled:
		n.State = NoticeDegraded
	case rec.State == EvidenceOK && rec.Noticed:
		n.State = NoticeRecovered
	default:
		return nil
	}
	if n.State == NoticeDegraded && n.SinceApproval && n.Missing == 0 {
		n.Window = 0
	}
	d, err := s.queueWatchNotice(ctx, tx, w, n, now)
	if err != nil {
		return err
	}
	rec.Noticed = n.State == NoticeDegraded
	r.Notices = append(r.Notices, d)
	return nil
}

func evidenceRecord(ctx context.Context, q querier, watchID int64, condition string) (EvidenceRecord, bool, error) {
	rec := EvidenceRecord{WatchID: watchID, Condition: condition, State: EvidenceUnknown}
	var recent string
	times := make([]string, 5)
	var shown int
	err := q.QueryRowContext(ctx, `SELECT state, recent, since, gap_start, gap_end, gaps, missing_start, missing_end, gap_missing,
			shown_after, shown, since_id, cursor, noticed FROM watch_health
		WHERE watch_id = ? AND condition = ?`, watchID, condition).Scan(&rec.State, &recent, &times[0], &times[1], &times[2],
		&rec.Gaps, &times[3], &times[4], &rec.GapMissing, &rec.shownAfter, &shown, &rec.sinceID, &rec.cursor, &rec.Noticed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return rec, false, nil
	case err != nil:
		return EvidenceRecord{}, false, fmt.Errorf("read the evidence of %s: %w", WatchID(watchID), err)
	}
	rec.setRecent(recent, shown)
	for i, to := range []*time.Time{&rec.Since, &rec.GapStart, &rec.GapEnd, &rec.MissingStart, &rec.MissingEnd} {
		if times[i] == "" {
			continue
		}
		if *to, err = parseTime(times[i]); err != nil {
			return EvidenceRecord{}, false, err
		}
	}
	return rec, true, nil
}

// needsCallerIdentity reports whether w matches only one credential. A
// route-only watch matches any caller.
func needsCallerIdentity(w Watch) bool { return !w.Rule.RouteOnly() }

// startCallerIdentity starts before the latest Window successful
// completions of the watch's operation, so a watch whose logs already lack
// caller identity shows it at once. Without such a completion, it starts
// after the latest observation.
func startCallerIdentity(ctx context.Context, tx *sql.Tx, w Watch, set HealthSettings) (int64, error) {
	var start sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MIN(id) - 1 FROM (SELECT id FROM observations
		WHERE source = ? AND service = ? AND environment = ? AND operation = ? AND `+evidenceRowsSQL+`
		ORDER BY id DESC LIMIT ?)`,
		w.Rule.Source, w.Rule.Service, w.Rule.Environment, w.Rule.Operation, set.Window).Scan(&start); err != nil {
		return 0, fmt.Errorf("find the latest completions of %s: %w", w.WatchID(), err)
	}
	if start.Valid {
		return start.Int64, nil
	}
	var latest int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM observations`).Scan(&latest); err != nil {
		return 0, fmt.Errorf("read the latest observation: %w", err)
	}
	return latest, nil
}

// readCallerIdentity reads the successful completions of the watch's
// operation after the cursor into the window. A watch that names a
// credential is degraded once DegradedMissing completions of the window
// lack caller identity, and recovers only once RecoveredMissing or fewer
// lack it, whichever credential the others name. Its gap opens at the first
// completion of the window without caller identity, and it closes when the
// window holds none again.
func readCallerIdentity(ctx context.Context, tx *sql.Tx, w Watch, rec EvidenceRecord, set HealthSettings) (evidenceRead, error) {
	out := evidenceRead{recent: rec.recent, missingStart: rec.MissingStart, missingEnd: rec.MissingEnd, gapMissing: rec.GapMissing,
		shown: rec.shown, cursor: rec.cursor}
	var latest int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM observations`).Scan(&latest); err != nil {
		return evidenceRead{}, fmt.Errorf("read the latest observation: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, completed_at, credential_ref = '' FROM observations
		WHERE source = ? AND service = ? AND environment = ? AND operation = ? AND id > ? AND `+evidenceRowsSQL+`
		ORDER BY id LIMIT ?`,
		w.Rule.Source, w.Rule.Service, w.Rule.Environment, w.Rule.Operation, rec.cursor, healthBatch)
	if err != nil {
		return evidenceRead{}, fmt.Errorf("read the completions of %s: %w", w.WatchID(), err)
	}
	defer rows.Close()
	needed := needsCallerIdentity(w)
	state, read, open := rec.State, 0, rec.Missing > 0
	for rows.Next() {
		var (
			completed string
			anonymous bool
		)
		if err := rows.Scan(&out.cursor, &completed, &anonymous); err != nil {
			return evidenceRead{}, fmt.Errorf("scan a completion of %s: %w", w.WatchID(), err)
		}
		read++
		flag := "0"
		if anonymous {
			flag = "1"
		}
		out.recent += flag
		if len(out.recent) > set.Window {
			out.recent = out.recent[len(out.recent)-set.Window:]
		}
		if out.cursor > rec.shownAfter {
			out.shown++
		}
		out.shown = min(out.shown, len(out.recent))
		missing := strings.Count(out.recent, "1")
		if needed && anonymous && open {
			out.gapMissing++
		}
		next := EvidenceOK
		switch {
		case !needed:
		case state == EvidenceDegraded:
			if missing > set.RecoveredMissing {
				next = EvidenceDegraded
			}
		case missing >= set.DegradedMissing:
			next = EvidenceDegraded
		}
		gapChanged := needed && open != (missing > 0)
		if next == state && !gapChanged {
			continue
		}
		at, err := parseTime(completed)
		if err != nil {
			return evidenceRead{}, err
		}
		if gapChanged {
			if open = missing > 0; open {
				out.missingStart, out.missingEnd, out.gapMissing = at, time.Time{}, 1
			} else {
				out.missingEnd = at
			}
		}
		if next != state {
			out.steps = append(out.steps, evidenceStep{state: next, missing: missing, window: len(out.recent), since: at,
				id: out.cursor, shown: out.shown, shownMissing: strings.Count(out.recent[len(out.recent)-out.shown:], "1")})
			state = next
		}
	}
	if err := rows.Err(); err != nil {
		return evidenceRead{}, fmt.Errorf("read the completions of %s: %w", w.WatchID(), err)
	}
	// Every completion up to the latest observation is read, so the next
	// read skips the other observations of the operation too.
	if read < healthBatch {
		out.cursor = max(out.cursor, latest)
	}
	return out, nil
}

// WatchEvidence is the evidence of one connected watch in observe-only or
// enabled mode.
type WatchEvidence struct {
	Watch Watch
	// Records holds the record of each condition of the monitor, in table
	// order. A condition that has not read the watch yet is unknown.
	Records []EvidenceRecord
	// HeldNotices counts the notices about the watch that the outbox holds
	// with the watch's pages.
	HeldNotices int
}

// StateOf returns the state that r shows for the watch: its stored state,
// or EvidenceGap when the watch needs the evidence, r is ok and its window
// holds a completion that lacks it.
func (e WatchEvidence) StateOf(r EvidenceRecord) EvidenceState {
	if r.State != EvidenceOK || r.Missing == 0 {
		return r.State
	}
	for _, c := range healthConditions {
		if c.code == r.Condition && c.needed(e.Watch) {
			return EvidenceGap
		}
	}
	return r.State
}

// State returns the worst state that the records show: degraded before
// gap before unknown before ok.
func (e WatchEvidence) State() EvidenceState {
	state := EvidenceOK
	for _, r := range e.Records {
		switch e.StateOf(r) {
		case EvidenceDegraded:
			return EvidenceDegraded
		case EvidenceGap:
			state = EvidenceGap
		case EvidenceUnknown:
			if state == EvidenceOK {
				state = EvidenceUnknown
			}
		}
	}
	return state
}

// WatchEvidence returns the evidence of every connected watch in
// observe-only or enabled mode, in ID order.
func (s *Store) WatchEvidence(ctx context.Context) ([]WatchEvidence, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read: %w", err)
	}
	defer tx.Rollback()
	watches, err := activeWatches(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := make([]WatchEvidence, 0, len(watches))
	for _, w := range watches {
		e := WatchEvidence{Watch: w}
		for _, c := range healthConditions {
			rec, _, err := evidenceRecord(ctx, tx, w.ID, c.code)
			if err != nil {
				return nil, err
			}
			e.Records = append(e.Records, rec)
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM deliveries WHERE status = 'pending' AND watch_id = ? AND `+
			heldDeliverySQL, w.ID).Scan(&e.HeldNotices); err != nil {
			return nil, fmt.Errorf("count the held notices of %s: %w", w.WatchID(), err)
		}
		out = append(out, e)
	}
	return out, nil
}

// The states that a watch notice reports.
const (
	NoticeDegraded  = "degraded"
	NoticeRecovered = "recovered"
)

// WatchNotice is the payload of a notice about the evidence of one watch:
// the watch ID, the operation template, the counts of the window when the
// state changed, and the completion time of the request at which it
// changed. It holds no other log value. Like a BaselineNotice, it is a
// JSON object, and its watch ID tells it apart.
type WatchNotice struct {
	WatchID   string `json:"watch_id"`
	Condition string `json:"condition"`
	// State is NoticeDegraded or NoticeRecovered.
	State     string `json:"state"`
	Operation string `json:"operation"`
	// Missing counts the successful completions without caller identity
	// among the last Window. SinceApproval means that both count only
	// completions after an approval of new recipients that kept the
	// backlog private. Then a zero Window means no counts, and a zero At
	// means that the time is from before the approval.
	Missing       int       `json:"missing"`
	Window        int       `json:"window"`
	At            time.Time `json:"at,omitzero"`
	SinceApproval bool      `json:"since_approval,omitempty"`
}

// WatchNotice returns the payload of a notice about one watch. ok is false
// for any other delivery, such as a notice whose payload lists watch IDs
// or a baseline notice.
func (d Delivery) WatchNotice() (n WatchNotice, ok bool) {
	if d.Kind != KindNotice || json.Unmarshal(d.Payload, &n) != nil || n.WatchID == "" {
		return WatchNotice{}, false
	}
	return n, true
}

// queueWatchNotice queues n for watch w under w's page approval.
func (s *Store) queueWatchNotice(ctx context.Context, tx *sql.Tx, w Watch, n WatchNotice, now time.Time) (Delivery, error) {
	payload, err := json.Marshal(n)
	if err != nil {
		return Delivery{}, err
	}
	counts := fmt.Sprintf("%d of the last %d successful requests", n.Missing, n.Window)
	switch {
	case n.SinceApproval && n.Window == 0:
		counts = ""
	case n.SinceApproval:
		counts = fmt.Sprintf("%d of the %d successful requests since the approval", n.Missing, n.Window)
	}
	symptom := fmt.Sprintf("Notice: watch %s cannot tell who calls %s: %s lack caller identity.", n.WatchID, n.Operation, counts)
	switch {
	case n.State == NoticeDegraded && counts == "":
		symptom = fmt.Sprintf("Notice: watch %s cannot tell who calls %s. The counts from before the approval stay private.",
			n.WatchID, n.Operation)
	case n.State == NoticeRecovered && counts == "":
		symptom = fmt.Sprintf("Notice: the warning threshold of watch %s for %s has cleared. The counts from before the approval "+
			"stay private.", n.WatchID, n.Operation)
	case n.State == NoticeRecovered:
		symptom = fmt.Sprintf("Notice: the warning threshold of watch %s for %s has cleared: %s still lack caller identity "+
			"and stay unattributed.", n.WatchID, n.Operation, counts)
	}
	r, err := tx.ExecContext(ctx, `
		INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom, observed_at, case_link,
			next_try, created_at, updated_at, payload, approved_route, approved_version, watch_id)
		VALUES (NULL, 1, 'notice', ?, '', ?, ?, '', ?, ?, ?, ?, ?, ?, ?)`,
		s.opts.Destination, symptom, formatTime(now), formatTime(now), formatTime(now), formatTime(now), payload,
		w.ApprovedRoute, w.ApprovedVersion, w.ID)
	if err != nil {
		return Delivery{}, fmt.Errorf("insert the notice of %s: %w", w.WatchID(), err)
	}
	id, err := r.LastInsertId()
	if err != nil {
		return Delivery{}, fmt.Errorf("insert the notice of %s: %w", w.WatchID(), err)
	}
	d, err := s.scanDelivery(tx.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries WHERE id = ?`, id))
	if err != nil {
		return Delivery{}, fmt.Errorf("read the notice of %s: %w", w.WatchID(), err)
	}
	return d, appendAudit(ctx, tx, now, AuditNoticeQueued, d.Key(),
		fmt.Sprintf("pending: %s %s %s, under the approval of route %s", n.WatchID, n.Condition, n.State, w.ApprovedRoute))
}

// heldWatchNoticeSQL matches a notice about one watch that the outbox
// holds, as it holds the watch's pages: it carries no approval, or one
// that is not the watch's current page approval, or the watch does not
// page. It stays private until an operator releases it, as a held page
// does, because it names the operation and counts from before the
// approval. It is part of heldDeliverySQL.
const heldWatchNoticeSQL = `(deliveries.kind = 'notice' AND deliveries.watch_id IS NOT NULL AND EXISTS (SELECT 1 FROM watches w
	WHERE w.id = deliveries.watch_id AND (deliveries.approved_version = '' OR deliveries.approved_version <> w.approved_version
		OR ` + heldWatchSQL + `)))`

// cancelWatchNotices cancels the held notices of disconnected watches, as
// a disconnect cancels their held pages. It returns how many it cancelled.
func (s *Store) cancelWatchNotices(ctx context.Context, tx *sql.Tx, now time.Time) (int, error) {
	held, err := s.queryDeliveries(ctx, tx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE status = 'pending' AND `+heldDeliverySQL+` AND watch_id IN (SELECT id FROM watches WHERE disconnected_at <> '')
		ORDER BY id`)
	if err != nil {
		return 0, err
	}
	for _, d := range held {
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET status = 'failed', last_error = ?, updated_at = ?
			WHERE id = ? AND status = 'pending'`, CancelledHeldDelivery, formatTime(now), d.ID); err != nil {
			return 0, fmt.Errorf("cancel notice %s: %w", d.Key(), err)
		}
		if err := appendAudit(ctx, tx, now, AuditDeliveryResult, d.Key(), CancelledHeldDelivery); err != nil {
			return 0, err
		}
	}
	return len(held), nil
}
