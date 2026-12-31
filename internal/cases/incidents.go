package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// State is an incident state from the incident state machine.
type State string

const (
	// StateDetected is the state of a watch case: detected, with no job. A
	// baseline case that an older detector opened stays in it too.
	StateDetected      State = "detected"
	StateTriaging      State = "triaging"
	StateInvestigating State = "investigating"
	StateReported      State = "reported"
	StateNeedsHuman    State = "needs_human"
	StateResolved      State = "resolved"
)

// Step is the kind of work a job asks the investigator to do.
type Step string

const (
	StepTriage      Step = "triage"
	StepInvestigate Step = "investigate"
)

// Fingerprint groups the firings that belong to one incident: the credential
// and the signal family, the watch for a watch case, or the feed, signal,
// operation and credential for a baseline case.
type Fingerprint struct {
	Key    detect.CredentialKey
	Signal detect.Signal
	// WatchID is the watch of a watch case, and 0 for any other case.
	WatchID int64
	// BaselineFeed is the feed of a baseline case, and empty for any other
	// case. Operation is the operation of its break. NoCredential marks a
	// break of the operation's completions that name no credential.
	BaselineFeed string
	Operation    string
	NoCredential bool
}

// Incident is a case record. A zero time means the event has not happened.
type Incident struct {
	ID          int64
	Fingerprint Fingerprint
	Severity    detect.Severity
	State       State
	Version     int
	FirstSeen   time.Time
	LastSeen    time.Time
	OpenedAt    time.Time
	// Assessment is the assessment of the report that operators see. It
	// is empty until an investigation reports.
	Assessment     string
	AcknowledgedAt time.Time
	AcknowledgedBy string
	ResolvedAt     time.Time
	ResolvedBy     string
	Resolution     string
	// WatchMatches counts the observations that a watch case matched and
	// that hold no conflict. WatchConflicted counts its matches whose
	// observation later turned out to conflict: they left WatchMatches.
	// FirstSeen and LastSeen of a watch case are the completion times of
	// its first and last match as recorded.
	WatchMatches    int
	WatchConflicted int
	// BaselineMembers counts the observations of a baseline case, from
	// every window it holds.
	BaselineMembers int
}

// Baseline reports whether a baseline evaluation opened the case.
func (i Incident) Baseline() bool { return i.Fingerprint.BaselineFeed != "" }

// CaseID returns the incident's case ID, such as NW-42.
func (i Incident) CaseID() string { return CaseID(i.ID) }

// CaseID formats an incident number as a case ID.
func CaseID(id int64) string { return fmt.Sprintf("NW-%d", id) }

// response is what the detector does when a signal of a given severity opens an
// incident.
func response(sev detect.Severity) (state State, step Step, page bool) {
	if sev == detect.Critical {
		return StateInvestigating, StepInvestigate, true
	}
	return StateTriaging, StepTriage, false
}

// investigationRuns ends the first page of a case that gets an
// investigation.
const investigationRuns = "An investigation runs."

// openingText is the first page of a built-in rule case, from the counts
// that its job freezes. In rules-only mode no investigation runs.
func (s *Store) openingText(sig JobSignal) string {
	if s.opts.RulesOnly {
		return caseText(sig, "")
	}
	return caseText(sig, investigationRuns)
}

// caseText says what a signal saw, followed by next. When the text would
// pass the notifier's limit, it drops the operation, then the app, then the
// signal. It never names a credential or an integration.
func caseText(sig JobSignal, next string) string {
	for _, lead := range signalLeads(sig) {
		text := strings.TrimSpace(lead + " " + next)
		if utf8.RuneCountInString(text) <= maxSymptomRunes {
			return text
		}
	}
	return next
}

// signalLeads returns the texts that say what a signal saw, longest first.
// A surge gives its count, and the usual count when the case knows it.
func signalLeads(sig JobSignal) []string {
	if sig.Reads == 0 || sig.Signal != detect.ReadSurge && sig.Signal != detect.BaselineVolumeSurge {
		return []string{signalText(sig.Signal)}
	}
	noun := "request"
	if sig.Signal == detect.ReadSurge {
		noun = "read"
	}
	if sig.Reads != 1 {
		noun += "s"
	}
	key := ""
	if sig.Key.CredentialRef != "" {
		key = " with one key"
	}
	counts := fmt.Sprintf("%s successful %s%s in %s.", Thousands(int64(sig.Reads)), noun, key,
		spanWords(sig.WindowEnd().Sub(sig.WindowStart)))
	if sig.ExpectedRequests > 0 {
		counts += fmt.Sprintf(" Usually %s.", Thousands(int64(sig.ExpectedRequests)))
	}
	var leads []string
	app := sig.Key.Service
	if sig.Operation != "" && app != "" {
		leads = append(leads, sig.Operation+" on "+app+": "+counts)
	}
	if app != "" {
		leads = append(leads, app+": "+counts)
	}
	return append(leads, counts)
}

// signalText is the fixed sentence that says what a signal saw, for a
// signal without counts.
func signalText(s detect.Signal) string {
	switch s {
	case detect.ReadSurge:
		return "An integration exceeded its normal read volume."
	case detect.BaselineVolumeSurge:
		return "A paired feed exceeded the volume of its own history."
	case detect.BaselineNewOperation:
		return "The app served an operation that its history does not show."
	case detect.BaselineNewCaller, detect.BaselineCallerChange:
		return "A paired feed served a caller that its history does not show on this operation."
	case detect.BaselineSignInFailures:
		return "A paired feed saw far more failed sign-ins than its history shows."
	}
	// Another baseline signal gets the sentence that fits every break.
	if strings.HasPrefix(string(s), "baseline_") {
		return "A paired feed broke the baseline of its own history."
	}
	return "An integration showed unusual activity."
}

// recordFiring opens an incident for the signal's fingerprint, or updates the
// active one. Only a new incident queues a job and an initial page, so a
// repeated firing never pages twice. The initial page of a critical case
// waits under the triage hold, and its job runs at once.
func (s *Store) recordFiring(ctx context.Context, tx *sql.Tx, windowID int64, w detect.Window, v Verdict, now time.Time) (Incident, bool, error) {
	signal := v.Signal
	fp := Fingerprint{Key: w.Key, Signal: signal}
	inc, found, err := activeIncident(ctx, tx, fp)
	if err != nil {
		return Incident{}, false, err
	}
	seen := formatTime(w.MinuteStart)

	if found {
		if _, err := tx.ExecContext(ctx, `
			UPDATE incidents
			SET first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?), version = version + 1, updated_at = ?
			WHERE id = ?`, seen, seen, formatTime(now), inc.ID); err != nil {
			return Incident{}, false, fmt.Errorf("update incident %s: %w", inc.CaseID(), err)
		}
		if err := linkWindow(ctx, tx, inc.ID, windowID); err != nil {
			return Incident{}, false, err
		}
		if inc, _, err = activeIncident(ctx, tx, fp); err != nil {
			return Incident{}, false, err
		}
		if err := appendAudit(ctx, tx, now, AuditIncidentUpdated, inc.CaseID(),
			fmt.Sprintf("window %s fired, version %d", seen, inc.Version)); err != nil {
			return Incident{}, false, err
		}
		return inc, false, nil
	}

	var next int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) + 1 FROM incidents`).Scan(&next); err != nil {
		return Incident{}, false, fmt.Errorf("allocate incident number: %w", err)
	}
	inc = Incident{
		ID:          max(next, s.opts.CaseIDStart),
		Fingerprint: fp,
		Severity:    signal.Severity(),
		Version:     1,
		FirstSeen:   w.MinuteStart,
		LastSeen:    w.MinuteStart,
		OpenedAt:    now,
	}
	state, step, page := response(inc.Severity)
	inc.State = state

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state,
			first_seen, last_seen, opened_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inc.ID, fp.Key.Service, fp.Key.Environment, fp.Key.IntegrationRef, fp.Key.CredentialRef, fp.Signal,
		inc.Severity, inc.State, seen, seen, formatTime(now), formatTime(now)); err != nil {
		return Incident{}, false, fmt.Errorf("insert incident: %w", err)
	}
	if err := linkWindow(ctx, tx, inc.ID, windowID); err != nil {
		return Incident{}, false, err
	}
	if err := appendAudit(ctx, tx, now, AuditIncidentOpened, inc.CaseID(), fmt.Sprintf("%s %s", inc.Severity, signal)); err != nil {
		return Incident{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO jobs (incident_id, step, created_at, updated_at, window_id, signal_reads, signal_regions,
			signal_expected_requests, signal_expected_regions)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inc.ID, step, formatTime(now), formatTime(now), windowID, w.Reads, len(w.Regions),
		v.ExpectedRequests, v.ExpectedRegions); err != nil {
		return Incident{}, false, fmt.Errorf("insert job: %w", err)
	}
	if err := appendAudit(ctx, tx, now, AuditJobQueued, inc.CaseID(), string(step)); err != nil {
		return Incident{}, false, err
	}

	if page {
		if err := s.queueTriagePage(ctx, tx, inc, queuedDelivery{
			kind:        KindPage,
			destination: s.opts.Destination,
			severity:    inc.Severity,
			symptom: s.openingText(JobSignal{Signal: signal, Key: w.Key, WindowStart: w.MinuteStart, Reads: w.Reads,
				ExpectedRequests: v.ExpectedRequests}),
			observedAt: w.End(),
		}, now); err != nil {
			return Incident{}, false, err
		}
	}
	return inc, true, nil
}

func linkWindow(ctx context.Context, tx *sql.Tx, incidentID, windowID int64) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO incident_windows (incident_id, window_id) VALUES (?, ?) ON CONFLICT DO NOTHING`,
		incidentID, windowID); err != nil {
		return fmt.Errorf("link window to incident: %w", err)
	}
	return nil
}

const incidentColumns = `id, service, environment, integration_ref, credential_ref, signal, severity, state,
	version, first_seen, last_seen, opened_at, assessment, acknowledged_at, acknowledged_by, resolved_at, resolved_by,
	resolution, watch_id, watch_matches, ` + laterConflictedSQL + `, COALESCE(baseline_feed, ''), operation, no_credential, ` +
	baselineMembersSQL

// baselineMembersSQL counts the observations of a baseline case.
const baselineMembersSQL = `(CASE WHEN incidents.baseline_feed IS NULL THEN 0 ELSE (SELECT COUNT(*) FROM incident_observations io
	WHERE io.incident_id = incidents.id) END)`

// laterConflictedSQL counts the matches of a watch case whose observation
// now holds a conflict. It runs for watch cases only, and conflicts are
// rare, so it walks the conflicted observations instead of the case's
// matches. The query must select FROM incidents without an alias.
const laterConflictedSQL = `(CASE WHEN incidents.watch_id IS NULL THEN 0 ELSE (SELECT COUNT(*) FROM observations o
	WHERE o.conflict = 1 AND EXISTS (SELECT 1 FROM incident_observations io
		WHERE io.incident_id = incidents.id AND io.observation_id = o.id)) END)`

type scanner interface {
	Scan(dest ...any) error
}

func scanIncident(row scanner) (Incident, error) {
	var (
		inc                    Incident
		first, last, opened    string
		acknowledged, resolved string
		signal, sev, st        string
		watch                  sql.NullInt64
		recorded               int
	)
	if err := row.Scan(&inc.ID, &inc.Fingerprint.Key.Service, &inc.Fingerprint.Key.Environment,
		&inc.Fingerprint.Key.IntegrationRef, &inc.Fingerprint.Key.CredentialRef, &signal, &sev, &st,
		&inc.Version, &first, &last, &opened, &inc.Assessment, &acknowledged, &inc.AcknowledgedBy,
		&resolved, &inc.ResolvedBy, &inc.Resolution, &watch, &recorded, &inc.WatchConflicted,
		&inc.Fingerprint.BaselineFeed, &inc.Fingerprint.Operation, &inc.Fingerprint.NoCredential, &inc.BaselineMembers); err != nil {
		return Incident{}, err
	}
	inc.WatchMatches = recorded - inc.WatchConflicted
	inc.Fingerprint.WatchID = watch.Int64
	inc.Fingerprint.Signal = detect.Signal(signal)
	inc.Severity = detect.Severity(sev)
	inc.State = State(st)
	for _, f := range []struct {
		from string
		to   *time.Time
	}{
		{first, &inc.FirstSeen},
		{last, &inc.LastSeen},
		{opened, &inc.OpenedAt},
		{acknowledged, &inc.AcknowledgedAt},
		{resolved, &inc.ResolvedAt},
	} {
		if f.from == "" {
			continue
		}
		t, err := parseTime(f.from)
		if err != nil {
			return Incident{}, err
		}
		*f.to = t
	}
	return inc, nil
}

func activeIncident(ctx context.Context, q querier, fp Fingerprint) (Incident, bool, error) {
	row := q.QueryRowContext(ctx, `SELECT `+incidentColumns+` FROM incidents
		WHERE service = ? AND environment = ? AND integration_ref = ? AND credential_ref = ? AND signal = ?
			AND state <> 'resolved' AND watch_id IS NULL AND baseline_feed IS NULL`,
		fp.Key.Service, fp.Key.Environment, fp.Key.IntegrationRef, fp.Key.CredentialRef, fp.Signal)
	inc, err := scanIncident(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Incident{}, false, nil
	}
	if err != nil {
		return Incident{}, false, fmt.Errorf("find active incident: %w", err)
	}
	return inc, true, nil
}

// Incidents returns all incidents in case ID order.
func (s *Store) Incidents(ctx context.Context) ([]Incident, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+incidentColumns+` FROM incidents ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query incidents: %w", err)
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, fmt.Errorf("scan incident: %w", err)
		}
		out = append(out, inc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query incidents: %w", err)
	}
	return out, nil
}
