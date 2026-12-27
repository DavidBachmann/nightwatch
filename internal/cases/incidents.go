package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// State is an incident state from the incident state machine.
type State string

const (
	StateTriaging      State = "triaging"
	StateInvestigating State = "investigating"
)

// Step is the kind of work a job asks the investigator to do.
type Step string

const (
	StepTriage      Step = "triage"
	StepInvestigate Step = "investigate"
)

// Fingerprint groups the firings that belong to one incident: the credential
// and the signal family.
type Fingerprint struct {
	Key    detect.CredentialKey
	Signal detect.Signal
}

// Incident is a case record.
type Incident struct {
	ID          int64
	Fingerprint Fingerprint
	Severity    detect.Severity
	State       State
	Version     int
	FirstSeen   time.Time
	LastSeen    time.Time
}

// CaseID returns the incident's case ID, such as NW-42.
func (i Incident) CaseID() string { return CaseID(i.ID) }

// CaseID formats an incident number as a case ID.
func CaseID(id int64) string { return fmt.Sprintf("NW-%d", id) }

// response is what Watchman does when a signal of a given severity opens an
// incident.
func response(sev detect.Severity) (state State, step Step, page bool) {
	if sev == detect.Critical {
		return StateInvestigating, StepInvestigate, true
	}
	return StateTriaging, StepTriage, false
}

// symptom is the fixed message text for a signal. It carries no event data.
func symptom(s detect.Signal) string {
	if s == detect.ReadSurge {
		return "An integration exceeded its normal read volume. Investigation is running."
	}
	return "An integration showed unusual activity. Triage is running."
}

// recordFiring opens an incident for the signal's fingerprint, or updates the
// active one. Only a new incident queues a job and an initial page, so a
// repeated firing never pages twice.
func (s *Store) recordFiring(ctx context.Context, tx *sql.Tx, windowID int64, w detect.Window, signal detect.Signal, now time.Time) (Incident, bool, error) {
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
		if err := appendAudit(ctx, tx, now, auditIncidentUpdated, inc.CaseID(),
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
	if err := appendAudit(ctx, tx, now, auditIncidentOpened, inc.CaseID(), fmt.Sprintf("%s %s", inc.Severity, signal)); err != nil {
		return Incident{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO jobs (incident_id, step, created_at) VALUES (?, ?, ?)`,
		inc.ID, step, formatTime(now)); err != nil {
		return Incident{}, false, fmt.Errorf("insert job: %w", err)
	}
	if err := appendAudit(ctx, tx, now, auditJobQueued, inc.CaseID(), string(step)); err != nil {
		return Incident{}, false, err
	}

	if page {
		d := Delivery{InstallationID: s.installationID, IncidentID: inc.ID, UpdateNo: 1, Destination: s.opts.Destination}
		caseLink, err := url.JoinPath(s.opts.CaseLinkBase, inc.CaseID())
		if err != nil {
			return Incident{}, false, fmt.Errorf("build case link: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO deliveries (incident_id, update_no, destination, severity, symptom, observed_at, case_link,
				next_try, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.IncidentID, d.UpdateNo, d.Destination, inc.Severity, symptom(signal), formatTime(w.End()), caseLink,
			formatTime(now), formatTime(now), formatTime(now)); err != nil {
			return Incident{}, false, fmt.Errorf("insert delivery: %w", err)
		}
		if err := appendAudit(ctx, tx, now, auditPageQueued, d.Key(), "pending"); err != nil {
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
	version, first_seen, last_seen`

type scanner interface {
	Scan(dest ...any) error
}

func scanIncident(row scanner) (Incident, error) {
	var (
		inc             Incident
		first, last     string
		signal, sev, st string
	)
	if err := row.Scan(&inc.ID, &inc.Fingerprint.Key.Service, &inc.Fingerprint.Key.Environment,
		&inc.Fingerprint.Key.IntegrationRef, &inc.Fingerprint.Key.CredentialRef, &signal, &sev, &st,
		&inc.Version, &first, &last); err != nil {
		return Incident{}, err
	}
	inc.Fingerprint.Signal = detect.Signal(signal)
	inc.Severity = detect.Severity(sev)
	inc.State = State(st)
	var err error
	if inc.FirstSeen, err = parseTime(first); err != nil {
		return Incident{}, err
	}
	if inc.LastSeen, err = parseTime(last); err != nil {
		return Incident{}, err
	}
	return inc, nil
}

func activeIncident(ctx context.Context, q querier, fp Fingerprint) (Incident, bool, error) {
	row := q.QueryRowContext(ctx, `SELECT `+incidentColumns+` FROM incidents
		WHERE service = ? AND environment = ? AND integration_ref = ? AND credential_ref = ? AND signal = ?
			AND state <> 'resolved'`,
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
