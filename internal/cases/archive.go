package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// ArchiveGap is the shortest time between two uploads of one case.
	ArchiveGap = 30 * time.Second
	// ArchiveSlowGap is the time between two uploads of a case that only
	// gets more matches. Each upload keeps a Machine and a Sprite awake, so
	// a case that never stops matching must not upload at every match.
	ArchiveSlowGap = 10 * time.Minute

	// AuditArchiveStored records a new file in the archive.
	AuditArchiveStored = "archive.stored"
)

// ArchiveCopy is the state of a case's file in the archive.
type ArchiveCopy struct {
	// Link opens the file. It is empty before the first upload.
	Link string
	// Current means that the archive holds the latest change.
	Current bool
	// LastError is the code of the last failed attempt, or "" when the last
	// one succeeded.
	LastError string
}

// ArchiveFile is a file in the archive: the notifier's handle of it, and the
// link that opens it. Both are empty before the first upload.
type ArchiveFile struct{ Handle, Link string }

// ArchiveClaim is one attempt to upload the file of a case, or the weekly
// report.
type ArchiveClaim struct {
	InstallationID string
	IncidentID     int64
	File           ArchiveFile
	// Name is the file's name, or "" before FreezeArchiveName stored it.
	Name     string
	Revision int64
	Attempts int
}

// Weekly reports the claim of the weekly report, which belongs to no case.
func (c ArchiveClaim) Weekly() bool { return c.IncidentID == weeklyRow }

// Subject is what the file is about: a case ID or WeeklySubject.
func (c ArchiveClaim) Subject() string {
	if c.Weekly() {
		return WeeklySubject
	}
	return CaseID(c.IncidentID)
}

// Key is the idempotency key of the upload. The same key means the same
// state of the case. whole is false for a file without the evidence, which
// must not stand in for the whole one.
func (c ArchiveClaim) Key(whole bool) string {
	key := fmt.Sprintf("%s/%s/archive/%d", c.InstallationID, c.Subject(), c.Revision)
	if !whole {
		key += "/without-evidence"
	}
	return key
}

// archiveTriggers mark the copy of a case as out of date. Every change of a
// case writes an audit row, except two: the effect of a containment action,
// which RecordArchiveEffect covers, and a match that later conflicts. An
// audit target is a case ID, a delivery key that holds one between slashes,
// or another name. GLOB respects case, unlike LIKE, and a target that names
// no case changes nothing, so an audit row never fails because of this. A
// case that only gets more matches, a new attempt or an answer waits for the
// slow gap.
const archiveTriggers = `
CREATE TRIGGER case_archive_audit AFTER INSERT ON audit
WHEN (NEW.target GLOB 'NW-[1-9]*' OR NEW.target GLOB '*/NW-[1-9]*')
	AND NEW.action NOT IN ('` + AuditDeliveryTry + `', '` + AuditRuleRecheck + `', '` + AuditArchiveStored + `', '` + AuditQuestionAsked + `')
BEGIN
	INSERT INTO case_archive (incident_id, not_before, due_at)
	SELECT id, NEW.at, NEW.at FROM incidents
	WHERE id = CAST(substr(NEW.target, instr('/' || NEW.target, '/NW-') + 3) AS INTEGER)
	ON CONFLICT (incident_id) DO UPDATE SET revision = revision + 1,
		pressing = MAX(pressing, NEW.action NOT IN (%QUIET%)),
		due_at = CASE WHEN NEW.action NOT IN (%QUIET%) THEN not_before
			WHEN revision > stored_revision THEN due_at
			ELSE MAX(not_before, strftime('%Y-%m-%dT%H:%M:%fZ', NEW.at, '+%SLOW% seconds')) END;
END;
CREATE TRIGGER case_archive_conflict AFTER UPDATE OF conflict ON observations
WHEN NEW.conflict <> OLD.conflict
BEGIN
	UPDATE case_archive SET revision = revision + 1,
		due_at = CASE WHEN revision > stored_revision THEN due_at
			ELSE strftime('%Y-%m-%dT%H:%M:%fZ', not_before, '+%SLOW% seconds') END
	WHERE incident_id IN (SELECT incident_id FROM incident_observations WHERE observation_id = NEW.id);
END;`

// archiveStart runs once when archiving turns on. A delivery that had an
// attempt before keeps its text without a link, because a provider refuses
// a repeated key with another text. A case that changed while archiving was
// off is out of date. not_before is ArchiveGap after the last upload.
const archiveStart = `
INSERT INTO delivery_archive (delivery_id, link, handle)
	SELECT d.id, 0, '' FROM deliveries d
	WHERE d.status = 'pending' AND d.kind IN ('page', 'export') AND (SELECT value FROM meta WHERE key = 'installation_id')
			|| '/NW-' || d.incident_id || '/' || d.update_no || '/' || d.destination
		IN (SELECT target FROM audit WHERE action = '` + AuditDeliveryTry + `')
	ON CONFLICT (delivery_id) DO NOTHING;
UPDATE case_archive SET revision = revision + 1, pressing = 1, due_at = not_before
WHERE revision = stored_revision AND strftime('%Y-%m-%dT%H:%M:%fZ', not_before, '-%GAP% seconds') < (
	SELECT MAX(i.updated_at,
		COALESCE((SELECT MAX(d.updated_at) FROM deliveries d WHERE d.incident_id = i.id), ''),
		COALESCE((SELECT MAX(COALESCE(c.proposed_at, ''), COALESCE(c.approved_at, ''), COALESCE(c.cancelled_at, ''),
			COALESCE(c.finished_at, '')) FROM containment c WHERE c.incident_id = i.id), ''))
	FROM incidents i WHERE i.id = case_archive.incident_id);`

// setArchive turns the record of archive changes on or off. The triggers
// exist only while archiving is on, so nobody else pays for it.
func (s *Store) setArchive(ctx context.Context) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var on bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'case_archive_audit')`).Scan(&on); err != nil {
			return err
		}
		query := `DROP TRIGGER IF EXISTS case_archive_audit; DROP TRIGGER IF EXISTS case_archive_conflict;`
		if s.opts.Archive != "" {
			if !on {
				query += archiveStart
			}
			query += archiveTriggers
		}
		query = strings.NewReplacer("%QUIET%", `'`+AuditIncidentUpdated+`', '`+AuditJobClaimed+`', '`+AuditQuestionAnswered+`'`,
			"%SLOW%", strconv.Itoa(int(ArchiveSlowGap/time.Second)), "%GAP%", strconv.Itoa(int(ArchiveGap/time.Second))).Replace(query)
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return err
		}
		return s.dropWeeklyReport(ctx, tx)
	})
	if err != nil {
		return fmt.Errorf("set the archive mode: %w", err)
	}
	return nil
}

// ClaimArchive takes the case whose upload is due longest, and counts the
// attempt. The claim is due again after lease, in case this process dies.
// found is false when every copy is current or waits.
func (s *Store) ClaimArchive(ctx context.Context, now time.Time, lease time.Duration) (c ArchiveClaim, found bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT incident_id, handle, link, name, revision, attempts FROM case_archive
			WHERE revision > stored_revision AND due_at <= ? ORDER BY due_at, incident_id LIMIT 1`, formatTime(now)).
			Scan(&c.IncidentID, &c.File.Handle, &c.File.Link, &c.Name, &c.Revision, &c.Attempts)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("find a due archive copy: %w", err)
		}
		found = true
		c.InstallationID = s.installationID
		c.Attempts++
		until := formatTime(now.Add(lease))
		if _, err := tx.ExecContext(ctx, `UPDATE case_archive SET attempts = ?, pressing = 0, not_before = ?, due_at = ?
			WHERE incident_id = ?`, c.Attempts, until, until, c.IncidentID); err != nil {
			return fmt.Errorf("claim the archive copy of %s: %w", CaseID(c.IncidentID), err)
		}
		return nil
	})
	return c, found, err
}

// FreezeArchiveName stores the file's name before the first upload, so a
// retry after a lost answer finds the file under the same name. A stored
// name stays.
func (s *Store) FreezeArchiveName(ctx context.Context, id int64, name string) error {
	return s.updateArchive(ctx, id, `UPDATE case_archive SET name = ? WHERE incident_id = ? AND name = ''`, name, id)
}

// StoreArchive records that the file f holds the case as it was at the
// claim. A change since then makes the case due again, soon for a pressing
// one.
func (s *Store) StoreArchive(ctx context.Context, c ArchiveClaim, f ArchiveFile, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := auditArchiveFile(ctx, tx, c, f, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE case_archive SET handle = ?1, link = ?6, label = ?7, stored_revision = ?2, attempts = 0,
			last_error = '', not_before = ?3, due_at = CASE WHEN pressing THEN ?3 ELSE ?4 END WHERE incident_id = ?5`,
			f.Handle, c.Revision, formatTime(now.Add(ArchiveGap)), formatTime(now.Add(ArchiveSlowGap)), c.IncidentID, f.Link, s.opts.Archive); err != nil {
			return fmt.Errorf("record the archive copy of %s: %w", CaseID(c.IncidentID), err)
		}
		return nil
	})
}

// auditArchiveFile records that the archive holds a file that the claim did
// not name. A new version of a known file leaves no row.
func auditArchiveFile(ctx context.Context, tx *sql.Tx, c ArchiveClaim, f ArchiveFile, now time.Time) error {
	if f.Handle == c.File.Handle {
		return nil
	}
	return appendAudit(ctx, tx, now, AuditArchiveStored, c.Subject(), "stored at "+f.Link)
}

// RetryArchive records a failed attempt with its code. The copy stays out
// of date, and no change makes it due before nextTry. f is the case's
// file after the attempt, which may be new: an attempt can store a file
// without the evidence and still count as failed.
func (s *Store) RetryArchive(ctx context.Context, c ArchiveClaim, f ArchiveFile, code string, nextTry, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := auditArchiveFile(ctx, tx, c, f, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE case_archive SET handle = ?1, link = ?5,
			label = CASE WHEN ?1 = ?6 THEN label ELSE ?7 END, last_error = ?2, not_before = ?3, due_at = ?3
			WHERE incident_id = ?4`, f.Handle, code, formatTime(nextTry), c.IncidentID, f.Link, c.File.Handle, s.opts.Archive); err != nil {
			return fmt.Errorf("record the failed upload of %s: %w", CaseID(c.IncidentID), err)
		}
		return nil
	})
}

// ReleaseArchive gives back a claim that a shutdown interrupted. The
// attempt does not count.
func (s *Store) ReleaseArchive(ctx context.Context, c ArchiveClaim, now time.Time) error {
	return s.updateArchive(ctx, c.IncidentID, `UPDATE case_archive SET attempts = attempts - 1, not_before = ?1, due_at = ?1
		WHERE incident_id = ?2`, formatTime(now), c.IncidentID)
}

func (s *Store) updateArchive(ctx context.Context, id int64, query string, args ...any) error {
	if _, err := s.db.ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("update the archive copy of %s: %w", CaseID(id), err)
	}
	return nil
}

// ArchiveEffects returns the cases whose containment action was accepted and
// whose effect is due for a look.
func (s *Store) ArchiveEffects(ctx context.Context, now time.Time) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.incident_id FROM containment c JOIN case_archive a ON a.incident_id = c.incident_id
		WHERE c.state = 'done' AND a.effect_due <= ? ORDER BY a.effect_due`, formatTime(now))
	if err != nil {
		return nil, fmt.Errorf("find the effects to check: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("find the effects to check: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// RecordArchiveEffect stores the effect of a case's action. Another effect
// than the last one makes the copy out of date. An empty effect is unknown
// and changes nothing. next is the time of the next look, and the zero time
// means that none follows.
func (s *Store) RecordArchiveEffect(ctx context.Context, id int64, effect string, next time.Time) error {
	return s.updateArchive(ctx, id, `UPDATE case_archive SET revision = revision + (?1 NOT IN ('', effect)),
		pressing = MAX(pressing, ?1 NOT IN ('', effect)), due_at = CASE WHEN ?1 IN ('', effect) THEN due_at ELSE not_before END,
		effect = CASE WHEN ?1 = '' THEN effect ELSE ?1 END, effect_due = ?2 WHERE incident_id = ?3`, effect, nullTime(next), id)
}

// archiveCopy returns the archive state of a case, or nil for a case that
// the configured storage does not hold and that is not due: one that has not
// changed since the archive is on, or whose file is in an earlier storage.
func (s *Store) archiveCopy(ctx context.Context, q querier, id int64) (*ArchiveCopy, error) {
	var (
		a     ArchiveCopy
		label string
	)
	err := q.QueryRowContext(ctx, `SELECT link, label, revision = stored_revision, last_error FROM case_archive WHERE incident_id = ?`,
		id).Scan(&a.Link, &label, &a.Current, &a.LastError)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read the archive copy of %s: %w", CaseID(id), err)
	case label == s.opts.Archive:
	case a.Current:
		return nil, nil
	default:
		a.Link = ""
	}
	return &a, nil
}

// fixArchiveLink fixes at the first attempt of d what it says about the
// archive: the case's file at that time, or the folder. Every retry then
// asks for the same text, which a provider demands under one idempotency
// key. A change of the notifier's archive section between two attempts
// still changes the text.
func (s *Store) fixArchiveLink(ctx context.Context, tx *sql.Tx, d *Delivery) error {
	if s.opts.Archive == "" || d.Kind != KindPage && d.Kind != KindExport {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO delivery_archive (delivery_id, link, handle)
		VALUES (?1, 1, COALESCE((SELECT handle FROM case_archive WHERE incident_id = ?2), '')) ON CONFLICT (delivery_id) DO NOTHING`,
		d.ID, d.IncidentID); err != nil {
		return fmt.Errorf("fix the archive link of delivery %s: %w", d.Key(), err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT link, handle FROM delivery_archive WHERE delivery_id = ?`, d.ID).
		Scan(&d.ArchiveLink, &d.ArchiveHandle); err != nil {
		return fmt.Errorf("read the archive link of delivery %s: %w", d.Key(), err)
	}
	return nil
}

// freeArchiveLink lets the next attempt of a held delivery fix the link
// again. Nothing went out, and a new approval gives it a new key.
func (s *Store) freeArchiveLink(ctx context.Context, tx *sql.Tx, d Delivery) error {
	if s.opts.Archive == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM delivery_archive WHERE delivery_id = ?`, d.ID); err != nil {
		return fmt.Errorf("free the archive link of delivery %s: %w", d.Key(), err)
	}
	return nil
}
