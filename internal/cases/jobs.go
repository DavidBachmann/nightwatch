package cases

import (
	"context"
	"fmt"
	"time"
)

// Job is a unit of investigator work.
type Job struct {
	ID         int64
	IncidentID int64
	Step       Step
	CreatedAt  time.Time
}

// PendingJobs returns up to limit unclaimed jobs, oldest first.
func (s *Store) PendingJobs(ctx context.Context, limit int) ([]Job, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, incident_id, step, created_at FROM jobs
		WHERE status = 'pending'
		ORDER BY created_at, id
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("query pending jobs: %w", err)
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var (
			j       Job
			step    string
			created string
		)
		if err := rows.Scan(&j.ID, &j.IncidentID, &step, &created); err != nil {
			return nil, fmt.Errorf("scan job: %w", err)
		}
		j.Step = Step(step)
		if j.CreatedAt, err = parseTime(created); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query pending jobs: %w", err)
	}
	return out, nil
}
