package detector

import (
	"context"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
)

const (
	// weeklyDelay lets the last lines and checks of the week arrive.
	weeklyDelay = 5 * time.Minute
	// weeklyInstallation is how much of the installation ID the name holds.
	weeklyInstallation = 8
)

// planWeeklyReport makes the weekly report due once for each Monday, and at
// once for a new place of the archive. The store keeps the last plan, so a
// restart repeats nothing and misses nothing.
func (w *Detector) planWeeklyReport(ctx context.Context) {
	now := w.clock.Now()
	_, monday := lastWeek(now.Add(-weeklyDelay))
	if !w.weekly || monday.Equal(w.weeklyPlanned) {
		return
	}
	if err := w.store.PlanWeeklyReport(ctx, monday, now); err != nil {
		w.log.Error("plan the weekly report", "err", err)
		return
	}
	w.weeklyPlanned = monday
}

// uploadWeeklyReport renders the report that is due and stores it in the
// archive in place of the last one. It reads only the detector's own
// database, so it never wakes the evidence service.
func (w *Detector) uploadWeeklyReport(ctx context.Context, c cases.ArchiveClaim) (cases.ArchiveFile, *archiveError) {
	due, err := w.store.WeeklyReportDue(ctx)
	if err != nil {
		return c.File, &archiveError{code: archiveNoRender, err: err}
	}
	to := due.Monday
	if due.First {
		to = w.clock.Now()
	}
	v, err := w.weeklyView(ctx, to.Add(-week), to)
	if err != nil {
		return c.File, &archiveError{code: archiveNoRender, err: err}
	}
	content, err := RenderWeeklyPDF(v)
	if err != nil {
		return c.File, &archiveError{code: archiveNoRender, slow: true, err: err}
	}
	installation := c.InstallationID[:min(len(c.InstallationID), weeklyInstallation)]
	return w.upload(ctx, c, c.Key(true), weeklyTitle+" "+installation+".pdf", cases.WeeklySubject+"-"+installation+".pdf", content)
}

// weeklyWarning says in one line why the archive lacks the last weekly
// report, or is "".
func (w *Detector) weeklyWarning(ctx context.Context) (string, error) {
	if !w.weekly {
		return "", nil
	}
	copy, err := w.store.WeeklyReportCopy(ctx)
	if err != nil {
		return "", err
	}
	if v := w.archiveView(copy); v != nil && v.State == ArchiveFailed {
		return v.Text, nil
	}
	return "", nil
}
