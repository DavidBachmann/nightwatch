package detector

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

const (
	// archiveLease outlasts the evidence read and the notifier call of one
	// upload.
	archiveLease = 3 * time.Minute
	// archiveRetryCap bounds the wait after a failure that can pass on its
	// own. The attempts have no limit, so an outage of hours heals.
	archiveRetryCap = 15 * time.Minute
	// archiveSlowRetry is the wait after a refusal that a person must fix.
	archiveSlowRetry = time.Hour
	// archiveEvidenceTries is the attempt from which a case file goes out
	// without the evidence, while the evidence service does not answer.
	archiveEvidenceTries = 5
	maxArchiveName       = 120
	// The looks at the effect of a containment action.
	effectMinGap = 30 * time.Second
	effectMaxGap = 15 * time.Minute
	effectWatch  = 7 * 24 * time.Hour
)

// The codes of a failed upload that the detector finds itself.
const (
	archiveNoEvidence = "evidence_unavailable"
	archiveNoRender   = "render_failed"
	archiveTooLarge   = "file_too_large"
	archiveNoNotifier = "notifier_unreachable"
)

// The states of ArchiveView.
const (
	ArchiveCurrent = "current"
	ArchiveWaiting = "waiting"
	ArchiveFailed  = "failed"
)

// ArchiveView is the state of the case's PDF in the archive.
type ArchiveView struct {
	State string `json:"state"`
	Text  string `json:"text"`
	// URL opens the file. It is empty before the first upload.
	URL string `json:"url"`
}

func (w *Detector) archiveView(a *cases.ArchiveCopy) *ArchiveView {
	if a == nil || w.archive == "" {
		return nil
	}
	copyIn := "Copy in " + w.archive + ": "
	v := &ArchiveView{State: ArchiveWaiting, Text: copyIn + "waiting", URL: a.Link}
	switch {
	case a.Current:
		v.State, v.Text = ArchiveCurrent, copyIn+"up to date"
	case a.LastError == notify.CodeConnectAgain:
		v.State, v.Text = ArchiveFailed, copyIn+"failed. Connect "+w.archive+" again in the Sprites dashboard. The upload then follows within an hour."
	case a.LastError != "":
		v.State, v.Text = ArchiveFailed, copyIn+"failed: "+a.LastError
	}
	return v
}

// archiveRef is what a page or a case file says about the archive.
func archiveRef(d cases.Delivery) *notify.ArchiveRef {
	if !d.ArchiveLink {
		return nil
	}
	return &notify.ArchiveRef{Handle: d.ArchiveHandle}
}

// archiveDue uploads the PDF of each case that changed since its last
// upload. It has a loop of its own, so a slow archive never delays a page.
// A case at rest costs one read of the database and no call.
func (w *Detector) archiveDue(ctx context.Context) {
	w.checkEffects(ctx)
	w.planWeeklyReport(ctx)
	for range maxDeliveriesPerTick {
		if ctx.Err() != nil {
			return
		}
		c, found, err := w.store.ClaimArchive(ctx, w.clock.Now(), archiveLease)
		if err != nil {
			w.log.Error("claim an archive copy", "err", err)
			return
		}
		if !found {
			return
		}
		w.archiveCase(ctx, c)
	}
}

// checkEffects looks at the effect of each accepted containment action and
// marks the case changed when the effect is another one. The effect comes
// from the requests of the feed, so no change of the case announces it. A
// key that was refused can still work later, so only a failed effect is
// final. The looks get rarer with the age of the action, and they end after
// effectWatch.
func (w *Detector) checkEffects(ctx context.Context) {
	now := w.clock.Now()
	ids, err := w.store.ArchiveEffects(ctx, now)
	if err != nil {
		w.log.Error("find the effects to check", "err", err)
		return
	}
	for _, id := range ids {
		effect, next := w.effectNow(ctx, id, now)
		if err := w.store.RecordArchiveEffect(ctx, id, effect, next); err != nil {
			w.log.Error("record the effect of an action", "case_id", cases.CaseID(id), "err", err)
		}
	}
}

// effectNow returns the effect of a case's action, or "" when it cannot be
// read, and the time of the next look, or zero for none.
func (w *Detector) effectNow(ctx context.Context, id int64, now time.Time) (string, time.Time) {
	rec, err := w.store.CaseRecord(ctx, id)
	if err != nil || rec.Containment == nil {
		w.log.Warn("read a case for the effect of its action", "case_id", cases.CaseID(id), "err", err)
		return "", now.Add(effectMinGap)
	}
	v := containmentCard(rec, w.containment)
	age := now.Sub(rec.Containment.FinishedAt)
	next := now.Add(min(max(age/10, effectMinGap), effectMaxGap))
	switch err := w.containmentEffect(ctx, rec, v, now); {
	case err != nil:
		w.log.Warn("count the effect of an action", "case_id", cases.CaseID(id), "err", err)
		return "", next
	case v == nil:
		return "", time.Time{}
	case v.Effect.State == EffectFailed || age >= effectWatch:
		next = time.Time{}
	}
	return v.Effect.State, next
}

// archiveError is a failed upload. slow means that only a person can fix
// the cause.
type archiveError struct {
	code string
	slow bool
	err  error
}

// archiveCase makes one attempt for a case or the weekly report and records
// what became of it.
func (w *Detector) archiveCase(ctx context.Context, c cases.ArchiveClaim) {
	upload := w.uploadCase
	if c.Weekly() {
		upload = w.uploadWeeklyReport
	}
	file, fail := upload(ctx, c)
	interrupted := fail != nil && ctx.Err() != nil
	// A result counts even during a shutdown.
	ctx = context.WithoutCancel(ctx)
	now := w.clock.Now()
	attrs := []any{"subject", c.Subject(), "attempt", c.Attempts}
	var err error
	switch {
	case fail == nil:
		if err = w.store.StoreArchive(ctx, c, file, now); err == nil {
			w.log.Info("file archived", append(attrs, "link", file.Link)...)
		}
	case interrupted:
		err = w.store.ReleaseArchive(ctx, c, now)
	default:
		if fail.code == notify.CodeConnectAgain {
			w.log.Error("the archive refused the connector's sign-in: connect "+w.archive+" again in the Sprites dashboard", attrs...)
		}
		wait := backoff(c.Attempts, w.retry.base, archiveRetryCap, rand.Float64())
		if fail.slow {
			wait = backoff(1, archiveSlowRetry, archiveSlowRetry, rand.Float64())
		}
		if err = w.store.RetryArchive(ctx, c, file, fail.code, now.Add(wait), now); err == nil {
			w.log.Warn("file not archived, retry scheduled", append(attrs, "error_code", fail.code, "next_try", now.Add(wait), "err", fail.err)...)
		}
	}
	if err != nil {
		w.log.Error("record the archive result", append(attrs, "err", err)...)
	}
}

// uploadCase renders the case and stores it in the archive. It returns the
// case's file, also with an error: a file without evidence is stored,
// but the case stays due until the evidence service answers.
func (w *Detector) uploadCase(ctx context.Context, c cases.ArchiveClaim) (cases.ArchiveFile, *archiveError) {
	v, err := w.caseView(ctx, c.IncidentID)
	if err != nil {
		return c.File, &archiveError{code: archiveNoRender, err: err}
	}
	whole := v.EvidenceError == ""
	if !whole {
		// The first file gives the alerts a link, so it does not wait.
		first := c.File.Handle == "" && c.Attempts == 1
		if ctx.Err() != nil || !first && c.Attempts < archiveEvidenceTries {
			return c.File, &archiveError{code: archiveNoEvidence, err: errCaseFileWaits}
		}
		v.EvidenceError = evidenceMissingFromFile
	}
	v.Archive = nil
	content, err := RenderPDF(v, w.clock.Now())
	if err != nil {
		return c.File, &archiveError{code: archiveNoRender, slow: true, err: err}
	}
	if c.Name == "" {
		c.Name = archiveName(v)
		if err := w.store.FreezeArchiveName(ctx, c.IncidentID, c.Name); err != nil {
			return c.File, &archiveError{code: archiveNoRender, err: err}
		}
	}
	file, fail := w.upload(ctx, c, c.Key(whole), c.Name, archiveFile(v), content)
	if fail == nil && !whole {
		fail = &archiveError{code: archiveNoEvidence, err: errCaseFileWaits}
	}
	return file, fail
}

// upload hands the PDF of a claim to the notifier. After a failure it
// returns the file that the claim named.
func (w *Detector) upload(ctx context.Context, c cases.ArchiveClaim, key, name, file string, content []byte) (cases.ArchiveFile, *archiveError) {
	if len(content) > notify.MaxExportBytes {
		return c.File, &archiveError{code: archiveTooLarge, slow: true, err: fmt.Errorf("the PDF has %d bytes", len(content))}
	}
	stored, err := w.notifier.Archive(ctx, key, notify.ArchiveFile{Subject: c.Subject(), Name: name, File: file, Handle: c.File.Handle, Content: content})
	if err != nil {
		return c.File, archiveFailure(err)
	}
	return cases.ArchiveFile{Handle: stored.Handle, Link: stored.Link}, nil
}

func archiveFailure(err error) *archiveError {
	var status *notify.StatusError
	if !errors.As(err, &status) {
		return &archiveError{code: archiveNoNotifier, err: err}
	}
	f := &archiveError{code: status.Code, err: err}
	if f.code == "" {
		f.code = fmt.Sprintf("http_%d", status.Status)
	}
	switch status.Status {
	case http.StatusBadGateway:
		// Without a code, the answer is one of the Sprite proxy.
		f.slow = status.Code != "" && !status.Retryable
	case http.StatusServiceUnavailable, http.StatusConflict, http.StatusTooManyRequests:
	default:
		f.slow = status.Status < 500
	}
	return f
}

// archiveFile is the safe form of the file's name, for a storage that takes
// it in a path. A case never changes it, because the opening time is fixed.
func archiveFile(v CaseView) string {
	return v.CaseID + v.OpenedAt.UTC().Format("-20060102T1504") + ".pdf"
}

// archiveName names the PDF of a case. The opening time keeps the cases of
// a new database, whose numbers start again, apart from the old files.
func archiveName(v CaseView) string {
	subject := v.Title
	if v.Watch != nil && v.Watch.Name != "" {
		subject = v.Watch.Name
	}
	subject = strings.Map(func(r rune) rune {
		switch {
		case r == '/' || r == '\\':
			return '-'
		case !unicode.IsPrint(r):
			return ' '
		}
		return r
	}, strings.ToValidUTF8(subject, " "))
	name := []rune(v.CaseID + " " + v.OpenedAt.UTC().Format("2006-01-02 1504") + " " + strings.Join(strings.Fields(subject), " "))
	const extension = ".pdf"
	return strings.TrimRight(string(name[:min(len(name), maxArchiveName-len(extension))]), " .") + extension
}
