package watchman

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

// CaptureRunForReplay captures a real run of Watchman through every stage
// into a new directory, for the replay tests of package watchman_test,
// which can import the replay package. The run plants a marker that holds
// "zq" in each operator-only value that a test can set: the name of the
// live section, the Sprite names, the delivery destination, the case link
// base, the model ID, the model's summary, and the name and reason of the
// operator who acknowledges and resolves the case. planted lists the
// markers that the capture holds, and private the other operator-only
// strings of the harness.
func CaptureRunForReplay(t *testing.T) (dir string, planted, private []string) {
	t.Helper()
	const (
		liveName    = "Zq live key zq"
		invSprite   = "zq-investigator-zq"
		notifSprite = "zq-notifier-zq"
		destination = "zq-destination-zq"
		linkBase    = "https://zq-links.example/cases"
		model       = "zqmodel/zq-model-zq"
		summary     = "zq summary of the model zq"
		actor       = "dana.zq@ops.example"
		reason      = "zq reason of the operator zq"
	)
	p := newPagingHarness(t, []string{recordsRoute}, func(c *config.Config) {
		withLive(c)
		c.Live.DisplayName = liveName
		c.Investigator.Sprite, c.Notifier.Sprite = invSprite, notifSprite
		c.Notifier.Destination, c.Notifier.CaseLinkBase = destination, linkBase
	})
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 640, hourAt(7), time.Minute, unsigned)
	dir = filepath.Join(t.TempDir(), "capture")
	r := startCaptureRun(t, p, ctx, dir)

	p.clock.Advance(time.Second)
	r.step()
	p.evaluateAt(afterWindow(hourAt(7)))
	id := p.caseAt(hourAt(7)).Incident.ID
	r.step()
	if _, _, err := p.w.acknowledge(ctx, id, actor); err != nil {
		t.Fatal(err)
	}
	p.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		res := p.ev.investigate(job)
		res.ResponseModel, res.Usage.Model = model, model
		if res.Report != nil {
			res.Report.Summary = summary
		}
		p.clock.Advance(3 * time.Second)
		r.step()
		json.NewEncoder(w).Encode(res)
	})
	p.clock.Advance(3 * time.Second)
	p.dispatch()
	r.step()
	p.clock.Set(afterWindow(hourAt(7)).Add(2 * time.Minute))
	p.dispatch()
	p.w.deliverDue(ctx)
	r.step()
	if _, err := p.w.resolve(ctx, id, actor, reason); err != nil {
		t.Fatal(err)
	}
	for r.step() {
	}
	r.wait(t)
	r.requireCaptureClean(t, dir)
	planted = []string{liveName, invSprite, destination, model, summary, actor, reason}
	// The notifier Sprite shows only while a page goes out, and the case
	// link base only in a page, so this capture holds neither.
	private = []string{notifSprite, linkBase, operatorToken, feedPassword, spritesToken, evidenceToken, auditToken, demoApp, vendorCred,
		recordsRoute, demoRecordsOp, cred.CredentialRef, cred.IntegrationRef}
	return dir, planted, private
}
