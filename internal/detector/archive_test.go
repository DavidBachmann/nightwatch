package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

type archiveCall struct {
	Key     string `json:"-"`
	Subject string `json:"subject"`
	Name    string `json:"name"`
	File    string `json:"file"`
	Handle  string `json:"handle"`
}

// archiveStub is the archive route of the notifier. It gives a new file the
// ID 77. status and body, when set, answer instead.
type archiveStub struct {
	mu     sync.Mutex
	calls  []archiveCall
	status int
	body   string
	// during runs inside each call.
	during func()
}

func (a *archiveStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := archiveCall{Key: r.Header.Get("Idempotency-Key")}
	json.NewDecoder(r.Body).Decode(&c)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, c)
	if a.during != nil {
		a.during()
	}
	if a.status != 0 {
		w.WriteHeader(a.status)
		io.WriteString(w, a.body)
		return
	}
	id := c.Handle
	if id == "" {
		id = "77"
	}
	fmt.Fprintf(w, `{"status": "accepted", "provider": "archive", "handle": %q, "link": "https://app.box.com/file/%s"}`, id, id)
}

func (a *archiveStub) answer(status int, body string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status, a.body = status, body
}

func (a *archiveStub) received() []archiveCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.calls)
}

func archiveHarness(t *testing.T, respond func(int, http.ResponseWriter, *http.Request)) (*harness, *archiveStub) {
	t.Helper()
	h := newHarness(t, respond, func(c *config.Config) {
		c.Notifier.Archive = "Box"
	})
	a := &archiveStub{}
	h.notifier.archive = a
	return h, a
}

func (h *harness) archiveCopy() cases.ArchiveCopy {
	h.t.Helper()
	rec, err := h.store.CaseRecord(ctx, 42)
	if err != nil || rec.Archive == nil {
		h.t.Fatalf("archive copy = %+v, %v", rec.Archive, err)
	}
	return *rec.Archive
}

const boxLink = "https://app.box.com/file/77"

const surgeFile = "NW-42 2026-12-27 0342 Integration read surge.pdf"

func TestArchiveFollowsTheCase(t *testing.T) {
	h, a := archiveHarness(t, alwaysAccept)
	h.queueSurgePage()
	h.w.archiveDue(ctx)
	calls := a.received()
	if len(calls) != 1 || calls[0].Subject != "NW-42" || calls[0].Handle != "" || calls[0].Name != surgeFile || calls[0].File != "NW-42-20261227T0342.pdf" ||
		!strings.Contains(calls[0].Key, "/NW-42/archive/") {
		t.Fatalf("first upload = %+v", calls)
	}

	h.clock.Advance(time.Hour)
	if _, err := h.w.resolve(ctx, 42, "ada", "done"); err != nil {
		t.Fatal(err)
	}
	h.w.archiveDue(ctx)
	calls = a.received()
	if len(calls) != 2 || calls[1].Handle != "77" || calls[1].Name != surgeFile || calls[1].Key == calls[0].Key {
		t.Fatalf("second upload = %+v", calls)
	}
	reads := h.countEvidenceReads()
	for range 5 {
		h.clock.Advance(time.Hour)
		h.w.archiveDue(ctx)
	}
	if n := len(a.received()); n != 2 || reads.Load() != 0 {
		t.Errorf("a case at rest made %d uploads and %d evidence reads", n-2, reads.Load())
	}
}

// The first page goes out before the file exists and gets no answer. Its
// retry repeats the text. The case file email names the file.
func TestPagesNameTheArchiveFile(t *testing.T) {
	h, _ := archiveHarness(t, func(call int, w http.ResponseWriter, _ *http.Request) {
		if call == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		accept(w)
	})
	h.w.exportTo = config.ExportEmail
	h.queueSurgePage()
	h.w.deliverDue(ctx)
	h.w.archiveDue(ctx)
	if c := h.archiveCopy(); c.Link != boxLink {
		t.Fatalf("copy = %+v", c)
	}
	h.clock.Advance(time.Minute)
	h.w.deliverDue(ctx)
	_, messages := h.notifier.calls()
	if len(messages) != 2 || messages[0].Archive == nil || *messages[0].Archive != (notify.ArchiveRef{}) ||
		messages[1].Archive == nil || *messages[1].Archive != (notify.ArchiveRef{}) {
		t.Errorf("attempts = %+v, want both without a file", messages)
	}
	if _, err := h.w.resolve(ctx, 42, "ada", "done"); err != nil {
		t.Fatal(err)
	}
	h.w.deliverDue(ctx)
	if refs := h.notifier.exportRefs; len(refs) != 1 || refs[0] == nil || refs[0].Handle != "77" {
		t.Errorf("exports = %v, want the file 77", refs)
	}
}

// An outage of a day heals by itself, and the waits stay bounded.
func TestArchiveOutageHeals(t *testing.T) {
	h, a := archiveHarness(t, alwaysAccept)
	h.queueSurgePage()
	a.answer(http.StatusBadGateway, `{"status": "failed", "error_code": "http_503", "retryable": true}`)
	for range 24 * 60 {
		h.w.archiveDue(ctx)
		h.clock.Advance(time.Minute)
	}
	if n := len(a.received()); n < 24*4 || n > 24*10 {
		t.Errorf("%d attempts in a day", n)
	}
	if c := h.archiveCopy(); c.LastError != "http_503" || c.Current {
		t.Errorf("copy = %+v", c)
	}
	a.answer(0, "")
	h.clock.Advance(archiveRetryCap)
	h.w.archiveDue(ctx)
	if c := h.archiveCopy(); c != (cases.ArchiveCopy{Link: boxLink, Current: true}) {
		t.Errorf("copy after the outage = %+v", c)
	}
}

func TestArchiveFailureKinds(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		code   string
		slow   bool
	}{
		"Box refuses":        {502, `{"error_code": "access_denied_insufficient_permissions"}`, "access_denied_insufficient_permissions", true},
		"the sign-in ended":  {502, `{"error_code": "connect_again"}`, "connect_again", true},
		"Box is busy":        {502, `{"error_code": "rate_limit_exceeded", "retryable": true}`, "rate_limit_exceeded", false},
		"the Sprite proxy":   {502, "", "http_502", false},
		"no connector":       {503, `{"error_code": "connector_not_connected"}`, "connector_not_connected", false},
		"an older notifier":  {404, "", "http_404", true},
		"an upload still on": {409, `{"error_code": "in_progress"}`, "in_progress", false},
	} {
		t.Run(name, func(t *testing.T) {
			h, a := archiveHarness(t, alwaysAccept)
			h.queueSurgePage()
			a.answer(tc.status, tc.body)
			h.w.archiveDue(ctx)
			if c := h.archiveCopy(); c.LastError != tc.code {
				t.Errorf("copy = %+v, want the code %s", c, tc.code)
			}
			h.clock.Advance(archiveRetryCap)
			h.w.archiveDue(ctx)
			if n := len(a.received()); (n == 1) != tc.slow {
				t.Errorf("%d attempts within %s", n, archiveRetryCap)
			}
			h.clock.Advance(archiveSlowRetry)
			h.w.archiveDue(ctx)
			if n := len(a.received()); n < 2 {
				t.Errorf("%d attempts within the slow retry", n)
			}
		})
	}
}

// While the evidence service is down, the first file goes out without it so
// that alerts have a link. The whole file follows under another key.
func TestArchiveWithoutEvidence(t *testing.T) {
	h, a := archiveHarness(t, alwaysAccept)
	h.queueSurgePage()
	h.evidence.setListDown(true)
	h.w.archiveDue(ctx)
	if c := h.archiveCopy(); c != (cases.ArchiveCopy{Link: boxLink, LastError: archiveNoEvidence}) {
		t.Fatalf("copy = %+v", c)
	}
	h.clock.Advance(time.Minute)
	h.w.archiveDue(ctx)
	if n := len(a.received()); n != 1 {
		t.Errorf("%d uploads, want no second file without evidence yet", n)
	}
	h.evidence.setListDown(false)
	h.clock.Advance(time.Minute)
	h.w.archiveDue(ctx)
	calls := a.received()
	if len(calls) != 2 || calls[0].Key != calls[1].Key+"/without-evidence" || calls[1].Handle != "77" {
		t.Errorf("uploads = %+v", calls)
	}
	if c := h.archiveCopy(); !c.Current {
		t.Errorf("copy = %+v", c)
	}
}

// The detector dies while an upload runs. The next process repeats it under
// the same key and name once the claim has run out.
func TestArchiveRestartDuringAnUpload(t *testing.T) {
	h, a := archiveHarness(t, alwaysAccept)
	h.queueSurgePage()
	c, found, err := h.store.ClaimArchive(ctx, h.clock.Now(), archiveLease)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	if _, fail := h.w.uploadCase(ctx, c); fail != nil {
		t.Fatal(fail.err)
	}
	h.store.Close()

	store, err := cases.Open(ctx, h.dbPath, cases.Options{CaseIDStart: 42, Destination: "primary",
		CaseLinkBase: h.cfg.Notifier.CaseLinkBase, Archive: "Box"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h.store, h.w.store = store, store
	h.w.archiveDue(ctx)
	if n := len(a.received()); n != 1 {
		t.Fatalf("%d uploads before the claim ran out", n)
	}
	h.clock.Advance(archiveLease)
	h.w.archiveDue(ctx)
	calls := a.received()
	if len(calls) != 2 || calls[0] != calls[1] {
		t.Errorf("uploads = %+v, want the same one twice", calls)
	}
	if c := h.archiveCopy(); !c.Current {
		t.Errorf("copy = %+v", c)
	}
}

// The page and the log tell the operator to connect the storage again.
func TestArchiveAsksForANewConnection(t *testing.T) {
	h, a := archiveHarness(t, alwaysAccept)
	h.queueSurgePage()
	a.answer(http.StatusBadGateway, `{"error_code": "connect_again"}`)
	h.w.archiveDue(ctx)
	v, err := h.w.caseView(ctx, 42)
	if err != nil || v.Archive == nil || v.Archive.Text != "Copy in Box: failed. Connect Box again in the Sprites dashboard. The upload then follows within an hour." {
		t.Errorf("view = %+v, %v", v.Archive, err)
	}
	if !strings.Contains(h.logs.String(), "connect Box again in the Sprites dashboard") {
		t.Error("the log does not ask for a new connection")
	}
}

// The section is gone from the config. The next process uploads nothing,
// shows nothing, and asks for no link in a message.
func TestArchiveTurnedOff(t *testing.T) {
	h, a := archiveHarness(t, alwaysAccept)
	h.queueSurgePage()
	h.w.archiveDue(ctx)
	h.store.Close()
	store, err := cases.Open(ctx, h.dbPath, cases.Options{CaseIDStart: 42, Destination: "primary", CaseLinkBase: h.cfg.Notifier.CaseLinkBase})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h.cfg.Notifier.Archive, h.cfg.Notifier.Export = "", config.ExportEmail
	h.store = store
	h.w = New(h.cfg, Deps{Store: store, Notifier: h.w.notifier, Investigator: h.w.investigator, Evidence: h.w.evidence, Clock: h.clock, Log: h.w.log})
	h.clock.Advance(time.Hour)
	runCtx, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	h.w.Run(runCtx)
	if _, err := h.w.resolve(ctx, 42, "ada", "done"); err != nil {
		t.Fatal(err)
	}
	h.w.deliverDue(ctx)
	if n := len(a.received()); n != 1 {
		t.Errorf("%d uploads after the archive is off", n-1)
	}
	_, messages := h.notifier.calls()
	if len(messages) != 1 || messages[0].Archive != nil || len(h.notifier.exportRefs) != 1 || h.notifier.exportRefs[0] != nil {
		t.Errorf("messages = %+v and exports %v, want both without a link", messages, h.notifier.exportRefs)
	}
	if v, err := h.w.caseView(ctx, 42); err != nil || v.Archive != nil {
		t.Errorf("view = %+v, %v", v.Archive, err)
	}
}

// The effect of a revoke comes from the feed, and no change of the case
// announces it. The archive still follows it, until the effect is final.
func TestArchiveFollowsTheEffect(t *testing.T) {
	h, _ := containmentHarness(t, func(c *config.Config) { c.Notifier.Archive = "Box" })
	a := &archiveStub{}
	h.notifier.archive = a
	h.reportCase(*modelReport(), cases.Verified, "")
	h.w.runContainment(ctx)
	if status, body := h.approve("cred-17"); status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, body)
	}
	h.w.runContainment(ctx)
	settle := func(want int, why string) {
		t.Helper()
		for range 40 {
			h.w.archiveDue(ctx)
			h.clock.Advance(effectMinGap)
		}
		if n := len(a.received()); n != want {
			t.Fatalf("%s: %d uploads, want %d", why, n, want)
		}
		if c := h.archiveCopy(); !c.Current {
			t.Fatalf("%s: copy = %+v", why, c)
		}
	}
	settle(2, "the first file, and the wait for a request")
	h.recordObservations([]observe.Observation{effectObservation("refused", "cred-17", 401, h.clock.Now())})
	settle(3, "a refused request")
	h.recordObservations([]observe.Observation{effectObservation("refused-2", "cred-17", 401, h.clock.Now())})
	settle(3, "another count of the same effect")
	h.recordObservations([]observe.Observation{effectObservation("works", "cred-17", 200, h.clock.Now())})
	settle(4, "a request that succeeded")
	if ids, err := h.store.ArchiveEffects(ctx, h.clock.Now().Add(1000*time.Hour)); err != nil || len(ids) != 0 {
		t.Errorf("effects to look at = %v, %v; want none after a final one", ids, err)
	}
}

// The looks at an effect that nothing settles get rare and then end.
func TestArchiveEffectOfAnOldAction(t *testing.T) {
	h, _ := containmentHarness(t, func(c *config.Config) { c.Notifier.Archive = "Box" })
	h.notifier.archive = &archiveStub{}
	h.reportCase(*modelReport(), cases.Verified, "")
	h.w.runContainment(ctx)
	h.approve("cred-17")
	h.w.runContainment(ctx)
	looks := 0
	for start := h.clock.Now(); h.clock.Now().Sub(start) < effectWatch+24*time.Hour; h.clock.Advance(time.Minute) {
		ids, err := h.store.ArchiveEffects(ctx, h.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) > 0 {
			looks++
			h.w.checkEffects(ctx)
		}
	}
	if ids, _ := h.store.ArchiveEffects(ctx, h.clock.Now()); len(ids) != 0 || looks > 800 {
		t.Errorf("%d looks, and %v still to come", looks, ids)
	}
}

// A change during an upload makes one more upload.
func TestArchiveChangeDuringAnUpload(t *testing.T) {
	h, a := archiveHarness(t, alwaysAccept)
	h.queueSurgePage()
	a.during = func() {
		if _, err := h.w.resolve(ctx, 42, "ada", "done"); err != nil {
			t.Error(err)
		}
		a.during = nil
	}
	h.w.archiveDue(ctx)
	if c := h.archiveCopy(); c.Current {
		t.Error("the copy without the resolution counts as current")
	}
	h.clock.Advance(cases.ArchiveGap)
	h.w.archiveDue(ctx)
	if c := h.archiveCopy(); !c.Current || len(a.received()) != 2 {
		t.Errorf("copy = %+v after %d uploads", c, len(a.received()))
	}
}

// The case page and its refresh show the state only while archiving is on.
func TestCasePageShowsTheArchive(t *testing.T) {
	h, _ := archiveHarness(t, alwaysAccept)
	h.queueSurgePage()
	_, cookie := h.signIn("")
	if _, page := h.sessionPage("/cases/NW-42", cookie); !strings.Contains(page, `<span id="archive-text">Copy in Box: waiting</span> <a id="archive-link" href="" hidden>`) {
		t.Error("the page does not show that the copy waits")
	}
	h.w.archiveDue(ctx)
	if _, page := h.sessionPage("/cases/NW-42", cookie); !strings.Contains(page,
		`<span id="archive-text">Copy in Box: up to date</span> <a id="archive-link" href="https://app.box.com/file/77">`) {
		t.Error("the page does not link to the file")
	}
	if _, v := h.caseLiveJSON("/cases/NW-42/live.json", cookie); v.Archive == nil || *v.Archive != (ArchiveView{State: ArchiveCurrent,
		Text: "Copy in Box: up to date", URL: "https://app.box.com/file/77"}) {
		t.Errorf("live view = %+v", v.Archive)
	}

	off := newHarness(t, alwaysAccept)
	off.queueSurgePage()
	_, cookie = off.signIn("")
	if _, page := off.sessionPage("/cases/NW-42", cookie); strings.Contains(page, "archive") || strings.Contains(page, "Copy in") {
		t.Error("the page shows an archive that is off")
	}
}

func TestArchiveName(t *testing.T) {
	at := time.Date(2026, 12, 31, 13, 0, 59, 0, time.UTC)
	for title, want := range map[string]string{
		"Refused customer exports":      "NW-66 2026-12-31 1300 Refused customer exports.pdf",
		"  a/b\\c\nd\u202e\u200b e. . ": "NW-66 2026-12-31 1300 a-b-c d e.pdf",
		"..":                            "NW-66 2026-12-31 1300.pdf",
		"\xff":                          "NW-66 2026-12-31 1300.pdf",
		strings.Repeat("é", 200):        "NW-66 2026-12-31 1300 " + strings.Repeat("é", 94) + ".pdf",
	} {
		v := CaseView{CaseID: "NW-66", OpenedAt: at, Title: title}
		got := archiveName(v)
		if got != want || filepath.Base(got) != got {
			t.Errorf("archiveName(%q) = %q, want %q", title, got, want)
		}
	}
	v := CaseView{CaseID: "NW-66", OpenedAt: at, Title: "Watch matched", Watch: &WatchCaseView{Name: "Refused customer exports"}}
	if got := archiveName(v); got != "NW-66 2026-12-31 1300 Refused customer exports.pdf" {
		t.Errorf("a watch case = %q", got)
	}
}
