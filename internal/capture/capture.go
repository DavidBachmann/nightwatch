package capture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// Format names the layout of manifest.json and the files it lists.
// FormatV2 is the layout from before the views had their current JSON
// keys, which CurrentKeys gives them. FormatV1 is also from before the
// capture saved the case view. ReadManifest reads all three.
const (
	Format   = "nightwatch-capture-3"
	FormatV2 = "nightwatch-capture-2"
	FormatV1 = "nightwatch-capture-1"
)

// notice heads every manifest, so a reader of the files sees it first.
const notice = "Private capture of a Nightwatch operator view. It holds case data. Do not publish it."

// The reasons why a capture stopped.
const (
	// StopFinal: the case reached a final state, and the tail passed.
	StopFinal = "final"
	// StopMax: the capture ran for its longest time.
	StopMax = "max"
	// StopInterrupted: the context ended, as on Ctrl-C.
	StopInterrupted = "interrupted"
	// StopUnauthorized: the detector answered 401.
	StopUnauthorized = "unauthorized"
	// StopError: a redirect, an answer that holds the token, or a file
	// that could not be written.
	StopError = "error"
)

// The modes of a capture.
const (
	ModeCase = "case"
	ModeNext = "next"
)

// The reasons why the capture saved a page.
const (
	PageStart = "start"
	PageCase  = "case"
	PageState = "state"
	PageEnd   = "end"
)

const (
	livePath = "/live.json"
	// viewPath is the operator API's case view. The detector reads the token
	// there from a bearer header, not from the HTTP Basic password.
	viewPath = "/v1/incidents/"
	// endTimeout bounds the pages at the end together, also after the
	// context ended.
	endTimeout = 30 * time.Second
)

// caseIDPattern is the form of a case ID that the detector routes.
var caseIDPattern = regexp.MustCompile(`^NW-[1-9][0-9]{0,17}$`)

// The states of a case and of its first page, as the detector names them. A
// state from an answer reaches a log line or the manifest only when one
// of these sets holds it.
var (
	caseStates  = []string{"detected", "triaging", "investigating", "reported", "needs_human", "resolved"}
	pageStates  = []string{"held", "sending", "accepted", "failed", "not_sent", "none"}
	stopReasons = []string{StopFinal, StopMax, StopInterrupted, StopUnauthorized, StopError}
	modes       = []string{ModeCase, ModeNext}
)

// Options set up one capture.
type Options struct {
	// BaseURL is the detector's operator listener, such as
	// http://127.0.0.1:8081 behind a local proxy. Plain http must name a
	// loopback host.
	BaseURL string
	// Token is the operator token. The capture sends it only as the HTTP
	// Basic password.
	Token string
	// Dir receives the capture. It must be new or empty, unless Force.
	Dir   string
	Force bool
	// CaseID names the case to capture, such as NW-12. Empty means the
	// next case: the first one that the live view shows, other than the
	// one it showed at the start, that the detector opened at or after the
	// time of its first live view.
	CaseID string
	// Interval is the time between polls. Tail is how long the capture
	// goes on after the case reaches a final state. Max is the longest
	// capture.
	Interval time.Duration
	Tail     time.Duration
	Max      time.Duration
	// Now and Sleep default to the system clock and a timer.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
	// Log gets one line for each event, such as a new case state. Nil
	// discards the lines.
	Log io.Writer
}

func (o Options) check() error {
	switch {
	case o.Token == "":
		return errors.New("the operator token is empty")
	case o.Dir == "":
		return errors.New("the output directory is empty")
	case o.CaseID != "" && !caseIDPattern.MatchString(o.CaseID):
		return fmt.Errorf("case ID %q must look like NW-42", o.CaseID)
	case o.Interval <= 0:
		return errors.New("the interval must be more than 0")
	case o.Tail < 0:
		return errors.New("the tail must not be negative")
	case o.Max <= 0:
		return errors.New("the longest capture must be more than 0")
	}
	return nil
}

// Manifest lists the files of a capture in the order that the capture
// saved them. Seq counts frames and pages together. Times are the
// capture's own, in UTC, except each file's updated_at, which is
// the detector's. EndError says in fixed words why the capture holds no case
// view of the end with a 200 answer, or is empty. Without that view, an
// older one would stand in for the end, so publish refuses the capture.
type Manifest struct {
	Format    string    `json:"format"`
	Notice    string    `json:"notice"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	Mode      string    `json:"mode"`
	// CaseID is empty when the capture stopped before the next case
	// opened.
	CaseID     string `json:"case_id"`
	IntervalMS int64  `json:"interval_ms"`
	TailMS     int64  `json:"tail_ms"`
	MaxMS      int64  `json:"max_ms"`
	// FinalAt is when the capture saw the case in a final state, or nil.
	FinalAt    *time.Time `json:"final_at,omitempty"`
	StopReason string     `json:"stop_reason"`
	StopError  string     `json:"stop_error,omitempty"`
	EndError   string     `json:"end_error,omitempty"`
	FrameCount int        `json:"frame_count"`
	PageCount  int        `json:"page_count"`
	ViewCount  int        `json:"view_count"`
	// PollErrors counts the requests that got no answer, or one over the
	// size bound.
	PollErrors int     `json:"poll_errors"`
	Frames     []Saved `json:"frames"`
	Pages      []Page  `json:"pages"`
	// Views are the saves of the case view, GET /v1/incidents/{id}. The
	// capture saves it each time that it saves the case page. A manifest
	// of FormatV1 has none.
	Views []Page `json:"views"`
}

// Saved is one saved answer. UpdatedAt is the detector's updated_at from the
// body, when it has one. SHA256 is the hash of the saved file, and File
// its path in the capture directory.
type Saved struct {
	Seq        int        `json:"seq"`
	CapturedAt time.Time  `json:"captured_at"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
	Path       string     `json:"path"`
	Status     int        `json:"status"`
	SHA256     string     `json:"sha256"`
	File       string     `json:"file"`
}

// Page is a saved page or case view. Reason is start, case (the capture
// began to follow the case), state or end. CaseState and PageState are the
// case's states that made a state page.
type Page struct {
	Saved
	Reason    string `json:"reason"`
	CaseState string `json:"case_state,omitempty"`
	PageState string `json:"page_state,omitempty"`
}

// caseState is the state of the case and of its first page, from the
// case's live.json.
type caseState struct {
	Case string
	Page string
}

// final reports a case whose run has ended.
func final(s caseState) bool { return Final(s.Case, s.Page) }

// Final reports a case whose run has ended: it is resolved, or its job
// has finished and its first page is decided or never existed.
func Final(state, page string) bool {
	switch state {
	case "resolved":
		return true
	case "reported", "needs_human":
		switch page {
		case "accepted", "failed", "not_sent", "none":
			return true
		}
	}
	return false
}

// Run captures until the case reaches a final state and the tail passes,
// until Max passes, or until ctx ends. Then it saves the pages of the end
// and writes the manifest, also after an error, and returns it. An error
// means that the capture stopped early, such as on a 401.
func Run(ctx context.Context, o Options) (Manifest, error) {
	if err := o.check(); err != nil {
		return Manifest{}, err
	}
	base, err := checkBaseURL(o.BaseURL)
	if err != nil {
		return Manifest{}, err
	}
	if err := prepareDir(o.Dir, o.Force); err != nil {
		return Manifest{}, err
	}
	c := newCapture(o, base)
	defer c.client.close()
	c.logf("capturing into %s. The capture holds private case data. Do not publish it.", o.Dir)

	reason, runErr := c.run(ctx)
	if reason != StopUnauthorized && reason != StopError {
		endCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endTimeout)
		err := c.pages(endCtx, PageEnd, c.pagePaths())
		cancel()
		if err != nil {
			runErr = err
		}
		c.m.EndError = c.endError(err)
	}
	m := c.m
	m.EndedAt = c.now().UTC()
	m.StopReason = reason
	if runErr != nil {
		m.StopError = runErr.Error()
	}
	m.FrameCount, m.PageCount, m.ViewCount = len(m.Frames), len(m.Pages), len(m.Views)
	if err := c.writeManifest(m); err != nil {
		return m, errors.Join(runErr, err)
	}
	c.logf("stopped (%s) with %d frames, %d pages and %d case views", reason, m.FrameCount, m.PageCount, m.ViewCount)
	return m, runErr
}

type capture struct {
	opts   Options
	client *client
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
	log    io.Writer
	m      Manifest
	seq    int
	// last holds the change key of each path's last frame.
	last   map[string]string
	caseID string
	state  caseState
	// unknownState is set while the case frame holds a state outside the
	// fixed sets.
	unknownState bool
	// finalAt is when the case was first seen in a final state, or zero.
	finalAt time.Time
	// A capture of the next case ignores the case of the first live view
	// and any case that the detector opened before that view.
	firstSeen bool
	startCase string
	since     *time.Time
}

func newCapture(o Options, base *url.URL) *capture {
	c := &capture{opts: o, client: newClient(base, o.Token), now: o.Now, sleep: o.Sleep, log: o.Log,
		last: map[string]string{}, caseID: o.CaseID}
	if c.now == nil {
		c.now = clock.System{}.Now
	}
	if c.sleep == nil {
		c.sleep = sleepContext
	}
	if c.log == nil {
		c.log = io.Discard
	}
	mode := ModeCase
	if o.CaseID == "" {
		mode = ModeNext
	}
	c.m = Manifest{Format: Format, Notice: notice, StartedAt: c.now().UTC(), Mode: mode, CaseID: o.CaseID,
		IntervalMS: o.Interval.Milliseconds(), TailMS: o.Tail.Milliseconds(), MaxMS: o.Max.Milliseconds(),
		Frames: []Saved{}, Pages: []Page{}, Views: []Page{}}
	return c
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// run saves the pages of the start and polls until a stop. It returns the
// stop reason, and an error for an early stop.
func (c *capture) run(ctx context.Context) (string, error) {
	if c.caseID == "" {
		c.logf("waiting for the next case")
	}
	if err := c.pages(ctx, PageStart, c.pagePaths()); err != nil {
		return c.stopFor(ctx, err)
	}
	for {
		round := c.now()
		if round.Sub(c.m.StartedAt) >= c.opts.Max {
			c.logf("the capture reached its longest time, %s", c.opts.Max)
			return StopMax, nil
		}
		if err := c.poll(ctx); err != nil {
			return c.stopFor(ctx, err)
		}
		if !c.finalAt.IsZero() && c.now().Sub(c.finalAt) >= c.opts.Tail {
			return StopFinal, nil
		}
		if err := c.sleep(ctx, max(c.opts.Interval-c.now().Sub(round), 0)); err != nil {
			return StopInterrupted, nil
		}
	}
}

func (c *capture) stopFor(ctx context.Context, err error) (string, error) {
	if ctx.Err() != nil {
		return StopInterrupted, nil
	}
	var se *stopError
	if errors.As(err, &se) {
		return se.reason, err
	}
	return StopError, err
}

// poll reads the live view and, once the capture follows a case, the
// case's live.json.
func (c *capture) poll(ctx context.Context) error {
	live, err := c.frame(ctx, livePath)
	if err != nil {
		return err
	}
	if c.caseID == "" {
		if live == nil {
			return nil
		}
		if err := c.follow(ctx, live); err != nil || c.caseID == "" {
			return err
		}
	}
	body, err := c.frame(ctx, "/cases/"+c.caseID+"/live.json")
	if err != nil || body == nil {
		return err
	}
	return c.observe(ctx, body)
}

// follow picks the next case from a live view.
func (c *capture) follow(ctx context.Context, live []byte) error {
	var v struct {
		UpdatedAt *time.Time `json:"updated_at"`
		Case      *struct {
			CaseID   string    `json:"case_id"`
			OpenedAt time.Time `json:"opened_at"`
		} `json:"case"`
	}
	if json.Unmarshal(live, &v) != nil {
		return nil
	}
	if !c.firstSeen {
		c.firstSeen, c.since = true, v.UpdatedAt
		if v.Case != nil {
			c.startCase = v.Case.CaseID
			c.logf("the live view shows %s, which opened before the capture, so the capture waits for the next case",
				shownCase(c.startCase))
		}
		return nil
	}
	lc := v.Case
	if lc == nil || lc.CaseID == c.startCase || !caseIDPattern.MatchString(lc.CaseID) ||
		c.since != nil && lc.OpenedAt.Before(*c.since) {
		return nil
	}
	c.caseID, c.m.CaseID = lc.CaseID, lc.CaseID
	c.logf("following %s", c.caseID)
	return c.page(ctx, PageCase, "/cases/"+c.caseID, caseState{})
}

// observe reads the case's state from its live.json. A change saves the
// live view and the case page. A final state starts the tail.
func (c *capture) observe(ctx context.Context, body []byte) error {
	var v struct {
		State string `json:"state"`
		Page  struct {
			State string `json:"state"`
		} `json:"page"`
	}
	if json.Unmarshal(body, &v) != nil || v.State == "" {
		return nil
	}
	if !slices.Contains(caseStates, v.State) || !slices.Contains(pageStates, v.Page.State) {
		if !c.unknownState {
			c.unknownState = true
			c.logf("%s: the case frame holds a state that the capture does not know, so the capture keeps the last state", c.caseID)
		}
		return nil
	}
	c.unknownState = false
	st := caseState{Case: v.State, Page: v.Page.State}
	if st == c.state {
		return nil
	}
	known := c.state != caseState{}
	c.state = st
	c.logf("%s: case %s, page %s", c.caseID, st.Case, st.Page)
	switch {
	case !final(st):
		c.finalAt, c.m.FinalAt = time.Time{}, nil
	case c.finalAt.IsZero():
		c.finalAt = c.now().UTC()
		c.m.FinalAt = &c.finalAt
		c.logf("%s reached a final state. The capture stops in %s.", c.caseID, c.opts.Tail)
	}
	if !known {
		return nil
	}
	for _, path := range []string{"/live", "/cases/" + c.caseID} {
		if err := c.page(ctx, PageState, path, st); err != nil {
			return err
		}
	}
	return nil
}

// frame polls path and saves the answer when it differs from the path's
// last frame. It returns the body of a 200 answer. A request that gets no
// answer is counted and logged, and the capture goes on.
func (c *capture) frame(ctx context.Context, path string) ([]byte, error) {
	a, ok, err := c.get(ctx, path)
	if !ok {
		return nil, err
	}
	var body []byte
	if a.status == http.StatusOK {
		body = a.body
	}
	key := changeKey(a)
	if c.last[path] == key {
		return body, nil
	}
	c.last[path] = key
	s, err := c.save(path, "frames", fmt.Sprintf("%06d-%s.json", c.seq+1, slug(path)), a)
	if err != nil {
		return nil, err
	}
	c.m.Frames = append(c.m.Frames, s)
	if a.status != http.StatusOK {
		c.logf("GET %s answered %d. The capture saved it and goes on.", path, a.status)
	}
	return body, nil
}

// pages saves each of paths as a page.
func (c *capture) pages(ctx context.Context, reason string, paths []string) error {
	for _, path := range paths {
		if err := c.page(ctx, reason, path, caseState{}); err != nil {
			return err
		}
	}
	return nil
}

// page saves the page at path. After the case page, it saves the case view
// too. So the view follows the case at the start, when the capture begins
// to follow it, at each change of state, and at the end.
func (c *capture) page(ctx context.Context, reason, path string, st caseState) error {
	a, ok, err := c.get(ctx, path)
	if !ok {
		return err
	}
	ext := ".html"
	if strings.HasSuffix(path, ".json") {
		ext = ".json"
	}
	s, err := c.save(path, "pages", fmt.Sprintf("%06d-%s-%s%s", c.seq+1, reason, slug(path), ext), a)
	if err != nil {
		return err
	}
	c.m.Pages = append(c.m.Pages, Page{Saved: s, Reason: reason, CaseState: st.Case, PageState: st.Page})
	if c.caseID == "" || path != "/cases/"+c.caseID {
		return nil
	}
	return c.view(ctx, reason, st)
}

// view saves the case view of the followed case.
func (c *capture) view(ctx context.Context, reason string, st caseState) error {
	path := viewPath + c.caseID
	a, ok, err := c.getBearer(ctx, path)
	if !ok {
		return err
	}
	s, err := c.save(path, "views", fmt.Sprintf("%06d-%s-%s.json", c.seq+1, reason, slug(path)), a)
	if err != nil {
		return err
	}
	c.m.Views = append(c.m.Views, Page{Saved: s, Reason: reason, CaseState: st.Case, PageState: st.Page})
	return nil
}

// get sends one request. ok is false when there is no answer to save: err
// is then set for a stop, and nil for a request that the capture counts
// and skips.
func (c *capture) get(ctx context.Context, path string) (answer, bool, error) {
	a, err := c.client.get(ctx, path)
	return c.answer(ctx, a, err)
}

// getBearer is get for a path of the operator API.
func (c *capture) getBearer(ctx context.Context, path string) (answer, bool, error) {
	a, err := c.client.getBearer(ctx, path)
	return c.answer(ctx, a, err)
}

func (c *capture) answer(ctx context.Context, a answer, err error) (answer, bool, error) {
	if err == nil {
		return a, true, nil
	}
	var se *stopError
	if errors.As(err, &se) {
		return answer{}, false, err
	}
	if ctx.Err() != nil {
		return answer{}, false, ctx.Err()
	}
	c.m.PollErrors++
	c.logf("%v", err)
	return answer{}, false, nil
}

// save writes the answer to path as dir/name and returns its entry.
func (c *capture) save(path, dir, name string, a answer) (Saved, error) {
	rel := dir + "/" + name
	if err := writeFile(filepath.Join(c.opts.Dir, dir, name), a.body, false); err != nil {
		return Saved{}, err
	}
	c.seq++
	sum := sha256.Sum256(a.body)
	return Saved{Seq: c.seq, CapturedAt: c.now().UTC(), UpdatedAt: updatedAt(a.body), Path: path, Status: a.status,
		SHA256: hex.EncodeToString(sum[:]), File: rel}, nil
}

// endError says in fixed words why the pages of the end hold no case view
// with a 200 answer, after they stopped with err. It is empty when they
// hold one, or when the capture follows no case.
func (c *capture) endError(err error) string {
	n := len(c.m.Views)
	switch {
	case c.caseID == "":
		return ""
	case err != nil:
		return "the capture stopped before it saved the case view of the end"
	case n == 0 || c.m.Views[n-1].Reason != PageEnd:
		return "the request for the case view of the end got no answer"
	case c.m.Views[n-1].Status != http.StatusOK:
		return fmt.Sprintf("the case view of the end answered %d", c.m.Views[n-1].Status)
	}
	return ""
}

// pagePaths are the pages of the start and the end.
func (c *capture) pagePaths() []string {
	paths := []string{"/live"}
	if c.caseID != "" {
		paths = append(paths, "/cases/"+c.caseID)
	}
	return append(paths, "/", "/cases", "/protection", "/protection.json", "/coverage")
}

// shownCase lets only a plain case ID from an answer into the log, so no
// answer can write control characters to the terminal.
func shownCase(id string) string {
	if caseIDPattern.MatchString(id) {
		return id
	}
	return "a case"
}

func (c *capture) logf(format string, args ...any) {
	fmt.Fprintf(c.log, "%s %s\n", c.now().UTC().Format("15:04:05"), fmt.Sprintf(format, args...))
}

// writeManifest writes manifest.json. It scans the final bytes for the
// token and its HTTP Basic form, beside the scans of the answers, because
// the manifest also holds the capture's own words, such as a stop error.
func (c *capture) writeManifest(m Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if c.client.holdsToken(b) {
		return errors.New("manifest.json would hold the operator token, so the capture does not write it")
	}
	return writeFile(filepath.Join(c.opts.Dir, "manifest.json"), append(b, '\n'), true)
}

// changeKey identifies an answer for the comparison with the last frame.
// The detector builds each view at the current time, so updated_at and
// updated_text change with every poll; they do not make a new frame.
func changeKey(a answer) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d\n", a.status)
	h.Write(withoutUpdate(a.body))
	return hex.EncodeToString(h.Sum(nil))
}

func withoutUpdate(body []byte) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil || m == nil {
		return body
	}
	_, at := m["updated_at"]
	_, text := m["updated_text"]
	if !at && !text {
		return body
	}
	delete(m, "updated_at")
	delete(m, "updated_text")
	b, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return b
}

func updatedAt(body []byte) *time.Time {
	var v struct {
		UpdatedAt *time.Time `json:"updated_at"`
	}
	if json.Unmarshal(body, &v) != nil || v.UpdatedAt == nil {
		return nil
	}
	t := v.UpdatedAt.UTC()
	return &t
}

// slug names a path in a file name: live, cases-NW-12, overview.
func slug(path string) string {
	if path == "/" {
		return "overview"
	}
	s := strings.TrimSuffix(strings.Trim(path, "/"), ".json")
	s = strings.TrimSuffix(s, "/live")
	return strings.ReplaceAll(s, "/", "-")
}

// prepareDir creates dir and its frames, pages and views directories with
// mode 0700. A directory that is not empty needs force.
func prepareDir(dir string, force bool) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create the output directory: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read the output directory: %w", err)
	}
	if len(entries) > 0 && !force {
		return fmt.Errorf("%s is not empty: choose a new directory, or pass -force", dir)
	}
	for _, d := range []string{dir, filepath.Join(dir, "frames"), filepath.Join(dir, "pages"), filepath.Join(dir, "views")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("create the output directory: %w", err)
		}
		// A directory that existed keeps its mode through MkdirAll.
		if err := os.Chmod(d, 0o700); err != nil {
			return fmt.Errorf("set the mode of the output directory: %w", err)
		}
	}
	return nil
}

// writeFile writes data to a temporary file with mode 0600 and renames it
// to path, so no reader ever sees half a file, and an earlier file of the
// same name does not keep its mode.
func writeFile(path string, data []byte, sync bool) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
			err = fmt.Errorf("write %s: %w", filepath.Base(path), err)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if sync {
		if err = f.Sync(); err != nil {
			return err
		}
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
