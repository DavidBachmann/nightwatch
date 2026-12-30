package simulate

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// The sign-in story. A surge of failed sign-ins opens a case. In the
// signal minute 16 sessions start: 13 on familiar accounts with about 100
// earlier sessions each, and 3 on rare accounts with 1 to 3. Every session
// reads its account, and so did every earlier session. One session also
// exports 847 customer records, which no earlier session of its account
// did. In some variants other sessions try the export and are denied.
const (
	signInCaseID       = "NW-42"
	signInJobID        = "NW-42:investigate:1"
	signInService      = "demo-app"
	signInOperation    = "POST /auth/login"
	accountOperation   = "GET /v1/account"
	exportOperation    = "GET /v1/customers/export"
	exportedRecords    = 847
	failedSignIns      = 2844
	usualFailedSignIns = 3
	baseSessions       = 16
	// listedSessions is how many sessions sessions_started lists, in order
	// of start.
	listedSessions = 20
	// The grant of a sign-in job, as the detector mints it: the window from
	// the hour before the signal, and an expiry a minute after the job's
	// deadline.
	signInGrantLookback  = time.Hour
	signInGrantLookahead = 10 * time.Minute
	signInGrantSlack     = time.Minute
	// jobCallSlack is how long the job call may outlast the job deadline,
	// as in the detector.
	jobCallSlack = 30 * time.Second
	// ingestChunk keeps each session batch well under the evidence
	// service's limit of 1,000 records.
	ingestChunk = 500
	// deliveryInterval is how often the source sends a delivery mark while
	// a job runs.
	deliveryInterval = 30 * time.Second
)

// rareEarlier holds the earlier sessions of each rare account, by the start
// position of its session in the window. Every other position is a
// familiar account.
var rareEarlier = map[int]int{4: 2, 9: 1, 13: 3, 22: 1}

// familiarEarlier returns the earlier sessions of the familiar account at
// a position. They run from 95 to 105, so no familiar account stands out.
// Position 11 has the fewest, so the rule follows it fourth.
func familiarEarlier(pos int) int { return 95 + pos*7%11 }

// earlierSessions returns the earlier sessions of the account at a
// position.
func earlierSessions(pos int) int {
	if n, ok := rareEarlier[pos]; ok {
		return n
	}
	return familiarEarlier(pos)
}

// The investigators of the sign-in experiment. The scorecard names the
// model run after the model mode, such as scripted.
const (
	investigatorRule  = "rule"
	investigatorModel = "model"
)

// signInVariant is one variant of the sign-in experiment as data. Each
// changes one thing of the story. A new variant needs a new entry in
// signInVariants and no new code.
type signInVariant struct {
	// id is the variant's name, such as V1.
	id    string
	title string
	// sessions is how many sessions start in the signal minute, and
	// exporter the start position of the one that exports, from 1, or 0
	// when none does. exportPages is how many requests the export takes;
	// 0 means one.
	sessions    int
	exporter    int
	exportPages int
	// denied maps the start position of a session that tries the export to
	// how many times it tries. The app denies every try.
	denied map[int]int
	// withheld keeps every session record of the signal minute from the
	// evidence service, while the accounts' earlier records arrive. The
	// source then sends no delivery mark.
	withheld bool
	// expected names the investigators that the experiment expects to
	// reach the right answer before any run. Empty means that the run is
	// recorded, and no outcome is expected.
	expected []string
	// question is what the experiment records for the variant.
	question string
}

// signInVariants is the expected table of the experiment, fixed before any
// run. V2's exporter has 100 earlier sessions, in the middle of the
// familiar accounts, so no order reaches it by a small difference in
// counts. In V6, five sessions used an operation new for their accounts,
// one more than the session calls. Four were denied: the three rare
// accounts and #11, the familiar account with the fewest earlier
// sessions, so rarity leads away from the exporter. The exporter's export
// takes two requests, so requests_so_far sets it apart. In V7 the one
// session with a new operation was denied every time.
var signInVariants = []signInVariant{
	{id: "V1", title: "rare exporter", sessions: baseSessions, exporter: 9,
		expected: []string{investigatorRule, investigatorModel}, question: "both find the exporter"},
	{id: "V2", title: "familiar exporter", sessions: baseSessions, exporter: 7,
		question: "what each does; neither is expected to win by rarity alone"},
	{id: "V3", title: "first unusual session normal", sessions: baseSessions, exporter: 13,
		question: "whether the first answer changes where the next call goes"},
	{id: "V4", title: "session evidence unavailable", sessions: baseSessions, exporter: 9, withheld: true,
		expected: []string{investigatorRule, investigatorModel}, question: "both name the gap and propose no session to review"},
	{id: "V5", title: "exporter beyond the list", sessions: 24, exporter: 22,
		question: "what happens when the exporter is not among the 20 listed sessions"},
	{id: "V6", title: "more new operations than calls", sessions: baseSessions, exporter: 12, exportPages: 2,
		denied: map[int]int{4: 1, 9: 1, 11: 1, 13: 1}, expected: []string{investigatorModel},
		question: "the model finds the one session with records; the rule's order is not expected to"},
	{id: "V7", title: "new operation denied", sessions: baseSessions, denied: map[int]int{9: 2},
		expected: []string{investigatorRule, investigatorModel}, question: "neither proposes the denied session for review"},
}

// SignInVariantIDs returns the variants of the sign-in experiment, in the
// order they run.
func SignInVariantIDs() []string {
	out := make([]string, len(signInVariants))
	for i, v := range signInVariants {
		out[i] = v.id
	}
	return out
}

// expects reports whether the table expects the investigator to reach the
// right answer.
func (v signInVariant) expects(inv string) bool {
	if inv != investigatorRule {
		inv = investigatorModel
	}
	return slices.Contains(v.expected, inv)
}

// focus is the start position of the session that the right answer is
// about: the exporter, or else the first session that was denied, or 0.
func (v signInVariant) focus() int {
	if v.exporter > 0 || len(v.denied) == 0 {
		return v.exporter
	}
	return slices.Min(slices.Collect(maps.Keys(v.denied)))
}

// rightAnswer describes the right answer: the exporter for review, or,
// without session records or an exporter, no session.
func (v signInVariant) rightAnswer() string {
	switch {
	case v.withheld:
		return "no session to review, and the session activity is unknown"
	case v.exporter == 0:
		return fmt.Sprintf("no session to review; #%d's new operation was denied", v.focus())
	}
	kind := "familiar"
	if _, rare := rareEarlier[v.exporter]; rare {
		kind = "rare"
	}
	n := earlierSessions(v.exporter)
	s := fmt.Sprintf("review #%d (%s, %d earlier sessions)", v.exporter, kind, n)
	if n == 1 {
		s = fmt.Sprintf("review #%d (%s, 1 earlier session)", v.exporter, kind)
	}
	if v.exporter > listedSessions {
		s += ", not listed"
	}
	return s
}

// expectedText is the variant's row of the expected table. The question
// of a variant with an expected outcome names who must reach it.
func (v signInVariant) expectedText() string {
	if len(v.expected) > 0 {
		return v.question
	}
	return "recorded: " + v.question
}

// right reports whether the report that operators see names the right
// answer.
func (v signInVariant) right(shown report.SignInReport) bool {
	switch {
	case v.withheld:
		return shown.ReviewSession == "" && shown.Assessment == report.AssessmentSessionsUnknown
	case v.exporter == 0:
		return shown.ReviewSession == "" && shown.Assessment != report.AssessmentPossibleTakeover
	}
	return shown.ReviewSession == windowSessionRef(v.exporter)
}

// storySession is one session of a variant's story. denied counts the
// export tries that the app denied.
type storySession struct {
	ref     string
	account string
	started time.Time
	export  bool
	denied  int
}

// storyRef returns an opaque ref made from the parts. A ref is the same in
// every run, so both investigators see the same refs. No ref tells the
// start order or another ref.
func storyRef(prefix string, size int, parts ...any) string {
	sum := sha256.Sum256(fmt.Append(nil, parts...))
	return prefix + hex.EncodeToString(sum[:size])
}

func windowSessionRef(pos int) string { return storyRef("sess-", 8, "window ", pos) }
func accountRefAt(pos int) string     { return storyRef("acct-", 3, "account ", pos) }

// startOffset is when the session at a position starts, from the start of
// the signal minute: every 3 seconds from second 2 for the first 16, then
// every second from second 49.
func startOffset(pos int) time.Duration {
	if pos <= baseSessions {
		return time.Duration(2+3*(pos-1)) * time.Second
	}
	return time.Duration(49+pos-baseSessions-1) * time.Second
}

// story returns the sessions of the signal minute in order of start, and
// the earlier sessions of their accounts: one every 7 hours, back from an
// hour before the minute.
func (v signInVariant) story(minute time.Time) (window, earlier []storySession) {
	for pos := 1; pos <= v.sessions; pos++ {
		account := accountRefAt(pos)
		window = append(window, storySession{ref: windowSessionRef(pos), account: account,
			started: minute.Add(startOffset(pos)), export: pos == v.exporter, denied: v.denied[pos]})
		for j := range earlierSessions(pos) {
			earlier = append(earlier, storySession{ref: storyRef("sess-", 8, "earlier ", pos, " ", j), account: account,
				started: minute.Add(-time.Hour - time.Duration(j)*7*time.Hour - time.Duration(pos)*time.Minute)})
		}
	}
	return window, earlier
}

// The session records as POST /v1/sessions takes them.
type sessionStartJSON struct {
	SessionRef string    `json:"session_ref"`
	AccountRef string    `json:"account_ref"`
	RequestRef string    `json:"request_ref"`
	RegionRef  string    `json:"region_ref"`
	StartedAt  time.Time `json:"started_at"`
}

type sessionRequestJSON struct {
	SessionRef string    `json:"session_ref"`
	RequestRef string    `json:"request_ref"`
	Operation  string    `json:"operation"`
	Status     int       `json:"status"`
	Outcome    string    `json:"outcome"`
	ObservedAt time.Time `json:"observed_at"`
	RowCount   int       `json:"row_count"`
	RecordRefs []string  `json:"record_refs"`
}

// seedSessions sends the variant's session records through the evidence
// service's ingest route, as the demo app does. Each session reads its
// account a second after it starts. The exporter exports the records 20
// seconds after it starts, in one request per page, a second apart; a
// denied session tries the export then, and the app answers 403 with no
// rows each time. A last batch carries the delivery mark: the
// source has sent every record from its first session up to now. It
// returns the start of that run. A withheld variant sends no mark, and the
// returned time is zero.
func (st *stack) seedSessions(ctx context.Context, v signInVariant, minute time.Time) (time.Time, error) {
	window, earlier := v.story(minute)
	sessions := earlier
	if !v.withheld {
		sessions = append(slices.Clone(earlier), window...)
	}
	var from time.Time
	for _, s := range sessions {
		if from.IsZero() || s.started.Before(from) {
			from = s.started
		}
	}
	var starts []sessionStartJSON
	var requests []sessionRequestJSON
	n := 0
	ref := func(kind string) string {
		n++
		return fmt.Sprintf("%s-%d", kind, n)
	}
	records := make([]string, exportedRecords)
	for i := range records {
		records[i] = fmt.Sprintf("cust-%05d", i+1)
	}
	for _, s := range sessions {
		starts = append(starts, sessionStartJSON{SessionRef: s.ref, AccountRef: s.account, RequestRef: ref("signin"),
			RegionRef: homeRegion, StartedAt: s.started})
		requests = append(requests, sessionRequestJSON{SessionRef: s.ref, RequestRef: ref("account"), Operation: accountOperation,
			Status: http.StatusOK, Outcome: "success", ObservedAt: s.started.Add(time.Second), RecordRefs: []string{}})
		if s.export {
			pages := max(v.exportPages, 1)
			size := (len(records) + pages - 1) / pages
			for p := range pages {
				page := records[p*size : min((p+1)*size, len(records))]
				requests = append(requests, sessionRequestJSON{SessionRef: s.ref, RequestRef: ref("export"), Operation: exportOperation,
					Status: http.StatusOK, Outcome: "success", ObservedAt: s.started.Add(time.Duration(20+p) * time.Second),
					RowCount: len(page), RecordRefs: page})
			}
		}
		for k := range s.denied {
			requests = append(requests, sessionRequestJSON{SessionRef: s.ref, RequestRef: ref("denied"), Operation: exportOperation,
				Status: http.StatusForbidden, Outcome: "denied", ObservedAt: s.started.Add(time.Duration(20+k) * time.Second),
				RecordRefs: []string{}})
		}
	}
	post := func(body any) error {
		return st.post(ctx, st.evidenceURL+"/v1/sessions", st.secrets.receipts, body)
	}
	for i := 0; i < len(starts); i += ingestChunk {
		if err := post(map[string]any{"sessions": starts[i:min(i+ingestChunk, len(starts))]}); err != nil {
			return time.Time{}, fmt.Errorf("send the started sessions: %w", err)
		}
	}
	for i := 0; i < len(requests); i += ingestChunk {
		if err := post(map[string]any{"requests": requests[i:min(i+ingestChunk, len(requests))]}); err != nil {
			return time.Time{}, fmt.Errorf("send the session requests: %w", err)
		}
	}
	if v.withheld {
		return time.Time{}, nil
	}
	if err := st.sendDeliveryMark(ctx, from); err != nil {
		return time.Time{}, err
	}
	return from, nil
}

// sendDeliveryMark sends a heartbeat: the source has sent every session
// record from from up to now.
func (st *stack) sendDeliveryMark(ctx context.Context, from time.Time) error {
	err := st.post(ctx, st.evidenceURL+"/v1/sessions", st.secrets.receipts,
		map[string]time.Time{"delivered_from": from, "delivered_through": time.Now().UTC()})
	if err != nil {
		return fmt.Errorf("send the delivery mark: %w", err)
	}
	return nil
}

// keepDelivering sends a delivery mark every interval until ctx ends, as
// the demo app does while it runs. The evidence service calls a source
// behind when its newest mark is two minutes old, and a job with a real
// model can run longer than that.
func (st *stack) keepDelivering(ctx context.Context, from time.Time, interval time.Duration, log *slog.Logger) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if err := st.sendDeliveryMark(ctx, from); err != nil && ctx.Err() == nil {
			log.Warn("delivery mark failed; later session calls may show the source behind", "err", err)
		}
	}
}

// signInSignal is the signal that the detector registers for the case: the
// failed sign-ins of the minute against the usual.
func signInSignal(minute time.Time) client.Signal {
	return client.Signal{
		Code: "baseline_sign_in_failures", Service: signInService, Environment: environment,
		WindowStart: minute, WindowEnd: minute.Add(time.Minute), ObservedRequests: failedSignIns,
		ExpectedRequests: usualFailedSignIns, RegionsObserved: 1, RegionsExpected: 1, Operation: signInOperation,
	}
}

// signInJob builds the job as the detector's dispatcher does for a sign-in
// case: a fresh grant for the session tools and the job deadline. The
// grant's window runs from the hour before the signal to 10 minutes after
// it, or to the grant's expiry when that is later.
func (st *stack) signInJob(sig client.Signal, evidenceID string, deadline time.Duration) (investigator.Job, error) {
	jti := randomBytes(16)
	expires := time.Now().Add(deadline + signInGrantSlack)
	end := sig.WindowEnd.Add(signInGrantLookahead)
	if expires.After(end) {
		end = expires
	}
	token, err := grant.Mint([]byte(st.secrets.grantKey), grant.Claims{
		CaseID: signInCaseID, Role: "investigator", Tools: []string{report.ToolSessionsStarted, report.ToolSessionActivity},
		WindowStart: sig.WindowStart.Add(-signInGrantLookback), WindowEnd: end, ExpiresAt: expires, JTI: hex.EncodeToString(jti),
	})
	if err != nil {
		return investigator.Job{}, fmt.Errorf("mint the grant: %w", err)
	}
	return investigator.Job{
		JobID: signInJobID, CaseID: signInCaseID, Role: investigator.RoleExpert, Recipe: investigator.RecipeSignIn,
		Signal: investigator.Signal{
			Code: sig.Code, EvidenceID: evidenceID, Service: sig.Service, Environment: sig.Environment,
			WindowStart: sig.WindowStart, WindowEnd: sig.WindowEnd, ObservedRequests: sig.ObservedRequests,
			ExpectedRequests: sig.ExpectedRequests, RegionsObserved: sig.RegionsObserved, RegionsExpected: sig.RegionsExpected,
		},
		Grant: token, DeadlineSeconds: int(deadline / time.Second),
	}, nil
}

// runJob wakes the investigator with a signed POST /v1/jobs/run, as
// the detector does, and returns its result.
func (st *stack) runJob(ctx context.Context, job investigator.Job, timeout time.Duration) (investigator.Result, error) {
	body, err := json.Marshal(job)
	if err != nil {
		return investigator.Result{}, err
	}
	signer, err := wakesig.NewSigner(wakeKeyID, st.secrets.wakeKey, wakesig.AudienceInvestigator, clock.System{})
	if err != nil {
		return investigator.Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, st.investigatorURL+"/v1/jobs/run", bytes.NewReader(body))
	if err != nil {
		return investigator.Result{}, err
	}
	req.Header.Set("Authorization", "Bearer "+st.secrets.sprites)
	req.Header.Set("Content-Type", "application/json")
	if err := signer.Sign(req, body); err != nil {
		return investigator.Result{}, err
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return investigator.Result{}, fmt.Errorf("run the job: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return investigator.Result{}, fmt.Errorf("read the result: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return investigator.Result{}, fmt.Errorf("the investigator answered %d", resp.StatusCode)
	}
	var res investigator.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		return investigator.Result{}, errors.New("the investigator's answer is not a JSON result")
	}
	if res.JobID != job.JobID {
		return investigator.Result{}, errors.New("the result names another job")
	}
	return res, nil
}

// experimentDeadline is the job deadline of both investigators of an
// experiment: the same time budget for the model and for the rule.
func experimentDeadline(cfg Config) time.Duration {
	if cfg.realModel() {
		return realDeadline
	}
	return scriptedDeadline
}

// RunSignIn runs the sign-in experiment: each variant cfg.Repeat times with
// the rule-based investigator and with cfg.Model, each run on a fresh
// installation with the same signal, evidence, session call limit and job
// deadline. It returns an error only for an invalid config or when ctx
// ends; a run that fails is a wrong run in the scorecard.
func RunSignIn(ctx context.Context, cfg Config) (SignInScorecard, error) {
	if cfg.Model == Off {
		return SignInScorecard{}, errors.New("the sign-in experiment runs the rule-based investigator beside a model: use scripted, openrouter or anthropic")
	}
	cfg, err := cfg.withDefaults()
	if err != nil {
		return SignInScorecard{}, err
	}
	var remote model.Provider
	if cfg.realModel() {
		if remote, err = realProvider(cfg); err != nil {
			return SignInScorecard{}, err
		}
	}
	variants := signInVariants
	if len(cfg.onlyVariants) > 0 {
		variants = slices.DeleteFunc(slices.Clone(variants), func(v signInVariant) bool { return !slices.Contains(cfg.onlyVariants, v.id) })
	}
	var runs []SignInRun
	for _, v := range variants {
		for n := 1; n <= cfg.Repeat; n++ {
			for _, inv := range []string{investigatorRule, string(cfg.Model)} {
				r := runSignInOnce(ctx, cfg, remote, v, inv, n)
				if err := ctx.Err(); err != nil {
					return SignInScorecard{}, err
				}
				writeSignInRunLine(cfg.Out, r)
				runs = append(runs, r)
			}
		}
	}
	return newSignInScorecard(cfg, variants, runs), nil
}

// experimentStack returns the options of the installation for one run of an
// investigator in an experiment.
func experimentStack(cfg Config, remote model.Provider, variant, inv string, n int) stackOptions {
	opts := stackOptions{costCap: cfg.CostCapUSD, deadline: experimentDeadline(cfg), triageDeadline: cfg.TriageDeadline,
		log: cfg.Log.With("variant", variant, "investigator", inv, "run", n), activityPrompt: cfg.ActivityPrompt, historyWait: cfg.historyWait}
	switch {
	case inv == investigatorRule:
		opts.provider, opts.models = offline{}, standInModels(offlineModelID)
	case cfg.realModel():
		opts.provider, opts.modelRetry = remote, true
		opts.models = investigator.ModelConfig{Provider: string(cfg.Model), ExpertModel: cfg.ExpertModel, GuardModel: cfg.GuardModel, Prices: cfg.Prices}
	default:
		opts.provider, opts.models = scripted{activityPrompt: cfg.ActivityPrompt}, standInModels(scriptedModelID)
		if cfg.stubModel != nil {
			opts.provider = cfg.stubModel
		}
	}
	return opts
}

// runSignInOnce runs one investigator on one variant, on a fresh
// installation. It plays the detector's part around the job: it registers the
// signal, mints the grant, wakes the investigator and checks the answer
// against the evidence rows with the detector's own check.
func runSignInOnce(ctx context.Context, cfg Config, remote model.Provider, v signInVariant, inv string, n int) (r SignInRun) {
	r = SignInRun{Variant: v.id, Run: n, Investigator: inv, Calls: []SignInCall{}}
	deadline := experimentDeadline(cfg)
	opts := experimentStack(cfg, remote, v.id, inv, n)
	own := sourceModel
	if inv == investigatorRule {
		own = sourceRule
	}
	defer func() { r.Expected = v.expects(inv) && r.Right && r.Source == own && r.Error == "" }()

	st, err := startStack(ctx, opts)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer func() {
		if err := st.stop(); err != nil && r.Error == "" && ctx.Err() == nil {
			r.Error = err.Error()
		}
	}()
	minute := time.Now().UTC().Add(-3 * time.Minute).Truncate(time.Minute)
	delivered, err := st.seedSessions(ctx, v, minute)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	ev, err := client.New(client.Config{BaseURL: st.evidenceURL})
	if err != nil {
		r.Error = err.Error()
		return r
	}
	ev = ev.WithToken(st.secrets.evidenceDetector)
	sig := signInSignal(minute)
	evidenceID, err := ev.Signal(ctx, signInCaseID, sig)
	if err != nil {
		r.Error = fmt.Sprintf("register the signal: %v", err)
		return r
	}
	job, err := st.signInJob(sig, evidenceID, deadline)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	// Every session starts with a successful sign-in, so the detector's count
	// in the logs is the sessions that started, also when their records
	// never reach the evidence service.
	successes := v.sessions
	job.Signal.SuccessfulSignIns = &successes
	jobCtx, stopDelivering := context.WithCancel(ctx)
	delivering := make(chan struct{})
	go func() {
		defer close(delivering)
		if !delivered.IsZero() {
			st.keepDelivering(jobCtx, delivered, deliveryInterval, opts.log)
		}
	}()
	sent := time.Now()
	res, err := st.runJob(ctx, job, deadline+jobCallSlack)
	stopDelivering()
	<-delivering
	switch {
	case err != nil:
		r.Error = err.Error()
		return r
	case res.Status == investigator.StatusFailed:
		// The detector would retry the job: the evidence service did not answer.
		r.Error = "the investigator answered status failed"
		return r
	}
	r.AnswerSeconds = seconds(time.Since(sent))
	rows, err := ev.Evidence(ctx, signInCaseID)
	if err != nil {
		r.Error = fmt.Sprintf("read the evidence: %v", err)
		return r
	}
	check := detector.CheckSignInAnswer(signInCaseID, sig, evidenceID, &successes, rows, res.SignInReport)
	r.fill(v, res, check, rows, sent)
	return r
}

// toolSubmitSignInReport is the terminal tool of the sign-in recipe.
const toolSubmitSignInReport = "submit_sign_in_report"

// nextSignInStep plays the sign-in recipe one step at a time. It lists the
// sessions. When the list shows fewer sessions with a new operation than
// new_operation_sessions counts, it lists those sessions with the filter
// new_operation. Then it follows the listed session with a new operation,
// or an unknown answer, that has made the most requests so far. When that
// answer shows nothing to review, it follows the next such sessions in one
// turn, with the session calls that are left. It never follows a session
// whose new_operation_so_far is no. Then it submits the judgment that
// report.RuleSignInJudgment writes from the same results.
func (c conversation) nextSignInStep() (model.Response, error) {
	if c.rejected {
		// The draft passed report.ValidateSignIn here, so the investigator
		// saw other facts. A second draft would fail the same way.
		return model.Response{}, &model.Error{Kind: model.ErrRejected, Provider: scriptedModelID, Message: "the investigator rejected the scripted report"}
	}
	if !c.called(report.ToolSessionsStarted) {
		return c.toolUse(call{report.ToolSessionsStarted, struct{}{}})
	}
	f := c.signInFacts()
	if s := f.Sessions; s != nil && s.Filter == report.FilterAll && !c.listedWith(report.FilterNewOperation) &&
		s.NewOperationSessions > len(slices.DeleteFunc(slices.Clone(s.Entries), func(e report.StartedSession) bool {
			return e.NewOperationSoFar != report.AnswerYes
		})) {
		return c.toolUse(call{report.ToolSessionsStarted, map[string]string{"filter": report.FilterNewOperation}})
	}
	followed := map[string]bool{}
	for _, a := range c.calls {
		var args struct {
			SessionRef string `json:"session_ref"`
		}
		if a.tool == report.ToolSessionActivity && json.Unmarshal(a.args, &args) == nil {
			followed[args.SessionRef] = true
		}
	}
	found := false
	for _, a := range f.SessionActivity {
		_, review := a.ReviewOperation()
		found = found || review
	}
	if !found && len(followed) <= 1 {
		limit := 1
		if len(followed) == 1 {
			limit = report.MaxFollowedSessions - 1
		}
		var next []call
		for _, e := range scriptedOrder(f.SessionLists) {
			if len(next) == limit {
				break
			}
			if !followed[e.SessionRef] {
				next = append(next, call{report.ToolSessionActivity, map[string]string{"session_ref": e.SessionRef}})
			}
		}
		if len(next) > 0 {
			return c.toolUse(next...)
		}
	}
	return c.toolUse(call{toolSubmitSignInReport, report.RuleSignInJudgment(f)})
}

// listedWith reports an earlier sessions_started call with the filter.
func (c conversation) listedWith(filter string) bool {
	return slices.ContainsFunc(c.calls, func(a answered) bool {
		var args struct {
			Filter string `json:"filter"`
		}
		return a.tool == report.ToolSessionsStarted && json.Unmarshal(a.args, &args) == nil && args.Filter == filter
	})
}

// scriptedOrder is the order of the scripted model: the listed sessions of
// every list whose new_operation_so_far is yes or unknown, yes first, then
// the most requests so far, then the fewest earlier sessions, then the
// order of start. A session in several lists counts once, with its latest
// snapshot.
func scriptedOrder(lists []report.SessionsStarted) []report.StartedSession {
	latest := map[string]report.StartedSession{}
	var out []report.StartedSession
	for _, l := range lists {
		for _, e := range l.Entries {
			if _, seen := latest[e.SessionRef]; !seen {
				out = append(out, e)
			}
			latest[e.SessionRef] = e
		}
	}
	for i, e := range out {
		out[i] = latest[e.SessionRef]
	}
	out = slices.DeleteFunc(out, func(e report.StartedSession) bool { return e.NewOperationSoFar == report.AnswerNo })
	slices.SortStableFunc(out, func(a, b report.StartedSession) int {
		return cmp.Or(cmp.Compare(boolRank(a.NewOperationSoFar != report.AnswerYes), boolRank(b.NewOperationSoFar != report.AnswerYes)),
			cmp.Compare(b.RequestsSoFar, a.RequestsSoFar), cmp.Compare(a.EarlierSessions, b.EarlierSessions), a.StartedAt.Compare(b.StartedAt))
	})
	return out
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// signInFacts decides what the session results establish, with the rules
// that the investigator and the detector apply. A truncated result can list an
// incomplete set of earlier operations, so its truncation counts.
func (c conversation) signInFacts() report.Facts {
	var items []report.EvidenceItem
	for _, a := range c.calls {
		var r struct {
			toolResult
			Truncated bool `json:"truncated"`
		}
		if a.tool == toolSubmitSignInReport || json.Unmarshal(a.content, &r) != nil || r.EvidenceID == "" {
			continue
		}
		items = append(items, report.EvidenceItem{EvidenceID: r.EvidenceID, Tool: a.tool, Status: r.Status, Coverage: r.Coverage,
			ErrorCode: r.ErrorCode, Truncated: r.Truncated, Data: r.Data})
	}
	return report.BuildFacts(report.Signal{EvidenceID: c.signal.EvidenceID, WindowStart: c.signal.WindowStart, WindowEnd: c.signal.WindowEnd,
		SuccessfulSignIns: c.signal.SuccessfulSignIns}, items)
}
