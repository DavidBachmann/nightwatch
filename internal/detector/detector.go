package detector

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// Work bounds per loop tick.
const (
	maxWindowsPerTick    = 100
	maxDeliveriesPerTick = 10
	// A tick of the watch loop reads at most maxWatchBatches batches of
	// watchBatchSize observations, each batch in one transaction.
	watchBatchSize  = 500
	maxWatchBatches = 20
	// maxRunningJobs bounds the jobs that wait on the investigator at once,
	// so one slow job never holds up the jobs of other cases.
	maxRunningJobs = 4
	// maxWatchJobs is how many of them may investigate a watch. No page
	// waits for such a job, and the held page of another case needs a slot
	// for its receipt check.
	maxWatchJobs = 2
)

// Clock tells the detector the time.
type Clock interface {
	Now() time.Time
}

// Store is the durable state that the detector reads and writes.
type Store interface {
	// Intake.
	IngestEvents(ctx context.Context, events []ingest.Event, receivedAt time.Time) (cases.IngestResult, error)

	// Window evaluation.
	PendingWindows(ctx context.Context, completeBefore time.Time, limit int) ([]int64, error)
	EvaluateWindow(ctx context.Context, id int64, now time.Time, rule cases.Rule) (cases.Evaluation, error)

	// Watches.
	EvaluateWatches(ctx context.Context, now time.Time, limit int) (cases.WatchEvaluation, error)
	AddWatchWithWords(ctx context.Context, rule detect.Watch, mappingVersion int, words cases.WatchWords, actor string, now time.Time) (cases.Watch, error)
	SetWatchQuestion(ctx context.Context, id int64, question, actor string, now time.Time) (cases.Watch, error)
	Watch(ctx context.Context, id int64) (cases.Watch, error)
	Watches(ctx context.Context) ([]cases.Watch, error)
	PreviewWatch(ctx context.Context, rule detect.Watch) (cases.WatchPreview, error)
	WatchProgress(ctx context.Context) (cases.WatchProgress, error)
	QueueWatchTestPage(ctx context.Context, id int64, route, actor string, now time.Time) (cases.Watch, cases.Delivery, error)
	SetWatchMode(ctx context.Context, id int64, mode cases.WatchMode, actor string, now time.Time) (cases.WatchChange, error)
	WatchApproval(ctx context.Context, id int64) (cases.Approval, error)
	EnableWatch(ctx context.Context, id int64, a cases.Approval, release bool, actor string, now time.Time) (cases.WatchChange, error)
	CaseFilesApproval(ctx context.Context, id int64) (cases.Approval, error)
	ApproveCaseFiles(ctx context.Context, id int64, a cases.Approval, release bool, actor string, now time.Time) (cases.WatchChange, error)
	ReleaseHeld(ctx context.Context, id int64, kinds cases.ReleaseKinds, actor string, now time.Time) (cases.WatchChange, error)
	DisconnectWatch(ctx context.Context, id int64, actor string, now time.Time) (cases.WatchChange, error)
	MonitorWatches(ctx context.Context, now time.Time, set cases.HealthSettings) (cases.EvidenceReview, error)
	WatchEvidence(ctx context.Context) ([]cases.WatchEvidence, error)
	WatchesWithDeliveries(ctx context.Context) ([]cases.Watch, error)
	ReceivedBetween(ctx context.Context, feed string, from, to time.Time) (int64, error)
	FeedGapsBetween(ctx context.Context, feed string, from, to time.Time, limit int) ([]cases.FeedGap, int, error)
	CasesBetween(ctx context.Context, from, to time.Time, limit int) (cases.CaseActivity, error)
	WaitingCases(ctx context.Context, limit int) ([]cases.CaseLine, int, error)
	InvestigationsBetween(ctx context.Context, from, to time.Time) (cases.InvestigationCounts, error)
	AlertsFailedSince(ctx context.Context, from time.Time, limit int) ([]cases.FailedAlert, int, error)
	LastObservationBefore(ctx context.Context, at time.Time) (int64, error)
	WatchMatchesBetween(ctx context.Context, watchID, afterID int64, from, to time.Time) (int, error)

	// Outbox.
	ClaimDelivery(ctx context.Context, now time.Time, lease time.Duration) (cases.Delivery, bool, error)
	MarkAccepted(ctx context.Context, d cases.Delivery, r cases.Receipt, now time.Time) error
	HoldDelivery(ctx context.Context, d cases.Delivery, code string, now time.Time) error
	RefuseApproval(ctx context.Context, id int64, route, version, code string, now time.Time) (bool, error)
	ReviewHolds(ctx context.Context, now time.Time) (cases.HoldReview, error)
	ScheduleRetry(ctx context.Context, d cases.Delivery, reason string, nextTry, now time.Time) error
	MarkFailed(ctx context.Context, d cases.Delivery, reason string, now time.Time) error
	ReleaseDelivery(ctx context.Context, d cases.Delivery, reason string, now time.Time) error
	FreezePayload(ctx context.Context, d cases.Delivery, payload []byte, now time.Time) error
	ReleaseDueHolds(ctx context.Context, now time.Time) (int, error)

	// Questions of people about a case.
	QuestionCases(ctx context.Context, since time.Time) ([]cases.QuestionCase, error)
	CountedQuestions(ctx context.Context, since time.Time) (int, error)
	AddQuestion(ctx context.Context, incidentID int64, id, text, reply string, now time.Time) error
	DueQuestion(ctx context.Context, now time.Time) (cases.Question, bool, error)
	StartQuestion(ctx context.Context, q cases.Question, retry time.Time) error
	DeferQuestion(ctx context.Context, q cases.Question, next time.Time) error
	ReleaseQuestion(ctx context.Context, q cases.Question, now time.Time) error
	AnswerQuestion(ctx context.Context, q cases.Question, reply string, answered bool, now time.Time) error
	FinishQuestion(ctx context.Context, q cases.Question, state cases.QuestionState) error
	RetryAnswer(ctx context.Context, q cases.Question, next time.Time) error
	SurgeRequests(ctx context.Context, sig cases.JobSignal) (feed string, rule detect.Watch, found bool, err error)
	SurgeStart(ctx context.Context, feed string, rule detect.Watch, from, to time.Time) (time.Time, error)

	// Archive.
	ClaimArchive(ctx context.Context, now time.Time, lease time.Duration) (cases.ArchiveClaim, bool, error)
	FreezeArchiveName(ctx context.Context, id int64, name string) error
	StoreArchive(ctx context.Context, c cases.ArchiveClaim, f cases.ArchiveFile, now time.Time) error
	RetryArchive(ctx context.Context, c cases.ArchiveClaim, f cases.ArchiveFile, code string, nextTry, now time.Time) error
	ArchiveEffects(ctx context.Context, now time.Time) ([]int64, error)
	RecordArchiveEffect(ctx context.Context, id int64, effect string, next time.Time) error
	PlanWeeklyReport(ctx context.Context, monday, now time.Time) error
	WeeklyReportDue(ctx context.Context) (cases.WeeklyDue, error)
	WeeklyReportCopy(ctx context.Context) (*cases.ArchiveCopy, error)
	ReleaseArchive(ctx context.Context, c cases.ArchiveClaim, now time.Time) error

	// Dispatch.
	ClaimJob(ctx context.Context, now time.Time, lease time.Duration) (cases.JobClaim, bool, error)
	ClaimOtherJob(ctx context.Context, now time.Time, lease time.Duration) (cases.JobClaim, bool, error)
	RecordJobResult(ctx context.Context, c cases.JobClaim, o cases.JobOutcome, now time.Time) error
	RecordInvestigation(ctx context.Context, c cases.JobClaim, o cases.JobOutcome, now time.Time) error
	HandJobToRule(ctx context.Context, c cases.JobClaim, reason string, counted bool, now time.Time) error
	ScheduleJobRetry(ctx context.Context, c cases.JobClaim, reason string, nextTry, now time.Time) error
	FailJob(ctx context.Context, c cases.JobClaim, reason, symptom string, now time.Time) error
	EndJob(ctx context.Context, c cases.JobClaim, reason, symptom string, now time.Time) error
	MarkJobSent(ctx context.Context, c cases.JobClaim, now time.Time) error
	DeferJob(ctx context.Context, c cases.JobClaim, reason string, dueAt, now time.Time) error
	ReleaseJob(ctx context.Context, c cases.JobClaim, reason string, dueAt, now time.Time) error
	ReleaseLeases(ctx context.Context, now time.Time) (int, error)
	RecordSchedulerCheck(ctx context.Context, incidentID int64, c cases.SchedulerCheck, now time.Time) error
	CaseRequests(ctx context.Context, incidentID int64) (cases.CaseMembership, error)
	CaseSubject(ctx context.Context, incidentID int64) (cases.CaseSubject, bool, error)
	FreezeJobRecipe(ctx context.Context, c cases.JobClaim, recipe string, subject cases.CaseSubject, now time.Time) error
	MatchFeed(ctx context.Context, incidentID int64, from time.Time) (string, error)
	RequestCopy(ctx context.Context, sc cases.RequestScope, periods []requestset.Period) (set requestset.Set, matches int, err error)
	FreezeRequestSet(ctx context.Context, c cases.JobClaim, set requestset.Set, matches int, now time.Time) error
	FrozenRequestSet(ctx context.Context, jobID int64) (requestset.Set, bool, error)
	FinishRuleJob(ctx context.Context, c cases.JobClaim, d cases.PageDecision, check *cases.SchedulerCheck, state cases.State, now time.Time) error
	RecheckRuleJob(ctx context.Context, c cases.JobClaim, w cases.RuleWait, now time.Time) error
	SettleAtDetection(ctx context.Context, c cases.JobClaim, d cases.PageDecision, check cases.SchedulerCheck, now time.Time) (bool, bool, error)

	// Operator view.
	Incidents(ctx context.Context) ([]cases.Incident, error)
	CaseRecord(ctx context.Context, id int64) (cases.CaseRecord, error)
	Acknowledge(ctx context.Context, id int64, actor string, now time.Time) (cases.Incident, bool, error)
	Resolve(ctx context.Context, id int64, actor, reason, exportDestination string, now time.Time) (cases.Incident, error)
	QueueTestPage(ctx context.Context, now time.Time) (cases.Delivery, error)
	TestPage(ctx context.Context, id int64) (cases.Delivery, bool, error)

	// Containment.
	ContainmentCandidates(ctx context.Context, limit int) ([]cases.ContainmentCandidate, error)
	OfferContainment(ctx context.Context, id, resultID int64, p *cases.ContainmentProposal, now time.Time) (bool, error)
	ApproveContainment(ctx context.Context, id int64, a cases.ContainmentApproval, now time.Time) (cases.Containment, error)
	CancelContainment(ctx context.Context, id int64, actor string, now time.Time) (cases.Containment, error)
	ClaimContainment(ctx context.Context, now time.Time) (cases.Containment, bool, error)
	FinishContainment(ctx context.Context, id int64, approvalID string, r cases.ContainmentResult, now time.Time) (cases.Containment, error)
	ReleaseContainments(ctx context.Context, now time.Time) (int, error)

	// Coverage of the paired feeds.
	FeedStatuses(ctx context.Context) ([]cases.FeedStatus, error)
	FeedGaps(ctx context.Context, feed string, limit int) ([]cases.FeedGap, error)
	LastPage(ctx context.Context) (cases.PageOutcome, bool, error)
	LastAcceptedPage(ctx context.Context) (cases.PageOutcome, bool, error)
	LastAnswer(ctx context.Context) (cases.LastAnswer, bool, error)

	// The protection view.
	LastSchedulerCheck(ctx context.Context) (cases.LastCheck, bool, error)
	LastToolCall(ctx context.Context, tool string) (cases.ToolCall, bool, error)
	LastContainment(ctx context.Context, kind string) (cases.Containment, bool, error)
	LastEvaluatedWindow(ctx context.Context) (time.Time, error)

	// Baselines of the paired feeds.
	StartBaseline(ctx context.Context, feed string, next, now time.Time) (cases.BaselineCursor, error)
	BaselineCursors(ctx context.Context) ([]cases.BaselineCursor, error)
	BaselineCount(ctx context.Context, sc cases.BaselineScope, from, to time.Time, liveOnly bool) (int, error)
	BaselinePairCount(ctx context.Context, sc cases.BaselineScope, operation, credential string, from, to time.Time,
		liveOnly bool) (cases.BaselinePairCount, error)
	BaselinePairStatuses(ctx context.Context, sc cases.BaselineScope, operation, credential string, from, to time.Time,
		liveOnly bool) ([]cases.StatusCount, error)
	SignInCounts(ctx context.Context, sc cases.BaselineScope, operation string, from, to time.Time,
		liveOnly bool) (cases.SignInCount, error)
	CountContainmentEffect(ctx context.Context, feed, credential, sessionPrefix string, since, until time.Time) (cases.ContainmentEffect, error)
	CountAccountEffect(ctx context.Context, feed, account, signIn string, since, until time.Time) (cases.AccountEffect, error)
	BaselineObservations(ctx context.Context, sc cases.BaselineScope, from, to time.Time, liveOnly bool, limit int) ([]cases.BaselineObservation, error)
	BaselineCoverage(ctx context.Context, sc cases.BaselineScope, from, to time.Time) (cases.BaselineCoverage, error)
	BaselineGroupCounts(ctx context.Context, sc cases.BaselineScope, from, to time.Time, liveOnly bool) ([]cases.BaselineGroupCount, int64, error)
	RecordBaselinePairing(ctx context.Context, feed string, p cases.BaselinePairing) error
	BaselinePairings(ctx context.Context, feed string) ([]cases.BaselinePairing, error)
	RecordStaleCheck(ctx context.Context, feed string, since, now time.Time) error
	RecordBaselineWindow(ctx context.Context, w cases.BaselineWindow, now time.Time) ([]cases.BaselineResult, error)
	BaselineSummaries(ctx context.Context) (map[int64]cases.BaselineSummary, error)
	ImportHistory(ctx context.Context, r cases.HistoryRequest, now time.Time) (cases.HistoryImport, error)

	Health(ctx context.Context) (cases.Health, error)
}

// Notifier sends one page or one export. A nil error means the provider
// accepted it. A *notify.StaleApprovalError means the notifier sent
// nothing, because the approved recipients changed. Any other error means
// the outcome is uncertain. CheckApproval asks whether an approval is
// still current. Archive stores the PDF of a case.
type Notifier interface {
	Deliver(ctx context.Context, key string, m notify.Message) (notify.Receipt, error)
	Export(ctx context.Context, key string, e notify.Export) (notify.Receipt, error)
	CheckApproval(ctx context.Context, a notify.Approval) error
	Archive(ctx context.Context, key string, f notify.ArchiveFile) (notify.ArchivedFile, error)
}

// Thread is the chat thread of each case, behind the notifier.
type Thread interface {
	Questions(ctx context.Context, q notify.QuestionsRequest) (notify.QuestionsPage, error)
	Answer(ctx context.Context, key string, a notify.AnswerRequest) error
}

// Investigator runs one job on the investigator Sprite and returns its
// result. Any error means there is no usable result.
type Investigator interface {
	Run(ctx context.Context, job investigator.Job) (investigator.Result, error)
}

// Evidence is the part of the evidence service that the detector calls with its
// own token.
type Evidence interface {
	// Wake waits until the evidence service runs. It stops when it is idle.
	Wake(ctx context.Context) error
	Signal(ctx context.Context, caseID string, s client.Signal) (string, error)
	RequestSet(ctx context.Context, caseID string, set requestset.Set) error
	Evidence(ctx context.Context, caseID string) ([]client.OperatorEvidence, error)
	CheckRequests(ctx context.Context, caseID string, rc client.RequestCheck) (client.RequestCheckResult, error)
	CheckLink(ctx context.Context, caseID string, lc client.LinkCheck) (client.LinkCheckResult, error)
	SessionSource(ctx context.Context, service, environment string) (client.SessionSource, error)
}

// Deps are the parts of the detector that talk to other components.
type Deps struct {
	Store        Store
	Notifier     Notifier
	Investigator Investigator
	Evidence     Evidence
	// Thread takes the questions of people. Nil means that nobody can ask,
	// and then no loop runs for it.
	Thread Thread
	// Responder carries out approved containment actions. It may be nil
	// while the config's containment section is empty.
	Responder Responder
	Clock     Clock
	Log       *slog.Logger
	// BaselineUncertain hears of each baseline window that may hold a
	// break that no checked case covers. Nil hears nothing. The store keeps
	// the window and the count of such windows, and queues the window's
	// notice, either way.
	BaselineUncertain func(context.Context, BaselineUncertainty)
	// Version is the release that the pages show in their footer. Empty
	// means the module version or VCS revision that Go recorded, if any.
	Version string
}

// Detector is the always-on rule engine.
type Detector struct {
	store        Store
	notifier     Notifier
	investigator Investigator
	evidence     Evidence
	thread       Thread
	clock        Clock
	log          *slog.Logger
	auth         *ingest.Authenticator
	baselines    map[detect.CredentialKey]detect.Baseline

	lateness         time.Duration
	evaluateInterval time.Duration
	deliverInterval  time.Duration
	dispatchInterval time.Duration
	retry            retryPolicy
	dispatch         dispatchPolicy

	grantKey []byte
	// operatorDigest is the SHA-256 of the operator token. Comparing
	// fixed-size digests keeps the comparison constant-time.
	operatorDigest [sha256.Size]byte
	exportTo       string
	// archive is the label of the notifier's archive, or "" for none.
	archive string
	// weekly turns on the weekly report in the archive, and weeklyPlanned is
	// the Monday of the last plan. Only the archive loop touches it.
	weekly        bool
	weeklyPlanned time.Time
	// rulesOnly means the fixed rule alone decides a page under the triage
	// hold, and no Expert runs for a critical case. The rule never drops the
	// page of a case about one read. A moderate case still gets its triage:
	// the Guard, or the Expert with the access recipe for one read.
	rulesOnly      bool
	triageDeadline time.Duration
	// feeds are the paired feeds that the coverage view lists and the
	// baseline evaluates.
	feeds     []config.Feed
	baseline  baselineSettings
	uncertain func(context.Context, BaselineUncertainty)
	// health holds the thresholds of the evidence monitor.
	health cases.HealthSettings
	// live names the credential that the live view follows, and liveEv
	// holds the view's last evidence read.
	live   config.Live
	liveEv liveEvidence
	// sprites are the Sprite names that the operator pages show.
	sprites spriteNames
	// caseEv holds the last evidence read of each case that a case page
	// refreshes.
	caseEv caseEvidenceCache
	// sessions holds the browsers that signed in on the sign-in page.
	sessions sessions
	// containment lists the applications whose credentials a case may
	// offer to revoke, or whose sessions it may offer to invalidate. The
	// wake key signs each approved action, and the responder carries it
	// out.
	containment config.Containment
	responder   Responder
	wakeKeyID   string
	wakeKey     ed25519.PrivateKey
	// version is the release that the page footer shows, or "".
	version string
	// protection is the config that only the protection view reads.
	protection protectionConfig

	// uncoveredLogged holds the credentials whose missing baseline this
	// process has logged. Only the evaluation loop touches it.
	uncoveredLogged map[detect.CredentialKey]bool

	// jobSlots holds one token per running job, and watchJobs counts the
	// watch jobs among them. running tracks those jobs, so Run can wait for
	// them to record their outcome.
	jobSlots  chan struct{}
	watchJobs atomic.Int32
	running   sync.WaitGroup
}

// New returns a detector for a validated config.
func New(cfg config.Config, d Deps) *Detector {
	sources := make([]ingest.Source, 0, len(cfg.Sources))
	for _, s := range cfg.Sources {
		sources = append(sources, ingest.Source{Name: s.Name, Token: s.Token, Kinds: s.Kinds})
	}
	baselines := make(map[detect.CredentialKey]detect.Baseline, len(cfg.Baselines))
	for _, b := range cfg.Baselines {
		baselines[b.Key()] = detect.Baseline{ExpectedPerMinute: b.ExpectedPerMinute, ExpectedRegions: b.ExpectedRegions}
	}
	version := d.Version
	if version == "" {
		version = buildVersion()
	}
	return &Detector{
		store:            d.Store,
		notifier:         d.Notifier,
		investigator:     d.Investigator,
		evidence:         d.Evidence,
		thread:           d.Thread,
		clock:            d.Clock,
		log:              d.Log,
		auth:             ingest.NewAuthenticator(sources),
		baselines:        baselines,
		lateness:         time.Duration(cfg.Lateness),
		evaluateInterval: time.Duration(cfg.EvaluateInterval),
		deliverInterval:  time.Duration(cfg.DeliverInterval),
		dispatchInterval: time.Duration(cfg.DispatchInterval),
		retry: retryPolicy{
			base:        time.Duration(cfg.Notifier.RetryBase),
			cap:         time.Duration(cfg.Notifier.RetryCap),
			maxAttempts: cfg.Notifier.MaxAttempts,
			// The lease outlasts the notifier timeout, so only a crashed
			// attempt makes a delivery due again early.
			lease: 2 * time.Duration(cfg.Notifier.Timeout),
		},
		dispatch:        newDispatchPolicy(time.Duration(cfg.Investigator.Deadline)),
		grantKey:        cfg.Grant.Key,
		operatorDigest:  sha256.Sum256([]byte(cfg.Operator.Token)),
		exportTo:        cfg.Notifier.Export,
		archive:         cfg.Notifier.Archive,
		weekly:          cfg.Notifier.WeeklyReport != "",
		rulesOnly:       cfg.Notifier.TriageMode == config.TriageModeRulesOnly,
		triageDeadline:  time.Duration(cfg.Notifier.TriageDeadline),
		feeds:           cfg.Feeds,
		baseline:        newBaselineSettings(cfg.Baseline),
		health:          newHealthSettings(cfg.WatchHealth),
		live:            cfg.Live,
		sprites:         spriteNames{investigator: cfg.Investigator.Sprite, notifier: cfg.Notifier.Sprite},
		uncertain:       d.BaselineUncertain,
		containment:     cfg.Containment,
		responder:       d.Responder,
		wakeKeyID:       cfg.WakeSigning.KeyID,
		wakeKey:         cfg.WakeSigning.PrivateKey,
		version:         version,
		protection:      newProtectionConfig(cfg),
		uncoveredLogged: map[detect.CredentialKey]bool{},
		jobSlots:        make(chan struct{}, maxRunningJobs),
	}
}

// Run runs the window evaluation, watch evaluation, evidence monitor,
// baseline evaluation, delivery, dispatch, archive and question loops until ctx is
// done. It first releases the job claims of a previous process and the pages whose
// triage deadline passed while the detector was down. It returns after every
// running job has recorded its outcome.
func (w *Detector) Run(ctx context.Context) {
	w.releaseLeases(ctx)
	w.releaseHolds(ctx)
	var wg sync.WaitGroup
	if w.containment.Enabled() && w.responder != nil {
		w.releaseContainments(ctx)
		wg.Go(func() { runEvery(ctx, w.dispatchInterval, w.runContainment) })
	}
	wg.Go(func() { runEvery(ctx, w.evaluateInterval, w.evaluateWindows) })
	wg.Go(func() { runEvery(ctx, w.evaluateInterval, w.evaluateWatches) })
	wg.Go(func() { runEvery(ctx, w.evaluateInterval, w.monitorWatches) })
	wg.Go(func() { runEvery(ctx, w.evaluateInterval, w.evaluateBaselines) })
	wg.Go(func() { runEvery(ctx, w.deliverInterval, w.deliverDue) })
	wg.Go(func() { runEvery(ctx, w.dispatchInterval, w.dispatchDue) })
	if w.archive != "" {
		wg.Go(func() { runEvery(ctx, w.deliverInterval, w.archiveDue) })
	}
	if w.thread != nil {
		wg.Go(func() { runEvery(ctx, questionInterval, w.questionsDue) })
	}
	wg.Go(func() {
		w.checkApprovals(ctx)
		runEvery(ctx, approvalCheckInterval, w.checkApprovals)
	})
	wg.Wait()
	w.running.Wait()
}

func runEvery(ctx context.Context, interval time.Duration, fn func(context.Context)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fn(ctx)
		}
	}
}

// evaluateWindows applies the rules to complete windows that changed since
// the last evaluation. A late event makes its window pending again, so an
// amended window that now crosses a threshold fires on a later tick.
func (w *Detector) evaluateWindows(ctx context.Context) {
	now := w.clock.Now()
	ids, err := w.store.PendingWindows(ctx, detect.CompleteBefore(now, w.lateness), maxWindowsPerTick)
	if err != nil {
		w.log.Error("list pending windows", "err", err)
		return
	}
	for _, id := range ids {
		ev, err := w.store.EvaluateWindow(ctx, id, now, w.applyRules)
		if err != nil {
			w.log.Error("evaluate window", "window_id", id, "err", err)
			continue
		}
		if ev.Uncovered && !w.uncoveredLogged[ev.Window.Key] {
			w.uncoveredLogged[ev.Window.Key] = true
			w.log.Warn("coverage warning: credential has no baseline, so only the absolute surge rule applies",
				"service", ev.Window.Key.Service,
				"environment", ev.Window.Key.Environment,
				"integration_ref", ev.Window.Key.IntegrationRef,
				"credential_ref", ev.Window.Key.CredentialRef)
		}
		if ev.Signal == "" {
			continue
		}
		attrs := []any{
			"case_id", ev.Incident.CaseID(),
			"signal", ev.Signal,
			"severity", ev.Incident.Severity,
			"integration_ref", ev.Window.Key.IntegrationRef,
			"credential_ref", ev.Window.Key.CredentialRef,
			"minute_start", ev.Window.MinuteStart,
			"reads", ev.Window.Reads,
			"regions", len(ev.Window.Regions),
		}
		if ev.Opened {
			w.log.Warn("incident opened", attrs...)
		} else {
			w.log.Info("incident updated", attrs...)
		}
	}
}

// evaluateWatches applies the watches to new observations in ID order,
// until it catches up or reaches the bound of one tick. The page of a
// watch case goes out from the outbox alone, and never waits for the
// investigation that a watch with a question starts.
func (w *Detector) evaluateWatches(ctx context.Context) {
	for range maxWatchBatches {
		if ctx.Err() != nil {
			return
		}
		ev, err := w.store.EvaluateWatches(ctx, w.clock.Now(), watchBatchSize)
		if err != nil {
			w.log.Error("evaluate watches", "err", err)
			return
		}
		for _, r := range ev.Results {
			attrs := []any{
				"case_id", r.Incident.CaseID(),
				"watch_id", r.Watch.WatchID(),
				"mode", r.Watch.Mode,
				"matched", r.Matched,
				"matches", r.Incident.WatchMatches,
				"page_queued", r.Paged,
			}
			if r.Opened {
				w.log.Warn("watch case opened", attrs...)
			} else {
				w.log.Info("watch case updated", attrs...)
			}
		}
		if ev.Read < watchBatchSize {
			return
		}
	}
}

// releaseLeases returns the job claims that a previous process left. The detector
// is the only writer, so none of them can still run, and a crash recovers at
// once instead of after the lease.
func (w *Detector) releaseLeases(ctx context.Context) {
	n, err := w.store.ReleaseLeases(ctx, w.clock.Now())
	switch {
	case err != nil:
		w.log.Error("release job leases at startup", "err", err)
	case n > 0:
		w.log.Warn("released job leases of a previous process, attempts not counted", "jobs", n)
	}
}

// applyRules is the cases.Rule. It must stay pure, because the store runs it
// inside the write transaction.
func (w *Detector) applyRules(win detect.Window) cases.Verdict {
	b, covered := w.baselines[win.Key]
	if !covered {
		signal, _ := detect.Evaluate(win, nil)
		return cases.Verdict{Signal: signal, Uncovered: true}
	}
	signal, _ := detect.Evaluate(win, &b)
	return cases.Verdict{Signal: signal, ExpectedRequests: b.ExpectedPerMinute, ExpectedRegions: len(b.ExpectedRegions)}
}
