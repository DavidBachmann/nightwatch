package simulate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// The variable names that the configs name for their secrets. They match
// the example configs. The secrets never reach the process environment:
// The detector reads them through its getenv function, and the evidence service
// gets its config in memory, because its loader reads only the environment.
const (
	envAccessAudit      = "NIGHTWATCH_ACCESS_AUDIT_TOKEN"
	envSprites          = "NIGHTWATCH_SPRITES_TOKEN"
	envEvidenceDetector = "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN"
	envGrantKey         = "NIGHTWATCH_GRANT_KEY"
	envOperator         = "NIGHTWATCH_OPERATOR_TOKEN"
	envWakeKey          = "NIGHTWATCH_WAKE_SIGNING_KEY"
	envReceipts         = "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"
	envScheduler        = "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN"
	envSchedulerPublic  = "NIGHTWATCH_SCHEDULER_PUBLIC_KEY"
	envGateway          = "NIGHTWATCH_EVIDENCE_GATEWAY_TOKEN"
	envChanges          = "NIGHTWATCH_EVIDENCE_CHANGES_TOKEN"
	envChangesPublic    = "NIGHTWATCH_CHANGES_PUBLIC_KEY"
	envFeed             = "NIGHTWATCH_FEED_TOKEN"
)

const (
	wakeKeyID = "detector-simulate"
	// caseIDStart makes the first case NW-42, as in the README.
	caseIDStart  = 42
	boxFolderID  = "123456789"
	startTimeout = 30 * time.Second
	stopTimeout  = 30 * time.Second
	// The run resolves each case as this operator, with this reason. The
	// reason holds no character that the case file escapes, so the check
	// finds it as written.
	closeActor      = "simulate"
	closeReason     = "Simulated run: the operator closed the case."
	caseFileTimeout = 30 * time.Second
)

// secrets are the fresh keys and tokens of one run. They live only in
// memory.
type secrets struct {
	accessAudit      string
	evidenceDetector string
	receipts         string
	scheduler        string
	gateway          string
	changes          string
	operator         string
	sprites          string
	grantKey         string
	schedulerKey     ed25519.PrivateKey
	// changesKey signs change records. It is apart from the scheduler key.
	changesKey ed25519.PrivateKey
	wakeKey    ed25519.PrivateKey
}

func newSecrets() (secrets, error) {
	token := func() string { return base64.RawURLEncoding.EncodeToString(randomBytes(32)) }
	s := secrets{
		accessAudit:      token(),
		evidenceDetector: token(),
		receipts:         token(),
		scheduler:        token(),
		gateway:          token(),
		changes:          token(),
		operator:         token(),
		sprites:          token(),
		grantKey:         base64.StdEncoding.EncodeToString(randomBytes(32)),
	}
	var err error
	if _, s.schedulerKey, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return secrets{}, fmt.Errorf("generate the scheduler key: %w", err)
	}
	if _, s.changesKey, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return secrets{}, fmt.Errorf("generate the change source key: %w", err)
	}
	if _, s.wakeKey, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return secrets{}, fmt.Errorf("generate the wake signing key: %w", err)
	}
	return s, nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// stackOptions are the parts of a stack that differ between runs.
type stackOptions struct {
	// provider plays the investigator's model.
	provider model.Provider
	models   investigator.ModelConfig
	costCap  float64
	deadline time.Duration
	// triageDeadline is how long the detector holds the first page of a
	// critical case.
	triageDeadline time.Duration
	log            *slog.Logger
	// modelRetry lets the investigator retry a model call that the provider
	// rate-limited or found unavailable. Only a real provider recovers, so
	// the stand-ins leave it off.
	modelRetry bool
	// investigatorDown replaces the investigator with a listener that
	// answers 503, as the Sprite proxy does when the Sprite cannot wake.
	investigatorDown bool
	// rulesOnly puts the detector in rules-only mode.
	rulesOnly bool
	// noScheduler leaves the scheduler out of the evidence config, so no
	// job history is connected.
	noScheduler bool
	// workerRegions is the worker credential's baseline on the evidence
	// service. Nil means the home region.
	workerRegions []string
	// changes connects the change source to the evidence service.
	changes bool
	// historyWait is the evidence service's history wait.
	historyWait time.Duration
	// release adds a release of the case service at this time to the
	// deployment history, and noDeployments leaves the case service out of
	// it.
	release       time.Time
	noDeployments bool
	// feeds are the paired live feeds, with the stream password feedToken.
	feeds     []config.Feed
	feedToken string
	// channels are more notifier routes. channel answers their requests at
	// the gateway.
	channels map[string]notifier.Channel
	channel  http.Handler
	// copyTo is the route that also gets each alert of a built-in rule.
	copyTo string
	// box, when set, turns the archive on and plays Box at the gateway.
	box http.Handler
	// weekly adds the weekly report to the archive.
	weekly bool
}

// stack is one installation on loopback: the evidence service, the detector,
// the investigator, the notifier and the stand-in Resend gateway, each in
// its own goroutine with its own listener, in a fresh directory.
type stack struct {
	dir      string
	secrets  secrets
	gateway  *gateway
	operator *detector.OperatorClient
	client   *http.Client

	evidenceURL     string
	intakeURL       string
	operatorURL     string
	investigatorURL string

	cancel context.CancelFunc
	// detectorCfg and stopDetector restart the detector alone.
	detectorCfg  config.Config
	stopDetector context.CancelFunc

	exits      chan roleExit
	running    int
	gatewaySrv *http.Server
	// downSrv stands in for an investigator that cannot wake.
	downSrv *http.Server
}

type roleExit struct {
	name string
	err  error
}

// startStack starts every role and waits until each one answers.
func startStack(ctx context.Context, o stackOptions) (_ *stack, err error) {
	sec, err := newSecrets()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "nightwatch-simulate-")
	if err != nil {
		return nil, fmt.Errorf("create the run directory: %w", err)
	}
	o.log.Info("run directory", "dir", dir)
	st := &stack{
		dir:     dir,
		secrets: sec,
		gateway: newGateway(),
		client:  &http.Client{Timeout: 30 * time.Second},
		exits:   make(chan roleExit, 5),
	}
	st.gateway.channel, st.gateway.box = o.channel, o.box
	listeners, err := listenLoopback(6)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	defer func() {
		if err != nil {
			for _, ln := range listeners {
				ln.Close()
			}
			st.stop()
		}
	}()
	evidenceLn, intakeLn, operatorLn, investigatorLn, notifierLn, gatewayLn :=
		listeners[0], listeners[1], listeners[2], listeners[3], listeners[4], listeners[5]
	url := func(ln net.Listener) string { return "http://" + ln.Addr().String() }
	st.evidenceURL, st.intakeURL, st.operatorURL = url(evidenceLn), url(intakeLn), url(operatorLn)
	st.investigatorURL = url(investigatorLn)
	caseLinkBase := st.operatorURL + "/cases"
	wakePublic := base64.StdEncoding.EncodeToString(sec.wakeKey.Public().(ed25519.PublicKey))

	fixtures := filepath.Join(dir, "fixtures")
	if err := writeFixtures(fixtures, deploymentsFixture(o)); err != nil {
		return nil, err
	}
	// The demo app also posts the session records of the sign-in
	// experiment's service.
	receipts := evidence.ReceiptSource{Name: receiptSource, TokenEnv: envReceipts, Token: sec.receipts,
		Sessions: &evidence.SessionScope{Service: signInService, Environment: environment}}
	evidenceCfg := evidence.Config{
		ListenAddr:   evidenceLn.Addr().String(),
		DatabasePath: filepath.Join(dir, "evidence.db"),
		FixturesDir:  fixtures,
		Credentials: []evidence.Credential{{
			CredentialRef: credentialRef, ExpectedPerMinute: baselinePerMin,
			ExpectedRegions: []string{homeRegion}, DatasetScope: datasetScope,
		}, {
			CredentialRef: workerCredential, ExpectedPerMinute: workerPerMin, ExpectedRegions: workerRegions(o), DatasetScope: workerScope,
		}},
		Installation:   installationName,
		Gateway:        evidence.Gateway{TokenEnv: envGateway, Token: sec.gateway},
		ReceiptSources: []evidence.ReceiptSource{receipts},
		Scheduler: evidence.Scheduler{
			TokenEnv: envScheduler, PublicKeyEnv: envSchedulerPublic, Token: sec.scheduler,
			PublicKey: base64.StdEncoding.EncodeToString(sec.schedulerKey.Public().(ed25519.PublicKey)),
		},
		HistoryWait:      evidence.Duration(o.historyWait),
		GrantCallBudget:  20,
		MaxGrantLifetime: evidence.Duration(time.Hour),
		DetectorTokenEnv: envEvidenceDetector,
		GrantKeyEnv:      envGrantKey,
		DetectorToken:    sec.evidenceDetector,
		GrantKey:         sec.grantKey,
	}
	if o.noScheduler {
		evidenceCfg.Scheduler = evidence.Scheduler{}
	}
	if o.changes {
		evidenceCfg.Changes = evidence.Changes{TokenEnv: envChanges, PublicKeyEnv: envChangesPublic, Token: sec.changes,
			PublicKey: base64.StdEncoding.EncodeToString(sec.changesKey.Public().(ed25519.PublicKey))}
	}
	archive := notifier.Archive{Type: "box", Connector: "box", FolderID: boxFolderID}
	archiveLabel := ""
	if o.box != nil {
		archiveLabel = archive.Resolved().Label
	}
	weeklyReport := ""
	if o.weekly {
		weeklyReport = archive.Resolved().Place()
	}
	detectorCfg, err := loadDetectorConfig(dir, config.Config{
		ListenAddr:       intakeLn.Addr().String(),
		DatabasePath:     filepath.Join(dir, "detector.db"),
		CaseIDStart:      caseIDStart,
		Lateness:         config.Duration(10 * time.Second),
		EvaluateInterval: config.Duration(100 * time.Millisecond),
		DeliverInterval:  config.Duration(100 * time.Millisecond),
		DispatchInterval: config.Duration(50 * time.Millisecond),
		Sources:          []config.Source{{Name: eventSource, TokenEnv: envAccessAudit, Kinds: []string{ingest.KindReadCompleted, ingest.KindHeartbeat}}},
		Feeds:            o.feeds,
		Baselines: []config.Baseline{{
			Service: service, Environment: environment, IntegrationRef: integrationRef, CredentialRef: credentialRef,
			ExpectedPerMinute: baselinePerMin, ExpectedRegions: []string{homeRegion},
		}, {
			Service: workerService, Environment: environment, IntegrationRef: workerIntegration, CredentialRef: workerCredential,
			ExpectedPerMinute: workerPerMin, ExpectedRegions: []string{homeRegion},
		}},
		Notifier: config.Notifier{
			URL: url(notifierLn), TokenEnv: envSprites, Destination: "primary", CaseLinkBase: caseLinkBase,
			Timeout: config.Duration(10 * time.Second), RetryBase: config.Duration(time.Second),
			RetryCap: config.Duration(5 * time.Second), MaxAttempts: 5, Export: config.ExportEmail,
			TriageDeadline: config.Duration(o.triageDeadline), TriageMode: triageMode(o.rulesOnly), Archive: archiveLabel, WeeklyReport: weeklyReport,
		},
		Investigator: config.Investigator{URL: url(investigatorLn), TokenEnv: envSprites, Deadline: config.Duration(o.deadline)},
		Evidence:     config.Evidence{URL: st.evidenceURL, TokenEnv: envEvidenceDetector},
		Grant:        config.Grant{KeyEnv: envGrantKey},
		Operator:     config.Operator{ListenAddr: operatorLn.Addr().String(), TokenEnv: envOperator},
		WakeSigning:  config.WakeSigning{KeyID: wakeKeyID, PrivateKeyEnv: envWakeKey},
	}, map[string]string{
		envAccessAudit:      sec.accessAudit,
		envSprites:          sec.sprites,
		envEvidenceDetector: sec.evidenceDetector,
		envGrantKey:         sec.grantKey,
		envOperator:         sec.operator,
		envFeed:             o.feedToken,
		envWakeKey:          base64.StdEncoding.EncodeToString(sec.wakeKey.Seed()),
	})
	if err != nil {
		return nil, err
	}
	investigatorCfg := investigator.Config{
		ListenAddr:      investigatorLn.Addr().String(),
		EvidenceBaseURL: st.evidenceURL,
		WakeSigning:     investigator.WakeSigning{KeyID: wakeKeyID, PublicKey: wakePublic},
		Model:           o.models,
		CostCapUSD:      o.costCap,
		StateDir:        filepath.Join(dir, "investigator"),
	}
	notifierCfg := notifier.Config{
		ListenAddr:      notifierLn.Addr().String(),
		CaseLinkBase:    caseLinkBase,
		Primary:         notifier.ProviderResend,
		CopyTo:          o.copyTo,
		ProviderTimeout: notifier.Duration(10 * time.Second),
		StateDir:        filepath.Join(dir, "notifier"),
		WakeSigning:     notifier.WakeSigning{KeyID: wakeKeyID, PublicKey: wakePublic},
		Resend: &notifier.Resend{
			Connector: notifier.ProviderResend, EmailsPath: "/emails",
			From: "Nightwatch <nightwatch@example.com>", To: []string{"on-call@example.com"},
		},
		Channels: o.channels,
	}
	if o.box != nil {
		notifierCfg.Archive = &archive
	}
	if st.operator, err = detector.NewOperatorClient(st.operatorURL, sec.operator); err != nil {
		return nil, err
	}

	roleCtx, cancel := context.WithCancel(ctx)
	st.cancel = cancel
	logFor := func(role string) *slog.Logger { return o.log.With("role", role) }
	st.start("evidence", func() error { return evidence.RunListener(roleCtx, evidenceCfg, logFor("evidence"), evidenceLn) })
	st.detectorCfg = detectorCfg
	st.startDetector(roleCtx, logFor("detector"), intakeLn, operatorLn)
	if o.investigatorDown {
		st.downSrv = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		})}
		go st.downSrv.Serve(investigatorLn)
	} else {
		st.start("investigator", func() error {
			return investigator.RunLocal(roleCtx, investigatorCfg, logFor("investigator"),
				investigator.Local{Listener: investigatorLn, Provider: o.provider, NoModelRetry: !o.modelRetry})
		})
	}
	st.start("notifier", func() error {
		return notifier.RunLocal(roleCtx, notifierCfg, logFor("notifier"),
			notifier.Local{Listener: notifierLn, GatewayBaseURL: url(gatewayLn)})
	})
	st.gatewaySrv = &http.Server{Handler: st.gateway, ReadHeaderTimeout: 5 * time.Second}
	go st.gatewaySrv.Serve(gatewayLn)
	listeners = nil

	health := []string{st.evidenceURL + "/healthz", st.intakeURL + "/healthz", url(notifierLn) + "/healthz"}
	if !o.investigatorDown {
		health = append(health, url(investigatorLn)+"/healthz")
	}
	for _, health := range health {
		if err := st.waitHealthy(ctx, health); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// workerRegions is the worker credential's baseline on the evidence service.
func workerRegions(o stackOptions) []string {
	if o.workerRegions == nil {
		return []string{homeRegion}
	}
	return o.workerRegions
}

// listenLoopback opens n listeners on free loopback ports.
func listenLoopback(n int) ([]net.Listener, error) {
	var out []net.Listener
	for range n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			for _, l := range out {
				l.Close()
			}
			return nil, fmt.Errorf("listen on loopback: %w", err)
		}
		out = append(out, ln)
	}
	return out, nil
}

// loadDetectorConfig writes cfg to the run directory and loads it with
// config.Load, which validates it. Serve does not validate a config.
func loadDetectorConfig(dir string, cfg config.Config, env map[string]string) (config.Config, error) {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return config.Config{}, err
	}
	path := filepath.Join(dir, "detector.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return config.Config{}, err
	}
	return config.Load(path, func(name string) string { return env[name] })
}

func (st *stack) start(name string, run func() error) {
	st.running++
	go func() { st.exits <- roleExit{name: name, err: run()} }()
}

func (st *stack) startDetector(ctx context.Context, log *slog.Logger, intakeLn, operatorLn net.Listener) {
	ctx, st.stopDetector = context.WithCancel(ctx)
	st.start("detector", func() error { return detector.ServeListeners(ctx, st.detectorCfg, log, intakeLn, operatorLn) })
}

// waitHealthy polls a health URL until it answers 200.
func (st *stack) waitHealthy(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		if resp, err := st.client.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not answer within %s", url, startTimeout)
		case e := <-st.exits:
			st.running--
			return fmt.Errorf("the %s stopped while it started: %w", e.name, errOrUnexpected(e.err))
		case <-tick.C:
		}
	}
}

func errOrUnexpected(err error) error {
	if err == nil {
		return errors.New("it returned without an error")
	}
	return err
}

// triageMode is the detector's triage mode for a run.
func triageMode(rulesOnly bool) string {
	if rulesOnly {
		return config.TriageModeRulesOnly
	}
	return config.TriageModeAgent
}

// waitForCase polls the operator API until done reports that the case has
// reached the end that the run waits for.
func (st *stack) waitForCase(ctx context.Context, timeout time.Duration, done func(detector.CaseView) bool) (detector.CaseView, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var (
		caseID  string
		last    detector.CaseView
		lastErr error
	)
	for {
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return last, fmt.Errorf("the case did not finish within %s: %w", timeout, lastErr)
			}
			return last, fmt.Errorf("the case did not finish within %s (state %q, %d pages)", timeout, last.State, len(last.Deliveries))
		case e := <-st.exits:
			st.running--
			return last, fmt.Errorf("the %s stopped during the run: %w", e.name, errOrUnexpected(e.err))
		case <-tick.C:
		}
		if caseID == "" {
			list, err := st.operator.Incidents(ctx)
			if err != nil || len(list) == 0 {
				lastErr = err
				continue
			}
			// The list is newest first, and the run opens one case.
			caseID = list[len(list)-1].CaseID
		}
		v, _, err := st.operator.Incident(ctx, caseID)
		if err != nil {
			lastErr = err
			continue
		}
		last, lastErr = v, nil
		if done(v) {
			return v, nil
		}
	}
}

// closeCase resolves the case through the operator API, as an operator
// would, and waits for the case-closed email at the gateway. It returns the
// email and the time of the resolution.
func (st *stack) closeCase(ctx context.Context, caseID string, timeout time.Duration) (email, time.Time, error) {
	before := len(st.gateway.emails())
	resolvedAt := time.Now()
	resp, err := st.operator.Resolve(ctx, caseID, closeActor, closeReason)
	if err != nil {
		return email{}, resolvedAt, fmt.Errorf("resolve the case: %w", err)
	}
	if !resp.ExportQueued {
		return email{}, resolvedAt, errors.New("the resolution queued no case file")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		// A page that the detector queued before the resolution can still
		// arrive first, so the subject picks the case-closed email.
		for _, m := range st.gateway.emails()[before:] {
			if strings.HasPrefix(m.Subject, caseID+" resolved") {
				return m, resolvedAt, nil
			}
		}
		select {
		case <-ctx.Done():
			return email{}, resolvedAt, fmt.Errorf("the case-closed email did not arrive within %s", timeout)
		case e := <-st.exits:
			st.running--
			return email{}, resolvedAt, fmt.Errorf("the %s stopped while the case closed: %w", e.name, errOrUnexpected(e.err))
		case <-tick.C:
		}
	}
}

// checkCaseFile checks that the case-closed email carries the case file as
// its only attachment, and that the file shows the case and its resolution.
func checkCaseFile(m email, caseID string) error {
	if len(m.Attachments) != 1 {
		return fmt.Errorf("the case-closed email has %d attachments, want 1", len(m.Attachments))
	}
	a := m.Attachments[0]
	switch {
	case a.Filename != caseID+".md":
		return fmt.Errorf("the case-closed email attaches %q, want %s.md", printable(a.Filename), caseID)
	case !bytes.HasPrefix(a.Content, []byte("# "+caseID+" ")):
		return errors.New("the attached case file does not start with the case heading")
	case !bytes.Contains(a.Content, []byte(closeReason)):
		return errors.New("the attached case file does not hold the resolution reason")
	}
	return nil
}

// stop ends every role, waits for them, stops the gateway and removes the
// run directory.
func (st *stack) stop() error {
	if st.cancel != nil {
		st.cancel()
	}
	if st.stopDetector != nil {
		st.stopDetector()
	}
	var errs []error
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()
	for st.running > 0 {
		select {
		case e := <-st.exits:
			st.running--
			if e.err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", e.name, e.err))
			}
		case <-timer.C:
			errs = append(errs, fmt.Errorf("%d roles did not stop within %s", st.running, stopTimeout))
			st.running = 0
		}
	}
	for _, srv := range []*http.Server{st.gatewaySrv, st.downSrv} {
		if srv == nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		srv.Shutdown(ctx)
		cancel()
	}
	if err := os.RemoveAll(st.dir); err != nil {
		errs = append(errs, fmt.Errorf("remove the run directory: %w", err))
	}
	return errors.Join(errs...)
}

// writeFixtures writes the identity and deployment history that the
// evidence service loads. By default they match fixtures/evidence in the
// repository: a 183-day-old credential with unchanged scopes, and no release
// in the last three days.
func writeFixtures(dir, deployments string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create the fixtures directory: %w", err)
	}
	for name, content := range map[string]string{
		"identities.json":  identitiesFixture,
		"deployments.json": deployments,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

const identitiesFixture = `{
  "credentials": [
    {
      "credential_ref": "cred-17",
      "status": "active",
      "created_days_ago": 183,
      "scopes": ["analytics.records:read"],
      "scope_changes": [],
      "last_rotated_days_ago": null
    }
  ]
}
`

// deploymentsFixture returns the deployment history of a run: the
// repository's, with the run's extra release, or one that names only
// another service.
func deploymentsFixture(o stackOptions) string {
	switch {
	case o.noDeployments:
		return otherServiceDeployments
	case !o.release.IsZero():
		var doc struct {
			Services []struct {
				Service  string              `json:"service"`
				Releases []map[string]string `json:"releases"`
			} `json:"services"`
		}
		// The constant parses: TestFixturesMatchTheRepository decodes it.
		_ = json.Unmarshal([]byte(repositoryDeployments), &doc)
		doc.Services[0].Releases = append(doc.Services[0].Releases, map[string]string{
			"release_ref":  "analytics-r43",
			"deployed_at":  o.release.UTC().Format(time.RFC3339),
			"image_digest": "sha256:2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c",
		})
		b, _ := json.Marshal(doc)
		return string(b)
	}
	return repositoryDeployments
}

const otherServiceDeployments = `{
  "services": [
    {
      "service": "billing",
      "releases": [
        {
          "release_ref": "billing-r7",
          "deployed_at": "-48h",
          "image_digest": "sha256:7e9a1c3e5b7d9f1a3c5e7a9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f"
        }
      ]
    }
  ]
}
`

const repositoryDeployments = `{
  "services": [
    {
      "service": "analytics",
      "releases": [
        {
          "release_ref": "analytics-r41",
          "deployed_at": "-240h",
          "image_digest": "sha256:5d1f3c0e9a7b2c4d6e8f0a1b3c5d7e9f1a2b4c6d8e0f2a4b6c8d0e2f4a6b8c0d"
        },
        {
          "release_ref": "analytics-r42",
          "deployed_at": "-72h",
          "image_digest": "sha256:9b2e4f6a8c0d1e3f5a7b9c1d3e5f7a9b0c2d4e6f8a0b1c3d5e7f9a1b2c4d6e8f"
        }
      ]
    }
  ]
}
`
