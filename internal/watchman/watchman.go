package watchman

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

// Work bounds per loop tick.
const (
	maxWindowsPerTick    = 100
	maxDeliveriesPerTick = 10
)

// Clock tells Watchman the time.
type Clock interface {
	Now() time.Time
}

// Store is the durable state that Watchman reads and writes.
type Store interface {
	// Intake.
	IngestEvents(ctx context.Context, events []ingest.Event, receivedAt time.Time) (cases.IngestResult, error)

	// Window evaluation.
	PendingWindows(ctx context.Context, completeBefore time.Time, limit int) ([]int64, error)
	EvaluateWindow(ctx context.Context, id int64, now time.Time, rule cases.Rule) (cases.Evaluation, error)

	// Outbox.
	ClaimDelivery(ctx context.Context, now time.Time, lease time.Duration) (cases.Delivery, bool, error)
	MarkAccepted(ctx context.Context, d cases.Delivery, provider, providerRef string, now time.Time) error
	ScheduleRetry(ctx context.Context, d cases.Delivery, reason string, nextTry, now time.Time) error
	MarkFailed(ctx context.Context, d cases.Delivery, reason string, now time.Time) error
	ReleaseDelivery(ctx context.Context, d cases.Delivery, reason string, now time.Time) error

	Health(ctx context.Context) (cases.Health, error)
}

// Notifier sends one page. A nil error means the provider accepted it. Any
// error means the outcome is uncertain.
type Notifier interface {
	Deliver(ctx context.Context, key string, m notify.Message) (notify.Receipt, error)
}

// Watchman is the always-on rule engine.
type Watchman struct {
	store     Store
	notifier  Notifier
	clock     Clock
	log       *slog.Logger
	auth      *ingest.Authenticator
	baselines map[detect.CredentialKey]detect.Baseline

	lateness         time.Duration
	evaluateInterval time.Duration
	deliverInterval  time.Duration
	retry            retryPolicy

	// uncoveredLogged holds the credentials whose missing baseline this
	// process has logged. Only the evaluation loop touches it.
	uncoveredLogged map[detect.CredentialKey]bool
}

// New returns a Watchman for a validated config.
func New(cfg config.Config, store Store, notifier Notifier, clock Clock, log *slog.Logger) *Watchman {
	sources := make([]ingest.Source, 0, len(cfg.Sources))
	for _, s := range cfg.Sources {
		sources = append(sources, ingest.Source{Name: s.Name, Token: s.Token, Kinds: s.Kinds})
	}
	baselines := make(map[detect.CredentialKey]detect.Baseline, len(cfg.Baselines))
	for _, b := range cfg.Baselines {
		baselines[b.Key()] = detect.Baseline{ExpectedPerMinute: b.ExpectedPerMinute, ExpectedRegions: b.ExpectedRegions}
	}
	return &Watchman{
		store:            store,
		notifier:         notifier,
		clock:            clock,
		log:              log,
		auth:             ingest.NewAuthenticator(sources),
		baselines:        baselines,
		lateness:         time.Duration(cfg.Lateness),
		evaluateInterval: time.Duration(cfg.EvaluateInterval),
		deliverInterval:  time.Duration(cfg.DeliverInterval),
		retry: retryPolicy{
			base:        time.Duration(cfg.Notifier.RetryBase),
			cap:         time.Duration(cfg.Notifier.RetryCap),
			maxAttempts: cfg.Notifier.MaxAttempts,
			// The lease outlasts the notifier timeout, so only a crashed
			// attempt makes a delivery due again early.
			lease: 2 * time.Duration(cfg.Notifier.Timeout),
		},
		uncoveredLogged: map[detect.CredentialKey]bool{},
	}
}

// Run runs the evaluation and delivery loops until ctx is done.
func (w *Watchman) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { runEvery(ctx, w.evaluateInterval, w.evaluateWindows) })
	wg.Go(func() { runEvery(ctx, w.deliverInterval, w.deliverDue) })
	wg.Wait()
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
func (w *Watchman) evaluateWindows(ctx context.Context) {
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

// applyRules is the cases.Rule. It must stay pure, because the store runs it
// inside the write transaction.
func (w *Watchman) applyRules(win detect.Window) cases.Verdict {
	b, covered := w.baselines[win.Key]
	if !covered {
		signal, _ := detect.Evaluate(win, nil)
		return cases.Verdict{Signal: signal, Uncovered: true}
	}
	signal, _ := detect.Evaluate(win, &b)
	return cases.Verdict{Signal: signal}
}
