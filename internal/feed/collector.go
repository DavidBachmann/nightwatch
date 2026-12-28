package feed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// Gap reasons.
const (
	GapDisconnected     = "disconnected"
	GapCollectorStopped = "collector_stopped"
	GapQueueFull        = "queue_full"
	GapWriteFailed      = "write_failed"
)

// Defaults of a Config.
const (
	defaultQueueSize     = 4096
	defaultBatchSize     = 256
	defaultFlushInterval = time.Second
	defaultWriteAttempts = 3
	defaultWriteRetry    = 200 * time.Millisecond
	// storeTimeout bounds one store call, so a stuck database cannot hold
	// the writer forever.
	storeTimeout = 10 * time.Second
	// gapMergeWindow joins a gap that opens again this soon after it
	// closed, so a feed at its limit shows one gap, not one per line.
	gapMergeWindow = 5 * time.Second
)

// Store is the part of the case store that a collector writes.
type Store interface {
	StartFeed(ctx context.Context, name, flyApp, environment, binding string, now time.Time) (cases.FeedStatus, error)
	SaveFeedStatus(ctx context.Context, st cases.FeedStatus) error
	SaveFeedGap(ctx context.Context, g cases.FeedGap) (int64, error)
	FeedGaps(ctx context.Context, feed string, limit int) ([]cases.FeedGap, error)
	RecordDelivery(ctx context.Context, feed string, obs []observe.Observation, receivedAt time.Time) (cases.RecordResult, []int, error)
	CheckObservation(ctx context.Context, feed string, since time.Time, o observe.Observation) (bool, error)
}

// Clock tells the collector the time.
type Clock interface {
	Now() time.Time
}

// Config is one paired feed. Zero sizes and durations take the defaults.
type Config struct {
	// Name labels the feed in the store, such as "api".
	Name string
	// FlyApp is the paired app. The collector subscribes to its subject
	// only and refuses lines that name any other app.
	FlyApp string
	// Environment is the paired app's environment, such as "production".
	Environment string
	// Routes are the confirmed route templates. Empty takes the
	// mapping's allowed_routes. See observe.Bind.
	Routes []string
	// NewRoutes keeps a completion on another valid route template,
	// marked as unapproved, so a baseline can see a new operation. Off,
	// such a completion is counted as excluded and never stored.
	NewRoutes bool
	// Mapping is the app's saved mapping, as the owner approved it.
	Mapping observe.Mapping
	// NATS holds the server, the user and the password. The collector sets
	// the subject.
	NATS NATSOptions

	QueueSize     int
	BatchSize     int
	FlushInterval time.Duration
	WriteAttempts int
	WriteRetry    time.Duration
}

// flyAppPattern is a Fly app name: lowercase letters, digits and dashes.
var flyAppPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidFlyApp reports whether name can be a Fly app name. A dot would
// change the NATS subject, so it is never allowed.
func ValidFlyApp(name string) bool { return flyAppPattern.MatchString(name) }

// Subject returns the NATS subject of an app's logs.
func Subject(flyApp string) string { return "logs." + flyApp + ".>" }

// BindingDigest returns the digest of m bound to b, with the routes in a
// fixed order. Another mapping, app, environment or route list gives
// another digest, and the feed's verification starts again.
func BindingDigest(m observe.Mapping, b observe.Binding) (string, error) {
	bound, err := observe.Bind(m, b)
	if err != nil {
		return "", err
	}
	slices.Sort(bound.AllowedRoutes)
	data, err := json.Marshal(bound)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Collector subscribes to one paired app's log stream and stores its
// observations.
type Collector struct {
	cfg     Config
	binding string
	store   Store
	clock   Clock
	log     *slog.Logger
	decoder *observe.LineDecoder
	client  *NATSClient
	prefix  string
	queue   chan item

	// mu guards the record and the gaps. The stream goroutine and the
	// writer both change them; only the writer saves them.
	mu    sync.Mutex
	st    cases.FeedStatus
	gaps  []*gapRecord
	dirty bool
}

type item struct {
	o        observe.Observation
	received time.Time
}

// gapRecord is a gap in memory. saved is false while the store lacks its
// latest end or loss. A closed gap stays for gapMergeWindow, so it can
// open again.
type gapRecord struct {
	cases.FeedGap
	lost  int64
	saved bool
}

// New returns a collector for cfg.
func New(cfg Config, store Store, clk Clock, log *slog.Logger) (*Collector, error) {
	if cfg.Name == "" {
		return nil, errors.New("feed: a name is required")
	}
	if !ValidFlyApp(cfg.FlyApp) {
		return nil, errors.New("feed: fly_app must be a Fly app name")
	}
	b := observe.Binding{FlyApp: cfg.FlyApp, Environment: cfg.Environment, Routes: cfg.Routes}
	decoder, err := observe.NewLineDecoderWith(cfg.Mapping, b, observe.LiveOptions{KeepUnapprovedRoutes: cfg.NewRoutes})
	if err != nil {
		return nil, fmt.Errorf("feed: %w", err)
	}
	binding, err := BindingDigest(cfg.Mapping, b)
	if err != nil {
		return nil, fmt.Errorf("feed: %w", err)
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultQueueSize
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = defaultBatchSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = defaultFlushInterval
	}
	if cfg.WriteAttempts <= 0 {
		cfg.WriteAttempts = defaultWriteAttempts
	}
	if cfg.WriteRetry <= 0 {
		cfg.WriteRetry = defaultWriteRetry
	}
	cfg.NATS.Subject = Subject(cfg.FlyApp)
	if cfg.NATS.Name == "" {
		cfg.NATS.Name = "nightwatch-" + cfg.Name
	}
	c := &Collector{
		cfg:     cfg,
		binding: binding,
		store:   store,
		clock:   clk,
		log:     log,
		decoder: decoder,
		prefix:  "logs." + cfg.FlyApp + ".",
		queue:   make(chan item, cfg.QueueSize),
	}
	if c.client, err = NewNATSClient(cfg.NATS, c.handle); err != nil {
		return nil, fmt.Errorf("feed: %w", err)
	}
	return c, nil
}

// Run collects until ctx ends. It returns an error only when the feed's
// record cannot be read at the start. On the way out it stores what it
// holds and opens a collector_stopped gap, which the next run closes once
// the server confirms the subscription again.
func (c *Collector) Run(ctx context.Context) error {
	db := context.WithoutCancel(ctx)
	if err := c.start(db); err != nil {
		return err
	}
	written := make(chan struct{})
	go func() {
		defer close(written)
		c.writeLoop(db)
	}()
	c.client.Run(ctx)
	close(c.queue)
	<-written

	now := c.clock.Now()
	c.mu.Lock()
	// The queue and the writer stop here, so their gaps cannot grow, and
	// the downtime gets a gap of its own whose loss nobody can count.
	c.closeGap(GapQueueFull, now)
	c.closeGap(GapWriteFailed, now)
	c.openDowntimeGap(now)
	c.st.Connected = false
	c.dirty = true
	c.mu.Unlock()
	c.save(db)
	c.log.Info("feed stopped", "feed", c.cfg.Name)
	return nil
}

// start loads the feed's record and its open gaps. A record left
// connected means the last run ended without closing it, so the time since
// its last sign of life is a gap.
func (c *Collector) start(db context.Context) error {
	ctx, cancel := context.WithTimeout(db, storeTimeout)
	defer cancel()
	now := c.clock.Now()
	st, err := c.store.StartFeed(ctx, c.cfg.Name, c.cfg.FlyApp, c.cfg.Environment, c.binding, now)
	if err != nil {
		return fmt.Errorf("feed %s: %w", c.cfg.Name, err)
	}
	gaps, err := c.store.FeedGaps(ctx, c.cfg.Name, 0)
	if err != nil {
		return fmt.Errorf("feed %s: %w", c.cfg.Name, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st = st
	for _, g := range gaps {
		if g.Open() {
			r := &gapRecord{FeedGap: g, saved: true}
			if g.Lost != nil {
				r.lost = *g.Lost
			}
			c.gaps = append(c.gaps, r)
		}
	}
	if st.Connected {
		c.openDowntimeGap(c.lastAlive(now))
	}
	c.st.Connected = false
	c.dirty = true
	c.log.Info("feed starting", "feed", c.cfg.Name, "fly_app", c.cfg.FlyApp, "environment", c.cfg.Environment,
		"subject", Subject(c.cfg.FlyApp))
	return nil
}

// openDowntimeGap opens a collector_stopped gap at start, unless a
// collector_stopped or disconnected gap already covers the time. A gap of
// another reason counts lines it saw dropped, so it cannot stand for
// downtime. The caller holds mu.
func (c *Collector) openDowntimeGap(start time.Time) {
	for _, g := range c.gaps {
		if g.Open() && (g.Reason == GapCollectorStopped || g.Reason == GapDisconnected) {
			return
		}
	}
	c.openGap(GapCollectorStopped, start)
}

// handle runs on the stream goroutine. It must not wait for the store.
func (c *Collector) handle(ev Event) {
	var (
		o observe.Observation
		v observe.Verdict
	)
	own := c.ownSubject(ev.Subject)
	if ev.Kind == EventMessage && own {
		o, v = c.decoder.Decode(ev.Payload)
	}
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirty = true
	switch ev.Kind {
	case EventSubscribed:
		c.st.Connected, c.st.LastCheckAt, c.st.LastError = true, now, ""
		c.closeGap(GapDisconnected, now)
		c.closeGap(GapCollectorStopped, now)
		c.log.Info("feed subscribed", "feed", c.cfg.Name, "subject", Subject(c.cfg.FlyApp))
	case EventChecked:
		c.st.LastCheckAt = now
	case EventDisconnected:
		code := ErrorCode(ev.Err)
		if c.st.Connected {
			c.openGap(GapDisconnected, c.lastAlive(now))
		}
		c.st.Connected, c.st.LastError = false, code
		c.log.Warn("feed disconnected", "feed", c.cfg.Name, "code", code)
	case EventOversize:
		c.st.Messages++
		c.st.LastMessageAt = now
		if own {
			c.st.Rejected++
		} else {
			c.st.OtherApps++
		}
	case EventMessage:
		c.message(own, o, v, now)
	}
}

// message counts one decoded message and queues its observation. The
// caller holds mu.
func (c *Collector) message(own bool, o observe.Observation, v observe.Verdict, now time.Time) {
	c.st.Messages++
	c.st.LastMessageAt = now
	if !own {
		c.st.OtherApps++
		return
	}
	switch v.Kind {
	case observe.VerdictIgnored:
		c.st.Ignored++
		// A completion on a route outside the binding is the only trace of
		// a new route when the feed keeps none.
		if v.Reason == observe.ReasonOutsideRoutes || v.Reason == observe.ReasonAmbiguousRoute || v.Reason == observe.ReasonRouteValue {
			c.st.Excluded++
		}
		return
	case observe.VerdictRejected:
		if v.Reason == observe.ReasonOtherApp {
			c.st.OtherApps++
		} else {
			c.st.Rejected++
		}
		if v.MissingFields() {
			c.st.FieldRejects++
			c.st.LastFieldRejectAt = now
		}
		return
	}
	select {
	case c.queue <- item{o: o, received: now}:
		c.closeQueueGap(now)
	default:
		c.st.Dropped++
		c.openGap(GapQueueFull, now).lost++
	}
}

// closeQueueGap ends the queue_full gap once the queue has drained to half,
// so a queue at its limit does not close the gap on every freed slot. The
// caller holds mu.
func (c *Collector) closeQueueGap(now time.Time) {
	if len(c.queue) <= cap(c.queue)/2 {
		c.closeGap(GapQueueFull, now)
	}
}

// ownSubject checks that a subject is logs.<app>.<more>. App names hold no
// dots, so the prefix pins the app token.
func (c *Collector) ownSubject(subject string) bool {
	return len(subject) > len(c.prefix) && strings.HasPrefix(subject, c.prefix)
}

// lastAlive is the last time the feed showed it was alive, or now.
func (c *Collector) lastAlive(now time.Time) time.Time {
	t := c.st.LastCheckAt
	if c.st.LastMessageAt.After(t) {
		t = c.st.LastMessageAt
	}
	if t.IsZero() {
		return now
	}
	return t
}

// openGap returns the open gap with reason. A gap with that reason that
// closed within gapMergeWindow of start opens again; otherwise a new gap
// opens at start. The caller holds mu.
func (c *Collector) openGap(reason string, start time.Time) *gapRecord {
	for _, g := range c.gaps {
		if g.Reason != reason {
			continue
		}
		if g.Open() {
			g.saved = false
			return g
		}
		if start.Sub(g.End) < gapMergeWindow {
			g.End, g.saved = time.Time{}, false
			return g
		}
	}
	g := &gapRecord{FeedGap: cases.FeedGap{Feed: c.cfg.Name, Reason: reason, Start: start}}
	c.gaps = append(c.gaps, g)
	c.log.Warn("feed gap opened", "feed", c.cfg.Name, "reason", reason, "start", start)
	return g
}

// closeGap ends the open gap with reason, if there is one. The caller holds
// mu.
func (c *Collector) closeGap(reason string, end time.Time) {
	for _, g := range c.gaps {
		if g.Reason == reason && g.Open() {
			if end.Before(g.Start) {
				end = g.Start
			}
			g.End, g.saved = end, false
			c.log.Info("feed gap closed", "feed", c.cfg.Name, "reason", reason, "start", g.Start, "end", end)
		}
	}
}

// writeLoop batches observations and stores them, and saves the record on
// every tick. It returns when the queue closes, after a last write.
func (c *Collector) writeLoop(db context.Context) {
	ticker := time.NewTicker(c.cfg.FlushInterval)
	defer ticker.Stop()
	batch := make([]item, 0, c.cfg.BatchSize)
	for {
		select {
		case it, ok := <-c.queue:
			if !ok {
				c.write(db, batch)
				c.save(db)
				return
			}
			batch = append(batch, it)
			if len(batch) < c.cfg.BatchSize {
				continue
			}
		case <-ticker.C:
		}
		c.write(db, batch)
		c.mu.Lock()
		c.closeQueueGap(c.clock.Now())
		c.mu.Unlock()
		c.save(db)
		batch = batch[:0]
	}
}

// write stores one batch. A retry sends the same observations with the
// same keys and the same receipt time, so a write that did commit counts
// once. A batch that still fails is lost, and a write_failed gap records
// it.
func (c *Collector) write(db context.Context, batch []item) {
	if len(batch) == 0 {
		return
	}
	obs := make([]observe.Observation, len(batch))
	for i, it := range batch {
		obs[i] = it.o
	}
	var (
		res   cases.RecordResult
		fresh []int
		err   error
	)
	received := c.clock.Now()
	for attempt := 1; attempt <= c.cfg.WriteAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(db, storeTimeout)
		res, fresh, err = c.store.RecordDelivery(ctx, c.cfg.Name, obs, received)
		cancel()
		if err == nil || attempt == c.cfg.WriteAttempts {
			break
		}
		time.Sleep(c.cfg.WriteRetry)
	}
	c.mu.Lock()
	unverified, paired := c.st.FirstVerifiedAt.IsZero(), c.st.PairedAt
	c.mu.Unlock()
	verified := err == nil && unverified && c.verify(db, paired, obs, fresh)

	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirty = true
	if err != nil {
		c.st.Dropped += int64(len(batch))
		c.openGap(GapWriteFailed, batch[0].received).lost += int64(len(batch))
		c.log.Error("store observations", "feed", c.cfg.Name, "observations", len(batch), "err", err)
		return
	}
	c.closeGap(GapWriteFailed, now)
	c.st.Stored += int64(res.Stored)
	c.st.Duplicates += int64(res.Duplicates)
	c.st.Conflicts += int64(res.Conflicts)
	if res.Conflicts > 0 {
		c.log.Warn("feed observations conflict with stored ones", "feed", c.cfg.Name, "conflicts", res.Conflicts)
	}
	// The last valid observation and completion are not kept here: the
	// store computes them from the rows that are no conflict.
	if verified {
		c.st.FirstVerifiedAt = now
		c.log.Info("feed verified its first request", "feed", c.cfg.Name, "fly_app", c.cfg.FlyApp, "environment", c.cfg.Environment)
	}
}

// maxVerifyReads bounds the read-backs per batch while a feed waits for its
// first verified request.
const maxVerifyReads = 8

// verify reads stored observations back until one holds the paired app and
// environment and the values that the decoder produced, and the store
// received it at or after paired. Only that check, not the write alone,
// ends "Waiting for first verified request".
//
// It reads back only the fresh rows of the write: rows that this batch
// stored, in this attempt or in an earlier one whose acknowledgement was
// lost. A replay of an older delivery is a duplicate that is not fresh, so
// verify skips it without a query, and replays never use up the bound.
func (c *Collector) verify(db context.Context, paired time.Time, obs []observe.Observation, fresh []int) bool {
	if len(fresh) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(db, storeTimeout)
	defer cancel()
	for n, i := range fresh {
		if n == maxVerifyReads {
			break
		}
		o := obs[i]
		if o.Source != c.cfg.FlyApp || o.Service != c.cfg.FlyApp || o.Environment != c.cfg.Environment {
			continue
		}
		ok, err := c.store.CheckObservation(ctx, c.cfg.Name, paired, o)
		if err != nil {
			c.log.Error("read back the first observation", "feed", c.cfg.Name, "err", err)
			return false
		}
		if ok {
			return true
		}
	}
	return false
}

// save stores the gaps and the record that changed since the last save. A
// failed save leaves them marked, so the next tick tries again.
func (c *Collector) save(db context.Context) {
	c.mu.Lock()
	var gaps []cases.FeedGap
	var pending []*gapRecord
	for _, g := range c.gaps {
		if !g.saved {
			fg := g.FeedGap
			if g.Reason == GapQueueFull || g.Reason == GapWriteFailed {
				lost := g.lost
				fg.Lost = &lost
			}
			gaps = append(gaps, fg)
			pending = append(pending, g)
		}
	}
	st, dirty := c.st, c.dirty
	c.dirty = false
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(db, storeTimeout)
	defer cancel()
	for i, fg := range gaps {
		id, err := c.store.SaveFeedGap(ctx, fg)
		if err != nil {
			c.log.Error("save feed gap", "feed", c.cfg.Name, "err", err)
			c.markDirty()
			return
		}
		c.mu.Lock()
		g := pending[i]
		g.ID = id
		if g.End.Equal(fg.End) && (fg.Lost == nil || g.lost == *fg.Lost) {
			g.saved = true
		}
		c.mu.Unlock()
	}
	now := c.clock.Now()
	c.mu.Lock()
	kept := c.gaps[:0]
	for _, g := range c.gaps {
		if g.Open() || !g.saved || now.Sub(g.End) < gapMergeWindow {
			kept = append(kept, g)
		}
	}
	c.gaps = kept
	c.mu.Unlock()
	if !dirty {
		return
	}
	if err := c.store.SaveFeedStatus(ctx, st); err != nil {
		c.log.Error("save feed status", "feed", c.cfg.Name, "err", err)
		c.markDirty()
	}
}

func (c *Collector) markDirty() {
	c.mu.Lock()
	c.dirty = true
	c.mu.Unlock()
}
