package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// statusError is a non-2xx answer from a service the demo posts to.
type statusError struct {
	URL    string
	Status int
	Body   string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("post %s: status %d: %s", e.URL, e.Status, e.Body)
}

// retryable reports whether the same request may succeed later.
func (e *statusError) retryable() bool {
	return e.Status >= 500 || e.Status == http.StatusRequestTimeout || e.Status == http.StatusTooManyRequests
}

// postJSON posts body as JSON with a bearer token and decodes a 2xx answer
// into out when out is not nil. A non-2xx answer is a *statusError.
func postJSON(ctx context.Context, client *http.Client, url, token string, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encode body for %s: %w", url, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("build request for %s: %w", url, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("post %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return &statusError{URL: url, Status: resp.StatusCode, Body: strings.TrimSpace(string(msg))}
	}
	if out == nil {
		_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return err
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode answer from %s: %w", url, err)
	}
	return nil
}

// backoff is an exponential retry delay.
type backoff struct {
	Base time.Duration
	Cap  time.Duration
}

// retry calls send until it succeeds, fails with a status that a retry
// cannot fix, or ctx ends. It waits between attempts with exponential
// backoff and calls onRetry before each wait.
func retry(ctx context.Context, b backoff, send func(context.Context) error, onRetry func(attempt int, err error)) error {
	delay := b.Base
	for attempt := 1; ; attempt++ {
		err := send(ctx)
		if err == nil {
			return nil
		}
		var se *statusError
		if errors.As(err, &se) && !se.retryable() {
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("gave up after %d attempts: %w", attempt, err)
		}
		if onRetry != nil {
			onRetry(attempt, err)
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return fmt.Errorf("gave up after %d attempts: %w", attempt, err)
		case <-t.C:
		}
		delay = min(delay*2, b.Cap)
	}
}

// emitterOptions tunes an emitter. Tests shorten the times.
type emitterOptions struct {
	QueueSize     int
	BatchSize     int
	FlushInterval time.Duration
	// FlushTimeout bounds the final flush after the emitter stops.
	FlushTimeout time.Duration
	Backoff      backoff
}

// emitter batches items and sends them in the background. Enqueue never
// blocks: a full queue drops the item and counts it.
type emitter[T any] struct {
	name    string
	opts    emitterOptions
	queue   chan T
	send    func(context.Context, []T) error
	log     *slog.Logger
	dropped atomic.Int64
	// reported is the drop count at the last log line. Only Run uses it.
	reported int64
	// heartbeatDue, when set, makes Run send an empty batch on a tick
	// without items when it reports true.
	heartbeatDue func() bool
	// rejected, when set, gets the items of every batch that the emitter
	// drops after it took them from the queue.
	rejected func([]T)
	// final, when set, sends one more request after a final flush that
	// sent every item, within the flush timeout.
	final func(context.Context) error
}

func newEmitter[T any](name string, opts emitterOptions, send func(context.Context, []T) error, log *slog.Logger) *emitter[T] {
	return &emitter[T]{
		name:  name,
		opts:  opts,
		queue: make(chan T, opts.QueueSize),
		send:  send,
		log:   log,
	}
}

// Enqueue adds item to the queue. It returns false when the queue is full.
func (e *emitter[T]) Enqueue(item T) bool {
	select {
	case e.queue <- item:
		return true
	default:
		e.dropped.Add(1)
		return false
	}
}

// Queued returns the number of items waiting in the queue.
func (e *emitter[T]) Queued() int { return len(e.queue) }

// Dropped returns the number of items dropped since the emitter started.
func (e *emitter[T]) Dropped() int64 { return e.dropped.Load() }

// Run sends a batch every flush interval or when a batch is full, until ctx
// ends. Then it sends what is left within the flush timeout. With
// heartbeatDue, it also sends an empty batch on a tick when that is due.
func (e *emitter[T]) Run(ctx context.Context) {
	ticker := time.NewTicker(e.opts.FlushInterval)
	defer ticker.Stop()
	batch := make([]T, 0, e.opts.BatchSize)
	for {
		select {
		case <-ctx.Done():
			e.flush(batch)
			return
		case item := <-e.queue:
			batch = append(batch, item)
			if len(batch) < e.opts.BatchSize {
				continue
			}
		case <-ticker.C:
			e.reportDrops()
			if len(batch) == 0 && (e.heartbeatDue == nil || !e.heartbeatDue()) {
				continue
			}
		}
		if _, stopped := e.deliver(ctx, batch); stopped {
			// ctx ended during a retry. The batch is still unsent.
			e.flush(batch)
			return
		}
		batch = make([]T, 0, e.opts.BatchSize)
	}
}

// deliver sends one batch with retries. It returns sent when the service
// took the batch, and stopped when ctx ended before that. A batch that the
// service rejects for good is logged and counted as dropped, and then both
// are false.
func (e *emitter[T]) deliver(ctx context.Context, batch []T) (sent, stopped bool) {
	err := retry(ctx, e.opts.Backoff,
		func(ctx context.Context) error { return e.send(ctx, batch) },
		func(attempt int, err error) {
			e.log.Warn("send failed, will retry", "emitter", e.name, "items", len(batch), "attempt", attempt, "err", err)
			// The queue fills while a batch waits, so drops show up here
			// during an outage, not only after it.
			e.reportDrops()
		})
	switch {
	case err == nil:
		return true, false
	case ctx.Err() != nil:
		return false, true
	default:
		e.dropped.Add(int64(len(batch)))
		e.log.Error("batch rejected, items dropped", "emitter", e.name, "items", len(batch), "err", err)
		if e.rejected != nil {
			e.rejected(batch)
		}
		return false, false
	}
}

// flush sends pending and everything still queued, within the flush
// timeout. Items it cannot send count as dropped. When it sent every item,
// it calls final.
func (e *emitter[T]) flush(pending []T) {
	ctx, cancel := context.WithTimeout(context.Background(), e.opts.FlushTimeout)
	defer cancel()
	for drained := false; !drained; {
		select {
		case item := <-e.queue:
			pending = append(pending, item)
		default:
			drained = true
		}
	}
	complete := true
	for len(pending) > 0 {
		n := min(len(pending), e.opts.BatchSize)
		sent, stopped := e.deliver(ctx, pending[:n])
		if stopped {
			e.dropped.Add(int64(len(pending)))
			if e.rejected != nil {
				e.rejected(pending)
			}
			complete = false
			break
		}
		complete = complete && sent
		pending = pending[n:]
	}
	e.reportDrops()
	if complete && e.final != nil {
		if err := retry(ctx, e.opts.Backoff, e.final, nil); err != nil {
			e.log.Warn("final request failed", "emitter", e.name, "err", err)
		}
	}
}

func (e *emitter[T]) reportDrops() {
	total := e.dropped.Load()
	if total == e.reported {
		return
	}
	e.log.Warn("items dropped", "emitter", e.name, "dropped", total-e.reported, "dropped_total", total)
	e.reported = total
}
