package evidence

import (
	"context"
	"database/sql"
	"sync"
	"time"
)

// refusalFlushInterval is how often Run writes refusal summaries.
const refusalFlushInterval = time.Minute

// refusalKey groups refusals for one summary row. Every field comes from
// config, the route table, a fixed code or a verified grant, so a caller
// cannot grow the set of keys.
type refusalKey struct {
	route string
	code  string
	// actor is the caller name or the verified grant role. It is empty when
	// the caller is unknown.
	actor string
	jti   string
}

// refusalCounter counts refusals in memory. A caller without a valid
// credential, or one sending rejected batches, must not be able to write an
// audit row per request, so refusals reach the audit table only as
// summaries.
type refusalCounter struct {
	mu     sync.Mutex
	counts map[refusalKey]int
	since  time.Time
}

func newRefusalCounter(now time.Time) *refusalCounter {
	return &refusalCounter{counts: map[refusalKey]int{}, since: now}
}

func (c *refusalCounter) add(k refusalKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counts[k]++
}

// take returns the counts since the last take and resets them.
func (c *refusalCounter) take(now time.Time) (map[refusalKey]int, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	counts, since := c.counts, c.since
	c.counts, c.since = map[refusalKey]int{}, now
	return counts, since
}

// putBack restores counts that could not be written.
func (c *refusalCounter) putBack(counts map[refusalKey]int, since time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, n := range counts {
		c.counts[k] += n
	}
	if since.Before(c.since) {
		c.since = since
	}
}

// flushRefusals writes one summary audit row per key counted since the last
// flush.
func (s *service) flushRefusals(ctx context.Context) error {
	now := s.clock.Now()
	counts, since := s.refusals.take(now)
	if len(counts) == 0 {
		return nil
	}
	err := s.store.inWrite(ctx, func(tx *sql.Tx) error {
		for k, n := range counts {
			actor := k.actor
			if actor == "" {
				actor = "unverified"
			}
			if err := insertAudit(ctx, tx, auditEntry{
				At: now, Action: actionRefusalSummary, Actor: actor, Status: "refused", GrantJTI: k.jti,
				Detail: map[string]any{"route": k.route, "code": k.code, "count": n, "since": since, "until": now},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.refusals.putBack(counts, since)
		return err
	}
	for k, n := range counts {
		s.log.Warn("requests refused", "route", k.route, "code", k.code, "actor", k.actor, "grant_jti", k.jti, "count", n)
	}
	return nil
}

// flushRefusalsUntil flushes every interval until stop closes.
func (s *service) flushRefusalsUntil(stop <-chan struct{}, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
			if err := s.flushRefusals(ctx); err != nil {
				s.log.Error("write refusal summaries", "err", err)
			}
			cancel()
		}
	}
}
