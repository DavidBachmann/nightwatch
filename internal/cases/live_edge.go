package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"
)

// edgeKind is one end of the live observations of a pairing.
type edgeKind struct {
	// function and order find the end among the completion times, and
	// received limits the live observations to one side of the pairing.
	function, order, received string
}

var (
	// firstLive is the first completion among those received since a time.
	firstLive = edgeKind{"MIN", "ASC", "received_at >= ?"}
	// lastLive is the last completion among those received before a time.
	lastLive = edgeKind{"MAX", "DESC", "received_at < ?"}
)

type edgeKey struct {
	kind edgeKind
	feed string
	at   string
}

// edge is what the observations up to the ID through say. completed is ""
// while they hold no match.
type edge struct {
	completed string
	through   int64
}

// liveEdges remembers the edges that the store found. No observation leaves
// the store or changes its times, so only later IDs can move an edge.
type liveEdges struct {
	mu    sync.Mutex
	found map[edgeKey]edge
}

// edgeWalk bounds the first look for an edge, in completion order.
const edgeWalk = 1000

// The queries for an edge of kind k. The receipt time and the completion
// time each have an index, and no index has both, so either one can read
// every observation of a feed. walkSQL finds the edge at once when it is
// near the end of the completion times, fullSQL always finds it, and
// newerSQL reads only the IDs that came since.
func (k edgeKind) walkSQL() string {
	return `SELECT completed_at FROM (SELECT completed_at, received_at, history_id FROM observations INDEXED BY observations_feed_completed
		WHERE feed = ? ORDER BY completed_at ` + k.order + ` LIMIT ?) WHERE history_id IS NULL AND ` + k.received +
		` ORDER BY completed_at ` + k.order + ` LIMIT 1`
}

func (k edgeKind) fullSQL() string {
	return `SELECT COALESCE(` + k.function + `(completed_at), '') FROM observations
		WHERE feed = ? AND history_id IS NULL AND ` + k.received
}

func (k edgeKind) newerSQL() string {
	return `SELECT COALESCE(` + k.function + `(completed_at), '') FROM observations NOT INDEXED
		WHERE id > ? AND feed = ? AND history_id IS NULL AND ` + k.received
}

// liveEdge returns the completion time at the edge of the live observations
// of a feed around at, or the zero time without one. A caller that writes
// observations in the same transaction must call it before the first write:
// a rollback would free their IDs, and the store would remember them.
func (s *Store) liveEdge(ctx context.Context, tx *sql.Tx, k edgeKind, feed string, at time.Time) (time.Time, error) {
	key := edgeKey{k, feed, formatTime(at)}
	s.edges.mu.Lock()
	e, known := s.edges.found[key]
	s.edges.mu.Unlock()

	var through int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM observations`).Scan(&through); err != nil {
		return time.Time{}, fmt.Errorf("read the last observation: %w", err)
	}
	switch {
	case !known:
		err := tx.QueryRowContext(ctx, k.walkSQL(), feed, edgeWalk, key.at).Scan(&e.completed)
		if errors.Is(err, sql.ErrNoRows) {
			err = tx.QueryRowContext(ctx, k.fullSQL(), feed, key.at).Scan(&e.completed)
		}
		if err != nil {
			return time.Time{}, err
		}
	case through > e.through:
		var newer string
		if err := tx.QueryRowContext(ctx, k.newerSQL(), e.through, feed, key.at).Scan(&newer); err != nil {
			return time.Time{}, err
		}
		if newer != "" && (e.completed == "" || (k == firstLive) == (newer < e.completed)) {
			e.completed = newer
		}
	}
	e.through = through
	s.edges.mu.Lock()
	if s.edges.found == nil {
		s.edges.found = map[edgeKey]edge{}
	}
	s.edges.found[key] = e
	s.edges.mu.Unlock()
	if e.completed == "" {
		return time.Time{}, nil
	}
	return parseTime(e.completed)
}
