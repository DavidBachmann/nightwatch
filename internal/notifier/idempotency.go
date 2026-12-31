package notifier

import (
	"container/list"
	"slices"
	"sync"
	"time"
)

// Bounds of the idempotency store.
const (
	idempotencyTTL        = 24 * time.Hour
	maxIdempotencyEntries = 10_000
	maxIdempotencyKey     = 256
)

// idempotencyStore remembers the accepted response for each Idempotency-Key
// for 24 hours, so a retried page or export returns the first receipt
// instead of a second message.
//
// The Sprite service restarts on every wake, so the store keeps a copy in the
// receipt file on the Sprite's disk and reads it at start. The map in memory
// answers every lookup. Without a receipt file, as in tests, the store lives
// in memory only.
type idempotencyStore struct {
	clock Clock
	// compactAt is the smallest receipt file that finish rewrites.
	compactAt int

	mu sync.Mutex
	// order holds entries oldest first. Every entry lives for the same TTL,
	// so the oldest entry also expires first.
	order   *list.List
	entries map[string]*list.Element
	// pending holds the keys of requests that are still running.
	pending map[string]bool
	journal *receiptJournal
}

type storedResponse struct {
	key      string
	storedAt time.Time
	resp     acceptedResponse
}

func newIdempotencyStore(clock Clock) *idempotencyStore {
	return &idempotencyStore{
		clock:     clock,
		compactAt: minCompactLines,
		order:     list.New(),
		entries:   map[string]*list.Element{},
		pending:   map[string]bool{},
	}
}

// openIdempotencyStore loads the receipt file at path, drops the entries
// older than 24 hours and the oldest entries beyond the bound, and rewrites
// the file with the rest.
func openIdempotencyStore(path string, clock Clock) (*idempotencyStore, error) {
	j, lines, err := openReceiptJournal(path)
	if err != nil {
		return nil, err
	}
	s := newIdempotencyStore(clock)
	now := clock.Now()
	slices.SortStableFunc(lines, func(a, b receiptLine) int { return a.StoredAt.Compare(b.StoredAt) })
	for _, l := range lines {
		storedAt := l.StoredAt
		// A clock that went back must not stretch an entry's life.
		if storedAt.After(now) {
			storedAt = now
		}
		if now.Sub(storedAt) >= idempotencyTTL {
			continue
		}
		s.put(storedResponse{key: l.Key, storedAt: storedAt, resp: l.Response})
	}
	s.journal = j
	if err := s.rewriteJournal(); err != nil {
		return nil, err
	}
	return s, nil
}

// begin returns the stored response for key, if any. Otherwise it reports
// busy when another request holds key, or claims key for the caller. A
// caller that claims a key must call finish.
func (s *idempotencyStore) begin(key string) (resp acceptedResponse, found, busy bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropExpired()
	if e, ok := s.entries[key]; ok {
		return e.Value.(storedResponse).resp, true, false
	}
	if s.pending[key] {
		return acceptedResponse{}, false, true
	}
	s.pending[key] = true
	return acceptedResponse{}, false, false
}

// stored returns the stored response for key without claiming it.
func (s *idempotencyStore) stored(key string) (acceptedResponse, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropExpired()
	e, ok := s.entries[key]
	if !ok {
		return acceptedResponse{}, false
	}
	return e.Value.(storedResponse).resp, true
}

// finish releases key and stores resp when it is not nil. An error means the
// receipt file did not take the entry; the memory copy still answers until
// the service restarts.
func (s *idempotencyStore) finish(key string, resp *acceptedResponse) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, key)
	if resp == nil {
		return nil
	}
	entry := storedResponse{key: key, storedAt: s.clock.Now(), resp: *resp}
	s.put(entry)
	if s.journal == nil {
		return nil
	}
	if err := s.journal.append(receiptLine{Key: key, StoredAt: entry.storedAt, Response: entry.resp}); err != nil {
		return err
	}
	if s.journal.lines >= s.compactAt && s.journal.lines > 2*s.order.Len() {
		s.dropExpired()
		return s.rewriteJournal()
	}
	return nil
}

// close closes the receipt file.
func (s *idempotencyStore) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.journal == nil {
		return nil
	}
	return s.journal.close()
}

// put adds entry as the newest, replacing an older entry for its key and
// dropping the oldest beyond the bound.
func (s *idempotencyStore) put(entry storedResponse) {
	if e, ok := s.entries[entry.key]; ok {
		s.order.Remove(e)
	}
	s.entries[entry.key] = s.order.PushBack(entry)
	for s.order.Len() > maxIdempotencyEntries {
		s.remove(s.order.Front())
	}
}

func (s *idempotencyStore) rewriteJournal() error {
	lines := make([]receiptLine, 0, s.order.Len())
	for e := s.order.Front(); e != nil; e = e.Next() {
		sr := e.Value.(storedResponse)
		lines = append(lines, receiptLine{Key: sr.key, StoredAt: sr.storedAt, Response: sr.resp})
	}
	return s.journal.rewrite(lines)
}

func (s *idempotencyStore) dropExpired() {
	now := s.clock.Now()
	for e := s.order.Front(); e != nil; e = s.order.Front() {
		if now.Sub(e.Value.(storedResponse).storedAt) < idempotencyTTL {
			return
		}
		s.remove(e)
	}
}

func (s *idempotencyStore) remove(e *list.Element) {
	delete(s.entries, e.Value.(storedResponse).key)
	s.order.Remove(e)
}

// validIdempotencyKey accepts 1 to 256 visible ASCII characters.
func validIdempotencyKey(key string) bool {
	if key == "" || len(key) > maxIdempotencyKey {
		return false
	}
	for _, c := range []byte(key) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
