package demo

import (
	"sync"
	"time"
)

// maxRefsPerMinute bounds the memory of recentRefs. The demo sends about
// 1,700 requests in its busiest minute.
const maxRefsPerMinute = 100_000

// recentRefs remembers the request refs of the current and the previous
// minute. The evidence service keeps one receipt per request ref, so a
// repeated ref would hide requests from it.
type recentRefs struct {
	mu       sync.Mutex
	limit    int
	minute   time.Time
	current  map[string]struct{}
	previous map[string]struct{}
}

func newRecentRefs(limit int) *recentRefs {
	return &recentRefs{limit: limit, current: map[string]struct{}{}, previous: map[string]struct{}{}}
}

// claim records ref in the minute of now. It returns false when ref is
// already in the current or the previous minute, or when the current minute
// is full. A full minute fails closed: no client ID is accepted until the
// next minute.
func (s *recentRefs) claim(ref string, now time.Time) bool {
	m := now.UTC().Truncate(time.Minute)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case m.Equal(s.minute.Add(time.Minute)):
		s.previous, s.current, s.minute = s.current, map[string]struct{}{}, m
	case m.After(s.minute):
		s.previous, s.current, s.minute = map[string]struct{}{}, map[string]struct{}{}, m
	}
	if _, ok := s.current[ref]; ok {
		return false
	}
	if _, ok := s.previous[ref]; ok {
		return false
	}
	if len(s.current) >= s.limit {
		return false
	}
	s.current[ref] = struct{}{}
	return true
}
