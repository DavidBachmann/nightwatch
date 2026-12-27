package notifier

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

func accepted(ref string) *acceptedResponse {
	return &acceptedResponse{Status: "accepted", Provider: "slack", ProviderRef: ref}
}

func TestIdempotencyStoreExpires(t *testing.T) {
	clk := clock.NewFake(start)
	s := newIdempotencyStore(clk)
	if _, found, busy := s.begin("k"); found || busy {
		t.Fatal("a new key is found or busy")
	}
	s.finish("k", accepted("1"))

	clk.Advance(idempotencyTTL - time.Second)
	if resp, found, _ := s.begin("k"); !found || resp.ProviderRef != "1" {
		t.Fatalf("before 24 hours: found=%v resp=%+v", found, resp)
	}
	clk.Advance(time.Second)
	if _, found, busy := s.begin("k"); found || busy {
		t.Fatal("the record outlived 24 hours")
	}
	if len(s.entries) != 0 || s.order.Len() != 0 {
		t.Errorf("expired entry kept: %d entries, %d in order", len(s.entries), s.order.Len())
	}
}

func TestIdempotencyStoreIsBounded(t *testing.T) {
	clk := clock.NewFake(start)
	s := newIdempotencyStore(clk)
	for i := range maxIdempotencyEntries + 1 {
		key := fmt.Sprintf("k%d", i)
		s.begin(key)
		s.finish(key, accepted(key))
	}
	if n := len(s.entries); n != maxIdempotencyEntries {
		t.Fatalf("store holds %d entries, want %d", n, maxIdempotencyEntries)
	}
	if _, found, _ := s.begin("k0"); found {
		t.Error("the oldest entry survived the bound")
	}
	if _, found, _ := s.begin(fmt.Sprintf("k%d", maxIdempotencyEntries)); !found {
		t.Error("the newest entry is missing")
	}
}

func TestIdempotencyStoreBusyAndFailure(t *testing.T) {
	s := newIdempotencyStore(clock.NewFake(start))
	s.begin("k")
	if _, _, busy := s.begin("k"); !busy {
		t.Fatal("a running key is not busy")
	}
	s.finish("k", nil)
	if _, found, busy := s.begin("k"); found || busy {
		t.Fatal("a failed attempt left a record")
	}
}

func TestValidIdempotencyKey(t *testing.T) {
	for key, want := range map[string]bool{
		"inst-1/NW-42/1/primary": true,
		strings.Repeat("k", 256): true,
		strings.Repeat("k", 257): false,
		"":                       false,
		"has space":              false,
		"tab\tkey":               false,
		"ünicode":                false,
	} {
		if got := validIdempotencyKey(key); got != want {
			t.Errorf("validIdempotencyKey(%q) = %v, want %v", key, got, want)
		}
	}
}
