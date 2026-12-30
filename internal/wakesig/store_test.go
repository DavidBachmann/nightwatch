package wakesig

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

func TestPrecheck(t *testing.T) {
	f := newFixture(t)
	req := f.signed(t, http.MethodPost, target, body)
	if err := f.verifier.Precheck(req); err != nil {
		t.Fatalf("Precheck() = %v", err)
	}
	// Precheck uses up nothing: Verify still accepts the request.
	if err := f.verifier.Verify(req, body); err != nil {
		t.Fatalf("Verify() after Precheck() = %v", err)
	}

	for name, tt := range map[string]struct {
		change func(*http.Request)
		want   error
	}{
		"no headers":  {func(r *http.Request) { r.Header = http.Header{} }, ErrMissingHeader},
		"unknown key": {func(r *http.Request) { r.Header.Set(HeaderKeyID, "detector-9") }, ErrUnknownKey},
		"stale":       {func(r *http.Request) { f.clock.Advance(MaxSkew + time.Second) }, ErrSkew},
		"bad nonce":   {func(r *http.Request) { r.Header.Set(HeaderNonce, "x") }, ErrBadNonce},
	} {
		f.clock.Set(start)
		req := f.signed(t, http.MethodPost, target, body)
		tt.change(req)
		if err := f.verifier.Precheck(req); !errors.Is(err, tt.want) {
			t.Errorf("%s: Precheck() = %v, want %v", name, err, tt.want)
		}
	}
}

// memoryStore is a ReplayStore that tests can inspect and break.
type memoryStore struct {
	nonces map[string]int64
	fail   error
}

func (m *memoryStore) Load() (map[string]int64, error) { return m.nonces, nil }

func (m *memoryStore) Remember(nonce string, last int64) error {
	if m.fail != nil {
		return m.fail
	}
	m.nonces[nonce] = last
	return nil
}

func newStoreVerifier(t *testing.T, clk Clock, store ReplayStore) *Verifier {
	t.Helper()
	v, err := NewVerifier(AudienceNotifier, map[string]ed25519.PublicKey{"detector-1": public}, clk, WithReplayStore(store))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifierUsesReplayStore(t *testing.T) {
	f := newFixture(t)
	req := f.signed(t, http.MethodPost, target, body)
	nonce := req.Header.Get(HeaderNonce)

	store := &memoryStore{nonces: map[string]int64{}}
	if err := newStoreVerifier(t, f.clock, store).Verify(req, body); err != nil {
		t.Fatal(err)
	}
	if got, want := store.nonces[nonce], start.Unix()+300; got != want {
		t.Fatalf("stored last second = %d, want %d", got, want)
	}

	// A new verifier over the same store refuses the replay.
	if err := newStoreVerifier(t, f.clock, store).Verify(req, body); !errors.Is(err, ErrReplay) {
		t.Errorf("replay after a restart = %v, want ErrReplay", err)
	}
}

func TestVerifierRefusesWhenStoreFails(t *testing.T) {
	f := newFixture(t)
	store := &memoryStore{nonces: map[string]int64{}, fail: errors.New("disk full")}
	v := newStoreVerifier(t, f.clock, store)
	req := f.signed(t, http.MethodPost, target, body)
	err := v.Verify(req, body)
	if !errors.Is(err, ErrReplayStore) || errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify() = %v, want ErrReplayStore", err)
	}
	// The refused nonce is not used up.
	store.fail = nil
	if err := v.Verify(req, body); err != nil {
		t.Errorf("Verify() after the store recovered = %v", err)
	}
}

func TestVerifierDropsExpiredStoredNonces(t *testing.T) {
	clk := clock.NewFake(start)
	store := &memoryStore{nonces: map[string]int64{"old": start.Unix() - 1, "live": start.Unix()}}
	v := newStoreVerifier(t, clk, store)
	if _, ok := v.seen["old"]; ok || len(v.seen) != 1 {
		t.Errorf("seen = %v, want only the live nonce", v.seen)
	}
}

func TestFileStoreSurvivesRestart(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "nonces.jsonl")
	store, err := OpenFileStore(path, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	req := f.signed(t, http.MethodPost, target, body)
	if err := newStoreVerifier(t, f.clock, store).Verify(req, body); err != nil {
		t.Fatal(err)
	}
	store.Close()
	if err := store.Remember("x", 1); err == nil {
		t.Error("Remember() after Close() succeeded")
	}

	store, err = OpenFileStore(path, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := newStoreVerifier(t, f.clock, store).Verify(req, body); !errors.Is(err, ErrReplay) {
		t.Errorf("replay after a restart = %v, want ErrReplay", err)
	}
	store.Close()

	// Opening after the window drops the line and rewrites the file.
	f.clock.Advance(MaxSkew + time.Second)
	store, err = OpenFileStore(path, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if got, _ := store.Load(); len(got) != 0 {
		t.Errorf("Load() after the window = %v, want nothing", got)
	}
	if data, _ := os.ReadFile(path); len(data) != 0 {
		t.Errorf("file after the window = %q, want it empty", data)
	}
}

func TestFileStoreSkipsBadLines(t *testing.T) {
	clk := clock.NewFake(start)
	path := filepath.Join(t.TempDir(), "nonces.jsonl")
	good := rawURL.EncodeToString([]byte("0123456789abcdef"))
	later := start.Unix() + 100
	content := `{"nonce":"` + good + `","last":` + itoa(later) + "}\n" +
		"not json\n" +
		`{"nonce":"short","last":` + itoa(later) + "}\n" +
		`{"nonce":"` + strings.Repeat("A", 300) + `","last":1}` + "\n" +
		`{"nonce":"` + rawURL.EncodeToString([]byte("fedcba9876543210")) + `","la` // cut by a crash
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenFileStore(path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	got, _ := store.Load()
	if len(got) != 1 || got[good] != later {
		t.Errorf("Load() = %v, want only the good line", got)
	}
	// A new line after the cut one stays readable.
	next := rawURL.EncodeToString([]byte("aaaaaaaaaaaaaaaa"))
	if err := store.Remember(next, later); err != nil {
		t.Fatal(err)
	}
	store.Close()
	store, _ = OpenFileStore(path, clk)
	defer store.Close()
	if got, _ := store.Load(); len(got) != 2 || got[next] != later {
		t.Errorf("Load() after reopen = %v", got)
	}
}

func TestFileStoreCompacts(t *testing.T) {
	clk := clock.NewFake(start)
	path := filepath.Join(t.TempDir(), "nonces.jsonl")
	store, err := OpenFileStore(path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.compactAt = 16
	for i := range store.compactAt {
		var n [nonceBytes]byte
		n[0] = byte(i)
		// Every nonce but the last has already expired.
		last := start.Unix() - 1
		if i == store.compactAt-1 {
			last = start.Unix() + 300
		}
		if err := store.Remember(rawURL.EncodeToString(n[:]), last); err != nil {
			t.Fatal(err)
		}
	}
	lines, err := readLines(path, maxStoreRead)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 {
		t.Errorf("file has %d lines after compaction, want 1", len(lines))
	}
}

func TestReadLinesReadsTheEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	os.WriteFile(path, []byte("first line\nsecond\nthird\n"), 0o600)
	lines, err := readLines(path, 13)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || string(lines[0]) != "third" {
		t.Errorf("lines = %q, want only the complete line in the limit", lines)
	}
	if lines, err := readLines(filepath.Join(t.TempDir(), "missing"), 10); err != nil || lines != nil {
		t.Errorf("missing file: %q, %v", lines, err)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
