package wakesig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

var (
	start   = time.Date(2026, 12, 27, 3, 42, 0, 0, time.UTC)
	seed    = bytes.Repeat([]byte{7}, ed25519.SeedSize)
	private = ed25519.NewKeyFromSeed(seed)
	public  = private.Public().(ed25519.PublicKey)
	body    = []byte(`{"case_id":"NW-42","update_no":1}`)
)

const target = "https://notifier.example/v1/deliver?attempt=1"

type fixture struct {
	clock    *clock.Fake
	signer   *Signer
	verifier *Verifier
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	clk := clock.NewFake(start)
	s, err := NewSigner("watchman-1", private, AudienceNotifier, clk)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(AudienceNotifier, map[string]ed25519.PublicKey{"watchman-1": public}, clk)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{clock: clk, signer: s, verifier: v}
}

func (f fixture) signed(t *testing.T, method, url string, b []byte) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.signer.Sign(req, b); err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRoundTrip(t *testing.T) {
	f := newFixture(t)
	req := f.signed(t, http.MethodPost, target, body)
	if got := req.Header.Get(HeaderTimestamp); got != strconv.FormatInt(start.Unix(), 10) {
		t.Errorf("timestamp header = %q", got)
	}
	if got := req.Header.Get(HeaderSignature); strings.ContainsAny(got, "=+/") || len(got) != 86 {
		t.Errorf("signature header = %q, want 86 base64url characters without padding", got)
	}
	if got := req.Header.Get(HeaderNonce); strings.ContainsAny(got, "=+/") || len(got) != 22 {
		t.Errorf("nonce header = %q, want 22 base64url characters without padding", got)
	}
	if err := f.verifier.Verify(req, body); err != nil {
		t.Fatalf("Verify() = %v", err)
	}
}

// The server sees the path and query that the client signed, including
// escaped characters.
func TestRoundTripOverHTTP(t *testing.T) {
	f := newFixture(t)
	verified := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		verified <- f.verifier.Verify(r, b)
	}))
	defer srv.Close()

	req := f.signed(t, http.MethodPost, srv.URL+"/v1/exports/NW%2F42?name=a%20b&x=1", body)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if err := <-verified; err != nil {
		t.Fatalf("Verify() on the server = %v", err)
	}
}

func TestVerifyRejectsChanges(t *testing.T) {
	tests := []struct {
		name   string
		change func(r *http.Request) []byte
	}{
		{"body", func(r *http.Request) []byte { return []byte(`{"case_id":"NW-43","update_no":1}`) }},
		{"empty body", func(r *http.Request) []byte { return nil }},
		{"path", func(r *http.Request) []byte { r.URL.Path = "/v1/export"; return body }},
		{"query", func(r *http.Request) []byte { r.URL.RawQuery = "attempt=2"; return body }},
		{"method", func(r *http.Request) []byte { r.Method = http.MethodPut; return body }},
		{"timestamp", func(r *http.Request) []byte {
			r.Header.Set(HeaderTimestamp, strconv.FormatInt(start.Unix()-1, 10))
			return body
		}},
		{"nonce", func(r *http.Request) []byte {
			r.Header.Set(HeaderNonce, rawURL.EncodeToString(make([]byte, nonceBytes)))
			return body
		}},
		{"signature", func(r *http.Request) []byte {
			sig, _ := rawURL.DecodeString(r.Header.Get(HeaderSignature))
			sig[0] ^= 1
			r.Header.Set(HeaderSignature, rawURL.EncodeToString(sig))
			return body
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			req := f.signed(t, http.MethodPost, target, body)
			b := tt.change(req)
			if err := f.verifier.Verify(req, b); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("Verify() = %v, want ErrBadSignature", err)
			}
		})
	}
}

func TestVerifyRejectsWrongAudience(t *testing.T) {
	f := newFixture(t)
	investigator, err := NewSigner("watchman-1", private, AudienceInvestigator, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err := investigator.Sign(req, body); err != nil {
		t.Fatal(err)
	}
	if err := f.verifier.Verify(req, body); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify() = %v, want ErrBadSignature", err)
	}
}

func TestVerifySkew(t *testing.T) {
	tests := []struct {
		name    string
		advance time.Duration
		want    error
	}{
		{"300 seconds old", 300 * time.Second, nil},
		{"301 seconds old", 301 * time.Second, ErrSkew},
		{"300 seconds ahead", -300 * time.Second, nil},
		{"301 seconds ahead", -301 * time.Second, ErrSkew},
		{"at the past edge", MaxSkew, nil},
		{"at the past edge plus a fraction", MaxSkew + 999*time.Millisecond, nil},
		{"expired", MaxSkew + time.Second, ErrSkew},
		{"at the future edge", -MaxSkew, nil},
		{"from the future", -MaxSkew - time.Second, ErrSkew},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			req := f.signed(t, http.MethodPost, target, body)
			f.clock.Advance(tt.advance)
			if err := f.verifier.Verify(req, body); !errors.Is(err, tt.want) {
				t.Fatalf("Verify() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifyRejectsUnknownKey(t *testing.T) {
	f := newFixture(t)
	other, _ := NewSigner("watchman-2", private, AudienceNotifier, f.clock)
	req, _ := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err := other.Sign(req, body); err != nil {
		t.Fatal(err)
	}
	if err := f.verifier.Verify(req, body); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Verify() = %v, want ErrUnknownKey", err)
	}
}

func TestVerifyRejectsOtherKeyUnderKnownID(t *testing.T) {
	f := newFixture(t)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	forger, _ := NewSigner("watchman-1", otherKey, AudienceNotifier, f.clock)
	req, _ := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err := forger.Sign(req, body); err != nil {
		t.Fatal(err)
	}
	if err := f.verifier.Verify(req, body); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("Verify() = %v, want ErrBadSignature", err)
	}
}

func TestVerifyRejectsReplay(t *testing.T) {
	f := newFixture(t)
	req := f.signed(t, http.MethodPost, target, body)
	if err := f.verifier.Verify(req, body); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(MaxSkew)
	if err := f.verifier.Verify(req, body); !errors.Is(err, ErrReplay) {
		t.Fatalf("second Verify() = %v, want ErrReplay", err)
	}
}

// Two identical requests in the same second differ by their nonces, so both
// pass.
func TestSameRequestTwiceInOneSecond(t *testing.T) {
	f := newFixture(t)
	first := f.signed(t, http.MethodPost, target, body)
	second := f.signed(t, http.MethodPost, target, body)
	if first.Header.Get(HeaderSignature) == second.Header.Get(HeaderSignature) {
		t.Fatal("two requests got the same signature")
	}
	for i, req := range []*http.Request{first, second} {
		if err := f.verifier.Verify(req, body); err != nil {
			t.Errorf("Verify() of request %d = %v", i+1, err)
		}
	}
}

func TestReplayCacheExpires(t *testing.T) {
	f := newFixture(t)
	old := f.signed(t, http.MethodPost, target, body)
	if err := f.verifier.Verify(old, body); err != nil {
		t.Fatal(err)
	}
	if n := len(f.verifier.seen); n != 1 {
		t.Fatalf("cache holds %d signatures, want 1", n)
	}

	f.clock.Advance(MaxSkew + time.Second)
	if err := f.verifier.Verify(f.signed(t, http.MethodPost, target, body), body); err != nil {
		t.Fatal(err)
	}
	if n := len(f.verifier.seen); n != 1 {
		t.Errorf("cache holds %d signatures after the window, want only the fresh one", n)
	}
	// The expired entry is gone, and the skew check still stops the replay.
	if err := f.verifier.Verify(old, body); !errors.Is(err, ErrSkew) {
		t.Errorf("replay after the window = %v, want ErrSkew", err)
	}
}

func TestVerifyRejectsMalformedHeaders(t *testing.T) {
	tests := []struct {
		name   string
		change func(h http.Header)
		want   error
	}{
		{"no key ID", func(h http.Header) { h.Del(HeaderKeyID) }, ErrMissingHeader},
		{"no timestamp", func(h http.Header) { h.Del(HeaderTimestamp) }, ErrMissingHeader},
		{"no signature", func(h http.Header) { h.Del(HeaderSignature) }, ErrMissingHeader},
		{"no nonce", func(h http.Header) { h.Del(HeaderNonce) }, ErrMissingHeader},
		{"short nonce", func(h http.Header) { h.Set(HeaderNonce, rawURL.EncodeToString(make([]byte, 15))) }, ErrBadNonce},
		{"padded nonce", func(h http.Header) { h.Set(HeaderNonce, h.Get(HeaderNonce)+"==") }, ErrBadNonce},
		{"nonce in the standard alphabet", func(h http.Header) { h.Set(HeaderNonce, "++++++++++++++++++++++") }, ErrBadNonce},
		{"empty signature", func(h http.Header) { h.Set(HeaderSignature, "") }, ErrMissingHeader},
		{"repeated signature", func(h http.Header) { h.Add(HeaderSignature, h.Get(HeaderSignature)) }, ErrMissingHeader},
		{"signed timestamp", func(h http.Header) { h.Set(HeaderTimestamp, "+"+h.Get(HeaderTimestamp)) }, ErrBadTimestamp},
		{"leading zero", func(h http.Header) { h.Set(HeaderTimestamp, "0"+h.Get(HeaderTimestamp)) }, ErrBadTimestamp},
		{"negative timestamp", func(h http.Header) { h.Set(HeaderTimestamp, "-1") }, ErrBadTimestamp},
		{"text timestamp", func(h http.Header) { h.Set(HeaderTimestamp, "soon") }, ErrBadTimestamp},
		{"padded signature", func(h http.Header) { h.Set(HeaderSignature, h.Get(HeaderSignature)+"==") }, ErrBadSignature},
		{"short signature", func(h http.Header) { h.Set(HeaderSignature, "AAAA") }, ErrBadSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			req := f.signed(t, http.MethodPost, target, body)
			tt.change(req.Header)
			if err := f.verifier.Verify(req, body); !errors.Is(err, tt.want) {
				t.Fatalf("Verify() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifierTrustsSeveralKeys(t *testing.T) {
	clk := clock.NewFake(start)
	_, next, _ := ed25519.GenerateKey(nil)
	v, err := NewVerifier(AudienceNotifier, map[string]ed25519.PublicKey{
		"watchman-1": public,
		"watchman-2": next.Public().(ed25519.PublicKey),
	}, clk)
	if err != nil {
		t.Fatal(err)
	}
	for id, key := range map[string]ed25519.PrivateKey{"watchman-1": private, "watchman-2": next} {
		s, _ := NewSigner(id, key, AudienceNotifier, clk)
		req, _ := http.NewRequest(http.MethodPost, target, nil)
		if err := s.Sign(req, nil); err != nil {
			t.Fatal(err)
		}
		if err := v.Verify(req, nil); err != nil {
			t.Errorf("Verify() with key %s = %v", id, err)
		}
	}
}

func TestConstructorsRejectBadInput(t *testing.T) {
	clk := clock.NewFake(start)
	keys := map[string]ed25519.PublicKey{"watchman-1": public}
	for name, err := range map[string]error{
		"signer key ID with a space":   second(NewSigner("watchman 1", private, AudienceNotifier, clk)),
		"signer key ID too long":       second(NewSigner(strings.Repeat("k", 65), private, AudienceNotifier, clk)),
		"signer unknown audience":      second(NewSigner("watchman-1", private, "evidence", clk)),
		"signer short key":             second(NewSigner("watchman-1", private[:32], AudienceNotifier, clk)),
		"signer without clock":         second(NewSigner("watchman-1", private, AudienceNotifier, nil)),
		"verifier without keys":        second(NewVerifier(AudienceNotifier, nil, clk)),
		"verifier unknown audience":    second(NewVerifier("Notifier", keys, clk)),
		"verifier bad key ID":          second(NewVerifier(AudienceNotifier, map[string]ed25519.PublicKey{"a\nb": public}, clk)),
		"verifier short key":           second(NewVerifier(AudienceNotifier, map[string]ed25519.PublicKey{"k": public[:16]}, clk)),
		"verifier without clock":       second(NewVerifier(AudienceNotifier, keys, nil)),
		"sign request without a URL":   newFixture(t).signer.Sign(&http.Request{}, nil),
		"sign nil request":             newFixture(t).signer.Sign(nil, nil),
		"key ID with a non-ASCII rune": CheckKeyID("wätchman"),
	} {
		if err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func second[T any](_ T, err error) error { return err }

func TestParseKeys(t *testing.T) {
	std := base64.StdEncoding.EncodeToString
	if k, err := ParsePrivateKey(std(seed)); err != nil || !bytes.Equal(k, private) {
		t.Errorf("ParsePrivateKey(seed) = %v, %v", k, err)
	}
	if k, err := ParsePrivateKey(std(private)); err != nil || !bytes.Equal(k, private) {
		t.Errorf("ParsePrivateKey(64-byte key) = %v, %v", k, err)
	}
	if k, err := ParsePublicKey(std(public)); err != nil || !bytes.Equal(k, public) {
		t.Errorf("ParsePublicKey() = %v, %v", k, err)
	}

	mismatched := append(bytes.Clone(seed), make([]byte, 32)...)
	for name, in := range map[string]string{
		"url alphabet":    base64.RawURLEncoding.EncodeToString(seed),
		"wrong length":    std(seed[:31]),
		"seed mismatch":   std(mismatched),
		"not base64 text": "hunter2-not-a-key",
	} {
		_, err := ParsePrivateKey(in)
		if err == nil {
			t.Errorf("ParsePrivateKey(%s): want an error", name)
			continue
		}
		if strings.Contains(err.Error(), in) {
			t.Errorf("ParsePrivateKey(%s) error quotes the input: %v", name, err)
		}
	}
	if _, err := ParsePublicKey(std(private)); err == nil {
		t.Error("ParsePublicKey(64 bytes): want an error")
	}
	if _, err := ParsePublicKey("!"); err == nil {
		t.Error("ParsePublicKey(not base64): want an error")
	}
}
