package grant

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

var (
	testKey = []byte("0123456789abcdef0123456789abcdef")
	t0      = time.Date(2026, 12, 27, 3, 42, 0, 0, time.UTC)
)

func testClaims() Claims {
	return Claims{
		CaseID:      "NW-42",
		Role:        "investigator",
		Tools:       []string{"match_jobs", "summarize_exposure"},
		WindowStart: t0.Add(-time.Minute),
		WindowEnd:   t0,
		ExpiresAt:   t0.Add(10 * time.Minute),
		JTI:         "grant-1",
	}
}

func mustMint(t *testing.T, key []byte, c Claims) string {
	t.Helper()
	token, err := Mint(key, c)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	return token
}

func TestRoundTrip(t *testing.T) {
	want := testClaims()
	token := mustMint(t, testKey, want)
	if strings.Contains(token, "=") {
		t.Errorf("token %q has padding", token)
	}

	got, err := Verify(testKey, token, t0)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
}

func TestTamperedPayload(t *testing.T) {
	token := mustMint(t, testKey, testClaims())
	body, sig, _ := strings.Cut(token, ".")
	raw, err := encoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(raw), "NW-42", "NW-43", 1)
	if forged == string(raw) {
		t.Fatal("test did not change the payload")
	}
	tampered := encoding.EncodeToString([]byte(forged)) + "." + sig

	if _, err := Verify(testKey, tampered, t0); !errors.Is(err, ErrBadSignature) {
		t.Errorf("Verify = %v, want ErrBadSignature", err)
	}
}

func TestTamperedSignature(t *testing.T) {
	token := mustMint(t, testKey, testClaims())
	body, sig, _ := strings.Cut(token, ".")
	raw, err := encoding.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0x01
	tampered := body + "." + encoding.EncodeToString(raw)

	if _, err := Verify(testKey, tampered, t0); !errors.Is(err, ErrBadSignature) {
		t.Errorf("Verify = %v, want ErrBadSignature", err)
	}
}

func TestExpired(t *testing.T) {
	c := testClaims()
	token := mustMint(t, testKey, c)

	if _, err := Verify(testKey, token, c.ExpiresAt.Add(-time.Second)); err != nil {
		t.Errorf("one second before expiry: %v", err)
	}
	if _, err := Verify(testKey, token, c.ExpiresAt); !errors.Is(err, ErrExpired) {
		t.Errorf("at expiry: Verify = %v, want ErrExpired", err)
	}
}

func TestWrongKey(t *testing.T) {
	token := mustMint(t, testKey, testClaims())
	other := []byte("fedcba9876543210fedcba9876543210")

	if _, err := Verify(other, token, t0); !errors.Is(err, ErrBadSignature) {
		t.Errorf("Verify = %v, want ErrBadSignature", err)
	}
}

func TestWrongVersion(t *testing.T) {
	c := testClaims()
	body, err := json.Marshal(payload{
		V:           2,
		CaseID:      c.CaseID,
		Role:        c.Role,
		Tools:       c.Tools,
		WindowStart: c.WindowStart,
		WindowEnd:   c.WindowEnd,
		Exp:         c.ExpiresAt.Unix(),
		JTI:         c.JTI,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Verify(testKey, sign(testKey, body), t0); !errors.Is(err, ErrWrongVersion) {
		t.Errorf("Verify = %v, want ErrWrongVersion", err)
	}
}

func TestBadFormat(t *testing.T) {
	token := mustMint(t, testKey, testClaims())
	body, sig, _ := strings.Cut(token, ".")
	signedUnknownField := sign(testKey, []byte(`{"v":1,"case_id":"NW-42","role":"investigator","tools":[],"window_start":"2026-12-27T03:41:00Z","window_end":"2026-12-27T03:42:00Z","exp":1893456000,"jti":"j","admin":true}`))

	for name, token := range map[string]string{
		"empty":                "",
		"one part":             body,
		"three parts":          token + ".x",
		"padded payload":       body + "=." + sig,
		"not base64":           "!!!." + sig,
		"signed unknown field": signedUnknownField,
		"oversized":            strings.Repeat("a", maxTokenBytes+1),
	} {
		if _, err := Verify(testKey, token, t0); !errors.Is(err, ErrBadFormat) {
			t.Errorf("%s: Verify = %v, want ErrBadFormat", name, err)
		}
	}
}

func TestShortKey(t *testing.T) {
	short := testKey[:MinKeyBytes-1]
	if _, err := Mint(short, testClaims()); !errors.Is(err, ErrKeyTooShort) {
		t.Errorf("Mint = %v, want ErrKeyTooShort", err)
	}
	if _, err := Verify(short, "a.b", t0); !errors.Is(err, ErrKeyTooShort) {
		t.Errorf("Verify = %v, want ErrKeyTooShort", err)
	}
}

func TestMintRejectsIncompleteClaims(t *testing.T) {
	for name, edit := range map[string]func(*Claims){
		"no case":         func(c *Claims) { c.CaseID = "" },
		"no role":         func(c *Claims) { c.Role = "" },
		"no jti":          func(c *Claims) { c.JTI = "" },
		"no expiry":       func(c *Claims) { c.ExpiresAt = time.Time{} },
		"inverted window": func(c *Claims) { c.WindowEnd = c.WindowStart },
	} {
		c := testClaims()
		edit(&c)
		if _, err := Mint(testKey, c); err == nil {
			t.Errorf("%s: Mint succeeded", name)
		}
	}
}

func TestMaxLifetime(t *testing.T) {
	c := testClaims()
	token := mustMint(t, testKey, c)
	lifetime := c.ExpiresAt.Sub(t0)

	if _, err := Verify(testKey, token, t0, WithMaxLifetime(lifetime)); err != nil {
		t.Errorf("lifetime equal to the maximum: %v", err)
	}
	if _, err := Verify(testKey, token, t0, WithMaxLifetime(lifetime-time.Second)); !errors.Is(err, ErrLifetimeTooLong) {
		t.Errorf("Verify = %v, want ErrLifetimeTooLong", err)
	}
	if _, err := Verify(testKey, token, t0); err != nil {
		t.Errorf("without the option: %v", err)
	}
}
