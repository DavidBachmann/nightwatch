package receipt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
}

func testReceipt() Receipt {
	return Receipt{
		JobID:           "job-backfill-7",
		JobKind:         KindBackfill,
		ApprovedBy:      "ops@example.test",
		CredentialRef:   "cred-17",
		DatasetScope:    "analytics.records",
		WindowStart:     t0,
		WindowEnd:       t0.Add(time.Minute),
		RequestRefs:     []string{"req-1", "req-2"},
		CoverageThrough: t0.Add(time.Minute),
		SignedAt:        t0.Add(61 * time.Second),
	}
}

func signed(t *testing.T, r Receipt) Receipt {
	t.Helper()
	sig, err := Sign(testKey(t), r)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	r.Signature = sig
	return r
}

func TestSignAndVerify(t *testing.T) {
	r := signed(t, testReceipt())
	pub := testKey(t).Public().(ed25519.PublicKey)

	if err := Verify(pub, r); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(otherPub, r); !errors.Is(err, ErrBadSignature) {
		t.Errorf("Verify with another key = %v, want ErrBadSignature", err)
	}
}

func TestAnyChangedFieldFails(t *testing.T) {
	pub := testKey(t).Public().(ed25519.PublicKey)
	edits := map[string]func(*Receipt){
		"job_id":           func(r *Receipt) { r.JobID = "job-backfill-8" },
		"job_kind":         func(r *Receipt) { r.JobKind = KindScheduledSync },
		"approved_by":      func(r *Receipt) { r.ApprovedBy = "mallory@example.test" },
		"credential_ref":   func(r *Receipt) { r.CredentialRef = "cred-18" },
		"dataset_scope":    func(r *Receipt) { r.DatasetScope = "billing.records" },
		"window_start":     func(r *Receipt) { r.WindowStart = r.WindowStart.Add(-time.Second) },
		"window_end":       func(r *Receipt) { r.WindowEnd = r.WindowEnd.Add(time.Nanosecond) },
		"request_refs add": func(r *Receipt) { r.RequestRefs = append(r.RequestRefs, "req-3") },
		"request_refs cut": func(r *Receipt) { r.RequestRefs = r.RequestRefs[:1] },
		"request_refs swap": func(r *Receipt) {
			r.RequestRefs = []string{r.RequestRefs[1], r.RequestRefs[0]}
		},
		"coverage_through": func(r *Receipt) { r.CoverageThrough = r.CoverageThrough.Add(-time.Second) },
		"signed_at":        func(r *Receipt) { r.SignedAt = r.SignedAt.Add(time.Second) },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			r := signed(t, testReceipt())
			edit(&r)
			if err := Verify(pub, r); !errors.Is(err, ErrBadSignature) {
				t.Errorf("Verify = %v, want ErrBadSignature", err)
			}
		})
	}
}

func TestCanonicalIsPinned(t *testing.T) {
	r := testReceipt()
	r.ApprovedBy = "ops <ops@example.test> & team"
	got, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	// Other signers implement this encoding, so a change here is a breaking
	// change to the receipt contract.
	want := `{"job_id":"job-backfill-7","job_kind":"backfill","approved_by":"ops <ops@example.test> & team",` +
		`"credential_ref":"cred-17","dataset_scope":"analytics.records",` +
		`"window_start":"2026-12-27T03:41:00Z","window_end":"2026-12-27T03:42:00Z",` +
		`"request_refs":["req-1","req-2"],"coverage_through":"2026-12-27T03:42:00Z","signed_at":"2026-12-27T03:42:01Z"}`
	if string(got) != want {
		t.Errorf("canonical =\n%s\nwant\n%s", got, want)
	}
}

func TestCanonicalIgnoresInputOrderAndZone(t *testing.T) {
	a := `{"job_id":"job-backfill-7","job_kind":"backfill","approved_by":"ops@example.test",
		"credential_ref":"cred-17","dataset_scope":"analytics.records",
		"window_start":"2026-12-27T03:41:00Z","window_end":"2026-12-27T03:42:00Z",
		"request_refs":["req-1","req-2"],"coverage_through":"2026-12-27T03:42:00Z",
		"signed_at":"2026-12-27T03:42:01Z","signature":""}`
	b := `{"signature":"", "signed_at":"2026-12-27T04:42:01+01:00",
		"request_refs":["req-1","req-2"], "dataset_scope":"analytics.records",
		"window_end":"2026-12-27T03:42:00.000Z", "coverage_through":"2026-12-26T22:42:00-05:00",
		"credential_ref":"cred-17", "approved_by":"ops@example.test",
		"window_start":"2026-12-27T03:41:00Z", "job_kind":"backfill", "job_id":"job-backfill-7"}`

	var ra, rb Receipt
	if err := json.Unmarshal([]byte(a), &ra); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(b), &rb); err != nil {
		t.Fatal(err)
	}
	ca, err := ra.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	cb, err := rb.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if string(ca) != string(cb) {
		t.Errorf("canonical encodings differ:\n%s\n%s", ca, cb)
	}

	// A signature made over one input verifies over the other.
	sig, err := Sign(testKey(t), ra)
	if err != nil {
		t.Fatal(err)
	}
	rb.Signature = sig
	if err := Verify(testKey(t).Public().(ed25519.PublicKey), rb); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestCanonicalNilAndEmptyRefsMatch(t *testing.T) {
	a, b := testReceipt(), testReceipt()
	a.RequestRefs, b.RequestRefs = nil, []string{}
	ca, err := a.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	cb, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if string(ca) != string(cb) {
		t.Errorf("nil refs %s != empty refs %s", ca, cb)
	}
}

func TestValidate(t *testing.T) {
	for name, edit := range map[string]func(*Receipt){
		"no job id":       func(r *Receipt) { r.JobID = "" },
		"unknown kind":    func(r *Receipt) { r.JobKind = "adhoc" },
		"no signed_at":    func(r *Receipt) { r.SignedAt = time.Time{} },
		"inverted window": func(r *Receipt) { r.WindowEnd = r.WindowStart },
		"empty ref":       func(r *Receipt) { r.RequestRefs = []string{""} },
		"invalid utf-8":   func(r *Receipt) { r.ApprovedBy = "ops\xff" },
		"newline":         func(r *Receipt) { r.JobID = "job\n7" },
		"nul in ref":      func(r *Receipt) { r.RequestRefs = []string{"req\x00"} },
		"c1 control":      func(r *Receipt) { r.DatasetScope = "scope\u0085" },
		"line separator":  func(r *Receipt) { r.ApprovedBy = "ops\u2028" },
		"para separator":  func(r *Receipt) { r.CredentialRef = "cred\u2029" },
	} {
		r := testReceipt()
		edit(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: Validate succeeded", name)
		}
	}
}

func TestVerifyRejectsMalformedSignature(t *testing.T) {
	pub := testKey(t).Public().(ed25519.PublicKey)
	r := testReceipt()
	for name, sig := range map[string]string{
		"empty":     "",
		"not b64":   "%%%",
		"too short": base64.StdEncoding.EncodeToString([]byte("short")),
	} {
		r.Signature = sig
		if err := Verify(pub, r); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: Verify = %v, want ErrBadSignature", name, err)
		}
	}
}

func TestParseKeys(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pub))
	if err != nil || !gotPub.Equal(pub) {
		t.Errorf("ParsePublicKey = %v, %v", gotPub, err)
	}
	for name, enc := range map[string]string{
		"seed": base64.StdEncoding.EncodeToString(priv.Seed()),
		"full": base64.StdEncoding.EncodeToString(priv),
	} {
		got, err := ParsePrivateKey(enc)
		if err != nil || !got.Equal(priv) {
			t.Errorf("ParsePrivateKey(%s) = %v", name, err)
		}
	}
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pub[:31])); err == nil {
		t.Error("ParsePublicKey accepted 31 bytes")
	}
	mismatched := append(append([]byte{}, priv.Seed()...), make([]byte, 32)...)
	if _, err := ParsePrivateKey(base64.StdEncoding.EncodeToString(mismatched)); err == nil {
		t.Error("ParsePrivateKey accepted a key that does not match its seed")
	}
}

func TestCoverageAfterSigningIsRejected(t *testing.T) {
	r := testReceipt()
	r.CoverageThrough = r.SignedAt.Add(time.Nanosecond)
	if err := r.Validate(); !errors.Is(err, ErrCoverageAfterSigning) {
		t.Errorf("Validate = %v, want ErrCoverageAfterSigning", err)
	}
	if _, err := Sign(testKey(t), r); !errors.Is(err, ErrCoverageAfterSigning) {
		t.Errorf("Sign = %v, want ErrCoverageAfterSigning", err)
	}

	r.CoverageThrough = r.SignedAt
	if err := r.Validate(); err != nil {
		t.Errorf("coverage_through equal to signed_at: %v", err)
	}
}

func TestCanonicalTimeFormat(t *testing.T) {
	r := testReceipt()
	r.WindowStart = time.Date(2026, 12, 27, 4, 41, 0, 500_000_000, time.FixedZone("CET", 3600))
	got, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if want := `"window_start":"2026-12-27T03:41:00.5Z"`; !strings.Contains(string(got), want) {
		t.Errorf("canonical %s lacks %s", got, want)
	}
}
