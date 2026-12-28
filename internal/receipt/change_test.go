package receipt

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func testHandover() ChangeRecord {
	return ChangeRecord{
		Installation:    "nw-demo",
		Environment:     "demo",
		CredentialRef:   "cred-thumb",
		Sequence:        4,
		ChangeRef:       "chg-7",
		Kind:            ChangeHandover,
		EffectiveAt:     t0.Add(-20 * time.Minute),
		CoverageThrough: t0,
		FromOwner:       "team-media",
		ToOwner:         "team-guests",
		SignedAt:        t0.Add(time.Second),
	}
}

func TestChangeRecordCanonicalEncoding(t *testing.T) {
	got, err := testHandover().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	f := func(d time.Duration) string { return t0.Add(d).UTC().Format(time.RFC3339Nano) }
	want := `{"installation":"nw-demo","environment":"demo","credential_ref":"cred-thumb","sequence":4,"change_ref":"chg-7",` +
		`"kind":"handover","effective_at":"` + f(-20*time.Minute) + `","coverage_through":"` + f(0) +
		`","from_owner":"team-media","to_owner":"team-guests","region":"","signed_at":"` + f(time.Second) + `"}`
	if string(got) != want {
		t.Errorf("canonical =\n%s\nwant\n%s", got, want)
	}
}

func TestSignAndVerifyChangeRecord(t *testing.T) {
	want := testHandover()
	env, err := SignChangeRecord(testKey(t), want)
	if err != nil {
		t.Fatal(err)
	}
	got, sig, err := VerifyChangeRecord(testPub(t), env)
	if err != nil {
		t.Fatalf("VerifyChangeRecord: %v", err)
	}
	if sig != env.Signatures[0].Sig || got.ChangeRef != want.ChangeRef || !got.EffectiveAt.Equal(want.EffectiveAt) ||
		got.ToOwner != want.ToOwner {
		t.Errorf("verified %+v, want %+v", got, want)
	}
	// The payload type keeps the three statements apart.
	if _, _, err := VerifyJobRecord(testPub(t), env); err == nil {
		t.Error("a change record verified as a job record")
	}
	if _, _, err := VerifyEnvelope(testPub(t), env); err == nil {
		t.Error("a change record verified as a job receipt")
	}
	jobEnv, err := SignJobRecord(testKey(t), testJobRecord())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyChangeRecord(testPub(t), jobEnv); err == nil {
		t.Error("a job record verified as a change record")
	}
	payload, _ := want.Canonical()
	wrongPAE := envelopeOver(t, ChangeRecordPayloadType, payload, pae(JobRecordPayloadType, payload))
	if _, _, err := VerifyChangeRecord(testPub(t), wrongPAE); !errors.Is(err, ErrBadSignature) {
		t.Errorf("record signed over another payload type = %v, want ErrBadSignature", err)
	}
}

func TestChangeRecordValidate(t *testing.T) {
	edit := func(f func(*ChangeRecord)) ChangeRecord {
		r := testHandover()
		f(&r)
		return r
	}
	for _, c := range []struct {
		name    string
		record  ChangeRecord
		message string
	}{
		{"unknown kind", edit(func(r *ChangeRecord) { r.Kind = "transfer" }), "kind must be"},
		{"handover without owner", edit(func(r *ChangeRecord) { r.ToOwner = "" }), "to_owner is required"},
		{"handover with region", edit(func(r *ChangeRecord) { r.Region = "fly-ams" }), "region must be empty"},
		{"release without region", edit(func(r *ChangeRecord) { r.Kind, r.FromOwner, r.ToOwner = ChangeRelease, "", "" }), "region is required"},
		{"checkpoint with owner", edit(func(r *ChangeRecord) { r.Kind, r.ToOwner = ChangeCheckpoint, "" }), "from_owner must be empty"},
		{"coverage before the change", edit(func(r *ChangeRecord) { r.CoverageThrough = r.EffectiveAt.Add(-time.Second) }), "must not be before effective_at"},
		{"coverage after signing", edit(func(r *ChangeRecord) { r.CoverageThrough = r.SignedAt.Add(time.Second) }), "must not be after signed_at"},
		{"no change ref", edit(func(r *ChangeRecord) { r.ChangeRef = "" }), "change_ref is required"},
		{"no sequence", edit(func(r *ChangeRecord) { r.Sequence = 0 }), "sequence must be at least 1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.record.Validate(); err == nil || !strings.Contains(err.Error(), c.message) {
				t.Errorf("Validate = %v, want a message with %q", err, c.message)
			}
			if _, err := SignChangeRecord(testKey(t), c.record); err == nil {
				t.Error("SignChangeRecord signed an invalid record")
			}
		})
	}
	checkpoint := edit(func(r *ChangeRecord) { r.Kind, r.FromOwner, r.ToOwner = ChangeCheckpoint, "", "" })
	if err := checkpoint.Validate(); err != nil {
		t.Errorf("checkpoint: %v", err)
	}
}
