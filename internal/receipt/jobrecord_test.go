package receipt

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

func testJobRecord() JobRecord {
	return JobRecord{
		Installation: "nw-demo",
		Environment:  "demo",
		Service:      "guest-api",
		JobRef:       "job-2",
		PrincipalRef: "thumbnail-worker",
		UploadRef:    "upload-2",
		CreatedAt:    t0.Add(500 * time.Millisecond),
		SignedAt:     t0.Add(time.Second),
	}
}

func TestJobRecordCanonicalEncoding(t *testing.T) {
	got, err := testJobRecord().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"installation":"nw-demo","environment":"demo","service":"guest-api","job_ref":"job-2",` +
		`"principal_ref":"thumbnail-worker","upload_ref":"upload-2","created_at":"` +
		t0.Add(500*time.Millisecond).UTC().Format(time.RFC3339Nano) + `","signed_at":"` +
		t0.Add(time.Second).UTC().Format(time.RFC3339Nano) + `"}`
	if string(got) != want {
		t.Errorf("canonical =\n%s\nwant\n%s", got, want)
	}
}

func TestSignAndVerifyJobRecord(t *testing.T) {
	want := testJobRecord()
	env, err := SignJobRecord(testKey(t), want)
	if err != nil {
		t.Fatal(err)
	}
	if env.PayloadType != JobRecordPayloadType {
		t.Errorf("payloadType = %s", env.PayloadType)
	}
	got, sig, err := VerifyJobRecord(testPub(t), env)
	if err != nil {
		t.Fatalf("VerifyJobRecord: %v", err)
	}
	if sig != env.Signatures[0].Sig || got.JobRef != want.JobRef || got.UploadRef != want.UploadRef ||
		!got.CreatedAt.Equal(want.CreatedAt) {
		t.Errorf("verified %+v with %s, want %+v", got, sig, want)
	}

	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	if _, _, err := VerifyJobRecord(other.Public().(ed25519.PublicKey), env); !errors.Is(err, ErrBadSignature) {
		t.Errorf("VerifyJobRecord with another key = %v, want ErrBadSignature", err)
	}
}

// TestJobRecordAndReceiptSignaturesDoNotCross checks that the payload type
// separates the two statements in both directions.
func TestJobRecordAndReceiptSignaturesDoNotCross(t *testing.T) {
	receiptEnv := signedEnvelope(t, testReceipt())
	if _, _, err := VerifyJobRecord(testPub(t), receiptEnv); err == nil {
		t.Error("a job receipt envelope verified as a job record")
	}
	recordEnv, err := SignJobRecord(testKey(t), testJobRecord())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyEnvelope(testPub(t), recordEnv); err == nil {
		t.Error("a job record envelope verified as a job receipt")
	}
	// The same payload under the other payload type, signed for that type,
	// still fails, because the payload is not a job receipt.
	payload, _ := testJobRecord().Canonical()
	relabeled := envelopeOver(t, PayloadType, payload, pae(PayloadType, payload))
	if _, _, err := VerifyEnvelope(testPub(t), relabeled); err == nil {
		t.Error("a job record payload verified as a job receipt")
	}
	// A record signed over the receipt payload type fails the PAE check.
	wrongPAE := envelopeOver(t, JobRecordPayloadType, payload, pae(PayloadType, payload))
	if _, _, err := VerifyJobRecord(testPub(t), wrongPAE); !errors.Is(err, ErrBadSignature) {
		t.Errorf("record signed over another payload type = %v, want ErrBadSignature", err)
	}
}

func TestVerifyJobRecordRejectsBadPayloads(t *testing.T) {
	canonical, _ := testJobRecord().Canonical()
	signed := func(payload string) Envelope {
		return envelopeOver(t, JobRecordPayloadType, []byte(payload), pae(JobRecordPayloadType, []byte(payload)))
	}
	late := testJobRecord()
	late.CreatedAt = late.SignedAt.Add(time.Second)
	lateJSON := strings.Replace(string(canonical), `"created_at":"`+testJobRecord().CreatedAt.UTC().Format(time.RFC3339Nano),
		`"created_at":"`+late.CreatedAt.UTC().Format(time.RFC3339Nano), 1)

	for _, c := range []struct {
		name, payload, message string
	}{
		{"unknown field", strings.Replace(string(canonical), "{", `{"extra":"x",`, 1), "unknown field"},
		{"not canonical", strings.Replace(string(canonical), `","`, `", "`, 1), "not the canonical encoding"},
		{"missing upload", strings.Replace(string(canonical), `"upload-2"`, `""`, 1), "upload_ref is required"},
		{"created after signing", lateJSON, "created_at must not be after signed_at"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := VerifyJobRecord(testPub(t), signed(c.payload))
			if err == nil || !strings.Contains(err.Error(), c.message) {
				t.Errorf("VerifyJobRecord = %v, want a message with %q", err, c.message)
			}
		})
	}

	unsigned := signed(string(canonical))
	unsigned.Signatures = nil
	if _, _, err := VerifyJobRecord(testPub(t), unsigned); !errors.Is(err, ErrBadSignature) {
		t.Errorf("unsigned record = %v, want ErrBadSignature", err)
	}
	if _, err := SignJobRecord(testKey(t), late); err == nil {
		t.Error("SignJobRecord signed a record created after signing")
	}
}
