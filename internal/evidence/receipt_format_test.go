package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// TestJobReceiptFormats posts one receipt as a DSSE envelope and one as
// receipt JSON. Both count, and each stored signature verifies over the
// message that its format signs.
func TestJobReceiptFormats(t *testing.T) {
	h := newHarness(t)
	token, refs := smallCase(t, h, 4)
	enveloped := backfillReceipt("backfill-dsse", demoMinute, refs[:2])
	plain := backfillReceipt("backfill-json", demoMinute, refs[2:])

	if status, body := h.postJobReceipt(enveloped); status != http.StatusOK || !strings.Contains(string(body), "accepted") {
		t.Fatalf("envelope = %d %s, want 200 accepted", status, body)
	}
	if status, body := h.postReceiptJSON(plain); status != http.StatusOK || !strings.Contains(string(body), "accepted") {
		t.Fatalf("receipt JSON = %d %s, want 200 accepted", status, body)
	}
	// The same receipt in the other format is the same canonical encoding.
	if status, body := h.postReceiptJSON(enveloped); status != http.StatusOK || !strings.Contains(string(body), "duplicate") {
		t.Errorf("envelope receipt resent as JSON = %d %s, want 200 duplicate", status, body)
	}
	if status, body := h.postJobReceipt(plain); status != http.StatusOK || !strings.Contains(string(body), "duplicate") {
		t.Errorf("JSON receipt resent as an envelope = %d %s, want 200 duplicate", status, body)
	}

	_, m := matchJobs(t, h, token)
	if m.MatchedRequests != 4 || m.UnmatchedRequests != 0 || len(m.JobRefs) != 2 {
		t.Errorf("match_jobs = %+v, want both receipts to count", m)
	}

	checkStoredSignature(t, h, "backfill-dsse", formatDSSE)
	checkStoredSignature(t, h, "backfill-json", formatReceiptJSON)
}

// checkStoredSignature checks that a stored job receipt has the wanted
// format and that its signature, in standard base64, verifies with the
// scheduler key over the message that the format signs. It returns the
// signature.
func checkStoredSignature(t *testing.T, h *harness, jobID, wantFormat string) string {
	t.Helper()
	var format, sig string
	var canonical []byte
	if err := h.svc.store.read.QueryRow(`SELECT format, signature, canonical FROM job_receipts WHERE job_id = ?`, jobID).
		Scan(&format, &sig, &canonical); err != nil {
		t.Fatal(err)
	}
	if format != wantFormat {
		t.Errorf("%s: format = %s, want %s", jobID, format, wantFormat)
	}
	msg := canonical
	if format == formatDSSE {
		msg = fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(receipt.PayloadType), receipt.PayloadType, len(canonical), canonical)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(sig)
	if err != nil || !ed25519.Verify(h.schedulerKey.Public().(ed25519.PublicKey), msg, raw) {
		t.Errorf("%s: the stored signature does not verify over the %s message", jobID, format)
	}
	return sig
}

// TestStoredSignatureIsTheOneThatVerified posts an envelope in URL-safe
// base64 where another key signs first.
func TestStoredSignatureIsTheOneThatVerified(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	r := backfillReceipt("backfill-url-safe", demoMinute, []string{"req-1"})
	// Six '?' bytes hold an aligned group that base64 writes as "Pz8/".
	r.ApprovedBy = "lead??????"
	mine, err := receipt.SignEnvelope(h.schedulerKey, r)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := receipt.SignEnvelope(otherKey(), r)
	if err != nil {
		t.Fatal(err)
	}
	toURLSafe := func(s string) string {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return base64.URLEncoding.EncodeToString(b)
	}
	env := receipt.Envelope{
		Payload:     toURLSafe(mine.Payload),
		PayloadType: mine.PayloadType,
		Signatures:  []receipt.EnvelopeSignature{theirs.Signatures[0], mine.Signatures[0]},
	}
	if env.Payload == mine.Payload {
		t.Fatal("the URL-safe payload equals the standard one, so this test proves nothing")
	}
	for i := range env.Signatures {
		env.Signatures[i].Sig = toURLSafe(env.Signatures[i].Sig)
	}

	if status, body := h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, env); status != http.StatusOK {
		t.Fatalf("status = %d %s, want 200", status, body)
	}
	if sig := checkStoredSignature(t, h, "backfill-url-safe", formatDSSE); sig != mine.Signatures[0].Sig {
		t.Errorf("stored signature %s, want the scheduler's %s", sig, mine.Signatures[0].Sig)
	}
}

// TestLargestEnvelopeFits posts a receipt at receipt.MaxCanonicalBytes in an
// envelope with receipt.MaxEnvelopeSignatures signatures.
func TestLargestEnvelopeFits(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	r := backfillReceipt("backfill-largest", demoMinute, nil)
	r.RequestRefs = nil
	c, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	// Each ref of l bytes adds l+3 bytes: its quotes and a comma. The first
	// ref has no comma, so the count starts one byte low.
	for size := len(c) - 1; size < receipt.MaxCanonicalBytes; {
		l := min(receipt.MaxCanonicalBytes-size-3, receipt.MaxFieldBytes)
		// Leave a gap that one more ref can fill.
		if rest := receipt.MaxCanonicalBytes - size - 3 - l; rest > 0 && rest < 4 {
			l -= 4
		}
		r.RequestRefs = append(r.RequestRefs, strings.Repeat("r", l))
		size += l + 3
	}
	if c, err = r.Canonical(); err != nil || len(c) != receipt.MaxCanonicalBytes {
		t.Fatalf("canonical = %d bytes, %v; want %d", len(c), err, receipt.MaxCanonicalBytes)
	}

	mine, err := receipt.SignEnvelope(h.schedulerKey, r)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := receipt.SignEnvelope(otherKey(), r)
	if err != nil {
		t.Fatal(err)
	}
	env := mine
	env.Signatures = nil
	for len(env.Signatures) < receipt.MaxEnvelopeSignatures-1 {
		env.Signatures = append(env.Signatures, theirs.Signatures[0])
	}
	env.Signatures = append(env.Signatures, mine.Signatures[0])
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("envelope %d bytes, body limit %d", len(body), maxBodyBytes)
	if status, answer := h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, body); status != http.StatusOK {
		t.Fatalf("status = %d %.200s, want 200", status, answer)
	}
}

func TestBrokenEnvelopeIsRejected(t *testing.T) {
	h := newHarness(t)
	token, refs := smallCase(t, h, 3)
	r := backfillReceipt("backfill-envelope", demoMinute, refs)
	signed := func() receipt.Envelope {
		env, err := receipt.SignEnvelope(h.schedulerKey, r)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	encode := func(env receipt.Envelope) string {
		b, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	fewer := r
	fewer.RequestRefs = refs[:1]
	fewerCanonical, err := fewer.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	plainSig, err := receipt.Sign(h.schedulerKey, r)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name   string
		edit   func(*receipt.Envelope)
		raw    string
		status int
		code   string
	}{
		{name: "tampered payload", edit: func(e *receipt.Envelope) { e.Payload = base64.StdEncoding.EncodeToString(fewerCanonical) },
			status: http.StatusUnprocessableEntity, code: codeBadSignature},
		{name: "no signatures", edit: func(e *receipt.Envelope) { e.Signatures = nil },
			status: http.StatusUnprocessableEntity, code: codeBadSignature},
		{name: "receipt JSON signature in an envelope", edit: func(e *receipt.Envelope) { e.Signatures[0].Sig = plainSig },
			status: http.StatusUnprocessableEntity, code: codeBadSignature},
		{name: "wrong payload type", edit: func(e *receipt.Envelope) { e.PayloadType = "application/vnd.in-toto+json" },
			status: http.StatusUnprocessableEntity, code: codeInvalidReceipt},
		{name: "payload not base64", edit: func(e *receipt.Envelope) { e.Payload = "%%%" },
			status: http.StatusUnprocessableEntity, code: codeInvalidReceipt},
		{name: "payloadType of the wrong type", raw: `{"payload":"","payloadType":5,"signatures":[]}`,
			status: http.StatusUnprocessableEntity, code: codeInvalidBody},
		{name: "data after the envelope", raw: encode(signed()) + "{}",
			status: http.StatusBadRequest, code: codeMalformedBody},
		{name: "payloadType repeated", raw: `{"payloadType":"text/plain",` + strings.TrimPrefix(encode(signed()), "{"),
			status: http.StatusUnprocessableEntity, code: codeInvalidBody},
		{name: "payload repeated", raw: `{"payload":"aGVsbG8=",` + strings.TrimPrefix(encode(signed()), "{"),
			status: http.StatusUnprocessableEntity, code: codeInvalidBody},
		{name: "signatures repeated", raw: `{"signatures":[],` + strings.TrimPrefix(encode(signed()), "{"),
			status: http.StatusUnprocessableEntity, code: codeInvalidBody},
		{name: "payloadType in capitals", raw: strings.Replace(encode(signed()), `"payloadType":`, `"PAYLOADTYPE":`, 1),
			status: http.StatusUnprocessableEntity, code: codeInvalidBody},
		{name: "signatures with a long s", raw: strings.Replace(encode(signed()), `"signatures":`, `"ſignatures":`, 1),
			status: http.StatusUnprocessableEntity, code: codeInvalidBody},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := c.raw
			if c.edit != nil {
				env := signed()
				c.edit(&env)
				body = encode(env)
			}
			status, answer := h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, body)
			if status != c.status || !strings.Contains(string(answer), `"code":"`+c.code+`"`) {
				t.Errorf("status = %d %s, want %d %s", status, answer, c.status, c.code)
			}
		})
	}

	_, m := matchJobs(t, h, token)
	if m.MatchedRequests != 0 || m.UnmatchedRequests != 3 || m.Coverage != coverageNone {
		t.Errorf("match_jobs = %+v, a rejected envelope must never count", m)
	}
	h.flush()
	if n := h.refusalCount("POST /v1/scheduler/receipts", codeBadSignature); n != 3 {
		t.Errorf("refusal summaries count %d bad signatures, want 3", n)
	}

	// DSSE consumers must ignore unknown envelope fields.
	extra := encode(signed())
	extra = `{"note":"not signed",` + strings.TrimPrefix(extra, "{")
	extra = strings.Replace(extra, `"keyid":`, `"extra":1,"keyid":`, 1)
	if status, answer := h.do("POST", "/v1/scheduler/receipts", testSchedulerToken, extra); status != http.StatusOK {
		t.Fatalf("envelope with unknown fields = %d %s, want 200", status, answer)
	}
	if _, m := matchJobs(t, h, token); m.MatchedRequests != 3 {
		t.Errorf("match_jobs = %+v, want the valid envelope to count", m)
	}
}
