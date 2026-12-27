package receipt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
)

func testPub(t *testing.T) ed25519.PublicKey {
	t.Helper()
	return testKey(t).Public().(ed25519.PublicKey)
}

func signedEnvelope(t *testing.T, r Receipt) Envelope {
	t.Helper()
	env, err := SignEnvelope(testKey(t), r)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	return env
}

// envelopeOver builds an envelope whose payload and signed message the test
// chooses freely.
func envelopeOver(t *testing.T, payloadType string, payload, signed []byte) Envelope {
	t.Helper()
	return Envelope{
		Payload:     base64.StdEncoding.EncodeToString(payload),
		PayloadType: payloadType,
		Signatures: []EnvelopeSignature{{
			Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(testKey(t), signed)),
		}},
	}
}

func TestSignAndVerifyEnvelope(t *testing.T) {
	want := testReceipt()
	env := signedEnvelope(t, want)

	got, sig, err := VerifyEnvelope(testPub(t), env)
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if sig != env.Signatures[0].Sig {
		t.Errorf("returned signature %s, want %s", sig, env.Signatures[0].Sig)
	}
	gotC, err := got.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	wantC, _ := want.Canonical()
	if string(gotC) != string(wantC) {
		t.Errorf("receipt =\n%s\nwant\n%s", gotC, wantC)
	}
	if got.Signature != "" {
		t.Errorf("receipt from an envelope has Signature %q, want empty", got.Signature)
	}

	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyEnvelope(otherPub, env); !errors.Is(err, ErrBadSignature) {
		t.Errorf("VerifyEnvelope with another key = %v, want ErrBadSignature", err)
	}
}

func TestEnvelopeIsPinned(t *testing.T) {
	r := testReceipt()
	r.Signature = "ignored"
	b, err := json.Marshal(signedEnvelope(t, r))
	if err != nil {
		t.Fatal(err)
	}
	// Ed25519 is deterministic, so this is a test vector for other signers.
	// A change here is a breaking change to the receipt contract.
	// OpenSSL and Python's cryptography package verify this signature over
	// the PAE of the payload.
	want := `{"payload":"eyJqb2JfaWQiOiJqb2ItYmFja2ZpbGwtNyIsImpvYl9raW5kIjoiYmFja2ZpbGwiLCJhcHByb3ZlZF9ieSI6Im9wc0BleGFtcGxlLnRlc3QiLCJjcmVkZW50aWFsX3JlZiI6ImNyZWQtMTciLCJkYXRhc2V0X3Njb3BlIjoiYW5hbHl0aWNzLnJlY29yZHMiLCJ3aW5kb3dfc3RhcnQiOiIyMDI2LTEyLTI3VDAzOjQxOjAwWiIsIndpbmRvd19lbmQiOiIyMDI2LTEyLTI3VDAzOjQyOjAwWiIsInJlcXVlc3RfcmVmcyI6WyJyZXEtMSIsInJlcS0yIl0sImNvdmVyYWdlX3Rocm91Z2giOiIyMDI2LTEyLTI3VDAzOjQyOjAwWiIsInNpZ25lZF9hdCI6IjIwMjYtMTItMjdUMDM6NDI6MDFaIn0=",` +
		`"payloadType":"application/vnd.nightwatch.job-receipt+json",` +
		`"signatures":[{"keyid":"SHA256:tAXFyTXI8xtDaujAEcwJslAYc9/6FKcUkd2Lw0xDhPo",` +
		`"sig":"rZU0pqrOe8Q9UZXkAleN9EBCMujKfxlVz4b6vDvTRX0CJTyA0nbCIisgychg1SE0WAMNcY4GTlZ6ycUXCpLTAw=="}]}`
	if string(b) != want {
		t.Errorf("envelope =\n%s\nwant\n%s", b, want)
	}
}

// TestPAEMatchesSpec uses the test vector of the DSSE protocol, version
// 1.0.2. The spec's ECDSA signature verifies only over the exact PAE bytes.
func TestPAEMatchesSpec(t *testing.T) {
	const (
		payloadType = "http://example.com/HelloWorld"
		body        = "hello world"
		x           = "46950820868899156662930047687818585632848591499744589407958293238635476079160"
		y           = "5640078356564379163099075877009565129882514886557779369047442380624545832820"
	)
	spec := struct {
		Payload     string `json:"payload"`
		PayloadType string `json:"payloadType"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}{}
	if err := json.Unmarshal([]byte(`{"payload": "aGVsbG8gd29ybGQ=",
		"payloadType": "http://example.com/HelloWorld",
		"signatures": [{"sig": "A3JqsQGtVsJ2O2xqrI5IcnXip5GToJ3F+FnZ+O88SjtR6rDAajabZKciJTfUiHqJPcIAriEGAHTVeCUjW2JIZA=="}]}`), &spec); err != nil {
		t.Fatal(err)
	}

	got := pae(payloadType, []byte(body))
	if want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"; string(got) != want {
		t.Fatalf("pae = %q, want %q", got, want)
	}
	if payload, err := decodeBase64(spec.Payload); err != nil || string(payload) != body {
		t.Errorf("spec payload = %q, %v", payload, err)
	}

	point := []byte{4}
	for _, s := range []string{x, y} {
		n, ok := new(big.Int).SetString(s, 10)
		if !ok {
			t.Fatalf("bad coordinate %s", s)
		}
		point = append(point, n.FillBytes(make([]byte, 32))...)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(spec.Signatures[0].Sig)
	if err != nil || len(sig) != 64 {
		t.Fatalf("spec signature: %d bytes, %v", len(sig), err)
	}
	digest := sha256.Sum256(pae(spec.PayloadType, []byte(body)))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("the spec's signature does not verify over our PAE")
	}
}

func TestPAECountsBytes(t *testing.T) {
	for _, c := range []struct {
		payloadType, body, want string
	}{
		{"", "", "DSSEv1 0  0 "},
		{"é", "", "DSSEv1 2 é 0 "},
		{"t", "a b\x00", "DSSEv1 1 t 4 a b\x00"},
	} {
		if got := pae(c.payloadType, []byte(c.body)); string(got) != c.want {
			t.Errorf("pae(%q, %q) = %q, want %q", c.payloadType, c.body, got, c.want)
		}
	}
}

func TestKeyIDIsTheSSHFingerprint(t *testing.T) {
	// ssh-keygen -lf prints this for the public key of the all-zero seed.
	const want = "SHA256:tAXFyTXI8xtDaujAEcwJslAYc9/6FKcUkd2Lw0xDhPo"
	if got := keyID(testPub(t)); got != want {
		t.Errorf("keyID = %s, want %s", got, want)
	}
}

func TestVerifyEnvelopeRejects(t *testing.T) {
	canonical, err := testReceipt().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	other := testReceipt()
	other.RequestRefs = append(other.RequestRefs, "req-3")
	otherCanonical, err := other.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	const inToto = "application/vnd.in-toto+json"
	// signedPayload signs payload correctly, so only the payload check can
	// reject it.
	signedPayload := func(payload string) Envelope {
		return envelopeOver(t, PayloadType, []byte(payload), pae(PayloadType, []byte(payload)))
	}
	withPayload := strings.TrimSuffix(string(canonical), "}")

	for name, c := range map[string]struct {
		env     func() Envelope
		badSig  bool
		message string
	}{
		"wrong payload type, signed for it": {
			env:     func() Envelope { return envelopeOver(t, inToto, canonical, pae(inToto, canonical)) },
			message: "payloadType",
		},
		"signature for another payload type": {
			env:    func() Envelope { return envelopeOver(t, PayloadType, canonical, pae(inToto, canonical)) },
			badSig: true,
		},
		"signature over the bare payload": {
			env:    func() Envelope { return envelopeOver(t, PayloadType, canonical, canonical) },
			badSig: true,
		},
		"tampered payload": {
			env: func() Envelope {
				env := signedEnvelope(t, testReceipt())
				env.Payload = base64.StdEncoding.EncodeToString(otherCanonical)
				return env
			},
			badSig: true,
		},
		"no signatures": {
			env: func() Envelope {
				env := signedEnvelope(t, testReceipt())
				env.Signatures = nil
				return env
			},
			badSig: true,
		},
		"empty signature list": {
			env: func() Envelope {
				env := signedEnvelope(t, testReceipt())
				env.Signatures = []EnvelopeSignature{}
				return env
			},
			badSig: true,
		},
		"too many signatures": {
			env: func() Envelope {
				env := signedEnvelope(t, testReceipt())
				for len(env.Signatures) <= MaxEnvelopeSignatures {
					env.Signatures = append(env.Signatures, env.Signatures[0])
				}
				return env
			},
			message: "limit",
		},
		"payload not base64": {
			env: func() Envelope {
				env := signedEnvelope(t, testReceipt())
				env.Payload = "%%%"
				return env
			},
			message: "payload is not base64",
		},
		"payload with padding bits set": {
			env: func() Envelope {
				env := signedEnvelope(t, testReceipt())
				env.Payload = "aGVsbG9=" // the strict decoder refuses a non-zero last bit
				return env
			},
			message: "payload is not base64",
		},
		"signature not base64": {
			env: func() Envelope {
				env := signedEnvelope(t, testReceipt())
				env.Signatures = append(env.Signatures, EnvelopeSignature{Sig: "%%%"})
				return env
			},
			badSig: true,
		},
		"signature too short": {
			env: func() Envelope {
				env := signedEnvelope(t, testReceipt())
				env.Signatures[0].Sig = base64.StdEncoding.EncodeToString([]byte("short"))
				return env
			},
			badSig: true,
		},
		"payload with an extra field": {
			env:     func() Envelope { return signedPayload(withPayload + `,"region":"fly-iad"}`) },
			message: "unknown field",
		},
		"payload with a signature field": {
			env:     func() Envelope { return signedPayload(withPayload + `,"signature":""}`) },
			message: "canonical",
		},
		"payload with a repeated key": {
			env:     func() Envelope { return signedPayload(withPayload + `,"job_id":"job-backfill-8"}`) },
			message: "canonical",
		},
		"payload with a key in another case": {
			env:     func() Envelope { return signedPayload(strings.Replace(string(canonical), `"job_id"`, `"JOB_ID"`, 1)) },
			message: "canonical",
		},
		"payload with whitespace": {
			env:     func() Envelope { return signedPayload(strings.Replace(string(canonical), `,`, `, `, 1)) },
			message: "canonical",
		},
		"payload with another time zone": {
			env: func() Envelope {
				return signedPayload(strings.Replace(string(canonical), `"2026-12-27T03:41:00Z"`, `"2026-12-27T04:41:00+01:00"`, 1))
			},
			message: "canonical",
		},
		"payload with data after the object": {
			env:     func() Envelope { return signedPayload(string(canonical) + " {}") },
			message: "canonical",
		},
		"payload that is not JSON": {
			env:     func() Envelope { return signedPayload("hello world") },
			message: "envelope payload",
		},
		"payload with an invalid receipt": {
			env:     func() Envelope { return signedPayload(strings.Replace(string(canonical), `"backfill"`, `"adhoc"`, 1)) },
			message: "job_kind",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := VerifyEnvelope(testPub(t), c.env())
			switch {
			case err == nil:
				t.Fatal("VerifyEnvelope accepted the envelope")
			case c.badSig != errors.Is(err, ErrBadSignature):
				t.Errorf("VerifyEnvelope = %v, want ErrBadSignature %v", err, c.badSig)
			case !strings.Contains(err.Error(), c.message):
				t.Errorf("VerifyEnvelope = %v, want a message with %q", err, c.message)
			}
		})
	}
}

func TestVerifyEnvelopeCoverageAfterSigning(t *testing.T) {
	canonical, err := testReceipt().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(strings.Replace(string(canonical), `"coverage_through":"2026-12-27T03:42:00Z"`, `"coverage_through":"2026-12-27T03:42:02Z"`, 1))
	_, _, err = VerifyEnvelope(testPub(t), envelopeOver(t, PayloadType, payload, pae(PayloadType, payload)))
	if !errors.Is(err, ErrCoverageAfterSigning) {
		t.Errorf("VerifyEnvelope = %v, want ErrCoverageAfterSigning", err)
	}
}

func TestVerifyEnvelopeAccepts(t *testing.T) {
	r := testReceipt()
	// Six '?' bytes hold an aligned group that base64 writes as "Pz8/", so
	// the URL-safe payload differs from the standard one.
	r.ApprovedBy = "ops??????@example.test"
	otherKey := ed25519.NewKeyFromSeed(append(make([]byte, ed25519.SeedSize-1), 1))
	for name, edit := range map[string]func(*testing.T, *Envelope){
		"keyid empty":   func(_ *testing.T, env *Envelope) { env.Signatures[0].KeyID = "" },
		"keyid unknown": func(_ *testing.T, env *Envelope) { env.Signatures[0].KeyID = "some-other-key" },
		"url-safe base64": func(t *testing.T, env *Envelope) {
			payload, _ := base64.StdEncoding.DecodeString(env.Payload)
			sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
			urlPayload := base64.URLEncoding.EncodeToString(payload)
			if urlPayload == env.Payload {
				t.Fatal("the payload has no '+' or '/' in base64, so this case proves nothing")
			}
			env.Payload, env.Signatures[0].Sig = urlPayload, base64.URLEncoding.EncodeToString(sig)
		},
		"another key signs first": func(t *testing.T, env *Envelope) {
			theirs, err := SignEnvelope(otherKey, r)
			if err != nil {
				t.Fatal(err)
			}
			env.Signatures = []EnvelopeSignature{theirs.Signatures[0], env.Signatures[0]}
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := signedEnvelope(t, r)
			want := env.Signatures[0].Sig
			edit(t, &env)
			_, sig, err := VerifyEnvelope(testPub(t), env)
			if err != nil {
				t.Fatalf("VerifyEnvelope: %v", err)
			}
			if sig != want {
				t.Errorf("returned signature %s, want %s in standard base64", sig, want)
			}
		})
	}
}

func TestSignEnvelopeRefusesInvalidReceipt(t *testing.T) {
	r := testReceipt()
	r.CoverageThrough = r.SignedAt.Add(1)
	if _, err := SignEnvelope(testKey(t), r); !errors.Is(err, ErrCoverageAfterSigning) {
		t.Errorf("SignEnvelope = %v, want ErrCoverageAfterSigning", err)
	}
	if _, err := SignEnvelope(testKey(t)[:10], testReceipt()); err == nil {
		t.Error("SignEnvelope accepted a short key")
	}
}

// receiptOfSize pads r with request refs until its canonical encoding has n
// bytes.
func receiptOfSize(t *testing.T, r Receipt, n int) Receipt {
	t.Helper()
	r.RequestRefs = nil
	c, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	for size := len(c); size < n; {
		cost := 3 // quotes and comma
		if len(r.RequestRefs) == 0 {
			cost = 2
		}
		l := min(n-size-cost, MaxFieldBytes)
		// Leave a gap that one more ref can fill: one byte plus its cost.
		if rest := n - size - cost - l; rest > 0 && rest < 4 {
			l -= 4
		}
		if l < 1 {
			t.Fatalf("cannot pad to %d bytes", n)
		}
		r.RequestRefs = append(r.RequestRefs, strings.Repeat("r", l))
		size += cost + l
	}
	return r
}

func TestCanonicalSizeLimit(t *testing.T) {
	atLimit := receiptOfSize(t, testReceipt(), MaxCanonicalBytes)
	c, err := atLimit.Canonical()
	if err != nil || len(c) != MaxCanonicalBytes {
		t.Fatalf("Canonical at the limit = %d bytes, %v", len(c), err)
	}
	env := signedEnvelope(t, atLimit)
	if _, _, err := VerifyEnvelope(testPub(t), env); err != nil {
		t.Errorf("VerifyEnvelope at the limit: %v", err)
	}

	over := receiptOfSize(t, testReceipt(), MaxCanonicalBytes+1)
	if _, err := over.Canonical(); err == nil || !strings.Contains(err.Error(), "limit is 768000") {
		t.Errorf("Canonical over the limit = %v, want a size error", err)
	}
	if _, err := SignEnvelope(testKey(t), over); err == nil {
		t.Error("SignEnvelope signed a receipt over the limit")
	}
	if _, err := Sign(testKey(t), over); err == nil {
		t.Error("Sign signed a receipt over the limit")
	}
}
