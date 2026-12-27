package simulate

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

func TestJobReceiptsGoInEnvelopes(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	posted := make(chan receipt.Receipt, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/scheduler/receipts" || r.Header.Get("Authorization") != "Bearer scheduler-token" {
			t.Errorf("evidence stand-in: %s with the wrong token", r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var env receipt.Envelope
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&env); err != nil {
			t.Errorf("evidence stand-in: %v", err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		rc, _, err := receipt.VerifyEnvelope(pub, env)
		if err != nil {
			t.Errorf("evidence stand-in: %v", err)
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		posted <- rc
		w.Write([]byte(`{"status":"accepted"}`))
	}))
	t.Cleanup(srv.Close)

	st := &stack{secrets: secrets{scheduler: "scheduler-token", schedulerKey: key}, client: srv.Client(), evidenceURL: srv.URL}
	minute := time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)
	signed := minute.Add(time.Minute)
	if err := st.postJobReceipt(context.Background(), receipt.Receipt{
		JobID: "sync-1", JobKind: receipt.KindScheduledSync, ApprovedBy: syncApprover,
		RequestRefs: []string{"req-1"}, CoverageThrough: signed, SignedAt: signed,
	}, minute); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-posted:
		if got.JobID != "sync-1" || got.CredentialRef != credentialRef || got.DatasetScope != datasetScope ||
			!got.WindowStart.Equal(minute) || !got.WindowEnd.Equal(minute.Add(time.Minute)) {
			t.Errorf("posted receipt = %+v", got)
		}
	default:
		t.Fatal("the stand-in stored no verified receipt")
	}
}
