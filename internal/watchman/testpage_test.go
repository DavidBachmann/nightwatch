package watchman

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

func TestTestPageNeedsOperatorToken(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	for _, auth := range []string{"", "bearer wrong", "basic " + operatorToken} {
		if status, _, body := h.operatorCall(http.MethodPost, "/v1/test-page", auth, `{}`); status != http.StatusUnauthorized {
			t.Errorf("POST with %q = %d %s, want 401", auth, status, body)
		}
		if status, _, _ := h.operatorCall(http.MethodGet, "/v1/test-page/1", auth, ""); status != http.StatusUnauthorized {
			t.Errorf("GET with %q = %d, want 401", auth, status)
		}
	}
	if status, _, _ := h.operatorCall(http.MethodGet, "/v1/test-page", "bearer "+operatorToken, ""); status != http.StatusMethodNotAllowed {
		t.Errorf("GET /v1/test-page = %d, want 405", status)
	}
	if n := len(h.deliveries()); n != 0 {
		t.Errorf("deliveries = %d, want 0", n)
	}
}

// A test page goes through the outbox to the notifier with only its kind
// and delivery ID, records the receipt, and opens no case.
func TestTestPageRecordsReceiptWithoutCase(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	status, _, body := h.operatorCall(http.MethodPost, "/v1/test-page", "bearer "+operatorToken, `{}`)
	if status != http.StatusAccepted {
		t.Fatalf("POST /v1/test-page = %d %s", status, body)
	}
	var queued TestPageResponse
	if err := json.Unmarshal([]byte(body), &queued); err != nil || queued.DeliveryID < 1 || queued.Status != "pending" {
		t.Fatalf("POST answer = %s (%v)", body, err)
	}

	h.w.deliverDue(ctx)

	keys, msgs := h.notifier.calls()
	if len(msgs) != 1 || !reflect.DeepEqual(msgs[0], notify.Message{Kind: notify.KindTest, DeliveryID: queued.DeliveryID}) {
		t.Fatalf("notifier messages = %+v, want one test page with only its kind and ID", msgs)
	}
	if want := fmt.Sprintf("/test/%d/primary", queued.DeliveryID); len(keys) != 1 || !strings.HasSuffix(keys[0], want) {
		t.Errorf("idempotency keys = %q, want a suffix %q", keys, want)
	}

	status, _, body = h.operatorCall(http.MethodGet, fmt.Sprintf("/v1/test-page/%d", queued.DeliveryID), "bearer "+operatorToken, "")
	var got TestPageResponse
	if status != http.StatusOK || json.Unmarshal([]byte(body), &got) != nil {
		t.Fatalf("GET = %d %s", status, body)
	}
	want := TestPageResponse{DeliveryID: queued.DeliveryID, Status: "accepted", Provider: "slack", ProviderRef: "1766806920.000100",
		Route: "slack", RecipientVersion: stubVersion, Attempts: 1}
	if got != want {
		t.Errorf("GET answer = %+v, want %+v", got, want)
	}

	ds := h.deliveries()
	if len(ds) != 1 || ds[0].Kind != cases.KindTest || ds[0].Symptom != cases.TestPageSymptom {
		t.Errorf("deliveries = %+v", ds)
	}
	incs, err := h.store.Incidents(ctx)
	if err != nil || len(incs) != 0 {
		t.Errorf("incidents = %d, %v; want none", len(incs), err)
	}
	if calls := h.investigator.received(); len(calls) != 0 {
		t.Errorf("investigator calls = %d, want none", len(calls))
	}
}

func TestGetTestPageRefusesOtherDeliveries(t *testing.T) {
	h := reportedCase(t, false)
	ds := h.deliveries()
	if len(ds) == 0 {
		t.Fatal("the case has no page")
	}
	for _, id := range []string{fmt.Sprint(ds[0].ID), "0", "-1", "abc", "999"} {
		if status, _, body := h.operatorCall(http.MethodGet, "/v1/test-page/"+id, "bearer "+operatorToken, ""); status != http.StatusNotFound {
			t.Errorf("GET /v1/test-page/%s = %d %s, want 404", id, status, body)
		}
	}
}
