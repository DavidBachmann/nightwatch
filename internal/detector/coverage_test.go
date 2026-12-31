package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	feedApp      = "fictionalco-api"
	feedOrg      = "acme"
	feedPassword = "FlyV1 fm2_stream-token-do-not-log"
)

// feedMapping is a mapping as investigate -save-mapping writes it: a
// temporary source label, no environment and no route list.
func feedMapping(t *testing.T) observe.Mapping {
	t.Helper()
	m, err := observe.ParseMapping([]byte(`{
		"version": 1, "source": "local-app",
		"completed": {"field": "event", "equals": "http.completed"},
		"fields": {"time": "time", "request_id": "reqId", "method": "method", "route_template": "route",
			"status": "res.statusCode", "credential_ref": "accountKeyId", "tenant_ref": "hotelId",
			"caller_region": "edgeRegion"},
		"time_unit": "unix_ms",
		"trusted_fields": ["accountKeyId", "hotelId"],
		"allowed_routes": [],
		"request_ids_unique": true
	}`))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func feedConfig(t *testing.T, server string) config.Feed {
	return config.Feed{Name: "api", FlyApp: feedApp, Environment: "production", OrgSlug: feedOrg, Token: feedPassword,
		ServerURL: server, Mapping: feedMapping(t), AllowedRoutes: []string{"/api/v1/hotels/:hotelId/guests/export.csv"}}
}

func (h *harness) coverageJSON() CoverageResponse {
	h.t.Helper()
	status, _, body := h.operatorCall(http.MethodGet, "/v1/coverage", "bearer "+operatorToken, "")
	if status != http.StatusOK {
		h.t.Fatalf("GET /v1/coverage = %d %s", status, body)
	}
	var resp CoverageResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		h.t.Fatal(err)
	}
	return resp
}

func TestCoverageRoute(t *testing.T) {
	h := newHarness(t, alwaysAccept, func(c *config.Config) {
		web := feedConfig(t, feed.DefaultServer)
		web.Name, web.FlyApp = "web", "fictionalco-web"
		c.Feeds = []config.Feed{feedConfig(t, feed.DefaultServer), web}
	})
	if status, _, _ := h.operatorCall(http.MethodGet, "/v1/coverage", "", ""); status != http.StatusUnauthorized {
		t.Errorf("GET /v1/coverage without a token = %d, want 401", status)
	}
	if status, _, _ := h.operatorCall(http.MethodPost, "/v1/coverage", "bearer "+operatorToken, ""); status != http.StatusMethodNotAllowed {
		t.Errorf("POST /v1/coverage = %d, want 405", status)
	}

	now := h.clock.Now()
	f := feedConfig(t, feed.DefaultServer)
	binding, err := feed.BindingDigest(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
	if err != nil {
		t.Fatal(err)
	}
	// A record from an earlier pairing never counts for the current one.
	if _, err := h.store.StartFeed(ctx, "web", "fictionalco-web", "production", "old-binding", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	st, err := h.store.StartFeed(ctx, "api", feedApp, "production", binding, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	st.Connected, st.LastCheckAt, st.LastMessageAt = true, now.Add(-5*time.Second), now.Add(-3*time.Second)
	st.Messages, st.Ignored, st.Conflicts = 5, 4, 1
	if err := h.store.SaveFeedStatus(ctx, st); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.SaveFeedGap(ctx, cases.FeedGap{Feed: "api", Reason: feed.GapDisconnected, Start: now.Add(-30 * time.Minute), End: now.Add(-29 * time.Minute)}); err != nil {
		t.Fatal(err)
	}

	resp := h.coverageJSON()
	if len(resp.Feeds) != 2 {
		t.Fatalf("feeds = %+v", resp.Feeds)
	}
	api, web := resp.Feeds[0], resp.Feeds[1]
	if api.Name != "api" || api.Environment != "production" || api.Subject != "logs.fictionalco-api.>" ||
		api.StateLabel != "Waiting for first verified request" || api.Reason != feed.ReasonNoFirst || !api.Connected ||
		api.LastValidObservation != nil || api.FirstVerifiedRequest != nil || api.LastEvidenceAck != nil ||
		api.Counts.Messages != 5 || api.Counts.Conflicts != 1 || api.LastSubscriptionCheck == nil ||
		api.FirstRequestCheck != "stored and read back; private evidence check not built yet" || api.EvidenceAck != "not built" {
		t.Errorf("api coverage = %+v", api)
	}
	if len(api.Gaps) != 1 || api.Gaps[0].Reason != feed.GapDisconnected || api.Gaps[0].End == nil || api.Gaps[0].Lost != nil {
		t.Errorf("api gaps = %+v; a closed gap must stay visible", api.Gaps)
	}
	if web.StateLabel != "Coverage impaired" || web.Reason != feed.ReasonNotStarted || web.PairedAt != nil || len(web.Gaps) != 0 {
		t.Errorf("a feed whose record belongs to an earlier pairing = %+v", web)
	}
	if resp.LastPage != nil {
		t.Errorf("last page before any page = %+v", resp.LastPage)
	}
	h.evaluateSpike()
	if p := h.coverageJSON().LastPage; p == nil || p.CaseID != "NW-42" || p.Status != "pending" || p.At.IsZero() {
		t.Errorf("last page after a spike = %+v", p)
	}

	_, _, body := h.operatorCall(http.MethodGet, "/v1/coverage", "bearer "+operatorToken, "")
	if strings.Contains(body, "fm2_") {
		t.Errorf("the coverage view holds the stream token: %s", body)
	}
	c, err := NewOperatorClient(h.operator.URL, operatorToken)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Coverage(ctx); err != nil || len(got.Feeds) != 2 || got.Feeds[0].State != string(feed.StateWaiting) {
		t.Errorf("client coverage = %+v, %v", got, err)
	}
}

func TestCoverageWithoutFeeds(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	if resp := h.coverageJSON(); resp.Feeds == nil || len(resp.Feeds) != 0 {
		t.Errorf("coverage without feeds = %+v, want an empty list", resp)
	}
}

// completionLine is one Fly envelope around the app's completion event.
func completionLine(t *testing.T, at time.Time, id string) []byte {
	t.Helper()
	inner, _ := json.Marshal(map[string]any{
		"event": "http.completed", "time": at.UnixMilli(), "reqId": id, "method": "GET",
		"route": "/api/v1/hotels/:hotelId/guests/export.csv", "res": map[string]any{"statusCode": 200},
		"accountKeyId": "int_7f3a", "hotelId": "hotel_042", "headers": map[string]any{"authorization": "NW_PRIVATE_SENTINEL"},
	})
	b, _ := json.Marshal(map[string]any{
		"event": map[string]any{"provider": "app"}, "host": "demo01",
		"fly":       map[string]any{"app": map[string]any{"name": feedApp, "instance": "demo01"}, "region": "fra"},
		"timestamp": at.Add(time.Second).Format(time.RFC3339Nano), "message": string(inner),
	})
	return b
}

func TestServeRunsFeedCollectors(t *testing.T) {
	srv := natstest.NewServer(t, feedOrg, feedPassword)
	notifierSrv := httptest.NewServer(&notifierStub{respond: alwaysAccept})
	defer notifierSrv.Close()
	cfg := testConfig(notifierSrv.URL)
	cfg.DatabasePath = filepath.Join(t.TempDir(), "nightwatch.db")
	cfg.Feeds = []config.Feed{feedConfig(t, srv.URL())}
	logs := &syncBuffer{}
	log := slog.New(slog.NewJSONHandler(io.MultiWriter(t.Output(), logs), nil))

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	served := make(chan error, 1)
	go func() { served <- Serve(runCtx, cfg, log, "") }()

	var opAddr string
	eventuallyTrue(t, "Serve logs its operator address", func() bool {
		for _, line := range strings.Split(logs.String(), "\n") {
			var entry struct {
				Msg          string
				OperatorAddr string `json:"operator_addr"`
			}
			if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "detector started" {
				opAddr = entry.OperatorAddr
			}
		}
		return opAddr != ""
	})
	client, err := NewOperatorClient("http://"+opAddr, operatorToken)
	if err != nil {
		t.Fatal(err)
	}
	state := func() string {
		resp, err := client.Coverage(ctx)
		if err != nil || len(resp.Feeds) != 1 {
			t.Fatalf("coverage = %+v, %v", resp, err)
		}
		return resp.Feeds[0].StateLabel
	}
	eventuallyTrue(t, "the feed waits for its first request", func() bool { return state() == "Waiting for first verified request" })

	completed := clock.System{}.Now().Truncate(time.Millisecond)
	srv.Publish("logs."+feedApp+".fra.demo01", completionLine(t, completed, "sl-1"))
	eventuallyTrue(t, "the feed receives requests", func() bool { return state() == "Receiving requests" })
	resp, err := client.Coverage(ctx)
	if err != nil || len(resp.Feeds) != 1 {
		t.Fatalf("coverage = %+v, %v", resp, err)
	}
	if got := resp.Feeds[0].LastValidCompletion; got == nil || !got.Equal(completed) {
		t.Errorf("last valid completion = %v, want %v", got, completed)
	}

	stop()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve() error = %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Serve did not return after shutdown")
	}
	if !strings.Contains(logs.String(), `"msg":"feed stopped"`) {
		t.Error("Serve did not stop the collector")
	}

	store, err := cases.Open(ctx, cfg.DatabasePath, cases.Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://x"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	obs, err := store.ObservationsSince(ctx, 0, 10)
	if err != nil || len(obs) != 1 || obs[0].Feed != "api" || obs[0].Service != feedApp || obs[0].Source != feedApp ||
		obs[0].Environment != "production" || obs[0].CredentialRef != "int_7f3a" {
		t.Errorf("observations after shutdown = %+v, %v", obs, err)
	}
	gaps, err := store.FeedGaps(ctx, "api", 10)
	if err != nil || len(gaps) != 1 || gaps[0].Reason != feed.GapCollectorStopped || !gaps[0].Open() {
		t.Errorf("gaps after shutdown = %+v, %v; the stop must stay visible", gaps, err)
	}
	for _, secret := range []string{"fm2_", "NW_PRIVATE_SENTINEL"} {
		if strings.Contains(logs.String(), secret) || strings.Contains(fmt.Sprintf("%+v", obs), secret) {
			t.Errorf("logs or observations hold %q", secret)
		}
	}
}

func eventuallyTrue(t *testing.T, what string, cond func() bool) {
	t.Helper()
	// A loaded machine running several packages at once can take more than
	// 10 s to store a few hundred observations; a pass never waits this long.
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
