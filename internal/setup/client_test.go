package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

func TestSpritesClientHeadersAndErrors(t *testing.T) {
	var seen []*http.Request
	var bodies []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		switch r.URL.Path {
		case "/v1/oauth/connections/fly":
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"connection": {"id": "conn_7"}}`)
		case "/v1/tokens":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error": "forbidden", "message": "token sprites-org-token-for-tests lacks mint rights"}`)
		case "/v1/sprites/gone":
			w.WriteHeader(http.StatusNotFound)
		case "/v1/oauth/connections/conn_7":
			io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusTeapot)
			io.WriteString(w, `a body with secret-looking text`)
		}
	})
	c := &SpritesClient{HTTP: clientFor(hostTransport{"api.sprites.dev": h}), Token: testSpritesToken}
	ctx := context.Background()

	id, err := c.CreateFlyConnection(ctx, FlyConnectionRequest{Token: "FlyV1 fm2_org", Labels: []string{LabelInvestigator}, Host: "acme-evidence.internal", Port: 8080})
	if err != nil || id != "conn_7" {
		t.Fatalf("CreateFlyConnection = %q, %v", id, err)
	}
	if v := seen[0].Header.Get("Sprites-Api-Version"); v != "" {
		t.Errorf("the Fly connection route got the version header %q", v)
	}
	var body map[string]any
	json.Unmarshal([]byte(bodies[0]), &body)
	want := `{"access_policy":{"sprite_labels":["nightwatch-investigator"]},"destinations":[{"host":"acme-evidence.internal","ports":[8080]}],"token":"FlyV1 fm2_org"}`
	if got, _ := json.Marshal(body); string(got) != want {
		t.Errorf("body = %s\nwant   %s", got, want)
	}

	_, err = c.CreateToken(ctx, TokenRequest{Description: "x", TTL: 60})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 403 || err.Error() != "POST /tokens answered HTTP 403 (error code forbidden)" {
		t.Errorf("CreateToken error = %v", err)
	}
	if seen[1].Header.Get("Sprites-Api-Version") != SpritesAPIVersion || seen[1].Header.Get("Authorization") != "Bearer "+testSpritesToken {
		t.Errorf("headers = %v", seen[1].Header)
	}

	if _, ok, err := c.Sprite(ctx, "gone"); ok || err != nil {
		t.Errorf("Sprite(gone) = %v, %v", ok, err)
	}
	if err := c.AddLabels(ctx, "teapot", []string{"x"}); err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "HTTP 418") {
		t.Errorf("AddLabels error = %v", err)
	}
	if err := c.SetConnectionLabels(ctx, "conn_7", []string{LabelNotifier}); err != nil {
		t.Fatal(err)
	}
	last := seen[len(seen)-1]
	if last.Method != http.MethodPatch || bodies[len(bodies)-1] != `{"access_policy":{"sprite_labels":["nightwatch-notifier"]}}` {
		t.Errorf("PATCH = %s %s", last.Method, bodies[len(bodies)-1])
	}

	// Formatting a token or a connection request never shows the secret.
	for _, v := range []any{Token{ID: "tok_1", Value: "child-secret"}, FlyConnectionRequest{Token: "FlyV1 secret"}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if s := fmt.Sprintf(format, v); strings.Contains(s, "secret") {
				t.Errorf("%s of %T shows the secret: %s", format, v, s)
			}
		}
	}
}

func TestSpritesClientEgressPolicy(t *testing.T) {
	var seen []*http.Request
	var bodies []string
	answers := map[string]string{
		"/v1/sprites/set/policy/network":     `{"rules":[{"domain":"*","action":"deny"}]}`,
		"/v1/sprites/none/policy/network":    `{"rules":null}`,
		"/v1/sprites/unknown/policy/network": `{"policy":{"rules":[]}}`,
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		a, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, a)
	})
	c := &SpritesClient{HTTP: clientFor(hostTransport{"api.sprites.dev": h}), Token: testSpritesToken}
	ctx := context.Background()

	rules, err := c.EgressPolicy(ctx, "set")
	if err != nil || len(rules) != 1 || rules[0]["domain"] != "*" {
		t.Errorf("EgressPolicy(set) = %v, %v", rules, err)
	}
	if rules, err := c.EgressPolicy(ctx, "none"); err != nil || len(rules) != 0 {
		t.Errorf("EgressPolicy(none) = %v, %v", rules, err)
	}
	if _, err := c.EgressPolicy(ctx, "unknown"); err == nil || !strings.Contains(err.Error(), "no rules field") {
		t.Errorf("EgressPolicy(unknown) error = %v", err)
	}
	var apiErr *APIError
	if _, err := c.EgressPolicy(ctx, "gone"); !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Errorf("EgressPolicy(gone) error = %v", err)
	}

	if err := c.SetEgressPolicy(ctx, "set", []doctor.EgressRule{{"domain": "sprite.internal", "action": "allow"}}); err != nil {
		t.Fatal(err)
	}
	last := seen[len(seen)-1]
	if last.Method != http.MethodPost || last.URL.Path != "/v1/sprites/set/policy/network" ||
		bodies[len(bodies)-1] != `{"rules":[{"action":"allow","domain":"sprite.internal"}]}` {
		t.Errorf("write = %s %s %s", last.Method, last.URL.Path, bodies[len(bodies)-1])
	}
	for _, r := range seen {
		if r.Header.Get("Sprites-Api-Version") != SpritesAPIVersion || r.Header.Get("Authorization") != "Bearer "+testSpritesToken {
			t.Errorf("%s %s headers = %v", r.Method, r.URL.Path, r.Header)
		}
	}
}

func TestSpritesClientTimeout(t *testing.T) {
	block := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	c := &SpritesClient{HTTP: clientFor(hostTransport{"api.sprites.dev": block}), Token: "t", Timeout: 20 * time.Millisecond}
	start := time.Now()
	_, err := c.Connections(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Errorf("err = %v after %s", err, time.Since(start))
	}
}

func TestErrorCode(t *testing.T) {
	for body, want := range map[string]string{
		`{"code": "service_start_timeout"}`:           "service_start_timeout",
		`{"error": "not found, sorry"}`:               "",
		`{"error_code": "quota_exceeded"}`:            "quota_exceeded",
		`not json`:                                    "",
		`{"code": "` + strings.Repeat("a", 65) + `"}`: "",
	} {
		if got := errorCode([]byte(body)); got != want {
			t.Errorf("errorCode(%s) = %q, want %q", body, got, want)
		}
	}
}

func TestPerMillion(t *testing.T) {
	for in, want := range map[string]float64{"0.000004": 4, "0.00002": 20, "0.0000001": 0.1, "0.00000002": 0.02, "0": 0} {
		if got, err := perMillion(in); err != nil || got != want {
			t.Errorf("perMillion(%s) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"-1", "", "free", "1e"} {
		if _, err := perMillion(in); err == nil {
			t.Errorf("perMillion(%q) accepted", in)
		}
	}
}

func TestTestPageClient(t *testing.T) {
	w := &fakeDetector{token: func() string { return "operator-token-for-tests" }}
	var slept []time.Duration
	c := &TestPageClient{HTTP: clientFor(hostTransport{"detector.test": w}), Base: "http://detector.test/", Token: "operator-token-for-tests",
		Sleep: func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }}
	tp, err := c.Send(context.Background())
	if err != nil || tp.DeliveryID != 7 || tp.Status != "pending" {
		t.Fatalf("Send = %+v, %v", tp, err)
	}
	tp, err = c.Wait(context.Background(), tp.DeliveryID, time.Minute)
	if err != nil || tp.Status != "accepted" || tp.ProviderRef != "re_receipt_1" || len(slept) != 1 {
		t.Errorf("Wait = %+v, %v, slept %v", tp, err, slept)
	}
	if tp.Receipt() != "resend accepted the test page (delivery 7, receipt re_receipt_1)" {
		t.Errorf("Receipt = %q", tp.Receipt())
	}

	c.Token = "wrong"
	if _, err := c.Send(context.Background()); err == nil || !strings.Contains(err.Error(), "refused the operator token") {
		t.Errorf("Send with a wrong token = %v", err)
	}
	noRoute := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"error":"not found"}`)
	})
	c = &TestPageClient{HTTP: clientFor(hostTransport{"detector.test": noRoute}), Base: "http://detector.test", Token: "t"}
	if _, err := c.Send(context.Background()); err == nil || !strings.Contains(err.Error(), "has no test page route yet") {
		t.Errorf("Send to an old detector = %v", err)
	}
	failed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"delivery_id": 3, "status": "failed", "attempts": 10}`)
	})
	c = &TestPageClient{HTTP: clientFor(hostTransport{"detector.test": failed}), Base: "http://detector.test", Token: "t"}
	if _, err := c.Wait(context.Background(), 3, time.Minute); err == nil || !strings.Contains(err.Error(), "failed after 10 attempts") {
		t.Errorf("Wait on a failed page = %v", err)
	}
	pending := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"delivery_id": 3, "status": "pending", "attempts": 2}`)
	})
	c = &TestPageClient{HTTP: clientFor(hostTransport{"detector.test": pending}), Base: "http://detector.test", Token: "t",
		Sleep: func(ctx context.Context, d time.Duration) error { <-ctx.Done(); return ctx.Err() }}
	if _, err := c.Wait(context.Background(), 3, 30*time.Millisecond); err == nil || !strings.Contains(err.Error(), "no delivery receipt within 30ms") {
		t.Errorf("Wait past the deadline = %v", err)
	}
}
