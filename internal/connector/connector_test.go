package connector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	connectedJSON = `{
  "query": "openrouter",
  "match": "connected",
  "next_step": "Call it at gateway_base_url.",
  "connector": {
    "provider": "openrouter",
    "display_name": "OpenRouter",
    "auth_kind": "api_key",
    "upstream_host": "openrouter.ai",
    "setup_url": "https://sprites.dev/connectors/openrouter",
    "gateway_base_url": "http://sprite.internal/v1/gateway/openrouter/conn_abc",
    "default_scopes": [],
    "usage_snippet": "curl http://sprite.internal/v1/gateway/openrouter/conn_abc/api/v1/models"
  }
}`
	restrictedJSON = `{
  "query": "anthropic",
  "match": "restricted",
  "next_step": "Tell the user and wait.",
  "connector": {
    "provider": "anthropic",
    "display_name": "Anthropic",
    "manage_url": "https://sprites.dev/connectors/conn_xyz",
    "access_reason": "label nightwatch-investigator is missing"
  }
}`
	availableJSON = `{
  "query": "resend",
  "match": "available",
  "next_step": "Ask a person to connect Resend.",
  "connector": {"provider": "resend", "setup_url": "https://sprites.dev/connectors/new/resend"}
}`
	noneJSON = `{
  "query": "openrouter",
  "match": "none",
  "next_step": "Set up a Custom API connector for the host."
}`
	ambiguousJSON = `{
  "query": "openrouter",
  "match": "connected",
  "next_step": "Several accounts match.",
  "connector": {"provider": "openrouter", "gateway_base_url": "http://sprite.internal/v1/gateway/openrouter/conn_a"},
  "candidates": [
    {"provider": "openrouter", "display_name": "OpenRouter team", "gateway_base_url": "http://sprite.internal/v1/gateway/openrouter/conn_a"},
    {"provider": "openrouter", "display_name": "OpenRouter personal", "gateway_base_url": "http://sprite.internal/v1/gateway/openrouter/conn_b"}
  ]
}`
	// slackJSON is the form of a real answer: the candidates are services
	// that a person could set up.
	slackJSON = `{
  "query": "slack_bot",
  "match": "connected",
  "connector": {"provider": "slack_bot", "display_name": "Example", "gateway_base_url": "http://sprite.internal/v1/gateway/slack_bot/conn_s"},
  "candidates": [
    {"match": "available", "connector": {"provider": "slack_bot", "display_name": "Slack (Bot)"}},
    {"match": "available", "connector": {"provider": "slack", "display_name": "Slack (User)"}},
    {"match": "available", "connector": {"provider": "discord", "display_name": "Discord"}}
  ]
}`
)

func runnerReturning(out string, gotArgs *[]string) CommandRunner {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		if gotArgs != nil {
			*gotArgs = append([]string{name}, args...)
		}
		return []byte(out), nil
	}
}

func TestSpriteEnvParsesEachMatch(t *testing.T) {
	tests := []struct {
		name  string
		out   string
		check func(t *testing.T, l Lookup)
	}{
		{"connected", connectedJSON, func(t *testing.T, l Lookup) {
			if l.Match != MatchConnected {
				t.Errorf("match = %q", l.Match)
			}
			if l.Connector.GatewayBaseURL != "http://sprite.internal/v1/gateway/openrouter/conn_abc" {
				t.Errorf("gateway_base_url = %q", l.Connector.GatewayBaseURL)
			}
			if l.Connector.UpstreamHost != "openrouter.ai" || l.Connector.AuthKind != "api_key" {
				t.Errorf("connector = %+v", l.Connector)
			}
			if len(l.Connector.UsageSnippet) == 0 {
				t.Error("usage_snippet is missing")
			}
		}},
		{"restricted", restrictedJSON, func(t *testing.T, l Lookup) {
			if l.Match != MatchRestricted {
				t.Errorf("match = %q", l.Match)
			}
			if l.Connector.ManageURL == "" || l.Connector.AccessReason == "" {
				t.Errorf("connector = %+v", l.Connector)
			}
		}},
		{"available", availableJSON, func(t *testing.T, l Lookup) {
			if l.Match != MatchAvailable || l.Connector.SetupURL == "" {
				t.Errorf("lookup = %+v", l)
			}
		}},
		{"none", noneJSON, func(t *testing.T, l Lookup) {
			if l.Match != MatchNone || l.NextStep == "" {
				t.Errorf("lookup = %+v", l)
			}
		}},
		{"candidates", ambiguousJSON, func(t *testing.T, l Lookup) {
			if len(l.Candidates) != 2 || l.Candidates[1].DisplayName != "OpenRouter personal" {
				t.Errorf("candidates = %+v", l.Candidates)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var args []string
			l, err := SpriteEnv{Run: runnerReturning(tt.out, &args)}.Find(context.Background(), "openrouter")
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(args, " "); got != "sprite-env connectors find openrouter" {
				t.Errorf("command = %q", got)
			}
			tt.check(t, l)
		})
	}
}

func TestSpriteEnvRejectsBadOutput(t *testing.T) {
	for name, out := range map[string]string{
		"not json":   "connectors: unknown command",
		"no match":   `{"query": "x"}`,
		"wrong type": `{"match": "connected", "connector": []}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := (SpriteEnv{Run: runnerReturning(out, nil)}).Find(context.Background(), "x"); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestSpriteEnvRejectsFlagQuery(t *testing.T) {
	ran := false
	run := func(context.Context, string, ...string) ([]byte, error) {
		ran = true
		return []byte(connectedJSON), nil
	}
	if _, err := (SpriteEnv{Run: run}).Find(context.Background(), "--help"); err == nil || ran {
		t.Fatalf("err = %v, ran = %v; a query that looks like a flag must not run", err, ran)
	}
}

func TestSpriteEnvTimeout(t *testing.T) {
	blocking := func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		<-ctx.Done()
		return nil, fmt.Errorf("killed: %w", ctx.Err())
	}
	_, err := SpriteEnv{Run: blocking, Timeout: 20 * time.Millisecond}.Find(context.Background(), "openrouter")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestRequireConnected(t *testing.T) {
	ctx := context.Background()

	t.Run("connected", func(t *testing.T) {
		got, err := RequireConnected(ctx, SpriteEnv{Run: runnerReturning(connectedJSON, nil)}, "openrouter")
		if err != nil {
			t.Fatal(err)
		}
		if got != "http://sprite.internal/v1/gateway/openrouter/conn_abc" {
			t.Errorf("base URL = %q", got)
		}
	})

	t.Run("restricted names reason and manage URL", func(t *testing.T) {
		_, err := RequireConnected(ctx, SpriteEnv{Run: runnerReturning(restrictedJSON, nil)}, "anthropic")
		var nc *NotConnectedError
		if !errors.As(err, &nc) || nc.Match != MatchRestricted {
			t.Fatalf("err = %v, want a restricted NotConnectedError", err)
		}
		want := "connector anthropic is restricted for this Sprite: label nightwatch-investigator is missing; " +
			"change its access policy at https://sprites.dev/connectors/conn_xyz"
		if !strings.HasPrefix(err.Error(), want) {
			t.Errorf("error = %q\nwant prefix %q", err, want)
		}
	})

	t.Run("available names setup URL", func(t *testing.T) {
		_, err := RequireConnected(ctx, SpriteEnv{Run: runnerReturning(availableJSON, nil)}, "resend")
		if err == nil || !strings.Contains(err.Error(), "set it up at https://sprites.dev/connectors/new/resend") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("none names next step", func(t *testing.T) {
		_, err := RequireConnected(ctx, SpriteEnv{Run: runnerReturning(noneJSON, nil)}, "openrouter")
		if err == nil || !strings.Contains(err.Error(), "Set up a Custom API connector") ||
			!strings.Contains(err.Error(), "check the connector name in the config") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("ambiguous", func(t *testing.T) {
		_, err := RequireConnected(ctx, SpriteEnv{Run: runnerReturning(ambiguousJSON, nil)}, "openrouter")
		if !errors.Is(err, ErrAmbiguous) || !strings.Contains(err.Error(), "OpenRouter personal") {
			t.Fatalf("err = %v, want ErrAmbiguous naming the candidates", err)
		}
	})

	t.Run("candidates that nobody has set up", func(t *testing.T) {
		base, err := RequireConnected(ctx, SpriteEnv{Run: runnerReturning(slackJSON, nil)}, "slack_bot")
		if err != nil || base != "http://sprite.internal/v1/gateway/slack_bot/conn_s" {
			t.Fatalf("base = %q, err = %v", base, err)
		}
		second := strings.Replace(slackJSON, `{"match": "available", "connector": {"provider": "slack", "display_name": "Slack (User)"}}`,
			`{"match": "connected", "connector": {"provider": "slack_bot", "display_name": "Second team", "gateway_base_url": "http://sprite.internal/v1/gateway/slack_bot/conn_t"}}`, 1)
		if _, err := RequireConnected(ctx, SpriteEnv{Run: runnerReturning(second, nil)}, "slack_bot"); !errors.Is(err, ErrAmbiguous) || !strings.Contains(err.Error(), "Second team") {
			t.Fatalf("err = %v, want ErrAmbiguous naming the second workspace", err)
		}
	})

	t.Run("connected without gateway URL", func(t *testing.T) {
		out := `{"query": "fly", "match": "connected", "connector": {"provider": "fly"}}`
		if _, err := RequireConnected(ctx, SpriteEnv{Run: runnerReturning(out, nil)}, "fly"); err == nil {
			t.Fatal("want an error")
		}
	})

	t.Run("empty query", func(t *testing.T) {
		if _, err := RequireConnected(ctx, Static{GatewayBaseURL: "x"}, " "); err == nil {
			t.Fatal("want an error")
		}
	})

	t.Run("static", func(t *testing.T) {
		got, err := RequireConnected(ctx, Static{GatewayBaseURL: "http://sprite.internal/v1/gateway/anthropic/conn_1"}, "anthropic")
		if err != nil || got != "http://sprite.internal/v1/gateway/anthropic/conn_1" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

// The test binary stands in for sprite-env when this variable is set, so the
// real exec path runs without the platform.
const fakeSpriteEnvVar = "NIGHTWATCH_TEST_FAKE_SPRITE_ENV"

func TestMain(m *testing.M) {
	switch os.Getenv(fakeSpriteEnvVar) {
	case "":
		os.Exit(m.Run())
	case "connected":
		fmt.Print(connectedJSON)
		os.Exit(0)
	case "fail":
		fmt.Fprint(os.Stderr, "connectors: gateway unreachable")
		os.Exit(3)
	case "hang":
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(2)
}

func TestExecRunner(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("success", func(t *testing.T) {
		t.Setenv(fakeSpriteEnvVar, "connected")
		l, err := SpriteEnv{Command: self}.Find(context.Background(), "openrouter")
		if err != nil {
			t.Fatal(err)
		}
		if l.Match != MatchConnected {
			t.Errorf("match = %q", l.Match)
		}
	})

	t.Run("failure keeps stderr", func(t *testing.T) {
		t.Setenv(fakeSpriteEnvVar, "fail")
		_, err := SpriteEnv{Command: self}.Find(context.Background(), "openrouter")
		if err == nil || !strings.Contains(err.Error(), "gateway unreachable") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("timeout kills the command", func(t *testing.T) {
		t.Setenv(fakeSpriteEnvVar, "hang")
		start := time.Now()
		_, err := SpriteEnv{Command: self, Timeout: 200 * time.Millisecond}.Find(context.Background(), "openrouter")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want deadline exceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Errorf("lookup took %v after a 200ms timeout", elapsed)
		}
	})
}

func TestCapWriter(t *testing.T) {
	w := &capWriter{max: 4}
	for _, s := range []string{"ab", "cd", "ef"} {
		if n, err := w.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if w.buf.String() != "abcd" || !w.overflow {
		t.Errorf("buf = %q, overflow = %v", w.buf.String(), w.overflow)
	}
}
