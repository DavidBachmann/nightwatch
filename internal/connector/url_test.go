package connector

import (
	"strings"
	"testing"
)

func TestValidateGatewayURL(t *testing.T) {
	accept := []string{
		"http://sprite.internal/v1/gateway/openrouter/conn_abc",
		"http://sprite.internal/v1/gateway/openrouter/conn_abc/",
		"http://sprite.internal/v1/gateway/openrouter/conn_abc/api/v1",
		"http://sprite.internal/v1/gateway/anthropic/conn_1",
	}
	for _, raw := range accept {
		if err := ValidateGatewayURL(raw); err != nil {
			t.Errorf("ValidateGatewayURL(%q) = %v, want nil", raw, err)
		}
	}

	reject := []string{
		"",
		"https://sprite.internal/v1/gateway/openrouter/conn_abc",
		"http://sprite.internal:8080/v1/gateway/openrouter/conn_abc",
		"http://sprite.internal.evil.example/v1/gateway/openrouter/conn_abc",
		"http://evil.example/v1/gateway/openrouter/conn_abc",
		"https://openrouter.ai/api/v1",
		"http://sprite.internal/v1/gateway/",
		"http://sprite.internal/v1/gateway/openrouter",
		"http://sprite.internal/v1/gateway/list",
		"http://sprite.internal/v1/gateway//conn_abc",
		"http://sprite.internal/v1/gateway/openrouter/../../admin",
		"http://sprite.internal/v1/gateway/openrouter/%2e%2e/x",
		"http://sprite.internal/v2/gateway/openrouter/conn_abc",
		"http://user:secret@sprite.internal/v1/gateway/openrouter/conn_abc",
		"http://sprite.internal/v1/gateway/openrouter/conn_abc?key=1",
		"http://sprite.internal/v1/gateway/openrouter/conn_abc#x",
		"sprite.internal/v1/gateway/openrouter/conn_abc",
		"/v1/gateway/openrouter/conn_abc",
		"http:sprite.internal/v1/gateway/openrouter/conn_abc",
	}
	for _, raw := range reject {
		if err := ValidateGatewayURL(raw); err == nil {
			t.Errorf("ValidateGatewayURL(%q) = nil, want an error", raw)
		}
	}
}

func TestValidateGatewayURLHidesPassword(t *testing.T) {
	err := ValidateGatewayURL("http://user:hunter2@sprite.internal/v1/gateway/a/b")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
	err = ValidateGatewayURL("http://user:hun%zzter2@sprite.internal/")
	if err == nil || strings.Contains(err.Error(), "hun") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidateBaseURL(t *testing.T) {
	gw := "http://sprite.internal/v1/gateway/openrouter/conn_abc"
	tests := []struct {
		raw  string
		mode Mode
		ok   bool
	}{
		{gw, ModeGateway, true},
		{"https://openrouter.ai/api/v1", ModeGateway, false},
		{"https://openrouter.ai/api/v1", ModeDev, true},
		{"https://api.anthropic.com", ModeDev, true},
		{"http://openrouter.ai/api/v1", ModeDev, false},
		{gw, ModeDev, false},
		{"https://sprite.internal/v1/gateway/openrouter/conn_abc", ModeDev, false},
		{"https://key@openrouter.ai/api/v1", ModeDev, false},
		{gw, Mode(7), false},
	}
	for _, tt := range tests {
		err := ValidateBaseURL(tt.raw, tt.mode)
		if (err == nil) != tt.ok {
			t.Errorf("ValidateBaseURL(%q, %v) = %v, want ok=%v", tt.raw, tt.mode, err, tt.ok)
		}
	}
}
