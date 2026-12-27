package notifier

import "testing"

func TestCheckLoopbackGateway(t *testing.T) {
	tests := []struct {
		url string
		ok  bool
	}{
		{"http://127.0.0.1:8080", true},
		{"http://127.0.0.1:8080/gateway", true},
		{"http://[::1]:8080", true},
		{"https://127.0.0.1:8080", false},
		{"http://localhost:8080", false},
		{"http://10.0.0.1:8080", false},
		{"http://api.resend.com", false},
		{"http://user:pw@127.0.0.1:8080", false},
		{"http://127.0.0.1:8080?x=1", false},
		{"", false},
	}
	for _, tt := range tests {
		if err := checkLoopbackGateway(tt.url); (err == nil) != tt.ok {
			t.Errorf("checkLoopbackGateway(%q) = %v, want ok=%t", tt.url, err, tt.ok)
		}
	}
}
