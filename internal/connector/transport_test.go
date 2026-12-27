package connector

import (
	"net/http"
	"net/url"
	"testing"
)

func TestWithoutProxy(t *testing.T) {
	proxy := func(*http.Request) (*url.URL, error) { return url.Parse("http://proxy.example:3128") }
	own := &http.Transport{Proxy: proxy, MaxIdleConns: 7}

	got, ok := WithoutProxy(own).(*http.Transport)
	if !ok || got.Proxy != nil || got.MaxIdleConns != 7 {
		t.Fatalf("WithoutProxy(transport) = %#v", got)
	}
	if own.Proxy == nil {
		t.Error("WithoutProxy must not change the caller's transport")
	}

	def, ok := WithoutProxy(nil).(*http.Transport)
	if !ok || def.Proxy != nil || def == http.DefaultTransport {
		t.Fatalf("WithoutProxy(nil) = %#v, want a copy of the default transport without a proxy", def)
	}

	custom := roundTripper(func(*http.Request) (*http.Response, error) { return nil, nil })
	if WithoutProxy(custom) == nil {
		t.Error("a custom RoundTripper must come back")
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
