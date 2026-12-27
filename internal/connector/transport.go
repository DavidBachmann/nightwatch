package connector

import "net/http"

// WithoutProxy returns a transport for calls to the connector gateway. The
// gateway is the Sprite's own bridge, so a proxy from HTTP_PROXY must never
// see these requests. Nil means a copy of http.DefaultTransport. An
// *http.Transport is copied with its proxy removed. Any other RoundTripper is
// returned as it is, and its owner must keep proxies out.
func WithoutProxy(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = &http.Transport{}
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			rt = dt
		}
	}
	t, ok := rt.(*http.Transport)
	if !ok {
		return rt
	}
	t = t.Clone()
	t.Proxy = nil
	return t
}
