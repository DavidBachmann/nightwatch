package observe

import "testing"

func TestMayHoldValue(t *testing.T) {
	for _, tt := range []struct {
		route, like string
		want        bool
	}{
		{"/v1/guests", "/v1/guest", false},
		{"/v1/items/:id", "/v1/items/:itemId", false},
		{"/v1/items/{id}", "/v1/items/:itemId", false},
		{"/v1/customers/export", "/v1/customers/:id", true},
		{"/v1/customers/export", "/v1/customer/export", false},
		{"/v1/customers/acme", "/v1/guests", true},
		{"/v1/acme/guests", "/v1/:tenant/guests", true},
		{"/v1/acme/orders", "/v1/:tenant/guests", true},
		{"", "/v1/guests", true},
	} {
		if got := MayHoldValue(tt.route, tt.like); got != tt.want {
			t.Errorf("MayHoldValue(%q, %q) = %t, want %t", tt.route, tt.like, got, tt.want)
		}
	}
}
