package urlutil

import "testing"

func TestCanonicalHostNormalization(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{raw: "https://Example.COM:443/path", want: "example.com"},
		{raw: "http://EXAMPLE.com:80/login", want: "example.com"},
		{raw: "https://api.example.com:8443/v1", want: "api.example.com:8443"},
		{raw: "example.com:443", want: "example.com"},
		{raw: "example.com:80", want: "example.com"},
		{raw: "http://[::1]:8443/status", want: "[::1]:8443"},
		{raw: "https://[::1]:443/status", want: "[::1]"},
		{raw: "", want: ""},
	}
	for _, tc := range cases {
		if got := CanonicalHost(tc.raw); got != tc.want {
			t.Errorf("CanonicalHost(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
