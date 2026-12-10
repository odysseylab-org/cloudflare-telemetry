package model

import "testing"

func TestNormalizeRayID(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"8F12AB34CD56EF78-IAD", "8f12ab34cd56ef78"},
		{"  8f12ab34cd56ef78-SJC  ", "8f12ab34cd56ef78"},
		{"8f12ab34cd56ef78", "8f12ab34cd56ef78"},
		{"-LEADING", "-leading"},
	}
	for _, tc := range cases {
		if got := NormalizeRayID(tc.in); got != tc.want {
			t.Errorf("NormalizeRayID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalizeHTTPHost(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"example.com", "example.com"},
		{"EXAMPLE.COM", "example.com"},
		{"example.com:443", "example.com"},
		{"example.com:80", "example.com"},
		{"EXAMPLE.COM.:80", "example.com"},
		{"  Static.Example.COM.:443  ", "static.example.com"},
		{"example.com.", "example.com"},
		{"example.com:8443", "example.com:8443"},
		{"EXAMPLE.COM.:8443", "example.com:8443"},
		{"[::1]:443", "::1"},
		{"[::1]:80", "::1"},
		{"[2001:DB8::1]:8443", "[2001:db8::1]:8443"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{":443", ""},
		{"...", ""},
	}
	for _, tc := range cases {
		if got := CanonicalizeHTTPHost(tc.in); got != tc.want {
			t.Errorf("CanonicalizeHTTPHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
