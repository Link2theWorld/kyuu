package core

import "testing"

func TestClientKey(t *testing.T) {
	for source, want := range map[string]string{
		"203.0.113.7":           "203.0.113.7",
		"::ffff:203.0.113.7":    "203.0.113.7",
		"2001:db8:1:2:3:4:5:6":  "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::":   "2001:db8:1:2::/64",
		"2001:db8:1:3::1":       "2001:db8:1:3::/64",
		"2001:db8:1:2::1%eth0":  "2001:db8:1:2::/64",
		"2001:db8:1:2::/64":     "2001:db8:1:2::/64",
		"unknown":               "unknown",
		"":                      "",
		"shop.example.test:443": "shop.example.test:443",
	} {
		if got := ClientKey(source); got != want {
			t.Errorf("%q: %q, want %q", source, got, want)
		}
	}
}
