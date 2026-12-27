package app

import "testing"

// In auto mode only an address that the person wrote is blocked without a question.
func TestPersonNamesAddress(t *testing.T) {
	for _, c := range []struct {
		message, address string
		want             bool
	}{
		{"把 203.0.113.77 在 web1 上封 6 个小时", "203.0.113.77", true},
		{"block 2001:DB8::7.", "2001:db8::7", true},
		{"封掉203.0.113.0/24这个网段", "203.0.113.0/24", true},
		{"封掉 203.0.113.177", "203.0.113.17", false},
		{"把攻击者封掉", "203.0.113.77", false},
		{"把攻击者封掉", "", false},
	} {
		if got := names(c.message, c.address); got != c.want {
			t.Errorf("names(%q, %q) = %t, want %t", c.message, c.address, got, c.want)
		}
	}
}
