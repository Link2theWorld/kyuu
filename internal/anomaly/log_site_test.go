package anomaly

import "testing"

func TestLogSites(t *testing.T) {
	const visitor, other, attacker = "203.0.113.1", "203.0.113.2", "198.51.100.1"
	for _, tc := range []struct {
		name     string
		answered [][2]string // site, source
		request  [2]string
		want     string
	}{
		{"nothing known", nil, [2]string{"shop.example.test", attacker}, "shop.example.test"},
		{"own site", [][2]string{{"shop.example.test", visitor}}, [2]string{"shop.example.test", attacker}, "shop.example.test"},
		{"guessed name", [][2]string{{"shop.example.test", attacker}}, [2]string{"vpn.example.test", attacker}, "shop.example.test"},
		{"no name in the log", nil, [2]string{"", attacker}, ""},
		{"another site of the owner, which the server only answers to this source",
			[][2]string{{"shop.example.test", visitor}, {"shop.example.test", other}, {"mail.example.test", attacker}, {"mail.example.test", attacker}},
			[2]string{"mail.example.test", attacker}, "shop.example.test"},
		{"another site of the owner, which this source asks for from two addresses",
			[][2]string{{"shop.example.test", visitor}, {"shop.example.test", other}, {"mail.example.test", "2001:db8:1:2::1"}, {"mail.example.test", "2001:db8:1:2::2"}},
			[2]string{"mail.example.test", "2001:db8:1:2::3"}, "shop.example.test"},
		{"second site of the server",
			[][2]string{{"shop.example.test", visitor}, {"shop.example.test", other}, {"blog.example.test", visitor}, {"blog.example.test", other}, {"shop.example.test", visitor}},
			[2]string{"blog.example.test", attacker}, "blog.example.test"},
	} {
		var sites logSites
		for _, a := range tc.answered {
			sites.answered(a[0], a[1])
		}
		if got := sites.siteOf(tc.request[0], tc.request[1]); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
