package dashboard

import (
	"slices"
	"testing"
)

func TestNamesGoUnderTheirMainDomain(t *testing.T) {
	names := []string{"www.example.org", "a.b.example.org", "example.org.", "_acme-challenge.www.example.org", "x._domainkey.example.org",
		"shop.example.co.uk", "me.github.io", "you.github.io", "dev.team.example.net", "localhost"}
	got := homeSites(names, []string{"team.example.net", "empty.example"})
	want := []HomeSite{
		{ID: "empty.example"}, {ID: "example.co.uk", Below: []string{"shop.example.co.uk"}}, {ID: "example.org", Below: []string{"a.b.example.org", "www.example.org"}},
		{ID: "me.github.io"}, {ID: "team.example.net", Below: []string{"dev.team.example.net"}}, {ID: "you.github.io"},
	}
	if !slices.EqualFunc(got, want, func(a, b HomeSite) bool { return a.ID == b.ID && slices.Equal(a.Below, b.Below) }) {
		t.Errorf("sites = %+v", got)
	}
}

func TestProviderOfAServer(t *testing.T) {
	for name, want := range map[string]string{"az-7": "azure", "att9": "att", "bwg-3": "bandwagon", "搬瓦工 2": "bandwagon", "my-racknerd2": "racknerd", "ppf-2": "ppflight", "ppfx": "", "plaza": "", "matt": "", "web-1": ""} {
		if got := providerIn(name); got != want {
			t.Errorf("providerIn(%q) = %q, want %q", name, got, want)
		}
	}
	for host, want := range map[string]string{"7.113.0.203.bc.googleusercontent.com.": "gcp", "VPS-7.DMIT.com": "dmit", "203-0-113-7-host.colocrossing.com": "", "notdmit.com": ""} {
		if got := providerAt([]string{host}); got != want {
			t.Errorf("providerAt(%q) = %q, want %q", host, got, want)
		}
	}
}
