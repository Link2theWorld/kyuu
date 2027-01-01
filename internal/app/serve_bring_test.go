package app

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

func TestReadsTheSSHSettingsOfThePerson(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for name, text := range map[string]string{
		"config": "Include conf.d/*\nHost web-1 \"db 1\" db-1 *.example.com !old # mine\nhost=eu\n\tHostName = 203.0.113.9\nHost *\n  User me\nMatch host x\n",
		// It includes itself.
		"conf.d/work": "Host lyon web-1\nInclude conf.d/work\nHost -oProxyCommand=x $(id) a;b\n",
	} {
		file := filepath.Join(home, ".ssh", name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := sshNames(filepath.Join(home, ".ssh", "config")), []string{"lyon", "web-1", "db-1", "eu"}; !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}

	key := filepath.Join(home, ".ssh", "work")
	if err := os.WriteFile(key, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		settings map[string][]string
		want     dashboard.FoundServer
		skip     bool
	}{
		{"plain", map[string][]string{"hostname": {"203.0.113.9"}, "user": {"root"}, "port": {"2222"}, "identityfile": {"~/.ssh/work"}},
			dashboard.FoundServer{Name: "plain", Host: "203.0.113.9", Port: 2222, Login: "root", KeyFile: key}, false},
		{"usual-keys", map[string][]string{"hostname": {"Web.Example.com"}, "user": {"me"}, "port": {"22"}, "identityfile": {"~/.ssh/work", "~/.ssh/id_rsa"}, "proxyjump": {"none"}},
			dashboard.FoundServer{Name: "usual-keys", Host: "web.example.com", Port: 22, Login: "me"}, false},
		{"jump", map[string][]string{"hostname": {"10.0.0.8"}, "user": {"me"}, "proxyjump": {"gate"}},
			dashboard.FoundServer{Name: "jump", Host: "10.0.0.8", Port: 22, Login: "me", No: "jump"}, false},
		{"option", map[string][]string{"hostname": {"-oProxyCommand=x"}, "user": {"me"}},
			dashboard.FoundServer{Name: "option", Host: "-oproxycommand=x", Port: 22, Login: "me", No: "address"}, false},
		{"login", map[string][]string{"hostname": {"203.0.113.9"}, "user": {"$(id)"}},
			dashboard.FoundServer{Name: "login", Host: "203.0.113.9", Port: 22, Login: "$(id)", No: "address"}, false},
		{"code", map[string][]string{"hostname": {"GitHub.com"}, "user": {"me"}}, dashboard.FoundServer{}, true},
		{"git", map[string][]string{"hostname": {"203.0.113.9"}, "user": {"git"}}, dashboard.FoundServer{}, true},
	} {
		got, ok := findServer(tc.name, tc.settings)
		if ok == tc.skip || ok && got != tc.want {
			t.Errorf("%s: %+v %v, want %+v", tc.name, got, ok, tc.want)
		}
	}
}

// What comes from the ignoreip of a fail2ban is never blocked again, so a wide network must not come along.
func TestTakesOverWhatFail2banNeverBlocks(t *testing.T) {
	known := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	for address, want := range map[string]dashboard.NeverBlocked{
		"198.51.100.7":       {Address: "198.51.100.7"},
		"198.51.100.9/28":    {Address: "198.51.100.0/28"},
		"office.example.com": {Address: "office.example.com", No: "name"},
		"198.0.0.0/8":        {Address: "198.0.0.0/8", No: "wide"},
		"2600::/16":          {Address: "2600::/16", No: "wide"},
		// Nothing to take over
		"0.0.0.0/0": {}, "127.0.0.1/8": {}, "::1": {}, "10.0.0.0/8": {}, "203.0.113.5": {}, "-x; reboot": {}, "": {},
	} {
		got, ok := neverBlocked(address, known)
		if ok != (want.Address != "") || ok && (got.Address != want.Address || got.No != want.No) {
			t.Errorf("%q: %+v %v, want %+v", address, got, ok, want)
		}
	}
}
