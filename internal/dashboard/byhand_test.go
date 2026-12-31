package dashboard

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/shtest"
)

// Whoever isolates a server must be able to come back: nothing is done for a login whose packets come from another address
// than SSH names, and what is done ends by itself.
func TestIsolationLetsItsPersonBackIn(t *testing.T) {
	const machine = `ip() { echo "x dev kyuutest0 src y"; }
cat() { echo "$LINK"; }
tty() { echo /dev/pts/0; }
sudo() { echo "RUN $*"; }
`
	for name, c := range map[string]struct{ ssh, link, accepts string }{
		"direct":    {"203.0.113.9 50000 198.51.100.7 22", "1", "ip saddr 203.0.113.9 accept;"},
		"IPv6":      {"2001:db8:5::9 50000 2001:db8::7 22", "1", "ip6 saddr 2001:db8:5::9/64 accept;"},
		"WireGuard": {"10.8.0.1 50000 10.8.0.2 22", "65534", ""},
		"tunnel":    {"127.0.0.1 50000 127.0.0.1 22", "772", ""},
		"unknown":   {"203.0.113.9 50000 198.51.100.7 22", "", ""},
		"sudo -i":   {"", "1", ""},
	} {
		cmd := shtest.Command(t.Context(), t, "sh", machine+isolateCommand)
		cmd.Env = append(cmd.Environ(), "SSH_CONNECTION="+c.ssh, "LINK="+c.link)
		raw, err := cmd.CombinedOutput()
		out := string(raw)
		if err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		if ran := strings.Contains(out, "RUN "); ran != (c.accepts != "") || ran == strings.Contains(out, "Nothing was changed.") {
			t.Errorf("%s:\n%s", name, out)
		} else if ran && (!strings.Contains(out, c.accepts) || !strings.Contains(out, "ipv4 timeout 5m, ipv6 timeout 5m") || strings.Count(out, "@active drop;") != 2 || strings.Count(out, "drop;") != 2) {
			t.Errorf("%s: it does not end by itself, or shuts the person out:\n%s", name, out)
		}
	}
}
