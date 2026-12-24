package app

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"crypto/tls"

	"github.com/Link2theWorld/kyuu/internal/target"
)

// quietL0 is an outside view that never touches the network: ports in open answer, ports in closed
// refuse, all others give no answer. Names have no address.
func quietL0(open, closed []int) *target.L0Collector {
	has := func(list []int, port int) bool {
		for _, p := range list {
			if p == port {
				return true
			}
		}
		return false
	}
	c := target.NewL0Collector()
	c.TCP = target.TCPProberFunc(func(_ context.Context, _ string, port int) (target.TCPProbeResult, error) {
		if !has(open, port) && !has(closed, port) {
			return target.TCPProbeResult{}, errors.New("i/o timeout")
		}
		return target.TCPProbeResult{Open: has(open, port)}, nil
	})
	c.TLS = target.TLSDialerFunc(func(context.Context, string, string) (*tls.ConnectionState, error) {
		return nil, errors.New("no tls")
	})
	c.HTTP = target.HTTPDoerFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("no http") })
	c.DNS = noNames{}
	return c
}

type noNames struct{}

var errNoName = &net.DNSError{Err: "no such host", Name: "web.example.com", IsNotFound: true}

func (noNames) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) { return nil, errNoName }
func (noNames) LookupCNAME(context.Context, string) (string, error)        { return "", errNoName }
func (noNames) LookupNS(context.Context, string) ([]*net.NS, error)        { return nil, errNoName }
func (noNames) LookupMX(context.Context, string) ([]*net.MX, error)        { return nil, errNoName }
func (noNames) LookupTXT(context.Context, string) ([]string, error)        { return nil, errNoName }

// A mission that could not look at the target says so and fails. It used to print
// "Ranked findings · 0 detected" and exit 0.
func TestDefendFailsWhenTheTargetWasNotRead(t *testing.T) {
	refused := target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{}, errors.New("dial tcp 192.0.2.10:22: connect: connection refused")
	})
	missing := filepath.Join(t.TempDir(), "missing")
	for name, tc := range map[string]struct {
		opts DefendOptions
		want string
	}{
		"wrong key path":            {DefendOptions{Target: "root@192.0.2.10", SSHKeyPath: missing, L0Collector: quietL0([]int{22}, nil)}, missing},
		"wrong directory":           {DefendOptions{Target: missing}, missing},
		"directory without a host":  {DefendOptions{Target: t.TempDir()}, "no host data"},
		"login refused":             {DefendOptions{Target: "root@192.0.2.10", SSHRunner: refused, L0Collector: quietL0([]int{22}, nil)}, "connection refused"},
		"name without an address":   {DefendOptions{Target: "web.example.com", L0Collector: quietL0(nil, nil)}, "no such host"},
		"address without an answer": {DefendOptions{Target: "192.0.2.10", L0Collector: quietL0(nil, nil)}, "no answer"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			tc.opts.StateDir = t.TempDir()
			_, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "pass", Stdout: &out, Stderr: &out}, tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one with %q", err, tc.want)
			}
			if _, code := ClassifyCLIError(err, ExitRuntimeError); code == ExitOK {
				t.Errorf("exit code %d", code)
			}
			if s := out.String(); strings.Contains(s, "0 detected") || strings.Contains(s, "100/100") || s != "" && !strings.Contains(s, tc.want) {
				t.Errorf("output does not say what was not read:\n%s", s)
			}
		})
	}
}

// A host that refuses connections was looked at: nothing is open.
func TestDefendSucceedsWhenEveryPortIsClosed(t *testing.T) {
	var out bytes.Buffer
	_, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "pass", Stdout: &out, Stderr: &out},
		DefendOptions{Target: "192.0.2.10", StateDir: t.TempDir(), L0Collector: quietL0(nil, []int{22, 80, 443})})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "0 detected") {
		t.Errorf("output:\n%s", out.String())
	}
}

// Parts of a host that could not be read are listed, and the rest still counts.
func TestDefendListsWhatWasNotRead(t *testing.T) {
	runner := target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stdout: `===KYUU_META===
host=h
collector=2
os_id=ubuntu
os_version=24.04
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      511          0.0.0.0:22      0.0.0.0:*     users:(("sshd",pid=70,fd=6))
===KYUU_SECTION:firewall===
unread|nft list ruleset|Operation not permitted (you must be root)
===KYUU_END===
`}, nil
	})
	var out bytes.Buffer
	res, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "pass", Stdout: &out, Stderr: &out},
		DefendOptions{Target: "root@192.0.2.10", StateDir: t.TempDir(), SSHRunner: runner, L0Collector: quietL0([]int{22}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	want := "firewall: needs root (nft list ruleset)"
	if len(res.Report.Unread) != 1 || res.Report.Unread[0].Part != want || !strings.Contains(out.String(), want) {
		t.Errorf("unread %q, output:\n%s", res.Report.Unread, out.String())
	}
}
