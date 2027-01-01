package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"crypto/tls"

	"github.com/Link2theWorld/kyuu/internal/core"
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
			_, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "passphrase", Stdout: &out, Stderr: &out}, tc.opts)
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
	_, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "passphrase", Stdout: &out, Stderr: &out},
		DefendOptions{Target: "192.0.2.10", StateDir: t.TempDir(), L0Collector: quietL0(nil, []int{22, 80, 443})})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "0 detected") {
		t.Errorf("output:\n%s", out.String())
	}
}

// Without a login, KYUU sees a host from the outside only. The stored results say so too.
func TestDefendStoresThatItSawTheOutsideOnly(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t)
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	res, err := RunDefend(context.Background(), partialAuditGlobals(cfgPath, &out), DefendOptions{Target: "192.0.2.30", L0Collector: quietL0([]int{22}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	want := []core.UnreadPart{{TargetID: res.Report.Target.TargetID, Part: target.UnreadInside}}
	if got := storedCoverage(t, &cfg).Unread; !reflect.DeepEqual(got, want) || !reflect.DeepEqual(res.Report.Unread, want) {
		t.Errorf("stored %q, reported %q", got, res.Report.Unread)
	}
	if strings.Count(out.String(), want[0].Part) != 1 {
		t.Errorf("output:\n%s", out.String())
	}
}

// Parts of a host that could not be read are listed, and the rest still counts.
func TestDefendListsWhatWasNotRead(t *testing.T) {
	runner := target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stdout: `===KYUU_META===
host=h
collector=3
kernel=6.8.0-45-generic
os_id=ubuntu
os_version=24.04
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      511          0.0.0.0:22      0.0.0.0:*     users:(("sshd",pid=70,fd=6))
===KYUU_SECTION:firewall===
unread|nft list ruleset|Operation not permitted (you must be root)
===KYUU_SECTION:app_files===
===KYUU_END===
`}, nil
	})
	var out bytes.Buffer
	res, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "passphrase", Stdout: &out, Stderr: &out},
		DefendOptions{Target: "root@192.0.2.10", StateDir: t.TempDir(), SSHRunner: runner, L0Collector: quietL0([]int{22}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	want := "firewall: needs root (nft list ruleset)"
	if len(res.Report.Unread) != 1 || res.Report.Unread[0].Part != want || !strings.Contains(out.String(), want) {
		t.Errorf("unread %q, output:\n%s", res.Report.Unread, out.String())
	}
}

// A search for intruders that saw no processes and no connections says so.
func TestHuntListsWhatTheSnapshotDidNotRead(t *testing.T) {
	runner := target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
		script, err := io.ReadAll(req.Stdin)
		if err != nil {
			return target.SSHExecResult{}, err
		}
		if strings.Contains(string(script), "KYUU_FORENSIC") {
			return target.SSHExecResult{Stdout: "===KYUU_FORENSIC:meta===\nhostname=h\n===KYUU_FORENSIC:meta_end===\n"}, nil
		}
		return target.SSHExecResult{Stdout: "===KYUU_META===\nhost=h\ncollector=3\nkernel=6.8.0-45-generic\nos_id=ubuntu\n===KYUU_SECTION:app_files===\n===KYUU_END===\n"}, nil
	})
	for _, mode := range []string{"hunt", "ir"} {
		var out bytes.Buffer
		res, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "passphrase", Stdout: &out, Stderr: &out},
			DefendOptions{Target: "root@192.0.2.10", Mode: mode, StateDir: t.TempDir(), SSHRunner: runner, L0Collector: quietL0([]int{22}, nil)})
		if err != nil {
			t.Fatal(err)
		}
		var parts []string
		for _, u := range res.Report.Unread {
			parts = append(parts, u.Part)
			if u.TargetID != res.Report.Target.TargetID || !strings.Contains(out.String(), "   - "+u.Part+"\n") {
				t.Errorf("%s: %+v, output:\n%s", mode, u, out.String())
			}
		}
		if want := []string{"processes: no output", "connections: no output", "login log: no output"}; !slices.Equal(parts, want) {
			t.Errorf("%s: unread %q, want %q", mode, parts, want)
		}
	}
}

// The ID and the address of a server in kyuu.yaml stand for its login there. A mission used to look at such an
// address from the outside only, and a server that was down counted as one without findings.
func TestDefendLogsInToAServerOfKyuuYaml(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t,
		core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "192.0.2.10", SSHUser: "reader", SSHPort: 2222},
		core.TargetConfig{ID: "nat-1", Type: core.TargetTypeSSH, Host: "192.0.2.20", SSHPort: 2201},
		core.TargetConfig{ID: "nat-2", Type: core.TargetTypeSSH, Host: "192.0.2.20", SSHPort: 2202})
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)

	for _, tc := range []struct {
		raw, id, login string
		port           int
	}{
		{"web", "web", "reader@192.0.2.10", 2222},
		{"192.0.2.10", "web", "reader@192.0.2.10", 2222},
		{"admin@192.0.2.10:2222", "web", "admin@192.0.2.10", 2222},
		{"ssh://192.0.2.10:2222", "web", "reader@192.0.2.10", 2222},
		{"nat-2", "nat-2", "kyuu-ro@192.0.2.20", 2202},
		{"admin@192.0.2.20:2201", "nat-1", "admin@192.0.2.20", 2201},
	} {
		for _, down := range []bool{false, true} {
			var out bytes.Buffer
			g.Stdout = &out
			login, port := "", 0
			runner := target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
				login, port = req.User+"@"+req.Host, req.Port
				if down {
					return target.SSHExecResult{}, errors.New("no route to host")
				}
				return target.SSHExecResult{Stdout: `===KYUU_META===
host=h
collector=3
kernel=6.8.0-45-generic
os_id=ubuntu
os_version=24.04
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      511          0.0.0.0:22      0.0.0.0:*     users:(("sshd",pid=70,fd=6))
===KYUU_END===
`}, nil
			})
			outside := quietL0([]int{tc.port}, nil)
			if down {
				outside = quietL0(nil, nil)
			}
			res, err := RunDefend(context.Background(), g, DefendOptions{Target: tc.raw, SSHRunner: runner, L0Collector: outside})
			if res == nil {
				t.Fatalf("%s: %v", tc.raw, err)
			}
			if got := res.Report.Target.TargetID; got != tc.id || login != tc.login || port != tc.port {
				t.Errorf("%s: target %s, login %s port %d; want %s, %s port %d", tc.raw, got, login, port, tc.id, tc.login, tc.port)
			}
			if down != (err != nil) || down != strings.Contains(out.String(), "no route to host") {
				t.Errorf("%s, down %t: error %v, output:\n%s", tc.raw, down, err, out.String())
			}
			login, port = "", 0
			if _, err := RunForensicsCapture(context.Background(), g, ForensicsCaptureOptions{Target: tc.raw, SSHRunner: runner}); err == nil || login != tc.login || port != tc.port {
				t.Errorf("a capture of %s, down %t: login %s port %d, error %v", tc.raw, down, login, port, err)
			}
		}
	}

	_, err := RunDefend(context.Background(), g, DefendOptions{Target: "192.0.2.20"})
	if err == nil || !strings.Contains(err.Error(), "nat-1 and nat-2") {
		t.Errorf("an address of two servers: %v", err)
	}

	// Any other address is looked at from the outside, and the summary says that this is all.
	var out bytes.Buffer
	g.Stdout = &out
	if _, err := RunDefend(context.Background(), g, DefendOptions{Target: "192.0.2.30", L0Collector: quietL0([]int{22}, nil)}); err != nil {
		t.Fatal(err)
	}
	requireText(t, "the summary", out.String(), "Not checked", "inside the host: needs a login")
}
