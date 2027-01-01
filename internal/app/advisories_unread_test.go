package app

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/target"
)

// Nobody looked up the packages of this server. An audit that finds no hole says so, and a hole that is gone is fixed
// all the same.
func TestAuditNamesSoftwareThatNobodyLookedUp(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	write("network/listening_sockets.txt", "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	curl := func(version string) {
		write("var/lib/dpkg/status", "Package: curl\nStatus: install ok installed\nVersion: "+version+"\n")
	}
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-1", Type: core.TargetTypeLocal, LocalRoot: dir})
	savePartialAuditConfig(t, cfgPath, &cfg)
	audit := func(want string) {
		t.Helper()
		var out bytes.Buffer
		g := partialAuditGlobals(cfgPath, &out)
		g.Now = later
		rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(rep.Unread, core.UnreadPart{TargetID: "web-1", Part: want}) || !strings.Contains(out.String(), "Not read · web-1 · "+want) {
			t.Errorf("unread %q, want %q, output:\n%s", rep.Unread, want, out.String())
		}
	}

	curl("7.88.1-10+deb12u4")
	audit("advisories: not compared with those for Debian 12 yet, run kyuu intel sync --inventory")
	if s := statusOf(t, &cfg, "web-1", "nday.vuln_package"); s != core.StatusNew {
		t.Errorf("a hole that KYUU knows itself is %q", s)
	}
	curl("7.88.1-10+deb12u8")
	write("srv/api/package.json", `{"name":"api","dependencies":{"left-pad":"1.3.0"}}`)
	write("srv/api/node_modules/left-pad/package.json", `{"name":"left-pad","version":"1.3.0"}`)
	audit("advisories: not compared with those for Debian 12, npm yet, run kyuu intel sync --inventory")
	if s := statusOf(t, &cfg, "web-1", "nday.vuln_package"); s != core.StatusFixed {
		t.Errorf("after the update it is %q", s)
	}
}

func TestDefendNamesSoftwareThatNobodyLookedUp(t *testing.T) {
	runner := target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stdout: `===KYUU_META===
host=h
collector=3
kernel=5.14.0-70.el9.x86_64
os_id=centos
os_version=9
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      511          0.0.0.0:22      0.0.0.0:*     users:(("sshd",pid=70,fd=6))
===KYUU_SECTION:packages===
manager=rpm os_id=centos os_version=9
openssl	1:3.0.7-24.el9	x86_64	openssl-3.0.7-24.el9.src.rpm	(none)	CentOS
===KYUU_SECTION:app_files===
===KYUU_END===
`}, nil
	})
	res, err := RunDefend(context.Background(), GlobalOptions{NoLLM: true, NoColor: true, Passphrase: "passphrase", Stdout: io.Discard, Stderr: io.Discard},
		DefendOptions{Target: "root@192.0.2.10", StateDir: t.TempDir(), SSHRunner: runner, L0Collector: quietL0([]int{22}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Report.Unread; len(got) != 1 || got[0].Part != "advisories: none for CentOS 9" {
		t.Errorf("unread %q", got)
	}
}
