package containment

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fakeIptables records every invocation (tab-separated argv) and answers like a host with empty KYUU chains.
const fakeIptables = `#!/bin/sh
name=${0##*/}
{
    printf '%s' "$name"
    for a in "$@"; do printf '\t%s' "$a"; done
    printf '\n'
} >>"$FAKE_LOG"
if [ "$name" = ip6tables ] && [ "${FAKE_V6:-1}" != 1 ]; then
    exit 1
fi
if [ -n "${FAKE_FAIL_MATCH:-}" ]; then
    case "$*" in *"$FAKE_FAIL_MATCH"*) exit 1 ;; esac
fi
verb='' chain='' next=''
for a in "$@"; do
    if [ -n "$verb" ] && [ -n "$chain" ] && [ -z "$next" ]; then next=$a; fi
    if [ -n "$verb" ] && [ -z "$chain" ]; then chain=$a; fi
    if [ -z "$verb" ]; then
        case "$a" in -L | -C | -D | -N | -F | -X | -I | -A) verb=$a ;; esac
    fi
done
case "$verb" in
    -L)
        case "$chain" in
            INPUT | OUTPUT) exit 0 ;;
            DOCKER-USER) [ "${FAKE_DOCKER_USER:-0}" = 1 ] && exit 0; exit 1 ;;
        esac
        if [ -f "$FAKE_DIR/$name-$chain.txt" ]; then
            cat "$FAKE_DIR/$name-$chain.txt"
        fi
        exit 0
        ;;
    -C) exit 1 ;;
    -D)
        case "$next" in -j) exit 1 ;; esac
        exit 0
        ;;
esac
exit 0
`

type scriptEnv struct {
	SSHClient  string
	DockerUser bool
	NoV6       bool
	FailMatch  string
	Listings   map[string]string // "iptables-KYUU-IN" -> `iptables -n -L KYUU-IN` output
	NoTestBin  bool
}

type scriptRun struct {
	Receipt EnforceReceipt
	Stdout  string
	Calls   [][]string
	Err     error
}

func enforceScriptPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "scripts", "kyuu-enforce.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("kyuu-enforce.sh: %v", err)
	}
	return p
}

// enforceShells returns the POSIX shells to run kyuu-enforce.sh under. The test never runs as root, so the
// script cannot reach a real firewall: it refuses to start without root unless KYUU_ENFORCE_TEST_BIN is set.
func enforceShells(t *testing.T) []string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("kyuu-enforce.sh script tests must not run as root")
	}
	var shells []string
	for _, name := range []string{"sh", "dash"} {
		if p, err := exec.LookPath(name); err == nil {
			shells = append(shells, p)
		} else if name == "sh" {
			t.Skip("no sh in PATH")
		} else {
			t.Logf("dash not found; running under sh only")
		}
	}
	return shells
}

func runEnforceScript(t *testing.T, shell, request string, env scriptEnv) scriptRun {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	data := filepath.Join(dir, "data")
	for _, d := range []string{bin, data} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(fakeIptables), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range env.Listings {
		if err := os.WriteFile(filepath.Join(data, name+".txt"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(dir, "calls.log")
	vars := []string{
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"FAKE_LOG=" + logPath,
		"FAKE_DIR=" + data,
	}
	if !env.NoTestBin {
		vars = append(vars, "KYUU_ENFORCE_TEST_BIN="+bin)
	}
	if env.SSHClient != "" {
		vars = append(vars, "SSH_CLIENT="+env.SSHClient)
	}
	if env.DockerUser {
		vars = append(vars, "FAKE_DOCKER_USER=1")
	}
	if env.NoV6 {
		vars = append(vars, "FAKE_V6=0")
	}
	if env.FailMatch != "" {
		vars = append(vars, "FAKE_FAIL_MATCH="+env.FailMatch)
	}
	cmd := exec.Command(shell, enforceScriptPath(t))
	cmd.Env = vars
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(request)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	run := scriptRun{Stdout: stdout.String()}
	rc, err := ParseEnforceReceipt(stdout.String())
	if err != nil {
		t.Fatalf("%s: no receipt (run err %v): %v\nstdout:\n%s\nstderr:\n%s", filepath.Base(shell), runErr, err, stdout.String(), stderr.String())
	}
	run.Receipt = rc
	run.Err = runErr
	raw, _ := os.ReadFile(logPath)
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if line != "" {
			run.Calls = append(run.Calls, strings.Split(line, "\t"))
		}
	}
	return run
}

// ruleAdds returns the recorded commands that add a tagged rule to a KYUU chain.
func ruleAdds(calls [][]string) [][]string {
	var out [][]string
	for _, c := range calls {
		if len(c) > 3 && (c[2] == "-A" || c[2] == "-I") && strings.HasPrefix(c[3], "KYUU-") {
			out = append(out, c)
		}
	}
	return out
}

func hasCall(calls [][]string, want ...string) bool {
	for _, c := range calls {
		if reflect.DeepEqual(c, want) {
			return true
		}
	}
	return false
}

func renderReq(t *testing.T, req EnforceRequest) string {
	t.Helper()
	body, err := req.Render()
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return body
}

func TestEnforceScriptApplyMatchesHostRuleCommands(t *testing.T) {
	expires := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	cases := []struct {
		name string
		req  EnforceRequest
		env  scriptEnv
		ssh  string
		fams []int
	}{
		{
			name: "restrict port with docker and ssh client",
			req: EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 11434,
				Allow: []string{"198.51.100.0/24", "2001:db8:1::/48"}, Expires: expires},
			env:  scriptEnv{SSHClient: "203.0.113.9 50022 2222", DockerUser: true},
			ssh:  "203.0.113.9",
			fams: []int{4, 6},
		},
		{
			name: "restrict port ipv4 only",
			req:  EnforceRequest{Op: EnforceRenew, ID: "enf_0123456789ac", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 6274, Expires: expires},
			env:  scriptEnv{NoV6: true},
			fams: []int{4},
		},
		{
			name: "oob egress with exceptions",
			req: EnforceRequest{Op: EnforceApply, ID: "enf_00000000000a", Kind: ActionBlockOOBEgress,
				Domains: []string{"oob.example.com"}, Suffixes: []string{"tunnel.example.net"}, Except: []string{"ok.tunnel.example.net"}, Expires: expires},
			env:  scriptEnv{SSHClient: "2001:db8::9 50022 22", DockerUser: true},
			fams: []int{4, 6},
		},
		{
			name: "block ipv4 source",
			req:  EnforceRequest{Op: EnforceApply, ID: "enf_00000000000b", Kind: ActionBlockSource, Src: "203.0.113.7", Expires: expires},
			env:  scriptEnv{SSHClient: "198.51.100.20 50022 22", DockerUser: true},
			fams: []int{4, 6},
		},
		{
			name: "block ipv6 network",
			req:  EnforceRequest{Op: EnforceApply, ID: "enf_00000000000c", Kind: ActionBlockSource, Src: "2001:db8:5::/48", Expires: expires},
			env:  scriptEnv{SSHClient: "198.51.100.20 50022 22"},
			fams: []int{4, 6},
		},
	}
	for _, shell := range enforceShells(t) {
		for _, tc := range cases {
			t.Run(filepath.Base(shell)+"/"+tc.name, func(t *testing.T) {
				run := runEnforceScript(t, shell, renderReq(t, tc.req), tc.env)
				if !run.Receipt.OK() || run.Err != nil {
					t.Fatalf("receipt %+v err %v", run.Receipt, run.Err)
				}
				docker := map[int]bool{}
				if tc.env.DockerUser {
					docker = map[int]bool{4: true, 6: true}
				}
				want, err := HostRuleCommands(tc.req, tc.ssh, tc.fams, docker)
				if err != nil {
					t.Fatalf("HostRuleCommands: %v", err)
				}
				got := ruleAdds(run.Calls)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("script rules differ from HostRuleCommands\n got: %q\nwant: %q", got, want)
				}
				if run.Receipt.Rules != len(want) || run.Receipt.ID != tc.req.ID || run.Receipt.Op != string(tc.req.Op) {
					t.Fatalf("receipt %+v, want %d rules", run.Receipt, len(want))
				}
				if run.Receipt.Expires != enforceTime(expires) {
					t.Fatalf("receipt expires %q", run.Receipt.Expires)
				}
				if !hasCall(run.Calls, "iptables", "-w", "-I", "INPUT", "1", "-j", "KYUU-IN") ||
					!hasCall(run.Calls, "iptables", "-w", "-I", "OUTPUT", "1", "-j", "KYUU-OUT") {
					t.Fatalf("jumps into KYUU chains not installed: %q", run.Calls)
				}
				if tc.env.DockerUser != hasCall(run.Calls, "iptables", "-w", "-I", "DOCKER-USER", "1", "-j", "KYUU-FWD") {
					t.Fatalf("DOCKER-USER jump presence mismatch (docker=%v)", tc.env.DockerUser)
				}
				for _, c := range run.Calls {
					if len(c) > 3 && (c[2] == "-A" || c[2] == "-I") && !strings.HasPrefix(c[3], "KYUU-") {
						if !(len(c) == 7 && c[4] == "1" && c[5] == "-j" && strings.HasPrefix(c[6], "KYUU-")) {
							t.Fatalf("script touched a chain it does not own: %q", c)
						}
					}
				}
			})
		}
	}
}

func TestEnforceScriptRollbackListOff(t *testing.T) {
	listing := "Chain KYUU-IN (1 references)\n" +
		"num  target     prot opt source               destination\n" +
		"1    DROP       all  --  203.0.113.7          0.0.0.0/0            /* kyuu-enf_00000000000b */ TIME to 2026-12-10T08:00:00\n" +
		"2    RETURN     tcp  --  127.0.0.0/8          0.0.0.0/0            tcp dpt:11434 /* kyuu-enf_0123456789ab */ TIME to 2026-12-10T08:00:00\n" +
		"3    DROP       all  --  198.51.100.66        0.0.0.0/0            /* kyuu-enf_00000000000b */ TIME to 2026-12-10T08:00:00\n" +
		"4    DROP       tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:11434 /* kyuu-enf_0123456789ab */ TIME to 2026-12-10T08:00:00\n"
	env := scriptEnv{NoV6: true, Listings: map[string]string{"iptables-KYUU-IN": listing}}
	for _, shell := range enforceShells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			run := runEnforceScript(t, shell, renderReq(t, EnforceRequest{Op: EnforceRollback, ID: "enf_00000000000b"}), env)
			if !run.Receipt.OK() || run.Receipt.Rules != 2 {
				t.Fatalf("rollback receipt %+v", run.Receipt)
			}
			var dels []string
			for _, c := range run.Calls {
				if len(c) == 5 && c[2] == "-D" {
					dels = append(dels, c[3]+" "+c[4])
				}
			}
			if !reflect.DeepEqual(dels, []string{"KYUU-IN 3", "KYUU-IN 1"}) {
				t.Fatalf("rollback must delete only its own rules, highest line first: %q", dels)
			}

			run = runEnforceScript(t, shell, renderReq(t, EnforceRequest{Op: EnforceList}), env)
			want := map[string]int{"enf_00000000000b": 2, "enf_0123456789ab": 2}
			if !run.Receipt.OK() || !reflect.DeepEqual(run.Receipt.Active, want) {
				t.Fatalf("list receipt %+v", run.Receipt)
			}

			run = runEnforceScript(t, shell, renderReq(t, EnforceRequest{Op: EnforceOff}), scriptEnv{DockerUser: true})
			if !run.Receipt.OK() || run.Receipt.Families != "4,6" {
				t.Fatalf("off receipt %+v", run.Receipt)
			}
			for _, bin := range []string{"iptables", "ip6tables"} {
				for _, pair := range [][2]string{{"INPUT", "KYUU-IN"}, {"OUTPUT", "KYUU-OUT"}, {"DOCKER-USER", "KYUU-FWD"}} {
					if !hasCall(run.Calls, bin, "-w", "-D", pair[0], "-j", pair[1]) {
						t.Fatalf("off did not remove %s jump %s -> %s", bin, pair[0], pair[1])
					}
				}
				for _, chain := range []string{"KYUU-IN", "KYUU-OUT", "KYUU-FWD"} {
					if !hasCall(run.Calls, bin, "-w", "-F", chain) || !hasCall(run.Calls, bin, "-w", "-X", chain) {
						t.Fatalf("off did not flush and delete %s %s", bin, chain)
					}
				}
			}
			for _, c := range run.Calls {
				if len(c) > 3 && (c[2] == "-F" || c[2] == "-X") && !strings.HasPrefix(c[3], "KYUU-") {
					t.Fatalf("off touched a chain it does not own: %q", c)
				}
			}
		})
	}
}

func TestEnforceScriptFailedApplyRollsBackItsRules(t *testing.T) {
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	req := EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionBlockOOBEgress, Domains: []string{"oob.example.com"}, Expires: expires}
	for _, shell := range enforceShells(t) {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			run := runEnforceScript(t, shell, renderReq(t, req), scriptEnv{NoV6: true, FailMatch: "--hex-string |00000f|oob.example.com"})
			if run.Receipt.OK() || run.Receipt.Error != "iptables_failed" || run.Err == nil {
				t.Fatalf("receipt %+v", run.Receipt)
			}
			lists := 0
			for _, c := range run.Calls {
				if len(c) == 6 && c[3] == "-L" && c[5] == "--line-numbers" {
					lists++
				}
			}
			if lists != 6 {
				t.Fatalf("expected the rules of the failed action to be looked up before and after the failure, got %d listings", lists)
			}
		})
	}
}

func TestEnforceScriptRejectsInvalidAndProtectedRequests(t *testing.T) {
	exp := time.Now().UTC().Add(2 * time.Hour).Format("2006-01-02T15:04:05Z")
	past := time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05Z")
	far := time.Now().UTC().Add(8 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	head := "KYUU-ENFORCE/1\n"
	port := func(p string) string {
		return head + "op=apply\nid=enf_0123456789ab\nkind=restrict_service_port\nproto=tcp\nport=" + p + "\nexpires=" + exp + "\nend\n"
	}
	src := func(s string) string {
		return head + "op=apply\nid=enf_0123456789ab\nkind=block_source\nsrc=" + s + "\nexpires=" + exp + "\nend\n"
	}
	domain := func(d string) string {
		return head + "op=apply\nid=enf_0123456789ab\nkind=block_oob_egress\ndomain=" + d + "\nexpires=" + exp + "\nend\n"
	}
	ssh := "198.51.100.20 50022 2222"
	cases := []struct {
		name, request, sshClient, wantErr string
		noTestBin                         bool
	}{
		{"not root", head + "op=list\nend\n", "", "not_root", true},
		{"bad header", "KYUU-ENFORCE/2\nop=list\nend\n", "", "bad_header", false},
		{"no end", head + "op=list\n", "", "no_end", false},
		{"unknown key", head + "op=list\ncmd=reboot\nend\n", "", "unknown_key", false},
		{"bad op", head + "op=flush\nend\n", "", "invalid_op", false},
		{"duplicate op", head + "op=list\nop=off\nend\n", "", "duplicate_op", false},
		{"missing op", head + "end\n", "", "missing_op", false},
		{"bad id", head + "op=rollback\nid=enf_xyz;reboot\nend\n", "", "invalid_id", false},
		{"field on list", head + "op=list\nid=enf_0123456789ab\nend\n", "", "unexpected_field", false},
		{"port zero", port("0"), ssh, "invalid_port", false},
		{"port overflow", port("70000"), ssh, "invalid_port", false},
		{"port 22", port("22"), ssh, "ssh_port", false},
		{"ssh session port", port("2222"), ssh, "ssh_port", false},
		{"unparsable ssh client", port("11434"), "not-an-ip 1 2", "ssh_client_unparsed", false},
		{"uppercase domain", domain("OOB.example.com"), ssh, "invalid_domain", false},
		{"injected domain", domain("oob.example.com;reboot"), ssh, "invalid_domain", false},
		{"spaced domain", domain("oob.example.com -j ACCEPT"), ssh, "invalid_domain", false},
		{"single label", domain("localhost"), ssh, "invalid_domain", false},
		{"loopback source", src("127.0.0.1"), ssh, "protected_range", false},
		{"link-local v6 source", src("fe80::1"), ssh, "protected_range", false},
		{"ipv4-mapped umbrella v6 ::fffe:0:0/95", src("::fffe:0:0/95"), ssh, "protected_range", false},
		{"ipv4-mapped v6 ::ffff:0:0/96", src("::ffff:0:0/96"), ssh, "protected_range", false},
		{"nat64 well-known 64:ff9b::/96", src("64:ff9b::/96"), ssh, "protected_range", false},
		{"nat64 local 64:ff9b:1::/48", src("64:ff9b:1::/48"), ssh, "protected_range", false},
		{"ipv4-compatible v6 ::/96", src("::/96"), ssh, "protected_range", false},
		{"ssh client source", src("198.51.100.20"), ssh, "ssh_client", false},
		{"network with ssh client", src("198.51.100.0/24"), ssh, "ssh_client", false},
		{"too broad v4", src("192.0.0.0/7"), ssh, "too_broad", false},
		{"too broad v6", src("2001::/16"), ssh, "too_broad", false},
		{"host bits set", src("203.0.113.7/24"), ssh, "invalid_src", false},
		{"bad source", src("203.0.113.256"), ssh, "invalid_src", false},
		{"expired", head + "op=apply\nid=enf_0123456789ab\nkind=block_source\nsrc=203.0.113.7\nexpires=" + past + "\nend\n", ssh, "expired", false},
		{"too far", head + "op=apply\nid=enf_0123456789ab\nkind=block_source\nsrc=203.0.113.7\nexpires=" + far + "\nend\n", ssh, "expires_too_far", false},
		{"bad expiry", head + "op=apply\nid=enf_0123456789ab\nkind=block_source\nsrc=203.0.113.7\nexpires=2026-13-01T00:00:00Z\nend\n", ssh, "invalid_expires", false},
		{"kind field mix", head + "op=apply\nid=enf_0123456789ab\nkind=block_source\nsrc=203.0.113.7\nport=80\nexpires=" + exp + "\nend\n", ssh, "unexpected_field", false},
	}
	for _, shell := range enforceShells(t) {
		for _, tc := range cases {
			t.Run(filepath.Base(shell)+"/"+tc.name, func(t *testing.T) {
				run := runEnforceScript(t, shell, tc.request, scriptEnv{SSHClient: tc.sshClient, NoTestBin: tc.noTestBin})
				if run.Receipt.OK() || run.Receipt.Error != tc.wantErr || run.Err == nil {
					t.Fatalf("receipt %+v (err %v), want error %s", run.Receipt, run.Err, tc.wantErr)
				}
				if len(run.Calls) != 0 {
					t.Fatalf("rejected request reached iptables: %q", run.Calls)
				}
			})
		}
	}
	t.Run("extra arguments", func(t *testing.T) {
		shell := enforceShells(t)[0]
		cmd := exec.Command(shell, enforceScriptPath(t), "--flush")
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		cmd.Stdin = strings.NewReader(head + "op=list\nend\n")
		out, _ := cmd.Output()
		rc, err := ParseEnforceReceipt(string(out))
		if err != nil || rc.Error != "unexpected_args" {
			t.Fatalf("receipt %+v err %v", rc, err)
		}
	})
	t.Run("ipv6 family unavailable", func(t *testing.T) {
		shell := enforceShells(t)[0]
		run := runEnforceScript(t, shell, src("2001:db8:5::7"), scriptEnv{SSHClient: ssh, NoV6: true})
		if run.Receipt.Error != "family_unavailable" || len(ruleAdds(run.Calls)) != 0 {
			t.Fatalf("receipt %+v calls %q", run.Receipt, run.Calls)
		}
	})
}

const fakeNFT = `#!/bin/sh
{
    printf 'nft'
    for a in "$@"; do printf '\t%s' "$a"; done
    printf '\n'
} >>"$FAKE_LOG"
if [ "$1" = "list" ] && [ "$2" = "table" ] && [ "$3" = "inet" ] && [ "$4" = "kyuu" ]; then
    if [ -f "$FAKE_DIR/nft-kyuu.txt" ]; then
        cat "$FAKE_DIR/nft-kyuu.txt"
        exit 0
    fi
    exit 1
fi
if [ "$1" = "-c" ] && [ "$2" = "-f" ]; then
    [ "${FAKE_NFT_FAIL_SYNTAX:-0}" = 1 ] && exit 1
    cp "$3" "$FAKE_DIR/nft-checked.txt"
    exit 0
fi
if [ "$1" = "-f" ]; then
    if [ "$2" != "-" ] && [ "${FAKE_NFT_FAIL_COMMIT:-0}" = 1 ]; then
        exit 1
    fi
    if [ "$2" = "-" ]; then
        cat > "$FAKE_DIR/nft-restored.txt"
    else
        cp "$2" "$FAKE_DIR/nft-kyuu.txt"
    fi
    exit 0
fi
if [ "$1" = "delete" ] && [ "$2" = "table" ]; then
    rm -f "$FAKE_DIR/nft-kyuu.txt"
    exit 0
fi
exit 0
`

func TestEnforceScriptRateLimitInspectAndAtomicNFTables(t *testing.T) {
	expires := time.Now().UTC().Add(12 * time.Hour).Truncate(time.Second)

	t.Run("rate_limit_port matches HostRuleCommands on iptables", func(t *testing.T) {
		req := EnforceRequest{
			Op: EnforceApply, ID: "enf_1234567890ab", Kind: ActionRateLimitPort,
			Proto: "tcp", Port: 11434, RatePerSec: 20, Burst: 40,
			Allow: []string{"198.51.100.0/24"}, Expires: expires,
		}
		shell := enforceShells(t)[0]
		env := scriptEnv{SSHClient: "203.0.113.9 50022 2222", DockerUser: true}
		run := runEnforceScript(t, shell, renderReq(t, req), env)
		if !run.Receipt.OK() || run.Err != nil || run.Receipt.Backend != "iptables" {
			t.Fatalf("rate_limit_port receipt=%+v err=%v", run.Receipt, run.Err)
		}
		want, err := HostRuleCommands(req, "203.0.113.9", []int{4, 6}, map[int]bool{4: true, 6: true})
		if err != nil {
			t.Fatalf("HostRuleCommands: %v", err)
		}
		if got := ruleAdds(run.Calls); !reflect.DeepEqual(got, want) {
			t.Fatalf("rate_limit_port rules mismatch\n got: %q\nwant: %q", got, want)
		}
	})

	t.Run("rate_limit_port refuses SSH port", func(t *testing.T) {
		req := EnforceRequest{
			Op: EnforceApply, ID: "enf_1234567890ac", Kind: ActionRateLimitPort,
			Proto: "tcp", Port: 2222, RatePerSec: 10, Burst: 20, Expires: expires,
		}
		shell := enforceShells(t)[0]
		run := runEnforceScript(t, shell, renderReq(t, req), scriptEnv{SSHClient: "203.0.113.9 50022 2222"})
		if run.Receipt.OK() || run.Receipt.Error != "ssh_port" {
			t.Fatalf("expected ssh_port refusal, got %+v", run.Receipt)
		}
	})

	t.Run("iptables op=inspect returns structured rules", func(t *testing.T) {
		listing := "Chain KYUU-IN (1 references)\n" +
			"target     prot opt source               destination\n" +
			"DROP       all  --  203.0.113.7          0.0.0.0/0            /* kyuu-enf_00000000000b */ TIME to 2026-12-20T08:00:00\n"
		shell := enforceShells(t)[0]
		run := runEnforceScript(t, shell, renderReq(t, EnforceRequest{Op: EnforceInspect}),
			scriptEnv{NoV6: true, Listings: map[string]string{"iptables-KYUU-IN": listing}})
		if !run.Receipt.OK() || run.Receipt.Backend != "iptables" || len(run.Receipt.InspectRules) != 1 ||
			run.Receipt.InspectRules[0].ID != "enf_00000000000b" {
			t.Fatalf("inspect receipt=%+v", run.Receipt)
		}
	})

	t.Run("nftables atomic apply, inspect, rollback, syntax check and commit rollback", func(t *testing.T) {
		shell := enforceShells(t)[0]
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		data := filepath.Join(dir, "data")
		_ = os.MkdirAll(bin, 0o700)
		_ = os.MkdirAll(data, 0o700)
		if err := os.WriteFile(filepath.Join(bin, "nft"), []byte(fakeNFT), 0o700); err != nil {
			t.Fatal(err)
		}
		runNFT := func(request string, extraEnv ...string) (EnforceReceipt, [][]string, error) {
			logPath := filepath.Join(dir, "nft-calls.log")
			_ = os.Remove(logPath)
			cmd := exec.Command(shell, enforceScriptPath(t))
			cmd.Env = append([]string{
				"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
				"KYUU_ENFORCE_TEST_BIN=" + bin,
				"FAKE_LOG=" + logPath,
				"FAKE_DIR=" + data,
				"SSH_CLIENT=198.51.100.20 50022 2222",
			}, extraEnv...)
			cmd.Stdin = strings.NewReader(request)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			runErr := cmd.Run()
			rc, err := ParseEnforceReceipt(stdout.String())
			if err != nil {
				t.Fatalf("parse nft receipt: %v (runErr=%v)\nstdout:\n%s\nstderr:\n%s", err, runErr, stdout.String(), stderr.String())
			}
			var calls [][]string
			raw, _ := os.ReadFile(logPath)
			for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
				if line != "" {
					calls = append(calls, strings.Split(line, "\t"))
				}
			}
			return rc, calls, runErr
		}

		// 1. Apply block_source atomically via nftables.
		applyReq := renderReq(t, EnforceRequest{
			Op: EnforceApply, Backend: "nftables", ID: "enf_aaaa1111bbbb",
			Kind: ActionBlockSource, Src: "203.0.113.55", Expires: expires,
		})
		rc, calls, err := runNFT(applyReq)
		if err != nil || !rc.OK() || rc.Backend != "nftables" || rc.Rules != 4 {
			t.Fatalf("nft apply: rc=%+v err=%v", rc, err)
		}
		checked, _ := os.ReadFile(filepath.Join(data, "nft-checked.txt"))
		if !strings.Contains(string(checked), "kyuu-ssh-preserve") || !strings.Contains(string(checked), "203.0.113.55") {
			t.Fatalf("staged nft script missing SSH preservation or source rule:\n%s", string(checked))
		}
		// Verify nft -c -f ran before nft -f.
		checkIdx, commitIdx := -1, -1
		for i, c := range calls {
			if len(c) >= 3 && c[1] == "-c" && c[2] == "-f" {
				checkIdx = i
			}
			if len(c) >= 2 && c[1] == "-f" {
				commitIdx = i
			}
		}
		if checkIdx < 0 || commitIdx < 0 || checkIdx >= commitIdx {
			t.Fatalf("expected nft -c -f before nft -f, got calls=%q", calls)
		}

		// 2. Inspect returns active nftables rules.
		inspRC, _, err := runNFT(renderReq(t, EnforceRequest{Op: EnforceInspect, Backend: "nftables"}))
		if err != nil || !inspRC.OK() || inspRC.Backend != "nftables" || len(inspRC.InspectRules) != 4 {
			t.Fatalf("nft inspect: rc=%+v err=%v", inspRC, err)
		}

		// 3. Syntax error aborts before commit.
		badRC, badCalls, _ := runNFT(renderReq(t, EnforceRequest{
			Op: EnforceApply, Backend: "nftables", ID: "enf_cccc2222dddd",
			Kind: ActionRateLimitPort, Proto: "tcp", Port: 8080, RatePerSec: 15, Burst: 30, Expires: expires,
		}), "FAKE_NFT_FAIL_SYNTAX=1")
		if badRC.OK() || badRC.Error != "nft_syntax_failed" {
			t.Fatalf("expected nft_syntax_failed, got %+v", badRC)
		}
		for _, c := range badCalls {
			if len(c) >= 2 && c[1] == "-f" {
				t.Fatalf("commit ran after syntax error: %q", badCalls)
			}
		}

		// 4. Commit error restores previous snapshot.
		failRC, _, _ := runNFT(renderReq(t, EnforceRequest{
			Op: EnforceApply, Backend: "nftables", ID: "enf_cccc2222dddd",
			Kind: ActionRateLimitPort, Proto: "tcp", Port: 8080, RatePerSec: 15, Burst: 30, Expires: expires,
		}), "FAKE_NFT_FAIL_COMMIT=1")
		if failRC.OK() || failRC.Error != "nft_commit_failed" {
			t.Fatalf("expected nft_commit_failed, got %+v", failRC)
		}
		restored, _ := os.ReadFile(filepath.Join(data, "nft-restored.txt"))
		if !strings.Contains(string(restored), "203.0.113.55") {
			t.Fatalf("expected prior snapshot restored on commit failure, got:\n%s", string(restored))
		}

		// 5. Rollback & off succeed cleanly.
		rbRC, _, err := runNFT(renderReq(t, EnforceRequest{Op: EnforceRollback, Backend: "nftables", ID: "enf_aaaa1111bbbb"}))
		if err != nil || !rbRC.OK() {
			t.Fatalf("nft rollback: rc=%+v err=%v", rbRC, err)
		}
		offRC, _, err := runNFT(renderReq(t, EnforceRequest{Op: EnforceOff, Backend: "nftables"}))
		if err != nil || !offRC.OK() {
			t.Fatalf("nft off: rc=%+v err=%v", offRC, err)
		}
	})

	t.Run("nftables prunes expired rules, preserves retained dynamic sets, and mixed off clears both backends", func(t *testing.T) {
		for _, shell := range enforceShells(t) {
			t.Run(filepath.Base(shell), func(t *testing.T) {
				dir := t.TempDir()
				bin := filepath.Join(dir, "bin")
				data := filepath.Join(dir, "data")
				_ = os.MkdirAll(bin, 0o700)
				_ = os.MkdirAll(data, 0o700)
				if err := os.WriteFile(filepath.Join(bin, "nft"), []byte(fakeNFT), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(bin, "iptables"), []byte(fakeIptables), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(bin, "ip6tables"), []byte(fakeIptables), 0o700); err != nil {
					t.Fatal(err)
				}

				// Seed an existing nft table containing:
				// - an EXPIRED rate_limit rule (2020-01-01T00:00:00Z) + its set
				// - a LIVE rate_limit rule (expires in 12h) + its dynamic set with runtime elements
				// - a LIVE block_source rule (expires in 12h)
				liveExp := expires.UTC().Format("2006-01-02T15:04:05Z")
				seededTable := "table inet kyuu {\n" +
					"\tset k4_deadbeef0001 {\n" +
					"\t\ttype ipv4_addr\n" +
					"\t\tsize 65535\n" +
					"\t\tflags dynamic\n" +
					"\t}\n" +
					"\tset k4_111122223333 {\n" +
					"\t\ttype ipv4_addr\n" +
					"\t\tsize 65535\n" +
					"\t\tflags dynamic,timeout\n" +
					"\t\telements = {\n" +
					"\t\t\t203.0.113.10 limit rate over 20/second burst 40 packets\n" +
					"\t\t}\n" +
					"\t}\n" +
					"\tchain input {\n" +
					"\t\ttype filter hook input priority -5; policy accept;\n" +
					"\t\ttcp dport 9000 add @k4_deadbeef0001 { ip saddr limit rate over 5/second burst 10 packets } drop comment \"kyuu-enf_deadbeef0001|2020-01-01T00:00:00Z\"\n" +
					"\t\ttcp dport 8080 add @k4_111122223333 { ip saddr limit rate over 20/second burst 40 packets } drop comment \"kyuu-enf_111122223333|" + liveExp + "\"\n" +
					"\t\tip saddr 203.0.113.70 drop comment \"kyuu-enf_444455556666|" + liveExp + "\"\n" +
					"\t}\n" +
					"\tchain output {\n" +
					"\t\ttype filter hook output priority -5; policy accept;\n" +
					"\t}\n" +
					"\tchain forward {\n" +
					"\t\ttype filter hook forward priority -5; policy accept;\n" +
					"\t}\n" +
					"}\n"
				if err := os.WriteFile(filepath.Join(data, "nft-kyuu.txt"), []byte(seededTable), 0o600); err != nil {
					t.Fatal(err)
				}

				logPath := filepath.Join(dir, "mixed-calls.log")
				runMixed := func(request string) (EnforceReceipt, [][]string) {
					_ = os.Remove(logPath)
					cmd := exec.Command(shell, enforceScriptPath(t))
					cmd.Env = []string{
						"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
						"KYUU_ENFORCE_TEST_BIN=" + bin,
						"FAKE_LOG=" + logPath,
						"FAKE_DIR=" + data,
						"SSH_CLIENT=198.51.100.20 50022 2222",
					}
					cmd.Stdin = strings.NewReader(request)
					var stdout, stderr bytes.Buffer
					cmd.Stdout, cmd.Stderr = &stdout, &stderr
					runErr := cmd.Run()
					rc, err := ParseEnforceReceipt(stdout.String())
					if err != nil {
						t.Fatalf("parse receipt: %v (runErr=%v)\nstdout:\n%s\nstderr:\n%s", err, runErr, stdout.String(), stderr.String())
					}
					var calls [][]string
					raw, _ := os.ReadFile(logPath)
					for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
						if line != "" {
							calls = append(calls, strings.Split(line, "\t"))
						}
					}
					return rc, calls
				}

				// Apply a new block_source rule on nftables:
				// - MUST prune expired enf_deadbeef0001 and its set k4_deadbeef0001
				// - MUST preserve live enf_111122223333 AND its set declaration k4_111122223333 (without stale elements!)
				// - MUST preserve live enf_444455556666 and add new enf_777788889999
				rc, _ := runMixed(renderReq(t, EnforceRequest{
					Op: EnforceApply, Backend: "nftables", ID: "enf_777788889999",
					Kind: ActionBlockSource, Src: "203.0.113.88", Expires: expires,
				}))
				if !rc.OK() {
					t.Fatalf("nft apply over seeded table failed: %+v", rc)
				}
				staged, _ := os.ReadFile(filepath.Join(data, "nft-checked.txt"))
				s := string(staged)
				if strings.Contains(s, "deadbeef0001") {
					t.Fatalf("expired rule or set was NOT pruned:\n%s", s)
				}
				if !strings.Contains(s, "set k4_111122223333 {") || !strings.Contains(s, "add @k4_111122223333") {
					t.Fatalf("live rate-limit set declaration was NOT preserved:\n%s", s)
				}
				if strings.Contains(s, "elements =") {
					t.Fatalf("stale dynamic elements should be stripped from preserved set:\n%s", s)
				}
				if !strings.Contains(s, "203.0.113.70") || !strings.Contains(s, "203.0.113.88") {
					t.Fatalf("live or new block_source rules missing:\n%s", s)
				}

				// Emergency op=off with empty Backend on mixed host MUST clear BOTH nftables AND iptables!
				offRC, offCalls := runMixed(renderReq(t, EnforceRequest{Op: EnforceOff}))
				if !offRC.OK() {
					t.Fatalf("mixed op=off failed: %+v", offRC)
				}
				var clearedNFT, clearedIPT bool
				for _, c := range offCalls {
					if len(c) >= 4 && c[0] == "nft" && c[1] == "delete" && c[2] == "table" && c[4] == "kyuu" {
						clearedNFT = true
					}
					if len(c) >= 4 && c[0] == "iptables" && c[2] == "-D" && c[4] == "-j" {
						clearedIPT = true
					}
				}
				if !clearedNFT || !clearedIPT {
					t.Fatalf("mixed op=off did not clear both nftables (%v) and iptables (%v): calls=%q", clearedNFT, clearedIPT, offCalls)
				}
			})
		}
	})
}
