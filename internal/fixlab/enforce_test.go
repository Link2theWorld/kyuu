//go:build fixlab

package fixlab

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	goneV4  = "203.0.113.249"     // a server in kyuu.yaml that is switched off
	phone   = "192.0.2.77"        // where the administrator is on the road, see phoneTerminal
	phoneV6 = "2001:db8:51:1::77" // the same over IPv6
	adminV6 = "2001:db8:50::50"   // the laptop over IPv6, see overIPv6

	ttl = "1h"
)

// enforceCases are what KYUU does to the firewall of a server, and what happens to it there.
var enforceCases = []struct {
	name  string
	has   func(h *host) // what else runs on the server, or nil
	tries func(h *host)
}{
	{"guesser", nil, blocksTheGuesser},
	{"owner", nil, leavesTheOwnerAlone},
	{"ipv6", overIPv6, blocksOverIPv6},
	{"botnet", twoContainers, blocksABotnet},
	{"expiry", nil, endsWithoutKYUU},
	{"lost-rules", nil, putsLostRulesBack},
	{"limit", nil, limitsOneSource},
	{"container-port", twoContainers, closesTheRightPort},
	{"container-source", withIptables, keepsSourcesOutOfContainers},
	{"stop", nil, stopsAtOnce},
	{"fail2ban", withFail2ban, takesThePlaceOfFail2ban},
}

// TestEnforce lets KYUU change the firewall of real servers. The owner of each has set up the firewall that comes with
// the distribution, and the identity of kyuu-enforce with scripts/kyuu-target-init.sh --enforce. kyuu runs on his laptop,
// and a second server in its kyuu.yaml never answers.
func TestEnforce(t *testing.T) {
	for _, c := range enforceCases {
		for _, sys := range Systems {
			t.Run(c.name+"/"+sys.ID, func(t *testing.T) {
				l := openLab(t)
				t.Parallel()
				_, release := lockOneOf("target", targetsAtOnce())
				t.Cleanup(release)
				h := l.startEnforced(t, sys)
				if c.has != nil {
					c.has(h)
				}
				theirs := h.foreign()
				c.tries(h)
				if now := h.foreign(); now != theirs {
					t.Errorf("the rules of the owner changed. They were\n%s\nand are\n%s", theirs, now)
				}
				if err := h.canLogin(); err != nil {
					t.Errorf("the administrator is locked out: %v", err)
				}
			})
		}
	}
}

// firewallOf returns how the owner of a system sets its own firewall up, and the command that loads the rules again.
func firewallOf(sys System) (setUp func(h *host), reload string) {
	switch {
	case sys.family() == "dnf":
		return firewalld("--add-service=http", "--add-port=8080-8081/tcp"), "firewall-cmd -q --reload"
	case strings.HasPrefix(sys.ID, "ubuntu"):
		return ufw("allow OpenSSH", "allow 80/tcp", "allow 8080:8081/tcp"), "ufw reload"
	}
	return func(h *host) {
		h.root(`
			printf '%s\n' 'flush ruleset' 'table inet filter {' '	chain input {' '		type filter hook input priority filter; policy drop;' \
				'		ct state established,related accept' '		iif lo accept' '		meta l4proto { icmp, ipv6-icmp } accept' \
				'		tcp dport { 22, 80, 8080, 8081 } accept' '	}' '}' > /etc/nftables.conf
			systemctl enable -q --now nftables`)
	}, "systemctl restart nftables"
}

// startEnforced starts a server with a web site, and connects it to KYUU as docs/AGENTIC_DEFENSE.md says.
func (l *lab) startEnforced(t *testing.T, sys System) *host {
	t.Helper()
	h := l.boot(t, sys, setup{})
	h.root(`
		for d in /var/www/html /usr/share/nginx/html; do
			if [ -d $d ]; then for i in $(seq 70); do head -c 20000 /dev/urandom > $d/$i.js; done; fi
		done
		systemctl enable -q --now nginx`)
	setUp, _ := firewallOf(sys)
	setUp(h)
	for _, f := range []string{"kyuu-target-init.sh", "kyuu-readonly-collect.sh", "kyuu-enforce.sh"} {
		h.docker("cp", "-q", filepath.Join(scriptsDir(), f), h.name+":/root/"+f)
	}
	h.laptop(fmt.Sprintf("cd /lab/%s && ssh-keygen -q -t ed25519 -N '' -C kyuu-enforce -f enforce", h.work))
	h.root(fmt.Sprintf(`cd /root && sh kyuu-target-init.sh --pubkey '%s' --enforce --enforce-pubkey '%s' >/dev/null`,
		l.publicKey(t, "ro"), l.publicKey(t, h.work+"/enforce")))
	h.laptop(fmt.Sprintf(`cd /lab/%[1]s && export KYUU_PASSPHRASE=%[2]s
		ip neigh replace %[4]s lladdr 02:00:00:00:00:99 dev eth0 nud permanent # nobody answers, not even with a refusal
		ssh-keyscan -T 5 %[3]s 2>/dev/null > known_hosts && test -s known_hosts
		../kyuu init --non-interactive --host web=kyuu-ro@%[3]s:22 --host gone=kyuu-ro@%[4]s:22 --ssh-key /lab/ro --known-hosts known_hosts
		../kyuu vault set enforce_key < enforce
		sed -i 's/^\( *\)private_key_vault_ref: .*/&\n\1enforce_key_vault_ref: enforce_key/' kyuu.yaml
		printf 'enforcement:\n    mode: auto\n' >> kyuu.yaml`, h.work, vaultPassphrase, h.v4, goneV4))
	return h
}

// kyuu runs a command of kyuu on the laptop.
func (h *host) kyuu(command string) (string, error) {
	return h.tryLaptop(fmt.Sprintf("cd /lab/%s && KYUU_PASSPHRASE=%s ../kyuu %s", h.work, vaultPassphrase, command))
}

func (h *host) kyuuJSON(command string, into any) {
	h.t.Helper()
	out, err := h.kyuu(command + " --json")
	if err == nil {
		err = json.Unmarshal([]byte(out), into)
	}
	if err != nil {
		h.t.Fatalf("kyuu %s: %v\n%s", command, err, out)
	}
}

// apply lets the administrator add a rule to the server, and returns its action.
func (h *host) apply(rule string) string {
	h.t.Helper()
	var res struct {
		ID     string `json:"action_id"`
		Status string `json:"status"`
	}
	h.kyuuJSON("enforce apply --target web --mode auto --allow-firewall-hot-deploy --confirmed "+rule, &res)
	if res.Status != "applied" {
		h.t.Fatalf("%s: %+v", rule, res)
	}
	return res.ID
}

func (h *host) actions() []core.EnforcementRecord {
	h.t.Helper()
	var recs []core.EnforcementRecord
	h.kyuuJSON("enforce list", &recs)
	return recs
}

// serve runs kyuu serve on the laptop until the test ends.
func (h *host) serve(flags string) {
	h.t.Helper()
	h.laptop(fmt.Sprintf(`cd /lab/%s && export KYUU_PASSPHRASE=%s
		nohup ../kyuu serve --no-llm --listen 127.0.0.1:%d %s > serve.log 2>&1 &
		echo $! > serve.pid`, h.work, vaultPassphrase, 20000+h.n, flags))
	h.t.Cleanup(func() {
		_, _ = h.tryLaptop(fmt.Sprintf("kill $(cat /lab/%s/serve.pid)", h.work))
		if log, err := os.ReadFile(filepath.Join(h.lab.dir, h.work, "serve.log")); err == nil && h.t.Failed() {
			h.t.Logf("kyuu serve:\n%s", log[max(0, len(log)-6000):])
		}
	})
}

// sshLog writes the log of sshd into a file on the laptop, as somebody does who collects the logs of his servers.
func (h *host) sshLog() {
	h.t.Helper()
	file := "/lab/" + h.work + "/ssh.log"
	read := exec.Command("docker", "exec", h.name, "journalctl", "-f", "-n", "0", "-o", "short", "-t", "sshd", "-t", "sshd-session")
	write := exec.Command("docker", "exec", "-i", h.lab.admin, "sh", "-c", "cat > "+file)
	out, err := read.StdoutPipe()
	if err != nil {
		h.t.Fatal(err)
	}
	write.Stdin = out
	for _, cmd := range []*exec.Cmd{read, write} {
		if err := cmd.Start(); err != nil {
			h.t.Fatal(err)
		}
		h.t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	h.wait("the log", 10*time.Second, func() error { _, err := h.tryLaptop("test -e " + file); return err })
}

// foreign is what the firewall of the host holds that is not of KYUU, in its order. The engine that runs the lab puts
// rules for its own name server into every host, with other ports after each start.
func (h *host) foreign() string {
	h.t.Helper()
	return h.root(`nft -s list ruleset | grep -vF 127.0.0.11 | awk '/^table inet kyuu / { ours = 1 } !ours { print } /^}/ { ours = 0 }'`)
}

// reaches says which of the ports 22, 80, 8080 and 8081 a stranger can connect to: "v4:80 v6:80".
func (h *host) reaches() string {
	h.t.Helper()
	return h.reachesFrom(strangerV4, strangerV6)
}

// reachesFrom does the same for two addresses of the machine of the stranger.
func (h *host) reachesFrom(v4, v6 string) string {
	h.t.Helper()
	out, err := h.stranger(fmt.Sprintf(`
		for p in 22 80 8080 8081; do
			( nc -z -w2 -s %s "$V4" $p 2>/dev/null && echo v4:$p ) &
			( nc -z -w2 -s %s "$V6" $p 2>/dev/null && echo v6:$p ) &
		done; wait`, v4, v6))
	if err != nil {
		h.t.Fatal(err)
	}
	ports := strings.Fields(out)
	slices.SortFunc(ports, func(a, b string) int {
		num := func(s string) int { n, _ := strconv.Atoi(s[3:]); return n }
		return cmp.Or(cmp.Compare(a[:2], b[:2]), cmp.Compare(num(a), num(b)))
	})
	return strings.Join(ports, " ")
}

func (h *host) wantReach(when, want string) {
	h.t.Helper()
	if got := h.reaches(); got != want {
		h.t.Fatalf("%s: a stranger reaches %q, want %q", when, got, want)
	}
}

// wantOthersReach checks what somebody reaches who is not blocked.
func (h *host) wantOthersReach(when, want string) {
	h.t.Helper()
	if got := h.reachesFrom(shopV4, shopV6); got != want {
		h.t.Fatalf("%s: others reach %q, want %q", when, got, want)
	}
}

func (h *host) waitReach(what string, limit time.Duration, want string) {
	h.t.Helper()
	h.wait(what, limit, func() error {
		if got := h.reaches(); got != want {
			return fmt.Errorf("a stranger reaches %q, want %q", got, want)
		}
		return nil
	})
}

// guess tries passwords for many accounts at an address of the host, from the machine that run runs scripts on. An sshd of
// version 9.8 or later turns a source away for a while after a few wrong ones, so it comes back, as attackers do.
func (h *host) guess(run func(string) (string, error), at, options string) {
	h.t.Helper()
	if _, err := run(fmt.Sprintf(`
		for u in root admin test oracle ubuntu git deploy mysql postgres www backup nagios ftp guest; do
			for try in 1 2 3 4 5 6 7 8; do
				said=$(timeout 15 sshpass -p wrong ssh %s -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
					-o LogLevel=ERROR -o ConnectTimeout=5 -o NumberOfPasswordPrompts=1 $u@%s true 2>&1) || true
				case $said in *closed*|*reset*|*"Not allowed"*) sleep 3 ;; *) break ;; esac
			done
		done`, options, at)); err != nil {
		h.t.Fatal(err)
	}
}

const (
	all    = "v4:22 v4:80 v6:22 v6:80"
	onlyV4 = "v4:22 v4:80"
	onlyV6 = "v6:22 v6:80"
)

// A stranger guesses passwords. KYUU reads that in the log and blocks him, without a person. The person says later that
// this was wrong.
func blocksTheGuesser(h *host) {
	h.sshLog()
	h.serve("--auto-defend --auto-defense-mode auto --allow-firewall-hot-deploy --ssh-log ssh.log")
	admin := h.terminal()
	h.wantReach("before", all)
	h.guess(h.stranger, h.v4, "")
	h.waitReach("KYUU to block the stranger", 3*time.Minute, onlyV6)
	if _, status := admin.typeCommand("true"); status != "0" {
		h.t.Error("the open terminal of the administrator is gone")
	}
	if out, err := h.kyuu("enforce rollback " + h.blockedByItself(strangerV4) + " --mistake"); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.wantReach("after the undo", all)
	var status struct {
		Auto  int `json:"auto_30d"`
		Wrong int `json:"auto_wrong_30d"`
	}
	if h.kyuuJSON("enforce status", &status); status.Auto != 1 || status.Wrong != 1 {
		h.t.Errorf("status: %+v", status)
	}
}

// blockedByItself waits until KYUU has blocked a source without a person and is done with the trial, and returns the action.
func (h *host) blockedByItself(source string) (id string) {
	h.t.Helper()
	h.wait("the end of the trial", time.Minute, func() error {
		for _, r := range h.actions() {
			if r.Subject == source && r.Status == core.EnforcementActive && r.Auto && r.Trial != nil && r.Trial.Result == core.TrialPassed {
				id = r.ID
				return nil
			}
		}
		return fmt.Errorf("actions: %+v", h.actions())
	})
	return id
}

// phoneTerminal opens a login of the administrator from another machine than the one that runs KYUU. The laptop answers
// for its address without having it, so KYUU does not take it for its own.
func (h *host) phoneTerminal(from, to string) (*terminal, func() error) {
	h.t.Helper()
	h.laptop("ip route replace local " + from + " dev lo")
	laptop, laptop6 := addresses(h.lab.admin, wanName)
	if strings.Contains(from, ":") {
		laptop = laptop6
	}
	if _, err := docker(nil, "exec", h.lab.outer, "ip", "route", "replace", from, "via", laptop); err != nil {
		h.t.Fatal(err)
	}
	args := append([]string{"-b", from}, h.sshArgs(to)...)
	term := h.newTerminal(append([]string{"ssh", "-tt"}, args...)...)
	h.t.Cleanup(func() { term.stop(); <-term.ended })
	return term, func() error {
		_, err := docker(nil, append(append([]string{"exec", h.lab.admin, "ssh"}, args...), "true")...)
		return err
	}
}

// The administrator mistypes his password again and again where he has a login with a key. Then a person blocks the
// network that he is in: the login stays open.
func leavesTheOwnerAlone(h *host) {
	h.sshLog()
	h.serve("--auto-defend --auto-defense-mode auto --allow-firewall-hot-deploy --ssh-log ssh.log")
	desk := h.terminal()
	mobile, newLogin := h.phoneTerminal(phone, h.v4)
	h.guess(h.tryLaptop, h.v4, "-b "+phone)
	h.asksAbout(phone)
	h.blockAround("192.0.2.64/27", newLogin, mobile, desk)
}

// asksAbout waits for the request to block an address of the owner.
func (h *host) asksAbout(source string) {
	h.t.Helper()
	h.wait("KYUU to ask about the owner", 3*time.Minute, func() error {
		for _, r := range h.actions() {
			if r.Subject == source && r.Status == core.EnforcementPending && r.Owner != nil && r.Owner.How == core.OwnerByKey {
				return nil
			}
		}
		return fmt.Errorf("actions: %+v", h.actions())
	})
}

// blockAround lets a person block a network in which the administrator has a login. Every open one goes on, and a new one is
// refused until the undo.
func (h *host) blockAround(network string, newLogin func() error, open ...*terminal) {
	h.t.Helper()
	out, _ := h.kyuu("enforce apply --target web --mode auto --allow-firewall-hot-deploy --confirmed --json --kind block_source --source " + network + " --ttl " + ttl)
	var res struct {
		ID     string `json:"action_id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Status != "queued_approval" {
		h.t.Fatalf("a block of the network of the owner: %v\n%s", err, out)
	}
	if out, err := h.kyuu("enforce approve " + res.ID); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	if err := newLogin(); err == nil || !strings.Contains(err.Error(), "timed out") {
		h.t.Errorf("the network is not blocked: %v", err)
	}
	for i, term := range open {
		if out, status := term.typeCommand("uname -s"); status != "0" || !strings.Contains(out, "Linux") {
			h.t.Errorf("open terminal %d: %q", i, out)
		}
	}
	for _, r := range h.actions() {
		if r.Auto && r.Open() {
			h.t.Errorf("KYUU blocked the owner: %+v", r)
		}
	}
	if out, err := h.kyuu("enforce rollback " + res.ID); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.wait("a new login after the undo", time.Minute, newLogin) // OpenSSH 9.8 and later refuse whoever mistyped for some seconds
}

// overIPv6 lets KYUU log in to the server over IPv6, from a network that is not that of the server.
func overIPv6(h *host) {
	h.laptop(fmt.Sprintf(`ip addr replace %[1]s/128 dev lo && ip route replace 2001:db8:113::/64 dev eth0 src %[1]s metric 10`, adminV6))
	_, laptop := addresses(h.lab.admin, wanName)
	if _, err := docker(nil, "exec", h.lab.outer, "ip", "route", "replace", adminV6, "via", laptop); err != nil {
		h.t.Fatal(err)
	}
	h.laptop(fmt.Sprintf(`cd /lab/%s
		sed -i 's/%s$/"%s"/' kyuu.yaml && grep -q 'host: "%[3]s"' kyuu.yaml
		ssh-keyscan -T 5 %[3]s 2>/dev/null > known_hosts && test -s known_hosts`, h.work, strings.ReplaceAll(h.v4, ".", `\.`), h.v6))
}

// A stranger guesses passwords over IPv6. KYUU blocks his whole /64, in which he can take any address. The administrator
// works over IPv6 too, and so does KYUU.
func blocksOverIPv6(h *host) {
	h.sshLog()
	h.serve("--auto-defend --auto-defense-mode auto --allow-firewall-hot-deploy --ssh-log ssh.log")
	mobile, newLogin := h.phoneTerminal(phoneV6, h.v6)
	h.wantReach("before", all)
	h.guess(h.stranger, h.v6, "")
	h.waitReach("KYUU to block the stranger", 3*time.Minute, onlyV4)
	if got := h.reachesFrom(strangerV4, otherV6); got != onlyV4 {
		h.t.Errorf("with another address the stranger reaches %q", got)
	}
	h.wantOthersReach("while he is blocked", all)
	if _, status := mobile.typeCommand("true"); status != "0" {
		h.t.Error("the open terminal of the administrator is gone")
	}
	if err := newLogin(); err != nil {
		h.t.Errorf("a new login of the administrator: %v", err)
	}
	h.blockedByItself("2001:db8:77::/64")
	if out, err := h.kyuu("enforce rollback " + otherV6 + " --mistake"); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.wantReach("after the undo", all)

	h.guess(h.tryLaptop, h.v6, "-b "+phoneV6)
	h.asksAbout("2001:db8:51:1::/64")
	h.blockAround("2001:db8:51::/48", newLogin, mobile)

	// The server does not let KYUU block itself.
	if out, err := h.enforce("op=apply", "id=enf_00000000000a", "kind=block_source", "src=2001:db8:50::/64", "expires=2030-01-01T00:00:00Z", "ttl=600"); err == nil ||
		!strings.Contains(out, "error=ssh_client\n") {
		h.t.Errorf("a block of the address of KYUU: %v\n%s", err, out)
	}
}

// enforce sends a request to the server as KYUU does, and returns the receipt.
func (h *host) enforce(lines ...string) (string, error) {
	return h.tryLaptop(fmt.Sprintf(`cd /lab/%s
		at=$(awk '$1 == "host:" { gsub(/"/, "", $2); print $2; exit }' kyuu.yaml)
		printf '%%s\n' KYUU-ENFORCE/1 '%s' end | ssh -i enforce -o UserKnownHostsFile=known_hosts -o BatchMode=yes kyuu-enforce@$at`, h.work, strings.Join(lines, "' '")))
}

// Over a hundred addresses look for secret files, and those of the administrator are among them. One answer blocks all but
// his with one list, also from the ports that Docker publishes. A person unblocks one address, and the stop ends the rest.
func blocksABotnet(h *host) {
	log := "/lab/" + h.work + "/access.log"
	h.laptop(": > " + log)
	h.serve("--auto-defend --auto-defense-mode approve_only --allow-firewall-hot-deploy --access-log access.log")
	mobile, newLogin := h.phoneTerminal(phone, h.v4)
	mobile6, newLogin6 := h.phoneTerminal(phoneV6, h.v6)
	sources, theirs := []string{strangerV4, strangerV6, phone, phoneV6}, 2
	for n := range 70 {
		sources = append(sources, fmt.Sprintf("198.51.100.%d", 101+n))
	}
	for n := range 40 {
		sources = append(sources, fmt.Sprintf("2001:db8:66:%x::%x", n+1, n+7))
	}
	var lines strings.Builder
	for _, path := range []string{"/.env", "/.git/config", "/.aws/credentials", "/wp-config.php.bak", "/backup.sql"} {
		for _, src := range sources {
			fmt.Fprintf(&lines, "%s - - [%s] \"GET %s HTTP/1.1\" 404 153 \"-\" \"Mozilla/5.0\"\n", src, time.Now().UTC().Format("02/Jan/2006:15:04:05 -0700"), path)
		}
	}
	if _, err := docker(strings.NewReader(lines.String()), "exec", "-i", h.lab.admin, "sh", "-c", "cat >> "+log); err != nil {
		h.t.Fatal(err)
	}
	attack := core.AttackID("web", core.DeedSecrets)
	h.wait("KYUU to ask about the attack", 3*time.Minute, func() error {
		if out, err := h.kyuu("enforce list --pending"); err != nil || !strings.Contains(out, attack) {
			return fmt.Errorf("%v\n%s", err, out)
		}
		return nil
	})
	time.Sleep(time.Minute) // for the rest of the log
	h.wantReach("before the answer", withContainers)
	talk, talk6 := h.talk(h.v4, "8080"), h.talk(h.v6, "8081")
	if out, err := h.kyuu("enforce approve " + attack); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.waitReach("the block", time.Minute, "")
	h.wantOthersReach("while the botnet is blocked", withContainers)
	if talk() || talk6() {
		h.t.Error("a connection to a container goes on")
	}
	var got []string
	for _, r := range h.actions() {
		if r.Status == core.EnforcementActive {
			got = append(got, r.Listed()...)
		}
	}
	if slices.Sort(got); len(slices.Compact(got)) != len(sources)-theirs || slices.Contains(got, phone) || slices.Contains(got, "2001:db8:51:1::/64") {
		h.t.Errorf("%d of %d sources are blocked: %v", len(got), len(sources), got)
	}
	for _, try := range []func() error{newLogin, newLogin6} {
		if err := try(); err != nil {
			h.t.Errorf("a new login of the administrator: %v", err)
		}
	}
	for _, term := range []*terminal{mobile, mobile6} {
		if _, status := term.typeCommand("true"); status != "0" {
			h.t.Error("the open terminal of the administrator is gone")
		}
	}
	for _, let := range []struct{ source, reach string }{{strangerV4, "v4:22 v4:80 v4:8080 v4:8081"}, {otherV6, withContainers}} {
		if out, err := h.kyuu("enforce rollback " + let.source); err != nil {
			h.t.Fatalf("%v\n%s", err, out)
		}
		h.wantReach(let.source+" unblocked", let.reach)
	}
	_, _ = h.kyuu("enforce off") // names the server that does not answer
	h.noTrace("-i kyuu")
}

// The laptop is off when the time is over. Later the administrator ends a block on the server itself.
func endsWithoutKYUU(h *host) {
	h.wantReach("before", all)
	h.apply("--kind block_source --source " + strangerV4 + " --ttl 40s")
	h.apply("--kind restrict_service_port --port 80 --ttl 40s")
	h.wantReach("blocked over IPv4, and port 80 closed", "v6:22")
	h.waitReach("the kernel to end the rules", time.Minute, all)
	if out, err := h.kyuu("serve --once --no-llm --listen 127.0.0.1:" + strconv.Itoa(20000+h.n)); err != nil {
		h.t.Logf("kyuu serve --once: %v\n%s", err, out) // the server that does not answer
	}
	for _, r := range h.actions() {
		if r.Status != core.EnforcementExpired {
			h.t.Errorf("%s is %s", r.ID, r.Status)
		}
	}
	h.noTrace("kyuu-")

	h.apply("--kind block_source --source " + strangerV4 + " --ttl " + ttl)
	h.wantReach("blocked for an hour", onlyV6)
	h.root(`printf 'KYUU-ENFORCE/1\nop=off\nend\n' | /usr/local/sbin/kyuu-enforce`) // see docs/TROUBLESHOOTING.md
	h.wantReach("after the command of the administrator", all)
	h.noTrace("-i kyuu")
}

// noTrace checks that the firewall holds no line that grep finds with the given arguments. The comments of the rules of
// KYUU begin with kyuu-.
func (h *host) noTrace(grep string) {
	h.t.Helper()
	if left := h.root(`{ nft list ruleset; iptables-save; ip6tables-save; } 2>/dev/null | grep ` + grep + ` || true`); left != "" {
		h.t.Errorf("left in the kernel:\n%s", left)
	}
}

// Rules go when the owner loads his firewall again or restarts the server. KYUU puts back what its records say, with
// the same expiry.
func putsLostRulesBack(h *host) {
	h.serve("")
	id := h.apply("--kind block_source --source " + strangerV4 + " --ttl " + ttl)
	h.apply("--kind restrict_service_port --port 80 --ttl " + ttl)
	was := h.actions()
	_, reload := firewallOf(h.sys)
	for _, lose := range []struct {
		what string
		how  func()
	}{
		{reload, func() { h.root(reload) }},
		{"nft flush ruleset", func() { h.root("nft flush ruleset; " + reload) }},
		{"a restart", h.restart},
	} {
		lose.how()
		h.waitReach("the rules after "+lose.what, 150*time.Second, "v6:22")
		h.wait("the count after "+lose.what, 90*time.Second, func() error {
			var status struct {
				Checks []core.ServerCheck `json:"checks"`
			}
			h.kyuuJSON("enforce status", &status)
			for _, c := range status.Checks {
				if c.Server == "web" && c.Error == "" && c.Ledger == 2 && c.Rules == 2 && c.Differ == 0 {
					return nil
				}
			}
			return fmt.Errorf("checks: %+v", status.Checks)
		})
	}
	for i, r := range h.actions() {
		if r.ID != was[i].ID || r.Status != core.EnforcementActive || !r.ExpiresAt.Equal(*was[i].ExpiresAt) {
			h.t.Errorf("%+v\nwas %+v", r, was[i])
		}
	}
	if out, err := h.kyuu("enforce rollback " + id); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.wantReach("after one undo", "v4:22 v6:22")
}

// loadPage is a script that loads a page with 70 files as a browser does, over six connections, and prints how long it took.
const loadPage = `
	set --; for i in $(seq 70); do set -- "$@" -o /dev/null "http://$V4/$i.js"; done
	start=$(date +%s%N); curl -sf --max-time 60 --parallel --parallel-max 6 "$@"; echo $(( ($(date +%s%N) - start) / 1000000 ))`

// A limit on the port of the web site stops a flood and is not felt by those who read the site.
func limitsOneSource(h *host) {
	if err := h.lab.cloudflare(); err != nil {
		h.t.Fatal(err)
	}
	visitor := func(script string) (string, error) { // any other machine on the internet
		return docker(strings.NewReader(script), "exec", "-i", "-e", "V4="+h.v4, h.lab.edge, "sh", "-e")
	}
	// load returns the shortest of some tries: other servers run on this computer.
	load := func(who func(string) (string, error)) int {
		h.t.Helper()
		best := 0
		for i := range 5 {
			out, err := who(loadPage)
			ms, perr := strconv.Atoi(strings.TrimSpace(out))
			if err != nil || perr != nil {
				h.t.Fatalf("the page: %v %q", err, out)
			}
			if i == 0 || ms < best {
				best = ms
			}
		}
		return best
	}
	const flood = `for i in $(seq 300); do ( timeout 1 bash -c ": < /dev/tcp/$V4/80" 2>/dev/null && echo in ) & done; wait`
	through := func() int {
		h.t.Helper()
		out, err := h.stranger(flood)
		if err != nil {
			h.t.Fatal(err)
		}
		return strings.Count(out, "in")
	}
	before, open := load(visitor), through()
	h.apply("--kind rate_limit_port --port 80 --ttl " + ttl)
	limited := through()
	reader, during := load(h.stranger), make(chan int)
	go func() { n, _ := h.stranger(flood); during <- strings.Count(n, "in") }()
	other := load(visitor)
	<-during
	h.t.Logf("a page with 70 files: %d ms without the limit, %d ms with it, %d ms during a flood from elsewhere; of 300 connections at once %d get through without the limit, %d with it",
		before, reader, other, open, limited)
	if open < 280 || limited > 120 {
		h.t.Errorf("of 300 connections at once %d get through without the limit, and %d with it", open, limited)
	}
	if allowed := 2*before + 100; reader > allowed || other > allowed {
		h.t.Errorf("the page takes %d ms, with the limit %d, and %d for somebody else during a flood", before, reader, other)
	}
}

const withContainers = "v4:22 v4:80 v4:8080 v4:8081 v6:22 v6:80 v6:8080 v6:8081"

// twoContainers have crossed ports: 8080 leads to port 80 of the first, 8081 to port 8080 of the second. The second has an
// address of IPv6, to which the kernel passes on what comes over IPv6. For the first a program of Docker on the host does.
func twoContainers(h *host) {
	h.root("systemctl enable -q --now docker")
	h.load("docker", redisImage)
	h.root(fmt.Sprintf(`
		docker network create --ipv6 --subnet fd00:77::/64 six
		docker run -d --name first -p 8080:80 %[1]s redis-server --port 80 --protected-mode no
		docker run -d --name second --network six -p 8081:8080 %[1]s redis-server --port 8080 --protected-mode no`, redisImage))
	h.waitReach("the containers", time.Minute, withContainers)
}

// withIptables adds the chains of iptables that its first rule would make, so that what KYUU leaves can be compared.
func withIptables(h *host) {
	twoContainers(h)
	h.root(`
		for b in iptables ip6tables; do
			for c in 'filter INPUT' 'filter OUTPUT' 'mangle FORWARD'; do
				$b -w -t ${c% *} -A ${c#* } -j ACCEPT && $b -w -t ${c% *} -D ${c#* } -j ACCEPT
			done
		done`)
}

// talk opens a connection of the stranger to a Redis, and returns what tells whether it still answers there.
func (h *host) talk(at, port string) (answers func() bool) {
	h.t.Helper()
	cmd := exec.Command("docker", "exec", "-i", h.lab.outer, "bash", "-c",
		`exec 3<>/dev/tcp/$0/$1 || exit; while read -r _; do printf 'PING\r\n' >&3; read -r -t 3 said <&3; echo "$said"; said=; done`, at, port)
	in, err := cmd.StdinPipe()
	if err != nil {
		h.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	lines := bufio.NewScanner(out)
	answers = func() bool {
		_, _ = io.WriteString(in, "\n")
		return lines.Scan() && strings.HasPrefix(lines.Text(), "+PONG")
	}
	if !answers() {
		h.t.Fatalf("no answer from %s port %s", at, port)
	}
	return answers
}

// Whoever is blocked reaches no port that Docker publishes, and what he has open there gets no answer any more. The others
// notice nothing.
func keepsSourcesOutOfContainers(h *host) {
	const noV4, noV6 = "v6:22 v6:80 v6:8080 v6:8081", "v4:22 v4:80 v4:8080 v4:8081"
	check := func(what, left string, block, undo func() (string, error)) {
		h.t.Helper()
		type call struct {
			at, port string
			answers  func() bool
		}
		var calls []call
		for _, at := range []string{h.v4, h.v6} {
			for _, port := range []string{"8080", "8081"} {
				calls = append(calls, call{at, port, h.talk(at, port)})
			}
		}
		if out, err := block(); err != nil {
			h.t.Fatalf("%s: %v\n%s", what, err, out)
		}
		h.wantReach(what, left)
		h.wantOthersReach(what, withContainers)
		for _, c := range calls {
			family := map[string]string{h.v4: "v4:", h.v6: "v6:"}[c.at]
			if got, want := c.answers(), strings.Contains(left, family+c.port); got != want {
				h.t.Errorf("%s: an open connection to %s%s answers: %t, want %t", what, family, c.port, got, want)
			}
		}
		if out, err := undo(); err != nil {
			h.t.Fatalf("%s: %v\n%s", what, err, out)
		}
		h.wantReach(what+", undone", withContainers)
	}
	for _, firewall := range []string{"nftables", "iptables"} {
		for _, b := range []struct{ source, left string }{{strangerV4, noV4}, {strangerV6, noV6}, {"2001:db8:77::/64", noV6}} {
			var id string
			check(firewall+", "+b.source, b.left, func() (string, error) {
				id = h.apply("--kind block_source --backend " + firewall + " --source " + b.source + " --ttl " + ttl)
				return "", nil
			}, func() (string, error) { return h.kyuu("enforce rollback " + id) })
		}
		check(firewall+", a list", "", func() (string, error) {
			return h.enforce("op=apply", "backend="+firewall, "id=enf_00000000000a", "kind=block_sources", "owner="+shopV4,
				"expires=2030-01-01T00:00:00Z", "ttl=600", "sources=3", strangerV4+" 600", "2001:db8:77::/64 600", shopV4+" 600")
		}, func() (string, error) { return h.enforce("op=rollback", "id=enf_00000000000a") })
	}
	_, _ = h.kyuu("enforce off") // names the server that does not answer
	h.noTrace("-i kyuu")
}

// Closing a port closes the one that is published, whatever the port in the container is.
func closesTheRightPort(h *host) {
	for _, c := range []struct{ port, left string }{
		{"8080", "v4:22 v4:80 v4:8081 v6:22 v6:80 v6:8081"},
		{"8081", "v4:22 v4:80 v4:8080 v6:22 v6:80 v6:8080"},
	} {
		id := h.apply("--kind restrict_service_port --port " + c.port + " --ttl " + ttl)
		h.wantReach("port "+c.port+" closed", c.left)
		if _, err := h.tryLaptop(fmt.Sprintf(`redis-cli -h %s -p %s ping | grep -q PONG`, h.v4, c.port)); err != nil {
			h.t.Errorf("the owner cannot use port %s any more: %v", c.port, err)
		}
		if _, err := h.tryRoot(fmt.Sprintf(`
			at=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' first)
			docker run --rm %s timeout 5 redis-cli -h "$at" -p 80 ping | grep -q PONG`, redisImage)); err != nil {
			h.t.Errorf("from another container: %v", err)
		}
		if out, err := h.kyuu("enforce rollback " + id); err != nil {
			h.t.Fatalf("%v\n%s", err, out)
		}
		h.wantReach("after the undo", withContainers)
	}
}

// The emergency stop ends everything on the server that answers and names the other one.
func stopsAtOnce(h *host) {
	h.serve("")
	h.apply("--kind block_source --source " + strangerV4 + " --ttl " + ttl)
	h.apply("--kind block_source --source " + strangerV6 + " --ttl " + ttl)
	h.apply("--kind restrict_service_port --port 8080 --ttl " + ttl)
	h.apply("--kind rate_limit_port --port 80 --ttl " + ttl)
	h.wantReach("blocked", "")
	start := time.Now()
	out, err := h.kyuu("enforce off")
	if took := time.Since(start); err == nil || !strings.Contains(out, "gone") || strings.Contains(out, "web:") || took > 40*time.Second {
		h.t.Errorf("kyuu enforce off took %s: %v\n%s", took, err, out)
	}
	h.wantReach("after the stop", all)
	h.noTrace("-i kyuu")
	for _, r := range h.actions() {
		if r.Status != core.EnforcementRolledBack {
			h.t.Errorf("after the stop: %+v", r)
		}
	}
	time.Sleep(130 * time.Second) // two rounds of kyuu serve
	h.wantReach("two minutes after the stop", all)
	h.noTrace("-i kyuu")
	if out, err := h.kyuu("enforce on"); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.apply("--kind block_source --source " + strangerV4 + " --ttl " + ttl)
	h.wantReach("switched on again", onlyV6)
}

// withFail2ban installs the fail2ban of the distribution. It adds its own rules with the first address that it blocks.
func withFail2ban(h *host) {
	h.root(`
		if command -v dpkg >/dev/null; then dpkg -i /opt/fail2ban/*.deb; else rpm -i --nosignature /opt/fail2ban/*.rpm; fi >/dev/null 2>&1
		printf '[DEFAULT]\nbackend = systemd\nbantime = 1h\nignoreip = 127.0.0.1/8 198.51.100.7\n[sshd]\nenabled = true\n' > /etc/fail2ban/jail.local
		systemctl enable -q fail2ban && systemctl restart fail2ban
		for i in $(seq 40); do ! fail2ban-client ping >/dev/null 2>&1 || break; sleep 0.5; done`)
	h.touchFail2ban()
	h.root("systemctl restart fail2ban") // with iptables its chain then comes after INPUT, as after every later start
	h.touchFail2ban()
}

func (h *host) touchFail2ban() {
	h.t.Helper()
	h.root("for i in $(seq 40); do ! fail2ban-client status sshd >/dev/null 2>&1 || break; sleep 0.5; done; fail2ban-client set sshd banip 198.51.100.250 >/dev/null; fail2ban-client unban --all >/dev/null")
}

// fail2ban waits until kyuu says state about the fail2ban of the server, and until that agrees.
func (h *host) fail2ban(state, service string) {
	h.t.Helper()
	var said string
	for start := time.Now(); time.Since(start) < 100*time.Second; time.Sleep(2 * time.Second) {
		var rep struct {
			Fail2ban []struct {
				State string `json:"state"`
			} `json:"fail2ban"`
		}
		h.kyuuJSON("move", &rep)
		if said = fmt.Sprint(rep.Fail2ban); len(rep.Fail2ban) == 1 && rep.Fail2ban[0].State == state {
			if got := strings.Join(strings.Fields(h.root("systemctl is-active fail2ban || true; systemctl is-enabled fail2ban || true")), " "); got != service {
				h.t.Fatalf("kyuu says %s, and fail2ban is %s, want %s", state, got, service)
			}
			return
		}
	}
	h.t.Fatalf("kyuu says %s about fail2ban, want %s", said, state)
}

// KYUU takes the place of fail2ban only where the owner lets it, and only while it can block. The emergency stop and the
// owner each bring fail2ban back, with the addresses that it blocked.
func takesThePlaceOfFail2ban(h *host) {
	const on, off, not22 = "active enabled", "inactive disabled", "v4:80 v6:22 v6:80"
	h.root("fail2ban-client set sshd banip " + strangerV4)
	h.wantReach("blocked by fail2ban", not22)
	h.serve("")
	h.fail2ban("on", on)
	if out, err := h.enforce("op=fail2ban_off"); err == nil || !strings.Contains(out, "error=not_allowed\n") {
		h.t.Fatalf("KYUU stops fail2ban without leave: %v\n%s", err, out)
	}
	h.root(fmt.Sprintf(`cd /root && sh kyuu-target-init.sh --pubkey '%s' --enforce --enforce-pubkey '%s' --replace-fail2ban >/dev/null`,
		h.lab.publicKey(h.t, "ro"), h.lab.publicKey(h.t, h.work+"/enforce")))
	h.root("systemctl is-active -q fail2ban")
	if _, err := h.kyuu("enforce apply --target web --mode auto --allow-firewall-hot-deploy --confirmed --kind rate_limit_port --port 80 --ttl " + ttl); err != nil { // kyuu reads the firewall again
		h.t.Fatal(err)
	}
	h.fail2ban("free", on)
	if out, err := h.kyuu("move --fail2ban replace web"); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.fail2ban("kyuu", off)
	h.wantReach("without fail2ban", all)
	h.apply("--kind block_source --source " + strangerV4 + " --ttl " + ttl)
	h.wantReach("blocked by KYUU", onlyV6)
	_, _ = h.kyuu("enforce off") // the other server does not answer
	h.fail2ban("free", on)
	h.waitReach("fail2ban to block the stranger again", 30*time.Second, not22)
	if out, err := h.kyuu("enforce on"); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.fail2ban("kyuu", off)
	if out, err := h.kyuu("move --fail2ban return web"); err != nil {
		h.t.Fatalf("%v\n%s", err, out)
	}
	h.fail2ban("free", on)
	h.waitReach("fail2ban to block the stranger once more", 30*time.Second, not22) // it reads its addresses after the start
	h.touchFail2ban()
	h.waitReach("the end of the block", 30*time.Second, all)
}
