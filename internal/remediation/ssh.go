package remediation

import (
	"cmp"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// sshPorts returns the ports the administrators of the host log in on.
func (h *Host) sshPorts() []int {
	if h.SSHD != nil && len(h.SSHD.Ports) > 0 {
		return h.SSHD.Ports
	}
	ports := []int{22}
	for _, s := range h.Sockets {
		if s.Process == "sshd" && !slices.Contains(ports, s.Port) {
			ports = append(ports, s.Port)
		}
	}
	return ports
}

// sshUnit is the systemd unit of sshd.
func (h *Host) sshUnit() string {
	for _, s := range h.Sockets {
		if s.Process == "sshd" && s.Container == "" && s.Unit != "" {
			return strings.TrimSuffix(s.Unit, ".service")
		}
	}
	if h.Family() == "rhel" {
		return "sshd"
	}
	return "ssh"
}

// loginTunnel returns the private network over which sshd answers, and the address of the host in it.
func (h *Host) loginTunnel(port int) (HostTunnel, netip.Addr, bool) {
	for _, t := range h.Tunnels {
		if !t.Active || t.Interface == "" || t.Kind != "tailscale" && t.Kind != "wireguard" {
			continue
		}
		for _, p := range t.Prefixes {
			for _, s := range h.Listening("tcp", port) {
				if bind, err := netip.ParseAddr(strings.Trim(s.Bind, "[]")); s.Bind == "*" || err == nil && (bind.IsUnspecified() || bind == p.Addr()) {
					return t, p.Addr(), true
				}
			}
		}
	}
	return HostTunnel{}, netip.Addr{}, false
}

// tailscaleNet holds the addresses Tailscale gives to machines. The interface itself carries a /32.
var tailscaleNet = netip.MustParsePrefix("100.64.0.0/10")

// networks returns the address ranges of the tunnel.
func (t HostTunnel) networks() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range t.Prefixes {
		if tailscaleNet.Contains(p.Addr()) && t.Kind == "tailscale" {
			p = tailscaleNet
		}
		if p = p.Masked(); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// renderSSHTunnelOnly closes SSH to the internet on a host that a private tunnel reaches.
func renderSSHTunnelOnly(h *Host, f core.Finding, params map[string]string) core.RemediationPlan {
	port := parseSafePort(params["port"], 22)
	if h.Windows {
		return h.closeOnWindows(f, []hostPort{{"tcp", port}})
	}
	plan := core.RemediationPlan{
		Params: map[string]string{"port": strconv.Itoa(port)},
		Notes:  "SSH answers only over the tunnel and on private networks.",
	}
	tunnel, addr, ok := h.loginTunnel(port)
	if !ok {
		plan.Before = []core.PlanNote{note("need_tunnel", "port", strconv.Itoa(port))}
		return plan
	}
	plan.Params["tunnel_interface"] = tunnel.Interface
	if h.Init != "systemd" {
		plan.Before = []core.PlanNote{note("need_systemd")}
		return plan
	}
	plan.Before = []core.PlanNote{note("login_over_tunnel", "login", sshCommand(port, addr.String()))}
	if via, err := netip.ParseAddr(h.Login); err == nil && !slices.ContainsFunc(tunnel.networks(), func(p netip.Prefix) bool { return p.Contains(via) }) {
		plan.After = []core.PlanNote{note("kyuu_over_tunnel", "old", cmp.Or(h.Address, h.Login), "new", addr.String())}
	}
	ports := []hostPort{{"tcp", port}}
	keep := h.insiders(ports...)
	keep.sessions = true
	c := h.closePorts(ports, keep)
	plan.Variant = c.variant
	h.applyGuarded(&plan, "ssh-tunnel-"+strconv.Itoa(port), c.change, c.undo)
	return plan
}

// sshCommand is the command that logs in to the host, with more options if given.
func (h *Host) sshCommand(options ...string) string {
	port := 22
	if ports := h.sshPorts(); !slices.Contains(ports, port) {
		port = ports[0]
	}
	return sshCommand(port, cmp.Or(h.Address, h.Login, "<server>"), options...)
}

func sshCommand(port int, address string, options ...string) string {
	if port != 22 {
		options = append([]string{"-p " + strconv.Itoa(port)}, options...)
	}
	return strings.Join(slices.Concat([]string{"ssh"}, options, []string{"<user>@" + address}), " ")
}

// sshdRunDir makes the directory without which sshd does not check anything. Ubuntu starts sshd with the next login after an
// update, and until then it is gone.
var sshdRunDir = run("mkdir -p -m 755 /run/sshd")

// renderSSHKeysOnly makes sshd stop taking passwords, on a host where an administrator can log in with a key.
func renderSSHKeysOnly(h *Host, _ core.Finding, _ map[string]string) core.RemediationPlan {
	port := 22
	if ports := h.sshPorts(); !slices.Contains(ports, port) {
		port = ports[0]
	}
	plan := core.RemediationPlan{Params: map[string]string{"port": strconv.Itoa(port)}}
	if h.SSHD == nil {
		return plan
	}
	if h.Init != "systemd" {
		plan.Before = []core.PlanNote{note("need_systemd")}
		return plan
	}
	if !h.SSHD.PubkeyAuth {
		plan.Before = []core.PlanNote{note("keys_off")}
		return plan
	}
	accounts, _ := h.PasswordLogins()
	admins := h.keyAdmins()
	if len(admins) == 0 {
		user := ""
		if admins := h.passwordAdmins(); len(admins) > 0 {
			user = admins[0].Name
		}
		plan.Before = []core.PlanNote{note("need_key", "command", h.addKeyCommand(user))}
		return plan
	}
	// Without passwords, a list that asks for a key and something else is no way in.
	if m := h.SSHD.AuthMethods; m != "" && !slices.Contains(strings.Fields(m), "publickey") {
		plan.Before = []core.PlanNote{note("auth_methods", "methods", m)}
		return plan
	}
	plan.Before = []core.PlanNote{note("login_with_key", "login", h.loginAs(admins[0].Name, "-o PasswordAuthentication=no"))}
	var lose []string
	for _, a := range accounts {
		if len(a.Keys) == 0 {
			lose = append(lose, a.Name)
		}
	}
	if len(lose) > 0 {
		plan.Before = append(plan.Before, note("loses_login", "accounts", strings.Join(lose, ", ")))
	}
	if h.SSHD.MatchBlocks > 0 {
		plan.After = []core.PlanNote{note("match_blocks", "count", strconv.Itoa(h.SSHD.MatchBlocks))}
	}

	settings := "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
	if h.SSHD.ChallengeResponse { // it overrides the line above
		settings += "ChallengeResponseAuthentication no\n"
	}
	reload := run("systemctl try-reload-or-restart %s", h.sshUnit())
	check := []step{ // OpenSSH 10.6 prints PasswordAuthentication, older ones passwordauthentication
		run("sshd -t"),
		run("sshd -T | grep -ix 'passwordauthentication no'"),
		run("sshd -T | grep -ix 'kbdinteractiveauthentication no'"),
		reload,
	}
	if h.Family() == "debian" {
		check = append([]step{sshdRunDir}, check...)
	}
	if h.SSHD.IncludeDir {
		// The first value counts, so the file has to come before those of the distribution and of cloud-init.
		const file = "/etc/ssh/sshd_config.d/00-kyuu.conf"
		plan.Variant = "sshd_config.d"
		h.applyGuarded(&plan, "ssh-keys", append([]step{writeFile(file, settings)}, check...), []step{run("rm -f %s", file), reload})
		return plan
	}
	plan.Variant = "sshd_config"
	remove := run("sed -i '/^# kyuu-begin/,/^# kyuu-end/d' /etc/ssh/sshd_config")
	insert := run("sed -i '1i # kyuu-begin\\n%s# kyuu-end' /etc/ssh/sshd_config", strings.ReplaceAll(settings, "\n", `\n`))
	h.applyGuarded(&plan, "ssh-keys", append([]step{remove, insert}, check...), []step{remove, reload})
	return plan
}

// AcceptsPasswords reports whether a password alone is enough for one of the ways to log in.
func (s *HostSSHD) AcceptsPasswords() bool {
	if !s.PasswordAuth || s.AuthMethods == "" {
		return s.PasswordAuth
	}
	// Each list names the methods that have to succeed one after the other.
	return slices.ContainsFunc(strings.Fields(s.AuthMethods), func(list string) bool { return !strings.Contains(list, "publickey") })
}

// PasswordLogins returns the accounts that sshd lets in with a password, or without one. known is false when the audit
// did not read which accounts have a password.
func (h *Host) PasswordLogins() (accounts []HostAccount, known bool) {
	for _, a := range h.Accounts {
		if a.HasPassword == nil {
			continue
		}
		known = true
		if h.SSHD == nil || !h.SSHD.AcceptsPasswords() || !a.Interactive || a.Expired || !h.SSHD.sshAllows(a) {
			continue
		}
		if a.UID == 0 && h.SSHD.RootLogin != "yes" {
			continue
		}
		if *a.HasPassword || a.EmptyPassword && h.SSHD.EmptyPasswords {
			accounts = append(accounts, a)
		}
	}
	return accounts, known
}

// sshAllows reports whether the user lists of sshd let the account log in.
func (s *HostSSHD) sshAllows(a HostAccount) bool {
	user := func(patterns []string) bool {
		return slices.ContainsFunc(patterns, func(p string) bool {
			name, from, limited := strings.Cut(p, "@")
			ok, err := path.Match(name, a.Name)
			return err == nil && ok && (!limited || from == "*")
		})
	}
	group := func(patterns []string) bool {
		return slices.ContainsFunc(patterns, func(p string) bool {
			return slices.ContainsFunc(a.Groups, func(g string) bool { ok, err := path.Match(p, g); return err == nil && ok })
		})
	}
	switch {
	case user(s.DenyUsers), group(s.DenyGroups):
		return false
	case len(s.AllowUsers) > 0 && !user(s.AllowUsers):
		return false
	case len(s.AllowGroups) > 0 && !group(s.AllowGroups):
		return false
	}
	return true
}

// keyAdmins returns the administrators who can log in with an SSH key, with those keys. Unknown keys, the one that
// kyuu init made for the audits, and those with the given fingerprints do not count.
func (h *Host) keyAdmins(without ...string) []HostAccount {
	if h.SSHD == nil || !h.SSHD.PubkeyAuth {
		return nil
	}
	var out []HostAccount
	for _, a := range h.Accounts {
		if !a.Admin || !a.Interactive || a.Expired || !h.SSHD.sshAllows(a) {
			continue
		}
		if a.UID == 0 && (h.SSHD.RootLogin == "no" || h.SSHD.RootLogin == "forced-commands-only") {
			continue
		}
		a.Keys = slices.DeleteFunc(slices.Clone(a.Keys), func(k HostKey) bool {
			return k.ForcedCommand || k.Comment == core.AuditKeyComment || slices.Contains(h.UnknownKeys, k.Fingerprint) || slices.Contains(without, k.Fingerprint)
		})
		if len(a.Keys) > 0 {
			out = append(out, a)
		}
	}
	return h.ownerFirst(out)
}

// ownerFirst puts the account of the person first. Commands name the first, and the person may not know another.
func (h *Host) ownerFirst(accounts []HostAccount) []HostAccount {
	slices.SortStableFunc(accounts, func(a, b HostAccount) int {
		switch h.Owner {
		case a.Name:
			return -1
		case b.Name:
			return 1
		}
		return 0
	})
	return accounts
}

// passwordAdmins returns the administrators who can log in with a password.
func (h *Host) passwordAdmins() []HostAccount {
	accounts, _ := h.PasswordLogins()
	return h.ownerFirst(slices.DeleteFunc(accounts, func(a HostAccount) bool { return !a.Admin }))
}
