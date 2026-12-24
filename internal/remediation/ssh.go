package remediation

import (
	"fmt"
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
func renderSSHTunnelOnly(h *Host, _ core.Finding, params map[string]string) core.RemediationPlan {
	port := parseSafePort(params["port"], 22)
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
	login := "ssh <user>@" + addr.String()
	if port != 22 {
		login = fmt.Sprintf("ssh -p %d <user>@%s", port, addr)
	}
	plan.Before = []core.PlanNote{note("login_over_tunnel", "login", login)}
	if via, err := netip.ParseAddr(h.Login); err == nil && !slices.ContainsFunc(tunnel.networks(), func(p netip.Prefix) bool { return p.Contains(via) }) {
		plan.Before = append(plan.Before, note("kyuu_over_tunnel", "old", via.String(), "new", addr.String()))
	}
	keep := keepOpen{interfaces: []string{tunnel.Interface}, sources: h.privateClients("tcp", port), sessions: true}
	if h.Firewall.Manager == "firewalld" {
		// The tunnel interface is in the same zone as the uplink, so its addresses tell them apart.
		keep.sources = append(tunnel.networks(), keep.sources...)
	}
	c := h.closePort("tcp", port, keep)
	plan.Variant = c.variant
	cmd, confirm := guarded("ssh", c.change, c.undo)
	plan.Commands, plan.Confirm, plan.Undo = []string{cmd}, []string{confirm}, commands(c.undo)
	return plan
}

// privateClients returns the machines on private networks that use a port now.
func (h *Host) privateClients(proto string, port int) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range h.Listening(proto, port) {
		for _, c := range s.Clients {
			p := netip.PrefixFrom(c.Peer, c.Peer.BitLen())
			if c.Peer.IsPrivate() && !h.inTunnel(c.Peer) && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func (h *Host) inTunnel(a netip.Addr) bool {
	return slices.ContainsFunc(h.Tunnels, func(t HostTunnel) bool {
		return slices.ContainsFunc(t.networks(), func(p netip.Prefix) bool { return p.Contains(a) })
	})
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

// keyAdmins returns the administrators who can log in with an SSH key.
func (h *Host) keyAdmins() []HostAccount {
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
		if slices.ContainsFunc(a.Keys, func(k HostKey) bool { return !k.ForcedCommand }) {
			out = append(out, a)
		}
	}
	return out
}
