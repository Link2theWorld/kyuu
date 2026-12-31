package dashboard

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// AddressBlock says what can be done about the address of an intrusion.
type AddressBlock struct {
	// Code is what keeps KYUU from blocking it when a person asks, or "".
	Code string
	// Keep is why no command to block it is shown either, or "": it would lock out more than the attacker.
	Keep string
}

// Values of AddressBlock.Keep.
const (
	KeepProtected = "protected" // a guard or a deny rule
	KeepOwner     = "owner"     // somebody who runs the servers works from there
	KeepShared    = "shared"    // many people share the address
	KeepUnknown   = "unknown"   // this console cannot check it
)

// HomeByHand is one step for a person on the server.
type HomeByHand struct {
	Commands []string `json:"cmd,omitempty"`
	Confirm  []string `json:"confirm,omitempty"` // without it, the step ends by itself
	Undo     []string `json:"undo,omitempty"`
}

// isolateCommand leaves the address that the person is logged in from, and what an address needs to stay valid: a server
// that loses its DHCP lease is gone for the person too. It is not kept over a restart.
//
// In a tunnel that ends on the server, the address is not the one that its packets come from, so it changes nothing then.
// The kernel ends the isolation: once the elements of the set time out, the rules that drop match nothing. That needs no
// program that runs on, and the rules are never there without it. One transaction replaces the rules of an earlier run.
const isolateCommand = `me=${SSH_CONNECTION%% *}; from= to= why=
dev=$(ip -o route get "$me" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p'); net=/sys/class/net/$dev
if [ -z "$me" ]; then
  case $(tty) in /dev/tty*|/dev/hvc*|/dev/console) ;; *) why='Run this right after you log in, before sudo or su.' ;; esac
elif [ "$(cat "$net/type" 2>/dev/null)" != 1 ] || [ -e "$net/tun_flags" ] || { [ -e "$net/bridge" ] && [ -z "$(ip route show default dev "$dev")" ]; }; then
  why='You are logged in through a tunnel. Log in to the public address, or use the web console of your provider.'
else
  case $me in *:*) from="ip6 saddr $me/64 accept;" to="ip6 daddr $me/64 accept;" ;; *) from="ip saddr $me accept;" to="ip daddr $me accept;" ;; esac
fi
if [ -n "$why" ]; then echo "$why Nothing was changed."; else sudo nft "add table inet kyuu_isolate; delete table inet kyuu_isolate; table inet kyuu_isolate {
  set active { type nf_proto; flags timeout; elements = { ipv4 timeout 5m, ipv6 timeout 5m }; }
  chain in { type filter hook prerouting priority -200; iif lo accept; $from udp dport { 68, 546 } accept; icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, packet-too-big } accept; icmp type destination-unreachable accept; meta nfproto @active drop; }
  chain out { type filter hook output priority -200; oif lo accept; $to udp dport { 67, 547 } accept; icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept; meta nfproto @active drop; }
}" && echo 'Isolated for 5 minutes.'; fi`

// keepCommand takes the end off. It fails once the isolation has ended: the person may come from another address by then.
const keepCommand = `sudo nft 'delete element inet kyuu_isolate active { ipv4, ipv6 }; add element inet kyuu_isolate active { ipv4, ipv6 }' 2>/dev/null && echo 'Isolated until you undo it or restart.' || echo 'The isolation has ended. Isolate the server again first.'`

const openCommand = `sudo nft 'add table inet kyuu_isolate; delete table inet kyuu_isolate' && echo 'Open again.'`

const passwordsCommand = `for u in $(sudo awk -F: '$2 ~ /^[$]/ { print $1 }' /etc/shadow); do echo "$u"; sudo passwd "$u"; done`

// Newer systems have no last.
const signInsCommand = `last -Faiw 2>/dev/null | head -n 40 | grep . || sudo journalctl -q -t sshd -t sshd-session --since -30d | grep Accepted`

// byHand returns the commands for the steps of an intrusion on a Linux server.
func byHand(x HomeIntrusion) []HomeByHand {
	out := make([]HomeByHand, intrusionStepCount)
	out[0] = HomeByHand{Commands: []string{isolateCommand}, Confirm: []string{keepCommand}, Undo: []string{openCommand}}
	out[2] = HomeByHand{Commands: []string{passwordsCommand}}
	out[3] = HomeByHand{Commands: []string{signInsCommand}}
	addr, err := netip.ParseAddr(x.IP)
	if x.Keep != "" || err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return out
	}
	addr = addr.Unmap()
	family, iptables := "ip", "iptables"
	if addr.Is6() {
		family, iptables = "ip6", "ip6tables"
	}
	table := "kyuu_" + x.ID
	out[1] = HomeByHand{
		// Before the routing, so that it holds for containers too.
		Commands: []string{fmt.Sprintf(`if [ "${SSH_CONNECTION%%%% *}" = %[1]s ]; then echo 'You are logged in from this address. Nothing was changed.'; else
  sudo nft 'add table inet %[2]s; add chain inet %[2]s in { type filter hook prerouting priority -200; }; add rule inet %[2]s in %[3]s saddr %[1]s drop' || sudo %[4]s -t mangle -I PREROUTING -s %[1]s -j DROP
fi`, addr, table, family, iptables)},
		Undo: []string{fmt.Sprintf("sudo nft delete table inet %s || sudo %s -t mangle -D PREROUTING -s %s -j DROP", table, iptables, addr)},
	}
	return out
}

// addByHand gives the intrusions on Linux servers their commands.
func (h *HomeResponse) addByHand() {
	linux := make(map[string]bool)
	for _, s := range h.Servers {
		linux[s.ID] = s.OS != "" && s.OS != "Windows" && s.OS != "macOS"
	}
	for i := range h.Intrusions {
		if x := &h.Intrusions[i]; linux[x.Host] {
			x.ByHand = byHand(*x)
		}
	}
}

// addBlock finds the action about the address on this server, or at the edge when the server has no write channel. Step 2
// is that block: it is done when KYUU has blocked the address, and open again when somebody took that back.
func (x *HomeIntrusion) addBlock(actions []EnforcementActionView, target string, marked time.Time) {
	a := blockOn(actions, target, x.IP)
	if a == nil {
		return
	}
	switch core.EnforcementStatus(a.Status) {
	case core.EnforcementActive:
		x.Block, x.Steps[1] = a.ID, true
	case core.EnforcementApplying, core.EnforcementPending:
		x.Block = a.ID
	case core.EnforcementExpired:
		// An intrusion that was handled stays so when its block ends as planned.
		x.Steps[1] = x.Steps[1] || a.CreatedAt >= x.At && x.Steps[0] && x.Steps[2] && x.Steps[3]
	case core.EnforcementRolledBack:
		x.Steps[1] = x.Steps[1] && a.UpdatedAt <= marked.UTC().Format(time.RFC3339)
	}
}

// blockOn returns the action that keeps ip out of a server or of the sites behind Cloudflare: one in effect, else the
// newest. The actions come newest first.
func blockOn(actions []EnforcementActionView, target, ip string) (newest *EnforcementActionView) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	for i := range actions {
		a := &actions[i]
		if a.TargetID != target && a.TargetID != "edge" || !slices.ContainsFunc(a.listed, func(source string) bool {
			p, err := core.ParseAddrOrPrefix(source)
			return err == nil && p.Contains(addr.Unmap())
		}) {
			continue
		}
		if a.Status == string(core.EnforcementActive) {
			return a
		}
		if newest == nil {
			newest = a
		}
	}
	return newest
}
