package containment

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// pf on macOS and BSD has an anchor for each action, com.kyuu/enf_<id>, so that a change touches no other rule. pf reads
// these anchors only when a line of its main ruleset says so. KYUU does not edit that ruleset: without the line, or while
// pf is off, a rule would do nothing, and Enforce fails. pf does not end rules by itself, so each action has a process
// that does, see pfEnder.
const (
	pfAnchor = "com.kyuu"
	pfLine   = `anchor "` + pfAnchor + `/*"`
	// pfList is the table with the sources of ActionBlockSources.
	pfList = "list"
)

// pfLabel is on every rule: the action, its expiry, how many rules it has, and the mark of the request they came with.
var pfLabel = regexp.MustCompile(`label "kyuu-(enf_[0-9a-f]{12})\|([^|"]*)\|([0-9]+)(?:\|([0-9a-f]{8}))?"`)

// ErrPFNotInUse means that pf does not read the rules of KYUU. PFSetup is what a person can do about it.
var ErrPFNotInUse = errors.New("pf does not read the rules of KYUU")

// PFSetup returns the commands for the terminal of a Mac that make pf read the rules of KYUU, and those that undo them.
// pf is off again after a restart of the Mac, and the last command turns it on.
func PFSetup() (do, undo []string) {
	return []string{
		`grep -qxF '` + pfLine + `' /etc/pf.conf || printf '\n%s\n' '` + pfLine + `' | sudo tee -a /etc/pf.conf`,
		`sudo pfctl -nf /etc/pf.conf && sudo pfctl -f /etc/pf.conf`,
		`sudo pfctl -E 2>&1 | sudo tee /var/run/kyuu-pf.token`,
	}, []string{
		`sudo sed -i '' '/^anchor "com\.kyuu\/\*"$/d' /etc/pf.conf`,
		`sudo pfctl -f /etc/pf.conf`,
		`sudo pfctl -X "$(awk '/^Token/ { print $3 }' /var/run/kyuu-pf.token)"`,
	}
}

// pfEnder ends the rules of one request without KYUU: $1 is their anchor, $2 their mark, $3 when they end, and $4 for how
// many seconds they last at most, should the clock be set back. Each line of the input has the time at which a source of a
// list is let go before that, and the source. It looks every 10 seconds, because a sleep stands still while the Mac sleeps.
// Rules with another mark are of a later request, which has a process of its own. The rules can come up to a minute after
// the process.
const pfEnder = `
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LIST=$(cat)
set -m
(
    trap '' HUP
    first() { NEXT=$(printf '%s\n' "$LIST" | head -n 1); NEXT=${NEXT%% *}; }
    first
    lasted=0 missed=0
    while sleep 10; do
        lasted=$((lasted + 10)) now=$(date +%s)
        case $(/sbin/pfctl -a "$1" -s rules) in
            *"|$2\""*) missed=0 ;;
            *'label "kyuu-'*) exit ;;
            *) missed=$((missed + 1)); [ "$missed" -lt 12 ] || exit; continue ;;
        esac
        if [ "$now" -ge "$3" ] || [ "$lasted" -ge "$4" ]; then
            /sbin/pfctl -a "$1" -F rules
        elif [ "${NEXT:-$3}" -le "$now" ]; then
            printf '%s\n' "$LIST" | awk -v now="$now" '$1 <= now { print $2 }' | /sbin/pfctl -a "$1" -t ` + pfList + ` -T delete -f - || continue
            LIST=$(printf '%s\n' "$LIST" | awk -v now="$now" '$1 > now')
            first
        fi
    done
) </dev/null >/dev/null 2>&1 &
`

func (c *LocalHostChannel) pfctl(ctx context.Context, stdin string, args ...string) (string, error) {
	return c.cfg.Run(ctx, stdin, append([]string{"/sbin/pfctl"}, args...)...)
}

// pfInForce fails when rules in the anchors of KYUU would do nothing.
func (c *LocalHostChannel) pfInForce(ctx context.Context) error {
	info, err := c.pfctl(ctx, "", "-s", "info")
	if err != nil {
		return err
	}
	rules, err := c.pfctl(ctx, "", "-s", "rules")
	if err != nil {
		return err
	}
	var why []string
	if !strings.Contains(info, "Status: Enabled") {
		why = append(why, "pf is off")
	}
	if !slices.ContainsFunc(strings.Split(rules, "\n"), func(line string) bool { return strings.HasPrefix(strings.TrimSpace(line), pfLine) }) {
		why = append(why, "the line "+pfLine+" is missing in /etc/pf.conf")
	}
	if len(why) > 0 {
		return fmt.Errorf("%w: %s", ErrPFNotInUse, strings.Join(why, ", and "))
	}
	return nil
}

func (c *LocalHostChannel) enforcePF(ctx context.Context, req EnforceRequest) (EnforceReceipt, error) {
	rc := EnforceReceipt{Op: string(req.Op), Status: "ok", ID: req.ID, Backend: "pf", Families: "4,6", Time: c.cfg.Clock().UTC().Truncate(time.Second)}
	fail := func(err error) (EnforceReceipt, error) {
		rc.Status = "error"
		return rc, fmt.Errorf("containment: pf: %w", err)
	}
	switch req.Op {
	case EnforceChange:
		// A table does not say until when its addresses are blocked, so every request brings all of them.
		return fail(ErrSourcesNotThere)
	case EnforceApply, EnforceRenew:
		if err := c.pfInForce(ctx); err != nil {
			return fail(err)
		}
		if req.Kind == ActionBlockSources {
			var err error
			if req.Sources, rc.Skipped, err = c.pfSources(ctx, req); err != nil {
				return fail(err)
			}
			if len(req.Sources) == 0 {
				_, err := c.pfctl(ctx, "", "-a", pfAnchor+"/"+req.ID, "-F", "rules")
				return fail(errors.Join(ErrNoSources, err))
			}
		}
		mark, err := pfMark()
		if err != nil {
			return fail(err)
		}
		rules, table, err := pfRules(req, mark)
		if err != nil {
			return fail(err)
		}
		if err := c.pfEnds(ctx, req, mark); err != nil {
			return fail(fmt.Errorf("nothing would end the rules: %w", err))
		}
		if _, err := c.pfctl(ctx, table+"\n"+strings.Join(rules, "\n")+"\n", "-a", pfAnchor+"/"+req.ID, "-f", "-"); err != nil {
			return fail(err)
		}
		c.pfCut(ctx, req)
		there, err := c.pfActions(ctx, req.ID)
		if err != nil {
			rc.Error = "read_failed"
			return fail(err)
		}
		if !slices.ContainsFunc(there, func(a pfAction) bool {
			return a.mark == mark && a.Rules == len(rules) && a.sources.N == len(req.Sources)
		}) {
			return fail(errors.New("the rules were accepted but are not there"))
		}
		rc.Rules, rc.Expires = len(rules), enforceTime(req.Expires)
		return rc, nil
	case EnforceRollback, EnforceOff:
		ids := []string{req.ID}
		if req.Op == EnforceOff {
			var err error
			if ids, err = c.pfAnchors(ctx); err != nil {
				return fail(err)
			}
		}
		// Every anchor is tried, whatever became of the one before. What pf lists afterwards tells what is left. A table goes
		// with the last rule that uses it.
		said := make(map[string]error)
		for _, id := range ids {
			_, said[id] = c.pfctl(ctx, "", "-a", pfAnchor+"/"+id, "-F", "rules")
		}
		left, err := c.pfActions(ctx, ids...)
		var why []string
		for _, a := range left {
			rc.Left = append(rc.Left, fmt.Sprintf("pf,%s/%s,%d", pfAnchor, a.ID, a.Rules))
			if said[a.ID] != nil {
				why = append(why, said[a.ID].Error())
			}
		}
		if err != nil {
			rc.Error = "read_failed"
			why = append(why, err.Error())
		}
		if len(rc.Left) > 0 {
			rc.Error = "rules_left"
			why = append([]string{"rules are left (" + strings.Join(rc.Left, " ") + ")"}, why...)
		}
		if len(why) > 0 {
			return fail(errors.New(strings.Join(why, "; ")))
		}
		return rc, nil
	default:
		ids, err := c.pfAnchors(ctx)
		if err != nil {
			return fail(err)
		}
		actions, err := c.pfActions(ctx, ids...)
		if err != nil {
			rc.Error = "read_failed"
			return fail(err)
		}
		inForce := c.pfInForce(ctx) == nil
		rc.Active = make(map[string]int)
		for _, a := range actions {
			if a.State == RulesInEffect && !inForce {
				a.State = RulesUnused
			}
			if a.sources.N > 0 {
				if rc.Sources == nil {
					rc.Sources = make(map[string]HostSources)
				}
				rc.Sources[a.ID] = a.sources
			}
			rc.Active[a.ID] = a.Rules
			rc.Actions = append(rc.Actions, a.HostAction)
			rc.InspectRules = append(rc.InspectRules, EnforceInspectedRule{ID: a.ID, Chain: pfAnchor + "/" + a.ID, Expires: a.Expires})
		}
		return rc, nil
	}
}

// pfAnchors lists the actions that have an anchor.
func (c *LocalHostChannel) pfAnchors(ctx context.Context) ([]string, error) {
	out, err := c.pfctl(ctx, "", "-a", pfAnchor, "-s", "Anchors")
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, name := range strings.Fields(out) {
		if id := strings.TrimPrefix(name, pfAnchor+"/"); ValidEnforceID(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// pfAction is an action with rules in pf.
type pfAction struct {
	HostAction
	mark    string
	sources HostSources // of a list
}

// pfActions reads the rules of the actions. The error names those that could not be read.
func (c *LocalHostChannel) pfActions(ctx context.Context, ids ...string) ([]pfAction, error) {
	var (
		out    []pfAction
		unread []string
		why    error
	)
	for _, id := range ids {
		rules, err := c.pfctl(ctx, "", "-a", pfAnchor+"/"+id, "-s", "rules")
		m := pfLabel.FindAllStringSubmatch(rules, -1)
		var sources HostSources
		if err == nil && strings.Contains(rules, "<"+pfList+">") {
			sources, err = c.pfHeld(ctx, id)
		}
		if err != nil {
			unread, why = append(unread, id), err
			continue
		}
		if len(m) > 0 {
			a := pfAction{HostAction{ID: id, State: RulesInEffect, Expires: m[0][2], Rules: len(m)}, m[0][4], sources}
			switch {
			case m[0][3] != strconv.Itoa(len(m)):
				a.State = RulesPartial
			case a.mark == "":
				a.State = RulesOld // nothing ends them
			}
			out = append(out, a)
		}
	}
	if len(unread) > 0 {
		return out, fmt.Errorf("the rules of %s could not be read: %w", strings.Join(unread, " "), why)
	}
	return out, nil
}

// pfHeld reads the list of an action.
func (c *LocalHostChannel) pfHeld(ctx context.Context, id string) (HostSources, error) {
	out, err := c.pfctl(ctx, "", "-a", pfAnchor+"/"+id, "-t", pfList, "-T", "show")
	var held []SourceBlock
	for _, source := range strings.Fields(out) {
		held = append(held, SourceBlock{Source: source})
	}
	return HostSources{N: len(held), Digest: sourcesDigest(held)}, err
}

func pfMark() (string, error) {
	var b [4]byte
	_, err := rand.Read(b[:])
	return hex.EncodeToString(b[:]), err
}

// pfRules renders the rules of one action, and the table they use.
func pfRules(req EnforceRequest, mark string) (rules []string, table string, err error) {
	client, sshPort := sshClient()
	switch req.Kind {
	case ActionBlockSource:
		src, err := core.ParseAddrOrPrefix(req.Src)
		if err != nil {
			return nil, "", err
		}
		if client.IsValid() && src.Contains(client) {
			return nil, "", fmt.Errorf("%s contains the address of this SSH session", req.Src)
		}
		// pf cannot tell the packets of an open connection by themselves, so the owner stays free of the block.
		entries := []string{src.String()}
		for _, o := range req.Owners {
			entries = append(entries, "!"+o)
		}
		rules, table = pfBlock("source", entries)
	case ActionBlockSources:
		var entries []string
		for _, s := range req.Sources {
			entries = append(entries, s.Source)
		}
		rules, table = pfBlock(pfList, entries)
	case ActionRestrictServicePort:
		if req.Port == 22 || strconv.Itoa(req.Port) == sshPort {
			return nil, "", fmt.Errorf("port %d carries SSH", req.Port)
		}
		allow := slices.Concat(builtinAllowV4, builtinAllowV6, req.Allow)
		if client.IsValid() {
			allow = append(allow, client.String())
		}
		rules, table = []string{fmt.Sprintf("block drop in quick on ! lo0 proto tcp from ! <allow> to any port %d", req.Port)}, pfTable("allow", allow)
	default:
		// pf blocks a source that is over a limit until somebody lets it in again, and does not look into packets.
		return nil, "", fmt.Errorf("%s is not possible with pf", req.Kind)
	}
	for i := range rules {
		rules[i] += fmt.Sprintf(` label "kyuu-%s|%s|%d|%s"`, req.ID, enforceTime(req.Expires), len(rules), mark)
	}
	return rules, table, nil
}

func pfBlock(name string, entries []string) ([]string, string) {
	return []string{"block drop in quick from <" + name + "> to any", "block drop out quick from any to <" + name + ">"}, pfTable(name, entries)
}

func pfTable(name string, entries []string) string {
	return "table <" + name + "> { " + strings.Join(sortedUnique(entries), ", ") + " }"
}

// pfSources returns the sources of a list that can be blocked, as pf writes them, and why the others cannot. The words are
// those of kyuu-enforce.sh.
func (c *LocalHostChannel) pfSources(ctx context.Context, req EnforceRequest) (block []SourceBlock, skip []SkippedSource, err error) {
	peers, err := c.sshPeers(ctx)
	if err != nil {
		return nil, nil, err
	}
	allowed, err := ParseProtectedCIDRs(slices.Concat(builtinAllowV4, builtinAllowV6, req.Allow))
	if err != nil {
		return nil, nil, err
	}
	owners, err := ParseProtectedCIDRs(req.Owners)
	if err != nil {
		return nil, nil, err
	}
	type spared struct {
		why string
		at  []netip.Prefix
	}
	all := []spared{{"protected", slices.Concat(mandatoryProtectedCIDRs, ipv4InIPv6)}, {"self", hostPrefixes(DetectLocalHostIPs())}, {"ssh", peers}, {"allowed", allowed}, {"owner", owners}}
	now, seen := c.cfg.Clock(), make(map[string]bool)
	for _, s := range req.Sources {
		p, err := core.ParseAddrOrPrefix(s.Source)
		if s.Source, _ = listed(s.Source); err != nil || seen[s.Source] || !s.Expires.After(now) {
			continue
		}
		seen[s.Source] = true
		if i := slices.IndexFunc(all, func(o spared) bool { return slices.ContainsFunc(o.at, p.Overlaps) }); i >= 0 {
			skip = append(skip, SkippedSource{s.Source, all[i].why})
			continue
		}
		block = append(block, s)
	}
	return block, skip, nil
}

// sshPeers returns who is connected to the SSH server of this Mac, logged in or not: macOS does not say who is.
func (c *LocalHostChannel) sshPeers(ctx context.Context) ([]netip.Prefix, error) {
	client, sshPort := sshClient()
	out, err := c.cfg.Run(ctx, "", "/usr/sbin/netstat", "-anl", "-p", "tcp")
	if err != nil {
		return nil, fmt.Errorf("who is connected over SSH could not be read: %w", err)
	}
	var peers []netip.Addr
	if client.IsValid() {
		peers = append(peers, client)
	}
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 6 || f[5] != "ESTABLISHED" {
			continue
		}
		at, from := strings.LastIndex(f[3], "."), strings.LastIndex(f[4], ".")
		if port := f[3][at+1:]; from > 0 && (port == "22" || port == sshPort) {
			if a, err := netip.ParseAddr(f[4][:from]); err == nil {
				peers = append(peers, a.Unmap())
			}
		}
	}
	return hostPrefixes(peers), nil
}

func hostPrefixes(addrs []netip.Addr) []netip.Prefix {
	out := make([]netip.Prefix, len(addrs))
	for i, a := range addrs {
		out[i] = netip.PrefixFrom(a.WithZone(""), a.BitLen())
	}
	return out
}

// pfEnds starts the process that ends the rules of a request.
func (c *LocalHostChannel) pfEnds(ctx context.Context, req EnforceRequest, mark string) error {
	now := c.cfg.Clock()
	life := req.Expires.Sub(now)
	if req.Life > 0 {
		life = min(life, req.Life)
	}
	ends := now.Add(life)
	sources := slices.DeleteFunc(slices.Clone(req.Sources), func(s SourceBlock) bool { return !s.Expires.Before(ends) })
	slices.SortStableFunc(sources, func(a, b SourceBlock) int { return a.Expires.Compare(b.Expires) })
	var early strings.Builder
	for _, s := range sources {
		fmt.Fprintf(&early, "%d %s\n", s.Expires.Unix(), s.Source)
	}
	_, err := c.cfg.Run(ctx, early.String(), "/bin/sh", "-c", pfEnder, "kyuu-pf-ender", pfAnchor+"/"+req.ID, mark,
		strconv.FormatInt(ends.Unix(), 10), strconv.FormatInt(int64(life/time.Second), 10))
	return err
}

// pfCut ends the connections of what is blocked that pf lets pass without a look at the rules.
func (c *LocalHostChannel) pfCut(ctx context.Context, req EnforceRequest) {
	kill := func(src string) {
		anywhere := map[int]string{4: "0.0.0.0/0", 6: "::/0"}[enforceFamilyOf(src)]
		_, _ = c.pfctl(ctx, "", "-k", src)
		_, _ = c.pfctl(ctx, "", "-k", anywhere, "-k", src)
	}
	var blocked func(netip.Prefix) bool
	switch {
	case req.Kind == ActionBlockSource && len(req.Owners) == 0:
		kill(req.Src)
		return
	case req.Kind == ActionBlockSource:
		src, _ := core.ParseAddrOrPrefix(req.Src)
		blocked = func(p netip.Prefix) bool {
			return src.Overlaps(p) && !slices.ContainsFunc(req.Owners, func(o string) bool {
				at, err := core.ParseAddrOrPrefix(o)
				return err == nil && at.Overlaps(p)
			})
		}
	case req.Kind == ActionBlockSources:
		blocked = covers(req.Sources)
	default:
		return
	}
	states, _ := c.pfctl(ctx, "", "-s", "states")
	seen := make(map[string]bool)
	for _, f := range strings.Fields(states) { // 192.0.2.7:50000 or 2001:db8::7[50000], also in parentheses
		host, _, _ := strings.Cut(strings.Trim(f, "()"), "[")
		if strings.Count(host, ":") == 1 {
			host, _, _ = strings.Cut(host, ":")
		}
		if a, err := netip.ParseAddr(host); err == nil && !seen[host] && blocked(netip.PrefixFrom(a.WithZone(""), a.BitLen())) {
			seen[host] = true
			kill(host)
		}
	}
}
