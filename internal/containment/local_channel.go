package containment

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// PFAnchorName is the isolated PF anchor exclusively managed by KYUU on macOS/BSD hosts.
	PFAnchorName = "com.kyuu"
)

// LocalHostChannelConfig configures atomic local firewall hot-deployment for local targets.
type LocalHostChannelConfig struct {
	TargetIDs   []string // local target IDs served by this channel (if empty, serves "local")
	Backend     string   // "", "nftables", "iptables", "pf" (auto-detected if empty)
	SSHPort     int      // local SSH port protected from restriction/rate-limiting (default 22)
	SSHClientIP string   // optional active SSH client IP (auto-detected from SSH_CLIENT if empty)
	AllowCIDRs  []string // operator allowlisted CIDRs
	Policy      Policy
	Runner      StdinCommandRunner
	Clock       func() time.Time
	// Binary overrides (optional; defaults use allowlisted absolute paths).
	NFTBin             string
	IPTablesBin        string
	IP6TablesBin       string
	IPTablesSaveBin    string
	IPTablesRestoreBin string
	IP6TablesSaveBin   string
	IP6TablesRestoreBin string
	PFctlBin           string
}

// LocalHostChannel implements HostChannel for local hosts using atomic nftables, iptables+snapshot, or pf anchors.
// Zero shell interpolation: all invocations use allowlisted absolute binaries via StdinCommandRunner.
type LocalHostChannel struct {
	mu              sync.Mutex
	targets         map[string]bool
	backend         string
	sshPort         int
	sshClientIP     string
	allowCIDRs      []string
	policy          Policy
	runner          StdinCommandRunner
	clock           func() time.Time
	nftBin          string
	iptBin          string
	ip6tBin         string
	iptSaveBin      string
	iptRestoreBin   string
	ip6tSaveBin     string
	ip6tRestoreBin  string
	pfctlBin        string
	active          map[string]EnforceRequest
}

var (
	_ HostChannel  = (*LocalHostChannel)(nil)
	_ activeLoader = (*LocalHostChannel)(nil)
	_ activeLoader = (*MultiHostChannel)(nil)
)

// NewLocalHostChannel creates a local atomic firewall HostChannel.
func NewLocalHostChannel(cfg LocalHostChannelConfig) *LocalHostChannel {
	targets := make(map[string]bool)
	for _, id := range cfg.TargetIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			targets[trimmed] = true
		}
	}
	if len(targets) == 0 {
		targets["local"] = true
	}
	runner := cfg.Runner
	if runner == nil {
		runner = NewExecCommandRunner()
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	pol := cfg.Policy
	if len(pol.ProtectedCIDRs) == 0 && len(pol.AllowedActions) == 0 {
		pol = DefaultPolicy()
	} else {
		pol.ProtectedCIDRs = append([]netip.Prefix(nil), pol.ProtectedCIDRs...)
	}
	for _, raw := range cfg.AllowCIDRs {
		if p, err := core.ParseAddrOrPrefix(raw); err == nil {
			pol.ProtectedCIDRs = append(pol.ProtectedCIDRs, p)
		}
	}
	sshPort := cfg.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}
	sshClient := strings.TrimSpace(cfg.SSHClientIP)
	if sshClient == "" {
		sshClient = parseSSHClientEnv()
	}

	nftBin := firstNonEmpty(cfg.NFTBin, detectBinary("/usr/sbin/nft", "/sbin/nft"))
	if nftBin == "" {
		nftBin = BinNFT
	}
	iptBin := firstNonEmpty(cfg.IPTablesBin, detectBinary("/sbin/iptables", "/usr/sbin/iptables"))
	if iptBin == "" {
		iptBin = BinIPTables
	}
	ip6tBin := firstNonEmpty(cfg.IP6TablesBin, detectBinary("/sbin/ip6tables", "/usr/sbin/ip6tables"))
	if ip6tBin == "" {
		ip6tBin = BinIP6Tables
	}
	pfBin := firstNonEmpty(cfg.PFctlBin, "/sbin/pfctl")

	backend := strings.ToLower(strings.TrimSpace(cfg.Backend))
	if backend == "" {
		backend = detectLocalFirewallBackend(nftBin, iptBin, pfBin)
	}

	return &LocalHostChannel{
		targets:        targets,
		backend:        backend,
		sshPort:        sshPort,
		sshClientIP:    sshClient,
		allowCIDRs:     append([]string(nil), cfg.AllowCIDRs...),
		policy:         pol,
		runner:         runner,
		clock:          clock,
		nftBin:         nftBin,
		iptBin:         iptBin,
		ip6tBin:        ip6tBin,
		iptSaveBin:     strings.TrimSpace(cfg.IPTablesSaveBin),
		iptRestoreBin:  strings.TrimSpace(cfg.IPTablesRestoreBin),
		ip6tSaveBin:    strings.TrimSpace(cfg.IP6TablesSaveBin),
		ip6tRestoreBin: strings.TrimSpace(cfg.IP6TablesRestoreBin),
		pfctlBin:       pfBin,
		active:         make(map[string]EnforceRequest),
	}
}

// Name identifies the channel in receipts.
func (c *LocalHostChannel) Name() string { return "local_atomic_" + c.backend }

// Backend reports the resolved local firewall backend ("nftables", "iptables", or "pf").
func (c *LocalHostChannel) Backend() string { return c.backend }

// Available reports whether targetID is handled by this LocalHostChannel.
func (c *LocalHostChannel) Available(targetID string) bool {
	if c == nil {
		return false
	}
	return c.targets[strings.TrimSpace(targetID)]
}

// Enforce executes one typed firewall request atomically on the local host with anti-lockout guards.
func (c *LocalHostChannel) Enforce(ctx context.Context, targetID string, req EnforceRequest) (EnforceReceipt, error) {
	if !c.Available(targetID) {
		return EnforceReceipt{}, fmt.Errorf("containment: local firewall channel not configured for target %q", targetID)
	}
	if err := req.Validate(); err != nil {
		return EnforceReceipt{Op: string(req.Op), Status: "error", Error: "invalid_request", ID: req.ID}, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	backend := c.backend
	if b := strings.ToLower(strings.TrimSpace(req.Backend)); b != "" {
		backend = b
	}
	if req.Kind == ActionBlockOOBEgress && backend == "nftables" {
		// nftables has no xt_string match; route OOB egress string matching to iptables when requested.
		backend = "iptables"
	}

	switch req.Op {
	case EnforceApply, EnforceRenew:
		if err := c.checkLocalGuards(req); err != nil {
			return EnforceReceipt{Op: string(req.Op), Status: "error", Error: "safety_guard", ID: req.ID, Backend: backend}, err
		}
		return c.applyLocked(ctx, backend, req)
	case EnforceRollback:
		return c.rollbackLocked(ctx, backend, req.ID)
	case EnforceList, EnforceInspect:
		return c.inspectLocked(ctx, backend, req.Op)
	case EnforceOff:
		return c.offLocked(ctx, strings.ToLower(strings.TrimSpace(req.Backend)))
	default:
		return EnforceReceipt{Op: string(req.Op), Status: "error", Error: "unknown_op"}, invalidf("unknown op %q", req.Op)
	}
}

func (c *LocalHostChannel) checkLocalGuards(req EnforceRequest) error {
	now := c.clock().UTC()
	if !req.Expires.After(now) {
		return fmt.Errorf("%w: expires_at %s is not in the future", ErrInvalidSpec, req.Expires)
	}
	if req.Expires.Sub(now) > MaxBlockTTL+10*time.Minute {
		return fmt.Errorf("%w: expires_at exceeds 168h hard ceiling", ErrInvalidSpec)
	}
	switch req.Kind {
	case ActionRestrictServicePort, ActionRateLimitPort:
		if req.Port == 22 || req.Port == c.sshPort {
			return fmt.Errorf("%w: refusing to restrict or throttle SSH port %d", ErrSafetyGuardBlocked, req.Port)
		}
	case ActionBlockSource:
		p, err := core.ParseAddrOrPrefix(req.Src)
		if err != nil {
			return err
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
			return fmt.Errorf("%w: network %s wider than /8 (IPv4) or /32 (IPv6)", ErrSafetyGuardBlocked, p)
		}
		if p.Addr().Is6() {
			for _, emb := range localIPv4EmbeddedV6CIDRs {
				if p.Overlaps(emb) {
					return fmt.Errorf("%w: %w: IPv6 source %s overlaps IPv4-embedded prefix %s", ErrSafetyGuardBlocked, ErrProtectedIP, p, emb)
				}
			}
		}
		if p.Bits() == p.Addr().BitLen() {
			if err := c.policy.CheckIPAllowed(p.Addr()); err != nil {
				return err
			}
		} else {
			for _, prot := range append(MandatoryProtectedCIDRs(), c.policy.ProtectedCIDRs...) {
				if prot.IsValid() && p.Overlaps(normalizePrefix(prot)) {
					return fmt.Errorf("%w: %w: %s overlaps protected CIDR %s", ErrSafetyGuardBlocked, ErrProtectedIP, p, prot)
				}
			}
			for _, hip := range c.policy.HostIPs {
				if hip.IsValid() && p.Contains(hip.Unmap()) {
					return fmt.Errorf("%w: %w: %s contains host IP %s", ErrSafetyGuardBlocked, ErrProtectedIP, p, hip)
				}
			}
		}
		if c.sshClientIP != "" {
			if sshAddr, err := netip.ParseAddr(c.sshClientIP); err == nil && p.Contains(sshAddr.Unmap()) {
				return fmt.Errorf("%w: %w: refusing to block active SSH client %s", ErrSafetyGuardBlocked, ErrProtectedIP, c.sshClientIP)
			}
		}
	}
	return nil
}

func (c *LocalHostChannel) applyLocked(ctx context.Context, backend string, req EnforceRequest) (EnforceReceipt, error) {
	prev, hadPrev := c.active[req.ID]
	req.Backend = backend
	c.active[req.ID] = req
	restoreMap := func() {
		if hadPrev {
			c.active[req.ID] = prev
		} else {
			delete(c.active, req.ID)
		}
	}

	switch backend {
	case "nftables":
		count, reason, err := c.commitNFTLocked(ctx)
		if err != nil {
			restoreMap()
			return EnforceReceipt{Op: string(req.Op), Status: "error", Error: reason, ID: req.ID, Backend: backend}, err
		}
		return EnforceReceipt{
			Op:       string(req.Op),
			Status:   "ok",
			ID:       req.ID,
			Backend:  "nftables",
			Rules:    count,
			Families: "4,6",
			Expires:  enforceTime(req.Expires),
		}, nil

	case "pf":
		script, count, err := RenderPFAnchorRuleset(c.activeOn(backend), c.sshPort, c.sshClientIP, c.allowCIDRs, c.clock().UTC())
		if err != nil {
			restoreMap()
			return EnforceReceipt{Op: string(req.Op), Status: "error", Error: "render_failed", ID: req.ID, Backend: backend}, err
		}
		if err := CommitPFAnchorAtomic(ctx, c.runner, c.pfctlBin, script); err != nil {
			restoreMap()
			return EnforceReceipt{Op: string(req.Op), Status: "error", Error: "pf_commit_failed", ID: req.ID, Backend: backend}, err
		}
		return EnforceReceipt{
			Op:       string(req.Op),
			Status:   "ok",
			ID:       req.ID,
			Backend:  "pf",
			Rules:    count,
			Families: "4,6",
			Expires:  enforceTime(req.Expires),
		}, nil

	default:
		// iptables/ip6tables with pre-mutation snapshot rollback on failure.
		count, err := c.applyIPTablesWithRollbackLocked(ctx, req)
		if err != nil {
			restoreMap()
			return EnforceReceipt{Op: string(req.Op), Status: "error", Error: "iptables_failed", ID: req.ID, Backend: "iptables"}, err
		}
		if hadPrev && prev.Backend == backend {
			c.deleteIPTablesLocked(ctx, prev)
		}
		return EnforceReceipt{
			Op:       string(req.Op),
			Status:   "ok",
			ID:       req.ID,
			Backend:  "iptables",
			Rules:    count,
			Families: "4,6",
			Expires:  enforceTime(req.Expires),
		}, nil
	}
}

func (c *LocalHostChannel) rollbackLocked(ctx context.Context, backend, id string) (EnforceReceipt, error) {
	prev, existed := c.active[id]
	delete(c.active, id)
	restoreMap := func() {
		if existed {
			c.active[id] = prev
		}
	}

	switch backend {
	case "nftables":
		count, reason, err := c.commitNFTLocked(ctx)
		if err != nil {
			restoreMap()
			return EnforceReceipt{Op: string(EnforceRollback), Status: "error", Error: reason, ID: id, Backend: backend}, err
		}
		return EnforceReceipt{Op: string(EnforceRollback), Status: "ok", ID: id, Backend: "nftables", Rules: count, Families: "4,6"}, nil

	case "pf":
		script, count, err := RenderPFAnchorRuleset(c.activeOn(backend), c.sshPort, c.sshClientIP, c.allowCIDRs, c.clock().UTC())
		if err != nil {
			restoreMap()
			return EnforceReceipt{Op: string(EnforceRollback), Status: "error", Error: "render_failed", ID: id, Backend: backend}, err
		}
		if err := CommitPFAnchorAtomic(ctx, c.runner, c.pfctlBin, script); err != nil {
			restoreMap()
			return EnforceReceipt{Op: string(EnforceRollback), Status: "error", Error: "pf_commit_failed", ID: id, Backend: backend}, err
		}
		return EnforceReceipt{Op: string(EnforceRollback), Status: "ok", ID: id, Backend: "pf", Rules: count, Families: "4,6"}, nil

	default:
		if existed {
			c.deleteIPTablesLocked(ctx, prev)
		}
		return EnforceReceipt{Op: string(EnforceRollback), Status: "ok", ID: id, Backend: "iptables", Families: "4,6"}, nil
	}
}

// commitNFTLocked writes the whole ruleset. reason names the failed stage.
func (c *LocalHostChannel) commitNFTLocked(ctx context.Context) (count int, reason string, err error) {
	opts := NFTablesRenderOptions{
		SSHPort:      c.sshPort,
		SSHClientIP:  c.sshClientIP,
		AllowCIDRs:   c.allowCIDRs,
		Now:          c.clock().UTC(),
		IncludeFlush: true,
		KernelExpiry: true,
	}
	for {
		var script string
		if script, count, err = RenderNFTablesRuleset(c.activeOn("nftables"), opts); err != nil {
			return 0, "render_failed", err
		}
		err = CommitNFTablesAtomic(ctx, c.runner, c.nftBin, script)
		if errors.Is(err, ErrNFTablesSyntaxFailed) && opts.KernelExpiry {
			opts.KernelExpiry = false // nft or the kernel is too old for "meta time"
			continue
		}
		if err != nil {
			return 0, "nft_commit_failed", err
		}
		return count, "", nil
	}
}

// activeOn returns the active requests whose rules are on backend.
func (c *LocalHostChannel) activeOn(backend string) map[string]EnforceRequest {
	out := make(map[string]EnforceRequest, len(c.active))
	for id, req := range c.active {
		if firstNonEmpty(req.Backend, c.backend) == backend {
			out[id] = req
		}
	}
	return out
}

func (c *LocalHostChannel) deleteIPTablesLocked(ctx context.Context, req EnforceRequest) {
	cmds, err := HostRuleCommands(req, c.sshClientIP, []int{4, 6}, map[int]bool{4: false, 6: false})
	if err != nil {
		return
	}
	for _, argv := range cmds {
		_, _ = c.runner.Run(ctx, c.binForFamily(argv[0]), deleteArgvFromAdd(argv)...)
	}
}

// loadActive replaces the known requests with the stored ones: another KYUU process, or this one before a restart,
// may have changed the rules. The entry of id stays when it is not stored yet.
func (c *LocalHostChannel) loadActive(_, id string, stored storedRequests) error {
	reqs, err := stored(c.Available)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	next := make(map[string]EnforceRequest, len(reqs)+1)
	if own, ok := c.active[id]; ok {
		next[id] = own
	}
	for _, r := range reqs {
		next[r.ID] = r
	}
	c.active = next
	return nil
}

func (c *LocalHostChannel) inspectLocked(ctx context.Context, backend string, op EnforceOp) (EnforceReceipt, error) {
	rc := EnforceReceipt{
		Op:       string(op),
		Status:   "ok",
		Backend:  backend,
		Families: "4,6",
		Active:   make(map[string]int),
	}
	if backend == "nftables" {
		if out, err := c.runner.Run(ctx, c.nftBin, "list", "table", "inet", NFTablesTableName); err == nil && len(out) > 0 {
			rules, counts := ParseNFTablesInspect(string(out))
			if len(rules) > 0 {
				rc.InspectRules = rules
				rc.Active = counts
				rc.Rules = len(rules)
				return rc, nil
			}
		}
	}
	now := c.clock().UTC()
	ids := make([]string, 0, len(c.active))
	for id, req := range c.active {
		if !req.Expires.IsZero() && !now.Before(req.Expires.UTC()) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		req := c.active[id]
		rc.Active[id] = 1
		rc.InspectRules = append(rc.InspectRules, EnforceInspectedRule{
			ID:      id,
			Chain:   ChainKYUUIn,
			Kind:    string(req.Kind),
			Summary: summarizeEnforceReq(req),
			Expires: enforceTime(req.Expires),
		})
	}
	rc.Rules = len(rc.InspectRules)
	return rc, nil
}

func (c *LocalHostChannel) offLocked(ctx context.Context, explicitBackend string) (EnforceReceipt, error) {
	c.active = make(map[string]EnforceRequest)
	clearNFT := func() {
		_, _ = c.runner.Run(ctx, c.nftBin, "delete", "table", "inet", NFTablesTableName)
	}
	clearIPTables := func() {
		for _, bin := range []string{c.iptBin, c.ip6tBin} {
			for _, pair := range [][2]string{{"INPUT", ChainKYUUIn}, {"OUTPUT", ChainKYUUOut}, {"DOCKER-USER", ChainKYUUFwd}} {
				_, _ = c.runner.Run(ctx, bin, "-w", "-D", pair[0], "-j", pair[1])
			}
			for _, ch := range []string{ChainKYUUIn, ChainKYUUOut, ChainKYUUFwd} {
				_, _ = c.runner.Run(ctx, bin, "-w", "-F", ch)
				_, _ = c.runner.Run(ctx, bin, "-w", "-X", ch)
			}
		}
	}
	clearPF := func() {
		_, _ = c.runner.Run(ctx, c.pfctlBin, "-a", PFAnchorName, "-F", "rules")
	}

	switch explicitBackend {
	case "nftables":
		clearNFT()
		return EnforceReceipt{Op: string(EnforceOff), Status: "ok", Backend: "nftables", Families: "4,6"}, nil
	case "pf":
		clearPF()
		return EnforceReceipt{Op: string(EnforceOff), Status: "ok", Backend: "pf", Families: "4,6"}, nil
	case "iptables":
		clearIPTables()
		return EnforceReceipt{Op: string(EnforceOff), Status: "ok", Backend: "iptables", Families: "4,6"}, nil
	default:
		// Emergency off without an explicit backend clears all active host firewall backends
		// (e.g. mixed nftables + iptables hosts where block_oob_egress routed to iptables).
		if c.backend == "pf" {
			clearPF()
		} else {
			clearNFT()
			clearIPTables()
		}
		return EnforceReceipt{Op: string(EnforceOff), Status: "ok", Backend: c.backend, Families: "4,6"}, nil
	}
}

var localIPv4EmbeddedV6CIDRs = []netip.Prefix{
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("::/96"),
}

func (c *LocalHostChannel) applyIPTablesWithRollbackLocked(ctx context.Context, req EnforceRequest) (int, error) {
	// Capture IPv4 and IPv6 iptables-save snapshots before mutating (best-effort if save binary unavailable).
	v4SaveBin := firstNonEmpty(c.iptSaveBin, detectBinary("/sbin/iptables-save", "/usr/sbin/iptables-save"))
	v4RestoreBin := firstNonEmpty(c.iptRestoreBin, detectBinary("/sbin/iptables-restore", "/usr/sbin/iptables-restore"))
	v6SaveBin := firstNonEmpty(c.ip6tSaveBin, detectBinary("/sbin/ip6tables-save", "/usr/sbin/ip6tables-save"))
	v6RestoreBin := firstNonEmpty(c.ip6tRestoreBin, detectBinary("/sbin/ip6tables-restore", "/usr/sbin/ip6tables-restore"))

	var v4Snap, v6Snap []byte
	if v4SaveBin != "" {
		if b, err := c.runner.Run(ctx, v4SaveBin); err == nil {
			v4Snap = b
		}
	}
	if v6SaveBin != "" {
		if b, err := c.runner.Run(ctx, v6SaveBin); err == nil {
			v6Snap = b
		}
	}

	restoreSnapshots := func(applied [][]string) {
		restoredV4 := false
		if len(v4Snap) > 0 && v4RestoreBin != "" {
			if _, err := c.runner.RunWithStdin(ctx, v4Snap, v4RestoreBin); err == nil {
				restoredV4 = true
			}
		}
		restoredV6 := false
		if len(v6Snap) > 0 && v6RestoreBin != "" {
			if _, err := c.runner.RunWithStdin(ctx, v6Snap, v6RestoreBin); err == nil {
				restoredV6 = true
			}
		}
		for i := len(applied) - 1; i >= 0; i-- {
			if applied[i][0] == "ip6tables" && restoredV6 {
				continue
			}
			if applied[i][0] != "ip6tables" && restoredV4 {
				continue
			}
			_, _ = c.runner.Run(ctx, c.binForFamily(applied[i][0]), deleteArgvFromAdd(applied[i])...)
		}
	}

	// Ensure isolated KYUU chains exist with early SSH session preservation rule at top of KYUU-IN.
	for _, bin := range []string{c.iptBin, c.ip6tBin} {
		for _, pair := range [][2]string{{"INPUT", ChainKYUUIn}, {"OUTPUT", ChainKYUUOut}} {
			_, _ = c.runner.Run(ctx, bin, "-w", "-N", pair[1])
			if _, err := c.runner.Run(ctx, bin, "-w", "-C", pair[0], "-j", pair[1]); err != nil {
				if out, ierr := c.runner.Run(ctx, bin, "-w", "-I", pair[0], "1", "-j", pair[1]); ierr != nil {
					restoreSnapshots(nil)
					return 0, fmt.Errorf("containment: ensure chain %s: %w (%s)", pair[1], ierr, strings.TrimSpace(string(out)))
				}
			}
		}
		sshPortStr := strconv.Itoa(c.sshPort)
		if _, err := c.runner.Run(ctx, bin, "-w", "-C", ChainKYUUIn, "-p", "tcp", "--dport", sshPortStr, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"); err != nil {
			_, _ = c.runner.Run(ctx, bin, "-w", "-I", ChainKYUUIn, "1", "-p", "tcp", "--dport", sshPortStr, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN")
		}
	}

	cmds, err := HostRuleCommands(req, c.sshClientIP, []int{4, 6}, map[int]bool{4: false, 6: false})
	if err != nil {
		restoreSnapshots(nil)
		return 0, err
	}
	var applied [][]string
	for _, argv := range cmds {
		bin := c.binForFamily(argv[0])
		if out, rerr := c.runner.Run(ctx, bin, argv[1:]...); rerr != nil {
			restoreSnapshots(applied)
			return 0, fmt.Errorf("containment: iptables apply %s failed: %w (%s)", req.ID, rerr, strings.TrimSpace(string(out)))
		}
		applied = append(applied, argv)
	}
	return len(applied), nil
}

func (c *LocalHostChannel) binForFamily(name string) string {
	if name == "ip6tables" {
		return c.ip6tBin
	}
	return c.iptBin
}

func deleteArgvFromAdd(argv []string) []string {
	if len(argv) < 5 {
		return nil
	}
	// argv looks like: [iptables, -w, -I, KYUU-IN, 1, ...] or [iptables, -w, -A, KYUU-IN, ...]
	if argv[2] == "-I" {
		return append([]string{"-w", "-D", argv[3]}, argv[5:]...)
	}
	return append([]string{"-w", "-D", argv[3]}, argv[4:]...)
}

// RenderPFAnchorRuleset renders a deterministic PF anchor ruleset (`com.kyuu`) for macOS/BSD hosts.
func RenderPFAnchorRuleset(active map[string]EnforceRequest, sshPort int, sshClientIP string, extraAllow []string, now time.Time) (string, int, error) {
	if sshPort <= 0 || sshPort > 65535 {
		sshPort = 22
	}
	var cleanSSHClient string
	if raw := strings.TrimSpace(sshClientIP); raw != "" {
		addr, err := netip.ParseAddr(raw)
		if err != nil || addr.Zone() != "" {
			return "", 0, fmt.Errorf("%w: invalid ssh client IP %q", ErrInvalidSpec, sshClientIP)
		}
		cleanSSHClient = addr.Unmap().String()
	}

	sshPortExpr := "22"
	if sshPort != 22 {
		ports := []int{22, sshPort}
		sort.Ints(ports)
		sshPortExpr = fmt.Sprintf("{ %d, %d }", ports[0], ports[1])
	}

	ids := make([]string, 0, len(active))
	for id, req := range active {
		if !req.Expires.IsZero() && !now.Before(req.Expires.UTC()) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var b strings.Builder
	b.WriteString("# KYUU atomic PF anchor (com.kyuu)\n")
	fmt.Fprintf(&b, "pass in quick proto tcp to any port %s keep state label \"kyuu-ssh-preserve\"\n", sshPortExpr)
	if cleanSSHClient != "" {
		fmt.Fprintf(&b, "pass in quick from %s to any port %s label \"kyuu-ssh-client\"\n", cleanSSHClient, sshPortExpr)
	}

	count := 0
	for _, id := range ids {
		req := active[id]
		if err := req.Validate(); err != nil {
			return "", 0, fmt.Errorf("containment: pf invalid request %s: %w", id, err)
		}
		label := "kyuu-" + req.ID
		switch req.Kind {
		case ActionBlockSource:
			src, err := CanonicalSource(req.Src)
			if err != nil {
				return "", 0, err
			}
			fmt.Fprintf(&b, "block drop in quick from %s to any label %q\n", src, label)
			fmt.Fprintf(&b, "block drop out quick from any to %s label %q\n", src, label)
			count += 2
		case ActionRestrictServicePort:
			if req.Port == 22 || req.Port == sshPort {
				return "", 0, fmt.Errorf("%w: refusing to restrict SSH port %d", ErrSafetyGuardBlocked, req.Port)
			}
			allow, err := buildValidatedPFAllowList(req.Allow, extraAllow, cleanSSHClient)
			if err != nil {
				return "", 0, err
			}
			fmt.Fprintf(&b, "pass in quick proto tcp from { %s } to any port %d label %q\n", strings.Join(allow, ", "), req.Port, label)
			fmt.Fprintf(&b, "block drop in quick proto tcp from any to any port %d label %q\n", req.Port, label)
			count += 2
		case ActionRateLimitPort:
			if req.Port == 22 || req.Port == sshPort {
				return "", 0, fmt.Errorf("%w: refusing to rate-limit SSH port %d", ErrSafetyGuardBlocked, req.Port)
			}
			if req.Proto != "tcp" {
				return "", 0, fmt.Errorf("%w: PF rate_limit_port supports proto tcp only (max-src-conn-rate is TCP-only)", ErrInvalidSpec)
			}
			allow, err := buildValidatedPFAllowList(req.Allow, extraAllow, cleanSSHClient)
			if err != nil {
				return "", 0, err
			}
			tableName := "kyuu_rl_" + strings.TrimPrefix(req.ID, "enf_")
			// Rule order is critical in PF (first match with `quick` wins):
			// 1. Exempt allowlisted operator/local CIDRs.
			// 2. Drop any source already placed into the overload table BEFORE `pass in quick ... overload`.
			// 3. Track per-source connection rate and overload abusive sources into the table.
			fmt.Fprintf(&b, "pass in quick proto tcp from { %s } to any port %d label %q\n", strings.Join(allow, ", "), req.Port, label)
			fmt.Fprintf(&b, "block drop in quick from <%s> label %q\n", tableName, label)
			fmt.Fprintf(&b, "pass in quick proto tcp from any to any port %d keep state (max-src-conn-rate %d/1, overload <%s> flush) label %q\n",
				req.Port, req.RatePerSec, tableName, label)
			count += 3
		case ActionBlockOOBEgress:
			return "", 0, fmt.Errorf("%w: block_oob_egress domain string matching is not supported on PF", ErrInvalidSpec)
		}
	}
	return b.String(), count, nil
}

func buildValidatedPFAllowList(reqAllow, extraAllow []string, sshClientIP string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	addValid := func(raw string) error {
		p, err := core.ParseAddrOrPrefix(raw)
		if err != nil {
			return fmt.Errorf("%w: invalid PF allow entry %q: %v", ErrInvalidSpec, raw, err)
		}
		s := canonicalPrefixString(p)
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
		return nil
	}
	for _, a := range builtinAllowV4 {
		_ = addValid(a)
	}
	for _, a := range builtinAllowV6 {
		_ = addValid(a)
	}
	for _, a := range reqAllow {
		if err := addValid(a); err != nil {
			return nil, err
		}
	}
	for _, a := range extraAllow {
		if err := addValid(a); err != nil {
			return nil, err
		}
	}
	if sshClientIP != "" {
		if err := addValid(sshClientIP); err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// CommitPFAnchorAtomic snapshots the `com.kyuu` PF anchor, syntax-tests with `pfctl -n`, commits atomically, and restores on failure.
func CommitPFAnchorAtomic(ctx context.Context, runner StdinCommandRunner, pfctlBin, script string) error {
	if runner == nil {
		runner = NewExecCommandRunner()
	}
	if strings.TrimSpace(pfctlBin) == "" {
		pfctlBin = "/sbin/pfctl"
	}
	snap, snapErr := runner.Run(ctx, pfctlBin, "-a", PFAnchorName, "-sr")
	hasSnap := snapErr == nil && len(strings.TrimSpace(string(snap))) > 0

	if out, err := runner.RunWithStdin(ctx, []byte(script), pfctlBin, "-n", "-a", PFAnchorName, "-f", "-"); err != nil {
		return fmt.Errorf("containment: pf syntax validation failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := runner.RunWithStdin(ctx, []byte(script), pfctlBin, "-a", PFAnchorName, "-f", "-"); err != nil {
		if hasSnap {
			_, _ = runner.RunWithStdin(ctx, snap, pfctlBin, "-a", PFAnchorName, "-f", "-")
		}
		return fmt.Errorf("containment: pf atomic commit failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// MultiHostChannel routes HostChannel calls to the first configured channel reporting Available(targetID).
type MultiHostChannel struct {
	Channels []HostChannel
}

var _ HostChannel = (*MultiHostChannel)(nil)

func (m *MultiHostChannel) Name() string {
	var names []string
	for _, ch := range m.Channels {
		if ch != nil {
			names = append(names, ch.Name())
		}
	}
	if len(names) == 0 {
		return "multi_host_none"
	}
	return strings.Join(names, "+")
}

func (m *MultiHostChannel) Available(targetID string) bool {
	return m.channelFor(targetID) != nil
}

func (m *MultiHostChannel) Enforce(ctx context.Context, targetID string, req EnforceRequest) (EnforceReceipt, error) {
	ch := m.channelFor(targetID)
	if ch == nil {
		return EnforceReceipt{}, errors.New("containment: no host channel available for target " + targetID)
	}
	return ch.Enforce(ctx, targetID, req)
}

func (m *MultiHostChannel) loadActive(targetID, id string, stored storedRequests) error {
	if ch, ok := m.channelFor(targetID).(activeLoader); ok {
		return ch.loadActive(targetID, id, stored)
	}
	return nil
}

func (m *MultiHostChannel) channelFor(targetID string) HostChannel {
	if m == nil {
		return nil
	}
	for _, ch := range m.Channels {
		if ch != nil && ch.Available(targetID) {
			return ch
		}
	}
	return nil
}

func detectLocalFirewallBackend(nftBin, iptBin, pfBin string) string {
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" {
		return "pf"
	}
	if fileExists(nftBin) {
		return "nftables"
	}
	if fileExists(iptBin) {
		return "iptables"
	}
	if fileExists(pfBin) {
		return "pf"
	}
	return "nftables"
}

func detectBinary(paths ...string) string {
	for _, p := range paths {
		if fileExists(p) {
			return p
		}
	}
	return ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func parseSSHClientEnv() string {
	raw := strings.TrimSpace(os.Getenv("SSH_CLIENT"))
	if raw == "" {
		return ""
	}
	fields := strings.Fields(raw)
	if len(fields) < 1 {
		return ""
	}
	ip := strings.TrimPrefix(fields[0], "::ffff:")
	if addr, err := netip.ParseAddr(ip); err == nil && addr.Zone() == "" {
		return addr.Unmap().String()
	}
	return ""
}

func summarizeEnforceReq(req EnforceRequest) string {
	switch req.Kind {
	case ActionBlockSource:
		return "block_source " + req.Src
	case ActionRestrictServicePort:
		return fmt.Sprintf("restrict_service_port %s/%d", req.Proto, req.Port)
	case ActionRateLimitPort:
		return fmt.Sprintf("rate_limit_port %s/%d %d/s burst %d", req.Proto, req.Port, req.RatePerSec, req.Burst)
	case ActionBlockOOBEgress:
		return fmt.Sprintf("block_oob_egress %d domain(s)", len(req.Domains)+len(req.Suffixes))
	default:
		return string(req.Kind)
	}
}
