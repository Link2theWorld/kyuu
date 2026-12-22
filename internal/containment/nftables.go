package containment

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// NFTablesTableName is the isolated nftables table exclusively owned by KYUU.
	NFTablesTableName = "kyuu"
)

var (
	// ErrNFTablesSyntaxFailed indicates `nft -c -f -` rejected the staged ruleset before touching the kernel.
	ErrNFTablesSyntaxFailed = errors.New("containment: nftables syntax validation failed")
	// ErrNFTablesCommitFailed indicates atomic `nft -f -` commit failed and rollback was attempted.
	ErrNFTablesCommitFailed = errors.New("containment: nftables atomic commit failed")
)

// NFTablesRenderOptions tunes atomic `table inet kyuu` ruleset generation.
type NFTablesRenderOptions struct {
	SSHPort      int
	SSHClientIP  string
	AllowCIDRs   []string
	Now          time.Time
	IncludeFlush bool
	// KernelExpiry adds the expiry to each managed rule, so that it stops matching when KYUU is not running.
	// It needs nft 0.9.3 and Linux 5.4.
	KernelExpiry bool
}

// RenderNFTablesRuleset deterministically renders an atomic `table inet kyuu` nftables script
// from the set of active EnforceRequests, preserving established SSH/admin sessions and omitting expired entries.
func RenderNFTablesRuleset(active map[string]EnforceRequest, opts NFTablesRenderOptions) (string, int, error) {
	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}

	sshPort := opts.SSHPort
	if sshPort <= 0 || sshPort > 65535 {
		sshPort = 22
	}
	sshPorts := []int{22}
	if sshPort != 22 {
		sshPorts = append(sshPorts, sshPort)
		sort.Ints(sshPorts)
	}

	sshClientV4, sshClientV6 := "", ""
	if raw := strings.TrimSpace(opts.SSHClientIP); raw != "" {
		if a, err := netip.ParseAddr(raw); err == nil && a.Zone() == "" {
			a = a.Unmap()
			if a.Is4() {
				sshClientV4 = a.String()
			} else {
				sshClientV6 = a.String()
			}
		}
	}

	ids := make([]string, 0, len(active))
	for id, req := range active {
		if !req.Expires.IsZero() && !now.Before(req.Expires.UTC()) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var inRules, outRules, fwdRules []string

	// Preserve active SSH / admin management sessions unconditionally at top of input chain.
	portStrs := make([]string, len(sshPorts))
	for i, p := range sshPorts {
		portStrs[i] = strconv.Itoa(p)
	}
	inRules = append(inRules, fmt.Sprintf(`tcp dport { %s } ct state established,related accept comment "kyuu-ssh-preserve"`, strings.Join(portStrs, ", ")))
	if sshClientV4 != "" {
		inRules = append(inRules, fmt.Sprintf(`ip saddr %s tcp dport { %s } accept comment "kyuu-ssh-client"`, sshClientV4, strings.Join(portStrs, ", ")))
	}
	if sshClientV6 != "" {
		inRules = append(inRules, fmt.Sprintf(`ip6 saddr %s tcp dport { %s } accept comment "kyuu-ssh-client"`, sshClientV6, strings.Join(portStrs, ", ")))
	}

	managedCount := 0
	for _, id := range ids {
		req := active[id]
		if err := req.Validate(); err != nil {
			return "", 0, fmt.Errorf("containment: nftables invalid request %s: %w", id, err)
		}
		comment := fmt.Sprintf("kyuu-%s|%s", req.ID, enforceTime(req.Expires))
		nIn, nOut, nFwd := len(inRules), len(outRules), len(fwdRules)

		switch req.Kind {
		case ActionBlockSource:
			src, err := CanonicalSource(req.Src)
			if err != nil {
				return "", 0, err
			}
			fam := "ip"
			if enforceFamilyOf(src) == 6 {
				fam = "ip6"
			}
			inRules = append(inRules, fmt.Sprintf(`%s saddr %s drop comment %q`, fam, src, comment))
			outRules = append(outRules, fmt.Sprintf(`%s daddr %s drop comment %q`, fam, src, comment))
			fwdRules = append(fwdRules,
				fmt.Sprintf(`%s saddr %s drop comment %q`, fam, src, comment),
				fmt.Sprintf(`%s daddr %s drop comment %q`, fam, src, comment),
			)
			managedCount += 4

		case ActionRestrictServicePort:
			if req.Port == 22 || req.Port == sshPort {
				return "", 0, fmt.Errorf("%w: refusing to restrict SSH port %d", ErrSafetyGuardBlocked, req.Port)
			}
			allowV4, allowV6 := buildNFTAllowSets(req.Allow, opts.AllowCIDRs, sshClientV4, sshClientV6)
			pStr := strconv.Itoa(req.Port)
			inRules = append(inRules,
				fmt.Sprintf(`ip saddr { %s } tcp dport %s return comment %q`, strings.Join(allowV4, ", "), pStr, comment),
				fmt.Sprintf(`ip6 saddr { %s } tcp dport %s return comment %q`, strings.Join(allowV6, ", "), pStr, comment),
				fmt.Sprintf(`tcp dport %s drop comment %q`, pStr, comment),
			)
			fwdRules = append(fwdRules,
				fmt.Sprintf(`ip saddr { %s } tcp dport %s return comment %q`, strings.Join(allowV4, ", "), pStr, comment),
				fmt.Sprintf(`ip6 saddr { %s } tcp dport %s return comment %q`, strings.Join(allowV6, ", "), pStr, comment),
				fmt.Sprintf(`tcp dport %s drop comment %q`, pStr, comment),
			)
			managedCount += 6

		case ActionRateLimitPort:
			if req.Port == 22 || req.Port == sshPort {
				return "", 0, fmt.Errorf("%w: refusing to rate-limit SSH port %d", ErrSafetyGuardBlocked, req.Port)
			}
			allowV4, allowV6 := buildNFTAllowSets(req.Allow, opts.AllowCIDRs, sshClientV4, sshClientV6)
			pStr := strconv.Itoa(req.Port)
			meterSuffix := strings.TrimPrefix(req.ID, "enf_")
			inRules = append(inRules,
				fmt.Sprintf(`ip saddr { %s } %s dport %s return comment %q`, strings.Join(allowV4, ", "), req.Proto, pStr, comment),
				fmt.Sprintf(`ip6 saddr { %s } %s dport %s return comment %q`, strings.Join(allowV6, ", "), req.Proto, pStr, comment),
				fmt.Sprintf(`%s dport %s meter k4_%s { ip saddr limit rate over %d/second burst %d packets } drop comment %q`,
					req.Proto, pStr, meterSuffix, req.RatePerSec, req.Burst, comment),
				fmt.Sprintf(`%s dport %s meter k6_%s { ip6 saddr limit rate over %d/second burst %d packets } drop comment %q`,
					req.Proto, pStr, meterSuffix, req.RatePerSec, req.Burst, comment),
			)
			fwdRules = append(fwdRules,
				fmt.Sprintf(`ip saddr { %s } %s dport %s return comment %q`, strings.Join(allowV4, ", "), req.Proto, pStr, comment),
				fmt.Sprintf(`ip6 saddr { %s } %s dport %s return comment %q`, strings.Join(allowV6, ", "), req.Proto, pStr, comment),
				fmt.Sprintf(`%s dport %s meter kf4_%s { ip saddr limit rate over %d/second burst %d packets } drop comment %q`,
					req.Proto, pStr, meterSuffix, req.RatePerSec, req.Burst, comment),
				fmt.Sprintf(`%s dport %s meter kf6_%s { ip6 saddr limit rate over %d/second burst %d packets } drop comment %q`,
					req.Proto, pStr, meterSuffix, req.RatePerSec, req.Burst, comment),
			)
			managedCount += 8

		case ActionBlockOOBEgress:
			// nftables does not carry xt_string; callers route block_oob_egress to iptables when available.
			// We reject silently dropping OOB rules by returning a clear unsupported-backend error so
			// LocalHostChannel falls back to iptables cleanly.
			return "", 0, fmt.Errorf("%w: block_oob_egress requires iptables xt_string backend", ErrInvalidSpec)
		}
		if opts.KernelExpiry && !req.Expires.IsZero() {
			// A number is a Unix time; nft reads a date in the local time zone.
			until := fmt.Sprintf("meta time < %d ", req.Expires.Unix())
			for _, added := range [][]string{inRules[nIn:], outRules[nOut:], fwdRules[nFwd:]} {
				for i := range added {
					added[i] = until + added[i]
				}
			}
		}
	}

	var b strings.Builder
	b.WriteString("# KYUU atomic nftables ruleset (table inet kyuu)\n")
	if opts.IncludeFlush {
		fmt.Fprintf(&b, "table inet %s {}\n", NFTablesTableName)
		fmt.Fprintf(&b, "flush table inet %s\n", NFTablesTableName)
	}
	fmt.Fprintf(&b, "table inet %s {\n", NFTablesTableName)
	writeNFTChain(&b, "input", "input", inRules)
	writeNFTChain(&b, "output", "output", outRules)
	writeNFTChain(&b, "forward", "forward", fwdRules)
	b.WriteString("}\n")
	return b.String(), managedCount, nil
}

func writeNFTChain(b *strings.Builder, name, hook string, rules []string) {
	fmt.Fprintf(b, "  chain %s {\n", name)
	fmt.Fprintf(b, "    type filter hook %s priority -5; policy accept;\n", hook)
	for _, r := range rules {
		fmt.Fprintf(b, "    %s\n", r)
	}
	b.WriteString("  }\n")
}

func buildNFTAllowSets(reqAllow, extraAllow []string, sshV4, sshV6 string) (v4, v6 []string) {
	seen4 := make(map[string]bool)
	seen6 := make(map[string]bool)
	add := func(raw string) {
		p, err := core.ParseAddrOrPrefix(raw)
		if err != nil {
			return
		}
		s := canonicalPrefixString(p)
		if p.Addr().Is6() {
			if !seen6[s] {
				seen6[s] = true
				v6 = append(v6, s)
			}
		} else {
			if !seen4[s] {
				seen4[s] = true
				v4 = append(v4, s)
			}
		}
	}
	for _, a := range builtinAllowV4 {
		add(a)
	}
	for _, a := range builtinAllowV6 {
		add(a)
	}
	for _, a := range reqAllow {
		add(a)
	}
	for _, a := range extraAllow {
		add(a)
	}
	if sshV4 != "" {
		add(sshV4)
	}
	if sshV6 != "" {
		add(sshV6)
	}
	return v4, v6
}

// CommitNFTablesAtomic snapshots `table inet kyuu`, validates syntax with `nft -c -f -`,
// commits atomically with `nft -f -`, and restores the snapshot if commit fails.
func CommitNFTablesAtomic(ctx context.Context, runner StdinCommandRunner, nftBin, script string) error {
	if runner == nil {
		runner = NewExecCommandRunner()
	}
	if strings.TrimSpace(nftBin) == "" {
		nftBin = BinNFT
	}

	// Step 1: Capture existing table snapshot (best-effort; table may not exist yet).
	snapshot, snapErr := runner.Run(ctx, nftBin, "list", "table", "inet", NFTablesTableName)
	hasSnapshot := snapErr == nil && len(strings.TrimSpace(string(snapshot))) > 0

	// Step 2: Dry-run syntax check BEFORE modifying kernel state.
	if out, err := runner.RunWithStdin(ctx, []byte(script), nftBin, "-c", "-f", "-"); err != nil {
		return fmt.Errorf("%w: %v (%s)", ErrNFTablesSyntaxFailed, err, strings.TrimSpace(string(out)))
	}

	// Step 3: Atomic kernel transaction commit.
	if out, err := runner.RunWithStdin(ctx, []byte(script), nftBin, "-f", "-"); err != nil {
		// Step 4: Roll back to prior snapshot if one existed.
		if hasSnapshot {
			restoreScript := fmt.Sprintf("table inet %s {}\nflush table inet %s\n%s\n", NFTablesTableName, NFTablesTableName, string(snapshot))
			_, _ = runner.RunWithStdin(ctx, []byte(restoreScript), nftBin, "-f", "-")
		}
		return fmt.Errorf("%w: %v (%s)", ErrNFTablesCommitFailed, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ParseNFTablesInspect parses `nft list table inet kyuu` output into structured EnforceInspectedRule items.
func ParseNFTablesInspect(raw string) ([]EnforceInspectedRule, map[string]int) {
	var rules []EnforceInspectedRule
	counts := make(map[string]int)
	curChain := ""
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "chain ") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				curChain = fields[1]
			}
			continue
		}
		idx := strings.Index(trimmed, `comment "kyuu-`)
		if idx < 0 {
			continue
		}
		rest := trimmed[idx+len(`comment "kyuu-`):]
		end := strings.IndexByte(rest, '"')
		if end <= 0 {
			continue
		}
		tag := rest[:end]
		id, exp, _ := strings.Cut(tag, "|")
		if !ValidEnforceID(id) {
			continue
		}
		counts[id]++
		summary := strings.TrimSpace(trimmed[:idx])
		if len(summary) > 120 {
			summary = summary[:120]
		}
		rules = append(rules, EnforceInspectedRule{
			ID:      id,
			Chain:   curChain,
			Summary: summary,
			Expires: exp,
		})
	}
	return rules, counts
}
