package containment

import (
	"bufio"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Wire protocol of the kyuu-enforce write channel (scripts/kyuu-enforce.sh). One request per SSH session on stdin:
//
//	KYUU-ENFORCE/1
//	op=apply
//	id=enf_0123456789ab
//	kind=restrict_service_port
//	proto=tcp
//	port=11434
//	allow=198.51.100.0/24
//	expires=2026-12-10T08:00:00Z
//	end
//
// The script answers with a receipt framed by KYUU-ENFORCE-RECEIPT/1 and end.
const (
	EnforceRequestHeader = "KYUU-ENFORCE/1"
	EnforceReceiptHeader = "KYUU-ENFORCE-RECEIPT/1"
)

// EnforceOp is a kyuu-enforce operation.
type EnforceOp string

const (
	EnforceApply    EnforceOp = "apply"
	EnforceRollback EnforceOp = "rollback"
	EnforceRenew    EnforceOp = "renew"
	EnforceList     EnforceOp = "list"
	EnforceInspect  EnforceOp = "inspect"
	EnforceOff      EnforceOp = "off"
)

// Chains owned by kyuu-enforce.
const (
	ChainKYUUIn  = "KYUU-IN"
	ChainKYUUFwd = "KYUU-FWD"
	ChainKYUUOut = "KYUU-OUT"
)

var enforceIDPattern = regexp.MustCompile(`^enf_[0-9a-f]{12}$`)

// ValidEnforceID reports whether id is a well-formed enforcement action ID.
func ValidEnforceID(id string) bool { return enforceIDPattern.MatchString(id) }

// EnforceRequest is one typed request for kyuu-enforce.
type EnforceRequest struct {
	Op         EnforceOp
	ID         string
	Kind       ActionKind
	Backend    string // optional: "", "iptables", "nftables", "pf"
	Proto      string
	Port       int
	RatePerSec int
	Burst      int
	Allow      []string
	Src        string
	Domains    []string
	Suffixes   []string
	Except     []string
	Expires    time.Time
}

// Validate mirrors the checks of kyuu-enforce.sh.
func (r EnforceRequest) Validate() error {
	switch strings.ToLower(strings.TrimSpace(r.Backend)) {
	case "", "iptables", "nftables", "pf":
	default:
		return invalidf("unsupported firewall backend %q", r.Backend)
	}
	switch r.Op {
	case EnforceList, EnforceInspect, EnforceOff:
		return nil
	case EnforceRollback:
		if !ValidEnforceID(r.ID) {
			return invalidf("invalid action id %q", r.ID)
		}
		return nil
	case EnforceApply, EnforceRenew:
	default:
		return invalidf("unknown op %q", r.Op)
	}
	if !ValidEnforceID(r.ID) {
		return invalidf("invalid action id %q", r.ID)
	}
	if r.Expires.IsZero() {
		return invalidf("expires is required")
	}
	switch r.Kind {
	case ActionRestrictServicePort:
		if r.Proto != "tcp" || r.Port < 1 || r.Port > 65535 {
			return invalidf("restrict_service_port needs proto tcp and a port")
		}
		if len(r.Allow) > maxEnforceAllows {
			return invalidf("too many allow entries")
		}
		for _, a := range r.Allow {
			if _, err := core.ParseAddrOrPrefix(a); err != nil || !strings.Contains(a, "/") {
				return invalidf("allow entry %q must be a CIDR", a)
			}
		}
	case ActionRateLimitPort:
		if (r.Proto != "tcp" && r.Proto != "udp") || r.Port < 1 || r.Port > 65535 {
			return invalidf("rate_limit_port needs proto tcp|udp and a port")
		}
		if r.RatePerSec < 1 || r.RatePerSec > 100000 || r.Burst < 1 || r.Burst > 100000 {
			return invalidf("rate_limit_port needs positive rate_per_sec and burst (1..100000)")
		}
		if len(r.Allow) > maxEnforceAllows {
			return invalidf("too many allow entries")
		}
		for _, a := range r.Allow {
			if _, err := core.ParseAddrOrPrefix(a); err != nil || !strings.Contains(a, "/") {
				return invalidf("allow entry %q must be a CIDR", a)
			}
		}
	case ActionBlockSource:
		if _, err := CanonicalSource(r.Src); err != nil {
			return err
		}
	case ActionBlockOOBEgress:
		n := len(r.Domains) + len(r.Suffixes)
		if n == 0 || n > maxEnforceDomains || len(r.Except) > maxEnforceExcepts {
			return invalidf("block_oob_egress needs 1 to %d domains", maxEnforceDomains)
		}
		for _, d := range append(append(append([]string(nil), r.Domains...), r.Suffixes...), r.Except...) {
			if !ValidEnforceDomain(d) {
				return invalidf("invalid domain %q", d)
			}
		}
	default:
		return invalidf("kind %q has no host firewall form", r.Kind)
	}
	return nil
}

func enforceTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// Render returns the request text sent on stdin.
func (r EnforceRequest) Render() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(EnforceRequestHeader + "\n")
	b.WriteString("op=" + string(r.Op) + "\n")
	if backend := strings.ToLower(strings.TrimSpace(r.Backend)); backend != "" {
		b.WriteString("backend=" + backend + "\n")
	}
	if r.ID != "" {
		b.WriteString("id=" + r.ID + "\n")
	}
	if r.Op == EnforceApply || r.Op == EnforceRenew {
		b.WriteString("kind=" + string(r.Kind) + "\n")
		switch r.Kind {
		case ActionRestrictServicePort:
			b.WriteString("proto=" + r.Proto + "\n")
			b.WriteString("port=" + strconv.Itoa(r.Port) + "\n")
			for _, a := range r.Allow {
				b.WriteString("allow=" + a + "\n")
			}
		case ActionRateLimitPort:
			b.WriteString("proto=" + r.Proto + "\n")
			b.WriteString("port=" + strconv.Itoa(r.Port) + "\n")
			b.WriteString("rate=" + strconv.Itoa(r.RatePerSec) + "\n")
			b.WriteString("burst=" + strconv.Itoa(r.Burst) + "\n")
			for _, a := range r.Allow {
				b.WriteString("allow=" + a + "\n")
			}
		case ActionBlockSource:
			src, _ := CanonicalSource(r.Src)
			b.WriteString("src=" + src + "\n")
		case ActionBlockOOBEgress:
			for _, d := range r.Domains {
				b.WriteString("domain=" + d + "\n")
			}
			for _, d := range r.Suffixes {
				b.WriteString("suffix=" + d + "\n")
			}
			for _, d := range r.Except {
				b.WriteString("except=" + d + "\n")
			}
		}
		b.WriteString("expires=" + enforceTime(r.Expires) + "\n")
	}
	b.WriteString("end\n")
	return b.String(), nil
}

// EnforceInspectedRule summarizes one active KYUU-managed firewall rule returned by op=inspect.
type EnforceInspectedRule struct {
	ID      string `json:"id"`
	Chain   string `json:"chain,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Summary string `json:"summary,omitempty"`
	Expires string `json:"expires,omitempty"`
}

// EnforceReceipt is the parsed answer of kyuu-enforce.
type EnforceReceipt struct {
	Op           string                 `json:"op"`
	Status       string                 `json:"status"`
	Error        string                 `json:"error,omitempty"`
	ID           string                 `json:"id,omitempty"`
	Backend      string                 `json:"backend,omitempty"`
	Rules        int                    `json:"rules"`
	Families     string                 `json:"families,omitempty"`
	DockerUser   string                 `json:"docker_user,omitempty"`
	Expires      string                 `json:"expires,omitempty"`
	Active       map[string]int         `json:"active,omitempty"`
	InspectRules []EnforceInspectedRule `json:"inspect_rules,omitempty"`
}

// OK reports whether the receipt carries status=ok.
func (r EnforceReceipt) OK() bool { return r.Status == "ok" }

var (
	receiptValuePattern     = regexp.MustCompile(`^[A-Za-z0-9_.,:-]{0,80}$`)
	receiptRuleValuePattern = regexp.MustCompile(`^[A-Za-z0-9_.,:/| +-]{1,200}$`)
)

// ParseEnforceReceipt parses a receipt, ignoring anything outside the receipt frame.
func ParseEnforceReceipt(raw string) (EnforceReceipt, error) {
	var rc EnforceReceipt
	sc := bufio.NewScanner(strings.NewReader(raw))
	in, done := false, false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !in {
			if line == EnforceReceiptHeader {
				in = true
			}
			continue
		}
		if line == "end" {
			done = true
			break
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return EnforceReceipt{}, fmt.Errorf("containment: malformed receipt line")
		}
		if key == "rule" {
			if !receiptRuleValuePattern.MatchString(val) {
				return EnforceReceipt{}, fmt.Errorf("containment: malformed receipt rule line")
			}
			parts := strings.SplitN(val, "|", 4)
			if len(parts) >= 2 && ValidEnforceID(parts[0]) {
				item := EnforceInspectedRule{ID: parts[0], Chain: parts[1]}
				if len(parts) >= 3 {
					item.Summary = parts[2]
				}
				if len(parts) >= 4 {
					item.Expires = parts[3]
				}
				rc.InspectRules = append(rc.InspectRules, item)
			}
			continue
		}
		if !receiptValuePattern.MatchString(val) {
			return EnforceReceipt{}, fmt.Errorf("containment: malformed receipt line")
		}
		switch key {
		case "op":
			rc.Op = val
		case "status":
			rc.Status = val
		case "error":
			rc.Error = val
		case "id":
			rc.ID = val
		case "backend":
			rc.Backend = val
		case "rules":
			rc.Rules, _ = strconv.Atoi(val)
		case "families":
			rc.Families = val
		case "docker_user":
			rc.DockerUser = val
		case "expires":
			rc.Expires = val
		case "active":
			id, n, _ := strings.Cut(val, ":")
			if ValidEnforceID(id) {
				if rc.Active == nil {
					rc.Active = make(map[string]int)
				}
				rc.Active[id], _ = strconv.Atoi(n)
			}
		}
	}
	if !in || !done {
		return EnforceReceipt{}, fmt.Errorf("containment: no kyuu-enforce receipt in output")
	}
	if rc.Status != "ok" && rc.Status != "error" {
		return EnforceReceipt{}, fmt.Errorf("containment: receipt status %q", rc.Status)
	}
	return rc, nil
}

var (
	builtinAllowV4 = []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	builtinAllowV6 = []string{"::1/128", "fc00::/7"}
)

func enforceFamilyOf(addr string) int {
	if strings.Contains(addr, ":") {
		return 6
	}
	return 4
}

func enforceBin(family int) string {
	if family == 6 {
		return "ip6tables"
	}
	return "iptables"
}

// QNameHex renders a domain in DNS wire format for iptables --hex-string, e.g. |0d|trycloudflare|03|com|00|.
func QNameHex(domain string) string {
	var b strings.Builder
	for _, label := range strings.Split(domain, ".") {
		fmt.Fprintf(&b, "|%02x|%s", len(label), label)
	}
	b.WriteString("|00|")
	return b.String()
}

// SNIApexHex matches a TLS server_name entry equal to domain: name type 0, 2-byte length, name.
func SNIApexHex(domain string) string {
	return fmt.Sprintf("|00%04x|%s", len(domain), domain)
}

// HostRuleCommands returns, in order, the iptables/ip6tables argv kyuu-enforce.sh runs to add the rules of an
// apply or renew request. sshClient is the SSH_CLIENT address the script adds to service allowlists ("" for none).
// dockerUser reports per family whether DOCKER-USER exists; families lists the available families (4, 6).
func HostRuleCommands(req EnforceRequest, sshClient string, families []int, dockerUser map[int]bool) ([][]string, error) {
	if req.Op != EnforceApply && req.Op != EnforceRenew {
		return nil, invalidf("only apply and renew add rules")
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	tail := []string{"-m", "comment", "--comment", "kyuu-" + req.ID, "-m", "time", "--datestop", req.Expires.UTC().Format("2006-01-02T15:04:05")}
	rule := func(family int, verb, chain string, pos bool, match []string, target string) []string {
		argv := []string{enforceBin(family), "-w", verb, chain}
		if pos {
			argv = append(argv, "1")
		}
		argv = append(argv, match...)
		argv = append(argv, tail...)
		return append(argv, "-j", target)
	}
	var out [][]string
	for _, f := range families {
		fwd := dockerUser[f]
		switch req.Kind {
		case ActionBlockSource:
			src, _ := CanonicalSource(req.Src)
			if enforceFamilyOf(src) != f {
				continue
			}
			out = append(out,
				rule(f, "-I", ChainKYUUIn, true, []string{"-s", src}, "DROP"),
				rule(f, "-I", ChainKYUUOut, true, []string{"-d", src}, "DROP"))
			if fwd {
				out = append(out,
					rule(f, "-I", ChainKYUUFwd, true, []string{"-s", src}, "DROP"),
					rule(f, "-I", ChainKYUUFwd, true, []string{"-d", src}, "DROP"))
			}
		case ActionRestrictServicePort:
			allow := builtinAllowV4
			if f == 6 {
				allow = builtinAllowV6
			}
			allow = append([]string(nil), allow...)
			for _, a := range req.Allow {
				if enforceFamilyOf(a) == f {
					allow = append(allow, a)
				}
			}
			if sshClient != "" && enforceFamilyOf(sshClient) == f {
				allow = append(allow, sshClient)
			}
			port := strconv.Itoa(req.Port)
			in := []string{"-p", "tcp", "--dport", port}
			for _, a := range allow {
				out = append(out, rule(f, "-A", ChainKYUUIn, false, append(append([]string(nil), in...), "-s", a), "RETURN"))
			}
			out = append(out, rule(f, "-A", ChainKYUUIn, false, in, "DROP"))
			if fwd {
				fm := []string{"-p", "tcp", "-m", "conntrack", "--ctstate", "DNAT", "--ctorigdstport", port, "--ctdir", "ORIGINAL"}
				for _, a := range allow {
					out = append(out, rule(f, "-A", ChainKYUUFwd, false, append(append([]string(nil), fm...), "-s", a), "RETURN"))
				}
				out = append(out, rule(f, "-A", ChainKYUUFwd, false, fm, "DROP"))
			}
		case ActionRateLimitPort:
			allow := builtinAllowV4
			if f == 6 {
				allow = builtinAllowV6
			}
			allow = append([]string(nil), allow...)
			for _, a := range req.Allow {
				if enforceFamilyOf(a) == f {
					allow = append(allow, a)
				}
			}
			if sshClient != "" && enforceFamilyOf(sshClient) == f {
				allow = append(allow, sshClient)
			}
			port := strconv.Itoa(req.Port)
			rateSpec := strconv.Itoa(req.RatePerSec) + "/sec"
			burstSpec := strconv.Itoa(req.Burst)
			hlName := "k_" + strings.TrimPrefix(req.ID, "enf_")
			in := []string{"-p", req.Proto, "--dport", port}
			for _, a := range allow {
				out = append(out, rule(f, "-A", ChainKYUUIn, false, append(append([]string(nil), in...), "-s", a), "RETURN"))
			}
			hlMatch := append(append([]string(nil), in...),
				"-m", "hashlimit", "--hashlimit-above", rateSpec, "--hashlimit-burst", burstSpec,
				"--hashlimit-mode", "srcip", "--hashlimit-name", hlName)
			out = append(out, rule(f, "-A", ChainKYUUIn, false, hlMatch, "DROP"))
			if fwd {
				fm := []string{"-p", req.Proto, "-m", "conntrack", "--ctstate", "DNAT", "--ctorigdstport", port, "--ctdir", "ORIGINAL"}
				for _, a := range allow {
					out = append(out, rule(f, "-A", ChainKYUUFwd, false, append(append([]string(nil), fm...), "-s", a), "RETURN"))
				}
				fmRL := append(append([]string(nil), fm...),
					"-m", "hashlimit", "--hashlimit-above", rateSpec, "--hashlimit-burst", burstSpec,
					"--hashlimit-mode", "srcip", "--hashlimit-name", hlName)
				out = append(out, rule(f, "-A", ChainKYUUFwd, false, fmRL, "DROP"))
			}
		case ActionBlockOOBEgress:
			chains := []string{ChainKYUUOut}
			if fwd {
				chains = append(chains, ChainKYUUFwd)
			}
			for _, chain := range chains {
				add := func(match []string, target string) {
					if chain == ChainKYUUFwd {
						// Containers' own outbound connections only: no replies, no inbound traffic to published ports.
						match = append(append(append([]string(nil), match[:4]...), "-m", "conntrack", "!", "--ctstate", "DNAT", "--ctdir", "ORIGINAL"), match[4:]...)
					}
					out = append(out, rule(f, "-A", chain, false, match, target))
				}
				for _, e := range req.Except {
					dnsMatches(e, func(m []string) { add(m, "RETURN") })
					add(stringMatch("443", "--string", e), "RETURN")
					add(stringMatch("80", "--string", "Host: "+e), "RETURN")
				}
				for _, d := range req.Domains {
					dnsMatches(d, func(m []string) { add(m, "DROP") })
					add(stringMatch("443", "--string", "."+d), "DROP")
					add(stringMatch("443", "--hex-string", SNIApexHex(d)), "DROP")
					add(stringMatch("80", "--string", "."+d), "DROP")
					add(stringMatch("80", "--string", "Host: "+d), "DROP")
				}
				for _, d := range req.Suffixes {
					dnsMatches(d, func(m []string) { add(m, "DROP") })
					add(stringMatch("443", "--string", "."+d), "DROP")
					add(stringMatch("80", "--string", "."+d), "DROP")
				}
			}
		}
	}
	return out, nil
}

func dnsMatches(domain string, emit func([]string)) {
	q := QNameHex(domain)
	for _, proto := range []string{"udp", "tcp"} {
		emit([]string{"-p", proto, "--dport", "53", "-m", "string", "--algo", "bm", "--hex-string", q, "--icase"})
	}
}

func stringMatch(port, flag, pattern string) []string {
	return []string{"-p", "tcp", "--dport", port, "-m", "string", "--algo", "bm", flag, pattern, "--icase"}
}

// RenderHostDraft renders contain.sh and rollback.sh for a host firewall action so an operator can apply it
// by hand on a target without the write channel. The scripts manage the same KYUU chains as kyuu-enforce.
func RenderHostDraft(req EnforceRequest, header string) (contain, rollback string, err error) {
	cmds, err := HostRuleCommands(req, "", []int{4, 6}, map[int]bool{4: true, 6: true})
	if err != nil {
		return "", "", err
	}
	var c, r strings.Builder
	writeDraftHeader(&c, header, "Run as root on the target. Rules expire on their own at "+enforceTime(req.Expires)+".")
	for _, f := range []int{4, 6} {
		bin := enforceBin(f)
		fmt.Fprintf(&c, "if %s -w -n -L INPUT >/dev/null 2>&1; then\n", bin)
		for _, pair := range [][2]string{{ChainKYUUIn, "INPUT"}, {ChainKYUUOut, "OUTPUT"}} {
			fmt.Fprintf(&c, "  %s -w -N %s 2>/dev/null || true\n", bin, pair[0])
			fmt.Fprintf(&c, "  %s -w -C %s -j %s 2>/dev/null || %s -w -I %s 1 -j %s\n", bin, pair[1], pair[0], bin, pair[1], pair[0])
		}
		fmt.Fprintf(&c, "  if %s -w -n -L DOCKER-USER >/dev/null 2>&1; then\n", bin)
		fmt.Fprintf(&c, "    %s -w -N %s 2>/dev/null || true\n", bin, ChainKYUUFwd)
		fmt.Fprintf(&c, "    %s -w -C DOCKER-USER -j %s 2>/dev/null || %s -w -I DOCKER-USER 1 -j %s\n", bin, ChainKYUUFwd, bin, ChainKYUUFwd)
		c.WriteString("  fi\n")
		for _, argv := range cmds {
			if argv[0] != bin {
				continue
			}
			line := shellJoin(argv)
			if argv[3] == ChainKYUUFwd {
				fmt.Fprintf(&c, "  %s -w -n -L %s >/dev/null 2>&1 && %s\n", bin, ChainKYUUFwd, line)
			} else {
				fmt.Fprintf(&c, "  %s\n", line)
			}
		}
		c.WriteString("fi\n")
	}
	writeDraftHeader(&r, header, "Run as root on the target. Removes only the rules of this action.")
	for _, argv := range cmds {
		del := append([]string{argv[0], "-w", "-D", argv[3]}, argv[4:]...)
		if argv[2] == "-I" {
			del = append([]string{argv[0], "-w", "-D", argv[3]}, argv[5:]...)
		}
		fmt.Fprintf(&r, "%s 2>/dev/null || true\n", shellJoin(del))
	}
	return c.String(), r.String(), nil
}

func writeDraftHeader(b *strings.Builder, header, note string) {
	b.WriteString("#!/bin/sh\n")
	for _, line := range strings.Split(header, "\n") {
		if line = sanitizeComment(line); line != "" {
			b.WriteString("# " + line + "\n")
		}
	}
	b.WriteString("# " + note + "\n")
	b.WriteString("set -u\n")
}

var shellSafeArg = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shellJoin(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		if shellSafeArg.MatchString(a) {
			parts[i] = a
		} else {
			parts[i] = posixQuote(a)
		}
	}
	return strings.Join(parts, " ")
}
