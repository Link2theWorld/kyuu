package containment

import (
	"bufio"
	"crypto/sha256"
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
//	ttl=86400
//	end
//
// expires is the end of the rules by the clock of KYUU and only names them. ttl is how many seconds the kernel of the
// host keeps them. The script answers with a receipt framed by KYUU-ENFORCE-RECEIPT/1 and end.
//
// The head of the script describes kind=block_sources and op=change, which have a list of addresses.
const (
	EnforceRequestHeader = "KYUU-ENFORCE/1"
	EnforceReceiptHeader = "KYUU-ENFORCE-RECEIPT/1"
)

// ActionBlockSources blocks a list of single sources as one action, each with an end of its own.
const ActionBlockSources ActionKind = "block_sources"

const (
	// MaxEnforceSources is how many sources one request can have. More go into the same action with EnforceChange.
	MaxEnforceSources = 20000
	// maxListAllows is how many networks and how many owners a request with a list of sources can have.
	maxListAllows = 1000
)

// EnforceOp is a kyuu-enforce operation.
type EnforceOp string

const (
	EnforceApply    EnforceOp = "apply"
	EnforceRollback EnforceOp = "rollback"
	EnforceRenew    EnforceOp = "renew"
	EnforceChange   EnforceOp = "change" // of a list of sources: the others stay as they are
	EnforceList     EnforceOp = "list"
	EnforceInspect  EnforceOp = "inspect"
	EnforceLogins   EnforceOp = "logins" // a list, with the SSH logins on the host
	EnforceOff      EnforceOp = "off"
	// Stop the fail2ban of the host in favor of KYUU, and start it again.
	EnforceFail2banOff EnforceOp = "fail2ban_off"
	EnforceFail2banOn  EnforceOp = "fail2ban_on"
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

// SourceBlock is an IPv4 address or the /64 of an IPv6 address, and until when it is blocked. The zero time ends the block.
type SourceBlock struct {
	Source  string
	Expires time.Time
}

// singleSource is source as the script and the firewalls write it: an IPv4 address, or a /64 without its length.
func singleSource(source string) (string, bool) {
	p, err := core.ParseAddrOrPrefix(source)
	if err != nil {
		return "", false
	}
	if p.Addr().Is4() {
		return p.Addr().String(), p.Bits() == 32
	}
	return p.Masked().Addr().String(), p.Bits() == 64
}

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
	// Sources are those of ActionBlockSources. The host does not block one that is in Allow or in Owners.
	Sources []SourceBlock
	// Owners are addresses and networks of the owner inside Src. What they have open goes on.
	Owners   []string
	Domains  []string
	Suffixes []string
	Except   []string
	Expires  time.Time
	// Life is how long the rules last at most: the clock of KYUU can have been set back since Expires was chosen.
	Life time.Duration
	// Since is how far back the logins go.
	Since time.Duration
}

// Validate mirrors the checks of kyuu-enforce.sh.
func (r EnforceRequest) Validate() error {
	switch strings.ToLower(strings.TrimSpace(r.Backend)) {
	case "", "iptables", "nftables", "pf":
	default:
		return invalidf("unsupported firewall backend %q", r.Backend)
	}
	switch r.Op {
	case EnforceList, EnforceInspect, EnforceOff, EnforceFail2banOff, EnforceFail2banOn:
		return nil
	case EnforceLogins:
		if r.Since < time.Second || r.Since > ownerFor {
			return invalidf("logins of the last %s were asked for, at most %s are kept", r.Since, ownerFor)
		}
		return nil
	case EnforceRollback:
		if !ValidEnforceID(r.ID) {
			return invalidf("invalid action id %q", r.ID)
		}
		return nil
	case EnforceApply, EnforceRenew:
	case EnforceChange:
		if r.Kind != ActionBlockSources {
			return invalidf("only a list of sources can be changed")
		}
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
		if len(r.Allow) > MaxEnforceAllows {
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
		if len(r.Allow) > MaxEnforceAllows {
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
		if len(r.Owners) > MaxEnforceAllows {
			return invalidf("too many owner addresses")
		}
		for _, o := range r.Owners {
			if _, err := core.ParseAddrOrPrefix(o); err != nil {
				return invalidf("owner %q must be an address or a network", o)
			}
		}
	case ActionBlockSources:
		if len(r.Sources) == 0 || len(r.Sources) > MaxEnforceSources {
			return invalidf("block_sources needs 1 to %d sources", MaxEnforceSources)
		}
		if len(r.Allow) > maxListAllows || len(r.Owners) > maxListAllows {
			return invalidf("too many allow entries or owner addresses")
		}
		for _, s := range r.Sources {
			if _, ok := singleSource(s.Source); !ok {
				return invalidf("source %q must be an IPv4 address or an IPv6 /64", s.Source)
			}
		}
		for _, a := range append(slices.Clone(r.Allow), r.Owners...) {
			if _, err := core.ParseAddrOrPrefix(a); err != nil {
				return invalidf("%q must be an address or a network", a)
			}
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

// Render returns the request text sent on stdin at now.
func (r EnforceRequest) Render(now time.Time) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	ttl := int64(r.Expires.Sub(now) / time.Second)
	if r.Life > 0 {
		ttl = min(ttl, int64(r.Life/time.Second))
	}
	changes := r.Op == EnforceApply || r.Op == EnforceRenew || r.Op == EnforceChange
	if changes {
		if ttl < 1 {
			return "", invalidf("expires at %s, which has passed", enforceTime(r.Expires))
		}
		if ttl > int64(MaxBlockTTL/time.Second) {
			return "", invalidf("expires at %s, more than %s from now", enforceTime(r.Expires), MaxBlockTTL)
		}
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
	if r.Op == EnforceLogins {
		b.WriteString("since=" + strconv.FormatInt(int64(r.Since/time.Second), 10) + "\n")
	}
	if changes {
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
			for _, o := range r.Owners {
				b.WriteString("owner=" + o + "\n")
			}
		case ActionBlockSources:
			for _, a := range r.Allow {
				b.WriteString("allow=" + a + "\n")
			}
			for _, o := range r.Owners {
				b.WriteString("owner=" + o + "\n")
			}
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
		b.WriteString("ttl=" + strconv.FormatInt(ttl, 10) + "\n")
		if r.Kind == ActionBlockSources {
			fmt.Fprintf(&b, "sources=%d\n", len(r.Sources))
			for _, s := range r.Sources {
				source, _ := singleSource(s.Source)
				if strings.Contains(source, ":") {
					source += "/64"
				}
				left := min(max(0, int64(s.Expires.Sub(now)/time.Second)), ttl)
				b.WriteString(source + " " + strconv.FormatInt(left, 10) + "\n")
			}
		}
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

// States of the rules of an action on a host. Only RulesInEffect stops anything.
const (
	RulesInEffect = "ok"
	RulesEnded    = "ended"   // the kernel ended them
	RulesPartial  = "partial" // some are missing
	RulesUnused   = "unused"  // nothing leads into their chain
	RulesOld      = "old"     // written by an earlier KYUU
)

// HostAction is an action that has rules on a host.
type HostAction struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Expires string `json:"expires,omitempty"`
	Rules   int    `json:"rules"`
}

// HostSources is how many addresses of a list a host blocks now, and the digest of these addresses.
type HostSources struct {
	N      int    `json:"n"`
	Digest string `json:"digest,omitempty"` // empty where the host cannot make one
}

// SkippedSource is a source that a host does not block, and why: invalid, protected, self, ssh, allowed, owner, limit or
// no_ipv6. The head of the script says what they mean.
type SkippedSource struct {
	Source string `json:"source"`
	Why    string `json:"why"`
}

// Holds reports whether a host that answered h blocks what it should of want at now. Those that end within a minute can be
// gone already. A source that the host skipped does not belong in want.
func (h HostSources) Holds(want []SourceBlock, now time.Time) bool {
	want = slices.Clone(want)
	slices.SortStableFunc(want, func(a, b SourceBlock) int { return b.Expires.Compare(a.Expires) })
	if h.N > len(want) || h.N < len(want) && want[h.N].Expires.After(now.Add(time.Minute)) {
		return false
	}
	return h.Digest == "" || h.Digest == sourcesDigest(want[:h.N])
}

// sourcesDigest is the digest that the script makes of these sources.
func sourcesDigest(list []SourceBlock) string {
	lines := make([]string, 0, len(list))
	for _, s := range list {
		source, _ := singleSource(s.Source)
		lines = append(lines, source+"\n")
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return hex.EncodeToString(sum[:8])
}

// HostLogin is an SSH login on a host that is open now, or that was made with a key.
type HostLogin struct {
	Addr    netip.Addr
	How     string // core.OwnerByKey, core.OwnerByPass, or core.OwnerByLogin when nobody knows
	Account string
	Ago     time.Duration // since the login; meaningless with core.OwnerByLogin
	Open    bool
}

// parseHostLogin reads address, way, account, seconds since the login, and "open" or "over".
func parseHostLogin(raw string) (HostLogin, bool) {
	f := strings.Split(raw, ",")
	if len(f) != 5 {
		return HostLogin{}, false
	}
	addr, err := netip.ParseAddr(f[0])
	addr = addr.Unmap()
	l := HostLogin{Addr: addr, Account: f[2], Open: f[4] == "open"}
	secs, serr := strconv.ParseInt(f[3], 10, 32)
	switch {
	case err != nil || !addr.IsGlobalUnicast() || addr.Zone() != "":
		return HostLogin{}, false
	case serr != nil || f[1] != core.OwnerByKey && f[1] != core.OwnerByPass:
		l.How = core.OwnerByLogin
	default:
		l.How, l.Ago = f[1], time.Duration(secs)*time.Second
	}
	return l, l.Open || l.How == core.OwnerByKey
}

// EnforceReceipt is the parsed answer of kyuu-enforce.
type EnforceReceipt struct {
	Op         string    `json:"op"`
	Status     string    `json:"status"`
	Error      string    `json:"error,omitempty"`
	ID         string    `json:"id,omitempty"`
	Backend    string    `json:"backend,omitempty"`
	Time       time.Time `json:"time,omitzero"` // by the clock of the server, in seconds
	Rules      int       `json:"rules"`
	Families   string    `json:"families,omitempty"`
	DockerUser string    `json:"docker_user,omitempty"` // from the script of an earlier KYUU
	Expires    string    `json:"expires,omitempty"`
	// NotCovered is "forwarded" when the rules do not reach what the host passes on, as to the ports of containers.
	NotCovered   string                 `json:"not_covered,omitempty"`
	Active       map[string]int         `json:"active,omitempty"`
	Actions      []HostAction           `json:"actions,omitempty"`
	InspectRules []EnforceInspectedRule `json:"inspect_rules,omitempty"`
	// Sources are the lists that the host blocks, by action. An action that blocks no address now is not among them.
	Sources map[string]HostSources `json:"sources,omitempty"`
	Skipped []SkippedSource        `json:"skipped,omitempty"`
	// Fail2ban is Fail2banRuns, Fail2banStopped, or empty.
	Fail2ban string `json:"fail2ban,omitempty"`
	// Left are the rules that an undo or an off could not remove: backend, place, number of rules.
	Left   []string    `json:"left,omitempty"`
	Logins []HostLogin `json:"-"`
	// LoginsRead tells what the host could say about its logins: which are open, and which there were.
	LoginsRead struct{ Open, Log bool } `json:"-"`
}

// OK reports whether the receipt carries status=ok.
func (r EnforceReceipt) OK() bool { return r.Status == "ok" }

var (
	receiptValuePattern     = regexp.MustCompile(`^[A-Za-z0-9_.,:-]{0,80}$`)
	receiptRuleValuePattern = regexp.MustCompile(`^[A-Za-z0-9_.,:/| +!=@{}-]{1,200}$`)
	receiptLoginPattern     = regexp.MustCompile(`^[A-Za-z0-9_.,:-]{1,120}$`)
	receiptSkipPattern      = regexp.MustCompile(`^([A-Za-z0-9_.:/-]{0,50}),([a-z0-9_]{1,20})$`)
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
		if key == "login" && receiptLoginPattern.MatchString(val) {
			if l, ok := parseHostLogin(val); ok {
				rc.Logins = append(rc.Logins, l)
			}
			continue
		}
		if key == "skip" {
			if m := receiptSkipPattern.FindStringSubmatch(val); m != nil {
				rc.Skipped = append(rc.Skipped, SkippedSource{Source: m[1], Why: m[2]})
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
		case "time":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				rc.Time = time.Unix(n, 0).UTC()
			}
		case "rules":
			rc.Rules, _ = strconv.Atoi(val)
		case "families":
			rc.Families = val
		case "docker_user":
			rc.DockerUser = val
		case "expires":
			rc.Expires = val
		case "not_covered":
			rc.NotCovered = val
		case "active":
			id, n, _ := strings.Cut(val, ":")
			if ValidEnforceID(id) {
				if rc.Active == nil {
					rc.Active = make(map[string]int)
				}
				rc.Active[id], _ = strconv.Atoi(n)
			}
		case "action":
			if f := strings.SplitN(val, ",", 3); len(f) == 3 && ValidEnforceID(f[0]) {
				rc.Actions = append(rc.Actions, HostAction{ID: f[0], State: f[1], Expires: f[2]})
			}
		case "sources":
			if f := strings.Split(val, ","); len(f) == 3 && ValidEnforceID(f[0]) {
				if rc.Sources == nil {
					rc.Sources = make(map[string]HostSources)
				}
				n, _ := strconv.Atoi(f[1])
				rc.Sources[f[0]] = HostSources{N: n, Digest: f[2]}
			}
		case "fail2ban":
			rc.Fail2ban = val
		case "left":
			rc.Left = append(rc.Left, val)
		case "open_logins":
			rc.LoginsRead.Open = val == "yes"
		case "login_log":
			rc.LoginsRead.Log = val == "yes" || val == "cut"
		}
	}
	if !in || !done {
		return EnforceReceipt{}, fmt.Errorf("containment: no kyuu-enforce receipt in output")
	}
	if rc.Status != "ok" && rc.Status != "error" {
		return EnforceReceipt{}, fmt.Errorf("containment: receipt status %q", rc.Status)
	}
	if len(rc.Actions) == 0 {
		// The script of an earlier KYUU only counts rules.
		for id := range rc.Active {
			rc.Actions = append(rc.Actions, HostAction{ID: id, State: RulesOld})
		}
		slices.SortFunc(rc.Actions, func(a, b HostAction) int { return strings.Compare(a.ID, b.ID) })
	}
	for i, a := range rc.Actions {
		rc.Actions[i].Rules = rc.Active[a.ID]
	}
	return rc, nil
}

// ErrEnforceScriptOld means that a server has the kyuu-enforce.sh of an earlier KYUU. It takes no new actions.
var ErrEnforceScriptOld = errors.New("the script on the server is of an earlier KYUU, kyuu-target-init.sh --enforce installs the current one")

// ErrSourcesNotThere means that a host cannot change a list of sources, because it does not hold all of it. EnforceApply
// with the whole list brings it back.
var ErrSourcesNotThere = errors.New("the list of sources is not on the server")

// ErrNoSources means that the host blocks none of the sources of a list, and has no rules of the action.
var ErrNoSources = errors.New("none of the sources can be blocked")

// ErrNoFirewall means that a host answers and has nothing that KYUU could change its firewall with.
var ErrNoFirewall = errors.New("the server has neither nft nor iptables")

// enforceErrors puts the refusals of kyuu-enforce.sh into words that a person can act on.
var enforceErrors = map[string]string{
	"not_root":            "the script does not run as root",
	"busy":                "another change of the firewall is not finished",
	"no_flock":            "the command flock is missing on the server, the package util-linux has it",
	"no_iptables":         "the server has no iptables",
	"no_nftables":         "the server has no nft",
	"family_unavailable":  "the server has no firewall for IPv6",
	"read_failed":         "the firewall does not list its rules",
	"nft_failed":          "nft refused the rules",
	"iptables_failed":     "iptables refused the rules",
	"not_in_effect":       "the firewall accepted the rules but does not hold them",
	"rules_left":          "rules are left in the firewall",
	"not_allowed":         "the owner of the server did not let KYUU stop fail2ban",
	"fail2ban_failed":     "systemctl did not change fail2ban",
	"ssh_port":            "the port carries SSH",
	"ssh_client":          "KYUU itself connects from there",
	"ssh_client_unparsed": "the address of the SSH session is unknown",
	"protected_range":     "the address is protected",
	"too_broad":           "the network is wider than /8 (IPv4) or /32 (IPv6)",
}

// EnforceAnswer reads what kyuu-enforce.sh on targetID printed. runErr is the error of the command or of the connection.
func EnforceAnswer(targetID string, op EnforceOp, stdout string, runErr error) (EnforceReceipt, error) {
	rc, err := ParseEnforceReceipt(stdout)
	if err != nil {
		if runErr != nil {
			err = runErr
		}
		return EnforceReceipt{}, fmt.Errorf("kyuu-enforce on %s: %w", targetID, err)
	}
	return rc, rc.failure(targetID, op)
}

func (r EnforceReceipt) failure(targetID string, op EnforceOp) error {
	if r.OK() {
		return nil
	}
	switch r.Error {
	case "unknown_key", "invalid_op", "invalid_kind":
		return fmt.Errorf("kyuu-enforce on %s refused %s: %w", targetID, op, ErrEnforceScriptOld)
	case "not_there":
		return fmt.Errorf("kyuu-enforce on %s refused %s: %w", targetID, op, ErrSourcesNotThere)
	case "no_sources":
		return fmt.Errorf("kyuu-enforce on %s refused %s: %w", targetID, op, ErrNoSources)
	case "no_firewall":
		return fmt.Errorf("kyuu-enforce on %s refused %s: %w", targetID, op, ErrNoFirewall)
	}
	why := enforceErrors[r.Error]
	if why == "" {
		why = r.Error
	}
	if len(r.Left) > 0 {
		why += " (" + strings.Join(r.Left, " ") + ")"
	}
	return fmt.Errorf("kyuu-enforce on %s refused %s: %s", targetID, op, why)
}

var (
	builtinAllowV4 = []string{"127.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"}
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

// HostRuleCommands returns, in order, the iptables/ip6tables argv that add the rules kyuu-enforce.sh adds for an
// apply or renew request. sshClient is the SSH_CLIENT address the script adds to service allowlists ("" for none).
// mangle reports per family whether that table is there, for KYUU-FWD; families lists the available families (4, 6).
func HostRuleCommands(req EnforceRequest, sshClient string, families []int, mangle map[int]bool) ([][]string, error) {
	if req.Op != EnforceApply && req.Op != EnforceRenew {
		return nil, invalidf("only apply and renew add rules")
	}
	if req.Kind == ActionBlockSources {
		return nil, invalidf("a list of sources has no commands by hand")
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	var out [][]string
	add := func(family int, verb, chain, target string, match []string) {
		argv := []string{enforceBin(family), "-w"}
		if chain == ChainKYUUFwd {
			argv = append(argv, "-t", "mangle")
		}
		argv = append(argv, verb, chain)
		if verb == "-I" {
			argv = append(argv, "1")
		}
		argv = append(argv, match...)
		out = append(out, append(argv, "-m", "comment", "--comment", "", "-m", "time", "--datestop",
			req.Expires.UTC().Format("2006-01-02T15:04:05"), "-j", target))
	}
	for _, f := range families {
		fwd := mangle[f]
		port := strconv.Itoa(req.Port)
		// Replies to connections that start here can arrive on the same port number.
		in := []string{"-p", req.Proto, "--dport", port, "!", "-i", "lo", "-m", "conntrack", "--ctdir", "ORIGINAL"}
		published := []string{"-p", req.Proto, "-m", "conntrack", "--ctstate", "DNAT", "--ctorigdstport", port, "--ctdir", "ORIGINAL"}
		switch req.Kind {
		case ActionBlockSource:
			src, _ := CanonicalSource(req.Src)
			if enforceFamilyOf(src) != f {
				continue
			}
			places := [][2]string{{ChainKYUUIn, "-s"}, {ChainKYUUOut, "-d"}}
			if fwd {
				places = append(places, [2]string{ChainKYUUFwd, "-s"}, [2]string{ChainKYUUFwd, "-d"})
			}
			for _, p := range places {
				add(f, "-I", p[0], "DROP", []string{p[1], src})
			}
			blocked, _ := core.ParseAddrOrPrefix(src)
			for _, o := range req.Owners {
				if a, err := core.ParseAddrOrPrefix(o); err != nil || !blocked.Overlaps(a) {
					continue
				}
				for _, p := range places {
					add(f, "-I", p[0], "RETURN", []string{p[1], o, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"})
				}
			}
		case ActionRestrictServicePort, ActionRateLimitPort:
			allow := builtinAllowV4
			if f == 6 {
				allow = builtinAllowV6
			}
			allow = append([]string(nil), allow...)
			for _, a := range append(append([]string(nil), req.Allow...), sshClient) {
				if a != "" && enforceFamilyOf(a) == f {
					allow = append(allow, a)
				}
			}
			ports := func(chain string, match []string) {
				for _, a := range allow {
					add(f, "-A", chain, "RETURN", append(slices.Clip(match), "-s", a))
				}
				if req.Kind == ActionRateLimitPort {
					match = append(slices.Clip(match), "-m", "conntrack", "--ctstate", "NEW",
						"-m", "hashlimit", "--hashlimit-above", strconv.Itoa(req.RatePerSec)+"/sec", "--hashlimit-burst", strconv.Itoa(req.Burst),
						"--hashlimit-mode", "srcip", "--hashlimit-name", "k_"+strings.TrimPrefix(req.ID, "enf_"))
				}
				add(f, "-A", chain, "DROP", match)
			}
			ports(ChainKYUUIn, in)
			if fwd {
				ports(ChainKYUUFwd, published)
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
					add(f, "-A", chain, target, match)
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
	for _, argv := range out {
		argv[slices.Index(argv, "--comment")+1] = fmt.Sprintf("kyuu-%s|%s|%d", req.ID, enforceTime(req.Expires), len(out))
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
	if p, err := core.ParseAddrOrPrefix(req.Src); err == nil && p.IsSingleIP() {
		fmt.Fprintf(&c, "case $(who -m 2>/dev/null) in *\"(%[1]s)\") echo 'You are logged in from %[1]s. Nothing was changed.' >&2; exit 1 ;; esac\n", p.Addr())
	}
	c.WriteString("set -e\nchanged=0\n")
	for _, f := range []int{4, 6} {
		bin := enforceBin(f)
		fmt.Fprintf(&c, "if %s -w -n -L INPUT >/dev/null 2>&1; then\n", bin)
		for _, pair := range [][2]string{{ChainKYUUIn, "INPUT"}, {ChainKYUUOut, "OUTPUT"}} {
			fmt.Fprintf(&c, "  %s -w -N %s 2>/dev/null || true\n", bin, pair[0])
			fmt.Fprintf(&c, "  %s -w -C %s -j %s 2>/dev/null || %s -w -I %s 1 -j %s\n", bin, pair[1], pair[0], bin, pair[1], pair[0])
		}
		fmt.Fprintf(&c, "  if %s -w -t mangle -n -L FORWARD >/dev/null 2>&1; then\n", bin)
		fmt.Fprintf(&c, "    %s -w -t mangle -N %s 2>/dev/null || true\n", bin, ChainKYUUFwd)
		fmt.Fprintf(&c, "    %s -w -t mangle -C FORWARD -j %s 2>/dev/null || %s -w -t mangle -I FORWARD 1 -j %s\n", bin, ChainKYUUFwd, bin, ChainKYUUFwd)
		c.WriteString("  fi\n")
		for _, argv := range cmds {
			if argv[0] != bin {
				continue
			}
			line := shellJoin(argv)
			if slices.Contains(argv, ChainKYUUFwd) {
				fmt.Fprintf(&c, "  %s -w -t mangle -n -L %s >/dev/null 2>&1 && %s\n", bin, ChainKYUUFwd, line)
			} else {
				fmt.Fprintf(&c, "  %s\n", line)
			}
		}
		c.WriteString("  changed=1\nfi\n")
	}
	c.WriteString("[ \"$changed\" = 1 ] || { echo 'iptables is not available here. Nothing was changed.' >&2; exit 1; }\n")
	writeDraftHeader(&r, header, "Run as root on the target. Removes only the rules of this action.")
	for _, argv := range cmds {
		del := slices.Clone(argv)
		verb := slices.IndexFunc(del, func(a string) bool { return a == "-A" || a == "-I" })
		if del[verb] == "-I" {
			del = slices.Delete(del, verb+2, verb+3)
		}
		del[verb] = "-D"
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
