package containment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func TestEnforceRequestRenderAndValidate(t *testing.T) {
	exp := time.Date(2026, 12, 10, 8, 0, 0, 0, time.FixedZone("x", 3600))
	now := exp.Add(-2 * time.Hour)
	got, err := EnforceRequest{
		Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 11434,
		Allow: []string{"198.51.100.0/24", "2001:db8:1::/48"}, Expires: exp,
	}.Render(now)
	if err != nil {
		t.Fatal(err)
	}
	want := "KYUU-ENFORCE/1\nop=apply\nid=enf_0123456789ab\nkind=restrict_service_port\nproto=tcp\nport=11434\n" +
		"allow=198.51.100.0/24\nallow=2001:db8:1::/48\nexpires=2026-12-10T07:00:00Z\nttl=7200\nend\n"
	if got != want {
		t.Fatalf("render\n got %q\nwant %q", got, want)
	}
	got, err = EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionBlockOOBEgress, Domains: []string{"oast.fun"},
		Suffixes: []string{"trycloudflare.com"}, Except: []string{"kyuu-canary.trycloudflare.com"}, Expires: exp}.Render(now)
	if err != nil || !strings.Contains(got, "domain=oast.fun\nsuffix=trycloudflare.com\nexcept=kyuu-canary.trycloudflare.com\n") {
		t.Fatalf("egress render: %q %v", got, err)
	}
	if got, err := (EnforceRequest{Op: EnforceRollback, ID: "enf_0123456789ab"}).Render(now); err != nil || got != "KYUU-ENFORCE/1\nop=rollback\nid=enf_0123456789ab\nend\n" {
		t.Fatalf("rollback render: %q %v", got, err)
	}
	if got, err := (EnforceRequest{Op: EnforceOff}).Render(now); err != nil || got != "KYUU-ENFORCE/1\nop=off\nend\n" {
		t.Fatalf("off render: %q %v", got, err)
	}

	base := EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionBlockSource, Src: "203.0.113.7", Owners: []string{"203.0.113.9"}, Expires: exp}
	bad := map[string]func(*EnforceRequest){
		"op":           func(r *EnforceRequest) { r.Op = "flush" },
		"id":           func(r *EnforceRequest) { r.ID = "enf_0123456789AB" },
		"id injection": func(r *EnforceRequest) { r.ID = "enf_0123456789ab\nop=off" },
		"rollback id":  func(r *EnforceRequest) { r.Op = EnforceRollback; r.ID = "x" },
		"no expiry":    func(r *EnforceRequest) { r.Expires = time.Time{} },
		"past expiry":  func(r *EnforceRequest) { r.Expires = now },
		"far expiry":   func(r *EnforceRequest) { r.Expires = now.Add(MaxBlockTTL + time.Minute) },
		"owner":        func(r *EnforceRequest) { r.Owners = []string{"203.0.113.0/24;reboot"} },
		"source":       func(r *EnforceRequest) { r.Src = "203.0.113.7\nop=off" },
		"kind":         func(r *EnforceRequest) { r.Kind = ActionDisableChatUIItem },
		"port":         func(r *EnforceRequest) { r.Kind = ActionRestrictServicePort; r.Proto = "tcp"; r.Port = 70000 },
		"proto":        func(r *EnforceRequest) { r.Kind = ActionRestrictServicePort; r.Proto = "udp"; r.Port = 53 },
		"allow address": func(r *EnforceRequest) {
			r.Kind, r.Proto, r.Port, r.Allow = ActionRestrictServicePort, "tcp", 80, []string{"198.51.100.1"}
		},
		"no domains":   func(r *EnforceRequest) { r.Kind = ActionBlockOOBEgress },
		"domain":       func(r *EnforceRequest) { r.Kind, r.Domains = ActionBlockOOBEgress, []string{"Oast.fun"} },
		"domain space": func(r *EnforceRequest) { r.Kind, r.Domains = ActionBlockOOBEgress, []string{"oast.fun end"} },
		"single label": func(r *EnforceRequest) { r.Kind, r.Suffixes = ActionBlockOOBEgress, []string{"com"} },
		"long domain": func(r *EnforceRequest) {
			r.Kind, r.Domains = ActionBlockOOBEgress, []string{strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".test"}
		},
		"except invalid": func(r *EnforceRequest) {
			r.Kind, r.Domains, r.Except = ActionBlockOOBEgress, []string{"oast.fun"}, []string{"*.example.com"}
		},
	}
	for name, mod := range bad {
		r := base
		mod(&r)
		if _, err := r.Render(now); !errors.Is(err, ErrEnforcementInvalid) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	if got, err := base.Render(now); err != nil || !strings.Contains(got, "src=203.0.113.7\nowner=203.0.113.9\n") {
		t.Fatalf("base request: %q %v", got, err)
	}
}

func TestParseEnforceReceipt(t *testing.T) {
	raw := "banner text\nKYUU-ENFORCE-RECEIPT/1\nop=list\nstatus=ok\nfamilies=4,6\ndocker_user=4\n" +
		"active=enf_0123456789ab:7\nactive=bogus:3\nend\ntrailing=ignored\n"
	rc, err := ParseEnforceReceipt(raw)
	if err != nil || !rc.OK() || rc.Families != "4,6" || rc.DockerUser != "4" || len(rc.Active) != 1 || rc.Active["enf_0123456789ab"] != 7 {
		t.Fatalf("receipt: %+v %v", rc, err)
	}
	if want := []HostAction{{ID: "enf_0123456789ab", State: RulesOld, Rules: 7}}; !reflect.DeepEqual(rc.Actions, want) {
		t.Fatalf("a script that only counts rules: %+v, want %+v", rc.Actions, want)
	}
	rc, err = ParseEnforceReceipt("KYUU-ENFORCE-RECEIPT/1\nop=list\nstatus=ok\nactive=enf_0123456789ab:7\naction=enf_0123456789ab,ended,2026-12-10T08:00:00Z\nend\n")
	if want := []HostAction{{ID: "enf_0123456789ab", State: RulesEnded, Expires: "2026-12-10T08:00:00Z", Rules: 7}}; err != nil || !reflect.DeepEqual(rc.Actions, want) {
		t.Fatalf("receipt: %+v %v, want %+v", rc.Actions, err, want)
	}
	rc, err = ParseEnforceReceipt("KYUU-ENFORCE-RECEIPT/1\nop=off\nstatus=error\nerror=rules_left\nleft=iptables,KYUU-IN,3\nleft=nftables,inet_kyuu,12\nend\n")
	if want := []string{"iptables,KYUU-IN,3", "nftables,inet_kyuu,12"}; err != nil || rc.OK() || !reflect.DeepEqual(rc.Left, want) {
		t.Fatalf("receipt: %+v %v, want %v", rc, err, want)
	}
	rc, err = ParseEnforceReceipt("KYUU-ENFORCE-RECEIPT/1\nop=apply\nstatus=error\nerror=protected_source\nend\n")
	if err != nil || rc.OK() || rc.Error != "protected_source" {
		t.Fatalf("error receipt: %+v %v", rc, err)
	}
	for name, raw := range map[string]string{
		"no frame":    "status=ok\n",
		"unclosed":    "KYUU-ENFORCE-RECEIPT/1\nstatus=ok\n",
		"bad status":  "KYUU-ENFORCE-RECEIPT/1\nstatus=maybe\nend\n",
		"bad value":   "KYUU-ENFORCE-RECEIPT/1\nstatus=ok\nerror=$(id)\nend\n",
		"not k=v":     "KYUU-ENFORCE-RECEIPT/1\nstatus ok\nend\n",
		"empty input": "",
	} {
		if _, err := ParseEnforceReceipt(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStringMatchPatterns(t *testing.T) {
	if got := QNameHex("oast.fun"); got != "|04|oast|03|fun|00|" {
		t.Fatalf("QNameHex = %q", got)
	}
	if got := SNIApexHex("oast.fun"); got != "|000008|oast.fun" {
		t.Fatalf("SNIApexHex = %q", got)
	}
	cmds, err := HostRuleCommands(EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionBlockOOBEgress,
		Suffixes: []string{"trycloudflare.com"}, Except: []string{"kyuu-canary.trycloudflare.com"},
		Expires: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)}, "", []int{4}, map[int]bool{4: true})
	if err != nil {
		t.Fatal(err)
	}
	// Exceptions come first so the RETURN rules win over the suffix DROP rules.
	if !strings.Contains(strings.Join(cmds[0], " "), "|0b|kyuu-canary|0d|trycloudflare|03|com|00|") || cmds[0][len(cmds[0])-1] != "RETURN" {
		t.Fatalf("first rule: %v", cmds[0])
	}
	var fwd int
	for _, c := range cmds {
		line := strings.Join(c, " ")
		if !strings.Contains(line, fmt.Sprintf("--comment kyuu-enf_0123456789ab|2026-12-10T08:00:00Z|%d -m time --datestop 2026-12-10T08:00:00", len(cmds))) {
			t.Fatalf("rule without id or expiry: %v", c)
		}
		if slices.Contains(c, ChainKYUUFwd) {
			fwd++
			if !strings.Contains(line, "-m conntrack ! --ctstate DNAT --ctdir ORIGINAL") {
				t.Fatalf("forward rule must skip published-port traffic: %v", c)
			}
		}
		if slices.Contains(c, ChainKYUUIn) {
			t.Fatalf("egress rules must not touch inbound traffic: %v", c)
		}
	}
	if fwd == 0 || fwd*2 != len(cmds) {
		t.Fatalf("expected the same rules for host and containers, got %d of %d", fwd, len(cmds))
	}
}

func TestRenderHostDraft(t *testing.T) {
	req := EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionRestrictServicePort, Proto: "tcp", Port: 11434,
		Allow: []string{"198.51.100.0/24"}, Expires: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)}
	contain, rollback, err := RenderHostDraft(req, "KYUU enforcement enf_0123456789ab\nrestrict_service_port ollama:11434 on gpu-01\n$(reboot)")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"#!/bin/sh\n",
		"iptables -w -N KYUU-IN 2>/dev/null || true",
		"iptables -w -C INPUT -j KYUU-IN 2>/dev/null || iptables -w -I INPUT 1 -j KYUU-IN",
		"iptables -w -A KYUU-IN -p tcp --dport 11434 '!' -i lo -m conntrack --ctdir ORIGINAL -s 198.51.100.0/24 -m comment --comment 'kyuu-enf_0123456789ab|2026-12-10T08:00:00Z|20' -m time --datestop 2026-12-10T08:00:00 -j RETURN",
		"iptables -w -A KYUU-IN -p tcp --dport 11434 '!' -i lo -m conntrack --ctdir ORIGINAL -m comment --comment 'kyuu-enf_0123456789ab|2026-12-10T08:00:00Z|20' -m time --datestop 2026-12-10T08:00:00 -j DROP",
		"iptables -w -t mangle -C FORWARD -j KYUU-FWD 2>/dev/null || iptables -w -t mangle -I FORWARD 1 -j KYUU-FWD",
		"iptables -w -t mangle -n -L KYUU-FWD >/dev/null 2>&1 && iptables -w -t mangle -A KYUU-FWD -p tcp -m conntrack --ctstate DNAT --ctorigdstport 11434",
		"ip6tables -w -A KYUU-IN -p tcp --dport 11434 '!' -i lo -m conntrack --ctdir ORIGINAL -s fc00::/7",
	} {
		if !strings.Contains(contain, want) {
			t.Errorf("contain.sh misses %q", want)
		}
	}
	for _, line := range strings.Split(contain, "\n") {
		if strings.Contains(line, "reboot") && !strings.HasPrefix(line, "#") {
			t.Fatalf("header text escaped its comment: %q", line)
		}
	}
	if !strings.Contains(rollback, "iptables -w -D KYUU-IN -p tcp --dport 11434 '!' -i lo -m conntrack --ctdir ORIGINAL -m comment --comment 'kyuu-enf_0123456789ab|2026-12-10T08:00:00Z|20' -m time --datestop 2026-12-10T08:00:00 -j DROP 2>/dev/null || true") {
		t.Fatalf("rollback.sh:\n%s", rollback)
	}
	if strings.Contains(rollback, " -I ") || strings.Contains(rollback, " -A ") || strings.Contains(rollback, " -F") || strings.Contains(rollback, " -X") {
		t.Fatalf("rollback must only delete this action's rules:\n%s", rollback)
	}

	src, _, err := RenderHostDraft(EnforceRequest{Op: EnforceApply, ID: "enf_0123456789ab", Kind: ActionBlockSource, Src: "2001:db8::7",
		Expires: req.Expires}, "x")
	if err != nil || !strings.Contains(src, "ip6tables -w -I KYUU-IN 1 -s 2001:db8::7") || strings.Contains(src, "iptables -w -I KYUU-IN 1 -s") {
		t.Fatalf("block draft: %v\n%s", err, src)
	}

	run := func(s *fakeServer, body string) error {
		cmd := exec.Command(s.shell, "-c", body)
		cmd.Env = []string{"PATH=" + s.dir + ":/usr/bin:/bin", "FAKE_DIR=" + s.dir}
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		return err
	}
	for _, shell := range enforceShells(t) {
		s := newFakeServer(t, shell, true, "iptables", "ip6tables")
		if err := run(s, contain); err != nil || kyuuRules(t, s)[req.ID] != 20 {
			t.Fatalf("contain.sh: %v, rules %v", err, kyuuRules(t, s))
		}
		if err := run(s, rollback); err != nil || len(kyuuRules(t, s)) != 0 {
			t.Fatalf("rollback.sh: %v, rules %v", err, kyuuRules(t, s))
		}
		if err := run(newFakeServer(t, shell, false), contain); err == nil {
			t.Fatal("contain.sh reports success on a server without iptables")
		}
	}
}

func TestCloudflareEdgeAdapterPolicyApproverAndRevoke(t *testing.T) {
	ctx := context.Background()
	ledger, _ := openTestLedger(t)
	const token = "cf_test_waf_token_value"
	var posted []cfRulePost
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		rules := []map[string]any{{"id": "cf_rule_old"}}
		if len(posted) > 0 {
			rules = append(rules, map[string]any{"id": "cf_rule_9", "description": posted[0].Description})
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone_test_1/rulesets/phases/http_request_firewall_custom/entrypoint":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rs_custom_1", "rules": rules}})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone_test_1/rulesets/rs_custom_1/rules":
			var p cfRulePost
			_ = json.NewDecoder(r.Body).Decode(&p)
			posted = append(posted, p)
			rules = append(rules, map[string]any{"id": "cf_rule_9", "description": p.Description})
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rs_custom_1", "rules": rules}})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/zone_test_1/rulesets/rs_custom_1/rules/"):
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/zones/zone_test_1/rulesets/rs_custom_1/rules/"))
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	vault, err := security.OpenVault(filepath.Join(t.TempDir(), "vault.enc"), "test-vault-passphrase-12345")
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf_waf_write_tok", token); err != nil {
		t.Fatal(err)
	}
	gateCfg := cloudflare.DefaultWAFApprovalConfig()
	gateCfg.Enabled = true
	gateCfg.BaseURL = srv.URL
	gateCfg.ZoneID = "zone_test_1"
	gateCfg.WAFTokenVaultRef = "cf_waf_write_tok"
	gateCfg.AllowedApprovers = []string{"secops-lead", "kyuu:enforcement"}
	policy := DefaultPolicy()
	policy.HostIPs = nil
	gateCfg.NetworkAllowed = policy.CheckSourceAllowed
	gate, err := cloudflare.NewWAFApprovalGate(gateCfg, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}

	var applied []cloudflare.WAFAppliedRule
	adapter := &CloudflareEdgeAdapter{
		Policy: policy, Gate: gate, PolicyApprover: "kyuu:enforcement",
		OnApplied: func(r cloudflare.WAFAppliedRule) { applied = append(applied, r) },
	}
	spec := BlockIPSpec{IP: "203.0.113.7", TTL: 24 * time.Hour, UseCloudflareEdge: true, CloudflareAction: cloudflare.WAFActionBlock, Reason: "internal decoy used"}
	rc, err := adapter.MitigateIP(ctx, spec)
	if err != nil {
		t.Fatalf("MitigateIP: %v", err)
	}
	if rc.Metadata["status"] != "applied" || rc.Metadata["rule_id"] != "cf_rule_9" || rc.Metadata["ruleset_id"] != "rs_custom_1" || rc.Metadata["action"] != "block" {
		t.Fatalf("receipt: %+v", rc.Metadata)
	}
	if len(posted) != 1 || posted[0].Action != "block" || !strings.HasPrefix(posted[0].Expression, "((ip.src eq 203.0.113.7)) and ") {
		t.Fatalf("posted rules: %+v", posted)
	}
	if len(applied) != 1 || applied[0].RuleID != "cf_rule_9" || applied[0].SourceIP != "203.0.113.7" {
		t.Fatalf("OnApplied: %+v", applied)
	}

	if err := adapter.RevokeIP(ctx, spec, rc); err != nil {
		t.Fatalf("RevokeIP: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "cf_rule_9" {
		t.Fatalf("deleted: %v", deleted)
	}

	entries, err := ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	var approval, revoke *security.LedgerEntry
	for i := range entries {
		switch entries[i].Action {
		case "cloudflare.waf.approval":
			approval = &entries[i]
		case "cloudflare.waf.revoke":
			revoke = &entries[i]
		}
	}
	if approval == nil || approval.Actor != "kyuu:enforcement" || revoke == nil || revoke.Actor != "kyuu:enforcement" {
		t.Fatalf("gate ledger: approval=%+v revoke=%+v", approval, revoke)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatal(err)
	}

	// The gate's approver allowlist still applies to the policy approver.
	strict := &CloudflareEdgeAdapter{Policy: policy, Gate: gate, PolicyApprover: "kyuu:other"}
	if _, err := strict.MitigateIP(ctx, BlockIPSpec{IP: "203.0.113.8", TTL: time.Hour, UseCloudflareEdge: true, CloudflareAction: cloudflare.WAFActionBlock}); err == nil {
		t.Fatal("approver outside AllowedApprovers was accepted")
	}
	if len(posted) != 1 {
		t.Fatalf("rejected approval reached Cloudflare: %+v", posted)
	}

	// The /64 of an IPv6 client is blocked and let go of like an address, unless it holds a protected one.
	client := BlockIPSpec{IP: "2001:db8:5::/64", TTL: time.Hour, UseCloudflareEdge: true, CloudflareAction: cloudflare.WAFActionBlock}
	if rc, err = adapter.MitigateIP(ctx, client); err != nil || len(posted) != 2 || !strings.HasPrefix(posted[1].Expression, "((ip.src in {2001:db8:5::/64})) and ") {
		t.Fatalf("IPv6 client: %v, %+v", err, posted)
	}
	if err := adapter.RevokeIP(ctx, client, rc); err != nil || len(deleted) != 2 {
		t.Fatalf("RevokeIP of an IPv6 client: %v, %v", err, deleted)
	}
	guarded := &CloudflareEdgeAdapter{Gate: gate, PolicyApprover: "kyuu:enforcement", Policy: policy}
	for _, own := range []string{"2001:db8:5::9", "2001:db8:5:0:1::"} {
		guarded.Policy.HostIPs, guarded.Policy.ProtectedCIDRs = []netip.Addr{netip.MustParseAddr(own)}, nil
		if _, err := guarded.MitigateIP(ctx, client); !errors.Is(err, ErrProtectedIP) {
			t.Fatalf("the network of %s: %v", own, err)
		}
		guarded.Policy.HostIPs, guarded.Policy.ProtectedCIDRs = nil, []netip.Prefix{netip.MustParsePrefix(own + "/128")}
		if _, err := guarded.MitigateIP(ctx, client); !errors.Is(err, ErrProtectedIP) {
			t.Fatalf("the network of %s: %v", own, err)
		}
	}
	for _, wide := range []string{"2001:db8::/48", "2001:db8:5::1/64", "203.0.113.0/24", "fd00::/64", "::/64"} {
		if _, err := adapter.MitigateIP(ctx, BlockIPSpec{IP: wide, TTL: time.Hour, UseCloudflareEdge: true}); err == nil || len(posted) != 2 {
			t.Fatalf("%s reached Cloudflare: %v", wide, err)
		}
	}
	// Anti-lockout still applies at the edge.
	if _, err := adapter.MitigateIP(ctx, BlockIPSpec{IP: "127.0.0.1", TTL: time.Hour, UseCloudflareEdge: true}); !errors.Is(err, ErrSafetyGuardBlocked) {
		t.Fatalf("loopback at the edge: %v", err)
	}
}

type cfRulePost struct {
	Action      string `json:"action"`
	Expression  string `json:"expression"`
	Description string `json:"description"`
}
