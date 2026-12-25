package egress

import (
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestTunnelToolList(t *testing.T) {
	if _, err := loadTunnelTools(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		obs     ToolObservation
		want    string // "" means no match
		renamed bool
	}{
		{"chisel name", ToolObservation{Process: "chisel"}, "chisel", false},
		{"chisel release asset", ToolObservation{File: "/tmp/chisel_1.10.1_linux_amd64"}, "chisel", false},
		{"chisel client under another name", ToolObservation{Process: "svc", Args: "/opt/svc client https://203.0.113.5 R:5000:socks"}, "chisel", true},
		{"chisel server under another name", ToolObservation{Process: "svc", Args: "svc server -p 8080 --reverse"}, "chisel", true},
		{"frps", ToolObservation{Path: "/usr/bin/frps"}, "frp", false},
		{"frpc on Windows", ToolObservation{Path: `C:\Windows\Temp\frpc.exe`}, "frp", false},
		{"frp config under another name", ToolObservation{Process: "upd", Args: "./upd -c /tmp/frpc.toml"}, "frp", true},
		{"SoftEther unit", ToolObservation{Unit: "/etc/systemd/system/softether-vpnserver.service"}, "softether", false},
		{"SoftEther file", ToolObservation{File: "/usr/local/vpnserver/hamcore.se2"}, "softether", false},
		{"SoftEther client", ToolObservation{Process: "vpnclient", Args: "/opt/x/vpnclient execsvc"}, "softether", false},
		{"deleted binary", ToolObservation{Path: "/tmp/chisel (deleted)"}, "chisel", false},
		{"AdaptixC2 server", ToolObservation{Process: "adaptixserver"}, "adaptixc2", false},

		{"other VPN client", ToolObservation{Process: "vpnclient", Args: "vpnclient connect office"}, "", false},
		{"similar names", ToolObservation{Process: "chiseled", Path: "/usr/bin/frpcheck"}, "", false},
		{"client without a remote", ToolObservation{Process: "nats", Args: "nats client status"}, "", false},
		{"server without reverse", ToolObservation{Process: "minio", Args: "minio server /data"}, "", false},
		{"config of another program", ToolObservation{Process: "nginx", Args: "nginx -c /etc/nginx/nginx.conf"}, "", false},
		{"empty", ToolObservation{}, "", false},
	}
	for _, tc := range cases {
		m, ok := MatchTunnelTool(tc.obs)
		if ok != (tc.want != "") || m.Tool.Name != tc.want || m.Renamed != tc.renamed {
			t.Errorf("%s: got %q renamed=%v, want %q renamed=%v", tc.name, m.Tool.Name, m.Renamed, tc.want, tc.renamed)
		}
	}

	head := "version: \"1\"\ncategory: tunnel_remote_control_tool\n"
	for name, raw := range map[string]string{
		"no version": "category: tunnel_remote_control_tool\ntools:\n  - {name: a, display: A, class: tunnel, source: x}\n",
		"no source":  head + "tools:\n  - {name: a, display: A, class: tunnel}\n",
		"bad class":  head + "tools:\n  - {name: a, display: A, class: other, source: x}\n",
		"bad regex":  head + "tools:\n  - {name: a, display: A, class: tunnel, source: x, args: [\"(\"]}\n",
		"unknown":    head + "tools:\n  - {name: a, display: A, class: tunnel, source: x, note: y}\n",
	} {
		if _, err := parseTunnelTools([]byte(raw)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestModelAPIList(t *testing.T) {
	m, err := DefaultModelAPIMatcher()
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"api.deepseek.com": "DeepSeek", "API.X.AI.": "xAI", "open.bigmodel.cn": "Zhipu BigModel", "api.anthropic.com": "Anthropic",
		"https://api.openai.com/v1/chat/completions":        "OpenAI",
		"myorg.openai.azure.com:443":                        "Azure AI",
		"bedrock-runtime.us-east-1.amazonaws.com":           "Amazon Bedrock",
		"generativelanguage.googleapis.com":                 "Google Gemini",
		"storage.googleapis.com":                            "",
		"s3.us-east-1.amazonaws.com":                        "",
		"openai.com":                                        "",
		"xapi.openai.com.example.com":                       "",
		"bedrock-runtime.us-east-1.amazonaws.com.evil.test": "",
		"": "",
	} {
		if got, _ := LookupModelAPI(host); got.Name != want {
			t.Errorf("%q = %q, want %q", host, got.Name, want)
		}
	}
	if _, ok := m.LookupAddr("203.0.113.7"); ok {
		t.Error("documentation address matched a provider")
	}
	for name, p := range map[string]ModelAPI{
		"no endpoints": {Name: "a"}, "bad domain": {Name: "a", Domains: []string{"*.example.com"}},
		"bad prefix": {Name: "a", Prefixes: []string{"198.51.100.0"}}, "bad pattern": {Name: "a", HostPatterns: []string{"("}},
	} {
		if _, err := NewModelAPIMatcher("t", []ModelAPI{p}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func auditFact(kind, key string, data map[string]any) core.Fact {
	return core.NewFact("test", "host-01", kind, key, data)
}

func conn(process, container, domain, ip string, port int) core.Fact {
	return auditFact(FactEgressConnection, process+container+domain+ip, map[string]any{
		"ip": ip, "domain": domain, "port": port, "proto": "tcp", "process": process, "container": container, "connection_count": 3,
		"is_public_ip": true, "had_prior_dns": domain != "",
	})
}

func TestTunnelToolRuleOnAuditFacts(t *testing.T) {
	socket := func(p string) core.Fact {
		return auditFact(collectors.FactHostSocket, p, map[string]any{"process": p, "port": 7000, "bind_address": "0.0.0.0"})
	}
	service := func(bin, cmd string) core.Fact {
		return auditFact(collectors.FactWindowsService, "svc", map[string]any{"name": "svc", "state": "running", "binary_path": bin, "command_line": cmd})
	}
	task := auditFact(collectors.FactWindowsScheduledTask, "t", map[string]any{"task_name": "sync", "actions": []map[string]any{
		{"type": "exec", "execute": `C:\Users\Public\u.exe`, "binary_path": `C:\Users\Public\u.exe`, "arguments": "client 203.0.113.5:443 R:socks"},
	}})
	opts := DefaultRuleOptions()
	declared := DefaultRuleOptions()
	declared.ApprovedPersistentProcesses = append(declared.ApprovedPersistentProcesses, "frps")

	for _, tc := range []struct {
		name  string
		facts []core.Fact
		opts  RuleOptions
		want  core.RiskLevel
	}{
		{"listening frps", []core.Fact{socket("frps")}, opts, core.RiskMedium},
		{"declared frps", []core.Fact{socket("frps")}, declared, ""},
		{"declared name in a temporary directory", []core.Fact{service(`C:\Windows\Temp\frps.exe`, `C:\Windows\Temp\frps.exe`)}, declared, core.RiskHigh},
		{"Windows service", []core.Fact{service(`C:\Program Files\frp\frpc.exe`, `"C:\Program Files\frp\frpc.exe" -c "C:\Program Files\frp\frpc.toml"`)}, opts, core.RiskMedium},
		{"renamed in a scheduled task", []core.Fact{task}, opts, core.RiskHigh},
		{"operator server", []core.Fact{socket("adaptixserver")}, opts, core.RiskHigh},
		{"ordinary services", []core.Fact{socket("nginx"), socket("sshd"), service(`C:\Program Files\Vendor App\agent.exe`, `"C:\Program Files\Vendor App\agent.exe" server --port 1`)}, opts, ""},
		{"covered by forensics", []core.Fact{socket("frps"), auditFact("forensics.process", "pid:1", map[string]any{"pid": 1})}, opts, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSeverity(t, evaluateEgressRules(t, tc.facts, tc.opts)[RuleTunnelToolID], tc.want)
		})
	}
}

func checkSeverity(t *testing.T, got []core.Finding, want core.RiskLevel) {
	t.Helper()
	if want == "" {
		if len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
		return
	}
	if len(got) != 1 || got[0].Severity != want {
		t.Fatalf("got %+v, want one %s finding", got, want)
	}
	f := got[0]
	if f.Remediation.TemplateID == "" || f.Evidence["mitre_techniques"] == nil || len(f.Title) > 72 {
		t.Fatalf("incomplete finding: %+v", f)
	}
}

func TestModelAPIRuleOnAuditFacts(t *testing.T) {
	opts := DefaultRuleOptions()
	declared := DefaultRuleOptions()
	declared.ApprovedEndpoints = []string{"api.openai.com"}
	webui := auditFact(collectors.FactContainerRuntime, "webui", map[string]any{"name": "webui", "image": "ghcr.io/open-webui/open-webui:main"})
	call := conn("agentd", "", "api.openai.com", "203.0.113.9", 443)

	for _, tc := range []struct {
		name  string
		facts []core.Fact
		opts  RuleOptions
		want  core.RiskLevel
	}{
		{"unknown process", []core.Fact{call, conn("agentd", "", "api.openai.com", "203.0.113.10", 443)}, opts, core.RiskMedium},
		{"application container", []core.Fact{conn("", "shop", "api.openai.com", "203.0.113.9", 443)}, opts, core.RiskLow},
		{"application runtime", []core.Fact{conn("node", "", "api.openai.com", "203.0.113.9", 443)}, opts, core.RiskLow},
		{"tunnel tool", []core.Fact{conn("frpc", "", "api.openai.com", "203.0.113.9", 443)}, opts, core.RiskHigh},
		{"declared endpoint", []core.Fact{call}, declared, ""},
		{"host with Open WebUI", []core.Fact{call, webui}, opts, ""},
		{"address only", []core.Fact{conn("agentd", "", "", "203.0.113.9", 443)}, opts, ""},
		{"other API", []core.Fact{conn("agentd", "", "api.example.com", "203.0.113.9", 443)}, opts, ""},
		{"covered by forensics", []core.Fact{call, auditFact("forensics.process", "pid:1", map[string]any{"pid": 1})}, opts, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateEgressRules(t, tc.facts, tc.opts)[RuleModelAPIConnectionID]
			checkSeverity(t, got, tc.want)
			if tc.name == "unknown process" && got[0].Evidence["connection_count"] != 6 {
				t.Fatalf("connection_count = %v", got[0].Evidence["connection_count"])
			}
		})
	}
}

func TestLongCommandLineIsBounded(t *testing.T) {
	start := time.Now()
	MatchTunnelTool(ToolObservation{Process: "x", Args: "x client " + strings.Repeat("R:", 2_000_000)})
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("matching took %s", d)
	}
}

// Letters and broken text can take more room in the other case. Accounts choose the command lines of their tasks.
func TestOddLettersDoNotStopTheAudit(t *testing.T) {
	if got := windowsArgs(`C:\` + strings.Repeat("Ⱥ", 20) + `\frpc.EXE -c a.ini`); got != "frpc.EXE -c a.ini" {
		t.Errorf("windowsArgs: %q", got)
	}
	ParseUFW("Status: active\n" + strings.Repeat("\xff", 20) + " ALLOW OUT Anywhere")
}
