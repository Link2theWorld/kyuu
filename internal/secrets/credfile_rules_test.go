package secrets_test

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile/credfiletest"
)

var credNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// credHostFacts collects host facts (fixture collector, rootfs fallback) and secret facts
// (scanner) for a materialized credential host.
func credHostFacts(t *testing.T, root string, targetType core.TargetType) []core.Fact {
	t.Helper()
	cfg := core.DefaultConfig()
	target := core.TargetConfig{ID: "credhost", Type: targetType}
	if targetType == core.TargetTypeFixture {
		target.FixturePath = root
	} else {
		target.LocalRoot = root
	}
	host, err := collectors.NewFixtureCollector(&cfg).Collect(context.Background(), core.TargetConfig{ID: "credhost", Type: core.TargetTypeFixture, FixturePath: root})
	if err != nil {
		t.Fatalf("fixture collector: %v", err)
	}
	sc := secrets.NewScannerCollector()
	sc.Now = func() time.Time { return credNow }
	sec, err := sc.Collect(context.Background(), target)
	if err != nil {
		t.Fatalf("scanner: %v", err)
	}
	return append(host, sec...)
}

func evaluateSecrets(t *testing.T, facts []core.Fact, cfg *core.Config) []core.Finding {
	t.Helper()
	if cfg == nil {
		c := core.DefaultConfig()
		cfg = &c
	}
	eval := core.NewEvalContext(facts, cfg, credNow)
	var out []core.Finding
	for _, r := range secrets.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("rule %s: %v", r.ID(), err)
		}
		out = append(out, fs...)
	}
	return out
}

func assertNoSecrets(t *testing.T, what string, v any, secretValues []string) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secretValues {
		if strings.Contains(string(raw), s) {
			t.Fatalf("%s contains a secret value (%d bytes)", what, len(s))
		}
	}
}

func credFindingsByPath(findings []core.Finding) map[string]core.Finding {
	out := make(map[string]core.Finding)
	for _, f := range findings {
		if f.RuleID == secrets.RuleCredentialFile || f.RuleID == secrets.RuleLLMGatewayKey {
			out[f.Asset.Location] = f
		}
	}
	return out
}

func TestCredentialFilesFixtureHost(t *testing.T) {
	root := t.TempDir()
	m := credfiletest.Materialize(t, root)
	facts := credHostFacts(t, root, core.TargetTypeFixture)

	credPaths := make(map[string]bool)
	for _, f := range facts {
		if f.Kind == credfile.FactKindCredentialFile {
			credPaths[f.Key] = true
		}
		if err := core.ValidateEvidence(f.Data); err != nil {
			t.Fatalf("fact %s/%s: %v", f.Kind, f.Key, err)
		}
	}
	for _, p := range []string{
		"/root/.claude/.credentials.json", "/root/.config/gcloud/application_default_credentials.json",
		"/root/.aws/credentials", "/root/.azure/credentials", "/root/.oci/config", "/root/.oci/oci_api_key.pem",
		"/root/.kube/config", "/root/.git-credentials", "/home/deploy/.claude.json", "/home/deploy/.claude/settings.json",
		"/home/deploy/.codex/auth.json", "/home/deploy/.cursor/mcp.json", "/home/deploy/.vscode/mcp.json",
		"/home/deploy/.ssh/id_ed25519", "/home/deploy/.ssh/id_rsa", "/etc/rancher/k3s/k3s.yaml", "/opt/litellm/config.yaml",
	} {
		if !credPaths[p] {
			t.Errorf("missing credential file fact for %s", p)
		}
	}
	if credPaths["/srv/app/config.yaml"] || credPaths["/home/deploy/.ssh/id_ed25519.pub"] {
		t.Error("non-gateway config or public key reported as credential file")
	}
	assertNoSecrets(t, "facts", facts, m.Secrets)

	findings := evaluateSecrets(t, facts, nil)
	assertNoSecrets(t, "findings", findings, m.Secrets)
	byPath := credFindingsByPath(findings)
	if len(byPath) != 14 {
		var got []string
		for p := range byPath {
			got = append(got, p)
		}
		sort.Strings(got)
		t.Fatalf("credential findings = %d, want 14: %v", len(byPath), got)
	}
	for _, f := range findings {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Fatalf("%s: %v", f.Title, err)
		}
		if f.Module != secrets.ModuleID || f.Evidence["zt_law"] != string(core.LawZT01) || f.Fingerprint == "" || f.Remediation.TemplateID == "" || f.Explanation == "" {
			t.Fatalf("finding not mapped to ZT-01 / remediation: %+v", f)
		}
	}
	for _, p := range []string{"/home/deploy/.vscode/mcp.json", "/home/deploy/.ssh/id_rsa", "/root/.oci/config"} {
		if _, ok := byPath[p]; ok {
			t.Errorf("%s holds only references, encrypted keys or no secrets and must not be a finding", p)
		}
	}

	gw := byPath["/opt/litellm/config.yaml"]
	if gw.RuleID != secrets.RuleLLMGatewayKey || gw.Title != "LLM gateway uses the default master key · /opt/litellm/config.yaml" ||
		gw.Severity != core.RiskCritical || gw.Reachability.Level != core.ReachPublicInferred || gw.Evidence["exposure_basis"] != "gateway_service" {
		t.Errorf("gateway finding: %s %s %s %+v", gw.Title, gw.Severity, gw.Reachability.Level, gw.Evidence)
	}
	if keys := gw.Evidence["keys"]; !strings.Contains(strings.Join(toStrings(keys), ","), "general_settings.master_key") {
		t.Errorf("gateway keys: %v", keys)
	}

	aws := byPath["/root/.aws/credentials"]
	if aws.Title != "Plaintext AWS CLI credentials · /root/.aws/credentials" || aws.Severity != core.RiskHigh || aws.Reachability.Level != core.ReachLocalOnly {
		t.Errorf("aws finding: %s %s %s", aws.Title, aws.Severity, aws.Reachability.Level)
	}
	if ssh := byPath["/home/deploy/.ssh/id_ed25519"]; ssh.Title != "Unencrypted SSH private key · /home/deploy/.ssh/id_ed25519" {
		t.Errorf("ssh finding: %s", ssh.Title)
	}
	cursor := byPath["/home/deploy/.cursor/mcp.json"]
	if cursor.Evidence["world_accessible"] != true || cursor.Reachability.Level != core.ReachPublicInferred ||
		!strings.HasPrefix(cursor.Title, "MCP server secrets readable by ") || cursor.Severity != core.RiskHigh {
		t.Errorf("world-readable MCP config: %s %s %s %+v", cursor.Title, cursor.Severity, cursor.Reachability.Level, cursor.Evidence)
	}

	// Stable fingerprints: same facts give identical findings; a fresh host with new key
	// material and token values keeps the same finding identities.
	again := evaluateSecrets(t, facts, nil)
	a, _ := json.Marshal(findings)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("findings are not deterministic")
	}
	root2 := t.TempDir()
	m2 := credfiletest.Materialize(t, root2)
	findings2 := evaluateSecrets(t, credHostFacts(t, root2, core.TargetTypeFixture), nil)
	assertNoSecrets(t, "findings (second host)", findings2, m2.Secrets)
	if got, want := fingerprints(findings2), fingerprints(findings); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("fingerprints changed across hosts:\n%v\n%v", got, want)
	}
}

// TestCredentialFilesLocalTargetSkipsGenericScan: on a local target the generic secret walk
// must not report the same files a second time.
func TestCredentialFilesLocalTargetSkipsGenericScan(t *testing.T) {
	root := t.TempDir()
	m := credfiletest.Materialize(t, root)
	facts := credHostFacts(t, root, core.TargetTypeLocal)
	cred := make(map[string]bool)
	for _, f := range facts {
		if f.Kind == credfile.FactKindCredentialFile {
			cred[f.Key] = true
			if f.Data["scan_mode"] != "local" {
				t.Fatalf("scan_mode = %v", f.Data["scan_mode"])
			}
		}
	}
	if len(cred) == 0 {
		t.Fatal("no credential file facts on local target")
	}
	for _, f := range facts {
		if f.Kind == secrets.FactKindSecretMetadata && cred[strVal(f.Data, "location")] {
			t.Errorf("generic scanner reported credential file %s", f.Data["location"])
		}
	}
	assertNoSecrets(t, "facts", facts, m.Secrets)
	assertNoSecrets(t, "findings", evaluateSecrets(t, facts, nil), m.Secrets)
}

func fingerprints(fs []core.Finding) []string {
	var out []string
	for _, f := range fs {
		if f.RuleID == secrets.RuleCredentialFile || f.RuleID == secrets.RuleLLMGatewayKey {
			out = append(out, f.Fingerprint)
		}
	}
	sort.Strings(out)
	return out
}

func toStrings(v any) []string {
	switch tv := v.(type) {
	case []string:
		return tv
	case []any:
		var out []string
		for _, x := range tv {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func strVal(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// credFact builds a secret.credential_file fact the way collectors do.
func credFact(collector, target, path, class, mode string, uid, gid int, parents []credfile.DirInfo, entries ...credfile.Entry) core.Fact {
	return credfile.BuildFacts(collector, target, "protected", []credfile.FileRecord{{
		Path: path, Class: class, Mode: mode, UID: uid, GID: gid, MTimeUnix: credNow.Add(-24 * time.Hour).Unix(),
		Parents: parents, Entries: entries,
	}}, credNow)[0]
}

func socketFact(target, bind, process string, port int, extra map[string]any) core.Fact {
	data := map[string]any{
		"proto": "tcp", "bind_address": bind, "port": port, "process": process,
		"firewall_allowed": true, "external_verified": false,
	}
	for k, v := range extra {
		data[k] = v
	}
	return core.NewFact("ssh", target, "host.socket", bind+":"+process, data)
}

func userFact(target, name string, uid, gid int) core.Fact {
	return core.NewFact("ssh", target, "host.user", name, map[string]any{"username": name, "uid": uid, "gid": gid})
}

func TestCredentialExposureHook(t *testing.T) {
	inline := credfile.Entry{KeyName: "default.aws_secret_access_key", Line: 3, Status: credfile.StatusInline, ValueKind: credfile.ValueOther, Fingerprint: "sha256:0123456789abcdef"}
	home := func(p string, uid int, mode string) []credfile.DirInfo {
		return []credfile.DirInfo{{Path: p, Mode: mode, UID: uid, GID: uid}, {Path: p + "/.aws", Mode: "0700", UID: uid, GID: uid}}
	}
	cases := []struct {
		name      string
		facts     []core.Fact
		cfg       func(*core.Config)
		wantLevel core.ReachabilityLevel
		wantBasis string
		wantSev   core.RiskLevel
		wantTitle string
	}{
		{
			name: "service user owns the file",
			facts: []core.Fact{
				socketFact("h", "0.0.0.0", "ollama", 11434, nil),
				userFact("h", "ollama", 998, 998),
				credFact("ssh", "h", "/usr/share/ollama/.aws/credentials", credfile.ClassAWSCLI, "0600", 998, 998, home("/usr/share/ollama", 998, "0755"), inline),
			},
			wantLevel: core.ReachPublicInferred, wantBasis: "service_user_owner", wantSev: core.RiskCritical,
			wantTitle: "AWS CLI credentials readable by ollama · /usr/share/ollama/.aws/credentials",
		},
		{
			name: "service user cannot read another user's file",
			facts: []core.Fact{
				socketFact("h", "0.0.0.0", "ollama", 11434, nil),
				userFact("h", "ollama", 998, 998),
				credFact("ssh", "h", "/home/deploy/.aws/credentials", credfile.ClassAWSCLI, "0600", 1000, 1000, home("/home/deploy", 1000, "0755"), inline),
			},
			wantLevel: core.ReachLocalOnly, wantSev: core.RiskHigh,
			wantTitle: "Plaintext AWS CLI credentials · /home/deploy/.aws/credentials",
		},
		{
			name: "uid reported on the socket, verified exposure",
			facts: []core.Fact{
				socketFact("h", "203.0.113.10", "python3", 8000, map[string]any{"uid": 1000, "service": "vllm"}),
				userFact("h", "deploy", 1000, 1000),
				core.NewFact("external_view", "h", "external.exposure", "probe", map[string]any{"open_ports": []any{8000}}),
				credFact("ssh", "h", "/home/deploy/.aws/credentials", credfile.ClassAWSCLI, "0600", 1000, 1000, home("/home/deploy", 1000, "0755"), inline),
			},
			cfg:       func(c *core.Config) { c.ExternalView.Mode = core.ExternalViewExternalProbe },
			wantLevel: core.ReachPublicVerified, wantBasis: "service_user_owner", wantSev: core.RiskCritical,
		},
		{
			name: "unknown service user, world-readable file",
			facts: []core.Fact{
				socketFact("h", "0.0.0.0", "litellm", 4000, nil),
				credFact("ssh", "h", "/home/deploy/.aws/credentials", credfile.ClassAWSCLI, "0644", 1000, 1000,
					[]credfile.DirInfo{{Path: "/home/deploy", Mode: "0755", UID: 1000, GID: 1000}, {Path: "/home/deploy/.aws", Mode: "0755", UID: 1000, GID: 1000}}, inline),
			},
			wantLevel: core.ReachPublicInferred, wantBasis: "world_readable", wantSev: core.RiskCritical,
		},
		{
			name: "service runs as root",
			facts: []core.Fact{
				socketFact("h", "::", "open-webui", 8080, map[string]any{"uid": 0}),
				userFact("h", "root", 0, 0),
				credFact("ssh", "h", "/home/deploy/.aws/credentials", credfile.ClassAWSCLI, "0600", 1000, 1000, home("/home/deploy", 1000, "0700"), inline),
			},
			wantLevel: core.ReachPublicInferred, wantBasis: "service_runs_as_root", wantSev: core.RiskCritical,
		},
		{
			name: "container mounts the credential directory",
			facts: []core.Fact{
				core.NewFact("docker_proxy", "h", "container.runtime", "webui", map[string]any{
					"name": "webui", "image": "ghcr.io/open-webui/open-webui:main", "ports": []any{"0.0.0.0:3000->8080/tcp"},
					"sensitive_host_mounts": []any{"/root/.aws:/root/.aws:ro"}, "running_as_root": true,
				}),
				credFact("ssh", "h", "/root/.aws/credentials", credfile.ClassAWSCLI, "0600", 0, 0, home("/root", 0, "0700"), inline),
			},
			wantLevel: core.ReachPublicInferred, wantBasis: "container_mount", wantSev: core.RiskCritical,
		},
		{
			name: "loopback and firewalled services do not count",
			facts: []core.Fact{
				socketFact("h", "127.0.0.1", "ollama", 11434, nil),
				socketFact("h", "0.0.0.0", "litellm", 4000, map[string]any{"firewall_allowed": false}),
				socketFact("h", "100.101.1.2", "vllm", 8000, nil),
				credFact("ssh", "h", "/home/deploy/.aws/credentials", credfile.ClassAWSCLI, "0644", 1000, 1000,
					[]credfile.DirInfo{{Path: "/home/deploy", Mode: "0755", UID: 1000, GID: 1000}}, inline),
			},
			wantLevel: core.ReachLocalOnly, wantSev: core.RiskCritical,
			wantTitle: "World-readable AWS CLI credentials · /home/deploy/.aws/credentials",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := core.DefaultConfig()
			if c.cfg != nil {
				c.cfg(&cfg)
			}
			var got []core.Finding
			for _, f := range evaluateSecrets(t, c.facts, &cfg) {
				if f.RuleID == secrets.RuleCredentialFile {
					got = append(got, f)
				}
			}
			if len(got) != 1 {
				t.Fatalf("findings = %d", len(got))
			}
			f := got[0]
			if f.Reachability.Level != c.wantLevel || f.Severity != c.wantSev {
				t.Fatalf("reach %s sev %s, want %s %s (%+v)", f.Reachability.Level, f.Severity, c.wantLevel, c.wantSev, f.Evidence)
			}
			if basis, _ := f.Evidence["exposure_basis"].(string); basis != c.wantBasis {
				t.Fatalf("basis %q, want %q", basis, c.wantBasis)
			}
			if c.wantTitle != "" && f.Title != c.wantTitle {
				t.Fatalf("title %q, want %q", f.Title, c.wantTitle)
			}
			if c.wantBasis != "" && len(f.AttackPath) == 0 {
				t.Fatal("exposed finding without attack path")
			}
		})
	}
}

func TestCredentialFileDedupAndGatewayTitles(t *testing.T) {
	master := credfile.Entry{KeyName: "general_settings.master_key", Line: 2, Status: credfile.StatusInline, ValueKind: credfile.ValueSK, Fingerprint: credfile.Fingerprint([]byte("kyuu-unit-fake-master"))}
	provider := credfile.Entry{KeyName: "model_list.litellm_params.api_key", Line: 5, Status: credfile.StatusInline, ValueKind: credfile.ValueOther, Fingerprint: "sha256:0123456789abcdef"}
	ref := credfile.Entry{KeyName: "general_settings.database_url", Line: 3, Status: credfile.StatusRef}
	dirs := []credfile.DirInfo{{Path: "/etc/litellm", Mode: "0750", UID: 0, GID: 0}}

	user := credfile.BuildFacts("secrets.scanner", "h", "user", []credfile.FileRecord{{Path: "/etc/litellm/config.yaml", Class: credfile.ClassLLMGateway, Mode: "0640", Parents: dirs, Entries: []credfile.Entry{provider}}}, credNow)[0]
	prot := credFact("ssh", "h", "/etc/litellm/config.yaml", credfile.ClassLLMGateway, "0640", 0, 0, dirs, master, provider, ref)
	findings := evaluateSecrets(t, []core.Fact{user, prot}, nil)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 (deduplicated by path)", len(findings))
	}
	f := findings[0]
	if f.RuleID != secrets.RuleLLMGatewayKey || f.Title != "LLM gateway master key in plaintext · /etc/litellm/config.yaml" ||
		f.Severity != core.RiskHigh || f.Evidence["scan_mode"] != "protected" || f.Evidence["ref_count"] != 1 || f.Evidence["default_master_key"] != false {
		t.Fatalf("gateway finding: %s %s %+v", f.Title, f.Severity, f.Evidence)
	}

	onlyRefs := credFact("ssh", "h2", "/etc/litellm/config.yaml", credfile.ClassLLMGateway, "0640", 0, 0, dirs, ref)
	if fs := evaluateSecrets(t, []core.Fact{onlyRefs}, nil); len(fs) != 0 {
		t.Fatalf("references only must not produce findings: %+v", fs)
	}
	providerOnly := credFact("ssh", "h3", "/app/config.yaml", credfile.ClassLLMGateway, "0644", 0, 0, nil, provider)
	if fs := evaluateSecrets(t, []core.Fact{providerOnly}, nil); len(fs) != 1 || fs[0].Title != "LLM provider keys in plaintext gateway config · /app/config.yaml" {
		t.Fatalf("provider-only gateway: %+v", fs)
	}
}

func TestLLMKeyNamesInScanContent(t *testing.T) {
	content := strings.Join([]string{
		"OPENAI_API_KEY=sk-" + "kyuuunitfakeopenai000000",
		"LITELLM_MASTER_KEY=sk-" + "1234",
		"GROQ_API_KEY=gsk_" + "kyuuunitfake000000",
		"ANTHROPIC_API_KEY=kyuu-unit-fake-no-prefix",
		"MYAPP_DEEPSEEK_API_KEY=sk-" + "kyuuunitfakedeepseek",
		"OPENAI_API_KEY_FILE=/run/secrets/openai",
		"LITELLM_MASTER_KEY_2=os.environ/LITELLM_MASTER_KEY",
	}, "\n")
	hits := secrets.ScanContent("/srv/app/.env", core.AssetScopeHost, []byte(content), 0)
	got := make(map[string]string)
	for _, h := range hits {
		got[h.KeyName] = h.SecretKind
	}
	want := map[string]string{
		"OPENAI_API_KEY":         secrets.KindAIAPIKey,
		"LITELLM_MASTER_KEY":     secrets.KindAIAPIKey,
		"GROQ_API_KEY":           secrets.KindAIAPIKey,
		"ANTHROPIC_API_KEY":      secrets.KindLongLivedAPIToken,
		"MYAPP_DEEPSEEK_API_KEY": secrets.KindAIAPIKey,
	}
	if len(got) != len(want) {
		t.Fatalf("hits = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s classified %q, want %q", k, got[k], v)
		}
	}
}

// TestRepoMCPConfigEnvBlock covers an MCP config committed to a repository: tokens in an
// env block are matched by key name, and each fingerprint covers the value alone, so the
// same key in a JSON member and in a .env file yields the same SHA-256.
func TestRepoMCPConfigEnvBlock(t *testing.T) {
	deepseek := "sk-" + "kyuuunitfakemcpdeepseek00"
	pat := "kyuu-unit-fake-mcp-pat-000000"
	content := strings.Join([]string{
		`{`,
		`  "mcpServers": {`,
		`    "search": {`,
		`      "command": "npx",`,
		`      "args": ["-y", "kyuu-unit-fake-server"],`,
		`      "env": {`,
		`        "DEEPSEEK_API_KEY": "` + deepseek + `",`,
		`        "GITHUB_PERSONAL_ACCESS_TOKEN": "` + pat + `",`,
		`        "OPENAI_API_KEY": "${OPENAI_API_KEY}"`,
		`      }`,
		`    }`,
		`  }`,
		`}`,
	}, "\n")
	hits := secrets.ScanContent("/srv/repo/.cursor/mcp.json", core.AssetScopeRepo, []byte(content), 0)
	type hit struct {
		kind string
		line int
		sha  string
	}
	got := make(map[string]hit)
	for _, h := range hits {
		got[h.KeyName] = hit{h.SecretKind, h.Line, h.ValueSHA256}
	}
	want := map[string]hit{
		"DEEPSEEK_API_KEY":             {secrets.KindAIAPIKey, 7, secrets.HashSecretValue(deepseek)},
		"GITHUB_PERSONAL_ACCESS_TOKEN": {secrets.KindLongLivedAPIToken, 8, secrets.HashSecretValue(pat)},
	}
	if len(got) != len(want) {
		t.Fatalf("hits = %v, want %v", got, want)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %+v, want %+v", k, got[k], w)
		}
	}

	env := secrets.ScanContent("/srv/repo/.env", core.AssetScopeRepo, []byte("DEEPSEEK_API_KEY="+deepseek+"\n"), 0)
	if len(env) != 1 || env[0].ValueSHA256 != got["DEEPSEEK_API_KEY"].sha {
		t.Errorf(".env fingerprint does not match the JSON member: %+v", env)
	}
	raw, err := json.Marshal(hits)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{deepseek, pat} {
		if strings.Contains(string(raw), v) {
			t.Errorf("hit carries a secret value")
		}
	}
}
