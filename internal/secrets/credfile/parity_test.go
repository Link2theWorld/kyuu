//go:build unix

package credfile_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile/credfiletest"
	"github.com/Link2theWorld/kyuu/scripts"
)

const (
	blockStart = "# >>> kyuu credential_files v1\n"
	blockEnd   = "# <<< kyuu credential_files v1\n"
)

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", filepath.FromSlash(rel))
}

// shells returns the POSIX shells available for parity runs.
func shells(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, sh := range []string{"/bin/sh", "/bin/dash", "/bin/bash", "/usr/bin/dash"} {
		if info, err := os.Stat(sh); err == nil && !info.IsDir() {
			out = append(out, sh)
		}
	}
	if len(out) == 0 {
		t.Skip("no POSIX shell available")
	}
	return out
}

// runCollector runs scripts/kyuu-readonly-collect.sh in fixture mode and returns the full
// output and the credential_files section.
func runCollector(t *testing.T, shell, root string) (string, string) {
	t.Helper()
	cmd := exec.Command(shell, repoFile(t, "scripts/kyuu-readonly-collect.sh"), "--fixture-root", root)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s collector failed: %v\nstderr:\n%s", shell, err, stderr.String())
	}
	full := string(out)
	const marker = "===KYUU_SECTION:" + credfile.SectionName + "===\n"
	i := strings.Index(full, marker)
	if i < 0 {
		t.Fatalf("%s: credential_files section missing", shell)
	}
	section := full[i+len(marker):]
	if j := strings.Index(section, "===KYUU_"); j >= 0 {
		section = section[:j]
	}
	return full, section
}

func assertParity(t *testing.T, root string, secrets []string) {
	t.Helper()
	want := credfile.Discover(context.Background(), root)
	for _, sh := range shells(t) {
		full, section := runCollector(t, sh, root)
		got, mode := credfile.ParseRecords(section)
		if mode != "fixture" {
			t.Errorf("%s: scan mode = %q, want fixture", sh, mode)
		}
		if !reflect.DeepEqual(got, want.Files) {
			t.Errorf("%s: script and Go disagree\n%s", sh, diffRecords(got, want.Files))
		}
		entries := 0
		for _, f := range got {
			entries += len(f.Entries)
		}
		t.Logf("%s: %d files, %d entries compared", sh, len(got), entries)
		for _, s := range secrets {
			if strings.Contains(full, s) {
				t.Errorf("%s: collector output contains a secret value (%d bytes)", sh, len(s))
			}
		}
	}
}

func diffRecords(got, want []credfile.FileRecord) string {
	var b strings.Builder
	n := len(got)
	if len(want) > n {
		n = len(want)
	}
	for i := 0; i < n; i++ {
		var g, w any = "<none>", "<none>"
		if i < len(got) {
			g = got[i]
		}
		if i < len(want) {
			w = want[i]
		}
		if !reflect.DeepEqual(g, w) {
			fmt.Fprintf(&b, "record %d\n script: %+v\n     go: %+v\n", i, g, w)
		}
	}
	return b.String()
}

func TestScriptParity_FixtureHost(t *testing.T) {
	root := t.TempDir()
	m := credfiletest.Materialize(t, root)
	res := credfile.Discover(context.Background(), root)
	if len(res.Files) < 15 {
		t.Fatalf("expected the fixture host to yield credential files, got %d", len(res.Files))
	}
	assertParity(t, root, m.Secrets)
}

func write(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestScriptParity_EdgeCases(t *testing.T) {
	root := t.TempDir()
	fake := func(tag string) string { return "kyuu-parity-fake-" + tag + "-value" }
	pemHead := func(kind string) string { return "-----BEGIN " + kind + "PRIVATE KEY-----" }
	pemTail := func(kind string) string { return "-----END " + kind + "PRIVATE KEY-----" }

	write(t, root, "etc/passwd", strings.Join([]string{
		"root:x:0:0:root:/root:/bin/sh",
		"u1:x:1000:1000::/home/u1:/bin/sh",
		"dup:x:1001:1001::/home/u1/:/bin/sh",
		"spaced:x:1002:1002::/home/odd user:/bin/sh",
		"pi|pe:x:1003:1003::/home/pipe|dir:/bin/sh",
		"weird|name:x:1004:1004::/home/weird:/bin/sh",
		"slashes:x:1005:1005:://:/bin/sh",
		"proc:x:1006:1006::/proc/1:/bin/sh",
		"nohome:x:1007:1007::/nonexistent:/bin/sh",
		"file:x:1008:1008::/home/notadir:/bin/sh",
		"short:x:1009",
		"last:x:1010:1010::/home/last:/bin/sh",
		"escape:x:1011:1011::/home/escape:/bin/sh",
		"alias:x:1012:1012::/home/alias:/bin/sh",
	}, "\n"), 0o644)
	write(t, root, "home/notadir", "x", 0o644)

	// JSON: nesting, arrays, escapes, references, placeholders, odd keys, Bearer values.
	write(t, root, "home/u1/.claude.json", `{
  "primaryApiKey": "sk-`+fake("primary")+`",
  "oauthAccount": {"accountUuid": "0000", "emailAddress": "user@example.com"},
  "mcpServers": {
    "gh": {"env": {"GITHUB_TOKEN": "ghp_`+strings.Repeat("A", 36)+`", "EMPTY_TOKEN": "", "SHORT_TOKEN": "abc"}},
    "esc\"aped key": {"env": {"API_KEY": "with \"quotes\" and \\ backslash `+fake("esc")+`"}},
    "refs": {"env": {"A_TOKEN": "${A_TOKEN}", "B_TOKEN": "$B_TOKEN", "C_TOKEN": "{{ c }}", "D_KEY": "os.environ/D", "E_SECRET": "/run/secrets/e", "F_SECRET": "~/f", "G_SECRET": "./g"}},
    "skip": {"env": {"N_TOKEN": null, "T_TOKEN": true, "X_TOKEN": "<your token>", "R_TOKEN": "[REDACTED]", "NUM_TOKEN": 123456789}},
    "args": {"command": "npx", "args": ["-y", "server", "postgres://app:`+fake("pg")+`@db.example.test/app", "--token", "plain-arg-not-reported"]},
    "hdr": {"headers": {"Authorization": "Bearer `+fake("bearer")+`", "X-Api-Key": "Token `+fake("tok")+`"}},
    "deep": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"secretValue": "`+fake("deep")+`"}}}}}}}}},
    "unicode": {"env": {"KÉY_TOKEN": "`+fake("uni")+`", "emoji_🔑_token": "`+fake("emoji")+`"}},
    "list": [{"token": "`+fake("list0")+`"}, ["nested", {"password": "`+fake("list1")+`"}], "AIza`+strings.Repeat("b", 35)+`"]
  },
  "publicKey": "ssh-ed25519 AAAA",
  "userID": "abcdef0123456789",
  "tokenExpiresAt": "2027-01-01",
  "nested_keys": {"a:b": {"c=d": "x"}}
}
`, 0o600)

	// 70 sensitive entries: capped at MaxEntriesPerFile in both implementations.
	var many strings.Builder
	many.WriteString("{\n")
	for i := 0; i < 70; i++ {
		fmt.Fprintf(&many, "  \"TOKEN_%02d\": \"%s\",\n", i, fake(fmt.Sprintf("cap%02d", i)))
	}
	many.WriteString("  \"END\": 1\n}\n")
	write(t, root, "home/u1/.mcp.json", many.String(), 0o644)

	// Unterminated strings at EOF: plain, and ending in an escape.
	write(t, root, "home/u1/.codex/auth.json", `{"tokens": {"access_token": "`+fake("unterminated"), 0o600)
	write(t, root, "home/u1/.claude/settings.local.json", `{"env": {"OPENAI_API_KEY": "`+fake("esc-eof")+`\`, 0o600)
	write(t, root, "home/u1/.claude/settings.json", "{\"env\": {\"ANTHROPIC_API_KEY\": \"line1\nline2\", \"OTHER_TOKEN\": \""+fake("after-nl")+"\"}}\n", 0o600)
	write(t, root, "home/u1/.cursor/mcp.json", "", 0o600)

	// INI with CRLF, comments, quotes, inline comments, odd sections and separators.
	write(t, root, "home/u1/.aws/credentials", strings.Join([]string{
		"# comment",
		"; another",
		"[default]",
		"aws_access_key_id = AKIA" + strings.Repeat("Z", 16),
		"aws_secret_access_key=" + fake("aws") + " # inline comment",
		"aws_session_token = \"" + fake("quoted") + "\" trailing",
		"region: us-east-1",
		"[ profile spaced name ]",
		"aws_secret_access_key = '" + fake("single") + "'",
		"empty_secret =",
		"url_with_colon = https://example.com:8443/path",
		"[x]",
		"key:with:colons = " + fake("colons"),
		"",
	}, "\r\n"), 0o600)

	// YAML: lists, block scalars, nested maps, quoting, comments, long keys.
	longKey := strings.Repeat("k", 80)
	write(t, root, "home/u1/.kube/config", strings.Join([]string{
		"apiVersion: v1",
		"clusters:",
		"- cluster:",
		"    certificate-authority-data: Q0FDRVJU",
		"    server: https://192.0.2.10:6443",
		"  name: c1",
		"users:",
		"- name: u",
		"  user:",
		"    token: " + fake("kube"),
		"    client-key-data: |",
		"      " + fake("block"),
		"    auth-provider:",
		"      config:",
		"        access-token: '" + fake("ap") + "'",
		"        refresh-token: \"" + fake("rt") + " # kept\"",
		"        id-token: " + fake("idt") + "\t# tab comment",
		"    exec:",
		"      env:",
		"      - name: AWS_PROFILE",
		"        value: prod",
		"      - {name: X}",
		"-",
		"  " + longKey + ":",
		"    " + longKey + ":",
		"      " + longKey + "_password: " + fake("long"),
		"'quoted key': " + fake("qk"),
		"\"secret\": " + fake("dq"),
		"password:not-a-separator",
		"",
	}, "\n"), 0o600)

	// git credential store.
	write(t, root, "home/u1/.git-credentials", strings.Join([]string{
		"https://user:" + fake("git1") + "@git.example.com",
		"https://nopass@git.example.com",
		"# comment",
		"  https://u2:" + fake("git2") + "@git.example.com:8443/path/repo.git  ",
		"https://u3:p@ss%40" + fake("git3") + "@host.example.test",
		"ftp://u4:@host.example.test",
		"not a url",
		"https://u5:" + fake("git5") + "@h.example.test\r",
		"",
	}, "\n"), 0o600)
	write(t, root, "home/u1/.config/git/credentials", "", 0o600)

	// PEM files: legacy encrypted, unencrypted EC, OpenSSH encrypted header, non-key file.
	write(t, root, "home/u1/.ssh/id_rsa", strings.Join([]string{
		pemHead("RSA "), "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00", "", "QUJD", pemTail("RSA "), "",
	}, "\n"), 0o600)
	write(t, root, "home/u1/.ssh/id_ecdsa", strings.Join([]string{
		"leading text", pemHead("EC "), "TUlJQ0VDS0VZ", pemTail("EC "), "",
	}, "\n"), 0o600)
	write(t, root, "home/u1/.ssh/id_ed25519", strings.Join([]string{
		pemHead("OPENSSH "), "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0", pemTail("OPENSSH "), "",
	}, "\n"), 0o600)
	write(t, root, "home/u1/.ssh/id_dsa", "not a key\n", 0o600)
	write(t, root, "home/u1/.ssh/id_x.pub", "ssh-ed25519 AAAA\n", 0o644)
	write(t, root, "home/u1/.ssh/id_last", pemHead("")+"\n", 0o600)

	// OCI: odd file names are skipped by both; a long config key is truncated.
	write(t, root, "home/u1/.oci/config", "[DEFAULT]\nkey_file=~/.oci/key.pem\n"+strings.Repeat("x", 200)+"_passphrase="+fake("oci")+"\n", 0o600)
	write(t, root, "home/u1/.oci/key.pem", pemHead("")+"\nTUlJ\n"+pemTail("")+"\n", 0o600)
	write(t, root, "home/u1/.oci/new\nline.pem", pemHead("")+"\n", 0o600)
	write(t, root, "home/u1/.oci/caf\xc3\xa9.pem", pemHead("")+"\n", 0o600)
	write(t, root, "home/u1/.oci/pi|pe.pem", pemHead("")+"\n", 0o600)
	write(t, root, "home/u1/.oci/.hidden.pem", pemHead("")+"\n", 0o600)

	// Symlinks: a linked file and a linked directory are never followed.
	write(t, root, "outside/credentials", "[default]\naws_secret_access_key = "+fake("outside")+"\n", 0o600)
	if err := os.MkdirAll(filepath.Join(root, "home/odd user"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "home/odd user/.aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "outside/credentials"), filepath.Join(root, "home/odd user/.aws/credentials")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "outside"), filepath.Join(root, "home/odd user/.kube")); err != nil {
		t.Fatal(err)
	}
	write(t, root, "home/odd user/.claude/.credentials.json", `{"claudeAiOauth":{"accessToken":"sk-`+fake("spaced")+`"}}`, 0o640)
	write(t, root, "home/weird/.codex/auth.json", `{"OPENAI_API_KEY": "sk-`+fake("weird")+`"}`, 0o600)
	write(t, root, "home/last/.azure/accessTokens.json", `[{"accessToken": "`+fake("az")+`", "refreshToken": "`+fake("azr")+`", "expiresOn": "2027-01-01"}]`, 0o600)
	if err := syscall.Mkfifo(filepath.Join(root, "home/last/.git-credentials"), 0o600); err != nil {
		t.Fatal(err)
	}

	// What stands before "=" or ":" can hold a value as well.
	write(t, root, "home/weird/.aws/credentials", strings.Join([]string{
		"[default]",
		"sk-" + fake("name-key") + ":",
		"  a_token: " + fake("below-key"),
		strings.Repeat("a1", 12) + ":",
		"  b_token: " + fake("below-digest"),
		"https://user:" + fake("userinfo") + "@example.com/?c_token=" + fake("query"),
		"https://user:" + fake("half") + "_token=abcdefgh@example.com/",
		"curl -u admin:" + fake("argument") + " -H \"X-Api-Key: " + fake("header") + "\"",
		"mysql -p" + fake("glued") + " --admin-token=" + fake("option"),
		"export D_TOKEN=" + fake("export"),
		"run '" + fake("word") + "' my_token = abcdefgh",
		"max_tokens = 128000", "cookie_age = 1209600", "e_secret = ********", "f_secret = ••••••••", "g_secret = /xK9mQ2vR7tL4", "h_secret = /run/secrets/h",
		"i_secret = /bPxRfiCY/EXAMPLEKEY7wJalrXUtnFEMI/K7MDENG", "j_secret = $ecret2024!", "k_secret = $PREFIX-$SUFFIX", "l_secret = $(cat l)",
		"m_secret = ${M:-" + fake("default") + "}", "n_secret = ${N:-}", "o_secret = ${O:-${P}}", "p_url = redis://:${P}@cache/0",
		"q_url = postgres://${U:-app}:${P:-" + fake("inner") + "}@db/app", "r_url = jdbc:mysql://db/app?user=a&Password=" + fake("jdbc"),
		"s_url = Server=db;Pwd=${P};", "t_url = postgres://app:p$" + fake("dollar") + "@db/app",
		fake("wrapped") + "+/abcd==",
		fake("padded") + "=",
		"  e_token = " + fake("after"),
		"  [\"" + fake("list") + "\", x]",
		"[\"" + fake("listed") + "\"]",
		"f_token = " + fake("last"),
		"",
	}, "\n"), 0o600)
	write(t, root, "home/weird/.git-credentials", strings.Join([]string{
		"https://u6:x@" + fake("slash") + "/y@git.example.com",
		fake("before") + " https://u7:abcdefgh@git.example.com",
		"",
	}, "\n"), 0o600)

	// Gateway configs: home subdirectories, /etc/litellm, /app, /opt/* and a decoy.
	write(t, root, "home/u1/litellm/config.yaml", "model_list:\n  - model_name: m\n    litellm_params:\n      api_key: sk-"+fake("gw1")+"\ngeneral_settings:\n  master_key: sk-"+fake("master")+"\n", 0o600)
	write(t, root, "etc/litellm/config.yml", "router_settings:\n  redis_password: "+fake("redis")+"\n", 0o600)
	write(t, root, "app/proxy_server_config.yaml", "litellm_settings:\r\n  master_key: os.environ/LITELLM_MASTER_KEY\r\n", 0o644)
	write(t, root, "opt/gw/litellm_config.yaml", "# header\ngeneral_settings:\n  database_url: postgresql://u:"+fake("db")+"@db.example.test/x\n", 0o644)
	write(t, root, "opt/notgw/config.yaml", "server:\n  api_key: "+fake("decoy")+"\n", 0o644)
	write(t, root, "srv/indented/config.yaml", "  model_list:\n    api_key: "+fake("indented")+"\n", 0o644)
	if err := os.Symlink(filepath.Join(root, "opt/gw"), filepath.Join(root, "opt/linked")); err != nil {
		t.Fatal(err)
	}
	write(t, root, "etc/rancher/k3s/k3s.yaml", "users:\n- user:\n    password: "+fake("k3s")+"\n", 0o600)

	// Symlinked home and base directories: followed inside the root, never out of it.
	elsewhere := t.TempDir()
	write(t, elsewhere, ".aws/credentials", "[default]\naws_secret_access_key = "+fake("escaped")+"\n", 0o600)
	write(t, elsewhere, "admin.conf", "users:\n- user:\n    token: "+fake("escaped-k8s")+"\n", 0o600)
	write(t, elsewhere, "config.yaml", "general_settings:\n  master_key: sk-"+fake("escaped-gw")+"\n", 0o600)
	write(t, root, "data/alias-home/.git-credentials", "https://a:"+fake("alias")+"@git.example.com\n", 0o600)
	for link, dest := range map[string]string{
		"home/escape":      elsewhere,
		"etc/kubernetes":   elsewhere,
		"home/u1/.litellm": elsewhere,
		"home/alias":       "../data/alias-home",
	} {
		if err := os.Symlink(dest, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}

	res := credfile.Discover(context.Background(), root)
	if len(res.Files) < 20 {
		t.Fatalf("edge-case host yielded %d files", len(res.Files))
	}
	var secrets []string
	for _, tag := range []string{"primary", "esc", "pg", "bearer", "tok", "deep", "uni", "emoji", "list0", "list1",
		"unterminated", "esc-eof", "after-nl", "aws", "quoted", "single", "colons", "kube", "block", "ap", "rt", "idt",
		"long", "qk", "dq", "git1", "git2", "git3", "git5", "oci", "outside", "spaced", "weird", "az", "azr", "gw1",
		"master", "redis", "db", "decoy", "indented", "k3s", "escaped", "escaped-k8s", "escaped-gw", "alias",
		"name-key", "below-key", "below-digest", "userinfo", "query", "half", "argument", "header", "glued", "option", "export",
		"word", "wrapped", "padded", "after", "list", "listed", "last", "slash", "before"} {
		secrets = append(secrets, fake(tag))
	}
	assertParity(t, root, secrets)

	// Spot checks on the Go side (the script matches it via assertParity).
	byPath := make(map[string]credfile.FileRecord)
	for _, f := range res.Files {
		byPath[f.Path] = f
	}
	for _, p := range []string{"/home/odd user/.aws/credentials", "/home/odd user/.kube/config", "/opt/linked/litellm_config.yaml",
		"/opt/notgw/config.yaml", "/srv/indented/config.yaml", "/home/last/.git-credentials", "/home/u1/.ssh/id_x.pub",
		"/home/u1/.oci/.hidden.pem", "/home/u1/.oci/pi|pe.pem",
		"/home/escape/.aws/credentials", "/etc/kubernetes/admin.conf", "/home/u1/.litellm/config.yaml"} {
		if _, ok := byPath[p]; ok {
			t.Errorf("%s must not be analyzed", p)
		}
	}
	for _, p := range []string{"/home/u1/litellm/config.yaml", "/etc/litellm/config.yml", "/app/proxy_server_config.yaml",
		"/opt/gw/litellm_config.yaml", "/etc/rancher/k3s/k3s.yaml", "/home/last/.azure/accessTokens.json",
		"/data/alias-home/.git-credentials"} {
		if _, ok := byPath[p]; !ok {
			t.Errorf("%s must be analyzed", p)
		}
	}
	if f, ok := byPath["/home/u1/.mcp.json"]; !ok || len(f.Entries) != credfile.MaxEntriesPerFile {
		t.Errorf("entry cap not applied: %+v", f.Entries)
	}
	if f := byPath["/home/u1/.ssh/id_rsa"]; len(f.Entries) != 1 || f.Entries[0].Status != credfile.StatusEncrypted {
		t.Errorf("legacy encrypted PEM: %+v", f.Entries)
	}
	if f := byPath["/home/u1/.ssh/id_ed25519"]; len(f.Entries) != 1 || f.Entries[0].Status != credfile.StatusEncrypted {
		t.Errorf("encrypted OpenSSH key: %+v", f.Entries)
	}
	if f := byPath["/home/u1/.ssh/id_ecdsa"]; len(f.Entries) != 1 || f.Entries[0].Status != credfile.StatusInline || f.Entries[0].Line != 2 {
		t.Errorf("unencrypted EC key: %+v", f.Entries)
	}
	if f := byPath["/home/u1/.ssh/id_dsa"]; len(f.Entries) != 0 {
		t.Errorf("non-key file produced entries: %+v", f.Entries)
	}
	if f := byPath["/home/odd user/.claude/.credentials.json"]; f.HomeUser != "spaced" {
		t.Errorf("home with a space: %+v", f)
	}
	if f := byPath["/home/weird/.codex/auth.json"]; f.HomeUser != "" {
		t.Errorf("unsafe user name must be dropped, got %q", f.HomeUser)
	}
	for _, f := range res.Files {
		for _, e := range f.Entries {
			if len(e.KeyName) > credfile.MaxKeyNameLen {
				t.Errorf("%s: key name not truncated: %d", f.Path, len(e.KeyName))
			}
		}
	}
}

// TestScriptBlockMarkers keeps the markers the parity tests cut the credential block at.
func TestScriptBlockMarkers(t *testing.T) {
	if strings.Count(scripts.ReadonlyCollect, blockStart) != 1 || strings.Index(scripts.ReadonlyCollect, blockEnd) < strings.Index(scripts.ReadonlyCollect, blockStart) {
		t.Fatal("credential block markers missing")
	}
}

// TestHomeCatalogMatchesScript keeps cred_home() and HomeCatalog in the same order.
func TestHomeCatalogMatchesScript(t *testing.T) {
	raw, err := os.ReadFile(repoFile(t, "scripts/kyuu-readonly-collect.sh"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^\s*cred_try "\$_hm_r" "\$_hm_d" "\$3" (\S+) (\S+) (\S+)$`)
	var got [][3]string
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		got = append(got, [3]string{m[1], m[2], m[3]})
	}
	if want := credfile.HomeCatalog(); !reflect.DeepEqual(got, want) {
		t.Fatalf("catalog mismatch\nscript: %v\n    go: %v", got, want)
	}
}
