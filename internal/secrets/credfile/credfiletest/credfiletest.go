// Package credfiletest materializes the synthetic credential-file host used by tests.
// The tree in internal/secrets/testdata/credhost holds only {{FAKE_*}} placeholders;
// Materialize copies it to a directory, fills in obviously fake values and throwaway
// generated keys, and sets file modes, so no credential-shaped value is ever committed.
package credfiletest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// FixedMTime is applied to every materialized file and directory.
var FixedMTime = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// SourceDir returns the absolute path of the placeholder fixture tree.
func SourceDir(t testing.TB) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("credfiletest: cannot locate source file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "credhost")
}

// fakeValues maps placeholders to synthetic values. Values are split so that no source
// line looks like a credential to secret scanners.
var fakeValues = [][2]string{
	{"FAKE_AWS_KEY_ID", "AKIA" + "KYUUTESTFAKE0001"},
	{"FAKE_AWS_KEY_ID_2", "AKIA" + "KYUUTESTFAKE0002"},
	{"FAKE_AWS_SECRET", "kyuu-test-fake-aws-" + "value-0000000000000000"},
	{"FAKE_GCLOUD_CLIENT_ID", "000000000000-kyuutestfake.apps.example.test"},
	{"FAKE_GCLOUD_CLIENT_SECRET", "kyuu-test-fake-gcloud-" + "client-value"},
	{"FAKE_GCLOUD_REFRESH", "kyuu-test-fake-gcloud-" + "refresh-value"},
	{"FAKE_AZURE_SECRET", "kyuu-test-fake-azure-" + "value-0000"},
	{"FAKE_KUBE_CLIENT_KEY", base64.StdEncoding.EncodeToString([]byte("kyuu-test-fake-kube-client-key"))},
	{"FAKE_KUBE_TOKEN", "kyuu-test-fake-kube-" + "value-000000"},
	{"FAKE_GIT_TOKEN", "kyuu-test-fake-git-" + "value-0000"},
	{"FAKE_CLAUDE_ACCESS", "sk-" + "test-kyuu-fake-claude-access-0000"},
	{"FAKE_CLAUDE_REFRESH", "sk-" + "test-kyuu-fake-claude-refresh-0000"},
	{"FAKE_ANTHROPIC_KEY", "sk-" + "test-kyuu-fake-primary-api-key-0000"},
	{"FAKE_ANTHROPIC_KEY_2", "sk-" + "test-kyuu-fake-gateway-anthropic-0000"},
	{"FAKE_ANTHROPIC_KEY_3", "sk-" + "test-kyuu-fake-settings-env-key-0000"},
	{"FAKE_KEY_SUFFIX", "kyuu-test-fake-key-" + "suffix"},
	{"FAKE_GITHUB_PAT", "ghp_" + "KyuuTestFakeGithubPat000000000000000"},
	{"FAKE_PG_URI", "postgresql://mcp:" + "kyuu-test-fake-pg-pass" + "@db.example.test:5432/app"},
	{"FAKE_CODEX_ID_TOKEN", "eyJ" + "kyuuTestFakeId.eyJwYXlsb2FkIjoiZmFrZSJ9.c2ln"},
	{"FAKE_CODEX_ACCESS", "eyJ" + "kyuuTestFakeAccess.eyJwYXlsb2FkIjoiZmFrZSJ9.c2ln"},
	{"FAKE_CODEX_REFRESH", "kyuu-test-fake-codex-" + "refresh-0000"},
	{"FAKE_SLACK_TOKEN", "xoxb-" + "000000000000-kyuu-test-fake"},
	{"FAKE_DEEPSEEK_KEY", "sk-" + "kyuutestfakedeepseek0000"},
	{"FAKE_DEFAULT_MASTER", "sk-" + "1234"},
	{"FAKE_PG_URI_2", "postgresql://llmproxy:" + "kyuu-test-fake-db-pass" + "@db.example.test:5432/litellm"},
	{"FAKE_K3S_PASSWORD", "kyuu-test-fake-k3s-" + "value"},
	{"FAKE_APP_KEY", "kyuu-test-fake-app-" + "value-000000"},
}

// Fakes returns the placeholder values. They are synthetic and cannot be valid credentials.
func Fakes() map[string]string {
	out := make(map[string]string, len(fakeValues))
	for _, kv := range fakeValues {
		out[kv[0]] = kv[1]
	}
	return out
}

// Materialized describes a materialized fixture host.
type Materialized struct {
	Root string
	// Secrets holds every secret value written to disk (fake values and generated key
	// material lines); none of them may appear in facts, findings, exports or logs.
	Secrets []string
}

// fileModes lists non-default file permissions (default 0600).
var fileModes = map[string]os.FileMode{
	"etc/passwd":                       0o644,
	"etc/group":                        0o644,
	"etc/os-release":                   0o644,
	"network/listening_sockets.txt":    0o644,
	"README":                           0o644,
	"home/deploy/.cursor/mcp.json":     0o644,
	"home/deploy/.vscode/mcp.json":     0o644,
	"home/deploy/.ssh/id_ed25519.pub":  0o644,
	"opt/litellm/config.yaml":          0o644,
	"srv/app/config.yaml":              0o644,
	"root/.oci/oci_api_key_public.pem": 0o644,
}

// dirModes lists non-default directory permissions (default 0755).
var dirModes = map[string]os.FileMode{
	"root":               0o700,
	"home/deploy/.ssh":   0o700,
	"home/deploy/.aws":   0o700,
	"home/deploy/.codex": 0o700,
}

// dotPath maps "dot_<name>" path components to ".<name>". The repository ignores some dot
// directories (.vscode), so the fixture stores them under a visible name.
func dotPath(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "dot_") {
			parts[i] = "." + strings.TrimPrefix(p, "dot_")
		}
	}
	return strings.Join(parts, "/")
}

// Materialize writes the fixture host into dst (created if needed).
func Materialize(t testing.TB, dst string) Materialized {
	t.Helper()
	src := SourceDir(t)
	fakes := Fakes()
	generated := generateKeys(t)
	for k, v := range generated {
		fakes[k] = v
	}

	var secrets []string
	for _, v := range fakes {
		if strings.Contains(v, "\n") {
			for _, line := range strings.Split(v, "\n") {
				line = strings.TrimSpace(line)
				if len(line) >= 24 && !strings.HasPrefix(line, "-----") {
					secrets = append(secrets, line)
				}
			}
			continue
		}
		secrets = append(secrets, v)
	}
	sort.Strings(secrets)

	var dirs []string
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		rel = dotPath(filepath.ToSlash(rel))
		target := filepath.Join(dst, filepath.FromSlash(rel))
		if d.IsDir() {
			dirs = append(dirs, rel)
			return os.MkdirAll(target, 0o755)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		content := string(raw)
		for k, v := range fakes {
			content = strings.ReplaceAll(content, "{{"+k+"}}", v)
		}
		if strings.Contains(content, "{{FAKE_") {
			t.Fatalf("credfiletest: unresolved placeholder in %s", rel)
		}
		mode := os.FileMode(0o600)
		if m, ok := fileModes[rel]; ok {
			mode = m
		}
		if err := os.WriteFile(target, []byte(content), mode); err != nil {
			return err
		}
		if err := os.Chmod(target, mode); err != nil {
			return err
		}
		return os.Chtimes(target, FixedMTime, FixedMTime)
	})
	if err != nil {
		t.Fatalf("credfiletest: materialize: %v", err)
	}
	// Apply directory modes deepest first so parents stay traversable while walking.
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	for _, rel := range dirs {
		target := filepath.Join(dst, filepath.FromSlash(rel))
		mode := os.FileMode(0o755)
		if m, ok := dirModes[rel]; ok {
			mode = m
		}
		if err := os.Chmod(target, mode); err != nil {
			t.Fatalf("credfiletest: chmod %s: %v", rel, err)
		}
		if err := os.Chtimes(target, FixedMTime, FixedMTime); err != nil {
			t.Fatalf("credfiletest: chtimes %s: %v", rel, err)
		}
	}
	return Materialized{Root: dst, Secrets: secrets}
}

func generateKeys(t testing.TB) map[string]string {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ssh.MarshalPrivateKey(edPriv, "deploy@example.test")
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := ssh.MarshalPrivateKeyWithPassphrase(edPriv2, "deploy@example.test", []byte("kyuu-test-fake-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	trim := func(b []byte) string { return strings.TrimRight(string(b), "\n") }
	return map[string]string{
		"FAKE_PEM_PKCS8":     trim(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})),
		"FAKE_PEM_PUBLIC":    trim(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})),
		"FAKE_SSH_ED25519":   trim(pem.EncodeToMemory(plain)),
		"FAKE_SSH_ENCRYPTED": trim(pem.EncodeToMemory(enc)),
	}
}
