package secrets_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
)

func TestGoldenHost03SecretsAndZeroPlaintextGuarantee(t *testing.T) {
	fixtureDir := filepath.Join("..", "..", "demo", "fixtures", "host-03")
	if _, err := os.Stat(fixtureDir); err != nil {
		t.Fatalf("missing host-03 fixture directory: %v", err)
	}

	collector := secrets.NewScannerCollector()
	collector.Now = func() time.Time { return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC) }

	facts, err := collector.Collect(context.Background(), core.TargetConfig{
		ID:          "host-03",
		Type:        core.TargetTypeFixture,
		FixturePath: fixtureDir,
	})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(facts) == 0 {
		t.Fatal("expected secret.metadata facts from host-03 fixture")
	}

	// Raw synthetic demo secrets from compose.yml and .env that MUST NEVER appear in any Fact or Finding.
	forbiddenRawValues := []string{
		"kyuu_synth_pg_pw_DO_NOT_USE_9f8a7b6c5d4e",
		"kyuu_synth_jwt_longlived_secret_0123456789abcdef0123456789abcdef",
		"kyuu_synth_admin_longlived_tok_feedfacecafebeef0011223344556677",
	}

	factsJSON, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("marshal facts: %v", err)
	}
	for _, rawSecret := range forbiddenRawValues {
		if strings.Contains(string(factsJSON), rawSecret) {
			t.Fatalf("Red Line 4 violation: raw secret %q leaked into emitted Fact JSON", rawSecret)
		}
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))

	var findings []core.Finding
	for _, r := range secrets.DefaultRules() {
		fs, evalErr := r.Evaluate(context.Background(), eval)
		if evalErr != nil {
			t.Fatalf("rule %s failed: %v", r.ID(), evalErr)
		}
		findings = append(findings, fs...)
	}

	if len(findings) != 2 {
		t.Fatalf("len(findings) = %d, want 2 (golden-04 and golden-08): %+v", len(findings), findings)
	}

	findingsJSON, err := json.Marshal(findings)
	if err != nil {
		t.Fatalf("marshal findings: %v", err)
	}
	for _, rawSecret := range forbiddenRawValues {
		if strings.Contains(string(findingsJSON), rawSecret) {
			t.Fatalf("Red Line 4 violation: raw secret %q leaked into Finding JSON", rawSecret)
		}
	}

	byRule := make(map[string]core.Finding)
	for _, f := range findings {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence(%s) failed: %v", f.RuleID, err)
		}
		byRule[f.RuleID] = f
	}

	// Verify golden-04-plaintext-db-compose.
	g04, ok := byRule[secrets.RulePlaintextComposeCredential]
	if !ok {
		t.Fatal("missing golden-04 secrets.plaintext_compose_credential")
	}
	if g04.Asset.ID != "host-03:repo:/data/coolify/applications/acme-saas/compose.yml" || g04.Asset.Location != "/data/coolify/applications/acme-saas/compose.yml:11" {
		t.Errorf("golden-04 Asset = %+v", g04.Asset)
	}
	if g04.Asset.Scope != core.AssetScopeRepo {
		t.Errorf("golden-04 Asset.Scope = %q, want repo", g04.Asset.Scope)
	}
	if g04.Title != "Secrets every account can read · compose.yml" {
		t.Errorf("golden-04 Title = %q", g04.Title)
	}
	if lines := fmt.Sprint(g04.Evidence["lines"]); lines != "[11 26 40]" {
		t.Errorf("golden-04 lines = %s", lines)
	}

	// Verify golden-08-env-longlived-tokens.
	g08, ok := byRule[secrets.RuleStaticEnvToken]
	if !ok {
		t.Fatal("missing golden-08 secrets.static_env_token")
	}
	if g08.Asset.ID != "host-03:file:/data/coolify/applications/acme-saas/.env" {
		t.Errorf("golden-08 Asset.ID = %q", g08.Asset.ID)
	}
	if g08.Asset.Scope != core.AssetScopeHost {
		t.Errorf("golden-08 Asset.Scope = %q, want host (non-SARIF)", g08.Asset.Scope)
	}
	if g08.Title != "Secrets every account can read · .env" {
		t.Errorf("golden-08 Title = %q", g08.Title)
	}
	if keys, _ := g08.Evidence["keys"].([]string); !slices.Equal(keys, []string{"POSTGRES_PASSWORD", "DATABASE_URL", "JWT_SIGNING_SECRET", "INTERNAL_ADMIN_API_TOKEN"}) {
		t.Errorf("golden-08 keys = %v", g08.Evidence["keys"])
	}
}

func TestGitleaksVendorPatternsAndSafeInterpolations(t *testing.T) {
	awsKey := "AKIA" + "1234567890ABCDEF"
	ghToken := "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	slackTok := "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
	stripeKey := "sk_live_" + "51NabcDEFGHIJKLMNOPQRSTUV"
	pemBlock := strings.Join([]string{
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
		"-----END OPENSSH PRIVATE KEY-----",
	}, "\n")

	ciYAML := strings.Join([]string{
		"name: deploy",
		"env:",
		"  SAFE_GHA_SECRET: ${{ secrets.DEPLOY_TOKEN }}",
		"  SAFE_COMPOSE_REF: \"${POSTGRES_PASSWORD}\"",
		"  AWS_ACCESS_KEY_ID: " + awsKey,
		"  GH_PAT: " + ghToken,
		"  SLACK_BOT_TOKEN: " + slackTok,
		"  STRIPE_API_KEY: " + stripeKey,
		"  REDIS_URI: redis://default:my_super_secret_redis_pw@10.0.0.5:6379/0",
	}, "\n")

	tmpDir := t.TempDir()
	wfDir := filepath.Join(tmpDir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "deploy.yml"), []byte(ciYAML), 0o600); err != nil {
		t.Fatalf("WriteFile deploy.yml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "id_ed25519.pem"), []byte(pemBlock), 0o600); err != nil {
		t.Fatalf("WriteFile pem: %v", err)
	}

	collector := secrets.NewScannerCollector()
	facts, err := collector.Collect(context.Background(), core.TargetConfig{
		ID:        "repo-target",
		Type:      core.TargetTypeLocal,
		RepoPaths: []string{tmpDir},
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	// Expect 6 hits (AWS, GH, Slack, Stripe, Redis URI, PEM); SAFE_GHA_SECRET and SAFE_COMPOSE_REF skipped.
	if len(facts) != 6 {
		t.Fatalf("len(facts) = %d, want 6: %+v", len(facts), facts)
	}

	eval := core.NewEvalContext(facts, nil, time.Now().UTC())
	var findings []core.Finding
	for _, r := range secrets.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		findings = append(findings, fs...)
	}
	if len(findings) != 6 {
		t.Fatalf("len(findings) = %d, want 6", len(findings))
	}

	serialized, _ := json.Marshal(findings)
	for _, raw := range []string{awsKey, ghToken, slackTok, stripeKey, "b3BlbnNzaC1rZXktdjE", "my_super_secret_redis_pw"} {
		if strings.Contains(string(serialized), raw) {
			t.Fatalf("raw secret %q leaked into findings JSON", raw)
		}
	}
	for _, f := range findings {
		if f.Asset.Scope != core.AssetScopeRepo {
			t.Errorf("expected AssetScopeRepo for %s, got %s", f.Asset.ID, f.Asset.Scope)
		}
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence failed: %v", err)
		}
	}
}

// What stands behind a key that was cut off is not part of the key.
func TestPrivateKeyWithoutItsEnd(t *testing.T) {
	body := strings.Repeat("c3ludGhldGljLWtleS1tYXRlcmlhbC1mb3ItdGVzdHM", 2)
	begin, end := "-----BEGIN RSA PRIVATE "+"KEY-----", "-----END RSA PRIVATE "+"KEY-----"
	for name, c := range map[string]struct {
		lines []string
		want  []int
	}{
		"whole key":             {[]string{begin, body, "c3lu", end, "DB_PASSWORD=Rk7vQp2mZx"}, []int{1, 5}},
		"encrypted key":         {[]string{begin, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-256-CBC,0123456789ABCDEF", "", body, end}, []int{1}},
		"key in a program":      {[]string{`"` + begin + `\n" +`, `"` + body + `\n" +`, `"c3lu\n" +`, `"` + end + `"`}, []int{1}},
		"cut off":               {[]string{begin, body, "DB_PASSWORD=Rk7vQp2mZx"}, []int{1, 3}},
		"cut off, name in YAML": {[]string{begin, body, "", "password: Rk7vQp2mZx"}, []int{1, 4}},
		"cut off, another key":  {[]string{begin, body, begin, body, end}, []int{1, 3}},
	} {
		var got []int
		for _, h := range secrets.ScanContent("/srv/app/settings.txt", core.AssetScopeHost, []byte(strings.Join(c.lines, "\n")), 0) {
			got = append(got, h.Line)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", name, got, c.want)
		}
	}
}

// Each stock line is copied from an unmodified system package; real is a credential of the same shape.
func TestStockSystemTextIsNotACredential(t *testing.T) {
	const opensslCnf = "/etc/ssl/openssl.cnf"
	cases := []struct {
		name, location, stock, real string
	}{
		{"openssl prompt", opensslCnf, "challengePassword\t\t= A challenge password", "challengePassword\t\t= Rk7vQp2mZx"},
		{"openssl prompt default", opensslCnf, "challengePassword_min\t\t= 4", "challengePassword_default\t= Rk7vQp2mZx"},
		{"openssl sample value", opensslCnf, "secret = pass:insta # can be used for both client and server side", "secret = pass:Rk7vQp2mZx # can be used for both client and server side"},
		{"openssl commented-out value", opensslCnf, "secret = # disable PBM", "secret = Rk7vQp2mZx # disable PBM"},
		{"openssl key password", opensslCnf, "# input_password = secret", "input_password = Rk7vQp2mZx"},
		{"postgres catalog text column", "/usr/local/share/postgresql/postgres.bki", " rolpassword = text ,", " rolpassword = Rk7vQp2mZx ,"},
		{"postgres catalog bool column", "/usr/local/share/postgresql/postgres.bki", " subpasswordrequired = bool ,", " subpassword = Rk7vQp2mZx ,"},
		{"nsswitch database", "/etc/nsswitch.conf", "passwd:     sss files systemd", "bind_passwd: Rk7vQp2mZx"},
		{"nsswitch backup", "/etc/nsswitch.conf.bak", "passwd:     sss files", "bind_passwd: Rk7vQp2mZx"},
		{"perl build probe", "/usr/lib/perl-base/Config_heavy.pl", "d_pwpasswd='define'", "d_pwpasswd='Rk7vQp2mZx'"},
		{"perl build probe group", "/usr/lib/perl-base/Config_heavy.pl", "d_grpasswd='define'", "d_grpasswd='Rk7vQp2mZx'"},
		{"pam profile type", "/usr/share/pam-configs/unix", "Password-Type: Primary", "Password: Primary"},
		{"lintian override", "/usr/share/lintian/overrides/base-passwd", "base-passwd: no-debconf-config", "base-passwd: Rk7vQp2mZx"},
		{"adduser option", "/usr/sbin/adduser", "    'disabled-password' => sub { $ask_passwd = 0 },", "    'disabled-password' => 'Rk7vQp2mZx',"},
		{"adduser label", "/usr/sbin/adduser", "        PASSWD: for (;;) {", "        PASSWD: Rk7vQp2mZx"},
		{"perl parser default", "/usr/share/perl/5.36.0/Pod/Simple/PullParser.pm", "    max_token => 400,", "    api_token => 'Rk7vQp2mZx',"},
		{"perl struct field", "/usr/share/perl/5.36.0/User/pwent.pm", "    passwd  => '$',         # pwent[1]", "    passwd  => 'Rk7vQp2mZx',         # pwent[1]"},
		{"authselect template", "/usr/share/authselect/default/sssd/dconf-db", `enable-password-authentication={if "with-smartcard-required":false|true}`, "enable-password-authentication=Rk7vQp2mZx"},
		{"gnupg getent", "/usr/sbin/addgnupghome", "    cat_passwd='getent passwd'", "    db_passwd='Rk7vQp2mZx'"},
		{"gnupg cat", "/usr/sbin/addgnupghome", "    cat_passwd='cat /etc/passwd'", "    cat_passwd='Rk7vQp2mZx'"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if hits := secrets.ScanContent(tc.location, core.AssetScopeHost, []byte(tc.stock+"\n"), 0); len(hits) != 0 {
				t.Errorf("stock line %q reported: %+v", tc.stock, hits)
			}
			if hits := secrets.ScanContent(tc.location, core.AssetScopeHost, []byte(tc.real+"\n"), 0); len(hits) != 1 {
				t.Errorf("real line %q: %d hits, want 1", tc.real, len(hits))
			}
		})
	}
	// Outside nsswitch.conf the same key holds a password.
	if hits := secrets.ScanContent("/etc/app.conf", core.AssetScopeHost, []byte("passwd: sss files systemd\n"), 0); len(hits) != 1 {
		t.Errorf("passwd outside nsswitch.conf: %d hits, want 1", len(hits))
	}
}

// A form, a message or a translation about a password holds none.
func TestTextAboutPasswords(t *testing.T) {
	stripe := "sk_live_" + "51NabcDEFGHIJKLMNOPQRSTUV"
	for name, c := range map[string]struct {
		location, line string
		reported       bool
	}{
		"label":                      {"src/login.json", `"password": "Enter your password",`, false},
		"message":                    {"src/errors.ts", `passwordTooShort: "Use at least 8 characters",`, false},
		"Chinese":                    {"src/app.js", `password: "请输入密码",`, false},
		"mask":                       {"src/app.js", `passwordPlaceholder: "••••••••",`, false},
		"mask of stars":              {"docs/setup.md", `password: ********`, false},
		"sample":                     {"config/sample.yml", `api_key: your_api_key_here`, false},
		"sample of x":                {"config/sample.yml", `api_key: xxxxxxxxxxxx`, false},
		"translation":                {"src/locales/de.json", `"password": "Passwort",`, false},
		"translation of an iOS app":  {"app/de.lproj/Localizable.strings", `"password" = "Passwort";`, false},
		"translation for next-intl":  {"messages/de.json", `"password": "Passwort",`, false},
		"key in a translation":       {"src/locales/de.json", `"stripe": "` + stripe + `",`, true},
		"label in Python":            {"src/app.py", `password = forms.CharField(label="Your password")`, false},
		"password":                   {"src/config.json", `"password": "Rk7vQp2mZx",`, true},
		"password with spaces":       {"src/mail.yml", `mail_password: "abcd efgh ijkl mnop"`, true},
		"password in another place":  {"messages/config.json", `"password": "Rk7vQp2mZx",`, true},
		"password in capital places": {"config/db.json", `"DB_PASSWORD_PROD": "Rk7vQp2mZx",`, true},
		"password and a comment":     {"src/config.js", `password: "Rk7vQp2mZx", // 数据库密码`, true},
		"comment about the password": {"src/config.js", `password: 'Rk7vQp2mZx' /* the password of the database */`, true},
		"comment behind a word":      {"src/app.properties", `password = Rk7vQp2mZx // 数据库密码`, true},
		"label and a comment":        {"src/app.js", `password: "请输入密码", // label`, false},
		"variable and a comment":     {"src/app.js", `password: "${DB_PASSWORD}", // 数据库密码`, false},

		"marker to fill in":          {"src/config.yml", `password: "%(DB_PASSWORD)s"`, false},
		"marker with a text":         {"src/config.yml", `password: REPLACE_ME`, false},
		"tag of Ansible":             {"src/config.yml", `password: !vault |`, false},
		"reference to a vault":       {"src/config.yml", `password: op://vault/item/password`, false},
		"hash":                       {"src/users.yml", `password: "{bcrypt}$2a$10$abcdef"`, false},
		"password with a mark":       {"src/users.yml", `password: "!12345678"`, true},
		"type of a field":            {"src/user.ts", `  password: string;`, false},
		"rule of a field":            {"src/User.php", `'password' => 'required|string|min:8',`, false},
		"field with a default":       {"src/user.js", `password: { type: String, default: "Rk7vQp2mZx" },`, true},
		"version of a package":       {"package.json", `"generate-password": "^1.7.0",`, false},
		"script of a package":        {"package.json", `"reset-password": "node scripts/reset.js",`, false},
		"route":                      {"src/routes.ts", `  RESET_PASSWORD: "/auth/reset-password",`, false},
		"policy":                     {"src/config.yml", `password_policy: strict-policy`, false},
		"address for tokens":         {"src/config.yml", `oauth_token: https://auth.example.com/oauth/token`, false},
		"token of a page":            {"src/config.yml", `next_page_token: "abcdefg"`, false},
		"key file":                   {"src/config.yml", `private_key: certs/client.key`, false},
		"name of a secret":           {"values.yaml", `existing_secret: postgres-credentials`, false},
		"key for everybody":          {"src/config.yml", `STRIPE_PUBLIC_KEY: pk_live_abcdefghijklmnop`, false},
		"key of an AI in a page":     {"src/config.yml", `NEXT_PUBLIC_OPENAI_API_KEY: sk-proj-Abcdefgh1234567890`, true},
		"key that is none":           {"src/config.yml", `OPENAI_API_KEY: sk-xxxxxxxxxxxxxxxxxxxxxxxx`, false},
		"key of the documents":       {"src/config.yml", `AWS_SECRET_ACCESS_KEY: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, false},
		"address with a sample":      {"src/config.yml", `DATABASE_URL: postgresql://USER:PASSWORD@HOST:5432/db`, false},
		"address with a password":    {"src/config.yml", `DATABASE_URL: postgres://app:Rk7vQp2mZx@db:5432/app`, true},
		"words in a sample":          {".env.example", `JWT_SECRET=your-super-secret-jwt-token`, false},
		"password in a sample":       {".env.example", `DB_PASSWORD=Rk7vQp2mZx`, true},
		"words in a document":        {"README.md", `POSTGRES_PASSWORD: password123`, false},
		"words in the settings":      {"src/config.yml", `POSTGRES_PASSWORD: password123`, true},
		"start of a private key":     {"src/check.go", `if strings.Contains(s, "-----BEGIN RSA PRIVATE KEY-----") {`, false},
		"secret ID of Vault":         {"src/config.yml", `VAULT_SECRET_ID: 6a174c20-f6de-a53c-74d2-6018fcceff64`, true},
		"secret ID of Vault, random": {"src/config.yml", `role_secret_id: Zk3Qw8Lm2Np7Rt5Vx9Yb4Cd6`, true},
		"secret ID of Tencent Cloud": {"src/config.yml", `SecretId: AKIDz8krbsJ5yKBZQpn74WFkmLPx3EXAM`, false},
		"name of a header":           {"src/config.yml", `jwt_token_header: X-Auth-Token`, false},
		"key by the name of one":     {"src/config.yml", `jwt_token_header: Zk3Qw8Lm2Np7Rt5Vx9Yb4Cd6`, true},
		"key by the name of a limit": {"src/config.yml", `password_max: Zk3Qw8Lm2Np7Rt5Vx9Yb4Cd6`, true},

		"variable in Go":           {"src/a.go", `	password := os.Getenv("DB_PASSWORD")`, false},
		"default in Go":            {"src/a.go", `	password := getEnv("DB_PASSWORD", "Rk7vQp2mZx")`, true},
		"variable in PHP":          {"src/a.php", `'password' => env('DB_PASSWORD', ''),`, false},
		"default in PHP":           {"src/a.php", `'password' => env('DB_PASSWORD', 'Rk7vQp2mZx'),`, true},
		"variable in JavaScript":   {"src/a.js", `  password: process.env.DB_PASSWORD,`, false},
		"default in JavaScript":    {"src/a.js", `  password: process.env.DB_PASSWORD || "Rk7vQp2mZx",`, true},
		"variable in Terraform":    {"src/a.tf", `  password = var.db_password`, false},
		"password in Terraform":    {"src/a.tf", `  password = "Rk7vQp2mZx"`, true},
		"file inside of Terraform": {"src/a.tf", "user_data = <<-EOF\n  DB_PASSWORD=Rk7vQp2mZx\nEOF", true},
	} {
		if hits := secrets.ScanContent(c.location, core.AssetScopeRepo, []byte(c.line+"\n"), 0); (len(hits) > 0) != c.reported {
			t.Errorf("%s: %d hits, reported should be %v", name, len(hits), c.reported)
		}
	}
}

func TestCommentOnlyValues(t *testing.T) {
	for _, line := range []string{
		"DB_PASSWORD= # set in production",
		"DB_PASSWORD=\t#\tset in production",
		"password: # see the vault",
		"password = ; see the vault",
		"password = #",
	} {
		if hits := secrets.ScanContent("/etc/app.ini", core.AssetScopeHost, []byte(line), 0); len(hits) != 0 {
			t.Errorf("comment-only value %q reported: %+v", line, hits)
		}
	}

	awsKey := "AKIA" + "1234567890ABCDEF"
	for line, value := range map[string]string{
		`password = "# Rk7vQp2mZx"`:              "# Rk7vQp2mZx",
		`password = '#Rk7vQp2mZx'`:               "#Rk7vQp2mZx",
		`password: "; Rk7vQp2mZx"`:               "; Rk7vQp2mZx",
		`DB_PASSWORD=#Rk7vQp2mZx`:                "#Rk7vQp2mZx",
		`password = ;Rk7vQp2mZx`:                 ";Rk7vQp2mZx",
		`DB_PASSWORD=Rk7vQp2mZx`:                 "Rk7vQp2mZx",
		`DB_PASSWORD=Rk7vQp2mZx # production`:    "Rk7vQp2mZx",
		`password: Rk7vQp2mZx`:                   "Rk7vQp2mZx",
		`password: Rk7v#Qp2mZx`:                  "Rk7v#Qp2mZx",
		`password = Rk7vQp2mZx,`:                 "Rk7vQp2mZx,",
		`password = Rk7vQp2mZx ,`:                "Rk7vQp2mZx",
		`password: "Rk7vQp2mZx", // 数据库密码`:       "Rk7vQp2mZx",
		`password: 'Rk7vQp2mZx' # the "old" one`: "Rk7vQp2mZx",
		`password = "Rk7v\"Qp2mZx"; /* old */`:   `Rk7v\"Qp2mZx`,
		"AWS_ACCESS_KEY_ID= # old key " + awsKey: awsKey,
	} {
		hits := secrets.ScanContent("/etc/app.ini", core.AssetScopeHost, []byte(line), 0)
		if len(hits) != 1 {
			t.Errorf("value in %q: %d hits, want 1", line, len(hits))
			continue
		}
		if want := secrets.HashSecretValue(value); hits[0].ValueSHA256 != want {
			t.Errorf("value in %q: fingerprint covers other text than the value", line)
		}
	}
}

func TestPythonSourceReportsLiteralsOnly(t *testing.T) {
	scan := func(location, content string) []int {
		var lines []int
		for _, h := range secrets.ScanContent(location, core.AssetScopeHost, []byte(content), 0) {
			lines = append(lines, h.Line)
		}
		return lines
	}

	// Lines from the Python standard library and python3-gpg.
	stock := []string{
		`passwd = passwd + 'anonymous@'`,
		`current_token = get_cache_token()`,
		`cache_token = current_token`,
		`passwd = _raw_input(prompt, stream, input=input)`,
		`PASSWD = getpass.getpass("IMAP password for %s on %s: " % (USER, host or "localhost"))`,
		`passwd = getpass.getpass("Enter password for %s in %s at %s: " %`,
		`comment_token = line[pos:].rstrip('\r\n')`,
		`password = auth[2]`,
		`password = password + b'\x00' * (blocksize - len(password))`,
		`secret = bytes(password, self.encoding)`,
		`self.password = config['password']`,
		`self.add_password = self.passwd.add_password`,
		`passwd = passwd or ''`,
		`'password': password,`,
		`'password': config.get(server, 'password'),`,
		`GPGME_IMPORT_SECRET = _gpgme.GPGME_IMPORT_SECRET`,
		`secret = property(_gpgme._gpgme_key_secret_get, _gpgme._gpgme_key_secret_set, doc=r"""secret""")`,
		`cls._test_support_token = support.ignore_deprecations_from(`,
		`password = os.environ.get("DB_PASSWORD")`,
		`password = request.form["password"]`,
		`password = models.CharField(max_length=128)`,
		`otp_token = random.randint(100000, 999999)`,
		`auth_token = f"Bearer {token}"`,
	}
	for _, line := range stock {
		if got := scan("/usr/lib/python3/x.py", "    "+line+"\n"); len(got) != 0 {
			t.Errorf("stock line %q reported", line)
		}
	}
	docstrings := strings.Join([]string{
		`"""Client.`,
		`- password: password to use with username`,
		`- password:     The password for the authentication.`,
		`                      passwd='geheim$parole')`,
		`"""`,
	}, "\n")
	if got := scan("/usr/lib/python3/x.py", docstrings); len(got) != 0 {
		t.Errorf("stock docstring lines %v reported", got)
	}

	for _, line := range []string{
		`password = "Rk7vQp2mZx"`,
		`password = 'Rk7vQp2mZx'  # production`,
		`password = "#Rk7vQp2mZx"`,
		`password: str = "Rk7vQp2mZx"`,
		`'password': 'Rk7vQp2mZx',`,
		`"password": "password",`,
		`password = b"Rk7vQp2mZx"`,
		`password = """Rk7vQp2mZx"""`,
		`password = prefix + "Rk7vQp2mZx"`,
		`passwords = ["Rk7vQp2mZx"]`,
		`password = os.environ.get("PW", "Rk7vQp2mZx")`,
		`password = getpass.getpass("Password: ") or "Rk7vQp2mZx"`,
		`password = config["password"] or "Rk7vQp2mZx"`,
		`'password': config.get(server, 'Rk7vQp2mZx'),`,
		`password = 8812930047`,
		`secret = bytes([0x12, 0x34, 0x56, 0x78])`,
	} {
		if got := scan("/srv/app/settings.py", "    "+line+"\n"); len(got) != 1 {
			t.Errorf("real line %q: %d hits, want 1", line, len(got))
		}
	}

	// Configuration text inside a multi-line string keeps the plain-text rules.
	embedded := strings.Join([]string{
		`note = 'it\'s """ not a block'  # """`,
		`env = """`,
		`POSTGRES_PASSWORD=Rk7vQp2mZx`,
		`"""`,
		`password = load(env)`,
		`yaml = '''`,
		`password: Rk7vQp2mZx`,
		`'''`,
		`db_password = env_password`,
	}, "\n")
	if got := scan("/srv/app/deploy.py", embedded); len(got) != 2 || got[0] != 3 || got[1] != 7 {
		t.Errorf("embedded configuration: lines %v, want [3 7]", got)
	}
	// A file whose strings cannot be paired is scanned as plain text.
	if got := scan("/srv/app/broken.py", "x = \"\"\"\npassword = Rk7vQp2mZx\n"); len(got) != 1 {
		t.Errorf("unterminated string: %d hits, want 1", len(got))
	}
	// Unquoted values in other files are data.
	if got := scan("/srv/app/settings.yaml", "password: current_token\n"); len(got) != 1 {
		t.Errorf("yaml value: %d hits, want 1", len(got))
	}
}

// A private key that only its owner and at most its group can read is where it belongs.
func TestPrivateKeysOfAHost(t *testing.T) {
	root := t.TempDir()
	key := "-----BEGIN OPENSSH PRIVATE " + "KEY-----\nc3ludGhldGljLWtleS1tYXRlcmlhbC1mb3ItdGVzdHM=\n-----END OPENSSH PRIVATE " + "KEY-----\n"
	for file, mode := range map[string]os.FileMode{
		"etc/ssh/ssh_host_ed25519_key":     0o600,
		"etc/ssh/ssh_host_rsa_key":         0o640,
		"etc/ssh/ssh_host_ecdsa_key":       0o644,
		"etc/ssh/deploy_key":               0o600,
		"srv/backup/ssh_host_ed25519_key":  0o600,
		"srv/etc/ssh/ssh_host_ed25519_key": 0o600,
	} {
		full := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(key), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, mode); err != nil {
			t.Fatal(err)
		}
	}
	facts, err := secrets.NewScannerCollector().Collect(context.Background(), core.TargetConfig{ID: "local", Type: core.TargetTypeLocal, LocalRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range facts {
		if f.Data["secret_kind"] == secrets.KindPEMPrivateKey {
			got = append(got, fmt.Sprint(f.Data["location"]))
		}
	}
	sort.Strings(got)
	want := []string{"/etc/ssh/ssh_host_ecdsa_key"}
	if !slices.Equal(got, want) {
		t.Errorf("reported keys = %v, want %v", got, want)
	}
}

// Packages from a registry have sample passwords in their tests and texts. An update of one puts other files there.
func TestPackagesFromARegistryAreNotScanned(t *testing.T) {
	root := t.TempDir()
	for _, file := range []string{
		"root/go/pkg/mod/cache/download/golang.org/x/net/@v/v0.23.0.mod",
		"root/go/pkg/mod/golang.org/x/net@v0.23.0/internal/socks/dial_test.go",
		"srv/api/.venv/lib/python3.11/site-packages/requests/auth.py",
		"usr/local/lib/python3.11/dist-packages/requests/auth.py",
		"srv/web/node_modules/pg/index.js",
		"srv/api/pkg/mod/config.go",
	} {
		full := filepath.Join(root, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("db_password: \"Rk7vQp2mZx\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	facts, err := secrets.NewScannerCollector().Collect(context.Background(), core.TargetConfig{ID: "local", Type: core.TargetTypeLocal, LocalRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range facts {
		if f.Kind == secrets.FactKindSecretMetadata {
			got = append(got, fmt.Sprint(f.Data["location"]))
		}
	}
	sort.Strings(got)
	if want := []string{"/srv/api/pkg/mod/config.go"}; !slices.Equal(got, want) {
		t.Errorf("reported files = %v, want %v", got, want)
	}
}
