package credfile

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestSensitiveName(t *testing.T) {
	cases := map[string]bool{
		"accessToken":                  true,
		"refresh_token":                true,
		"client_secret":                true,
		"aws_secret_access_key":        true,
		"aws_access_key_id":            false, // *_id
		"password":                     true,
		"passphrase":                   true,
		"master_key":                   true,
		"api_key":                      true,
		"primaryApiKey":                true,
		"X-Api-Key":                    true,
		"Authorization":                true,
		"client-key-data":              true,
		"GITHUB_PERSONAL_ACCESS_TOKEN": true,
		"publicKey":                    false,
		"key_file":                     false,
		"tokenExpiresAt":               false,
		"token_type":                   false,
		"apiKeyHelper":                 false,
		"fingerprint":                  false,
		"user":                         false,
		"region":                       false,
		"key":                          false, // too short to be meaningful
		"signing_key":                  true,
		"SESSION_COOKIE_AGE":           false,
		"SESSION_COOKIE_SAMESITE":      false,
		"JWT_TOKEN_TTL":                false,
		"ACCESS_TOKEN_EXPIRE_MINUTES":  false,
		"API_KEY_HEADER":               false,
		"TOKENIZER":                    false,
		"":                             false,
	}
	for name, want := range cases {
		if got := SensitiveName(name); got != want {
			t.Errorf("SensitiveName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestClassifyValue(t *testing.T) {
	cases := []struct {
		in, status, value string
	}{
		{"", "", ""},
		{"null", "", "null"},
		{"TRUE", "", "TRUE"},
		{"abcde", "", "abcde"},
		{"abcdef", StatusInline, "abcdef"},
		{"<your key>", "", "<your key>"},
		{"[REDACTED]", "", "[REDACTED]"},
		{"${TOKEN}", StatusRef, "${TOKEN}"},
		{"$TOKEN", StatusRef, "$TOKEN"},
		{"$1abcdef", StatusInline, "$1abcdef"},
		{"{{ .Token }}", StatusRef, "{{ .Token }}"},
		{"os.environ/OPENAI_API_KEY", StatusRef, "os.environ/OPENAI_API_KEY"},
		{"/run/secrets/x", StatusRef, "/run/secrets/x"},
		{"./key.pem", StatusRef, "./key.pem"},
		{"~/key.pem", StatusRef, "~/key.pem"},
		{"Bearer  abcdefgh", StatusInline, "abcdefgh"},
		{"bearer ${X}", StatusRef, "${X}"},
		{"Token abcdefgh", StatusInline, "abcdefgh"},
		{"Basic abc", "", "abc"},
		{"********", "", "********"},
		{"••••••••", "", "••••••••"},
		{"/xK9mQ2vR7tL4", StatusInline, "/xK9mQ2vR7tL4"},
		{"/bPxRfiCY/EXAMPLEKEY7wJalrXUtnFEMI/K7MDENG", StatusInline, "/bPxRfiCY/EXAMPLEKEY7wJalrXUtnFEMI/K7MDENG"},
		{"/bPxRfiCY+EXAMPLEKEY=", StatusInline, "/bPxRfiCY+EXAMPLEKEY="},
		{"/jwt.key", StatusRef, "/jwt.key"},
		{"/data/App 2/keys/", StatusRef, "/data/App 2/keys/"},
		{"$ecret2024!", StatusInline, "$ecret2024!"},
		{"$ecret2024", StatusInline, "$ecret2024"},
		{"$password", StatusRef, "$password"},
		{"$DB_PASSWORD2", StatusRef, "$DB_PASSWORD2"},
		{"$PREFIX-$SUFFIX", StatusRef, "$PREFIX-$SUFFIX"},
		{"$(openssl rand -hex 32)", StatusRef, "$(openssl rand -hex 32)"},
		{"${TOKEN:-abcdef}", StatusInline, "abcdef"},
		{"${TOKEN-abcdef}", StatusInline, "abcdef"},
		{"${A:-${B:-abcdef}}", StatusInline, "abcdef"},
		{"${TOKEN:-abc}", StatusRef, "${TOKEN:-abc}"},
		{"${TOKEN:-}", StatusRef, "${TOKEN:-}"},
		{"${TOKEN:-$B}", StatusRef, "${TOKEN:-$B}"},
		{"${TOKEN:?set TOKEN}", StatusRef, "${TOKEN:?set TOKEN}"},
	}
	for _, c := range cases {
		st, v := classifyValue(c.in)
		if st != c.status || v != c.value {
			t.Errorf("classifyValue(%q) = (%q, %q), want (%q, %q)", c.in, st, v, c.status, c.value)
		}
	}
}

func TestValueKind(t *testing.T) {
	cases := map[string]string{
		"postgres://u:p@h/db":                   ValueURIUserinfo,
		"https://u@h/x":                         ValueOther,
		"sk-abc":                                ValueSK,
		"ghp_abc":                               ValueGitHub,
		"github_pat_abc":                        ValueGitHub,
		"xoxb-1":                                ValueSlack,
		"AKIA" + strings.Repeat("A", 16):        ValueAWSKeyID,
		"AKIA" + strings.Repeat("A", 17):        ValueOther,
		"AIza" + strings.Repeat("b", 30):        ValueGoogleAPI,
		"eyJhbGciOi.eyJzdWIi.c2ln":              ValueJWT,
		"eyJnodot":                              ValueOther,
		"-----BEGIN " + "RSA PRIVATE KEY-----x": ValuePEM,
		"plain":                                 ValueOther,
		"redis://:${REDIS_PASSWORD}@redis:6379": ValueOther,
		"postgres://app:$DB_PASSWORD@db/app":    ValueOther,
		"postgres://app:<password>@db/app":      ValueOther,
		"postgres://${U:-app}:${P}@db:5432/app": ValueOther,
		"postgres://${U:-app}:${P:-pw}@db/app":  ValueURIUserinfo,
		"postgres://${U:-app}@db:5432/app":      ValueOther,
		"jdbc:mysql://db/app?user=a&password=b": ValueURIUserinfo,
		"jdbc:mysql://db/app?password=${P}":     ValueOther,
		"Server=db;User Id=sa;Password=b;":      ValueURIUserinfo,
		"host=db user=app password=b dbname=a":  ValueURIUserinfo,
		"https://example.com/reset-password=1":  ValueOther,
	}
	for in, want := range cases {
		if got := valueKind(in); got != want {
			t.Errorf("valueKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// The settings of a model name numbers of tokens.
func TestNumbersOfTokens(t *testing.T) {
	got := Analyze(ModeKV, []byte("max_tokens: 128000\nTOKENS_PER_MINUTE=250000\nbot_token: 1234567890\nadmin_tokens: abcdef,ghijkl\n"))
	if len(got) != 2 || got[0].KeyName != "bot_token" || got[1].KeyName != "admin_tokens" {
		t.Errorf("entries %+v", got)
	}
}

func TestAnalyzeJSONPathsAndFingerprints(t *testing.T) {
	token := "kyuu-unit-fake-access-value"
	doc := `{
  "claudeAiOauth": {"accessToken": "` + token + `", "expiresAt": 1767225600000, "scopes": ["user:inference"]},
  "mcpServers": {"pg": {"args": ["-y", "postgres://app:kyuu-unit-fake-pg@db.example.test/app"], "env": {"API_TOKEN": "${API_TOKEN}"}}},
  "list": [{"password": "kyuu-unit-fake-list"}]
}`
	got := Analyze(ModeJSON, []byte(doc))
	want := []Entry{
		{KeyName: "claudeAiOauth.accessToken", Line: 2, Status: StatusInline, ValueKind: ValueOther, Fingerprint: Fingerprint([]byte(token))},
		{KeyName: "mcpServers.pg.args[1]", Line: 3, Status: StatusInline, ValueKind: ValueURIUserinfo, Fingerprint: Fingerprint([]byte("postgres://app:kyuu-unit-fake-pg@db.example.test/app"))},
		{KeyName: "mcpServers.pg.env.API_TOKEN", Line: 3, Status: StatusRef},
		{KeyName: "list[0].password", Line: 4, Status: StatusInline, ValueKind: ValueOther, Fingerprint: Fingerprint([]byte("kyuu-unit-fake-list"))},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Analyze JSON\n got: %+v\nwant: %+v", got, want)
	}
}

func TestAnalyzeKVSectionsAndYAML(t *testing.T) {
	ini := "[default]\r\naws_access_key_id = AKIA" + "KYUUUNITFAKE0001\r\naws_secret_access_key = kyuu-unit-fake-aws # c\r\nregion = us-east-1\r\n"
	got := Analyze(ModeKV, []byte(ini))
	if len(got) != 2 || got[0].KeyName != "default.aws_access_key_id" || got[0].ValueKind != ValueAWSKeyID ||
		got[1].KeyName != "default.aws_secret_access_key" || got[1].Fingerprint != Fingerprint([]byte("kyuu-unit-fake-aws")) || got[1].Line != 3 {
		t.Fatalf("INI entries: %+v", got)
	}

	yaml := "general_settings:\n  master_key: sk-1234\n  database_url: os.environ/DATABASE_URL\nmodel_list:\n  - model_name: m\n    litellm_params:\n      api_key: \"kyuu-unit-fake # kept\"\n"
	got = Analyze(ModeKV, []byte(yaml))
	want := []Entry{
		{KeyName: "general_settings.master_key", Line: 2, Status: StatusInline, ValueKind: ValueSK, Fingerprint: Fingerprint([]byte("sk-1234"))},
		{KeyName: "model_list.litellm_params.api_key", Line: 7, Status: StatusInline, ValueKind: ValueOther, Fingerprint: Fingerprint([]byte("kyuu-unit-fake # kept"))},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("YAML entries\n got: %+v\nwant: %+v", got, want)
	}
}

func TestAnalyzeGitCredAndPEM(t *testing.T) {
	got := Analyze(ModeGitCred, []byte("https://u:kyuu-unit-fake@git.example.com/x\nhttps://nopass@git.example.com\n"))
	if len(got) != 1 || got[0].KeyName != "https://git.example.com" || got[0].Fingerprint != Fingerprint([]byte("kyuu-unit-fake")) {
		t.Fatalf("git entries: %+v", got)
	}
	head := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
	plain := head + "\n" + opensshUnencryptedB64 + "ZQAAAAAAAAABAAAAMw\n"
	enc := head + "\n" + opensshMagicB64 + "AAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0\n"
	if e := Analyze(ModePEM, []byte(plain)); len(e) != 1 || e[0].Status != StatusInline || e[0].Fingerprint != Fingerprint([]byte(plain)) {
		t.Fatalf("plain OpenSSH key: %+v", e)
	}
	if e := Analyze(ModePEM, []byte(enc)); len(e) != 1 || e[0].Status != StatusEncrypted {
		t.Fatalf("encrypted OpenSSH key: %+v", e)
	}
	if e := Analyze(ModePEM, []byte("ssh-ed25519 AAAA\n")); len(e) != 0 {
		t.Fatalf("public key produced entries: %+v", e)
	}
}

func TestSecretKindFor(t *testing.T) {
	cases := []struct{ class, key, vk, want string }{
		{ClassLLMGateway, "general_settings.master_key", ValueSK, KindLLMGatewayMasterKey},
		{ClassLLMGateway, "model_list.litellm_params.api_key", ValueOther, kindAIAPIKey},
		{ClassLLMGateway, "general_settings.database_url", ValueURIUserinfo, kindDatabaseConnectionURI},
		{ClassMCPConfig, "mcpServers.x.env.OPENAI_API_KEY", ValueOther, kindAIAPIKey},
		{ClassMCPConfig, "mcpServers.x.env.MYAPP_DEEPSEEK_API_KEY", ValueOther, kindAIAPIKey},
		{ClassMCPConfig, "mcpServers.x.env.GITHUB_TOKEN", ValueGitHub, kindGitHubToken},
		{ClassMCPConfig, "mcpServers.x.env.SOME_TOKEN", ValueOther, kindLongLivedAPIToken},
		{ClassAWSCLI, "default.aws_secret_access_key", ValueOther, kindAWSSecretKey},
		{ClassAWSCLI, "default.aws_access_key_id", ValueAWSKeyID, kindAWSAccessKey},
		{ClassGcloudADC, "refresh_token", ValueOther, KindCloudCredential},
		{ClassKubeconfig, "users.user.token", ValueOther, KindKubernetesCredential},
		{ClassGitCredentials, "https://git.example.com", ValueOther, KindGitCredential},
		{ClassClaudeCode, "claudeAiOauth.accessToken", ValueSK, KindAIOAuthToken},
		{ClassClaudeConfig, "primaryApiKey", ValueOther, kindAIAPIKey},
		{ClassSSHPrivateKey, "private_key", ValuePEM, kindPEMPrivateKey},
	}
	for _, c := range cases {
		if got := SecretKindFor(c.class, c.key, c.vk); got != c.want {
			t.Errorf("SecretKindFor(%s, %s, %s) = %s, want %s", c.class, c.key, c.vk, got, c.want)
		}
	}
	if !IsKnownLLMKeyName("litellm_master_key") || IsKnownLLMKeyName("MASTER_KEY") || IsKnownLLMKeyName("OPENAI_API_KEY_FILE") {
		t.Fatal("IsKnownLLMKeyName mismatch")
	}
}

// TestParseRecordsUntrustedInput feeds hostile section lines: every field is validated and
// nothing that is not metadata reaches the facts.
func TestParseRecordsUntrustedInput(t *testing.T) {
	smuggled := "sk-live-" + strings.Repeat("Q", 24)
	var b strings.Builder
	b.WriteString("scan|protected\n")
	b.WriteString("dir|/home/u|0755|1000|1000|4096|1700000000\n")
	b.WriteString("dir|/unrelated|0777|0|0|1|1\n")
	b.WriteString("dir|/home/u/.aws|700|1000|1000|96|1700000000\n")
	b.WriteString("file|/home/u/.aws/credentials|aws_cli|u|600|1000|1000|120|1700000000\n")
	b.WriteString("entry|/home/u/.aws/credentials|2|inline|aws_akid|default.aws_access_key_id|sha256:0123456789abcdef\n")
	b.WriteString("entry|/home/u/.aws/credentials|3|inline|other|key name with spaces|sha256:0123456789abcdef\n")
	b.WriteString("entry|/home/u/.aws/credentials|4|inline|other|k|" + smuggled + "\n")
	b.WriteString("entry|/home/u/.aws/credentials|5|inline|sk|k2|sha256:0123456789ABCDEF\n")
	b.WriteString("entry|/home/u/.aws/credentials|6|inline|bogus|k3|sha256:0123456789abcdef\n")
	b.WriteString("entry|/home/u/.aws/credentials|7|weird|other|k4|sha256:0123456789abcdef\n")
	b.WriteString("entry|/home/u/.aws/credentials|8|ref|-|" + strings.Repeat("x", 300) + "|-\n")
	b.WriteString("entry|/other/path|9|inline|other|k5|sha256:0123456789abcdef\n")
	b.WriteString("trunc|/home/u/.aws/credentials\n")
	b.WriteString("end|/home/u/.aws/credentials\n")
	b.WriteString("entry|/home/u/.aws/credentials|10|inline|other|after_end|sha256:0123456789abcdef\n")
	b.WriteString("file|relative/path|aws_cli|u|600|0|0|1|1\n")
	b.WriteString("file|/x|unknown_class|u|600|0|0|1|1\n")
	b.WriteString("file|/ctl\x01path|aws_cli|u|600|0|0|1|1\n")
	b.WriteString("file|/short|aws_cli|u\n")
	b.WriteString("file|/many|mcp_config|u|0644|0|0|1|1\n")
	for i := 0; i < MaxEntriesPerFile+10; i++ {
		fmt.Fprintf(&b, "entry|/many|%d|inline|other|K%d|sha256:0123456789abcdef\n", i+1, i)
	}

	files, mode := ParseRecords(b.String())
	if mode != "protected" {
		t.Fatalf("scan mode = %q", mode)
	}
	if len(files) != 2 || files[0].Path != "/home/u/.aws/credentials" || files[1].Path != "/many" {
		t.Fatalf("unexpected files: %+v", files)
	}
	aws := files[0]
	if !aws.Truncated || aws.Mode != "0600" || aws.UID != 1000 || len(aws.Parents) != 2 || aws.Parents[1].Mode != "0700" {
		t.Fatalf("metadata: %+v", aws)
	}
	wantKeys := []string{"default.aws_access_key_id", "key_name_with_spaces", "k", "k2", strings.Repeat("x", MaxKeyNameLen)}
	var keys []string
	for _, e := range aws.Entries {
		keys = append(keys, e.KeyName)
	}
	if !reflect.DeepEqual(keys, wantKeys) {
		t.Fatalf("keys = %v, want %v", keys, wantKeys)
	}
	if aws.Entries[2].Fingerprint != "" || aws.Entries[3].Fingerprint != "" {
		t.Fatalf("malformed fingerprints must be dropped: %+v", aws.Entries)
	}
	if len(files[1].Entries) != MaxEntriesPerFile {
		t.Fatalf("entries not capped: %d", len(files[1].Entries))
	}

	facts := BuildFacts("ssh", "host-a", mode, files, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), smuggled) {
		t.Fatal("smuggled value reached a fact")
	}
	for _, f := range facts {
		if err := core.ValidateEvidence(f.Data); err != nil {
			t.Fatalf("fact %s: %v", f.Key, err)
		}
	}
}

func TestBuildFactsMetadata(t *testing.T) {
	collected := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rec := FileRecord{
		Path: "/home/u/.claude.json", Class: ClassClaudeConfig, HomeUser: "u", Mode: "0644", UID: 1000, GID: 1000,
		Size: 10, MTimeUnix: collected.Add(-48 * time.Hour).Unix(),
		Parents: []DirInfo{{Path: "/home/u", Mode: "0755", UID: 1000, GID: 1000}},
		Entries: []Entry{
			{KeyName: "primaryApiKey", Line: 3, Status: StatusInline, ValueKind: ValueSK, Fingerprint: "sha256:0123456789abcdef"},
			{KeyName: "mcpServers.x.env.API_TOKEN", Line: 9, Status: StatusRef},
		},
	}
	facts := BuildFacts("secrets.scanner", "t1", "fixture", []FileRecord{rec, rec}, collected)
	if len(facts) != 1 {
		t.Fatalf("duplicate path must collapse, got %d facts", len(facts))
	}
	d := facts[0].Data
	if facts[0].Kind != FactKindCredentialFile || d["estimated_age_days"] != 2 || d["world_accessible"] != true || d["inline_count"] != 1 || d["ref_count"] != 1 {
		t.Fatalf("fact data: %+v", d)
	}
	entries, ok := d["entries"].([]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("entries: %#v", d["entries"])
	}
	first := entries[0].(map[string]any)
	if first["secret_kind"] != kindAIAPIKey || first["fingerprint"] != "sha256:0123456789abcdef" {
		t.Fatalf("entry: %+v", first)
	}
	if err := core.ValidateEvidence(d); err != nil {
		t.Fatal(err)
	}
	rec.Parents[0].Mode = "0750"
	if rec.WorldAccessible() {
		t.Fatal("o-x parent must block world access")
	}
}

// Whoever can write to a directory on the way to a file can put another one in its place.
func TestPathIsFixed(t *testing.T) {
	root := func(path, mode string) DirInfo { return DirInfo{Path: path, Mode: mode} }
	for name, c := range map[string]struct {
		parents []DirInfo
		fixed   bool
	}{
		"nothing known":                {nil, false},
		"all of root":                  {[]DirInfo{root("/srv", "0755"), root("/srv/shop", "0750")}, true},
		"from the top of a file scan":  {[]DirInfo{root("", "0755"), root("/srv", "0755")}, true},
		"of an account":                {[]DirInfo{root("/srv", "0755"), {Path: "/srv/shop", Mode: "0755", UID: 1000}}, false},
		"below one of an account":      {[]DirInfo{{Path: "/home/u", Mode: "0755", UID: 1000}, root("/home/u/shop", "0755")}, false},
		"open to a group":              {[]DirInfo{root("/srv", "0775"), root("/srv/shop", "0755")}, false},
		"open to all, as /tmp":         {[]DirInfo{root("/tmp", "0777"), root("/tmp/shop", "0755")}, false},
		"begins below other directory": {[]DirInfo{root("/opt/shop", "0755")}, false},
	} {
		if got := (FileRecord{Parents: c.parents}).PathIsFixed(); got != c.fixed {
			t.Errorf("%s: %v", name, got)
		}
	}
}
