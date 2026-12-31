package secrets_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

func appFact(collector string, f credfile.FileRecord, more map[string]any) core.Fact {
	f.Class = credfile.AppFileClass(f.Path)
	data := credfile.AppFileData(f, credNow)
	for k, v := range more {
		data[k] = v
	}
	return core.NewFact(collector, "h", credfile.FactKindAppFile, f.Path, data)
}

// appFindings lists the findings as "rule path keys severity".
func appFindings(t *testing.T, facts ...core.Fact) string {
	t.Helper()
	var out []string
	for _, f := range evaluateSecrets(t, facts, nil) {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("%s: %v", f.RuleID, err)
		}
		out = append(out, fmt.Sprintf("%s %s %s %s", strings.TrimPrefix(f.RuleID, "secrets."), f.Asset.Name, strings.Join(toStrings(f.Evidence["keys"]), "+"), f.Severity))
	}
	return strings.Join(out, "; ")
}

// A secret in a file that only its owner and the programs that need it can read is how software runs.
func TestApplicationFiles(t *testing.T) {
	password := credfile.Entry{KeyName: "DB_PASSWORD", Line: 3, Status: credfile.StatusInline, ValueKind: credfile.ValueOther}
	stripe := credfile.Entry{KeyName: "STRIPE_KEY", Line: 5, Status: credfile.StatusInline, ValueKind: credfile.ValueSK}
	reference := credfile.Entry{KeyName: "DB_PASSWORD", Line: 3, Status: credfile.StatusRef}
	entry := func(name, value string) []credfile.Entry {
		return []credfile.Entry{{KeyName: name, Line: 3, Status: credfile.StatusInline, ValueKind: credfile.ValueOther, Fingerprint: credfile.Fingerprint([]byte(value))}}
	}
	open := []credfile.DirInfo{{Path: "/srv", Mode: "0755"}, {Path: "/srv/shop", Mode: "0755"}}
	closed := []credfile.DirInfo{{Path: "/srv", Mode: "0755"}, {Path: "/srv/shop", Mode: "0750"}}
	site := func(public bool) map[string]any {
		return map[string]any{"websites": []map[string]any{{"url": "http://shop.example.com/.env", "public": public}}}
	}
	for name, c := range map[string]struct {
		file credfile.FileRecord
		more map[string]any
		want string
	}{
		".env closed":              {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0640", Parents: open, Closed: true}},
		".env in a closed place":   {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0644", Parents: closed, Closed: true}},
		".env open":                {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0644", Parents: open, Entries: []credfile.Entry{password}}, want: "static_env_token .env DB_PASSWORD MEDIUM"},
		".env with a key to money": {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0644", Parents: open, Entries: []credfile.Entry{password, stripe}}, want: "static_env_token .env DB_PASSWORD+STRIPE_KEY HIGH"},
		".env without secrets":     {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0644", Parents: open, Entries: []credfile.Entry{reference}}},
		".env with a key for all":  {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0644", Parents: open, Entries: entry("NEXT_PUBLIC_MAPS_API_KEY", "x")}},
		".env with a key of none":  {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0644", Parents: open, Entries: entry("OPENAI_API_KEY", "not-needed")}},
		".env with a weak secret":  {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0644", Parents: open, Entries: entry("LITELLM_MASTER_KEY", "dummy")}, want: "static_env_token .env LITELLM_MASTER_KEY MEDIUM"},
		"sample":                   {file: credfile.FileRecord{Path: "/srv/shop/.env.example", Mode: "0644", Parents: open, Entries: []credfile.Entry{password}}},
		"Compose file closed":      {file: credfile.FileRecord{Path: "/srv/shop/compose.yml", Mode: "0600", Parents: open, Closed: true}},
		"Compose file open":        {file: credfile.FileRecord{Path: "/srv/shop/compose.yml", Mode: "0644", Parents: open, Entries: []credfile.Entry{password}}, want: "plaintext_compose_credential compose.yml DB_PASSWORD HIGH"},
		"Compose file, references": {file: credfile.FileRecord{Path: "/srv/shop/compose.yml", Mode: "0644", Parents: open, Entries: []credfile.Entry{reference}}},
		"tracked by git": {
			file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0600", Parents: open, Repo: "/srv/shop", Entries: []credfile.Entry{password}}, want: "in_git .env DB_PASSWORD HIGH",
		},
		"another version in git": {
			file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0600", Parents: open, Repo: "/srv/shop", RepoDiffers: true, Entries: []credfile.Entry{password}}, want: "in_git .env DB_PASSWORD MEDIUM",
		},
		"Compose file of a repository":  {file: credfile.FileRecord{Path: "shop/compose.yml", Mode: "0644", Entries: []credfile.Entry{password}}, more: map[string]any{"in_repository": true}, want: "in_git compose.yml DB_PASSWORD HIGH"},
		".env beside a repository":      {file: credfile.FileRecord{Path: "shop/.env", Mode: "0644", Entries: []credfile.Entry{password}}, more: map[string]any{"in_repository": true}},
		"on a website":                  {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0640", Parents: open, Closed: true}, more: site(true), want: "on_website .env  CRITICAL"},
		"on a website of the host only": {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0640", Parents: open, Closed: true}, more: site(false), want: "on_website .env  HIGH"},
		"on a website, no secrets":      {file: credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0644", Parents: open}, more: site(true)},
	} {
		if got := appFindings(t, appFact("ssh", c.file, c.more)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Two collectors can read the same file. The one of the running system knows who needs it.
func TestApplicationFileReadTwice(t *testing.T) {
	entry := func(name string, line int) credfile.Entry {
		return credfile.Entry{KeyName: name, Line: line, Status: credfile.StatusInline, ValueKind: credfile.ValueOther}
	}
	host := credfile.FileRecord{Path: "/srv/shop/compose.yml", Mode: "0644", Group: "deploy", Entries: []credfile.Entry{entry("services.db.environment.POSTGRES_PASSWORD", 6), entry("requirepass", 9)}}
	scan := credfile.FileRecord{Path: "/srv/shop/compose.yml", Mode: "0644", Entries: []credfile.Entry{entry("POSTGRES_PASSWORD", 6)}}
	for _, facts := range [][]core.Fact{{appFact("ssh", host, nil), appFact("scan", scan, nil)}, {appFact("scan", scan, nil), appFact("ssh", host, nil)}} {
		got := evaluateSecrets(t, facts, nil)
		if len(got) != 1 {
			t.Fatalf("findings %+v", got)
		}
		ev := got[0].Evidence
		if read := fmt.Sprintf("%v %v %v", ev["lines"], ev["item_names"], ev["group_name"]); read != "[6 9] [POSTGRES_PASSWORD requirepass] deploy" {
			t.Errorf("evidence %s", read)
		}
	}
}

// The .env file has to leave the repository before passwords move into it.
func TestEnvFileOfTheSameRepository(t *testing.T) {
	password := []credfile.Entry{{KeyName: "DB_PASSWORD", Line: 3, Status: credfile.StatusInline, ValueKind: credfile.ValueOther}}
	compose := appFact("ssh", credfile.FileRecord{Path: "/srv/shop/compose.yml", Mode: "0600", Repo: "/srv/shop", Entries: password}, nil)
	for repo, want := range map[string]any{"/srv/shop": true, "": nil} {
		env := appFact("ssh", credfile.FileRecord{Path: "/srv/shop/.env", Mode: "0600", Repo: repo, Entries: password}, nil)
		for _, f := range evaluateSecrets(t, []core.Fact{compose, env}, nil) {
			if f.Asset.Name == "compose.yml" && f.Evidence["env_file_in_git"] != want {
				t.Errorf("repository %q: env_file_in_git = %v", repo, f.Evidence["env_file_in_git"])
			}
		}
	}
}

func TestDefaultPasswords(t *testing.T) {
	box := func(more map[string]any) core.Fact {
		data := map[string]any{"name": "shop-db-1", "image": "postgres:16", "env_names": []string{"POSTGRES_PASSWORD"}}
		for k, v := range more {
			data[k] = v
		}
		return core.NewFact("ssh", "h", "container.runtime", "shop-db-1", data)
	}
	known := []string{"POSTGRES_PASSWORD"}
	for name, c := range map[string]struct {
		more map[string]any
		want string
	}{
		"own password":  {},
		"inside only":   {map[string]any{"known_value_names": known}, "default_password shop-db-1 POSTGRES_PASSWORD MEDIUM"},
		"loopback port": {map[string]any{"known_value_names": known, "ports": []string{"127.0.0.1:5432->5432/tcp"}}, "default_password shop-db-1 POSTGRES_PASSWORD MEDIUM"},
		"open port":     {map[string]any{"known_value_names": known, "ports": []string{"0.0.0.0:5432->5432/tcp"}}, "default_password shop-db-1 POSTGRES_PASSWORD HIGH"},
	} {
		if got := appFindings(t, box(c.more)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if f := evaluateSecrets(t, []core.Fact{box(map[string]any{"known_value_names": known})}, nil)[0]; f.RuleID != secrets.RuleDefaultPassword || f.Remediation.TemplateID != "ZT-01/default-password" {
		t.Errorf("finding %+v", f)
	}
}
