package collectors

import (
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/scripts"
)

// An argument of a command can be a password. Read here or by the collector on another host, a rule has the same
// commands, without them.
func TestSudoCommands(t *testing.T) {
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	for rule, want := range map[string][]string{
		"deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop, /usr/sbin/service shop reload # the site, hunter2": {"/usr/bin/systemctl restart shop", "/usr/sbin/service shop reload"},
		"backup ALL=(root) NOPASSWD: /usr/bin/mysqldump -uroot -phunter2 shop,/usr/bin/id":                               {"/usr/bin/mysqldump ...", "/usr/bin/id"},
		`backup ALL=(root) NOPASSWD: /usr/bin/x --password hunter2 -a "hunter2" --key\=hunter2 a\,hunter2`:               {"/usr/bin/x --password ... --key ..."},
		"backup ALL=(root) NOPASSWD: /usr/bin/x hunter2, \\\n  /usr/bin/y hunter2":                                       {"/usr/bin/x ...", "/usr/bin/y ..."},
		"kyuu-ro ALL=(root) NOPASSWD: /usr/local/bin/kyuu-readonly-collect.sh --read-protected":                          {"/usr/local/bin/kyuu-readonly-collect.sh --read-protected"},
		`shop ALL=(root) NOPASSWD: /usr/bin/x "", /usr/bin/y *`:                                                          {`/usr/bin/x ""`, "/usr/bin/y *"},
		"# hunter2 \\\nshop ALL=(shop, root, backup) NOPASSWD: /usr/bin/x \\\nhunter2":                                   {"/usr/bin/x ..."},
		"%admin ALL=(ALL : ALL) NOPASSWD:ALL #hunter2":                                                                   {"ALL"},
		"ops ALL=(ALL:ALL) NOPASSWD: SETENV: ALL, !/bin/su":                                                              {"ALL", "!/bin/su"},
	} {
		cmd := shtest.Command(t.Context(), t, "sh", definitions+"\nsudoers_rules /dev/stdin")
		cmd.Stdin = strings.NewReader(rule + "\n")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"file": rule, "collector": string(out)} {
			got := ParseSudoersSection(text, "")
			if len(got) != 1 || !got[0].AsRoot || !got[0].NoPasswd || !slices.Equal(got[0].Commands, want) {
				t.Errorf("%s, %q: %+v, want %q", name, rule, got, want)
			}
		}
	}
}
