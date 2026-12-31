package target_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/scripts"
)

// decoyHost is a directory that stands for a server with honeypots.
type decoyHost struct{ dir, list, logs string }

func newDecoyHost(t *testing.T) decoyHost {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := decoyHost{dir: dir, list: filepath.Join(dir, "etc", "decoy-logs"), logs: filepath.Join(dir, "logs")}
	for _, d := range []string{filepath.Dir(h.list), h.logs} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.write(t, h.list, "# honeypots\n\n"+h.logs+"/*.jsonl\n")
	return h
}

func (h decoyHost) write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (h decoyHost) script() string {
	return strings.NewReplacer(
		`DECOY_LIST="/etc/kyuu/decoy-logs"`, `DECOY_LIST="`+h.list+`"`,
		"DECOY_OWNER=0", "DECOY_OWNER="+strconv.Itoa(os.Getuid()),
		"DECOY_FILE_BYTES=31457280", "DECOY_FILE_BYTES=4000",
	).Replace(scripts.Look)
}

// read runs the real script on the directory. The account of the test takes the place of root.
func (h decoyHost) read(t *testing.T, shell string) (core.HoneypotReading, error) {
	t.Helper()
	script := h.script()
	col := target.NewEphemeralSSHCollector(nil)
	col.Runner = target.SSHRunnerFunc(func(ctx context.Context, _ target.SSHExecRequest) (target.SSHExecResult, error) {
		cmd := shtest.Command(ctx, t, shell, script)
		cmd.Args = append(cmd.Args, "decoys")
		out, err := cmd.Output()
		return target.SSHExecResult{Stdout: string(out)}, err
	})
	return col.Decoys(context.Background(), core.TargetConfig{ID: "pot-1", Type: core.TargetTypeSSH, Host: "192.0.2.1"})
}

// raw returns what the script itself printed, before the Go side drops anything.
func (h decoyHost) raw(t *testing.T, shell string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := shtest.Command(ctx, t, shell, h.script())
	cmd.Args = append(cmd.Args, "decoys")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("look script: %v", err)
	}
	return string(out)
}

func eachShell(t *testing.T, test func(t *testing.T, shell string)) {
	for _, name := range []string{"sh", "dash", "bash"} {
		shell, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		t.Run(name, func(t *testing.T) { test(t, shell) })
	}
}

// Attackers write the records. None of them can name another source, or change the output.
func TestDecoysReadRecordsThatAttackersWrote(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	at := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339) }
	eachShell(t, func(t *testing.T, shell string) {
		h := newDecoyHost(t)
		h.write(t, filepath.Join(h.logs, "web.jsonl"), strings.Join([]string{
			// A body with a record in it, and a header with the names that count at the top level.
			`{"ts":"` + at(2*time.Minute) + `","headers":{"ip":"203.0.113.9","tags":["nested"]},"body":"\\\",\"ip\":\"203.0.113.8\",\"x\":\"","ip":"198.51.100.7","port":443,"method":"GET","path":"/v1/models?a=1","tags":["models","mcp"]}`,
			`{"ts": "` + at(time.Minute) + `", "ip": "198.51.100.7", "port": 80, "method": "GET|POST", "path": "/a|b\nrow|1\u0007` + "\x07" + `===KYUU_LOOK_END===` + strings.Repeat("x", 200) + `", "tags": ["x|y z"]}`,
			`{"ts":"` + at(time.Minute) + `","ip":"198.51.100.7","method":"GET","path":"/v1/models?a=2"}`,
			`{"ts":"` + at(48*time.Hour) + `","ip":"198.51.100.200","path":"/old"}`,
			`{"ts":"` + at(time.Minute) + `","ip":"198.51.100.300","path":"/"}`,
			`{"ts":"` + at(time.Minute) + `","ip":"evil|row|1","path":"/"}`,
			`{"ts":"` + at(time.Minute) + `","ip":"198.51.100.201"}{"ip":"198.51.100.202"}`,
			`{"ts":"` + at(time.Minute) + `","user":{"ip":"198.51.100.203"}}`,
			`#cut`, `===KYUU_LOOK_END===`, `row|198.51.100.204|1`,
		}, "\n")+"\n")
		h.write(t, filepath.Join(h.logs, "ssh.jsonl"), fmt.Sprintf(
			`{"timestamp":%d,"src_ip":"2001:DB8::5","dst_port":22,"eventid":"login.failed"}`+"\n"+`{"time":%d,"remote_addr":"[2001:db8::5]:4711","local_port":22,"event":"login.failed"}`,
			now.Add(-time.Minute).UnixMilli(), now.Unix()))
		r, err := h.read(t, shell)
		if err != nil {
			t.Fatal(err)
		}
		if r.Records != 5 || r.Sources != 2 || r.Cut || len(r.Attackers) != 2 {
			t.Fatalf("got %+v", r)
		}
		web, ssh := r.Attackers[0], r.Attackers[1]
		if web.Address != "198.51.100.7" || web.Count != 3 || !reflect.DeepEqual(web.Ports, []int{80, 443}) || !reflect.DeepEqual(web.Names, []string{"models", "mcp", "x_y_z"}) {
			t.Errorf("web source = %+v", web)
		}
		if !web.First.Equal(now.Add(-2*time.Minute)) || !web.Last.Equal(now.Add(-time.Minute)) {
			t.Errorf("web source came from %s to %s", web.First, web.Last)
		}
		if len(web.Samples) != 2 || web.Samples[0] != "GET /v1/models?a=1" || !strings.HasPrefix(web.Samples[1], `GET_POST /a_b\nrow_1`) || len(web.Samples[1]) != 120 {
			t.Errorf("web samples = %q", web.Samples)
		}
		if ssh.Address != "2001:db8::5" || ssh.Count != 2 || !reflect.DeepEqual(ssh.Names, []string{"login.failed"}) {
			t.Errorf("ssh source = %+v", ssh)
		}
	})

	t.Run("fake keys and their uses", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		at := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339) }
		eachShell(t, func(t *testing.T, shell string) {
			h := newDecoyHost(t)
			h.write(t, filepath.Join(h.logs, "web.jsonl"), strings.Join([]string{
				`{"ts":"` + at(2*time.Hour) + `","ip":"198.51.100.7","port":80,"path":"/a"}`,
				`{"ts":"` + at(time.Hour) + `","ip":"198.51.100.7","port":443,"path":"/b"}`,
			}, "\n")+"\n")

			// A list without the new lines keeps the old answer and leaves Keys and Uses nil.
			before, err := h.read(t, shell)
			if err != nil {
				t.Fatal(err)
			}
			beforeRaw := h.raw(t, shell)
			if before.Keys != nil || before.Uses != nil || before.Records != 2 || len(before.Attackers) != 1 {
				t.Fatalf("list without new lines: %+v", before)
			}
			if strings.Contains(beforeRaw, "keys_") || strings.Contains(beforeRaw, "uses_") || strings.Contains(beforeRaw, "columns|user|") {
				t.Errorf("list without new lines printed new fields:\n%s", beforeRaw)
			}

			keyDir := filepath.Join(h.dir, "key lists")
			useDir := filepath.Join(h.dir, "listener logs")
			for _, d := range []string{keyDir, useDir} {
				if err := os.Mkdir(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			keyFile := filepath.Join(keyDir, "given.jsonl")
			h.write(t, keyFile, strings.Join([]string{
				`{"ts":"` + at(48*time.Hour) + `","key":"SECRET-OLD-KEY-aaaa1111"}`,
				`{"timestamp":"` + at(3*time.Hour) + `","canary":"SECRET-CANARY-bbbb2222"}`,
				`{"time":` + strconv.FormatInt(now.Add(-time.Hour).Unix(), 10) + `,"id":424242}`,
				`{"@timestamp":"` + at(30*time.Minute) + `","token":"SECRET-TOKEN-cccc3333"}`,
				`{"ts":"` + at(20*time.Minute) + `","nested":{"key":"SECRET-NESTED-dddd4444"},"id":""}`,
				`{"ts":"` + at(10*time.Minute) + `","note":"no key here"}`,
				`{"key":"SECRET-NOTIME-eeee5555"}`,
			}, "\n")+"\n")
			// Given counts keys of every day, so a keys file unchanged since last week is still read whole.
			oldTime := now.Add(-7 * 24 * time.Hour)
			if err := os.Chtimes(keyFile, oldTime, oldTime); err != nil {
				t.Fatal(err)
			}
			linkedTarget := filepath.Join(h.dir, "real-keys.jsonl")
			h.write(t, linkedTarget, `{"ts":"`+at(time.Minute)+`","key":"SECRET-LINKED-ffff6666"}`+"\n")
			linkedKey := filepath.Join(keyDir, "linked.jsonl")
			if err := os.Symlink(linkedTarget, linkedKey); err != nil {
				t.Fatal(err)
			}

			tagSecret := "TAG-VALUE-SECRET-abc123"
			useLines := []string{
				`{"ts":"` + at(3*time.Hour) + `","ip":"203.0.113.50","tag":"` + tagSecret + `","chan":"smtp","port":25}`,
				`{"ts":"` + at(150*time.Minute) + `","ip":"203.0.113.50","tag":"` + tagSecret + `","chan":"smtp","dst_port":587}`,
				`{"ts":"` + at(2*time.Hour) + `","ip":"203.0.113.50","canary":"CANARY-SECRET-bbb999","service":"postgres","protocol":"not_this","port":5432}`,
				`{"ts":"` + at(90*time.Minute) + `","ip":"203.0.113.50","token":"TOKEN-SECRET-ccc888","chan":"third"}`,
				`{"ts":"` + at(time.Hour) + `","ip":"203.0.113.50","key":"USED-KEY-SECRET-ddd777","chan":"fourth"}`,
				`{"ts":"` + at(50*time.Minute) + `","ip":"203.0.113.50","initiator_pub":"PUB-SECRET-eee666","chan":"fifth"}`,
				`{"time":` + strconv.FormatInt(now.Add(-40*time.Minute).Unix(), 10) + `,"src_ip":"2001:DB8::55","initiator_pub":"PUB-SECRET-bbb555","local_port":22,"event":"login","kind":"not_kind"}`,
				// Tags that are not a top-level tag, or no tag at all, are not a use.
				`{"ts":"` + at(20*time.Minute) + `","ip":"203.0.113.99","meta":{"tag":"NESTED-TAG-SECRET-999"},"chan":"smtp"}`,
				`{"ts":"` + at(20*time.Minute) + `","ip":"203.0.113.98","body":"{\"tag\":\"BODY-TAG-SECRET-888\"}"}`,
				`{"ts":"` + at(20*time.Minute) + `","ip":"203.0.113.96","event":"connect","port":587}`,
				`{"ts":"` + at(20*time.Minute) + `","ip":"203.0.113.95","tag":"","chan":"smtp"}`,
				`{"ts":"` + at(48*time.Hour) + `","ip":"203.0.113.94","tag":"OLD-USE-TAG-SECRET-777","chan":"smtp"}`,
				`{"ts":"` + at(20*time.Minute) + `","ip":"127.0.0.1","tag":"LOOP-TAG-SECRET-666","chan":"smtp"}`,
				`{"ts":"` + at(20*time.Minute) + `","ip":"0.0.0.0","tag":"ANY-TAG-SECRET-555","chan":"smtp"}`,
			}
			for i := 0; i < 100; i++ {
				useLines = append(useLines, fmt.Sprintf(`{"ts":%q,"ip":"203.0.113.%d","msg":"ordinary traffic","port":5432}`, at(15*time.Minute), 120+i))
			}
			h.write(t, filepath.Join(useDir, "l1.jsonl"), strings.Join(useLines, "\n")+"\n")
			h.write(t, h.list, "# honeypots\n"+h.logs+"/*.jsonl\nkeys   "+keyFile+"\nkeys\t"+linkedKey+"\nuses "+useDir+"/*.jsonl\n")

			r, err := h.read(t, shell)
			if err != nil {
				t.Fatal(err)
			}
			raw := h.raw(t, shell)
			if r.Keys == nil || r.Keys.Given != 4 || r.Keys.Day != 3 || !r.Keys.Last.Equal(now.Add(-30*time.Minute)) || r.Keys.Cut {
				t.Errorf("keys = %+v", r.Keys)
			}
			if r.Uses == nil || r.Uses.Records != 9 || r.Uses.Sources != 4 || r.Uses.Cut || len(r.Uses.By) != 2 {
				t.Fatalf("uses = %+v (all of r: %+v)", r.Uses, r)
			}
			a, b := r.Uses.By[0], r.Uses.By[1]
			if a.Address != "203.0.113.50" || a.Count != 6 || !a.First.Equal(now.Add(-3*time.Hour)) || !a.Last.Equal(now.Add(-50*time.Minute)) ||
				!reflect.DeepEqual(a.Ports, []int{25, 587, 5432}) || !reflect.DeepEqual(a.Names, []string{"smtp", "postgres", "third", "fourth"}) {
				t.Errorf("first use row = %+v", a)
			}
			if b.Address != "2001:db8::55" || b.Count != 1 || !b.First.Equal(now.Add(-40*time.Minute)) || !b.Last.Equal(now.Add(-40*time.Minute)) ||
				!reflect.DeepEqual(b.Ports, []int{22}) || !reflect.DeepEqual(b.Names, []string{"login"}) {
				t.Errorf("second use row = %+v", b)
			}
			// Attackers and uses never read each other's table, and keys/uses do not change the old summary.
			if r.Records != before.Records || r.Sources != before.Sources || !reflect.DeepEqual(r.Hours, before.Hours) || !reflect.DeepEqual(r.Attackers, before.Attackers) {
				t.Errorf("attackers changed by keys/uses: %+v, before %+v", r, before)
			}
			if !slices.Contains(r.Links, linkedKey) || !strings.Contains(raw, "unread|"+linkedKey+"|link\n") {
				t.Errorf("linked keys file not reported: links %v", r.Links)
			}
			for _, secret := range []string{
				"SECRET-OLD-KEY-aaaa1111", "SECRET-CANARY-bbbb2222", "SECRET-TOKEN-cccc3333", "SECRET-NESTED-dddd4444",
				"SECRET-NOTIME-eeee5555", "SECRET-LINKED-ffff6666", "USED-KEY-SECRET-ddd777", "CANARY-SECRET-bbb999",
				"TOKEN-SECRET-ccc888", "PUB-SECRET-eee666", "PUB-SECRET-bbb555", tagSecret,
				"NESTED-TAG-SECRET-999", "BODY-TAG-SECRET-888", "OLD-USE-TAG-SECRET-777", "LOOP-TAG-SECRET-666", "ANY-TAG-SECRET-555",
				"203.0.113.99", "203.0.113.98", "203.0.113.96", "203.0.113.95", "203.0.113.94",
			} {
				if strings.Contains(raw, secret) {
					t.Errorf("script output contains %q", secret)
				}
			}
		})
	})
}

// Of a long log, only the end is read.
func TestDecoysSayWhenALogWasCutOff(t *testing.T) {
	h := newDecoyHost(t)
	line := `{"ts":"` + time.Now().UTC().Add(-time.Minute).Format(time.RFC3339) + `","ip":"198.51.100.7","path":"/"}` + "\n"
	h.write(t, filepath.Join(h.logs, "web.jsonl"), strings.Repeat(line, 100))
	r, err := h.read(t, "/bin/sh")
	if err != nil || !r.Cut || r.Records == 0 || r.Records >= 100 {
		t.Errorf("got %+v, %v", r, err)
	}
}

// Whoever can change the list or a log could make root read any file.
// Somebody who took over a server can print anything. The audit of the other servers goes on.
func TestDecoysOfAServerThatLies(t *testing.T) {
	col := target.NewEphemeralSSHCollector(nil)
	read := func(from, last string) (core.HoneypotReading, error) {
		out := "===KYUU_LOOK:decoys===\nfrom|" + from + "\nrecords|600\nsources|600\nhours|" + strings.Repeat("1,", 23) + "1\nkeys_last|" + last + "\n" +
			strings.Repeat("others|198.51.100.7\n", 600) + "===KYUU_LOOK_END===\n"
		col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
			return target.SSHExecResult{Stdout: out}, nil
		})
		return col.Decoys(context.Background(), core.TargetConfig{ID: "pot-1", Type: core.TargetTypeSSH, Host: "192.0.2.1"})
	}
	const never = "9999-12-31T23:59:59-23:59"
	if _, err := read(never, ""); err == nil {
		t.Error("a year that JSON cannot hold passed")
	}
	r, err := read("2999-01-01T00:00:00Z", never)
	if err != nil || r.From.After(time.Now()) || !r.Keys.Last.IsZero() || len(r.Others) != 600 {
		t.Errorf("got from %v, last key %v, %d others, %v", r.From, r.Keys, len(r.Others), err)
	}
}

func TestDecoysFollowNoLinksAndNoListOfOthers(t *testing.T) {
	record := `{"ts":"` + time.Now().UTC().Format(time.RFC3339) + `","ip":"198.51.100.7","path":"/"}` + "\n"
	eachShell(t, func(t *testing.T, shell string) {
		h := newDecoyHost(t)
		secret := filepath.Join(h.dir, "secret")
		h.write(t, secret, record)
		if err := os.Symlink(secret, filepath.Join(h.logs, "x|no_list|.jsonl")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(h.logs, filepath.Join(h.dir, "other")); err != nil {
			t.Fatal(err)
		}
		h.write(t, filepath.Join(h.logs, "real.json"), record)
		h.write(t, h.list, h.logs+"/*.jsonl\n"+h.dir+"/other/real.json\n")
		r, err := h.read(t, shell)
		if err != nil || r.Records != 0 || len(r.Links) != 2 {
			t.Errorf("with links: %+v, %v", r, err)
		}

		h.write(t, h.list, h.logs+"/real.json\n")
		if r, err := h.read(t, shell); err != nil || r.Records != 1 {
			t.Errorf("with a good list: %+v, %v", r, err)
		}
		for _, c := range []struct {
			path string
			bad  os.FileMode
			good os.FileMode
		}{{h.list, 0o664, 0o644}, {filepath.Dir(h.list), 0o777, 0o755}} {
			if err := os.Chmod(c.path, c.bad); err != nil {
				t.Fatal(err)
			}
			if r, err := h.read(t, shell); err != nil || !r.Refused || r.Records != 0 {
				t.Errorf("%s with mode %o: %+v, %v", c.path, c.bad, r, err)
			}
			if err := os.Chmod(c.path, c.good); err != nil {
				t.Fatal(err)
			}
		}
		moved := h.list + ".real"
		if err := os.Rename(h.list, moved); err != nil {
			t.Fatal(err)
		}
		if _, err := h.read(t, shell); !errors.Is(err, target.ErrNoDecoyList) {
			t.Errorf("without a list: %v", err)
		}
		if err := os.Symlink(moved, h.list); err != nil {
			t.Fatal(err)
		}
		if r, err := h.read(t, shell); err != nil || !r.Refused {
			t.Errorf("with a link in place of the list: %+v, %v", r, err)
		}
	})
}
