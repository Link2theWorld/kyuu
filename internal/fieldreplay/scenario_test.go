package fieldreplay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// setVariants holds attacks that mix with ordinary requests. They are counted apart from the reported ones.
	setVariants = "variants"
	// setNotices holds what the owner hears about although nobody is blocked for it.
	setNotices = "notices"

	logAccess = "access"
	logSSH    = "ssh"

	defaultHost = "app.example.test"
	logHost     = "edge-01" // writes the sshd log
	defaultUA   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)

// scenario is one replayable behaviour. Benign scenarios must not raise an event at or above HIGH.
type scenario struct {
	ID        string `yaml:"id"`
	Set       string `yaml:"-"`         // the file it comes from, without the extension
	Behaviour int    `yaml:"behaviour"` // row number in the field report's behaviour table, for a reported attack
	Title     string `yaml:"title"`
	Source    string `yaml:"source"`
	Benign    bool   `yaml:"benign"`
	Expect    expect `yaml:"expect"`
	Steps     []step `yaml:"steps"`
	// Snapshot is what `kyuu forensics capture` collects on a host after the behaviour. It replaces Steps.
	Snapshot *snapshot `yaml:"snapshot"`
}

// reported tells an attack from the field reports.
func (s scenario) reported() bool { return !s.Benign && s.Set != setVariants && s.Set != setNotices }

// snapshot holds collector records, one per line, with " | " in place of the tab between fields.
type snapshot struct {
	Processes   []string `yaml:"processes"`
	Sockets     []string `yaml:"sockets"`
	Persistence []string `yaml:"persistence"`
	Files       []string `yaml:"files"`
}

type expect struct {
	Signals     []string `yaml:"signals"` // every listed signal, or rule ID for a snapshot, must appear
	MinSeverity string   `yaml:"min_severity"`
	Notices     []string `yaml:"notices"` // the rules of the notices that must appear
	Ask         bool     `yaml:"ask"`     // whether KYUU asks a person instead of blocking the source
}

// step renders Repeat rounds over Paths (access) or one line per round (SSH). In paths, users and access-log
// addresses {n} is a running number, {x} its last hexadecimal digit and {hex} a running digest. In access-log addresses {r}
// is the round.
type step struct {
	Log      string   `yaml:"log"`
	Gap      string   `yaml:"gap"`   // pause before the step
	Every    string   `yaml:"every"` // interval between lines
	Repeat   int      `yaml:"repeat"`
	IP       string   `yaml:"ip"`
	Host     string   `yaml:"host"`
	Hosts    []string `yaml:"hosts"` // cycled within the step
	Method   string   `yaml:"method"`
	Methods  []string `yaml:"methods"` // cycled within the step
	Paths    []string `yaml:"paths"`
	Statuses []int    `yaml:"statuses"` // cycled within the step
	Sizes    []int    `yaml:"sizes"`    // of the answers, cycled within the step
	Referer  string   `yaml:"referer"`
	UA       string   `yaml:"ua"`
	Kind     string   `yaml:"kind"` // SSH line kind
	User     string   `yaml:"user"` // of SSH, or the name that signed in to the web server
	Head     string   `yaml:"head"` // what the web server logs before the time, "{ip} - {user}" if empty
}

type rendered struct {
	access, ssh string
}

func loadScenarios(t *testing.T) []scenario {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no scenario files: %v", err)
	}
	sort.Strings(files)
	var out []scenario
	seen := make(map[string]bool)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		var batch []scenario
		if err := dec.Decode(&batch); err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("%s: %v", f, err)
		}
		for _, s := range batch {
			if s.ID == "" || seen[s.ID] {
				t.Fatalf("%s: missing or duplicate id %q", f, s.ID)
			}
			seen[s.ID] = true
			s.Set = strings.TrimSuffix(filepath.Base(f), ".yaml")
			if s.reported() != (s.Behaviour != 0) {
				t.Fatalf("%s: %s: only a reported attack carries a behaviour number", f, s.ID)
			}
			if (s.Snapshot != nil) == (len(s.Steps) > 0) {
				t.Fatalf("%s: %s needs either steps or a snapshot", f, s.ID)
			}
			if noticed := s.Set == setNotices; noticed && len(s.Expect.Notices) == 0 || s.Benign && len(s.Expect.Notices) > 0 {
				t.Fatalf("%s: %s: expect.notices belongs to every scenario of %s.yaml, and to no benign one", f, s.ID, setNotices)
			} else if !noticed && !s.Benign && (len(s.Expect.Signals) == 0 || !core.RiskLevel(s.Expect.MinSeverity).Valid()) {
				t.Fatalf("%s: %s needs expect.signals and a valid expect.min_severity", f, s.ID)
			}
			out = append(out, s)
		}
	}
	return out
}

func duration(t *testing.T, raw string, fallback time.Duration) time.Duration {
	t.Helper()
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		t.Fatalf("bad duration %q: %v", raw, err)
	}
	return d
}

func expand(tpl string, n int) string {
	sum := sha256.Sum256([]byte("fieldreplay" + strconv.Itoa(n)))
	return strings.NewReplacer("{n}", strconv.Itoa(n), "{x}", strconv.FormatInt(int64(n%16), 16), "{hex}", hex.EncodeToString(sum[:6])).Replace(tpl)
}

// render turns a scenario into a combined-format access log and an sshd log.
func render(t *testing.T, s scenario) rendered {
	t.Helper()
	docRanges := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("10.0.0.0/8"), // a proxy in front of the server
	}
	documented := func(raw string) bool {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return false
		}
		for _, p := range docRanges {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	now := time.Date(2026, 4, 15, 9, 0, 0, 0, time.UTC)
	var access, ssh strings.Builder
	line := 0
	for i, st := range s.Steps {
		if !documented(expand(strings.ReplaceAll(st.IP, "{r}", "0"), line)) {
			t.Fatalf("%s step %d: ip %q is not a documentation address", s.ID, i, st.IP)
		}
		head := st.Head
		if head == "" {
			head = "{ip} - {user}"
		}
		for _, word := range strings.FieldsFunc(head, func(r rune) bool { return r == ' ' || r == ',' }) {
			if _, err := netip.ParseAddr(word); err == nil && !documented(word) {
				t.Fatalf("%s step %d: %q is not a documentation address", s.ID, i, word)
			}
		}
		now = now.Add(duration(t, st.Gap, 0))
		every := duration(t, st.Every, time.Second)
		sent := 0
		for r := 0; r < max(st.Repeat, 1); r++ {
			switch st.Log {
			case logAccess:
				for _, p := range st.Paths {
					status, size := 200, 512
					if len(st.Statuses) > 0 {
						status = st.Statuses[sent%len(st.Statuses)]
					}
					if len(st.Sizes) > 0 {
						size = st.Sizes[sent%len(st.Sizes)]
					}
					method, host, ua, referer := st.Method, st.Host, st.UA, st.Referer
					if len(st.Methods) > 0 {
						method = st.Methods[sent%len(st.Methods)]
					}
					if len(st.Hosts) > 0 {
						host = st.Hosts[sent%len(st.Hosts)]
					}
					if referer == "" {
						referer = "-"
					}
					if method == "" {
						method = "GET"
					}
					if host == "" {
						host = defaultHost
					}
					if ua == "" {
						ua = defaultUA
					}
					user := "-"
					if st.User != "" {
						user = expand(st.User, line)
					}
					ip := expand(strings.ReplaceAll(st.IP, "{r}", strconv.Itoa(r)), line)
					fmt.Fprintf(&access, "%s [%s] \"%s %s HTTP/1.1\" %d %d \"%s\" \"%s\" host=%s\n",
						strings.NewReplacer("{ip}", ip, "{user}", user).Replace(head), now.Format("02/Jan/2006:15:04:05 -0700"), method, expand(p, line), status, size, referer, ua, host)
					line++
					sent++
					now = now.Add(every)
				}
			case logSSH:
				fmt.Fprintf(&ssh, "%s %s sshd[%d]: %s\n", now.Format(time.RFC3339), logHost, 2000+line, sshLine(t, s.ID, st, line))
				line++
				now = now.Add(every)
			default:
				t.Fatalf("%s step %d: unknown log %q", s.ID, i, st.Log)
			}
		}
	}
	return rendered{access: access.String(), ssh: ssh.String()}
}

func sshLine(t *testing.T, id string, st step, n int) string {
	t.Helper()
	user, port := expand(st.User, n), 40000+n
	switch st.Kind {
	case "failed_password":
		return fmt.Sprintf("Failed password for %s from %s port %d ssh2", user, st.IP, port)
	case "failed_publickey":
		return fmt.Sprintf("Failed publickey for %s from %s port %d ssh2: ED25519 SHA256:%s", user, st.IP, port, expand("{hex}", n))
	case "invalid_user":
		return fmt.Sprintf("Failed password for invalid user %s from %s port %d ssh2", user, st.IP, port)
	case "accepted_password":
		return fmt.Sprintf("Accepted password for %s from %s port %d ssh2", user, st.IP, port)
	case "accepted_publickey":
		return fmt.Sprintf("Accepted publickey for %s from %s port %d ssh2: ED25519 SHA256:%s", user, st.IP, port, expand("{hex}", n))
	}
	t.Fatalf("%s: unknown ssh kind %q", id, st.Kind)
	return ""
}
