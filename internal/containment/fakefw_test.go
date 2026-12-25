package containment

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A fakeServer is a server for tests of kyuu-enforce.sh. The test binary stands in for nft, iptables, ip6tables, sshd and
// the others in fakeTools when it is called by one of these names. The rules are in a file. A transaction of nft takes
// effect as a whole or not at all, and the lists have the form of nft 1.0.9 and iptables 1.8.10.
type fakeServer struct {
	dir   string
	shell string
	// ssh is the SSH_CLIENT of the session.
	ssh string
	// fault makes a tool fail, see fakeFault.
	fault string
}

var fakeTools = map[string]func(fw *fakeFirewall, args []string) error{
	"nft": fakeNFT, "iptables": fakeIPTables, "ip6tables": fakeIPTables, "iptables-restore": fakeRestore,
	"ip6tables-restore": fakeRestore, "sshd": fakeSSHD, "date": fakeDate, "ss": fakeSS, "journalctl": fakeJournal, "timeout": fakeTimeout,
	"flock": fakeFlock, "ipset": fakeIPSet, "sha256sum": fakeSum,
}

// fakeProgram returns the program that is linked under the names in fakeTools, and forgetProgram removes it when it was
// built for the tests.
var (
	fakeProgram   = os.Executable
	forgetProgram = func() {}
)

func TestMain(m *testing.M) {
	name := filepath.Base(os.Args[0])
	tool, ok := fakeTools[name]
	if !ok {
		code := m.Run()
		forgetProgram()
		os.Exit(code)
	}
	path := filepath.Join(os.Getenv("FAKE_DIR"), "firewall.json")
	fw := &fakeFirewall{tool: strings.TrimSuffix(name, "-restore")}
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, fw)
	}
	if err == nil {
		fault, match, _ := strings.Cut(os.Getenv("FAKE_FAULT"), ":")
		hit := fault != "" && strings.Contains(strings.Join(append([]string{name}, os.Args[1:]...), " "), match)
		if hit && fault == "fail" {
			err = fmt.Errorf("%s: failed as asked", name)
		} else {
			err = tool(fw, os.Args[1:])
		}
		if now, _ := json.Marshal(fw); err == nil && !bytes.Equal(now, raw) && !(hit && fault == "ignored") {
			if err = os.WriteFile(path+".new", now, 0o600); err == nil {
				err = os.Rename(path+".new", path)
			}
		}
		if err == nil && hit && fault == "answer_lost" {
			err = fmt.Errorf("%s: killed", name)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// fakeFirewall is what the kernel of a fakeServer holds.
type fakeFirewall struct {
	Now    int64
	Handle int
	SSH    []int
	// Tables are the nftables tables by family and name.
	Tables map[string]*fakeTable
	// Chains are the iptables chains by tool, and those of its table mangle by "iptables mangle".
	Chains map[string][]*fakeChain
	// IPSets are the ends of the elements of each ipset.
	IPSets map[string]map[string]int64
	Logins []fakeLogin

	tool string
}

// fakeLogin is a connection to sshd. By is how the login was made, or nothing when there was none.
type fakeLogin struct {
	Peer, Account, By string
	At                int64
	Open              bool
	// To is the local address, or that of sshd when it is not set.
	To string
	// Title is that of its process, or the one of a login when it is not set.
	Title string
	// Program is what ss says about its processes when they are not those of sshd.
	Program string
}

func (l fakeLogin) port(i int) int { return 50000 + i }

type fakeTable struct {
	Sets   []*fakeSet
	Chains []*fakeChain
}

type fakeSet struct {
	Name, Spec string
	Handle     int
	Until      map[string]int64
}

type fakeChain struct {
	Name, Spec string
	Handle     int
	Rules      []fakeRule
}

type fakeRule struct {
	Handle int
	Text   string
}

func named[T any](list []*T, name string, of func(*T) string) *T {
	for _, v := range list {
		if of(v) == name {
			return v
		}
	}
	return nil
}

func chainName(c *fakeChain) string { return c.Name }
func setName(s *fakeSet) string     { return s.Name }

func fakeSSHD(fw *fakeFirewall, _ []string) error {
	for _, p := range fw.SSH {
		fmt.Println("port", p)
	}
	return nil
}

// fakeSS prints open connections as ss -Htnp does.
func fakeSS(fw *fakeFirewall, args []string) error {
	if strings.Join(args, " ") != "-Htnp state established" {
		return fmt.Errorf("ss: %q", args)
	}
	fmt.Println("0      0        192.0.2.10:443     203.0.113.90:41000 users:((\"nginx\",pid=90,fd=4))")
	for i, l := range fw.Logins {
		if l.Open {
			fmt.Println("0      0     ", cmp.Or(l.To, "192.0.2.10:22"), net.JoinHostPort(l.Peer, strconv.Itoa(l.port(i))),
				cmp.Or(l.Program, fmt.Sprintf(`users:(("sshd",pid=%d,fd=4),("sshd",pid=%d,fd=4))`, 1000+i, 2000+i)))
		}
	}
	return nil
}

// fakeJournal prints the log of sshd as journalctl -r -o short-unix does.
func fakeJournal(fw *fakeFirewall, args []string) error {
	i := slices.Index(args, "--since")
	if i < 0 || !slices.Contains(args, "_UID=0") || !slices.Contains(args, "_COMM=sshd-session") {
		return fmt.Errorf("journalctl: %q", args)
	}
	since, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(args[i+1], "-"), "s"), 10, 64)
	if err != nil {
		return err
	}
	for i, l := range slices.Backward(fw.Logins) {
		if l.By != "" && fw.Now-l.At <= since {
			fmt.Printf("%d.000000 web sshd[%d]: Connection from %s port %d on 192.0.2.10 port 22 rdomain \"\"\n", l.At, 1000+i, l.Peer, l.port(i))
			fmt.Printf("%d.000000 web sshd[%d]: Accepted %s for %s from %s port %d ssh2: ED25519 SHA256:abc\n", l.At, 1000+i, l.By, l.Account, l.Peer, l.port(i))
		}
	}
	return nil
}

// fakeFlock is the flock of busybox, which cannot wait for a number of seconds.
func fakeFlock(_ *fakeFirewall, args []string) error {
	if strings.Join(args, " ") != "-n 9" {
		return fmt.Errorf("flock: %q", args)
	}
	return nil
}

func fakeTimeout(_ *fakeFirewall, args []string) error {
	cmd := exec.Command(args[1], args[2:]...)
	cmd.Stdout = os.Stdout
	return cmd.Run()
}

func fakeDate(fw *fakeFirewall, args []string) error {
	now := fw.Now
	for _, a := range args {
		if n, err := strconv.ParseInt(strings.TrimPrefix(a, "@"), 10, 64); err == nil {
			now = n
		}
	}
	if args[len(args)-1] == "+%s" {
		fmt.Println(now)
	} else {
		fmt.Println(time.Unix(now, 0).UTC().Format("2006-01-02T15:04:05"))
	}
	return nil
}

func fakeNFT(fw *fakeFirewall, args []string) error {
	switch cmd := strings.Join(args, " "); {
	case cmd == "list tables":
		for _, name := range slices.Sorted(maps.Keys(fw.Tables)) {
			fmt.Println("table", name)
		}
		return nil
	case strings.HasPrefix(cmd, "-a list table "):
		t, ok := fw.Tables[strings.TrimPrefix(cmd, "-a list table ")]
		if !ok {
			return fmt.Errorf("Error: No such file or directory")
		}
		fw.print(t, strings.TrimPrefix(cmd, "-a list table "))
		return nil
	case strings.HasPrefix(cmd, "delete table "):
		if _, ok := fw.Tables[args[2]+" "+args[3]]; !ok {
			return fmt.Errorf("Error: No such file or directory")
		}
		delete(fw.Tables, args[2]+" "+args[3])
		return nil
	case cmd == "-f -":
		in, _ := io.ReadAll(os.Stdin)
		return fw.commit(string(in))
	}
	return fmt.Errorf("nft %q is not simulated", args)
}

func (fw *fakeFirewall) print(t *fakeTable, name string) {
	fmt.Printf("table %s { # handle 1\n", name)
	for _, s := range t.Sets {
		fmt.Printf("\tset %s { # handle %d\n", s.Name, s.Handle)
		for _, part := range strings.Split(s.Spec, ";") {
			if part = strings.TrimSpace(part); part != "" {
				fmt.Printf("\t\t%s\n", part)
			}
		}
		var left []string
		for _, e := range slices.Sorted(maps.Keys(s.Until)) {
			if s.Until[e] > fw.Now {
				left = append(left, fmt.Sprintf("%s timeout 1m expires %ds", e, s.Until[e]-fw.Now))
			}
		}
		if len(left) > 0 {
			fmt.Printf("\t\telements = { %s }\n", strings.Join(left, ",\n\t\t\t     "))
		}
		fmt.Print("\t}\n\n")
	}
	for _, c := range t.Chains {
		fmt.Printf("\tchain %s { # handle %d\n\t\t%s\n", c.Name, c.Handle, c.Spec)
		for _, r := range c.Rules {
			fmt.Printf("\t\t%s # handle %d\n", r.Text, r.Handle)
		}
		fmt.Print("\t}\n\n")
	}
	fmt.Println("}")
}

func (fw *fakeFirewall) next() int {
	fw.Handle++
	return fw.Handle
}

// commit runs the statements of one transaction. The caller drops the state when one of them fails.
func (fw *fakeFirewall) commit(script string) error {
	table := ""
	for _, line := range strings.Split(script, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "table" {
			table = f[1] + " " + f[2]
			if fw.Tables[table] == nil {
				if fw.Tables == nil {
					fw.Tables = make(map[string]*fakeTable)
				}
				fw.Tables[table] = &fakeTable{}
			}
			continue
		}
		if f[0] == "}" {
			table = ""
			continue
		}
		if table != "" {
			t := fw.Tables[table]
			if named(t.Chains, f[1], chainName) == nil {
				t.Chains = append(t.Chains, &fakeChain{Name: f[1], Handle: fw.next(), Spec: strings.Trim(line[strings.Index(line, "{")+1:], " }")})
			}
			continue
		}
		t := fw.Tables[f[2]+" "+f[3]]
		if t == nil {
			return fmt.Errorf("Error: Could not process rule: No such file or directory\n%s", line)
		}
		rest := strings.TrimSpace(strings.SplitN(line, " "+f[3]+" "+f[4], 2)[1])
		switch f[0] + " " + f[1] {
		case "add set":
			if named(t.Sets, f[4], setName) == nil {
				t.Sets = append(t.Sets, &fakeSet{Name: f[4], Handle: fw.next(), Spec: strings.Trim(rest, "{ }"), Until: map[string]int64{}})
			}
		case "add element", "delete element":
			s := named(t.Sets, f[4], setName)
			if s == nil {
				return fmt.Errorf("Error: No such file or directory\n%s", line)
			}
			for _, e := range strings.Split(strings.Trim(rest, "{ }"), ",") {
				ef := strings.Fields(e)
				there := s.Until[ef[0]] > fw.Now
				if f[0] == "delete" {
					if !there {
						return fmt.Errorf("Error: Could not process rule: No such file or directory\n%s", line)
					}
					delete(s.Until, ef[0])
				} else if !there {
					ttl := 100 * 365 * 24 * time.Hour
					if len(ef) > 1 {
						var err error
						if ttl, err = time.ParseDuration(ef[2]); err != nil {
							return err
						}
					}
					s.Until[ef[0]] = fw.Now + int64(ttl/time.Second)
				}
			}
		case "add rule", "insert rule", "delete rule", "flush chain", "delete chain":
			c := named(t.Chains, f[4], chainName)
			if c == nil {
				return fmt.Errorf("Error: Could not process rule: No such file or directory\n%s", line)
			}
			switch f[0] + " " + f[1] {
			case "add rule":
				c.Rules = append(c.Rules, fakeRule{fw.next(), rest})
			case "insert rule":
				c.Rules = slices.Insert(c.Rules, 0, fakeRule{fw.next(), rest})
			case "delete rule":
				h, _ := strconv.Atoi(f[6])
				i := slices.IndexFunc(c.Rules, func(r fakeRule) bool { return r.Handle == h })
				if i < 0 {
					return fmt.Errorf("Error: Could not process rule: No such file or directory\n%s", line)
				}
				c.Rules = slices.Delete(c.Rules, i, i+1)
			case "flush chain":
				c.Rules = nil
			case "delete chain":
				if len(c.Rules) > 0 {
					return fmt.Errorf("Error: Could not process rule: Device or resource busy\n%s", line)
				}
				t.Chains = slices.DeleteFunc(t.Chains, func(o *fakeChain) bool { return o == c })
			}
		case "delete set":
			s := named(t.Sets, f[4], setName)
			if s == nil {
				return fmt.Errorf("Error: Could not process rule: No such file or directory\n%s", line)
			}
			for _, c := range t.Chains {
				for _, r := range c.Rules {
					if strings.Contains(r.Text+" ", "@"+s.Name+" ") {
						return fmt.Errorf("Error: Could not process rule: Device or resource busy\n%s", line)
					}
				}
			}
			t.Sets = slices.DeleteFunc(t.Sets, func(o *fakeSet) bool { return o == s })
		default:
			return fmt.Errorf("nft statement %q is not simulated", line)
		}
	}
	return nil
}

func fakeIPTables(fw *fakeFirewall, args []string) error {
	if args[0] == "-w" && args[1] == "10" {
		args = args[2:]
	}
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "-w" || a == "-n" })
	table := fw.tool
	if args[0] == "-t" {
		if args[1] != "filter" {
			table += " " + args[1]
		}
		args = args[2:]
	}
	chains, ok := fw.Chains[table]
	if !ok {
		return fmt.Errorf("iptables: can't initialize iptables table `%s': Table does not exist (do you need to insmod?)", table)
	}
	if args[0] == "-S" {
		for _, c := range chains {
			if c.Spec == "" {
				fmt.Println("-N", c.Name)
			} else {
				fmt.Println("-P", c.Name, "ACCEPT")
			}
		}
		for _, c := range chains {
			for _, r := range c.Rules {
				fmt.Println("-A", c.Name, r.Text)
			}
		}
		return nil
	}
	c := named(chains, args[1], chainName)
	if args[0] == "-N" {
		if c != nil {
			return fmt.Errorf("iptables: Chain already exists.")
		}
		fw.Chains[table] = append(chains, &fakeChain{Name: args[1]})
		return nil
	}
	if c == nil {
		return fmt.Errorf("iptables: No chain/target/match by that name.")
	}
	at, rule := 0, args[2:]
	if len(rule) > 0 {
		if n, err := strconv.Atoi(rule[0]); err == nil {
			at, rule = n, rule[1:]
		}
	}
	text := iptablesText(rule)
	same := func(r fakeRule) bool { return r.Text == text }
	switch args[0] {
	case "-L":
	case "-C":
		if !slices.ContainsFunc(c.Rules, same) {
			return fmt.Errorf("iptables: Bad rule (does a matching rule exist in that chain?).")
		}
	case "-A", "-I":
		if target := rule[len(rule)-1]; strings.HasPrefix(target, "KYUU-") && named(chains, target, chainName) == nil {
			return fmt.Errorf("iptables: No chain/target/match by that name.")
		}
		if i := slices.Index(rule, "--match-set"); i >= 0 && fw.IPSets[rule[i+1]] == nil {
			return fmt.Errorf("iptables: Set %s doesn't exist.", rule[i+1])
		}
		if args[0] == "-I" {
			c.Rules = slices.Insert(c.Rules, max(at-1, 0), fakeRule{Text: text})
		} else {
			c.Rules = append(c.Rules, fakeRule{Text: text})
		}
	case "-D":
		i := at - 1
		if at == 0 {
			i = slices.IndexFunc(c.Rules, same)
		}
		if i < 0 || i >= len(c.Rules) {
			return fmt.Errorf("iptables: Index of deletion too big.")
		}
		c.Rules = slices.Delete(c.Rules, i, i+1)
	case "-F":
		c.Rules = nil
	case "-X":
		used := slices.ContainsFunc(chains, func(o *fakeChain) bool {
			return slices.ContainsFunc(o.Rules, func(r fakeRule) bool { return strings.HasSuffix(r.Text, "-j "+c.Name) })
		})
		if used || len(c.Rules) > 0 {
			return fmt.Errorf("iptables: CHAIN_DEL failed (Device or resource busy): chain %s", c.Name)
		}
		fw.Chains[table] = slices.DeleteFunc(chains, func(o *fakeChain) bool { return o == c })
	default:
		return fmt.Errorf("iptables %q is not simulated", args)
	}
	return nil
}

// fakeIPSet is ipset with -exist.
func fakeIPSet(fw *fakeFirewall, args []string) error {
	if args[0] == "-exist" {
		args = args[1:]
	}
	if args[0] == "list" {
		for _, name := range slices.Sorted(maps.Keys(fw.IPSets)) {
			fmt.Println(name)
		}
		return nil
	}
	if args[0] == "restore" {
		in, _ := io.ReadAll(os.Stdin)
		for _, line := range strings.Split(strings.TrimSpace(string(in)), "\n") {
			if err := fakeIPSet(fw, strings.Fields(line)); err != nil {
				return fmt.Errorf("%w\n%s", err, line)
			}
		}
		return nil
	}
	set := fw.IPSets[args[1]]
	if set == nil && args[0] != "create" {
		return fmt.Errorf("ipset: The set with the given name does not exist")
	}
	switch args[0] {
	case "create":
		if set == nil {
			if fw.IPSets == nil {
				fw.IPSets = make(map[string]map[string]int64)
			}
			fw.IPSets[args[1]] = make(map[string]int64)
		}
	case "flush":
		clear(set)
	case "add":
		ttl, _ := strconv.ParseInt(args[4], 10, 64)
		set[args[2]] = fw.Now + ttl
	case "del":
		delete(set, args[2])
	case "swap":
		fw.IPSets[args[1]], fw.IPSets[args[2]] = fw.IPSets[args[2]], set
	case "save":
		for _, e := range slices.Sorted(maps.Keys(set)) {
			if set[e] > fw.Now {
				fmt.Println("add", args[1], e, "timeout", set[e]-fw.Now)
			}
		}
	case "destroy":
		for _, chains := range fw.Chains {
			for _, c := range chains {
				for _, r := range c.Rules {
					if strings.Contains(r.Text, " "+args[1]+" ") {
						return fmt.Errorf("ipset: Set cannot be destroyed: it is in use by a kernel component")
					}
				}
			}
		}
		delete(fw.IPSets, args[1])
	default:
		return fmt.Errorf("ipset %q is not simulated", args)
	}
	return nil
}

func fakeSum(_ *fakeFirewall, _ []string) error {
	in, _ := io.ReadAll(os.Stdin)
	fmt.Printf("%x  -\n", sha256.Sum256(in))
	return nil
}

// fakeRestore is iptables-restore -n: all lines of a table take effect, or none.
func fakeRestore(fw *fakeFirewall, _ []string) error {
	in, _ := io.ReadAll(os.Stdin)
	table := ""
	for _, line := range strings.Split(strings.TrimSpace(string(in)), "\n") {
		if name, ok := strings.CutPrefix(line, "*"); ok {
			table = name
			continue
		}
		if line == "COMMIT" {
			continue
		}
		argv := []string{"-t", table}
		for i, part := range strings.Split(line, `"`) {
			if i%2 == 1 {
				argv = append(argv, part)
			} else {
				argv = append(argv, strings.Fields(part)...)
			}
		}
		if err := fakeIPTables(fw, argv); err != nil {
			return fmt.Errorf("%w\n%s", err, line)
		}
	}
	return nil
}

// iptablesText is a rule as `iptables -S` prints it, as far as the tests need it.
func iptablesText(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if out[i] = a; strings.ContainsAny(a, "|. ") && i > 0 && slices.Contains([]string{"--comment", "--string", "--hex-string"}, argv[i-1]) {
			out[i] = strconv.Quote(a)
		}
	}
	return strings.Join(out, " ")
}

// newFakeServer returns a server that has the named tools, and none of this computer that the script could take for one of
// its own. A server with iptables has DOCKER-USER when docker is set.
func newFakeServer(t *testing.T, shell string, docker bool, tools ...string) *fakeServer {
	t.Helper()
	s := &fakeServer{dir: t.TempDir(), shell: shell}
	self, err := fakeProgram()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"awk", "grep", "id", "sed", "sort", "tr"} {
		path, err := exec.LookPath(tool)
		if err == nil {
			err = os.Symlink(path, filepath.Join(s.dir, tool))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	fw := &fakeFirewall{Now: 1766563200, SSH: []int{22}, Chains: make(map[string][]*fakeChain)}
	for _, tool := range append([]string{"sshd", "date", "ss", "journalctl", "timeout", "flock", "sha256sum"}, tools...) {
		if err := os.Symlink(self, filepath.Join(s.dir, tool)); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(tool, "tables") {
			if err := os.Symlink(self, filepath.Join(s.dir, tool+"-restore")); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"INPUT", "FORWARD", "OUTPUT"} {
				fw.Chains[tool] = append(fw.Chains[tool], &fakeChain{Name: name, Spec: "policy"})
				fw.Chains[tool+" mangle"] = append(fw.Chains[tool+" mangle"], &fakeChain{Name: name, Spec: "policy"})
			}
			if docker {
				fw.Chains[tool] = append(fw.Chains[tool], &fakeChain{Name: "DOCKER-USER"})
			}
		}
	}
	s.edit(t, func(old *fakeFirewall) { *old = *fw })
	return s
}

// edit changes what the kernel holds, as another program would.
func (s *fakeServer) edit(t *testing.T, change func(fw *fakeFirewall)) {
	t.Helper()
	path := filepath.Join(s.dir, "firewall.json")
	fw := &fakeFirewall{}
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, fw); err != nil {
			t.Fatal(err)
		}
	}
	change(fw)
	raw, err := json.Marshal(fw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s *fakeServer) firewall(t *testing.T) *fakeFirewall {
	t.Helper()
	var now fakeFirewall
	s.edit(t, func(fw *fakeFirewall) { now = *fw })
	return &now
}

// login adds connections to sshd, and their processes.
func (s *fakeServer) login(t *testing.T, logins ...fakeLogin) {
	t.Helper()
	s.edit(t, func(fw *fakeFirewall) {
		for _, l := range logins {
			i := len(fw.Logins)
			fw.Logins = append(fw.Logins, l)
			for pid, title := range map[int]string{1000 + i: "sshd: " + l.Account + " [priv]", 2000 + i: cmp.Or(l.Title, "sshd: "+l.Account+"@pts/0")} {
				dir := filepath.Join(s.dir, "proc", strconv.Itoa(pid))
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(title+"\x00\x00\x00\x00"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}

// rules returns the text of the rules in an nftables chain "inet kyuu prerouting" or an iptables chain "iptables INPUT".
func (s *fakeServer) rules(t *testing.T, chain string) []string {
	t.Helper()
	fw := s.firewall(t)
	i := strings.LastIndex(chain, " ")
	list := fw.Chains[chain[:i]]
	if tbl := fw.Tables[chain[:i]]; tbl != nil {
		list = tbl.Chains
	}
	var out []string
	if c := named(list, chain[i+1:], chainName); c != nil {
		for _, r := range c.Rules {
			out = append(out, r.Text)
		}
	}
	return out
}

// run sends one request to the script. The clock of the tests that build requests is that of the server.
func (s *fakeServer) run(t *testing.T, request string) EnforceReceipt {
	t.Helper()
	cmd := exec.Command(s.shell, enforceScriptPath(t))
	cmd.Dir = s.dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "KYUU_ENFORCE_TEST_BIN=" + s.dir, "FAKE_DIR=" + s.dir, "FAKE_FAULT=" + s.fault}
	if s.ssh != "" {
		cmd.Env = append(cmd.Env, "SSH_CLIENT="+s.ssh)
	}
	cmd.Stdin = strings.NewReader(request)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	rc, err := ParseEnforceReceipt(stdout.String())
	if err != nil {
		t.Fatalf("no receipt (%v): %v\nstdout:\n%s\nstderr:\n%s", runErr, err, stdout.String(), stderr.String())
	}
	if (runErr == nil) != rc.OK() {
		t.Fatalf("exit %v with receipt %+v", runErr, rc)
	}
	t.Logf("%s: %+v", rc.Op, rc)
	if stderr.Len() > 0 {
		t.Logf("stderr: %s", stderr.String())
	}
	return rc
}

func (s *fakeServer) enforce(t *testing.T, req EnforceRequest) EnforceReceipt {
	t.Helper()
	body, err := req.Render(time.Unix(s.firewall(t).Now, 0))
	if err != nil {
		t.Fatal(err)
	}
	return s.run(t, body)
}

// expires is d from now by the clock of the server.
func (s *fakeServer) expires(t *testing.T, d time.Duration) time.Time {
	return time.Unix(s.firewall(t).Now, 0).UTC().Add(d)
}

// wait lets time pass on the server.
func (s *fakeServer) wait(t *testing.T, d time.Duration) {
	s.edit(t, func(fw *fakeFirewall) { fw.Now += int64(d / time.Second) })
}
