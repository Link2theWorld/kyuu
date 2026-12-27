package agents

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/target"
)

const (
	specialistLookMaxSteps = 12
	maxLooksPerMission     = 20
	lookToolName           = "look_at_server"
)

// lookSession shares one look budget and result cache across every specialist of one mission.
type lookSession struct {
	mu    sync.Mutex
	used  int
	cache map[string]any
}

type redactedLookValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type redactedLookTable struct {
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	More    int        `json:"more"`
}

type redactedLookResult struct {
	Look   string              `json:"look"`
	Arg    string              `json:"arg,omitempty"`
	Values []redactedLookValue `json:"values,omitempty"`
	Tables []redactedLookTable `json:"tables,omitempty"`
	Unread []redactedLookValue `json:"unread,omitempty"`
}

var lookToolLooks = map[string]bool{
	"processes": true, "process": true, "connections": true, "service": true,
	"log": true, "file": true, "dir": true, "changed": true, "package": true,
	"container": true, "logins": true,
}

func lookAtServerTool(p LookProvider, red *llm.Redactor, sess *lookSession) ToolSpec {
	servers := p.Servers()
	if len(servers) > 32 {
		servers = servers[:32]
	}
	redServers := make([]string, 0, len(servers))
	for _, s := range servers {
		redServers = append(redServers, redactHostOrAddr(red, s))
	}
	serverHint := "the current target id or one of " + strings.Join(redServers, ", ")
	if len(redServers) == 0 {
		serverHint = "a target id from the mission"
	}
	return ToolSpec{
		Name: lookToolName,
		Description: "Ask a server one read-only question now (server is " + serverHint + "). What each look gives: " +
			"processes=busiest and newest processes; process=one PID, parents and connections (arg PID); " +
			"connections=open connections and programs; service=unit state, account, program (arg unit name); " +
			"log=unit log patterns with counts over 24h (arg unit name); file=owner, mode, times, package, program checksum (arg abs path); " +
			"dir=directory entries, newest first (arg abs path); changed=files below a dir changed in last 3 days (arg abs path); " +
			"package=version and changed files (arg package name); container=image, account, rights, mounts, ports (arg name); logins=last logins.",
		ArgsSchema: `{"server":"id from the target or servers list","look":"processes|process|connections|service|log|file|dir|changed|package|container|logins","arg":"optional"}`,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			server, _ := args["server"].(string)
			look, _ := args["look"].(string)
			arg, _ := args["arg"].(string)
			server, look = strings.TrimSpace(server), strings.TrimSpace(look)
			arg, _, _ = strings.Cut(strings.TrimSpace(arg), " (") // the hint behind a name
			if server == "" {
				return nil, errors.New("look_at_server needs server: a target id from the target or servers list")
			}
			if !lookToolLooks[look] {
				return nil, fmt.Errorf("look_at_server: unknown look %q", llm.SanitizeAttackerPayload(look, 40))
			}
			out, err := sess.run(ctx, p, server, look, arg)
			if err != nil {
				return nil, err
			}
			return RedactToolOutput(red, out), nil
		},
	}
}

func (s *lookSession) run(ctx context.Context, p LookProvider, server, look, arg string) (any, error) {
	key := server + "\x00" + look + "\x00" + arg
	s.mu.Lock()
	if s.cache == nil {
		s.cache = make(map[string]any)
	}
	if cached, ok := s.cache[key]; ok {
		s.mu.Unlock()
		return cached, nil
	}
	if s.used >= maxLooksPerMission {
		s.mu.Unlock()
		return nil, errors.New("look_at_server limit of 20 looks per mission reached: finish with what you already have")
	}
	s.used++
	s.mu.Unlock()

	out, err := p.Look(ctx, server, look, arg)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.cache[key] = out
	s.mu.Unlock()
	return out, nil
}

func redactLookOutput(r *llm.Redactor, out any) (any, bool) {
	switch tv := out.(type) {
	case target.LookResult:
		return redactLookResult(r, tv), true
	case *target.LookResult:
		if tv == nil {
			return nil, true
		}
		return redactLookResult(r, *tv), true
	case redactedLookResult:
		return tv, true
	}
	return nil, false
}

// redactLookResult masks table cells and values by their column meaning; generic key redaction cannot
// see that a bare "rows" string holds an account or an address with a port.
func redactLookResult(r *llm.Redactor, res target.LookResult) redactedLookResult {
	if r == nil {
		r = llm.NewRedactor()
	}
	// Pre-register accounts, paths and addresses first so free-text cells mentioning them get placeholders too.
	for _, v := range res.Values {
		_ = redactLookCell(r, v.Name, v.Value)
	}
	for _, t := range res.Tables {
		for _, row := range t.Rows {
			for j, cell := range row {
				if j < len(t.Columns) {
					_ = redactLookCell(r, t.Columns[j], cell)
				}
			}
		}
	}

	out := redactedLookResult{
		Look: llm.SanitizeAttackerPayload(res.Look, 40),
		Arg:  redactLookArg(r, res.Look, res.Arg),
	}
	for _, v := range res.Values {
		out.Values = append(out.Values, redactedLookValue{
			Name:  llm.SanitizeAttackerPayload(v.Name, 60),
			Value: redactLookCell(r, v.Name, v.Value),
		})
	}
	for _, t := range res.Tables {
		cols := make([]string, len(t.Columns))
		for i, c := range t.Columns {
			cols[i] = llm.SanitizeAttackerPayload(c, 40)
		}
		rt := redactedLookTable{Columns: cols, More: max(0, t.More)}
		for _, row := range t.Rows {
			redRow := make([]string, len(cols))
			for j := range cols {
				if j < len(row) {
					redRow[j] = redactLookCell(r, t.Columns[j], row[j])
				}
			}
			rt.Rows = append(rt.Rows, redRow)
		}
		out.Tables = append(out.Tables, rt)
	}
	for _, u := range res.Unread {
		out.Unread = append(out.Unread, redactedLookValue{
			Name:  llm.SanitizeAttackerPayload(u.Name, 60),
			Value: redactFreeText(r, u.Value, 240),
		})
	}
	return out
}

func redactLookArg(r *llm.Redactor, look, arg string) string {
	if strings.TrimSpace(arg) == "" {
		return ""
	}
	switch look {
	case "file", "dir", "changed":
		return redactLocationOrPath(r, arg) + pathHint(arg)
	case "process":
		r.PreserveLiteral(strings.TrimSpace(arg))
		return strings.TrimSpace(arg)
	default:
		return redactFreeText(r, arg, 120)
	}
}

func redactLookCell(r *llm.Redactor, col, cell string) string {
	trimmed := strings.TrimSpace(cell)
	if trimmed == "" || strings.HasPrefix(trimmed, "[REDACTED") {
		return trimmed
	}
	switch strings.ToLower(strings.TrimSpace(col)) {
	case "account":
		return r.RedactUser(trimmed) + accountHint(trimmed)
	case "name", "program", "file", "directory", "link_to":
		if strings.Contains(trimmed, "/") {
			return redactLocationOrPath(r, trimmed) + pathHint(trimmed)
		}
		return redactFreeText(r, trimmed, 240)
	case "local", "remote", "from":
		return redactHostOrAddr(r, trimmed)
	default:
		return redactFreeText(r, trimmed, 240)
	}
}

var (
	systemAccounts = map[string]bool{
		"nobody": true, "daemon": true, "www-data": true, "nginx": true, "apache": true, "caddy": true, "mysql": true, "postgres": true,
		"redis": true, "sshd": true, "messagebus": true, "syslog": true, "_apt": true, "_chrony": true, "polkitd": true, "mail": true, "postfix": true,
	}
	// systemProgram matches programs that come with Linux or its packages. Their names say nothing about the server.
	systemProgram = regexp.MustCompile(`^/(usr/)?(s?bin|lib(64|exec)?(/(systemd|openssh|postfix))?)/[A-Za-z0-9._+-]{1,40}$`)
	hiddenPart    = regexp.MustCompile(`/\.[^/]`)
)

// accountHint and pathHint say behind a placeholder what matters about the name, without the name. A program in /tmp is a
// lead, and PATH_07 alone does not show that.
func accountHint(name string) string {
	switch {
	case name == "root":
		return " (superuser)"
	case systemAccounts[name] || strings.HasPrefix(name, "systemd-"):
		return " (system account)"
	}
	return ""
}

func pathHint(name string) string {
	name = strings.TrimSuffix(name, " (deleted)")
	if systemProgram.MatchString(name) && !hiddenPart.MatchString(name) {
		return " (" + name + ")"
	}
	var hints []string
	for _, place := range [][2]string{
		{"/tmp/", "in /tmp"}, {"/var/tmp/", "in /var/tmp"}, {"/dev/shm/", "in /dev/shm"}, {"/run/", "in /run"}, {"/etc/cron", "a cron directory"},
		{"/var/spool/cron", "a cron directory"}, {"/etc/systemd/", "a systemd directory"}, {"/etc/", "in /etc"}, {"/root/", "home of root"},
		{"/home/", "in a home directory"}, {"/var/www/", "in a web root"}, {"/usr/local/", "in /usr/local"}, {"/usr/", "in /usr"}, {"/opt/", "in /opt"}, {"/var/lib/", "in /var/lib"},
	} {
		if strings.HasPrefix(name, place[0]) {
			hints = append(hints, place[1])
			break
		}
	}
	if hiddenPart.MatchString(name) {
		hints = append(hints, "hidden")
	}
	if strings.HasSuffix(name, "/authorized_keys") {
		hints = append(hints, "login keys")
	}
	if len(hints) == 0 {
		return ""
	}
	return " (" + strings.Join(hints, ", ") + ")"
}

// lookDetails says for the trace what a look is at. The person who follows it reads the real names.
func (rt *AgentRuntime) lookDetails(tool string, args map[string]any) map[string]string {
	if tool != lookToolName {
		return nil
	}
	args = RestoreToolArgs(rt.redactor, args)
	text := func(key string) string {
		s, _ := args[key].(string)
		return core.SanitizeUntrustedText(s, 80)
	}
	return map[string]string{"look": text("look"), "server": text("server"), "arg": text("arg")}
}
