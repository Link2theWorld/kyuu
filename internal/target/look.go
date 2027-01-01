package target

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/scripts"
)

const (
	lookTimeout     = 60 * time.Second
	lookMaxLines    = 400
	decoysMaxLines  = 800 // 200 rows, up to 171 lines of further addresses, 100 rows of key uses, and the totals
	lookMaxFieldLen = 240
	lookEndMarker   = "===KYUU_LOOK_END==="
	lookMissingMark = "===KYUU_LOOK_MISSING==="
	lookLocalPATH   = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// ErrLookNotInstalled reports a host whose forced command or files predate kyuu-look.sh.
var ErrLookNotInstalled = errors.New("this server still has the scripts of an older KYUU: looks work after the onboarding script ran there again")

// LookRequest asks one of the fixed questions of kyuu-look.sh. Arg is checked before anything reaches a shell or SSH.
type LookRequest struct {
	Look string `json:"look"`
	Arg  string `json:"arg,omitempty"`
}

// LookValue is one name|value line, or one what|why entry of Unread.
type LookValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// LookTable is one columns|... block with its rows and how many further rows the script left out.
type LookTable struct {
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	More    int        `json:"more"`
}

// LookResult holds the parsed output of one kyuu-look.sh run.
type LookResult struct {
	Look   string      `json:"look"`
	Arg    string      `json:"arg,omitempty"`
	Values []LookValue `json:"values,omitempty"`
	Tables []LookTable `json:"tables,omitempty"`
	Unread []LookValue `json:"unread,omitempty"`
}

var lookNames = map[string]bool{
	"processes": true, "process": true, "connections": true, "service": true,
	"log": true, "file": true, "dir": true, "changed": true, "package": true,
	"container": true, "logins": true, lookDecoys: true, lookTried: true,
}

// Validate applies the argument rules of kyuu-look.sh so a caller can never turn a look into a command or option.
func (r LookRequest) Validate() error {
	if !lookNames[r.Look] {
		return fmt.Errorf("target: unknown look %q", cleanLookField(r.Look))
	}
	arg := r.Arg
	if len(arg) > lookMaxFieldLen || strings.HasPrefix(arg, "-") {
		return errors.New("target: look argument is too long or begins with -")
	}
	for _, c := range arg {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_./@:+-", c)) {
			return fmt.Errorf("target: unsupported character in look argument for %s", r.Look)
		}
	}
	switch r.Look {
	case "processes", "connections", "logins", lookDecoys:
		if arg != "" {
			return fmt.Errorf("target: %s takes no argument", r.Look)
		}
	case "process":
		if len(arg) == 0 || len(arg) > 9 || arg[0] == '0' {
			return errors.New("target: process look needs a process ID")
		}
		for i := 0; i < len(arg); i++ {
			if arg[i] < '0' || arg[i] > '9' {
				return errors.New("target: process look needs a process ID")
			}
		}
	case lookTried:
		if n, err := strconv.ParseUint(arg, 10, 34); err != nil || strconv.FormatUint(n, 10) != arg {
			return errors.New("target: tried look needs a time in seconds")
		}
	case "file", "dir", "changed":
		if !strings.HasPrefix(arg, "/") || filepath.Clean(arg) != arg {
			return fmt.Errorf("target: %s needs a clean absolute path", r.Look)
		}
		for _, root := range []string{"/proc", "/sys", "/dev"} {
			if arg == root || strings.HasPrefix(arg, root+"/") {
				return fmt.Errorf("target: %s does not read %s", r.Look, root)
			}
		}
	case "service", "log", "package", "container":
		if arg == "" || strings.Contains(arg, "/") || strings.HasPrefix(arg, ".") {
			return fmt.Errorf("target: %s needs a plain name", r.Look)
		}
	}
	return nil
}

// Look asks a server (or, for a local target on Linux, this machine) one question with kyuu-look.sh.
func (c *EphemeralSSHCollector) Look(ctx context.Context, t core.TargetConfig, req LookRequest) (LookResult, error) {
	if err := req.Validate(); err != nil {
		return LookResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return LookResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, lookTimeout)
	defer cancel()

	platform, err := core.NormalizePlatform(t.Platform)
	if err != nil {
		return LookResult{}, err
	}
	if platform == core.PlatformWindows {
		return LookResult{}, fmt.Errorf("target: look %s supports Linux hosts only; target %s is Windows", req.Look, t.ID)
	}
	if t.Type == core.TargetTypeLocal {
		return runLocalLook(ctx, req)
	}
	host, port, user, err := resolveSSHEndpoint(t)
	if err != nil {
		return LookResult{}, err
	}

	words := req.Look
	if req.Arg != "" {
		words += " " + req.Arg
	}
	sshReq := SSHExecRequest{
		TargetID: t.ID,
		Host:     host,
		Port:     port,
		User:     user,
		Platform: platform,
	}
	if user == collectors.DefaultSSHCollectorUser || c.PreferForcedCommand {
		sshReq.Command = "kyuu-look " + words
	} else {
		// Words are already restricted to plain characters above, so putting them inside sh -c runs nothing else.
		sshReq.Command = strings.ReplaceAll(AgentlessShellStreamCommand, "sh -s", "sh -s -- "+words)
		sshReq.Stdin = strings.NewReader(scripts.Look)
	}

	res, runErr := c.execSSH(ctx, t, sshReq)
	if res.Windows || core.IsWindowsSSHServer(res.ServerVersion) {
		return LookResult{}, fmt.Errorf("target: look %s supports Linux hosts only; %s runs Windows", req.Look, host)
	}
	if strings.Contains(res.Stdout, lookMissingMark) || strings.Contains(res.Stdout, "===KYUU_META===") {
		return LookResult{}, ErrLookNotInstalled
	}
	parsed, parseErr := parseLookOutput(req, res.Stdout)
	if parseErr == nil {
		return parsed, nil
	}
	if errors.Is(runErr, ErrSSHOutputLimitExceeded) || ctx.Err() != nil {
		return LookResult{}, cmp.Or(runErr, ctx.Err())
	}
	// The arguments are checked above, so a script that explains its use does not know this look yet.
	if strings.Contains(res.Stderr, "Usage: kyuu-look.sh ") {
		return LookResult{}, ErrLookNotInstalled
	}
	if runErr != nil {
		return LookResult{}, fmt.Errorf("target: look %s on %s:%d failed: %w%s", req.Look, host, port, runErr, stderrNote(res.Stderr))
	}
	return LookResult{}, parseErr
}

func runLocalLook(ctx context.Context, req LookRequest) (LookResult, error) {
	if runtime.GOOS != "linux" {
		return LookResult{}, fmt.Errorf("target: local look %s runs on Linux only, this machine is %s", req.Look, runtime.GOOS)
	}
	args := []string{"-s", "--", req.Look}
	if req.Arg != "" {
		args = append(args, req.Arg)
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", args...)
	cmd.Stdin = strings.NewReader(scripts.Look)
	cmd.Env = []string{"PATH=" + lookLocalPATH}
	cmd.WaitDelay = time.Second // for what the script started, which can hang
	out, err := cmd.Output()
	parsed, parseErr := parseLookOutput(req, string(out))
	if parseErr == nil {
		return parsed, nil
	}
	if ctx.Err() != nil {
		return LookResult{}, ctx.Err()
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return LookResult{}, fmt.Errorf("target: local look %s failed: %w%s", req.Look, err, stderrNote(string(ee.Stderr)))
		}
		return LookResult{}, fmt.Errorf("target: local look %s failed: %w", req.Look, err)
	}
	return LookResult{}, parseErr
}

// parseLookOutput reads a limited number of lines and refuses output that never closes with the end marker.
func parseLookOutput(req LookRequest, raw string) (LookResult, error) {
	res := LookResult{Look: req.Look, Arg: req.Arg}
	rest := raw
	foundEnd := false
	most := lookMaxLines
	switch req.Look {
	case lookDecoys:
		most = decoysMaxLines
	case lookTried:
		most = triedMaxLines
	}
	for i := 0; i < most && rest != ""; i++ {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		trimmed := strings.TrimSpace(line)
		if trimmed == lookEndMarker {
			foundEnd = true
			break
		}
		if strings.HasPrefix(trimmed, "===") || trimmed == "" {
			continue
		}
		parts := strings.Split(line, "|")
		switch parts[0] {
		case "columns":
			cols := make([]string, 0, len(parts)-1)
			for _, p := range parts[1:] {
				cols = append(cols, cleanLookField(p))
			}
			res.Tables = append(res.Tables, LookTable{Columns: cols})
		case "row":
			if len(res.Tables) == 0 {
				continue
			}
			t := &res.Tables[len(res.Tables)-1]
			if len(parts)-1 != len(t.Columns) {
				continue
			}
			row := make([]string, len(t.Columns))
			for j, p := range parts[1:] {
				row[j] = cleanLookField(p)
			}
			t.Rows = append(t.Rows, row)
		case "more":
			if len(res.Tables) == 0 || len(parts) < 2 {
				continue
			}
			if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && n >= 0 {
				res.Tables[len(res.Tables)-1].More = n
			}
		case "unread":
			if len(parts) >= 3 {
				res.Unread = append(res.Unread, LookValue{Name: cleanLookField(parts[1]), Value: cleanLookField(parts[2])})
			}
		default:
			if len(parts) >= 2 {
				if name := cleanLookField(parts[0]); name != "" {
					res.Values = append(res.Values, LookValue{Name: name, Value: cleanLookField(parts[1])})
				}
			}
		}
	}
	if !foundEnd {
		return LookResult{}, fmt.Errorf("target: look %s output has no %s marker", req.Look, lookEndMarker)
	}
	return res, nil
}

// cleanLookField strips control characters and caps a field at 240 characters; "|" was already split out.
func cleanLookField(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= lookMaxFieldLen {
			break
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
