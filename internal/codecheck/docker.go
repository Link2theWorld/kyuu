package codecheck

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Where a container finds things.
const (
	source   = "/src"
	cache    = "/cache"
	rulesDir = "/rules"
)

const (
	memory    = "2g"
	maxCPUs   = 2
	maxOutput = 64 << 20
	maxErrors = 4 << 10
)

var (
	errNotPrepared = errors.New("not downloaded yet")
	errTooMuch     = errors.New("printed more than KYUU reads")
)

// exitError is a docker command that failed.
type exitError struct {
	code  int
	words string // the first line of what it said
}

func (e *exitError) Error() string { return fmt.Sprintf("status %d: %s", e.code, e.words) }

// limits are for every container, the one that downloads too.
func limits(name string, cpus int) []string {
	return []string{"run", "--rm", "--pull", "never", "--name", name, "--log-driver", "none",
		"--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=1g,mode=1777", "--workdir", "/tmp", "--env", "HOME=/tmp",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", user(),
		"--memory", memory, "--memory-swap", memory, "--pids-limit", "256", "--cpus", strconv.Itoa(min(max(cpus, 1), maxCPUs))}
}

// scanArgs is the only place where a folder with code goes into a container, and there is no network in it.
func scanArgs(t tool, name, folder, extra string, cpus int) []string {
	out := append(limits(name, cpus), "--network", "none", "--mount", bind(folder, source, false))
	if extra != "" {
		out = append(out, "--mount", extra)
	}
	return append(append(out, "--entrypoint", t.name, t.image), t.args...)
}

// fetchArgs downloads Trivy's list into dir.
func fetchArgs(name, dir string, cpus int) []string {
	t := tools[index(Trivy)]
	return append(limits(name, cpus), "--mount", bind(dir, cache, true), "--entrypoint", t.name, t.image,
		"image", "--download-db-only", "--quiet", "--cache-dir", cache, "--skip-version-check", "--disable-telemetry")
}

// bind writes a mount. The value is a line of CSV, because a path can have a comma in it.
func bind(from, to string, write bool) string {
	fields := []string{"type=bind", "source=" + from, "target=" + to}
	if !write {
		fields = append(fields, "readonly")
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(fields)
	w.Flush()
	return strings.TrimSuffix(b.String(), "\n")
}

// user is the account that runs KYUU, so a container reads what that account may read. Windows has no such numbers.
func user() string {
	if uid := os.Getuid(); uid >= 0 {
		return fmt.Sprintf("%d:%d", uid, os.Getgid())
	}
	return "1000:1000"
}

// engine returns how many processors the containers can have.
func engine(ctx context.Context) (int, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return 0, ErrNoDocker
	}
	short, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Another computer would look through its own folder of that name.
	host, err := docker(short, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err == nil && !strings.HasPrefix(string(host), "unix://") && !strings.HasPrefix(string(host), "npipe://") {
		return 0, fmt.Errorf("%w: it runs on another computer", ErrNoDocker)
	}
	var cpus int
	var system string
	if err == nil {
		var out []byte
		if out, err = docker(short, "info", "--format", "{{.NCPU}} {{.OSType}}"); err == nil {
			_, err = fmt.Sscan(string(out), &cpus, &system)
		}
	}
	switch {
	case ctx.Err() != nil:
		return 0, ctx.Err()
	case err != nil:
		return 0, fmt.Errorf("%w: it does not answer", ErrNoDocker)
	case system != "linux":
		return 0, fmt.Errorf("%w: it does not run Linux containers", ErrNoDocker)
	}
	return cpus, nil
}

// has reports whether the image of t is on this computer.
func has(ctx context.Context, t tool) bool {
	_, err := docker(ctx, "image", "inspect", "--format", "{{.Id}}", t.image)
	return err == nil
}

// container runs one container to its end. Where ctx ends first, only the docker command is gone and the container goes
// on, so it is removed by its name.
func container(ctx context.Context, name string, args []string) ([]byte, error) {
	out, err := docker(ctx, args...)
	if ctx.Err() != nil {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, _ = docker(end, "rm", "--force", "--volumes", name)
	}
	return out, err
}

// docker returns what a docker command prints.
func docker(ctx context.Context, args ...string) ([]byte, error) {
	out, words := capped{max: maxOutput}, capped{max: maxErrors}
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout, cmd.Stderr = &out, &words
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.As(err, &exit):
		line, _, _ := strings.Cut(strings.TrimSpace(string(words.kept)), "\n")
		return nil, &exitError{exit.ExitCode(), clean(line, 300)}
	case err != nil:
		return nil, err
	case out.over:
		return nil, errTooMuch
	}
	return out.kept, nil
}

// capped keeps the first max bytes.
type capped struct {
	kept []byte
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - len(c.kept); len(p) > room {
		c.kept, c.over = append(c.kept, p[:room]...), true
	} else {
		c.kept = append(c.kept, p...)
	}
	return len(p), nil
}

// reason says why a tool gave no answer. What a tool itself said stays out, because it can hold a piece of the code.
func (r *Runner) reason(err error) string {
	var exit *exitError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "took longer than " + r.timeout.String()
	case !errors.As(err, &exit):
		return clean(err.Error(), 300)
	case exit.code >= 125 && exit.code <= 127: // Docker could not start it
		return exit.words
	case exit.code == 137:
		return "used more memory than the " + memory + " it may have"
	}
	return fmt.Sprintf("ended with status %d", exit.code)
}
