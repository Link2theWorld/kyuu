package collectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/scripts"
)

// The commands LocalCollector runs on the live root. localRunner starts no other argv.
var (
	lastlogCommand = []string{"lastlog"}
	rpmCommand     = []string{"rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{VENDOR}\n"}
	// rpm of Red Hat 7 does not know modules.
	rpmCommandOld  = []string{"rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"}
	rpmDirsCommand = []string{"rpm", "-qa", "--qf", "[%{DIRNAMES}\n]"}
	// liveCommand prints the sections of the running system. It reads the script from its standard input: Linux takes no
	// argument of more than 128 KB.
	liveCommand = []string{"sh", "-s", "--", "--live"}
)

var errLocalOutputTooLarge = errors.New("collectors: local command output exceeds the limit")

// localRunner runs the commands above from fixed directories, without the caller's environment.
type localRunner struct {
	dirs      []string
	timeout   time.Duration
	maxOutput int
}

// systemRunner is the default CommandRunner of LocalCollector.
var systemRunner = localRunner{
	dirs:      []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"},
	timeout:   2 * time.Minute, // the limits of the sections of the script add up to one
	maxOutput: maxSSHOutputBytes,
}

func (r localRunner) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	argv := append([]string{name}, args...)
	allowed := [][]string{lastlogCommand, rpmCommand, rpmCommandOld, rpmDirsCommand, liveCommand}
	if !slices.ContainsFunc(allowed, func(a []string) bool { return slices.Equal(a, argv) }) {
		return nil, fmt.Errorf("collectors: local command %.80q is not allowed", argv)
	}
	bin, err := r.find(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	out := cappedOutput{max: r.maxOutput}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	if slices.Equal(argv, liveCommand) {
		cmd.Stdin = strings.NewReader(scripts.ReadonlyCollect)
	}
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("collectors: run %s: %w", bin, err)
	}
	return out.buf.Bytes(), nil
}

func (r localRunner) find(name string) (string, error) {
	for _, dir := range r.dirs {
		bin := filepath.Join(dir, name)
		if info, err := os.Stat(bin); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return bin, nil
		}
	}
	return "", fmt.Errorf("collectors: %s: %w", name, exec.ErrNotFound)
}

// cappedOutput fails the command instead of returning part of its output.
type cappedOutput struct {
	buf bytes.Buffer
	max int
}

func (w *cappedOutput) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		return 0, errLocalOutputTooLarge
	}
	return w.buf.Write(p)
}
