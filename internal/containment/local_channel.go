package containment

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const localRequestTimeout = time.Minute

// LocalHostChannelConfig configures the firewall of the machine KYUU runs on.
type LocalHostChannelConfig struct {
	TargetIDs []string
	// Script is the text of scripts/kyuu-enforce.sh.
	Script string
	Clock  func() time.Time
	// OS and Run stand in for the machine in tests. Run returns the standard output of a command.
	OS  string
	Run func(ctx context.Context, stdin string, argv ...string) (string, error)
}

// LocalHostChannel changes the firewall of the machine KYUU runs on, with the script that runs on the other servers, or
// with pf on macOS and BSD. It keeps nothing in memory: the rules of an action come and go alone, so a second process of
// KYUU and rules of others are not touched.
type LocalHostChannel struct {
	cfg LocalHostChannelConfig
}

var _ HostChannel = (*LocalHostChannel)(nil)

// NewLocalHostChannel applies defaults to cfg.
func NewLocalHostChannel(cfg LocalHostChannelConfig) *LocalHostChannel {
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.OS == "" {
		cfg.OS = runtime.GOOS
	}
	if cfg.Run == nil {
		cfg.Run = runLocal
	}
	return &LocalHostChannel{cfg: cfg}
}

// Name identifies the channel in receipts.
func (c *LocalHostChannel) Name() string {
	if c.pf() {
		return "local_pf"
	}
	return "local_kyuu_enforce"
}

func (c *LocalHostChannel) pf() bool { return c.cfg.OS != "linux" }

// Available reports whether targetID is this machine.
func (c *LocalHostChannel) Available(targetID string) bool {
	return c != nil && slices.Contains(c.cfg.TargetIDs, targetID)
}

// Enforce sends one request to the firewall of this machine.
func (c *LocalHostChannel) Enforce(ctx context.Context, targetID string, req EnforceRequest) (EnforceReceipt, error) {
	if !c.Available(targetID) {
		return EnforceReceipt{}, fmt.Errorf("containment: %q is not the machine KYUU runs on", targetID)
	}
	body, err := req.Render(c.cfg.Clock())
	if err != nil {
		return EnforceReceipt{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, localRequestTimeout)
	defer cancel()
	if c.pf() {
		return c.enforcePF(ctx, req)
	}
	out, runErr := c.cfg.Run(ctx, body, "/bin/sh", "-c", c.cfg.Script, "kyuu-enforce")
	return EnforceAnswer(targetID, req.Op, out, runErr)
}

func runLocal(ctx context.Context, stdin string, argv ...string) (string, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// A tool the script started can outlive it and keep the output open.
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, core.SanitizeUntrustedText(stderr.String(), 200))
	}
	return stdout.String(), nil
}

// MultiHostChannel routes HostChannel calls to the first configured channel reporting Available(targetID).
type MultiHostChannel struct {
	Channels []HostChannel
}

var _ HostChannel = (*MultiHostChannel)(nil)

func (m *MultiHostChannel) Name() string {
	var names []string
	for _, ch := range m.Channels {
		if ch != nil {
			names = append(names, ch.Name())
		}
	}
	if len(names) == 0 {
		return "multi_host_none"
	}
	return strings.Join(names, "+")
}

func (m *MultiHostChannel) Available(targetID string) bool {
	return m.channelFor(targetID) != nil
}

func (m *MultiHostChannel) Enforce(ctx context.Context, targetID string, req EnforceRequest) (EnforceReceipt, error) {
	ch := m.channelFor(targetID)
	if ch == nil {
		return EnforceReceipt{}, errors.New("containment: no host channel available for target " + targetID)
	}
	return ch.Enforce(ctx, targetID, req)
}

func (m *MultiHostChannel) channelFor(targetID string) HostChannel {
	if m == nil {
		return nil
	}
	for _, ch := range m.Channels {
		if ch != nil && ch.Available(targetID) {
			return ch
		}
	}
	return nil
}

// sshClient returns the address and the server port of the SSH session that started KYUU, if there is one.
func sshClient() (netip.Addr, string) {
	f := strings.Fields(os.Getenv("SSH_CLIENT"))
	if len(f) != 3 {
		return netip.Addr{}, ""
	}
	a, err := netip.ParseAddr(f[0])
	if err != nil {
		return netip.Addr{}, ""
	}
	return a.Unmap(), f[2]
}
