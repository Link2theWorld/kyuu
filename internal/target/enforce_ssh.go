package target

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"golang.org/x/crypto/ssh"
)

// EnforceRemoteCommand is sent as the SSH command; the forced command in authorized_keys runs
// /usr/local/sbin/kyuu-enforce regardless.
const EnforceRemoteCommand = "kyuu-enforce"

const enforceRequestTimeout = 90 * time.Second

// ErrEnforceChannelNotConfigured is returned for targets without the separate write identity.
var ErrEnforceChannelNotConfigured = errors.New("target: enforce channel not configured (set enforce_key_vault_ref on an ssh target)")

// EnforceSSHChannel sends typed kyuu-enforce requests over SSH with the separate write identity
// (enforce_ssh_user + enforce_key_vault_ref). It never uses the read-only key or an ssh-agent.
type EnforceSSHChannel struct {
	Targets                   map[string]core.TargetConfig
	Vault                     *security.Vault
	KnownHostsPath            string
	TrustedHostKeyFingerprint string
	HostKeyCallback           ssh.HostKeyCallback
	DialContext               func(ctx context.Context, network, addr string) (net.Conn, error)
	ConnectTimeout            time.Duration
	Runner                    SSHRunner

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

var _ containment.HostChannel = (*EnforceSSHChannel)(nil)

// NewEnforceSSHChannel indexes the configured targets.
func NewEnforceSSHChannel(targets []core.TargetConfig, vault *security.Vault) *EnforceSSHChannel {
	m := make(map[string]core.TargetConfig, len(targets))
	for _, t := range targets {
		m[t.ID] = t
	}
	return &EnforceSSHChannel{Targets: m, Vault: vault, ConnectTimeout: defaultSSHConnectTimeout}
}

// Name identifies the channel in receipts.
func (c *EnforceSSHChannel) Name() string { return "ssh_kyuu_enforce" }

// Available reports whether targetID is an SSH target with the write identity configured.
func (c *EnforceSSHChannel) Available(targetID string) bool {
	if c == nil {
		return false
	}
	t, ok := c.Targets[targetID]
	return ok && t.EnforceChannelConfigured()
}

func (c *EnforceSSHChannel) lockFor(targetID string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locks == nil {
		c.locks = make(map[string]*sync.Mutex)
	}
	l, ok := c.locks[targetID]
	if !ok {
		l = &sync.Mutex{}
		c.locks[targetID] = l
	}
	return l
}

// collectorFor returns a collector and target copy that authenticate only with the enforce key.
func (c *EnforceSSHChannel) collectorFor(t core.TargetConfig) (*EphemeralSSHCollector, core.TargetConfig) {
	col := &EphemeralSSHCollector{
		Vault:                     c.Vault,
		UseSSHAgent:               false,
		KnownHostsPath:            c.KnownHostsPath,
		TrustedHostKeyFingerprint: c.TrustedHostKeyFingerprint,
		HostKeyCallback:           c.HostKeyCallback,
		DialContext:               c.DialContext,
		ConnectTimeout:            c.ConnectTimeout,
		Runner:                    c.Runner,
	}
	wt := t
	wt.PrivateKeyVaultRef = strings.TrimSpace(t.EnforceKeyVaultRef)
	wt.SSHUser = t.EffectiveEnforceSSHUser()
	return col, wt
}

// Enforce sends one request and parses the receipt. Requests to the same target are serialized.
func (c *EnforceSSHChannel) Enforce(ctx context.Context, targetID string, req containment.EnforceRequest) (containment.EnforceReceipt, error) {
	if !c.Available(targetID) {
		return containment.EnforceReceipt{}, ErrEnforceChannelNotConfigured
	}
	body, err := req.Render()
	if err != nil {
		return containment.EnforceReceipt{}, err
	}
	l := c.lockFor(targetID)
	l.Lock()
	defer l.Unlock()

	col, wt := c.collectorFor(c.Targets[targetID])
	host, port, user, err := resolveSSHEndpoint(wt)
	if err != nil {
		return containment.EnforceReceipt{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, enforceRequestTimeout)
	defer cancel()
	res, runErr := col.execSSH(ctx, wt, SSHExecRequest{
		TargetID: targetID,
		Host:     host,
		Port:     port,
		User:     user,
		Command:  EnforceRemoteCommand,
		Stdin:    strings.NewReader(body),
	})
	rc, perr := containment.ParseEnforceReceipt(res.Stdout)
	if perr != nil {
		if runErr != nil {
			return containment.EnforceReceipt{}, fmt.Errorf("target: kyuu-enforce on %s: %w", targetID, runErr)
		}
		return containment.EnforceReceipt{}, fmt.Errorf("target: kyuu-enforce on %s: %w", targetID, perr)
	}
	if !rc.OK() {
		return rc, fmt.Errorf("target: kyuu-enforce on %s refused %s: %s", targetID, req.Op, rc.Error)
	}
	return rc, nil
}

// Inspect queries live KYUU-managed firewall rules on targetID via the kyuu-enforce SSH channel.
func (c *EnforceSSHChannel) Inspect(ctx context.Context, targetID string) (containment.EnforceReceipt, error) {
	rc, err := c.Enforce(ctx, targetID, containment.EnforceRequest{Op: containment.EnforceInspect})
	if err == nil && rc.OK() {
		return rc, nil
	}
	return c.Enforce(ctx, targetID, containment.EnforceRequest{Op: containment.EnforceList})
}
