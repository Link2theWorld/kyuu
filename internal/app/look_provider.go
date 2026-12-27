package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/target"
)

var _ agents.LookProvider = (*lookProvider)(nil)

// lookProvider lets specialists ask only the operator's configured ssh/local targets, never an arbitrary host.
type lookProvider struct {
	targets map[string]core.TargetConfig
	servers []string
	col     *target.EphemeralSSHCollector
	ledger  *security.Ledger
}

func newLookProvider(cfg *core.Config, ledger *security.Ledger, opts V4ProviderOptions, clock func() time.Time) *lookProvider {
	if cfg == nil {
		return nil
	}
	targets := make(map[string]core.TargetConfig, len(cfg.Targets))
	for _, t := range cfg.Targets {
		if t.ID == "" || (t.Type != core.TargetTypeSSH && t.Type != core.TargetTypeLocal) {
			continue
		}
		targets[t.ID] = t
	}
	if len(targets) == 0 {
		return nil
	}
	servers := make([]string, 0, len(targets))
	for id := range targets {
		servers = append(servers, id)
	}
	sort.Strings(servers)
	if clock == nil {
		clock = time.Now
	}
	return &lookProvider{
		targets: targets,
		servers: servers,
		col:     buildV4SSHCollector(opts, clock),
		ledger:  ledger,
	}
}

func (p *lookProvider) Servers() []string {
	if p == nil {
		return nil
	}
	return append([]string(nil), p.servers...)
}

func (p *lookProvider) Look(ctx context.Context, server, look, arg string) (any, error) {
	if p == nil {
		return nil, errors.New("app: look provider is not configured")
	}
	tc, ok := p.targets[server]
	if !ok {
		return nil, fmt.Errorf("app: %s is not a configured target ID", core.SanitizeUntrustedText(server, 80))
	}
	req := target.LookRequest{Look: look, Arg: arg}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if p.ledger != nil {
		if _, err := p.ledger.Append("agent.look", "agent", tc.ID, map[string]string{"look": req.Look, "arg": req.Arg}); err != nil {
			return nil, fmt.Errorf("app: record look in ledger: %w", err)
		}
	}
	return p.col.Look(ctx, tc, req)
}
