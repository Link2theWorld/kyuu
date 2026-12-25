package collectors

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// Options customizes collector registration in RegisterAll.
type Options struct {
	Config          *core.Config
	Vault           *security.Vault
	HTTPClient      *http.Client
	HostKeyCallback ssh.HostKeyCallback
	ProbePorts      []int
}

// Option mutates Options for RegisterAll.
type Option func(*Options)

// WithConfig binds a *core.Config to collectors (governing ExternalView gating).
func WithConfig(cfg *core.Config) Option {
	return func(o *Options) { o.Config = cfg }
}

// WithVault binds an unlocked *security.Vault for resolving SSH private keys and probe auth tokens.
func WithVault(v *security.Vault) Option {
	return func(o *Options) { o.Vault = v }
}

// WithHTTPClient overrides the HTTP client used by DockerProxyCollector and ExternalViewCollector.
func WithHTTPClient(c *http.Client) Option {
	return func(o *Options) { o.HTTPClient = c }
}

// WithHostKeyCallback sets a fallback SSH host key verification callback when KnownHostsPath is unset.
func WithHostKeyCallback(cb ssh.HostKeyCallback) Option {
	return func(o *Options) { o.HostKeyCallback = cb }
}

// WithProbePorts sets explicit candidate TCP ports for direct ExternalView probing.
func WithProbePorts(ports []int) Option {
	return func(o *Options) { o.ProbePorts = ports }
}

// RegisterAll registers all built-in read-only Collector plugins ("fixture", "local", "ssh",
// "docker_proxy", and "external_view") into reg.
func RegisterAll(reg *core.Registry, opts ...Option) error {
	if reg == nil {
		return errors.New("collectors: nil registry")
	}
	var cfg Options
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	dockerCol := NewDockerProxyCollector(cfg.HTTPClient)

	fixtureCol := NewFixtureCollector(cfg.Config)

	localCol := NewLocalCollector()
	localCol.DockerClient = dockerCol

	sshCol := NewSSHCollector(cfg.Vault)
	sshCol.HostKeyCallback = cfg.HostKeyCallback
	sshCol.DockerClient = dockerCol

	extCol := NewExternalViewCollector(cfg.Config, cfg.Vault)
	extCol.HTTPClient = cfg.HTTPClient
	extCol.ProbePorts = cfg.ProbePorts

	for _, c := range []core.Collector{fixtureCol, localCol, sshCol, dockerCol, extCol} {
		if err := reg.RegisterCollector(c); err != nil {
			return err
		}
	}
	return nil
}

// CheckHostData returns an error when nothing in facts comes from the host itself, as after the collection of a
// wrong directory: that still gives a host.meta and a host.firewall fact.
func CheckHostData(target core.TargetConfig, facts []core.Fact) error {
	for _, f := range facts {
		switch {
		case f.Kind == FactHostMeta && f.Data["os_id"] == "":
		case f.Kind == FactHostFirewall && f.Data["known"] == false:
		case f.Kind == FactExternalExposure, f.Kind == core.FactKindUnread:
		default:
			return nil
		}
	}
	return fmt.Errorf("collectors: no host data in %q", cmp.Or(target.FixturePath, target.LocalRoot, target.Host))
}

// NoteMissingPaths adds the paths of target that do not exist to the unread parts of the host.meta fact in facts. The
// compose_paths of an SSH target are not looked for: fixes name them as paths on the server.
func NoteMissingPaths(target core.TargetConfig, facts []core.Fact) {
	files := hostFiles{root: cmp.Or(target.FixturePath, target.LocalRoot, "/")}
	exists := func(path string) bool {
		_, err := os.Stat(path)
		return !errors.Is(err, fs.ErrNotExist)
	}
	look := func(field string, paths []string) {
		for _, path := range paths {
			_, inRoot := resolveVirtualAndRealPath(files.root, path)
			if strings.TrimSpace(path) != "" && !exists(path) && !exists(inRoot) {
				files.unread = append(files.unread, UnreadItem{Section: field, What: path, Reason: "not found on the KYUU host"})
			}
		}
	}
	look("repo_paths", target.RepoPaths)
	if target.Type != core.TargetTypeSSH {
		look("compose_paths", target.ComposePaths)
	}
	look("proxy_config_paths", target.ProxyConfigPaths)
	files.markUnread(facts)
}

// CollectTarget dispatches collection for a single TargetConfig via the registered collectors in reg,
// appending optional external_view facts for non-fixture targets when ExternalView is enabled.
func CollectTarget(ctx context.Context, reg *core.Registry, target core.TargetConfig) ([]core.Fact, error) {
	if reg == nil {
		return nil, errors.New("collectors: nil registry")
	}
	tt := target.Type
	if tt == "" {
		switch {
		case target.FixturePath != "":
			tt = core.TargetTypeFixture
		case target.LocalRoot != "":
			tt = core.TargetTypeLocal
		default:
			tt = core.TargetTypeSSH
		}
	}

	var primaryID string
	switch tt {
	case core.TargetTypeFixture:
		primaryID = "fixture"
	case core.TargetTypeLocal:
		primaryID = "local"
	case core.TargetTypeSSH:
		primaryID = "ssh"
	default:
		return nil, fmt.Errorf("collectors: unsupported target type %q", tt)
	}

	col, ok := reg.Collector(primaryID)
	if !ok {
		return nil, fmt.Errorf("collectors: collector %q not registered", primaryID)
	}
	facts, err := col.Collect(ctx, target)
	if err != nil {
		return nil, err
	}

	if tt != core.TargetTypeFixture {
		if extCol, hasExt := reg.Collector("external_view"); hasExt {
			extFacts, extErr := extCol.Collect(ctx, target)
			if extErr != nil {
				return nil, extErr
			}
			facts = append(facts, extFacts...)
		}
	}
	return facts, nil
}
