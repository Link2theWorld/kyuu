package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/forensics"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/nday"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// V4ProviderOptions configures the five real v0.4 capability providers bridging
// internal/target, internal/forensics, internal/containment, and KYUU's deterministic engines.
type V4ProviderOptions struct {
	WorkspaceRoot      string
	ForensicsDir       string
	ContainmentDir     string
	BaseConfig         *core.Config
	Store              *store.Store
	Vault              *security.Vault
	Ledger             *security.Ledger
	HTTPClient         *http.Client
	Clock              func() time.Time
	ExtraPlugins       func(*core.Registry) error
	EnableCT           bool
	EnableVersionProbe bool
	SSHKeyPath         string
	SSHKeyPEM          []byte
	SSHKeyVaultRef     string
	HostKeyFingerprint string
	KnownHostsPath     string
	DockerProxyURL     string
	L0Collector        *target.L0Collector
	SSHRunner          target.SSHRunner
	SigningKey         ed25519.PrivateKey
	ContainmentMode    containment.Mode
	ContainmentPolicy  *containment.Policy
	ContainmentDrivers *containment.Drivers
	CommandRunner      containment.CommandRunner
	WAF                agents.WAFProvider
	Firewall           agents.FirewallHotDeployProvider
}

// V4ProviderSuite bundles the concrete v0.4 provider implementations and cleanup hooks.
type V4ProviderSuite struct {
	Target            *V4TargetReconProvider
	Rules             *V4RuleAuditProvider
	Forensics         *V4ForensicsProvider
	Deception         *V4DeceptionProvider
	Containment       *V4ContainmentProvider
	WAF               agents.WAFProvider
	Firewall          agents.FirewallHotDeployProvider
	ContainmentEngine *containment.Engine
	cleanupFn         func()
}

// Providers returns the agents.Providers interface bundle wired for agents.Orchestrator.
func (s *V4ProviderSuite) Providers() agents.Providers {
	if s == nil {
		return agents.Providers{}
	}
	return agents.Providers{
		Target:      s.Target,
		Rules:       s.Rules,
		Forensics:   s.Forensics,
		Deception:   s.Deception,
		Containment: s.Containment,
		WAF:         s.WAF,
		Firewall:    s.Firewall,
	}
}

// Close releases temporary unpacked vulnerability intelligence assets held by RuleAuditProvider.
func (s *V4ProviderSuite) Close() {
	if s != nil && s.cleanupFn != nil {
		s.cleanupFn()
	}
}

// ParseContainmentMode normalizes CLI/config containment mode strings ("observe", "dry-run", "dry_run", "auto", "auto-contain", "auto_contain").
func ParseContainmentMode(raw string) (containment.Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "observe":
		return containment.ModeObserve, nil
	case "dry-run", "dry_run", "dryrun":
		return containment.ModeDryRun, nil
	case "auto", "auto-contain", "auto_contain", "autocontain":
		return containment.ModeAutoContain, nil
	default:
		return "", fmt.Errorf("app: unsupported containment mode %q (want observe, dry-run, or auto)", raw)
	}
}

// ParseMissionMode normalizes CLI mission mode strings ("posture", "hunt", "ir") into agents.MissionMode.
func ParseMissionMode(raw string) (agents.MissionMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "posture", "posture_defense", "posture-defense":
		return agents.ModePostureDefense, nil
	case "hunt", "intrusion_hunt", "intrusion-hunt":
		return agents.ModeIntrusionHunt, nil
	case "ir", "emergency_ir", "emergency-ir", "incident":
		return agents.ModeEmergencyIR, nil
	default:
		return "", fmt.Errorf("app: unsupported mission mode %q (want posture, hunt, or ir)", raw)
	}
}

// NewV4Providers constructs and cross-wires all five v0.4 multi-agent & DFIR capability providers.
func NewV4Providers(opts V4ProviderOptions) (*V4ProviderSuite, error) {
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	sshCol := buildV4SSHCollector(opts, clock)

	l0Col := opts.L0Collector
	if l0Col == nil {
		l0Col = target.NewL0Collector()
		l0Col.Now = clock
		if opts.HTTPClient != nil {
			l0Col.HTTP = opts.HTTPClient
		}
	}
	if opts.BaseConfig != nil && l0Col.ConfiguredTargets == nil {
		l0Col.ConfiguredTargets = opts.BaseConfig.Targets
	}
	if opts.EnableCT {
		l0Col.EnableCTDiscovery = true
	}
	if opts.EnableVersionProbe {
		l0Col.VersionProbe = true
	}

	forensicsDir := strings.TrimSpace(opts.ForensicsDir)
	if forensicsDir == "" {
		if strings.TrimSpace(opts.WorkspaceRoot) != "" {
			forensicsDir = filepath.Join(strings.TrimSpace(opts.WorkspaceRoot), "forensics")
		} else {
			forensicsDir = filepath.Join(".kyuu", "forensics")
		}
	}

	containmentDir := strings.TrimSpace(opts.ContainmentDir)
	if containmentDir == "" {
		if strings.TrimSpace(opts.WorkspaceRoot) != "" {
			containmentDir = filepath.Join(strings.TrimSpace(opts.WorkspaceRoot), "containment")
		} else {
			containmentDir = filepath.Join(".kyuu", "containment")
		}
	}

	forensicsProv := &V4ForensicsProvider{
		OutputDir:      forensicsDir,
		Vault:          opts.Vault,
		Ledger:         opts.Ledger,
		HTTPClient:     opts.HTTPClient,
		SSHCollector:   sshCol,
		DockerProxyURL: strings.TrimSpace(opts.DockerProxyURL),
		SigningKey:     opts.SigningKey,
		Clock:          clock,
		Config:         opts.BaseConfig,
		snapshots:      make(map[string]forensics.Snapshot),
		byTargetID:     make(map[string]string),
	}

	targetProv := &V4TargetReconProvider{
		WorkspaceRoot:  strings.TrimSpace(opts.WorkspaceRoot),
		BaseConfig:     opts.BaseConfig,
		L0:             l0Col,
		SSH:            sshCol,
		Forensics:      forensicsProv,
		DockerProxyURL: strings.TrimSpace(opts.DockerProxyURL),
		KnownHostsPath: strings.TrimSpace(opts.KnownHostsPath),
		SSHKeyVaultRef: strings.TrimSpace(opts.SSHKeyVaultRef),
		specs:          make(map[string]target.Spec),
	}

	baseCfg := opts.BaseConfig
	if baseCfg == nil {
		def := core.DefaultConfig()
		def.ApplyDefaults()
		baseCfg = &def
	}
	rulesProv, cleanupFn, err := newV4RuleAuditProvider(baseCfg, opts.Store, opts.Vault, opts.HTTPClient, opts.ExtraPlugins, clock)
	if err != nil {
		return nil, err
	}
	rulesProv.targetRecon = targetProv

	deceptionProv := &V4DeceptionProvider{
		Store:  opts.Store,
		Ledger: opts.Ledger,
		Vault:  opts.Vault,
		Config: baseCfg,
		Clock:  clock,
	}

	policy := containment.DefaultPolicy()
	policy.AllowCriticalCompromise = true
	if opts.ContainmentPolicy != nil {
		policy = *opts.ContainmentPolicy
	}
	if opts.ContainmentMode.Valid() {
		policy.Mode = opts.ContainmentMode
	}

	containmentProv, engine, err := newV4ContainmentProvider(v4ContainmentConfig{
		BasePolicy:     policy,
		Drivers:        opts.ContainmentDrivers,
		CommandRunner:  opts.CommandRunner,
		Forensics:      forensicsProv,
		TargetResolver: targetProv,
		Vault:          opts.Vault,
		Ledger:         opts.Ledger,
		BundleDir:      containmentDir,
		Clock:          clock,
	})
	if err != nil {
		cleanupFn()
		return nil, err
	}

	return &V4ProviderSuite{
		Target:            targetProv,
		Rules:             rulesProv,
		Forensics:         forensicsProv,
		Deception:         deceptionProv,
		Containment:       containmentProv,
		WAF:               opts.WAF,
		Firewall:          opts.Firewall,
		ContainmentEngine: engine,
		cleanupFn:         cleanupFn,
	}, nil
}

func buildV4SSHCollector(opts V4ProviderOptions, clock func() time.Time) *target.EphemeralSSHCollector {
	sshCol := target.NewEphemeralSSHCollector(opts.Vault)
	sshCol.Now = clock
	sshCol.PrivateKeyPath = strings.TrimSpace(opts.SSHKeyPath)
	if len(opts.SSHKeyPEM) > 0 {
		sshCol.PrivateKeyPEM = append([]byte(nil), opts.SSHKeyPEM...)
	}
	sshCol.PrivateKeyVaultRef = strings.TrimSpace(opts.SSHKeyVaultRef)
	sshCol.KnownHostsPath = strings.TrimSpace(opts.KnownHostsPath)
	sshCol.TrustedHostKeyFingerprint = strings.TrimSpace(opts.HostKeyFingerprint)
	sshCol.ForensicScript = forensics.CollectorScript()
	if opts.HTTPClient != nil {
		sshCol.DockerClient = collectors.NewDockerProxyCollector(opts.HTTPClient)
	}
	if opts.SSHRunner != nil {
		sshCol.Runner = opts.SSHRunner
	}
	return sshCol
}

// ---------------------------------------------------------------------------
// 1. TargetReconProvider (internal/target + collectors.{Local,Fixture} + secrets)
// ---------------------------------------------------------------------------

// V4TargetReconProvider implements agents.TargetReconProvider over internal/target.
type V4TargetReconProvider struct {
	WorkspaceRoot  string
	BaseConfig     *core.Config
	L0             *target.L0Collector
	SSH            *target.EphemeralSSHCollector
	Forensics      *V4ForensicsProvider
	DockerProxyURL string
	KnownHostsPath string
	SSHKeyVaultRef string

	mu    sync.RWMutex
	specs map[string]target.Spec

	l1Mu     sync.Mutex
	cachedL1 map[string][]core.Fact
	failedL1 map[string]error
}

// ResolveTarget parses a zero-config single-target expression and bootstraps an ephemeral *core.Config.
func (p *V4TargetReconProvider) ResolveTarget(_ context.Context, raw string) (agents.TargetSpec, error) {
	spec, err := resolveTarget(raw, p.BaseConfig)
	if err != nil {
		return agents.TargetSpec{}, err
	}
	if strings.TrimSpace(spec.TargetID) == "" {
		spec.TargetID = spec.Slug()
	}

	cfg, err := p.bootstrapTargetConfig(spec)
	if err != nil {
		return agents.TargetSpec{}, err
	}

	p.mu.Lock()
	if p.specs == nil {
		p.specs = make(map[string]target.Spec)
	}
	p.specs[spec.TargetID] = spec
	p.specs[strings.TrimSpace(raw)] = spec
	p.mu.Unlock()

	return convertTargetSpecToAgents(spec, cfg), nil
}

// CollectL0 runs passive zero-credential L0 external reconnaissance on spec.
func (p *V4TargetReconProvider) CollectL0(ctx context.Context, agentSpec agents.TargetSpec) ([]core.Fact, error) {
	spec, err := p.lookupOrResolveSpec(agentSpec)
	if err != nil {
		return nil, err
	}
	l0 := p.L0
	if l0 == nil {
		l0 = target.NewL0Collector()
	}
	return l0.CollectSpec(ctx, spec)
}

// CollectL1 runs agentless L1 SSH streaming or local/fixture + static secret collection (single-flight cached per target).
func (p *V4TargetReconProvider) CollectL1(ctx context.Context, agentSpec agents.TargetSpec) ([]core.Fact, error) {
	if !agentSpec.SupportsL1() {
		return nil, nil
	}
	cacheKey := firstNonEmpty(agentSpec.TargetID, agentSpec.Raw)
	p.l1Mu.Lock()
	defer p.l1Mu.Unlock()

	if err := p.failedL1[cacheKey]; err != nil {
		return nil, err
	}
	if cacheKey != "" && p.cachedL1 != nil {
		if prev, ok := p.cachedL1[cacheKey]; ok {
			out := make([]core.Fact, len(prev))
			copy(out, prev)
			return out, nil
		}
	}

	facts, err := p.collectL1Uncached(ctx, agentSpec)
	if err != nil {
		// Other agents ask for the same facts: one login attempt is enough.
		if cacheKey != "" && ctx.Err() == nil {
			if p.failedL1 == nil {
				p.failedL1 = make(map[string]error)
			}
			p.failedL1[cacheKey] = err
		}
		return nil, err
	}
	if cacheKey != "" {
		if p.cachedL1 == nil {
			p.cachedL1 = make(map[string][]core.Fact)
		}
		cachedCopy := make([]core.Fact, len(facts))
		copy(cachedCopy, facts)
		p.cachedL1[cacheKey] = cachedCopy
	}
	return facts, nil
}

// EnsureL1Facts merges single-flight cached L1 facts into existing facts when target supports L1,
// eliminating parallel Stage-1 goroutine races between SurfaceAgent and IdentityAgent.
func (p *V4TargetReconProvider) EnsureL1Facts(ctx context.Context, agentSpec agents.TargetSpec, existing []core.Fact) []core.Fact {
	if p == nil || !agentSpec.SupportsL1() {
		return existing
	}
	l1Facts, err := p.CollectL1(ctx, agentSpec)
	if err != nil || len(l1Facts) == 0 {
		return existing
	}
	if len(existing) == 0 {
		return l1Facts
	}
	seen := make(map[string]bool, len(existing)+len(l1Facts))
	merged := make([]core.Fact, 0, len(existing)+len(l1Facts))
	for _, f := range existing {
		k := f.TargetID + "\x00" + f.Kind + "\x00" + f.Key
		seen[k] = true
		merged = append(merged, f)
	}
	for _, f := range l1Facts {
		k := f.TargetID + "\x00" + f.Kind + "\x00" + f.Key
		if !seen[k] {
			seen[k] = true
			merged = append(merged, f)
		}
	}
	return merged
}

func (p *V4TargetReconProvider) collectL1Uncached(ctx context.Context, agentSpec agents.TargetSpec) ([]core.Fact, error) {
	spec, err := p.lookupOrResolveSpec(agentSpec)
	if err != nil {
		return nil, err
	}
	tc := p.targetConfigFor(spec, agentSpec)

	var facts []core.Fact
	switch spec.Kind {
	case target.KindSSH:
		sshCol := p.SSH
		if sshCol == nil {
			sshCol = target.NewEphemeralSSHCollector(nil)
		}
		sshFacts, err := sshCol.Collect(ctx, tc)
		if err != nil {
			return nil, err
		}
		facts = append(facts, sshFacts...)
		if p.Forensics != nil {
			if fFacts, fErr := p.Forensics.tryPreCaptureFacts(ctx, agentSpec, tc); fErr == nil && len(fFacts) > 0 {
				facts = append(facts, fFacts...)
			}
		}

	case target.KindFixture:
		fc := collectors.NewFixtureCollector(agentSpec.Config)
		fFacts, err := fc.Collect(ctx, tc)
		if err != nil {
			return nil, err
		}
		facts = append(facts, fFacts...)

		secTc := tc
		if len(secTc.RepoPaths) == 0 && strings.TrimSpace(tc.FixturePath) != "" {
			secTc.RepoPaths = []string{tc.FixturePath}
		}
		if sFacts, sErr := collectStaticSecrets(ctx, secTc); sErr == nil && len(sFacts) > 0 {
			facts = append(facts, sFacts...)
		}
		if p.Forensics != nil {
			if dfirFacts, fErr := p.Forensics.tryPreCaptureFacts(ctx, agentSpec, tc); fErr == nil && len(dfirFacts) > 0 {
				facts = append(facts, dfirFacts...)
			}
		}

	case target.KindLocal:
		lc := collectors.NewLocalCollector()
		lFacts, err := lc.Collect(ctx, tc)
		if err != nil {
			return nil, err
		}
		facts = append(facts, lFacts...)
		if sFacts, sErr := collectStaticSecrets(ctx, tc); sErr == nil && len(sFacts) > 0 {
			facts = append(facts, sFacts...)
		}
		if p.Forensics != nil && hasSimulatedForensicLayout(spec.LocalPath) {
			if dfirFacts, fErr := p.Forensics.tryPreCaptureFacts(ctx, agentSpec, tc); fErr == nil && len(dfirFacts) > 0 {
				facts = append(facts, dfirFacts...)
			}
		}

	default:
		return nil, nil
	}

	if err := collectors.CheckHostData(tc, facts); err != nil {
		return nil, err
	}
	return facts, nil
}

// DiscoverTopology maps target.DiscoverTopology into agents.AssetGraph per verified field contract.
func (p *V4TargetReconProvider) DiscoverTopology(ctx context.Context, agentSpec agents.TargetSpec, facts []core.Fact) (agents.AssetGraph, error) {
	spec, err := p.lookupOrResolveSpec(agentSpec)
	if err != nil {
		return agents.AssetGraph{}, err
	}
	mergedFacts := p.EnsureL1Facts(ctx, agentSpec, facts)
	tg := target.DiscoverTopology(spec, mergedFacts)
	return convertAssetGraphToAgents(tg), nil
}

func (p *V4TargetReconProvider) lookupOrResolveSpec(agentSpec agents.TargetSpec) (target.Spec, error) {
	p.mu.RLock()
	if s, ok := p.specs[agentSpec.TargetID]; ok && s.Kind.Valid() {
		p.mu.RUnlock()
		return s, nil
	}
	if s, ok := p.specs[strings.TrimSpace(agentSpec.Raw)]; ok && s.Kind.Valid() {
		p.mu.RUnlock()
		return s, nil
	}
	p.mu.RUnlock()

	raw := firstNonEmpty(agentSpec.Raw, agentSpec.LocalPath, agentSpec.Host, agentSpec.TargetID)
	spec, err := target.Resolve(raw)
	if err != nil {
		return target.Spec{}, err
	}
	if strings.TrimSpace(agentSpec.TargetID) != "" {
		spec.TargetID = strings.TrimSpace(agentSpec.TargetID)
	}
	p.mu.Lock()
	if p.specs == nil {
		p.specs = make(map[string]target.Spec)
	}
	p.specs[spec.TargetID] = spec
	p.mu.Unlock()
	return spec, nil
}

func (p *V4TargetReconProvider) bootstrapTargetConfig(spec target.Spec) (*core.Config, error) {
	tc := p.applyTargetOverrides(spec.ToTargetConfig())
	if p.BaseConfig != nil {
		cp := *p.BaseConfig
		replaced := false
		targets := make([]core.TargetConfig, len(cp.Targets))
		copy(targets, cp.Targets)
		for i := range targets {
			if targets[i].ID == tc.ID || (tc.Host != "" && targets[i].Host == tc.Host) {
				known := targets[i]
				tc.PrivateKeyVaultRef = firstNonEmpty(tc.PrivateKeyVaultRef, known.PrivateKeyVaultRef)
				tc.KnownHostsPath = firstNonEmpty(tc.KnownHostsPath, known.KnownHostsPath)
				tc.DockerProxyURL = firstNonEmpty(tc.DockerProxyURL, known.DockerProxyURL)
				if known.Type == core.TargetTypeSSH && tc.Type == known.Type {
					tc.PublicIP = firstNonEmpty(known.PublicIP, tc.PublicIP)
					tc.Platform = known.Platform
					tc.EnforceSSHUser, tc.EnforceKeyVaultRef = known.EnforceSSHUser, known.EnforceKeyVaultRef
				}
				targets[i] = tc
				replaced = true
				break
			}
		}
		if !replaced {
			targets = append(targets, tc)
		}
		cp.Targets = targets
		cp.ApplyDefaults()
		return &cp, nil
	}

	cfg, err := spec.BootstrapConfig(p.WorkspaceRoot)
	if err != nil {
		return nil, err
	}
	if len(cfg.Targets) > 0 {
		cfg.Targets[0] = tc
	} else {
		cfg.Targets = []core.TargetConfig{tc}
	}
	return cfg, nil
}

func (p *V4TargetReconProvider) applyTargetOverrides(tc core.TargetConfig) core.TargetConfig {
	if strings.TrimSpace(p.DockerProxyURL) != "" && strings.TrimSpace(tc.DockerProxyURL) == "" {
		tc.DockerProxyURL = strings.TrimSpace(p.DockerProxyURL)
	}
	if strings.TrimSpace(p.KnownHostsPath) != "" && strings.TrimSpace(tc.KnownHostsPath) == "" {
		tc.KnownHostsPath = strings.TrimSpace(p.KnownHostsPath)
	}
	if strings.TrimSpace(p.SSHKeyVaultRef) != "" && strings.TrimSpace(tc.PrivateKeyVaultRef) == "" {
		tc.PrivateKeyVaultRef = strings.TrimSpace(p.SSHKeyVaultRef)
	}
	return tc
}

func (p *V4TargetReconProvider) targetConfigFor(spec target.Spec, agentSpec agents.TargetSpec) core.TargetConfig {
	if agentSpec.Config != nil {
		for _, t := range agentSpec.Config.Targets {
			if t.ID == spec.TargetID || t.ID == agentSpec.TargetID {
				return p.applyTargetOverrides(t)
			}
		}
	}
	return p.applyTargetOverrides(spec.ToTargetConfig())
}

func convertTargetSpecToAgents(spec target.Spec, cfg *core.Config) agents.TargetSpec {
	caps := make([]agents.CollectionLevel, 0, len(spec.Capabilities)+1)
	seenCap := make(map[agents.CollectionLevel]bool)
	addCap := func(l target.Level) {
		var mapped agents.CollectionLevel
		switch l {
		case target.LevelL0External:
			mapped = agents.LevelL0External
		case target.LevelL1EphemeralSSH:
			mapped = agents.LevelL1EphemeralSSH
		case target.LevelL1LocalRead:
			mapped = agents.LevelL1LocalRead
		case target.LevelL2Topology:
			mapped = agents.LevelL2Topology
		default:
			mapped = agents.CollectionLevel(strings.ToLower(string(l)))
		}
		if mapped != "" && !seenCap[mapped] {
			seenCap[mapped] = true
			caps = append(caps, mapped)
		}
	}
	for _, c := range spec.Capabilities {
		addCap(c)
	}
	addCap(spec.Level)

	meta := map[string]string{
		"slug": spec.Slug(),
	}
	if spec.Name != "" {
		meta["name"] = spec.Name
	}
	if spec.IP != "" {
		meta["ip"] = spec.IP
	}
	if spec.CIDR != "" {
		meta["cidr"] = spec.CIDR
	}
	if spec.NormalizedURL != "" {
		meta["normalized_url"] = spec.NormalizedURL
	}

	return agents.TargetSpec{
		Raw:           spec.Raw,
		TargetID:      firstNonEmpty(spec.TargetID, spec.Slug()),
		Kind:          agents.TargetKind(spec.Kind),
		Scheme:        spec.Scheme,
		Host:          firstNonEmpty(spec.Host, spec.IP, spec.CIDR),
		Port:          spec.Port,
		SSHUser:       spec.SSHUser,
		LocalPath:     spec.LocalPath,
		ExpandedHosts: append([]string(nil), spec.ExpandedHosts...),
		Capabilities:  caps,
		Metadata:      meta,
		Config:        cfg,
	}
}

func convertAssetGraphToAgents(tg target.AssetGraph) agents.AssetGraph {
	nodes := make([]agents.AssetNode, 0, len(tg.Nodes))
	for _, n := range tg.Nodes {
		var meta map[string]string
		if len(n.Metadata) > 0 {
			meta = make(map[string]string, len(n.Metadata))
			for k, v := range n.Metadata {
				meta[k] = v
			}
		}
		if n.Source != "" {
			if meta == nil {
				meta = make(map[string]string, 1)
			}
			if _, exists := meta["source"]; !exists {
				meta["source"] = n.Source
			}
		}
		nodes = append(nodes, agents.AssetNode{
			ID:        n.ID,
			Kind:      string(n.Kind),
			Host:      n.Host,
			Address:   n.Address,
			Port:      n.Port,
			Role:      string(n.Role),
			Internal:  n.Internal,
			Reachable: n.Expandable,
			Metadata:  meta,
		})
	}

	edges := make([]agents.AssetEdge, 0, len(tg.Edges))
	for _, e := range tg.Edges {
		edges = append(edges, agents.AssetEdge{
			FromID:   e.From,
			ToID:     e.To,
			Relation: string(e.Relation),
			Protocol: e.Proto,
			Port:     e.Port,
			Detail:   e.Evidence,
		})
	}

	return agents.AssetGraph{
		RootTargetID: tg.RootID,
		Nodes:        nodes,
		Edges:        edges,
	}
}

func collectStaticSecrets(ctx context.Context, tc core.TargetConfig) ([]core.Fact, error) {
	reg := core.NewRegistry()
	if err := secrets.RegisterAll(reg); err != nil {
		return nil, err
	}
	col, ok := reg.Collector(secrets.CollectorIDScanner)
	if !ok {
		return nil, nil
	}
	return col.Collect(ctx, tc)
}

func hasSimulatedForensicLayout(localPath string) bool {
	clean := filepath.Clean(strings.TrimSpace(localPath))
	if clean == "" || clean == "/" || clean == "." {
		return false
	}
	for _, rel := range []string{"proc", "meta", filepath.Join("network", "ss_tupna.txt"), filepath.Join("etc", "ld.so.preload")} {
		if _, err := os.Stat(filepath.Join(clean, rel)); err == nil {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// 2. RuleAuditProvider (deterministic KYUU rules + DFIR rules + ztv2 + remediation)
// ---------------------------------------------------------------------------

// V4RuleAuditProvider evaluates collected core.Fact items across KYUU's deterministic rule plugins and 6-law Zero Trust engine.
type V4RuleAuditProvider struct {
	baseCfg     *core.Config
	reg         *core.Registry
	intelDB     *nday.IntelDB
	store       *store.Store
	targetRecon *V4TargetReconProvider
	clock       func() time.Time

	mu        sync.Mutex
	evaluated []core.Fact // the facts of the last evaluation
}

func newV4RuleAuditProvider(
	cfg *core.Config,
	st *store.Store,
	vault *security.Vault,
	httpClient *http.Client,
	extra func(*core.Registry) error,
	clock func() time.Time,
) (*V4RuleAuditProvider, func(), error) {
	eff := core.DefaultConfig()
	if cfg != nil {
		eff = *cfg
	}
	eff.ApplyDefaults()

	wrappedExtra := func(reg *core.Registry) error {
		if err := forensics.RegisterRules(reg); err != nil {
			return err
		}
		if col, ok := reg.Collector(identity.CollectorIDGitHubKeys); ok {
			if ghc, ok := col.(*identity.GitHubKeysCollector); ok && httpClient == nil {
				ghc.Offline = true
			}
		}
		if extra != nil {
			return extra(reg)
		}
		return nil
	}

	intelDB, cleanup, err := loadIntelDB(&eff)
	if err != nil {
		return nil, func() {}, err
	}
	reg, err := newRegistry(&eff, intelDB, vault, httpClient, wrappedExtra, clock)
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	return &V4RuleAuditProvider{
		baseCfg: &eff,
		reg:     reg,
		intelDB: intelDB,
		store:   st,
		clock:   clock,
	}, cleanup, nil
}

// StoreFacts stores the facts that the mission evaluated. It comes after the findings: facts without them pass for a
// host without problems.
func (p *V4RuleAuditProvider) StoreFacts(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.store.UpsertFacts(ctx, p.evaluated)
	return err
}

// EvaluateFacts runs selected (or all) deterministic KYUU rules, attaches remediation templates, and computes the 6-law Zero Trust score.
func (p *V4RuleAuditProvider) EvaluateFacts(ctx context.Context, req agents.RuleAuditRequest) (agents.RuleAuditResult, error) {
	if err := ctx.Err(); err != nil {
		return agents.RuleAuditResult{}, err
	}
	scanNow := req.Now.UTC()
	if req.Now.IsZero() {
		if p.clock != nil {
			scanNow = p.clock().UTC()
		} else {
			scanNow = time.Now().UTC()
		}
	}

	evalCfg := core.DefaultConfig()
	if p.baseCfg != nil {
		evalCfg = *p.baseCfg
	}
	if req.Target.Config != nil {
		evalCfg = *req.Target.Config
	}
	evalCfg.ApplyDefaults()

	factsToEval := req.Facts
	if p.targetRecon != nil && req.Target.SupportsL1() {
		factsToEval = p.targetRecon.EnsureL1Facts(ctx, req.Target, factsToEval)
	}

	p.mu.Lock()
	p.evaluated = factsToEval
	p.mu.Unlock()

	var loginHistory map[string]int
	if p.store != nil && len(factsToEval) > 0 {
		if lh, err := accumulateLoginHistory(ctx, p.store, factsToEval, scanNow); err == nil {
			loginHistory = lh
		}
	}

	evalCtx := core.NewEvalContext(factsToEval, &evalCfg, scanNow)
	for k, v := range loginHistory {
		evalCtx.LoginHistoryDays[k] = v
	}

	allowModule := buildRuleModuleFilter(req.Modules, hasForensicFacts(factsToEval))
	var findings []core.Finding
	for _, rule := range p.reg.Rules() {
		if !allowModule(rule.Module()) {
			continue
		}
		res, err := rule.Evaluate(ctx, evalCtx)
		if err != nil {
			return agents.RuleAuditResult{}, fmt.Errorf("app: evaluate rule %s: %w", rule.ID(), err)
		}
		findings = append(findings, res...)
	}

	for i := range findings {
		findings[i].SetEvidence(findings[i].Evidence)
		findings[i].EnsureFingerprint("")
	}
	findings = remediation.AttachRemediations(p.reg, findings, factsToEval)
	ranked := core.RankFindings(findings)

	ztFindings := ranked
	if len(req.ExistingFindings) > 0 {
		seen := make(map[string]bool, len(ranked)+len(req.ExistingFindings))
		combined := make([]core.Finding, 0, len(ranked)+len(req.ExistingFindings))
		for _, f := range ranked {
			f.EnsureFingerprint("")
			if !seen[f.Fingerprint] {
				seen[f.Fingerprint] = true
				combined = append(combined, f)
			}
		}
		for _, f := range req.ExistingFindings {
			f.EnsureFingerprint("")
			if !seen[f.Fingerprint] {
				seen[f.Fingerprint] = true
				combined = append(combined, f)
			}
		}
		ztFindings = core.RankFindings(combined)
	}

	res := agents.RuleAuditResult{
		Findings:  ranked,
		ZeroTrust: ztv2.EvaluateAllLaws(ctx, evalCtx, ztFindings),
	}
	if len(factsToEval) > 0 && allowModule(nday.ModuleName) {
		res.FailedSources = p.intelDB.FailedFeeds()
	}
	return res, nil
}

func hasForensicFacts(facts []core.Fact) bool {
	for _, f := range facts {
		if strings.HasPrefix(f.Kind, "forensics.") {
			return true
		}
	}
	return false
}

func buildRuleModuleFilter(modules []string, includeForensicsOnHostAudit bool) func(string) bool {
	if len(modules) == 0 {
		return func(string) bool { return true }
	}
	allowed := make(map[string]bool, len(modules)+3)
	for _, m := range modules {
		norm := normalizeRuleModuleName(m)
		if norm == "" {
			continue
		}
		allowed[norm] = true
		if norm == "zerotrust" {
			allowed["zero_trust"] = true
			allowed["ztv2"] = true
		}
		if norm == "cloud" {
			allowed["cloudflare"] = true
		}
		if norm == "identity" && includeForensicsOnHostAudit {
			allowed[forensics.ModuleName] = true
		}
	}
	return func(mod string) bool {
		norm := normalizeRuleModuleName(mod)
		if norm == "" {
			return true
		}
		return allowed[norm]
	}
}

func normalizeRuleModuleName(m string) string {
	s := strings.ToLower(strings.TrimSpace(m))
	s = strings.ReplaceAll(s, "-", "_")
	switch s {
	case "module_1_nday":
		return "nday"
	case "module_2_identity", "module_2_identity_ad":
		return "identity"
	case "module_2_secrets":
		return "secrets"
	case "module_3_egress":
		return "egress"
	case "module_4_zerotrust", "zero_trust", "ztv2":
		return "zerotrust"
	default:
		return s
	}
}

// ---------------------------------------------------------------------------
// 3. ForensicsProvider (SSH stdin streaming / fixture DFIR + 6 rules + STIX 2.1 + Ed25519 bundle)
// ---------------------------------------------------------------------------

type sshForensicStreamAdapter struct {
	ssh *target.EphemeralSSHCollector
}

func (a sshForensicStreamAdapter) RunForensicScript(ctx context.Context, tc core.TargetConfig, script string) (string, error) {
	if a.ssh == nil {
		return "", errors.New("app: EphemeralSSHCollector not configured for SSH forensic streaming")
	}
	capRes, err := a.ssh.StreamForensicTarget(ctx, tc, script)
	if err != nil {
		return "", err
	}
	return capRes.RawOutput, nil
}

// V4ForensicsProvider implements agents.ForensicsProvider over internal/forensics and target.EphemeralSSHCollector.
type V4ForensicsProvider struct {
	OutputDir      string
	Vault          *security.Vault
	Ledger         *security.Ledger
	HTTPClient     *http.Client
	SSHCollector   *target.EphemeralSSHCollector
	DockerProxyURL string
	SigningKey     ed25519.PrivateKey
	Clock          func() time.Time
	Config         *core.Config // optional; egress.approved_endpoints and egress.oob_services apply to AI service hosts

	mu         sync.RWMutex
	snapshots  map[string]forensics.Snapshot
	byTargetID map[string]string
}

func (p *V4ForensicsProvider) tryPreCaptureFacts(ctx context.Context, tSpec agents.TargetSpec, tc core.TargetConfig) ([]core.Fact, error) {
	snap, facts, err := p.collectRawSnapshot(ctx, tSpec, tc)
	if err != nil {
		return nil, err
	}
	snapID := p.cacheSnapshot(tSpec.TargetID, snap)
	_ = snapID
	return facts, nil
}

// CaptureRawSnapshot collects and caches a full forensics.Snapshot (preserving RawSections) for target.
func (p *V4ForensicsProvider) CaptureRawSnapshot(ctx context.Context, tSpec agents.TargetSpec) (forensics.Snapshot, string, []core.Fact, error) {
	p.mu.RLock()
	if snapID, ok := p.byTargetID[tSpec.TargetID]; ok && snapID != "" {
		if cached, exists := p.snapshots[snapID]; exists {
			p.mu.RUnlock()
			facts := forensics.SnapshotToFacts(forensics.ModuleName, cached.TargetID, cached)
			return cached, snapID, facts, nil
		}
	}
	p.mu.RUnlock()

	tc := targetConfigFromAgentSpec(tSpec, p.DockerProxyURL)
	snap, facts, err := p.collectRawSnapshot(ctx, tSpec, tc)
	if err != nil {
		return forensics.Snapshot{}, "", nil, err
	}
	snapID := p.cacheSnapshot(tSpec.TargetID, snap)
	return snap, snapID, facts, nil
}

func (p *V4ForensicsProvider) collectRawSnapshot(ctx context.Context, tSpec agents.TargetSpec, tc core.TargetConfig) (forensics.Snapshot, []core.Fact, error) {
	if strings.TrimSpace(tc.DockerProxyURL) == "" && strings.TrimSpace(p.DockerProxyURL) != "" {
		tc.DockerProxyURL = strings.TrimSpace(p.DockerProxyURL)
	}

	aiPolicy := forensics.AIServicePolicyFromConfig(p.Config)
	switch tSpec.Kind {
	case agents.TargetKindSSH:
		col := forensics.NewForensicCollector(sshForensicStreamAdapter{ssh: p.SSHCollector}, p.HTTPClient)
		col.AIPolicy = aiPolicy
		return col.CollectSnapshot(ctx, tc)

	case agents.TargetKindFixture:
		fixtureDir := firstNonEmpty(tc.FixturePath, tSpec.LocalPath)
		snap, facts, err := forensics.CollectFromFixtureWithPolicy(ctx, firstNonEmpty(tSpec.TargetID, tc.ID), fixtureDir, aiPolicy)
		if err != nil {
			return forensics.Snapshot{}, nil, err
		}
		if err := snap.AddContainerDiffs(ctx, p.HTTPClient, tc.DockerProxyURL); err != nil {
			return forensics.Snapshot{}, nil, err
		}
		if strings.TrimSpace(tc.DockerProxyURL) != "" {
			facts = forensics.SnapshotToFacts(forensics.ModuleName, snap.TargetID, snap)
		}
		return snap, facts, nil

	case agents.TargetKindLocal:
		col := forensics.NewForensicCollector(nil, p.HTTPClient)
		col.AIPolicy = aiPolicy
		return col.CollectSnapshot(ctx, tc)

	default:
		// External L0-only target: synthesize a deterministic metadata-only snapshot so hunt/IR sealing never fails unexpectedly.
		now := time.Now().UTC()
		if p.Clock != nil {
			now = p.Clock().UTC()
		}
		tid := firstNonEmpty(tSpec.TargetID, tSpec.Host, tSpec.Raw, "external-target")
		host := firstNonEmpty(tSpec.Host, tid)
		snap := forensics.Snapshot{
			TargetID: tid,
			Meta: forensics.HostForensicMeta{
				Hostname:         host,
				CollectorVersion: "0.4.0-l0",
				StartedAt:        now,
				CompletedAt:      now,
			},
			RawSections: map[string]string{
				"meta": fmt.Sprintf("hostname=%s\ntarget_kind=%s\ncollected_at=%s\n", host, tSpec.Kind, now.Format(time.RFC3339)),
			},
		}
		snap.Unread = forensics.UnreadParts(snap)
		return snap, forensics.SnapshotToFacts(forensics.ModuleName, tid, snap), nil
	}
}

func (p *V4ForensicsProvider) cacheSnapshot(targetID string, snap forensics.Snapshot) string {
	tid := firstNonEmpty(targetID, snap.TargetID, snap.Meta.Hostname, "target")
	snap.TargetID = tid
	ts := snap.Meta.CompletedAt
	if ts.IsZero() {
		if p.Clock != nil {
			ts = p.Clock().UTC()
		} else {
			ts = time.Now().UTC()
		}
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d|%d", tid, snap.Meta.Hostname, snap.Meta.BootID, ts.UnixNano(), len(snap.Processes))))
	snapID := "snap_" + hex.EncodeToString(sum[:8])

	p.mu.Lock()
	if p.snapshots == nil {
		p.snapshots = make(map[string]forensics.Snapshot)
	}
	if p.byTargetID == nil {
		p.byTargetID = make(map[string]string)
	}
	p.snapshots[snapID] = snap
	p.byTargetID[tid] = snapID
	p.mu.Unlock()
	return snapID
}

func (p *V4ForensicsProvider) lookupCachedSnapshot(snapID, targetID string, fallbackFacts []core.Fact) forensics.Snapshot {
	p.mu.RLock()
	if snapID != "" {
		if s, ok := p.snapshots[snapID]; ok {
			p.mu.RUnlock()
			return s
		}
	}
	if targetID != "" {
		if id, ok := p.byTargetID[targetID]; ok {
			if s, exists := p.snapshots[id]; exists {
				p.mu.RUnlock()
				return s
			}
		}
	}
	p.mu.RUnlock()

	return forensics.SnapshotFromFacts(firstNonEmpty(targetID, "target"), fallbackFacts)
}

// CaptureSnapshot captures a read-only DFIR snapshot, caches RawSections by SnapshotID, and returns a sanitized summary.
func (p *V4ForensicsProvider) CaptureSnapshot(ctx context.Context, tSpec agents.TargetSpec) (agents.ForensicSnapshotSummary, error) {
	snap, snapID, facts, err := p.CaptureRawSnapshot(ctx, tSpec)
	if err != nil {
		return agents.ForensicSnapshotSummary{}, err
	}
	return convertSnapshotToAgentSummary(snapID, snap, facts), nil
}

// AnalyzeSnapshot runs all deterministic DFIR rules, builds the MITRE ATT&CK UTC timeline, and exports OASIS STIX 2.1 JSON.
func (p *V4ForensicsProvider) AnalyzeSnapshot(
	_ context.Context,
	snapSummary agents.ForensicSnapshotSummary,
	existingFindings []core.Finding,
	trapEvents []core.TrapTriggerEvent,
) (agents.ForensicAnalysis, error) {
	rawSnap := p.lookupCachedSnapshot(snapSummary.SnapshotID, snapSummary.TargetID, snapSummary.Facts)

	// Filter out pre-evaluated forensics.* findings from extraFindings so AnalyzeSnapshotWithTraps does not duplicate them.
	var nonForensicFindings []core.Finding
	for _, f := range existingFindings {
		if !strings.EqualFold(f.Module, forensics.ModuleName) && !strings.HasPrefix(f.RuleID, "forensics.") {
			nonForensicFindings = append(nonForensicFindings, f)
		}
	}

	res := forensics.AnalyzeSnapshotWithConfig(rawSnap, nonForensicFindings, trapEvents, p.Config)
	res.Findings = remediation.AttachRemediations(nil, res.Findings, nil)

	// Return only DFIR findings in ForensicAnalysis.Findings while keeping full correlated timeline + STIX 2.1.
	var dfirFindings []core.Finding
	activeCompromise := false
	for _, f := range res.Findings {
		if strings.EqualFold(f.Module, forensics.ModuleName) || strings.HasPrefix(f.RuleID, "forensics.") {
			f.SetEvidence(f.Evidence)
			f.EnsureFingerprint("")
			dfirFindings = append(dfirFindings, f)
			if f.Severity == core.RiskCritical || f.Severity == core.RiskIntrusion {
				activeCompromise = true
			}
		} else if f.Severity == core.RiskIntrusion {
			activeCompromise = true
		}
	}
	for _, te := range trapEvents {
		if te.Tier == core.TrapTierInternal && !te.SelfTest && !te.PublicScanner {
			activeCompromise = true
		}
	}

	stixBytes, err := forensics.ExportSTIX21("", res)
	if err != nil {
		return agents.ForensicAnalysis{}, err
	}

	return agents.ForensicAnalysis{
		Findings:         dfirFindings,
		Timeline:         convertTimelineToAgents(res.Timeline),
		MITRETechniques:  append([]string(nil), res.MITRETags...),
		ActiveCompromise: activeCompromise,
		STIX21JSON:       stixBytes,
	}, nil
}

// SealEvidenceBundle writes an immutable 0400 Ed25519-signed `.kyuu-evidence.tar.gz` (or `.enc` via Vault)
// preserving raw `artifacts/<section>.raw` streams and anchoring `forensics.bundle_sealed` in *security.Ledger.
func (p *V4ForensicsProvider) SealEvidenceBundle(_ context.Context, req agents.SealBundleRequest) (agents.ForensicBundleSummary, error) {
	tid := firstNonEmpty(req.Target.TargetID, req.Snapshot.TargetID, req.Target.Host, "target")
	rawSnap := p.lookupCachedSnapshot(req.Snapshot.SnapshotID, tid, req.Snapshot.Facts)
	if strings.TrimSpace(rawSnap.TargetID) == "" {
		rawSnap.TargetID = tid
	}

	outDir := strings.TrimSpace(p.OutputDir)
	if outDir == "" {
		outDir = filepath.Join(".kyuu", "forensics")
	}

	encryptAtRest := req.Encrypt
	if encryptAtRest && p.Vault == nil {
		return agents.ForensicBundleSummary{}, forensics.ErrVaultRequired
	}

	custody := map[string]string{}
	if strings.TrimSpace(req.Reason) != "" {
		custody["reason"] = strings.TrimSpace(req.Reason)
	}
	if req.Target.Raw != "" {
		custody["target_raw"] = core.SanitizeUntrustedText(req.Target.Raw, 180)
	}

	sealed, err := forensics.SealEvidenceBundle(forensics.BundleOptions{
		TargetID:       tid,
		OutputDir:      outDir,
		Snapshot:       rawSnap,
		SigningKey:     p.SigningKey,
		Vault:          p.Vault,
		EncryptAtRest:  encryptAtRest,
		Ledger:         p.Ledger,
		CollectorActor: "kyuu-v4-forensics",
		ChainOfCustody: custody,
		Config:         p.Config,
	})
	if err != nil {
		return agents.ForensicBundleSummary{}, err
	}

	tl := req.Analysis.Timeline
	if len(tl) == 0 {
		tl = convertTimelineToAgents(sealed.Analysis.Timeline)
	}
	fList := req.Analysis.Findings
	if len(fList) == 0 {
		fList = sealed.Analysis.Findings
	}

	return agents.ForensicBundleSummary{
		BundleID:        sealed.BundleID,
		BundlePath:      sealed.BundlePath,
		MerkleRoot:      sealed.MerkleRoot,
		ManifestSHA256:  sealed.ManifestSHA256,
		Ed25519PubKeyFP: sealed.PubKeyFingerprint,
		SignatureHex:    sealed.SignatureHex,
		Encrypted:       sealed.Encrypted,
		LedgerAnchored:  sealed.LedgerEntry != nil,
		SealedAt:        sealed.Manifest.SealedAt,
		Timeline:        tl,
		Findings:        fList,
	}, nil
}

func convertSnapshotToAgentSummary(snapID string, snap forensics.Snapshot, facts []core.Fact) agents.ForensicSnapshotSummary {
	procs := make([]agents.ForensicProcessSummary, 0, len(snap.Processes))
	for _, pr := range snap.Processes {
		procs = append(procs, agents.ForensicProcessSummary{
			PID:            pr.PID,
			PPID:           pr.PPID,
			User:           pr.User,
			Command:        pr.Comm,
			Args:           pr.Args,
			ExePath:        pr.ExePath,
			DeletedOrMemfd: pr.Deleted || pr.Memfd,
			SuspiciousPath: pr.SuspiciousPath,
			SHA256:         pr.SHA256,
		})
	}

	socks := make([]agents.ForensicSocketLink, 0, len(snap.Sockets))
	for _, sk := range snap.Sockets {
		localAddr := sk.LocalAddr
		if sk.LocalPort > 0 {
			localAddr = fmt.Sprintf("%s:%d", sk.LocalAddr, sk.LocalPort)
		}
		remoteAddr := sk.RemoteAddr
		if sk.RemotePort > 0 {
			remoteAddr = fmt.Sprintf("%s:%d", sk.RemoteAddr, sk.RemotePort)
		}
		socks = append(socks, agents.ForensicSocketLink{
			Protocol:   sk.Proto,
			LocalAddr:  localAddr,
			RemoteAddr: remoteAddr,
			State:      sk.State,
			PID:        sk.PID,
			Process:    sk.ProcessName,
			ExePath:    sk.ExePath,
		})
	}

	pers := make([]agents.ForensicPersistenceClue, 0, len(snap.Persistence))
	for _, item := range snap.Persistence {
		mitre := ""
		switch item.Kind {
		case "ld_so_preload":
			mitre = "T1574.006"
		case "cron":
			mitre = "T1053.003"
		case "systemd_unit":
			mitre = "T1543.002"
		}
		pers = append(pers, agents.ForensicPersistenceClue{
			Kind:       item.Kind,
			Location:   item.Path,
			Summary:    firstNonEmpty(item.Reason, item.Entry, item.Path),
			Suspicious: item.Suspicious || item.Kind == "ld_so_preload",
			MITRE:      mitre,
		})
	}

	cdiffs := make([]agents.ForensicContainerDiffClue, 0, len(snap.ContainerDiffs))
	for _, cd := range snap.ContainerDiffs {
		mitre := ""
		if cd.Suspicious {
			mitre = "T1505.003"
		}
		cdiffs = append(cdiffs, agents.ForensicContainerDiffClue{
			ContainerID: firstNonEmpty(cd.ContainerName, cd.ContainerID),
			ChangeKind:  cd.ChangeType,
			Path:        cd.Path,
			Suspicious:  cd.Suspicious,
			MITRE:       mitre,
		})
	}

	auths := make([]agents.ForensicAuthClue, 0, len(snap.AuthEvents))
	for _, ae := range snap.AuthEvents {
		auths = append(auths, agents.ForensicAuthClue{
			Timestamp: ae.Timestamp,
			Kind:      ae.EventType,
			User:      ae.User,
			SourceIP:  ae.SourceIP,
			Detail:    firstNonEmpty(ae.Detail, ae.Command, ae.EventType),
		})
	}

	capAt := snap.Meta.CompletedAt
	if capAt.IsZero() {
		capAt = snap.Meta.StartedAt
	}
	if capAt.IsZero() {
		capAt = time.Now().UTC()
	}

	return agents.ForensicSnapshotSummary{
		SnapshotID:     snapID,
		TargetID:       snap.TargetID,
		Hostname:       snap.Meta.Hostname,
		BootID:         snap.Meta.BootID,
		CapturedAt:     capAt,
		Processes:      procs,
		Sockets:        socks,
		Persistence:    pers,
		ContainerDiffs: cdiffs,
		AuthEvents:     auths,
		Unread:         snap.Unread,
		Facts:          facts,
	}
}

func convertTimelineToAgents(in []forensics.TimelineEvent) []agents.TimelineEvent {
	out := make([]agents.TimelineEvent, 0, len(in))
	for _, ev := range in {
		out = append(out, agents.TimelineEvent{
			Timestamp:       ev.Timestamp,
			Source:          ev.Source,
			Category:        ev.Kind,
			Severity:        ev.Severity,
			MITRETechniques: append([]string(nil), ev.MITRETechniques...),
			ActorOrUser:     ev.Actor,
			Host:            ev.Host,
			ProcessOrPID:    ev.Subject,
			Summary:         ev.Summary,
			RelatedIDs:      append([]string(nil), ev.RelatedIDs...),
		})
	}
	return out
}

func targetConfigFromAgentSpec(tSpec agents.TargetSpec, dockerProxyOverride string) core.TargetConfig {
	if tSpec.Config != nil {
		for _, t := range tSpec.Config.Targets {
			if t.ID == tSpec.TargetID || len(tSpec.Config.Targets) == 1 {
				if strings.TrimSpace(dockerProxyOverride) != "" && strings.TrimSpace(t.DockerProxyURL) == "" {
					t.DockerProxyURL = strings.TrimSpace(dockerProxyOverride)
				}
				return t
			}
		}
	}
	tc := core.TargetConfig{
		ID:       firstNonEmpty(tSpec.TargetID, "target"),
		Name:     firstNonEmpty(tSpec.TargetID, "target"),
		Host:     tSpec.Host,
		SSHUser:  tSpec.SSHUser,
		SSHPort:  tSpec.Port,
		DockerProxyURL: strings.TrimSpace(dockerProxyOverride),
	}
	switch tSpec.Kind {
	case agents.TargetKindFixture:
		tc.Type = core.TargetTypeFixture
		tc.FixturePath = tSpec.LocalPath
	case agents.TargetKindLocal:
		tc.Type = core.TargetTypeLocal
		tc.LocalRoot = tSpec.LocalPath
		if tSpec.LocalPath != "" {
			tc.RepoPaths = []string{tSpec.LocalPath}
		}
	case agents.TargetKindSSH:
		tc.Type = core.TargetTypeSSH
	default:
		tc.Type = target.TargetTypeExternal
	}
	return tc
}

// ---------------------------------------------------------------------------
// 4. DeceptionProvider (traps.RecommendTraps -> traps.Planner)
// ---------------------------------------------------------------------------

// V4DeceptionProvider places decoys with traps.RecommendTraps, as kyuu trap plan does, and plans them with traps.Planner.
type V4DeceptionProvider struct {
	Store  *store.Store
	Ledger *security.Ledger
	Vault  *security.Vault
	Config *core.Config
	Clock  func() time.Time
}

// PlanDeception places decoys as kyuu trap plan does: only on hosts KYUU read from inside, with their platform's
// paths and owners. It plans a two-tier TrapBundle for them. The agent's stack-matched drafts are not planned.
func (p *V4DeceptionProvider) PlanDeception(ctx context.Context, req agents.DeceptionPlanRequest) (agents.DeceptionPlanResult, error) {
	if err := ctx.Err(); err != nil {
		return agents.DeceptionPlanResult{}, err
	}

	candidates := traps.RecommendTraps(req.Findings, req.Facts)
	if len(candidates) == 0 {
		reason := "no active findings available for trap placement"
		for _, f := range req.Findings {
			if f.Status == "" || f.Status.IsActive() {
				reason = "no active findings on host targets available for trap placement"
				break
			}
		}
		return agents.DeceptionPlanResult{PlanError: reason}, nil
	}

	cbURL := strings.TrimSpace(req.CallbackURL)
	hmacRef := ""
	if p.Config != nil {
		if cbURL == "" {
			cbURL = strings.TrimSpace(p.Config.Serve.CanaryCallbackURL)
		}
		hmacRef = strings.TrimSpace(p.Config.Serve.CanaryHMACVaultRef)
	}
	res := agents.DeceptionPlanResult{
		Candidates: candidates,
		Proposals:  decoyProposalsFromCandidates(candidates, cbURL),
	}
	if cbURL == "" {
		res.PlanError = "decoys need an address that receives their requests: set serve.canary_callback_url"
		return res, nil
	}

	reg := core.NewRegistry()
	if err := traps.RegisterAll(reg); err != nil {
		return agents.DeceptionPlanResult{}, err
	}
	planner, err := traps.NewPlanner(reg, p.Store, p.Ledger)
	if err != nil {
		return agents.DeceptionPlanResult{}, err
	}

	now := time.Now().UTC()
	if p.Clock != nil {
		now = p.Clock().UTC()
	}

	bundle, err := planner.Plan(ctx, traps.PlanOptions{
		Actor:         "agents.deception",
		Candidates:    candidates,
		CallbackURL:   cbURL,
		HMACSecretRef: hmacRef,
		Now:           now,
	})
	if err != nil {
		// Defend goes on without a bundle; the mission report carries the reason.
		res.PlanError = core.SourceErrorText(err.Error())
		return res, nil
	}
	res.Bundle = bundle
	return res, nil
}

// decoyProposalsFromCandidates lists recommended placements as the mission's decoy proposals.
func decoyProposalsFromCandidates(candidates []core.TrapCandidate, callbackURL string) []agents.DecoyProposal {
	cbHost := ""
	if u, err := url.Parse(callbackURL); err == nil {
		cbHost = u.Host
	}
	out := make([]agents.DecoyProposal, 0, len(candidates))
	for _, c := range candidates {
		dp := agents.DecoyProposal{
			ID:              c.ID,
			PluginID:        c.PluginID,
			Tier:            c.Tier,
			TargetID:        c.TargetID,
			Host:            c.Host,
			Location:        c.Location,
			Reason:          c.Reason,
			RelatedFindings: append([]string(nil), c.RelatedFindings...),
			CallbackHost:    cbHost,
			Priority:        c.Priority,
		}
		switch c.PluginID {
		case traps.PluginIDFakeOpsDoc:
			dp.RunbookPath = c.Location
		case traps.PluginIDProxyRoute:
			dp.DecoyRoute = c.Location
		}
		out = append(out, dp)
	}
	return out
}

// ---------------------------------------------------------------------------
// 5. ContainmentProvider (containment.Engine + ForensicFreezerFunc + remote_addr->remote_ip)
// ---------------------------------------------------------------------------

type v4ContainmentConfig struct {
	BasePolicy     containment.Policy
	Drivers        *containment.Drivers
	CommandRunner  containment.CommandRunner
	Forensics      *V4ForensicsProvider
	TargetResolver *V4TargetReconProvider
	Vault          *security.Vault
	Ledger         *security.Ledger
	BundleDir      string
	Clock          func() time.Time
}

// V4ContainmentProvider implements agents.ContainmentProvider over internal/containment.Engine,
// strictly enforcing forensic-freeze-before-contain and anti-lockout guards.
type V4ContainmentProvider struct {
	mu             sync.Mutex
	basePolicy     containment.Policy
	drivers        containment.Drivers
	defaultEngine  *containment.Engine
	forensics      *V4ForensicsProvider
	targetResolver *V4TargetReconProvider
	vault          *security.Vault
	ledger         *security.Ledger
	bundleDir      string
	clock          func() time.Time

	activePreSealed *agents.ForensicBundleSummary
	activeTarget    *agents.TargetSpec
}

func newV4ContainmentProvider(cfg v4ContainmentConfig) (*V4ContainmentProvider, *containment.Engine, error) {
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	policy := cfg.BasePolicy
	if !policy.Mode.Valid() {
		policy.Mode = containment.ModeObserve
	}

	var drv containment.Drivers
	if cfg.Drivers != nil {
		drv = *cfg.Drivers
	} else {
		runner := cfg.CommandRunner
		if runner == nil {
			runner = containment.NewExecCommandRunner()
		}
		drv = containment.Drivers{
			Firewall:  containment.NewLocalFirewallDriver(policy, runner),
			Container: containment.NewLocalContainerDriver(policy, runner),
			Account:   containment.NewLocalAccountDriver(policy),
		}
	}

	prov := &V4ContainmentProvider{
		basePolicy:     policy,
		drivers:        drv,
		forensics:      cfg.Forensics,
		targetResolver: cfg.TargetResolver,
		vault:          cfg.Vault,
		ledger:         cfg.Ledger,
		bundleDir:      cfg.BundleDir,
		clock:          clock,
	}

	eng, err := containment.NewEngine(containment.EngineConfig{
		Policy:    policy,
		Freezer:   containment.ForensicFreezerFunc(prov.freezeBeforeContain),
		Drivers:   drv,
		Ledger:    cfg.Ledger,
		BundleDir: cfg.BundleDir,
		Actor:     "kyuu-containment",
		Clock:     clock,
	})
	if err != nil {
		return nil, nil, err
	}
	prov.defaultEngine = eng
	return prov, eng, nil
}

// Engine returns the active containment.Engine (supporting Rollback, RevokeExpired, ActiveActions, and RespondToIntrusion).
func (p *V4ContainmentProvider) Engine() *containment.Engine {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.defaultEngine
}

func (p *V4ContainmentProvider) freezeBeforeContain(ctx context.Context, freq containment.FreezeRequest) (containment.FreezeReceipt, error) {
	p.mu.Lock()
	pre := p.activePreSealed
	activeTarget := p.activeTarget
	p.mu.Unlock()

	if pre != nil && strings.TrimSpace(pre.BundleID) != "" && strings.TrimSpace(pre.MerkleRoot) != "" {
		completedAt := pre.SealedAt
		if completedAt.IsZero() {
			completedAt = p.clock().UTC()
		}
		return containment.FreezeReceipt{
			BundleID:    pre.BundleID,
			MerkleRoot:  pre.MerkleRoot,
			BundlePath:  pre.BundlePath,
			CompletedAt: completedAt,
		}, nil
	}

	if p.forensics == nil {
		return containment.FreezeReceipt{}, containment.ErrForensicFreezerRequired
	}

	tSpec := agents.TargetSpec{
		Raw:      firstNonEmpty(freq.Host, freq.TargetID, "local"),
		TargetID: firstNonEmpty(freq.TargetID, "local"),
		Host:     freq.Host,
	}
	if activeTarget != nil && activeTarget.TargetID != "" {
		tSpec = *activeTarget
	} else if p.targetResolver != nil {
		if resolved, err := p.targetResolver.ResolveTarget(ctx, firstNonEmpty(freq.TargetID, freq.Host)); err == nil {
			tSpec = resolved
		}
	}

	snap, err := p.forensics.CaptureSnapshot(ctx, tSpec)
	if err != nil {
		return containment.FreezeReceipt{}, err
	}
	analysis, err := p.forensics.AnalyzeSnapshot(ctx, snap, nil, nil)
	if err != nil {
		return containment.FreezeReceipt{}, err
	}
	sealed, err := p.forensics.SealEvidenceBundle(ctx, agents.SealBundleRequest{
		Target:   tSpec,
		Snapshot: snap,
		Analysis: analysis,
		Encrypt:  false,
		Reason:   firstNonEmpty(freq.Reason, "pre-containment forensic freeze"),
	})
	if err != nil {
		return containment.FreezeReceipt{}, err
	}
	return containment.FreezeReceipt{
		BundleID:    sealed.BundleID,
		MerkleRoot:  sealed.MerkleRoot,
		BundlePath:  sealed.BundlePath,
		CompletedAt: sealed.SealedAt,
	}, nil
}

// hostRoot is the file system of the machine KYUU runs on. Tests put a prepared host in its place.
var hostRoot = "/"

// containmentTarget tells the engine whether KYUU read the target as the machine it runs on. A copy of another host in
// a directory is not that machine, and neither is one that KYUU logs in to.
func containmentTarget(id string, spec agents.TargetSpec) containment.Target {
	local := spec.Kind == agents.TargetKindLocal || spec.Kind == agents.TargetKindFixture
	return containment.Target{ID: id, Here: local && filepath.Clean(firstNonEmpty(spec.LocalPath, "/")) == hostRoot}
}

// EvaluateAndContain executes policy-gated emergency containment after guaranteeing forensic freeze and mapping remote_addr -> remote_ip.
func (p *V4ContainmentProvider) EvaluateAndContain(ctx context.Context, req agents.ContainmentRequest) (agents.ContainmentSummary, error) {
	mode := p.basePolicy.Mode
	if strings.TrimSpace(req.RequestedMode) != "" {
		parsed, err := ParseContainmentMode(req.RequestedMode)
		if err != nil {
			return agents.ContainmentSummary{}, err
		}
		mode = parsed
	}

	eng, err := p.engineForRequest(mode, req.RequireForensicFreeze)
	if err != nil {
		return agents.ContainmentSummary{}, err
	}

	p.mu.Lock()
	p.activePreSealed = req.ForensicBundle
	tCopy := req.Target
	p.activeTarget = &tCopy
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.activePreSealed = nil
		p.activeTarget = nil
		p.mu.Unlock()
	}()

	normalizedFindings := mapRemoteAddrEvidence(req.Findings)
	target := containmentTarget(firstNonEmpty(req.Target.TargetID, req.Target.Host, req.Target.Raw, "target"), req.Target)

	var outcome *containment.ResponseOutcome
	if len(req.Alerts) > 0 {
		for _, alert := range req.Alerts {
			out, aErr := eng.RespondToIntrusion(ctx, target, alert)
			if aErr != nil {
				return convertContainmentOutcome(out, mode), aErr
			}
			if out != nil && out.Eligible {
				outcome = out
				break
			}
			outcome = out
		}
	}
	if (outcome == nil || !outcome.Eligible) && len(normalizedFindings) > 0 {
		out, fErr := eng.RespondToCriticalFindings(ctx, target, normalizedFindings)
		if fErr != nil {
			return convertContainmentOutcome(out, mode), fErr
		}
		outcome = out
	}

	return convertContainmentOutcome(outcome, mode), nil
}

func (p *V4ContainmentProvider) engineForRequest(mode containment.Mode, requireFreeze bool) (*containment.Engine, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.defaultEngine != nil && p.basePolicy.Mode == mode && p.basePolicy.RequireForensicFreeze == (p.basePolicy.RequireForensicFreeze || requireFreeze) {
		return p.defaultEngine, nil
	}

	pol := p.basePolicy
	pol.Mode = mode
	if requireFreeze {
		pol.RequireForensicFreeze = true
	}
	pol.AllowCriticalCompromise = true

	eng, err := containment.NewEngine(containment.EngineConfig{
		Policy:    pol,
		Freezer:   containment.ForensicFreezerFunc(p.freezeBeforeContain),
		Drivers:   p.drivers,
		Ledger:    p.ledger,
		BundleDir: p.bundleDir,
		Actor:     "kyuu-containment",
		Clock:     p.clock,
	})
	if err != nil {
		return nil, err
	}
	p.defaultEngine = eng
	return eng, nil
}

func mapRemoteAddrEvidence(findings []core.Finding) []core.Finding {
	if len(findings) == 0 {
		return nil
	}
	out := make([]core.Finding, len(findings))
	for i, f := range findings {
		cp := f
		if len(f.Evidence) > 0 {
			ev := make(map[string]any, len(f.Evidence)+1)
			for k, v := range f.Evidence {
				ev[k] = v
			}
			if ra, ok := ev["remote_addr"].(string); ok && strings.TrimSpace(ra) != "" {
				if existing, hasIP := ev["remote_ip"].(string); !hasIP || strings.TrimSpace(existing) == "" {
					ev["remote_ip"] = strings.TrimSpace(ra)
				}
			}
			cp.Evidence = ev
		}
		out[i] = cp
	}
	return out
}

func convertContainmentOutcome(out *containment.ResponseOutcome, fallbackMode containment.Mode) agents.ContainmentSummary {
	if out == nil {
		return agents.ContainmentSummary{
			Mode:      string(fallbackMode),
			Triggered: false,
		}
	}
	actions := make([]agents.ContainmentActionRecord, 0, len(out.Actions))
	for _, rec := range out.Actions {
		ttlStr := ""
		if rec.BlockIP != nil && rec.BlockIP.TTL > 0 {
			ttlStr = rec.BlockIP.TTL.String()
		}
		reason := rec.Summary
		if why := firstNonEmpty(rec.RejectReason, rec.NotRun, rec.Error); why != "" {
			reason = why
		}
		actions = append(actions, agents.ContainmentActionRecord{
			ActionID:      rec.ActionID,
			Kind:          string(rec.Kind),
			Target:        rec.Target,
			Status:        string(rec.Status),
			Reason:        reason,
			TTL:           ttlStr,
			RollbackToken: rec.RollbackToken,
			ExpiresAt:     rec.ExpiresAt,
		})
	}

	summary := agents.ContainmentSummary{
		Mode:           string(out.Mode),
		Triggered:      out.Eligible,
		ForensicFrozen: out.FreezeExecuted,
		Actions:        actions,
		Notes:          out.SkipReason,
	}
	if out.FreezeReceipt != nil {
		summary.ForensicBundleID = out.FreezeReceipt.BundleID
		summary.ForensicMerkleRoot = out.FreezeReceipt.MerkleRoot
		summary.ForensicBundlePath = out.FreezeReceipt.BundlePath
	}
	if out.Bundle != nil {
		summary.ContainScriptPath = out.Bundle.ContainScriptPath
		summary.ContainScript = out.Bundle.ContainScript
		summary.RollbackScriptPath = out.Bundle.RollbackScriptPath
		summary.RollbackScript = out.Bundle.RollbackScript
	}
	if len(out.Warnings) > 0 {
		if summary.Notes != "" {
			summary.Notes += "; "
		}
		summary.Notes += strings.Join(out.Warnings, "; ")
	}
	return summary
}
