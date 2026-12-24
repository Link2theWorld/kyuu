package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/forensics"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// ForensicsCaptureOptions configures `kyuu forensics capture <target>`.
type ForensicsCaptureOptions struct {
	Target             string
	OutputDir          string
	Encrypt            bool
	STIXOutPath        string
	SSHKeyPath         string
	HostKeyFingerprint string
	KnownHostsPath     string
	DockerProxyURL     string
	StateDir           string
	AIExportPath       string // optional operator-provided read-only export of DB-backed AI service state
	JSON               bool
	Quiet              bool
	ExplicitConfig     bool

	// Injectable hooks for deterministic offline tests.
	SSHRunner  target.SSHRunner
	SigningKey ed25519.PrivateKey
}

// ForensicsCaptureResult reports the sealed cryptographic evidence bundle, DFIR findings, timeline, and STIX 2.1 export.
type ForensicsCaptureResult struct {
	BundleID         string                         `json:"bundle_id"`
	TargetID         string                         `json:"target_id"`
	BundlePath       string                         `json:"bundle_path"`
	Encrypted        bool                           `json:"encrypted"`
	MerkleRoot       string                         `json:"merkle_root"`
	ManifestSHA256   string                         `json:"manifest_sha256"`
	SignatureHex     string                         `json:"signature_hex"`
	Ed25519PubKeyFP  string                         `json:"ed25519_pubkey_fp"`
	Ed25519PubKeyHex string                         `json:"ed25519_pubkey_hex"`
	STIXOutPath      string                         `json:"stix_out_path,omitempty"`
	StateDir         string                         `json:"state_dir"`
	LedgerPath       string                         `json:"ledger_path"`
	LedgerAnchored   bool                           `json:"ledger_anchored"`
	LedgerSeq        uint64                         `json:"ledger_seq,omitempty"`
	LedgerEntryHash  string                         `json:"ledger_entry_hash,omitempty"`
	MITRETechniques  []string                       `json:"mitre_techniques,omitempty"`
	Findings         []core.Finding                 `json:"findings,omitempty"`
	Timeline         []forensics.TimelineEvent      `json:"timeline,omitempty"`
	HostChecks       []forensics.HostCheck          `json:"host_checks,omitempty"`
	Enforcement      *containment.EnforcementReport `json:"enforcement,omitempty"`

	// FailedSources names the target when its output broke off, Unread the parts of the host with no data.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
	Unread        []core.UnreadPart    `json:"unread,omitempty"`
}

// ForensicsVerifyOptions configures `kyuu forensics verify <bundle-path>`.
type ForensicsVerifyOptions struct {
	BundlePath     string
	PubKey         string
	StateDir       string
	CheckLedger    bool
	JSON           bool
	Quiet          bool
	ExplicitConfig bool
}

// RunForensicsCapture acquires a read-only DFIR snapshot, evaluates the DFIR rules, builds a UTC MITRE ATT&CK
// timeline + STIX 2.1 export, seals an Ed25519-signed `.kyuu-evidence.tar.gz` (`.enc`), and anchors to security.Ledger.
// When the collector output broke off, it seals what arrived and returns the result with a *PartialAuditError.
func RunForensicsCapture(ctx context.Context, g GlobalOptions, opts ForensicsCaptureOptions) (*ForensicsCaptureResult, error) {
	rawTarget := strings.TrimSpace(opts.Target)
	if rawTarget == "" {
		return nil, errors.New("app: target is required (usage: kyuu forensics capture <target> [flags])")
	}

	shared, err := sharedConfig(g, opts.StateDir, opts.ExplicitConfig)
	if err != nil {
		return nil, err
	}
	resolvedSpec, err := resolveTarget(rawTarget, shared)
	if err != nil {
		return nil, err
	}

	effCfg, stateDir, err := missionConfig(shared, resolvedSpec, opts.StateDir, "forensics")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("app: create forensics state dir %q: %w", stateDir, err)
	}

	vault, err := OpenVaultIfNeeded(g, effCfg, true)
	if err != nil {
		return nil, err
	}

	sshKeyVaultRef := ""
	if keyPath := strings.TrimSpace(opts.SSHKeyPath); keyPath != "" && vault != nil {
		if pemBytes, rErr := os.ReadFile(keyPath); rErr == nil && len(pemBytes) > 0 {
			if sErr := vault.Set(ephemeralDefendSSHKeyRef, string(pemBytes)); sErr == nil {
				sshKeyVaultRef = ephemeralDefendSSHKeyRef
			}
		}
	}

	ledger, err := security.OpenLedger(effCfg.Storage.LedgerPath)
	if err != nil {
		return nil, err
	}

	outDir := strings.TrimSpace(opts.OutputDir)
	if outDir == "" {
		outDir = filepath.Join(stateDir, "bundles")
	}

	sshCol := buildV4SSHCollector(V4ProviderOptions{
		Vault:              vault,
		HTTPClient:         g.HTTPClient,
		SSHKeyPath:         opts.SSHKeyPath,
		SSHKeyVaultRef:     sshKeyVaultRef,
		HostKeyFingerprint: opts.HostKeyFingerprint,
		KnownHostsPath:     opts.KnownHostsPath,
		DockerProxyURL:     opts.DockerProxyURL,
		SSHRunner:          opts.SSHRunner,
	}, g.nowUTC)

	fProv := &V4ForensicsProvider{
		OutputDir:      outDir,
		Vault:          vault,
		Ledger:         ledger,
		HTTPClient:     g.HTTPClient,
		SSHCollector:   sshCol,
		DockerProxyURL: strings.TrimSpace(opts.DockerProxyURL),
		SigningKey:     opts.SigningKey,
		Clock:          g.nowUTC,
		Config:         effCfg,
		snapshots:      make(map[string]forensics.Snapshot),
		byTargetID:     make(map[string]string),
	}

	agentTarget := convertTargetSpecToAgents(resolvedSpec, effCfg)
	snap, _, _, err := fProv.CaptureRawSnapshot(ctx, agentTarget)
	if err != nil {
		return nil, err
	}
	if exportPath := strings.TrimSpace(opts.AIExportPath); exportPath != "" {
		if err := forensics.AttachAIServiceExportWithPolicy(&snap, exportPath, forensics.AIServicePolicyFromConfig(effCfg)); err != nil {
			return nil, err
		}
	}
	switch {
	case !snap.Empty():
	case agentTarget.SupportsL1():
		return nil, fmt.Errorf("app: no host data in %s", rawTarget)
	default:
		return nil, errors.New("app: forensics capture needs a login or a directory: ssh://user@host or a path")
	}

	analysis := forensics.AnalyzeSnapshotWithConfig(snap, nil, nil, effCfg)
	for i := range analysis.Findings {
		analysis.Findings[i].SetEvidence(analysis.Findings[i].Evidence)
		analysis.Findings[i].EnsureFingerprint("")
	}
	analysis.Findings = remediation.AttachRemediations(nil, analysis.Findings, nil)
	analysis.Findings = core.RankFindings(analysis.Findings)

	sealed, err := forensics.SealEvidenceBundle(forensics.BundleOptions{
		TargetID:       agentTarget.TargetID,
		OutputDir:      outDir,
		Snapshot:       snap,
		Analysis:       &analysis,
		SigningKey:     opts.SigningKey,
		Vault:          vault,
		EncryptAtRest:  opts.Encrypt,
		Ledger:         ledger,
		CollectorActor: "kyuu-forensics-cli",
		ChainOfCustody: map[string]string{
			"target_raw": core.SanitizeUntrustedText(rawTarget, 180),
			"command":    "kyuu forensics capture",
		},
	})
	if err != nil {
		return nil, err
	}

	stixOut := strings.TrimSpace(opts.STIXOutPath)
	if stixOut != "" {
		stixBytes, err := forensics.ExportSTIX21(sealed.BundleID, sealed.Analysis)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(stixOut), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(stixOut, stixBytes, 0o600); err != nil {
			return nil, err
		}
	}

	res := &ForensicsCaptureResult{
		BundleID:         sealed.BundleID,
		TargetID:         sealed.TargetID,
		BundlePath:       sealed.BundlePath,
		Encrypted:        sealed.Encrypted,
		MerkleRoot:       sealed.MerkleRoot,
		ManifestSHA256:   sealed.ManifestSHA256,
		SignatureHex:     sealed.SignatureHex,
		Ed25519PubKeyFP:  sealed.PubKeyFingerprint,
		Ed25519PubKeyHex: hex.EncodeToString(sealed.PublicKey),
		STIXOutPath:      stixOut,
		StateDir:         stateDir,
		LedgerPath:       effCfg.Storage.LedgerPath,
		LedgerAnchored:   sealed.LedgerEntry != nil,
		MITRETechniques:  sealed.Analysis.MITRETags,
		Findings:         sealed.Analysis.Findings,
		Timeline:         sealed.Analysis.Timeline,
		HostChecks:       snap.HostArtifactCoverage(),
	}
	var incomplete error
	if snap.EndedIn != "" {
		res.FailedSources = []core.SourceFailure{core.NewSourceFailure(core.SourceKindTarget, res.TargetID, "", fmt.Errorf("the output ended early, in %s", snap.EndedIn))}
		incomplete = &PartialAuditError{Task: "capture", Failed: res.FailedSources}
	}
	for _, part := range snap.Unread {
		res.Unread = append(res.Unread, core.UnreadPart{TargetID: res.TargetID, Part: part})
	}
	if sealed.LedgerEntry != nil {
		res.LedgerSeq = sealed.LedgerEntry.Seq
		res.LedgerEntryHash = sealed.LedgerEntry.Hash
	}
	res.Enforcement = enforceForensicFindings(ctx, g, effCfg, vault, ledger, snap.TargetID, agentTarget.Host, res.Findings)

	if !opts.Quiet {
		if opts.JSON {
			if err := writeIndentedJSON(g.stdout(), res); err != nil {
				return res, err
			}
		} else {
			_, _ = fmt.Fprint(g.stdout(), renderForensicsCaptureSummary(g, res))
			if res.Enforcement != nil {
				for _, o := range res.Enforcement.Outcomes {
					_, _ = fmt.Fprintln(g.stdout(), renderEnforcementOutcome(o))
				}
				for _, e := range res.Enforcement.Errors {
					_, _ = fmt.Fprintln(g.stdout(), " KYUU enforce · error · "+core.SanitizeUntrustedText(e, 240))
				}
			}
		}
	}
	return res, incomplete
}

// RunForensicsVerify cryptographically verifies an evidence bag's Ed25519 signature, SHA-256 Merkle root,
// manifested artifact hashes, and optional tamper-evident Audit Ledger anchor.
func RunForensicsVerify(_ context.Context, g GlobalOptions, opts ForensicsVerifyOptions) (*forensics.VerificationReport, error) {
	bundlePath := strings.TrimSpace(opts.BundlePath)
	if bundlePath == "" {
		return nil, errors.New("app: bundle path is required (usage: kyuu forensics verify <bundle-path> [flags])")
	}

	pubKey, err := parseOptionalEd25519PubKey(opts.PubKey)
	if err != nil {
		return nil, err
	}

	vaultPath, ledgerPath, err := resolveForensicsVerifyStatePaths(g, bundlePath, opts.StateDir, opts.ExplicitConfig)
	if err != nil {
		return nil, err
	}

	var vault *security.Vault
	if vaultPath != "" {
		if _, statErr := os.Stat(vaultPath); statErr == nil {
			cfg := core.DefaultConfig()
			cfg.Storage.VaultPath = vaultPath
			v, vErr := OpenVaultIfNeeded(g, &cfg, false)
			if vErr != nil && (len(pubKey) == 0 || strings.HasSuffix(strings.ToLower(bundlePath), ".enc")) {
				return nil, vErr
			}
			vault = v
		}
	}

	var report *forensics.VerificationReport
	if opts.CheckLedger {
		if ledgerPath == "" {
			return nil, errors.New("app: --check-ledger requires --state-dir or --config pointing to audit_ledger.jsonl")
		}
		if _, statErr := os.Stat(ledgerPath); statErr != nil {
			return nil, fmt.Errorf("app: audit ledger not found at %q: %w", ledgerPath, statErr)
		}
		ledger, lErr := security.OpenLedger(ledgerPath)
		if lErr != nil {
			return nil, lErr
		}
		report, err = forensics.VerifyEvidenceBundleWithLedger(bundlePath, pubKey, vault, ledger)
	} else {
		report, err = forensics.VerifyEvidenceBundle(bundlePath, pubKey, vault)
	}
	if err != nil {
		return nil, err
	}

	if !opts.Quiet {
		if opts.JSON {
			if err := writeIndentedJSON(g.stdout(), report); err != nil {
				return report, err
			}
		} else {
			_, _ = fmt.Fprint(g.stdout(), renderForensicsVerifySummary(report))
		}
	}
	return report, nil
}

func parseOptionalEd25519PubKey(raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if info, err := os.Stat(trimmed); err == nil && !info.IsDir() {
		fileBytes, rErr := os.ReadFile(trimmed)
		if rErr != nil {
			return nil, rErr
		}
		if len(fileBytes) == ed25519.PublicKeySize {
			return ed25519.PublicKey(fileBytes), nil
		}
		trimmed = strings.TrimSpace(string(fileBytes))
	}
	if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	return nil, fmt.Errorf("%w: --pubkey must be a 32-byte hex/base64 Ed25519 public key or file path", forensics.ErrInvalidSigningKey)
}

func resolveForensicsVerifyStatePaths(g GlobalOptions, bundlePath, explicitStateDir string, explicitConfig bool) (vaultPath, ledgerPath string, err error) {
	if sd := strings.TrimSpace(explicitStateDir); sd != "" {
		vPath := filepath.Join(sd, "vault.enc")
		lPath := filepath.Join(sd, "audit_ledger.jsonl")
		return vPath, lPath, nil
	}

	cfgPath := strings.TrimSpace(g.ConfigPath)
	if explicitConfig || (cfgPath != "" && cfgPath != DefaultConfigPath) {
		cfg, lErr := core.LoadConfig(cfgPath)
		if lErr != nil {
			return "", "", lErr
		}
		return cfg.Storage.VaultPath, cfg.Storage.LedgerPath, nil
	}

	// Auto-detect sibling or parent state directory (e.g. <state-dir>/bundles/<id>.kyuu-evidence.tar.gz or <state-dir>/forensics/<id>...).
	bundleDir := filepath.Dir(filepath.Clean(bundlePath))
	for _, candidate := range []string{bundleDir, filepath.Dir(bundleDir)} {
		vCand := filepath.Join(candidate, "vault.enc")
		lCand := filepath.Join(candidate, "audit_ledger.jsonl")
		_, vErr := os.Stat(vCand)
		_, lErr := os.Stat(lCand)
		if vErr == nil || lErr == nil {
			return vCand, lCand, nil
		}
	}

	if info, statErr := os.Stat(DefaultConfigPath); statErr == nil && !info.IsDir() {
		if cfg, lErr := core.LoadConfig(DefaultConfigPath); lErr == nil {
			return cfg.Storage.VaultPath, cfg.Storage.LedgerPath, nil
		}
	}
	return "", "", nil
}

func renderForensicsCaptureSummary(g GlobalOptions, r *ForensicsCaptureResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, " KYUU forensics capture · %s\n", r.TargetID)
	fmt.Fprintf(&b, "   Bundle ID       %s\n", r.BundleID)
	fmt.Fprintf(&b, "   Bundle path     %s\n", r.BundlePath)
	fmt.Fprintf(&b, "   Merkle root     %s\n", r.MerkleRoot)
	fmt.Fprintf(&b, "   Ed25519 key FP  %s\n", r.Ed25519PubKeyFP)
	fmt.Fprintf(&b, "   Encrypted       %t\n", r.Encrypted)
	if r.LedgerAnchored {
		fmt.Fprintf(&b, "   Ledger anchor   seq #%d (%s)\n", r.LedgerSeq, r.LedgerEntryHash)
	}
	if r.STIXOutPath != "" {
		fmt.Fprintf(&b, "   STIX 2.1 JSON   %s\n", r.STIXOutPath)
	}
	if len(r.MITRETechniques) > 0 {
		fmt.Fprintf(&b, "   MITRE ATT&CK    %s\n", strings.Join(r.MITRETechniques, ", "))
	}
	for i, c := range r.HostChecks {
		label := ""
		if i == 0 {
			label = "Host traces"
		}
		fmt.Fprintf(&b, "   %-15s %s: %s\n", label, c.Check, c.Label())
	}
	b.WriteByte('\n')
	if len(r.FailedSources)+len(r.Unread) > 0 {
		out := NewRenderer(g, false)
		b.WriteString(out.RenderSourceFailures(r.FailedSources) + out.RenderUnread(r.Unread) + "\n")
	}
	if len(r.Findings) == 0 && len(r.FailedSources)+len(r.Unread) > 0 {
		fmt.Fprintf(&b, " No findings in what was checked · %d UTC timeline event(s)\n", len(r.Timeline))
	} else {
		fmt.Fprintf(&b, " DFIR findings · %d detected · %d UTC timeline event(s)\n", len(r.Findings), len(r.Timeline))
	}
	for i, f := range r.Findings {
		fmt.Fprintf(&b, " %2d. %s  %-9s  %-36s  %s\n",
			i+1, f.ShortID(), f.Severity, f.RuleID, ui.TruncateTitle(ui.SanitizeCopy(f.Title), 56))
	}
	return b.String()
}

func renderForensicsVerifySummary(r *forensics.VerificationReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, " KYUU forensics verify · VALID\n")
	fmt.Fprintf(&b, "   Bundle ID       %s\n", r.BundleID)
	fmt.Fprintf(&b, "   Target ID       %s\n", r.TargetID)
	fmt.Fprintf(&b, "   Bundle path     %s\n", r.BundlePath)
	fmt.Fprintf(&b, "   Merkle root     %s\n", r.MerkleRoot)
	fmt.Fprintf(&b, "   Ed25519 key FP  %s\n", r.PubKeyFingerprint)
	fmt.Fprintf(&b, "   Verified files  %d (encrypted=%t)\n", r.VerifiedFiles, r.Encrypted)
	if r.LedgerVerified {
		fmt.Fprintf(&b, "   Ledger anchor   VERIFIED (seq #%d · %s)\n", r.LedgerSeq, r.LedgerEntryHash)
	}
	return b.String()
}
