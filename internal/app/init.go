package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/scripts"
)

// InitOptions configures interactive and non-interactive `kyuu init` execution.
type InitOptions struct {
	NonInteractive       bool
	Hosts                []string
	SSHKeyPath           string
	SSHKeyOnly           bool   // add the SSH key to the setup in kyuu.yaml, nothing else
	KnownHostsPath       string // known_hosts file for SSH targets; empty means collectors.DefaultKnownHostsPath
	FixtureDirs          []string
	LocalRoots           []string
	GitHubUsers          []string
	TrustedKeys          []string
	NtfyURL              string
	NtfyToken            string
	DiscordWebhook       string
	SlackWebhook         string
	TelegramToken        string
	TelegramChat         string
	TelegramAPIURL       string
	MessageLanguage      string // see notifiers.language
	GitHubToken          string
	LLMProvider          string
	LLMURL               string
	LLMModel             string
	LLMAPIKey            string
	ExternalView         string
	ProbeEndpoint        string
	WriteTargetScriptDir string
}

// usesVault reports whether o has a secret for the vault or a server, whose key is there.
func (o InitOptions) usesVault() bool {
	return len(o.Hosts) > 0 || strings.TrimSpace(o.SSHKeyPath+o.NtfyURL+o.NtfyToken+o.DiscordWebhook+
		o.SlackWebhook+o.TelegramToken+o.GitHubToken+o.LLMAPIKey) != ""
}

// InitResult reports paths written during `kyuu init`.
type InitResult struct {
	ConfigPath           string
	VaultPath            string
	LedgerPath           string
	TargetInitScriptPath string
	CollectorScriptPath  string
	KnownHostsPath       string // empty without SSH targets
	TargetsConfigured    int
	NotifiersConfigured  int
	ExternalViewMode     core.ExternalViewMode
	SSHKeySource         string // SSHKeyGenerated, SSHKeyImported or SSHKeyStored; empty without SSH targets
	SSHKeyPath           string // file of an imported key
	SSHPublicKeyPath     string
	SSHPublicKey         string
	NextSteps            []InitStep
}

func newInitResult(cfgPath string, cfg *core.Config) InitResult {
	return InitResult{
		ConfigPath:          cfgPath,
		VaultPath:           cfg.Storage.VaultPath,
		LedgerPath:          cfg.Storage.LedgerPath,
		TargetsConfigured:   len(cfg.Targets),
		NotifiersConfigured: len(cfg.Notifiers.Channels),
		ExternalViewMode:    cfg.ExternalView.Mode,
	}
}

type fixtureBundleManifest struct {
	TrustedConfig struct {
		GitHubUsers    []string `json:"github_users"`
		TrustedSSHKeys []struct {
			PublicKey   string `json:"public_key"`
			Fingerprint string `json:"fingerprint"`
		} `json:"trusted_ssh_keys"`
	} `json:"trusted_config"`
	Hosts []struct {
		ID         string `json:"id"`
		PublicIP   string `json:"public_ip"`
		FixtureDir string `json:"fixture_dir"`
	} `json:"hosts"`
}

// RunInit executes the interactive onboarding wizard or non-interactive flag initialization,
// encrypting all credentials in security.Vault, exporting target onboarding scripts, writing kyuu.yaml,
// and listing the commands that remain until the first audit.
func RunInit(ctx context.Context, g GlobalOptions, opts InitOptions) (InitResult, error) {
	if err := ctx.Err(); err != nil {
		return InitResult{}, err
	}

	opts.SSHKeyPath = strings.TrimSpace(opts.SSHKeyPath)
	out := g.stdout()
	var wizard *initWizard // nil in non-interactive runs
	if !opts.NonInteractive {
		wizard = &initWizard{scanner: bufio.NewScanner(untilDone{ctx, g.stdin()}), out: out}
	}
	if opts.SSHKeyOnly {
		return runInitSSHKey(g, opts, wizard)
	}

	cfgPath := g.configFile()
	cfg, exists, err := initConfig(cfgPath)
	if err != nil {
		return InitResult{}, err
	}
	renderer := NewRenderer(g, false)

	// A run that only changes kyuu.yaml leaves the vault locked: a script may not have its passphrase.
	_, noVault := os.Stat(cfg.Storage.VaultPath)
	needVault := wizard != nil || noVault != nil || cfg.Serve.CanaryHMACVaultRef == "" || opts.usesVault()
	var vault *security.Vault
	if needVault {
		if vault, err = openExistingVault(g, &cfg); err != nil {
			return InitResult{}, err
		}
	}
	hostTyped := wizard != nil && wizard.askHost(&opts)

	used := usedTargetIDs(ctx, &cfg, vault)

	// Parse SSH host targets.
	logins := make(map[string]string) // by target ID: who the operator logs in as, when that is not KYUU's account
	var given []string                // IDs of the servers this run sets up
	for _, rawHost := range opts.Hosts {
		for _, part := range splitCommaOrSingle(rawHost) {
			t, err := parseHostTargetSpec(part)
			if err != nil {
				return InitResult{}, err
			}
			login := ""
			if hostTyped && t.SSHUser != "" && t.SSHUser != collectors.DefaultSSHCollectorUser {
				login = t.SSHUser
				t.SSHUser = wizard.askAccount(t.Host)
			}
			id, err := addTarget(&cfg, t, used)
			if err != nil {
				return InitResult{}, err
			}
			given = append(given, id)
			if login != "" {
				logins[id] = login
			}
		}
	}
	// The known_hosts file may not exist yet; the audit then says how to create it.
	knownHosts := ""
	var servers []core.TargetConfig
	for i := range cfg.Targets {
		t := &cfg.Targets[i]
		if !slices.Contains(given, t.ID) {
			continue
		}
		if t.KnownHostsPath == "" || opts.KnownHostsPath != "" {
			t.KnownHostsPath = resolveKnownHostsPath(opts.KnownHostsPath)
		}
		knownHosts = t.KnownHostsPath
		servers = append(servers, *t)
	}

	// Settle the SSH keys before anything is written: an unusable key leaves no kyuu.yaml behind.
	sshKeys, err := planSSHKeys(vault, cfg.Targets, servers, opts.SSHKeyPath, wizard)
	if err != nil {
		return InitResult{}, err
	}

	if wizard != nil {
		if err := wizard.askSettings(&opts, &cfg); err != nil {
			return InitResult{}, err
		}
	}

	// Always display factual External View tradeoffs.
	_, _ = fmt.Fprintln(out, " External view options")
	for _, opt := range core.ExternalViewTradeoffs() {
		_, _ = fmt.Fprintf(out, "   %-18s  %s\n", opt.Mode, ui.SanitizeCopy(opt.Tradeoffs))
	}

	// The default is ExternalViewNone. The operator chooses another one.
	if rawExt := strings.ToLower(strings.TrimSpace(opts.ExternalView)); rawExt != "" {
		extMode := core.ExternalViewMode(rawExt)
		if !extMode.Valid() {
			return InitResult{}, fmt.Errorf("app: unsupported --external-view %q (want none, shodan_internetdb, external_probe, or both)", opts.ExternalView)
		}
		cfg.ExternalView.Mode = extMode
	}
	if ep := strings.TrimSpace(opts.ProbeEndpoint); ep != "" {
		cfg.ExternalView.ProbeEndpoint = ep
	}

	if raw := strings.TrimSpace(opts.MessageLanguage); raw != "" {
		language := core.MessageLanguage(raw)
		if language == "" {
			return InitResult{}, fmt.Errorf("app: unsupported --message-language %q (want %s)", raw, strings.Join(core.MessageLanguages, ", "))
		}
		if language != core.MessageLanguage(cfg.Notifiers.Language) {
			cfg.Notifiers.Language = language
		}
	}

	// Parse fixture directories (supports single host dir, parent bundle dir, or manifest.json dir).
	for _, rawDir := range opts.FixtureDirs {
		if strings.TrimSpace(rawDir) == "" {
			continue
		}
		targets, mf, err := resolveFixtureTargets(rawDir)
		if err != nil {
			return InitResult{}, err
		}
		for _, t := range targets {
			if _, err := addTarget(&cfg, t, used); err != nil {
				return InitResult{}, err
			}
		}
		if mf != nil {
			if len(opts.GitHubUsers) == 0 && len(cfg.Trust.GitHubUsers) == 0 {
				cfg.Trust.GitHubUsers = append(cfg.Trust.GitHubUsers, mf.TrustedConfig.GitHubUsers...)
			}
			if len(opts.TrustedKeys) == 0 && len(cfg.Trust.TrustedSSHPublicKeys) == 0 && len(cfg.Trust.TrustedSSHKeyFingerprints) == 0 {
				for _, tk := range mf.TrustedConfig.TrustedSSHKeys {
					if strings.TrimSpace(tk.PublicKey) != "" {
						cfg.Trust.TrustedSSHPublicKeys = append(cfg.Trust.TrustedSSHPublicKeys, strings.TrimSpace(tk.PublicKey))
					}
					if strings.TrimSpace(tk.Fingerprint) != "" {
						cfg.Trust.TrustedSSHKeyFingerprints = append(cfg.Trust.TrustedSSHKeyFingerprints, strings.TrimSpace(tk.Fingerprint))
					}
				}
			}
		}
	}

	// Parse local root targets if provided.
	for _, rawLocal := range opts.LocalRoots {
		trimmed := strings.TrimSpace(rawLocal)
		if trimmed == "" {
			continue
		}
		absLocal, err := filepath.Abs(trimmed)
		if err != nil {
			absLocal = filepath.Clean(trimmed)
		}
		if _, err := addTarget(&cfg, core.TargetConfig{Type: core.TargetTypeLocal, LocalRoot: absLocal}, used); err != nil {
			return InitResult{}, err
		}
	}

	// Trusted identities (GitHub users & SSH public keys / fingerprints).
	for _, rawUser := range opts.GitHubUsers {
		for _, u := range splitCommaOrSingle(rawUser) {
			cfg.Trust.GitHubUsers = appendUniqueString(cfg.Trust.GitHubUsers, u)
		}
	}
	for _, rawKey := range opts.TrustedKeys {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			continue
		}
		if strings.HasPrefix(k, "SHA256:") || strings.HasPrefix(k, "MD5:") {
			cfg.Trust.TrustedSSHKeyFingerprints = appendUniqueString(cfg.Trust.TrustedSSHKeyFingerprints, k)
		} else {
			cfg.Trust.TrustedSSHPublicKeys = appendUniqueString(cfg.Trust.TrustedSSHPublicKeys, k)
			if fp, err := identity.ComputeSSHFingerprint(k); err == nil && fp != "" {
				cfg.Trust.TrustedSSHKeyFingerprints = appendUniqueString(cfg.Trust.TrustedSSHKeyFingerprints, fp)
			}
		}
	}

	// Anchor offline vulnerability intelligence path if discoverable on disk so kyuu.yaml works from any cwd.
	if intelDir, cleanup, err := ResolveIntelDir(&cfg); err == nil {
		// Persist IntelDir only when it points to a permanent directory (not an ephemeral temp unpack).
		if !strings.Contains(filepath.Base(filepath.Dir(filepath.Dir(intelDir))), "kyuu-assets-") {
			cfg.Storage.IntelDir = intelDir
		}
		cleanup()
	}

	// Open and initialize encrypted Vault (.kyuu/vault.enc).
	if needVault && vault == nil {
		if vault, err = OpenVaultIfNeeded(g, &cfg, true); err != nil {
			return InitResult{}, err
		}
	}
	for id, key := range sshKeys {
		ref, err := storeSSHKey(vault, key)
		if err != nil {
			return InitResult{}, err
		}
		for i := range cfg.Targets {
			if cfg.Targets[i].ID == id {
				cfg.Targets[i].PrivateKeyVaultRef = ref
			}
		}
	}

	// Notification channels -> encrypt all webhooks/tokens in Vault (zero plaintext secrets in kyuu.yaml).
	if rawNtfy := strings.TrimSpace(opts.NtfyURL); rawNtfy != "" {
		ntfyCh, ntfySecret, err := buildNtfyChannelConfig(rawNtfy, opts.NtfyToken)
		if err != nil {
			return InitResult{}, err
		}
		if ntfySecret != "" {
			if err := vault.Set("notifier_ntfy_token", ntfySecret); err != nil {
				return InitResult{}, err
			}
			ntfyCh.SecretVaultRef = "notifier_ntfy_token"
		}
		setChannel(&cfg, ntfyCh)
	}
	if rawDiscord := strings.TrimSpace(opts.DiscordWebhook); rawDiscord != "" {
		if err := validateHTTPURL("discord-webhook", rawDiscord); err != nil {
			return InitResult{}, err
		}
		if err := vault.Set("notifier_discord_webhook", rawDiscord); err != nil {
			return InitResult{}, err
		}
		setChannel(&cfg, core.NotifierChannelConfig{
			ID:             "discord",
			Type:           "discord",
			Enabled:        true,
			SecretVaultRef: "notifier_discord_webhook",
		})
	}
	if rawSlack := strings.TrimSpace(opts.SlackWebhook); rawSlack != "" {
		if err := validateHTTPURL("slack-webhook", rawSlack); err != nil {
			return InitResult{}, err
		}
		if err := vault.Set("notifier_slack_webhook", rawSlack); err != nil {
			return InitResult{}, err
		}
		setChannel(&cfg, core.NotifierChannelConfig{
			ID:             "slack",
			Type:           "slack",
			Enabled:        true,
			SecretVaultRef: "notifier_slack_webhook",
		})
	}
	if rawTGToken := strings.TrimSpace(opts.TelegramToken); rawTGToken != "" || strings.TrimSpace(opts.TelegramChat) != "" {
		if rawTGToken == "" || strings.TrimSpace(opts.TelegramChat) == "" {
			return InitResult{}, errors.New("app: both --telegram-token and --telegram-chat are required for Telegram notifications")
		}
		if err := vault.Set("notifier_telegram_token", rawTGToken); err != nil {
			return InitResult{}, err
		}
		setChannel(&cfg, core.NotifierChannelConfig{
			ID:             "telegram",
			Type:           "telegram",
			Enabled:        true,
			Endpoint:       strings.TrimSpace(opts.TelegramAPIURL),
			SecretVaultRef: "notifier_telegram_token",
			Options: map[string]string{
				"chat_id": strings.TrimSpace(opts.TelegramChat),
			},
		})
	}
	if ghTok := strings.TrimSpace(opts.GitHubToken); ghTok != "" {
		if err := vault.Set("github_token", ghTok); err != nil {
			return InitResult{}, err
		}
	}

	// LLM configuration -> encrypt API key in Vault if provided.
	provider := llm.NormalizeProvider(opts.LLMProvider)
	llmAPIKey := strings.TrimSpace(opts.LLMAPIKey)
	if provider == "" && llmAPIKey != "" {
		provider = llm.ProviderAuto
	}
	if g.NoLLM || provider == "" && !exists {
		provider = "none"
	}
	switch {
	case provider == "": // the provider stays
		cfg.LLM.BaseURL = firstNonEmpty(opts.LLMURL, cfg.LLM.BaseURL)
		cfg.LLM.Model = firstNonEmpty(opts.LLMModel, cfg.LLM.Model)
	case provider == "none":
		cfg.LLM.Provider = "none"
		cfg.LLM.NoLLM = true
	case llm.IsSupportedProvider(provider):
		if llm.CLIExecutable(provider) != "" && (llmAPIKey != "" || strings.TrimSpace(opts.LLMURL) != "") {
			return InitResult{}, errors.New("app: CLI providers use the local client login, omit --llm-api-key and --llm-url")
		}
		if provider == llm.ProviderAuto {
			if _, err := llm.DetectProvider(llmAPIKey); err != nil {
				return InitResult{}, fmt.Errorf("app: %w", err)
			}
		}
		cfg.LLM.Provider = provider
		cfg.LLM.NoLLM = false
		cfg.LLM.BaseURL = strings.TrimSpace(opts.LLMURL)
		cfg.LLM.Model = strings.TrimSpace(opts.LLMModel)
		if llmAPIKey != "" {
			if err := vault.Set("llm_api_key", llmAPIKey); err != nil {
				return InitResult{}, err
			}
			cfg.LLM.APIKeyVaultRef = "llm_api_key"
		}
	default:
		return InitResult{}, fmt.Errorf("app: unsupported --llm-provider %q (want none, %s)",
			opts.LLMProvider, strings.Join(llm.SupportedProviders(), ", "))
	}

	// Ensure authenticated HMAC secret exists in Vault for canary callback verification.
	cfg.Serve.CanaryHMACVaultRef = firstNonEmpty(cfg.Serve.CanaryHMACVaultRef, "canary_hmac_secret")
	if vault != nil {
		if !vault.Has(cfg.Serve.CanaryHMACVaultRef) {
			hmacHex, err := randomHexBytes(32)
			if err != nil {
				return InitResult{}, err
			}
			if err := vault.Set(cfg.Serve.CanaryHMACVaultRef, hmacHex); err != nil {
				return InitResult{}, err
			}
		}
		if err := vault.Save(); err != nil {
			return InitResult{}, err
		}
	}

	res := newInitResult(cfgPath, &cfg)
	res.KnownHostsPath = knownHosts
	if err := res.prepareOnboarding(g, &cfg, sshKeys, logins, opts.WriteTargetScriptDir); err != nil {
		return InitResult{}, err
	}

	// Validate and save kyuu.yaml (0600, zero inline secrets).
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil && filepath.Dir(cfgPath) != "." {
		return InitResult{}, err
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		return InitResult{}, err
	}

	// Record onboarding event in hash-chain Audit Ledger.
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		return InitResult{}, err
	}
	if _, err := ledger.Append("config.init", "operator", cfgPath, map[string]string{
		"targets":       strconv.Itoa(len(cfg.Targets)),
		"notifiers":     strconv.Itoa(len(cfg.Notifiers.Channels)),
		"external_view": string(cfg.ExternalView.Mode),
		"llm_provider":  cfg.LLM.Provider,
	}); err != nil {
		return InitResult{}, err
	}

	_, _ = fmt.Fprintln(out)
	done := " initialized"
	if exists {
		done = " settings updated"
	}
	_, _ = fmt.Fprintf(out, " %s\n", renderer.Catalog().T("brand.name")+done)
	_, _ = fmt.Fprintf(out, "   Config          %s\n", res.ConfigPath)
	_, _ = fmt.Fprintf(out, "   Encrypted vault %s\n", res.VaultPath)
	_, _ = fmt.Fprintf(out, "   Target script   %s\n", res.TargetInitScriptPath)
	_, _ = fmt.Fprintf(out, "   Targets         %d\n", res.TargetsConfigured)
	if res.KnownHostsPath != "" {
		_, _ = fmt.Fprintf(out, "   Known hosts     %s\n", res.KnownHostsPath)
	}
	res.printSSHKey(out)
	_, _ = fmt.Fprintf(out, "   External view   %s\n", res.ExternalViewMode)
	printInitSteps(out, res.NextSteps)

	return res, nil
}

// WriteTargetOnboardingScripts writes kyuu-target-init.sh, kyuu-readonly-collect.sh, kyuu-look.sh, kyuu-enforce.sh and
// kyuu-target-remove.sh (0755), and kyuu-target-init.ps1 and kyuu-windows-collect.ps1 for Windows hosts (0644), to dir.
func WriteTargetOnboardingScripts(dir string) (targetInitPath string, collectorPath string, err error) {
	initBytes, collectBytes, err := LoadOnboardingScripts()
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", fmt.Errorf("app: mkdir script dir %q: %w", dir, err)
	}
	targetInitPath = filepath.Join(dir, targetInitScriptName)
	collectorPath = filepath.Join(dir, collectScriptName)
	if err := os.WriteFile(targetInitPath, initBytes, 0o755); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(collectorPath, collectBytes, 0o755); err != nil {
		return "", "", err
	}
	if lookBytes, ok := loadScriptAsset(lookScriptName); ok {
		if err := os.WriteFile(filepath.Join(dir, lookScriptName), lookBytes, 0o755); err != nil {
			return "", "", err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "kyuu-target-remove.sh"), []byte(scripts.TargetRemove), 0o755); err != nil {
		return "", "", err
	}
	if enforceBytes, ok := loadEnforceScript(); ok {
		if err := os.WriteFile(filepath.Join(dir, "kyuu-enforce.sh"), enforceBytes, 0o755); err != nil {
			return "", "", err
		}
	}
	if winInit, ok := loadScriptAsset(windowsInitScriptName); ok {
		if err := os.WriteFile(filepath.Join(dir, windowsInitScriptName), winInit, 0o644); err != nil {
			return "", "", err
		}
		if err := os.WriteFile(filepath.Join(dir, windowsCollectScriptName), []byte(collectors.WindowsCollectScript()), 0o644); err != nil {
			return "", "", err
		}
	}
	return targetInitPath, collectorPath, nil
}

// initWizard asks the questions of an interactive kyuu init.
type initWizard struct {
	scanner *bufio.Scanner
	out     io.Writer
}

// untilDone reads r until ctx ends, which fails a Read that still waits for the terminal.
type untilDone struct {
	ctx context.Context
	r   io.Reader
}

func (u untilDone) Read(p []byte) (int, error) {
	type result struct {
		n   int
		err error
	}
	buf, done := make([]byte, len(p)), make(chan result, 1)
	go func() {
		n, err := u.r.Read(buf)
		done <- result{n, err}
	}()
	select {
	case got := <-done:
		return copy(p, buf[:got.n]), got.err
	case <-u.ctx.Done():
		return 0, u.ctx.Err()
	}
}

// line reads one answer; ok is false at the end of the input.
func (w *initWizard) line() (answer string, ok bool) {
	if !w.scanner.Scan() {
		return "", false
	}
	return strings.TrimSpace(w.scanner.Text()), true
}

func (w *initWizard) ask(prompt, def string) string {
	if w.scanner.Err() != nil {
		return ""
	}
	if def != "" {
		_, _ = fmt.Fprintf(w.out, " %s [%s]: ", prompt, def)
	} else {
		_, _ = fmt.Fprintf(w.out, " %s: ", prompt)
	}
	if ans, _ := w.line(); ans != "" {
		return ans
	}
	return def
}

// askHost asks for the server to audit unless the options name a source. It reports whether the
// operator typed one.
func (w *initWizard) askHost(opts *InitOptions) bool {
	_, _ = fmt.Fprintln(w.out, " KYUU onboarding wizard")
	if len(opts.Hosts) > 0 || len(opts.FixtureDirs) > 0 || len(opts.LocalRoots) > 0 {
		return false
	}
	host := w.ask("Target SSH host (id=kyuu-ro@host:22, blank to skip)", "")
	if host == "" {
		return false
	}
	opts.Hosts = append(opts.Hosts, host)
	return true
}

// askAccount asks for KYUU's account on host, after the operator typed a login other than kyuu-ro.
func (w *initWizard) askAccount(host string) string {
	return w.ask("KYUU account on "+host+", kyuu-ro can only run the read-only collector", collectors.DefaultSSHCollectorUser)
}

// askSSHKeyPath asks for the private key file of the read-only account; ok is false at the end of the
// input. When a key is pasted instead, it reads the rest of the key, so no line of it becomes the
// answer to another question.
func (w *initWizard) askSSHKeyPath(def, blank string) (answer string, ok bool) {
	hint := "(" + blank + ")"
	if def != "" {
		hint = "[" + def + "]"
	}
	_, _ = fmt.Fprintf(w.out, " Path to the SSH private key of the read-only account %s: ", hint)
	answer, ok = w.line()
	if strings.Contains(answer, "-----BEGIN") {
		for more := true; more; {
			var rest string
			rest, more = w.line()
			more = more && !strings.Contains(rest, "-----END")
		}
	}
	return answer, ok
}

func (w *initWizard) sayError(err error) {
	_, _ = fmt.Fprintf(w.out, " %s\n", strings.TrimPrefix(err.Error(), "app: "))
}

// askSettings asks for what neither the options nor cfg settle.
func (w *initWizard) askSettings(opts *InitOptions, cfg *core.Config) error {
	ask, out := w.ask, w.out
	if len(opts.GitHubUsers) == 0 {
		if gh := ask("Trusted GitHub username (blank to skip)", ""); gh != "" {
			opts.GitHubUsers = append(opts.GitHubUsers, gh)
		}
	}
	if opts.NtfyURL == "" {
		opts.NtfyURL = ask("ntfy topic URL (blank to skip)", "")
	}
	if opts.DiscordWebhook == "" {
		opts.DiscordWebhook = ask("Discord webhook URL (blank to skip)", "")
	}
	hasChannel := opts.NtfyURL+opts.DiscordWebhook+opts.SlackWebhook+opts.TelegramToken != "" || len(cfg.Notifiers.Channels) > 0
	for opts.MessageLanguage == "" && hasChannel && w.scanner.Err() == nil {
		answer := ask("Language of messages ("+strings.Join(core.MessageLanguages, ", ")+")", core.MessageLanguage(cfg.Notifiers.Language))
		if opts.MessageLanguage = core.MessageLanguage(answer); opts.MessageLanguage == "" {
			_, _ = fmt.Fprintf(out, " %q is not one of them\n", answer)
		}
	}
	if opts.LLMProvider == "" && opts.LLMAPIKey == "" && !cfg.LLM.Enabled() {
		key := ask("LLM API key for Claude, OpenAI, Gemini, or DeepSeek, detected automatically and stored in the encrypted vault (blank for local Ollama or none)", "")
		switch {
		case strings.EqualFold(key, "none"):
		case key != "":
			opts.LLMAPIKey = key
			opts.LLMProvider = llm.ProviderAuto
		default:
			if ollamaURL := ask("Local Ollama base URL (blank for no LLM)", ""); ollamaURL != "" {
				opts.LLMProvider = llm.ProviderOllama
				opts.LLMURL = ollamaURL
				if opts.LLMModel == "" {
					opts.LLMModel = ask("Ollama model", "llama3.2")
				}
			}
		}
	}
	if opts.ExternalView == "" && w.scanner.Err() == nil {
		mode := string(cfg.ExternalView.Mode)
		_, _ = fmt.Fprintf(out, " Select external reachability verification (default: %s)\n", mode)
		for _, t := range core.ExternalViewTradeoffs() {
			_, _ = fmt.Fprintf(out, "   - %s: %s\n", t.Mode, ui.SanitizeCopy(t.Tradeoffs))
		}
		opts.ExternalView = ask("External view mode (none, shodan_internetdb, external_probe, both)", mode)
		if opts.ExternalView == string(core.ExternalViewExternalProbe) || opts.ExternalView == string(core.ExternalViewBoth) {
			if opts.ProbeEndpoint == "" && cfg.ExternalView.ProbeEndpoint == "" {
				opts.ProbeEndpoint = ask("External probe endpoint URL (blank for local TCP probe)", "")
			}
		}
	}
	return w.scanner.Err()
}

// initConfig returns the settings kyuu init adds to: those of the kyuu.yaml at path, or the defaults without one.
func initConfig(path string) (cfg core.Config, exists bool, err error) {
	current, err := core.LoadConfig(path)
	if errors.Is(err, fs.ErrNotExist) {
		cfg = core.DefaultConfig()
		anchorStoragePaths(&cfg, path)
		return cfg, false, nil
	}
	if err != nil {
		return cfg, false, fmt.Errorf("app: read %s: %w", path, err)
	}
	return *current, true, nil
}

// usedTargetIDs returns what tells whether KYUU still knows something about an ID, such as a problem that was ignored on a
// server that is gone, or the key to its firewall. Another server with that ID would inherit it. A database that does not
// open does not keep anybody from setting up KYUU.
func usedTargetIDs(ctx context.Context, cfg *core.Config, vault *security.Vault) func(id string) bool {
	stored := sync.OnceValue(func() []string {
		if _, err := os.Stat(cfg.Storage.DBPath); err != nil {
			return nil
		}
		st, err := store.Open(cfg.Storage.DBPath)
		if err != nil {
			return nil
		}
		defer st.Close()
		ids, _ := st.KnownTargets(ctx)
		return ids
	})
	return func(id string) bool {
		return vault != nil && vault.Has(enforceKeyName(id)) || slices.Contains(stored(), id)
	}
}

// addTarget puts t into cfg and returns its ID. The entry with the same ID, or without an ID the one with the same
// address, takes the new address and account and keeps its other settings. A new entry without an ID gets one that is not
// used.
func addTarget(cfg *core.Config, t core.TargetConfig, used func(id string) bool) (string, error) {
	i := slices.IndexFunc(cfg.Targets, func(c core.TargetConfig) bool {
		if t.ID != "" {
			return c.ID == t.ID
		}
		return c.Type == t.Type && c.Host == t.Host && c.SSHPort == t.SSHPort && c.LocalRoot == t.LocalRoot
	})
	if i >= 0 {
		c := &cfg.Targets[i]
		if c.Type != t.Type {
			return "", fmt.Errorf("app: %s is already a target of type %s", c.ID, c.Type)
		}
		c.Host, c.PublicIP, c.SSHPort, c.LocalRoot, c.FixturePath = t.Host, t.PublicIP, t.SSHPort, t.LocalRoot, t.FixturePath
		c.SSHUser = firstNonEmpty(t.SSHUser, c.SSHUser)
		return c.ID, nil
	}
	if t.Type == core.TargetTypeSSH {
		t.SSHUser = firstNonEmpty(t.SSHUser, collectors.DefaultSSHCollectorUser)
	}
	if t.ID == "" {
		n, prefix := 1, "host"
		if t.Type == core.TargetTypeLocal {
			prefix = "local"
		}
		for _, c := range cfg.Targets {
			if c.Type == t.Type {
				n++
			}
		}
		for ; t.ID == ""; n++ {
			id := fmt.Sprintf("%s-%02d", prefix, n)
			if !used(id) && !slices.ContainsFunc(cfg.Targets, func(c core.TargetConfig) bool { return c.ID == id }) {
				t.ID = id
			}
		}
	}
	t.Name = firstNonEmpty(t.Name, t.ID)
	cfg.Targets = append(cfg.Targets, t)
	return t.ID, nil
}

// setChannel adds a notification channel, in place of the one with the same ID.
func setChannel(cfg *core.Config, ch core.NotifierChannelConfig) {
	channels := &cfg.Notifiers.Channels
	if i := slices.IndexFunc(*channels, func(c core.NotifierChannelConfig) bool { return c.ID == ch.ID }); i >= 0 {
		(*channels)[i] = ch
		return
	}
	*channels = append(*channels, ch)
}

func anchorStoragePaths(cfg *core.Config, cfgPath string) {
	dir := filepath.Dir(cfgPath)
	if dir == "" || dir == "." {
		return
	}
	cfg.Storage.DBPath = filepath.Join(dir, ".kyuu", "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, ".kyuu", "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, ".kyuu", "audit_ledger.jsonl")
}

// resolveKnownHostsPath returns the absolute path of the known_hosts file, so kyuu.yaml works from
// any directory. Without a home directory a leading ~ stays and is resolved when the file is read.
func resolveKnownHostsPath(raw string) string {
	path := strings.TrimSpace(raw)
	if path == "" {
		path = collectors.DefaultKnownHostsPath
	}
	path = collectors.ExpandHome(path)
	if strings.HasPrefix(path, "~") {
		return path
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// parseHostTargetSpec reads [id=][user@]host[:port]. ID and SSHUser stay empty when raw does not name them.
func parseHostTargetSpec(raw string) (core.TargetConfig, error) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return core.TargetConfig{}, errors.New("app: empty --host specification")
	}

	var id string
	addrPart := spec
	if eq := strings.IndexByte(spec, '='); eq > 0 {
		id = strings.TrimSpace(spec[:eq])
		addrPart = strings.TrimSpace(spec[eq+1:])
	}

	var user string
	if at := strings.LastIndexByte(addrPart, '@'); at > 0 {
		user = strings.TrimSpace(addrPart[:at])
		addrPart = strings.TrimSpace(addrPart[at+1:])
	}

	host := addrPart
	port := 22
	if h, pStr, err := net.SplitHostPort(addrPart); err == nil {
		host = strings.TrimSpace(h)
		p, pErr := strconv.Atoi(strings.TrimSpace(pStr))
		if pErr != nil || p <= 0 || p > 65535 {
			return core.TargetConfig{}, fmt.Errorf("app: invalid SSH port in --host %q", raw)
		}
		port = p
	} else {
		host = strings.Trim(addrPart, "[]")
	}

	if host == "" {
		return core.TargetConfig{}, fmt.Errorf("app: missing hostname or IP in --host %q", raw)
	}
	var pubIP string
	if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
		pubIP = ip.String()
	}

	return core.TargetConfig{
		ID:       id,
		Name:     id,
		Type:     core.TargetTypeSSH,
		Host:     host,
		PublicIP: pubIP,
		SSHUser:  user,
		SSHPort:  port,
	}, nil
}

func resolveFixtureTargets(rawDir string) ([]core.TargetConfig, *fixtureBundleManifest, error) {
	absDir, err := filepath.Abs(strings.TrimSpace(rawDir))
	if err != nil {
		return nil, nil, err
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return nil, nil, fmt.Errorf("app: stat --fixture-dir %q: %w", rawDir, err)
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("app: --fixture-dir %q is not a directory", rawDir)
	}

	// Case 1: Bundle root with manifest.json (e.g. demo/fixtures).
	manifestPath := filepath.Join(absDir, "manifest.json")
	if rawMF, err := os.ReadFile(manifestPath); err == nil && len(rawMF) > 0 {
		var mf fixtureBundleManifest
		if err := json.Unmarshal(rawMF, &mf); err == nil && len(mf.Hosts) > 0 {
			targets := make([]core.TargetConfig, 0, len(mf.Hosts))
			for _, h := range mf.Hosts {
				sub := h.FixtureDir
				if sub == "" {
					sub = h.ID
				}
				targets = append(targets, core.TargetConfig{
					ID:          h.ID,
					Name:        h.ID,
					Type:        core.TargetTypeFixture,
					PublicIP:    h.PublicIP,
					FixturePath: filepath.Join(absDir, sub),
				})
			}
			return targets, &mf, nil
		}
	}

	// Case 2: Single host fixture directory.
	if isSingleHostFixtureDir(absDir) {
		id := filepath.Base(absDir)
		return []core.TargetConfig{
			{
				ID:          id,
				Name:        id,
				Type:        core.TargetTypeFixture,
				FixturePath: absDir,
			},
		}, nil, nil
	}

	// Case 3: Parent directory containing multiple host fixture subdirectories.
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return nil, nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && isSingleHostFixtureDir(filepath.Join(absDir, e.Name())) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) > 0 {
		targets := make([]core.TargetConfig, 0, len(names))
		for _, name := range names {
			targets = append(targets, core.TargetConfig{
				ID:          name,
				Name:        name,
				Type:        core.TargetTypeFixture,
				FixturePath: filepath.Join(absDir, name),
			})
		}
		return targets, nil, nil
	}

	// Fallback: treat absDir itself as a single fixture root.
	id := filepath.Base(absDir)
	return []core.TargetConfig{
		{
			ID:          id,
			Name:        id,
			Type:        core.TargetTypeFixture,
			FixturePath: absDir,
		},
	}, nil, nil
}

func isSingleHostFixtureDir(dir string) bool {
	for _, marker := range []string{"host_snapshot.json", "collector_output.txt", "etc"} {
		if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
			return true
		}
	}
	return false
}

func buildNtfyChannelConfig(rawURL, explicitToken string) (core.NotifierChannelConfig, string, error) {
	if err := validateHTTPURL("ntfy-url", rawURL); err != nil {
		return core.NotifierChannelConfig{}, "", err
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return core.NotifierChannelConfig{}, "", fmt.Errorf("app: invalid --ntfy-url: %w", err)
	}

	secret := strings.TrimSpace(explicitToken)
	if u.User != nil {
		if pass, ok := u.User.Password(); ok && pass != "" && secret == "" {
			secret = pass
		} else if uname := u.User.Username(); uname != "" && secret == "" {
			secret = uname
		}
		u.User = nil
	}

	topic := strings.Trim(u.Path, "/")
	baseEndpoint := u.Scheme + "://" + u.Host
	opts := make(map[string]string)
	if topic != "" {
		opts["topic"] = topic
	} else {
		opts["topic"] = "kyuu-alerts"
	}

	return core.NotifierChannelConfig{
		ID:       "ntfy",
		Type:     "ntfy",
		Enabled:  true,
		Endpoint: baseEndpoint,
		Options:  opts,
	}, secret, nil
}

func validateHTTPURL(flagName, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("app: invalid --%s URL %q", flagName, raw)
	}
	return nil
}

func splitCommaOrSingle(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func appendUniqueString(slice []string, item string) []string {
	trimmed := strings.TrimSpace(item)
	if trimmed == "" {
		return slice
	}
	for _, existing := range slice {
		if existing == trimmed {
			return slice
		}
	}
	return append(slice, trimmed)
}
