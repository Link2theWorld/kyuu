package app

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// DefaultConfigPath is the default configuration file path for the KYUU CLI.
const DefaultConfigPath = "kyuu.yaml"

// DefaultVersion is the baseline release identifier when not overridden via ldflags.
const DefaultVersion = "0.14.0"

// The vault holds the login keys of the servers. One that exists opens with whatever passphrase it has.
var errShortPassphrase = fmt.Errorf("app: the passphrase of a new vault has at least %d characters", minBackupPassword)

// GlobalOptions holds cross-command CLI flags and injectable runtime dependencies.
type GlobalOptions struct {
	Program          string // how KYUU was started, for the commands it prints; empty means kyuu
	ConfigPath       string
	NoLLM            bool
	NoColor          bool
	Passphrase       string
	JSON             bool
	NonInteractive   bool
	Yes              bool
	StreamJSONL      bool
	Version          string
	Stdin            io.Reader
	Stdout           io.Writer
	Stderr           io.Writer
	HTTPClient       *http.Client
	GitHubAPIBaseURL string
	Now              func() time.Time
	ExtraPlugins     func(reg *core.Registry) error
}

func (g GlobalOptions) configFile() string {
	if strings.TrimSpace(g.ConfigPath) != "" {
		return strings.TrimSpace(g.ConfigPath)
	}
	return DefaultConfigPath
}

// commandLine returns a KYUU command for the current config file, ready to paste into a shell.
func (g GlobalOptions) commandLine(args ...string) string {
	args = append([]string{firstNonEmpty(g.Program, "kyuu")}, args...)
	if cfgPath := g.configFile(); cfgPath != DefaultConfigPath {
		args = append(args, "--config", cfgPath)
	}
	for i := range args {
		args[i] = shellArg(args[i])
	}
	return strings.Join(args, " ")
}

// shellArg quotes s for a POSIX shell when a shell would interpret one of its characters.
func shellArg(s string) string {
	special := func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_-./:@%+,~", r)
	}
	if s != "" && strings.IndexFunc(s, special) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (g GlobalOptions) stdin() io.Reader {
	if g.Stdin != nil {
		return g.Stdin
	}
	return os.Stdin
}

func (g GlobalOptions) stdout() io.Writer {
	if g.Stdout != nil {
		return g.Stdout
	}
	return os.Stdout
}

func (g GlobalOptions) stderr() io.Writer {
	if g.Stderr != nil {
		return g.Stderr
	}
	return os.Stderr
}

func (g GlobalOptions) nowUTC() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

func (g GlobalOptions) versionString() string {
	if strings.TrimSpace(g.Version) != "" {
		return strings.TrimSpace(g.Version)
	}
	return DefaultVersion
}

// NewRenderer builds a Myntra UI Renderer honoring --no-color, NO_COLOR, and TTY detection.
func NewRenderer(g GlobalOptions, expandAI bool) *ui.Renderer {
	mode := ui.ColorModeAuto
	if g.NoColor {
		mode = ui.ColorModePlain
	} else if val, ok := os.LookupEnv("NO_COLOR"); ok && val != "" {
		mode = ui.ColorModePlain
	}
	return ui.NewRenderer(ui.Options{
		ColorMode: mode,
		Writer:    g.stdout(),
		ExpandAI:  expandAI,
	})
}

func isReaderTTY(r io.Reader) bool {
	if r == nil {
		return false
	}
	if tc, ok := r.(ui.TTYChecker); ok {
		return tc.IsTTY()
	}
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func masterKeyFallbackPath(vaultPath string) string {
	return filepath.Join(filepath.Dir(vaultPath), "master.key")
}

// ResolvePassphrase obtains the Vault master passphrase from:
// 1. --passphrase global flag
// 2. KYUU_PASSPHRASE environment variable
// 3. Existing local 0600 headless master.key (when created in non-interactive/non-TTY mode)
// 4. Interactive TTY prompt on stderr
// 5. Generated 0600 headless master.key when running non-interactively without TTY
func ResolvePassphrase(g GlobalOptions, vaultPath string, allowHeadlessCreate bool) (string, error) {
	if p := knownPassphrase(g, vaultPath); p != "" {
		return p, nil
	}

	if !g.NonInteractive && !g.JSON && isReaderTTY(g.stdin()) {
		return askPassphrase(g, allowHeadlessCreate)
	}

	if allowHeadlessCreate {
		keyPath := masterKeyFallbackPath(vaultPath)
		keyHex, err := randomHexBytes(32)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(keyPath, []byte(keyHex+"\n"), 0o600); err != nil {
			return "", err
		}
		return keyHex, nil
	}

	return "", errors.New("app: vault passphrase required (pass --passphrase or set KYUU_PASSPHRASE)")
}

// knownPassphrase returns the passphrase from the first three of these places, or "".
func knownPassphrase(g GlobalOptions, vaultPath string) string {
	raw, _ := os.ReadFile(masterKeyFallbackPath(vaultPath))
	return firstNonEmpty(g.Passphrase, os.Getenv("KYUU_PASSPHRASE"), string(raw))
}

// askPassphrase asks for the vault passphrase on the terminal. Nobody can recover the passphrase, so a new vault asks for it
// twice.
func askPassphrase(g GlobalOptions, newVault bool) (string, error) {
	if newVault {
		return askHidden(g, fmt.Sprintf("New vault passphrase, %d characters or more: ", minBackupPassword), "The same passphrase again: ", minBackupPassword)
	}
	return askHidden(g, "Vault passphrase: ", "", 0)
}

// askHidden asks for a secret on the terminal, which does not show it, and with again for the same one a second time. It
// takes no secret with fewer characters than least.
func askHidden(g GlobalOptions, first, again string, least int) (string, error) {
	lines := bufio.NewReader(g.stdin())
	ask := func(prompt string) (string, error) {
		for {
			_, _ = fmt.Fprint(g.stderr(), prompt)
			var line []byte
			var err error
			if f, ok := g.stdin().(*os.File); ok {
				line, err = readHidden(f)
			} else {
				line, err = lines.ReadBytes('\n')
			}
			_, _ = fmt.Fprintln(g.stderr())
			if pass := strings.TrimSpace(string(line)); pass != "" {
				return pass, nil
			}
			if errors.Is(err, io.EOF) {
				return "", security.ErrEmptyPassphrase
			}
			if err != nil {
				return "", fmt.Errorf("app: read the terminal: %w", err)
			}
		}
	}
	for {
		pass, err := ask(first)
		if err == nil && utf8.RuneCountInString(pass) < least {
			_, _ = fmt.Fprintln(g.stderr(), "Too short.")
			continue
		}
		if err != nil || again == "" {
			return pass, err
		}
		second, err := ask(again)
		if err != nil {
			return "", err
		}
		if second == pass {
			return pass, nil
		}
		_, _ = fmt.Fprintln(g.stderr(), "The two differ.")
	}
}

// readHidden reads a line from a terminal that does not show it. Ctrl+C ends KYUU and leaves the terminal as it was.
func readHidden(f *os.File) ([]byte, error) {
	fd := int(f.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
	defer func() { signal.Stop(interrupted); close(interrupted) }()
	go func() {
		if _, ok := <-interrupted; ok {
			_ = term.Restore(fd, state)
			os.Exit(130)
		}
	}()
	return term.ReadPassword(fd)
}

// OpenVaultIfNeeded unlocks the encrypted Vault when it exists on disk, when secrets must be read,
// or when LLM redaction map encryption requires Vault AES-256-GCM keys.
func OpenVaultIfNeeded(g GlobalOptions, cfg *core.Config, forceCreate bool) (*security.Vault, error) {
	v, _, err := openVaultIfNeeded(g, cfg, forceCreate)
	return v, err
}

// openVaultIfNeeded also returns the passphrase, for a command that opens the vault again later.
func openVaultIfNeeded(g GlobalOptions, cfg *core.Config, forceCreate bool) (*security.Vault, string, error) {
	if cfg == nil {
		return nil, "", errors.New("app: nil config")
	}
	vaultPath := strings.TrimSpace(cfg.Storage.VaultPath)
	if vaultPath == "" {
		vaultPath = ".kyuu/vault.enc"
	}

	_, statErr := os.Stat(vaultPath)
	vaultExists := statErr == nil

	needsSecrets := forceCreate || vaultExists || cfg.LLM.Enabled() ||
		strings.TrimSpace(cfg.LLM.APIKeyVaultRef) != "" ||
		strings.TrimSpace(cfg.Serve.CanaryHMACVaultRef) != "" ||
		strings.TrimSpace(cfg.ExternalView.ProbeAuthVaultRef) != ""
	if !needsSecrets {
		for _, t := range cfg.Targets {
			if strings.TrimSpace(t.PrivateKeyVaultRef) != "" {
				needsSecrets = true
				break
			}
		}
	}
	if !needsSecrets {
		for _, ch := range cfg.Notifiers.Channels {
			if ch.Enabled && strings.TrimSpace(ch.SecretVaultRef) != "" {
				needsSecrets = true
				break
			}
		}
	}
	if !needsSecrets {
		needsSecrets = hasV2VaultRefs(cfg)
	}
	if !needsSecrets {
		return nil, "", nil
	}

	pass, err := ResolvePassphrase(g, vaultPath, !vaultExists)
	if err != nil {
		return nil, "", err
	}
	if !vaultExists && utf8.RuneCountInString(pass) < minBackupPassword {
		return nil, "", errShortPassphrase
	}
	v, err := security.OpenVault(vaultPath, pass)
	if err != nil {
		return nil, "", err
	}
	if !vaultExists && forceCreate {
		if err := v.Save(); err != nil {
			return nil, "", err
		}
	}
	return v, pass, nil
}

// openExistingVault unlocks the vault when it is already on disk. Without one it returns nil.
func openExistingVault(g GlobalOptions, cfg *core.Config) (*security.Vault, error) {
	if _, err := os.Stat(cfg.Storage.VaultPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return OpenVaultIfNeeded(g, cfg, true)
}

func hasV2VaultRefs(cfg *core.Config) bool {
	if cfg == nil {
		return false
	}
	for _, ref := range []string{
		cfg.Cloudflare.ReadOnlyTokenVaultRef,
		cfg.Cloudflare.WAF.WAFTokenVaultRef,
		cfg.Cloudflare.WAF.IPList.TokenVaultRef,
		cfg.Cloudflare.WAF.UnderAttack.TokenVaultRef,
		cfg.Cloudflare.CrowdSec.PasswordVaultRef,
		cfg.Cloudflare.CrowdSec.TokenVaultRef,
		cfg.Ticketing.Linear.APIKeyVaultRef,
		cfg.Ticketing.GitLab.TokenVaultRef,
		cfg.Ticketing.Jira.TokenVaultRef,
		cfg.ChatOps.Slack.AppTokenVaultRef,
		cfg.ChatOps.Slack.SigningSecretVaultRef,
		cfg.ChatOps.Discord.BotTokenVaultRef,
		cfg.ChatOps.Discord.PublicKeyVaultRef,
		cfg.Dashboard.AuthTokenVaultRef,
		cfg.MCP.BearerTokenVaultRef,
		cfg.AutoDefense.WebhookSecretVaultRef,
		cfg.Upkeep.PingURLVaultRef,
	} {
		if strings.TrimSpace(ref) != "" {
			return true
		}
	}
	for _, a := range cfg.Cloud.Accounts {
		if firstNonEmpty(a.TokenVaultRef, a.AccessKeyIDVaultRef, a.SecretKeyVaultRef, a.SessionTokenVaultRef) != "" {
			return true
		}
	}
	for _, o := range cfg.Cloud.Orgs {
		if strings.TrimSpace(o.TokenVaultRef) != "" {
			return true
		}
	}
	for _, idp := range cfg.Cloud.IdPs {
		if strings.TrimSpace(idp.TokenVaultRef) != "" {
			return true
		}
	}
	for _, k := range cfg.K8s.Clusters {
		if strings.TrimSpace(k.TokenVaultRef) != "" {
			return true
		}
	}
	return cfg.AD.HasVaultRefs() || enforcementNeedsVault(cfg)
}

func randomHexBytes(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// secretEnvFallbacks maps default ticketing Vault key names to CI-friendly environment variables,
// consulted only when the encrypted Vault does not hold the key.
var secretEnvFallbacks = map[string][]string{
	"github_token":   {"KYUU_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"},
	"linear_api_key": {"KYUU_LINEAR_API_KEY", "LINEAR_API_KEY"},
	"gitlab_token":   {"KYUU_GITLAB_TOKEN", "GITLAB_TOKEN"},
	"jira_token":     {"KYUU_JIRA_TOKEN", "JIRA_API_TOKEN"},
}

type envFallbackSecretGetter struct {
	vault *security.Vault
}

func (e envFallbackSecretGetter) Get(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if e.vault != nil {
		if val, err := e.vault.Get(trimmed); err == nil && strings.TrimSpace(val) != "" {
			return val, nil
		}
	}
	if envNames, ok := secretEnvFallbacks[trimmed]; ok {
		for _, envName := range envNames {
			if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
				return v, nil
			}
		}
	}
	if e.vault != nil {
		return e.vault.Get(trimmed)
	}
	return "", fmt.Errorf("%w: %q", security.ErrSecretNotFound, trimmed)
}

var _ notifiers.SecretGetter = envFallbackSecretGetter{}

const maxExpiryDuration = time.Duration(1<<63 - 1)

// ParseExpiry parses a positive duration (e.g. "24h", "7d", "30d", "2w") or an explicit future RFC3339 / YYYY-MM-DD timestamp.
func ParseExpiry(raw string, now time.Time) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("app: expiration duration or RFC3339 timestamp is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	// Support <N>d (days) and <N>w (weeks) convenience units.
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, "d") && len(lower) > 1 {
		if days, err := strconv.Atoi(lower[:len(lower)-1]); err == nil {
			if days <= 0 {
				return time.Time{}, errors.New("app: expiration duration must be positive")
			}
			if time.Duration(days) > maxExpiryDuration/(24*time.Hour) {
				return time.Time{}, fmt.Errorf("app: expiration duration %q exceeds maximum representable duration", s)
			}
			expires := now.Add(time.Duration(days) * 24 * time.Hour)
			if !expires.After(now) {
				return time.Time{}, fmt.Errorf("app: expiration duration %q must produce a future timestamp", s)
			}
			return expires, nil
		}
	}
	if strings.HasSuffix(lower, "w") && len(lower) > 1 {
		if weeks, err := strconv.Atoi(lower[:len(lower)-1]); err == nil {
			if weeks <= 0 {
				return time.Time{}, errors.New("app: expiration duration must be positive")
			}
			if time.Duration(weeks) > maxExpiryDuration/(7*24*time.Hour) {
				return time.Time{}, fmt.Errorf("app: expiration duration %q exceeds maximum representable duration", s)
			}
			expires := now.Add(time.Duration(weeks) * 7 * 24 * time.Hour)
			if !expires.After(now) {
				return time.Time{}, fmt.Errorf("app: expiration duration %q must produce a future timestamp", s)
			}
			return expires, nil
		}
	}

	if dur, err := time.ParseDuration(s); err == nil {
		if dur <= 0 {
			return time.Time{}, errors.New("app: expiration duration must be positive")
		}
		return now.Add(dur), nil
	}

	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if ts, err := time.Parse(layout, s); err == nil {
			utc := ts.UTC()
			if layout == "2006-01-02" {
				utc = utc.Add(23*time.Hour + 59*time.Minute + 59*time.Second)
			}
			if !utc.After(now) {
				return time.Time{}, errors.New("app: expiration timestamp must be in the future")
			}
			return utc, nil
		}
	}

	return time.Time{}, fmt.Errorf("app: invalid --expires value %q (use duration like 24h, 30d or RFC3339 timestamp)", s)
}
