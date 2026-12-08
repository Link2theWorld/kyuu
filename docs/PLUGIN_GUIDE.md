# KYUU Plugin Developer Guide

KYUU is structured around five open Go extension interfaces in `internal/core/plugins.go`, coordinated by a thread-safe `core.Registry`. Community contributors can add new telemetry sources, deterministic detection rules, notification channels, remediation command templates, and passive canary decoys without modifying the core orchestration loop.

Adding a new `core.Collector` or `core.Notifier` is designed to take **under 100 lines of Go code** (excluding tests). For example, all five built-in P0 notifiers (`internal/notifiers/{telegram,ntfy,discord,slack,email}.go`) are between 69 and 95 lines each.

---

## 1. Plugin contracts and mandatory invariants

| Interface | Methods | Responsibility |
|---|---|---|
| `core.Collector` | `ID() string`<br>`Collect(ctx, TargetConfig) ([]Fact, error)` | Read structured `core.Fact` items from a target source without holding write credentials |
| `core.Rule` | `ID() string`<br>`Module() string`<br>`Evaluate(ctx, EvalContext) ([]Finding, error)` | Evaluate collected facts deterministically into `core.Finding` records |
| `core.Notifier` | `ID() string`<br>`Notify(ctx, NotificationEvent) error` | Deliver audit summaries, immediate `INTRUSION` alerts, or daily `RECON` digests |
| `core.RemediationTemplate` | `ID() string`<br>`Render(Finding, map[string]string) (RemediationPlan, error)` | Render human-reviewed remediation commands from deterministic finding facts |
| `core.TrapPlugin` | `ID() string`<br>`Tier() TrapTier`<br>`Issue(TrapSpec) (IssuedTrap, []TrapBundleFile, error)`<br>`ParseTrigger([]byte, map[string]string) (*TrapTriggerEvent, error)` | Generate passive decoy files/bundles and parse incoming trigger webhooks |

### Mandatory security and copy invariants

1. **Read-only collection:** Collectors read target state only and respect `ctx.Done()`. Never execute state-changing commands on a target host.
2. **Zero raw secret values:** Never store plaintext passwords, API keys, tokens, or private keys in `Fact.Data` or `Finding.Evidence`. Record only metadata (`secret_kind`, `key_name`, `location`, `line`, `value_sha256`, `estimated_age_days`). Always construct facts with `core.NewFact` and populate finding evidence with `finding.SetEvidence(...)`.
3. **Deterministic evaluation:** Rules, scoring, and remediation command rendering must be pure deterministic functions of `EvalContext` and `Finding` fields.
4. **Restrained English-first copy (PRD 11.9):** Write concise facts and actions only (`<= 72` rune titles). Avoid exclamation marks, absolute marketing claims, defensive disclaimers, or verbose excuses on `Not assessed`.
5. **Privacy and defanging:** Notifiers must honor `MinimalDetail` mode and pass decoy URLs through `core.DefangURL` so chat link-preview crawlers cannot accidentally fire internal traps.
6. **Strictly no hack-back:** Trap plugins perform passive deception and event parsing only.

### Thread-safe registration (`core.Registry`)

```go
reg := core.NewRegistry()

_ = reg.RegisterCollector(myCollector)
_ = reg.RegisterRule(myRule)
_ = reg.RegisterNotifier(myNotifier)
_ = reg.RegisterRemediationTemplate(myTemplate)
_ = reg.RegisterTrapPlugin(myTrap)
```

Each registration call rejects `nil` plugins, empty plugin IDs, and duplicate IDs within the same plugin category, and preserves deterministic registration order.

---

## 2. Tutorial 1: Writing a `core.Collector` in under 100 LoC

### Interface contract

```go
type Collector interface {
	ID() string
	Collect(ctx context.Context, target TargetConfig) ([]Fact, error)
}
```

For single-function collectors, `core.CollectorFunc{PluginID: "...", Fn: ...}` adapts a plain function directly into `core.Collector`.

### Complete working example (`43 LoC`)

The collector below reads `/proc/sys/kernel/randomize_va_space` from a local root path (such as `target.LocalRoot` or `/`), checks context cancellation, and uses `core.NewFact` to stamp a deterministic `ID` and SHA-256 `ContentHash` for SQLite unchanged-fact deduplication:

```go
package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"kyuu/internal/core"
)

type KernelASLRCollector struct{}

func (c *KernelASLRCollector) ID() string {
	return "host.kernel_aslr"
}

func (c *KernelASLRCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	root := strings.TrimSpace(target.LocalRoot)
	if root == "" {
		root = "/"
	}
	sysPath := filepath.Join(root, "proc", "sys", "kernel", "randomize_va_space")
	raw, err := os.ReadFile(sysPath)
	if err == nil {
		trimmed := strings.TrimSpace(string(raw))
		mode, convErr := strconv.Atoi(trimmed)
		if convErr == nil {
			fact := core.NewFact(c.ID(), target.ID, "host.sysctl", "kernel.randomize_va_space", map[string]any{
				"key":   "kernel.randomize_va_space",
				"value": mode,
			})
			return []core.Fact{fact}, nil
		}
		return nil, convErr
	}
	return nil, err
}
```

Register the collector during pipeline setup:

```go
if err := reg.RegisterCollector(&KernelASLRCollector{}); err == nil {
	// collector is active in registry
}
```

---

## 3. Tutorial 2: Writing a `core.Notifier` in under 100 LoC

### Interface contract

```go
type NotificationKind string

const (
	NotifyAuditSummary   NotificationKind = "audit_summary"
	NotifyIntrusionAlert NotificationKind = "intrusion_alert"
	NotifyReconDigest    NotificationKind = "recon_digest"
)

type NotificationEvent struct {
	Kind          NotificationKind `json:"kind"`
	MinimalDetail bool             `json:"minimal_detail,omitempty"`
	Report        *AuditReport     `json:"report,omitempty"`
	Intrusion     *IntrusionAlert  `json:"intrusion,omitempty"`
	Recon         *ReconDigest     `json:"recon,omitempty"`
}

type Notifier interface {
	ID() string
	Notify(ctx context.Context, event NotificationEvent) error
}
```

See `internal/notifiers/ntfy.go` (`76 LoC`) for a production notifier resolving bearer credentials from `security.Vault` and mapping `INTRUSION`/`CRITICAL`/`HIGH`/`RECON` events to priority headers.

### Complete working example (`88 LoC`)

The standalone `MatrixNotifier` below delivers all three event types to a Matrix room endpoint, honors both per-channel and per-event `MinimalDetail` flags, and defangs decoy callback URLs with `core.DefangURL`:

```go
package notifiers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"kyuu/internal/core"
)

type MatrixNotifier struct {
	Endpoint      string
	AccessToken   string
	MinimalDetail bool
	Client        *http.Client
}

func (n *MatrixNotifier) ID() string { return "matrix" }

func (n *MatrixNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	if strings.TrimSpace(n.Endpoint) == "" {
		return errors.New("notifiers(matrix): endpoint is required")
	}
	minimal := n.MinimalDetail || ev.MinimalDetail
	body, err := json.Marshal(map[string]string{
		"msgtype": "m.text",
		"body":    formatMatrixText(ev, minimal),
	})
	if err == nil {
		return n.postJSON(ctx, body)
	}
	return err
}

func (n *MatrixNotifier) postJSON(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.Endpoint, bytes.NewReader(body))
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
		if len(strings.TrimSpace(n.AccessToken)) > 0 {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(n.AccessToken))
		}
		client := n.Client
		if client == nil {
			client = http.DefaultClient
		}
		resp, doErr := client.Do(req)
		if doErr == nil {
			defer resp.Body.Close()
			if resp.StatusCode >= 300 {
				return fmt.Errorf("notifiers(matrix): HTTP status %d", resp.StatusCode)
			}
			return nil
		}
		return doErr
	}
	return err
}

func formatMatrixText(ev core.NotificationEvent, minimal bool) string {
	switch ev.Kind {
	case core.NotifyIntrusionAlert:
		if ev.Intrusion == nil {
			return "[INTRUSION] Decoy used"
		}
		if minimal {
			return fmt.Sprintf("[INTRUSION] Decoy used · id %s", ev.Intrusion.ID)
		}
		return fmt.Sprintf("[INTRUSION] %s · decoy %s",
			ev.Intrusion.Title,
			core.DefangURL(ev.Intrusion.Trap.CallbackURL),
		)
	case core.NotifyReconDigest:
		if ev.Recon == nil {
			return "[RECON] Daily recon digest · 0 hits"
		}
		return fmt.Sprintf("[RECON] Daily recon digest · %d hits", ev.Recon.TotalHits)
	default:
		if ev.Report == nil {
			return "[AUDIT] KYUU scan complete"
		}
		return fmt.Sprintf("[AUDIT] KYUU · %d pushed findings · Zero trust %s",
			len(ev.Report.PushFindings),
			ev.Report.ZeroTrust.Summary(),
		)
	}
}
```

---

## 4. Reference contract: `core.Rule` and `core.EvalContext`

### Interface contract

```go
type Rule interface {
	ID() string
	Module() string
	Evaluate(ctx context.Context, eval EvalContext) ([]Finding, error)
}
```

`core.EvalContext` indexes collected facts by `Kind` and `TargetID` for `O(1)` lookup:

- `eval.FactsOfKind(kind string) []core.Fact` — returns all facts across targets matching `kind`
- `eval.TargetFacts(targetID, kind string) []core.Fact` — returns facts for `targetID` filtered by `kind` (or all kinds if `kind == ""`)
- `eval.LoginHistoryDays` — accumulated login observation span (`map[string]int`)
- `eval.Config` — active `*core.Config`
- `eval.Now` — deterministic UTC evaluation timestamp

### Working rule example using `core.RuleFunc`

Always set `Asset.Scope` explicitly (`core.AssetScopeHost` for OS/daemon/account findings vs `core.AssetScopeRepo` for source repository, manifest, Dockerfile, and Compose findings so `--export-sarif` includes only repository items), sanitize evidence via `SetEvidence`, and call `EnsureFingerprint`:

```go
aslrRule := core.RuleFunc{
	RuleID:     "host.aslr_disabled",
	ModuleName: "module-4-zerotrust",
	Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
		var out []core.Finding
		for _, f := range eval.FactsOfKind("host.sysctl") {
			mode, ok := f.Data["value"].(int)
			if ok && mode == 0 {
				finding := core.Finding{
					RuleID:   "host.aslr_disabled",
					Module:   "module-4-zerotrust",
					Title:    "Kernel ASLR disabled · " + f.TargetID,
					Severity: core.RiskMedium,
					Impact:   core.ImpactRootOrEscape,
					Asset: core.Asset{
						Type:     "sysctl",
						ID:       f.TargetID + ":sysctl:kernel.randomize_va_space",
						Name:     "kernel.randomize_va_space",
						Host:     f.TargetID,
						Location: "/proc/sys/kernel/randomize_va_space",
						Scope:    core.AssetScopeHost,
					},
					Reachability: core.Reachability{
						Level:   core.ReachLocalOnly,
						Sources: []string{"sysctl"},
					},
					Remediation: core.RemediationPlan{
						TemplateID: "HOST-01/enable-aslr",
					},
					Status:      core.StatusNew,
					FirstSeenAt: eval.Now,
					LastSeenAt:  eval.Now,
				}
				finding.SetEvidence(map[string]any{
					"sysctl_key":   "kernel.randomize_va_space",
					"sysctl_value": mode,
				})
				finding.EnsureFingerprint("kernel.randomize_va_space=0")
				out = append(out, finding)
			}
		}
		return out, nil
	},
}
```

---

## 5. Reference contract: `core.RemediationTemplate`

All executable commands shown in KYUU cards and GitHub Issues come exclusively from registered `core.RemediationTemplate` implementations — never from free-form LLM output.

### Interface contract

```go
type RemediationTemplate interface {
	ID() string
	Render(finding Finding, params map[string]string) (RemediationPlan, error)
}
```

### Declarative `core.StaticRemediationTemplate`

For parameterized command templates, `core.StaticRemediationTemplate` automatically sanitizes `{{param}}` values with `core.SanitizeUntrustedText`:

```go
tpl := core.StaticRemediationTemplate{
	TemplateID: "HOST-01/enable-aslr",
	CommandPatterns: []string{
		"echo 'kernel.randomize_va_space = 2' | sudo tee /etc/sysctl.d/99-kyuu-aslr.conf",
		"sudo sysctl --system",
	},
	NotesPattern: "Enable full kernel address space layout randomization on {{host}}.",
}
_ = reg.RegisterRemediationTemplate(tpl)
```

When an optional LLM is active, `internal/llm/guard.go` builds its allowed `template_id` JSON schema directly from `reg.RemediationTemplates()`. Any unregistered `template_id` returned by an LLM is rejected.

---

## 6. Reference contract: `core.TrapPlugin`

### Interface contract

```go
type TrapPlugin interface {
	ID() string
	Tier() TrapTier
	Issue(spec TrapSpec) (IssuedTrap, []TrapBundleFile, error)
	ParseTrigger(rawPayload []byte, headers map[string]string) (*TrapTriggerEvent, error)
}
```

### Two-tier trap rules (`internal/traps/plugins.go`)

1. **Choose the right tier:**
   - `core.TrapTierInternal` — placed inside a host or private directory (such as `trap.fake_env`, `trap.fake_ops_doc`, `trap.aws_canary`). Triggers an immediate `INTRUSION` alert card (`Decoy used · <host>`), 5-line Attacker Intel Brief, and 4-step response checklist.
   - `core.TrapTierExternal` — placed on a public reverse proxy (such as `trap.proxy_route` for Caddy, Nginx, and Traefik). Routes hits silently into the daily `RECON` digest without firing intrusion alerts.
2. **Trigger strictly on use:** Issue credentials or callback URLs that fire only when an actor invokes them over the network, avoiding false alarms when backup or antivirus tools read files on disk.
3. **Defang and sanitize:** Populate `IssuedTrap.DefangedURL` via `core.DefangURL(callbackURL)` and sanitize every attacker-supplied string in `ParseTrigger` (`SourceIP`, `ASN`, `UserAgent`, `RoutePath`, `RequestSummary`) via `core.SanitizeUntrustedText`.
4. **Classify non-intrusion events:** Preserve `TrapEventSelfTest` (`self_test`) for authenticated `kyuu trap test` probes and `TrapEventPublicLeak` (`public_scanner_leak`) when `traps.IsPublicSecretScanner` matches public token-validation services.

---

## 7. Canonical `Fact.Kind` schema reference

Built-in collectors (`internal/collectors/facts_builder.go`) and detection modules share 12 canonical `Fact.Kind` schemas. Reusing these schemas ensures custom collectors automatically feed KYUU's N-day, Identity, Secrets, Zero Trust, and Trap Recommendation rules.

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `host.meta` | `<target_id>` | `host_id` (string), `hostname` (string), `public_ip` (string), `os_id` (string), `os_version` (string), `ecosystem` (string), `login_history_days` (int or nil), `earliest_observed_at` (string) |
| `host.user` | `<username>` | `username` (string), `uid` (int), `gid` (int), `home` (string), `shell` (string), `groups` (`[]string`), `interactive_shell` (bool), `forced_command_only` (bool), `nopasswd` (bool), `last_login_at` (RFC3339 string or nil), `inactive_days` (int or nil), `history_days` (int or nil) |
| `host.authorized_key` | `<user>:<path>:<fingerprint>` | `username` (string), `path` (string), `key_type` (string), `public_key` (string), `fingerprint` (string), `comment` (string), `forced_command` (string) |
| `host.sudoer` | `<file>:<principal>:<idx>` | `file` (string), `principal` (string), `nopasswd` (bool), `commands` (`[]string`) |
| `host.package` | `<manager>:<name>:<version>` | `name` (string), `source` (string), `version` (string), `ecosystem` (string), `manager` (string), `running` (bool), `listening_port` (int or nil) |
| `host.socket` | `<proto>:<bind>:<port>:<proc>` | `proto` (string), `bind_address` (string), `interface` (string), `port` (int), `process` (string), `service` (string), `package` (string), `version` (string), `auth_enabled` (bool), `has_auth_info` (bool), `tunnel` (string), `firewall_allowed` (bool), `external_verified` (bool) |
| `host.tunnel` | `<kind>:<iface>:<upstream>` | `kind` (`tailscale` / `wireguard` / `cloudflare_tunnel`), `interface` (string), `addresses` (`[]string`), `process` (string), `upstream` (string), `hostname` (string), `active` (bool) |
| `host.proxy_route` | `<proxy>:<cfg>:<host>:<path>:<up>:<idx>` | `proxy_kind` (`caddy` / `nginx` / `traefik` / `npm`), `config_path` (string), `host` (string), `listen` (string), `path` (string), `entrypoints` (`[]string`), `upstream` (string), `public` (bool) |
| `container.runtime` | `<container_name>` | `name` (string), `image` (string), `compose_path` (string), `user` (string), `running_as_root` (bool), `privileged` (bool), `docker_sock_mounted` (bool), `sensitive_host_mounts` (`[]string`), `dangerous_caps` (`[]string`), `ports` (`[]string`), optional `paas_platform` (`coolify` / `dokploy` / `portainer`), `network_mode` (string) |
| `repo.dependency` | `<manifest>:<package>@<version>` | `manifest_path` (string), `ecosystem` (string), `scope` (`repo`), `package` (string), `version` (string) |
| `secret.metadata` | `<location>:<line>:<key_name>` | `location` (string), `line` (int), `key_name` (string), `secret_kind` (string), `scope` (`host` or `repo`), `value_sha256` (64-char hex digest), `estimated_age_days` (int) |
| `external.exposure` | `<source>:<public_ip>` | `public_ip` (string), `source` (`shodan_internetdb` or `external_probe`), `open_ports` (`[]int`), `verified_at` (RFC3339 string) |

### Safe vs prohibited evidence keys (`core.ValidateEvidence`)

`core.ValidateEvidence` rejects map keys containing `secret`, `password`, `passwd`, `pwd`, `private_key`, `privkey`, `api_key`, `apikey`, `access_key`, `client_secret`, `token`, `credential`, `plaintext`, or `raw_value` **unless** the key uses an approved metadata name or suffix:

- **Allowed metadata keys and suffixes:** `secret_kind`, `secret_type`, `secret_hash`, `secret_fingerprint`, `secret_age_days`, `secret_var`, `secret_key_name`, `key_fingerprint`, `pubkey_fingerprint`, `public_key`, `ssh_public_key`, `token_id`, `decoy_token_id`, `token_type`, `nopasswd`, `password_auth`, `has_password`, `empty_password`, or any key ending in `_fingerprint`, `_hash`, `_sha256`, `_type`, `_kind`, `_location`, `_path`, `_file`, `_line`, `_age_days`, `_name`, `_var`, `_count`, `_enabled`, or `_id`.
- **Automatic guard:** `core.NewFact` and `Finding.SetEvidence` pass data through `core.SanitizeEvidence`, redacting any accidental URI credential (`scheme://user:[REDACTED:sha256:...]@host`) or high-entropy key pattern (`AKIA...`, `ghp_...`, `sk-...`, `-----BEGIN ... PRIVATE KEY-----`). Call `core.ValidateEvidence(fact.Data)` in unit tests to verify your plugin emits clean metadata.

---

## 8. Testing and DCO contribution workflow

1. Add unit tests alongside your plugin verifying deterministic output, context cancellation, `MinimalDetail` compliance, and `core.ValidateEvidence(data) == nil`.
2. Run the full race-enabled test suite, static build check, and offline 3-host golden-set demo:

```sh
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -o ./bin/kyuu ./cmd/kyuu
./bin/kyuu demo --no-llm
```

3. Sign off every commit under the Developer Certificate of Origin (DCO) for GNU AGPL-3.0 using `-s` (see [CONTRIBUTING.md](../CONTRIBUTING.md)):

```sh
git commit -s -m "feat(collectors): add kernel ASLR sysctl collector"
```
