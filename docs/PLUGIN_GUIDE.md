# KYUU Plugin Developer Guide

KYUU is structured around five open Go extension interfaces in `internal/core/plugins.go`, coordinated by a thread-safe `core.Registry`. Community contributors can add new telemetry sources, deterministic detection rules, notification channels, remediation command templates, and passive canary decoys without modifying the core orchestration loop.

Adding a new `core.Collector`, `core.Notifier`, or single-purpose `core.Rule` is designed to take **under 100 lines of Go code** (excluding tests). For example, all eight built-in notifiers (`internal/notifiers/{telegram,ntfy,discord,slack,email,webhook,teams,pagerduty}.go`) are between 69 and 98 lines each.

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
4. **Restrained English-first copy:** Write concise facts and actions only (`<= 72` rune titles). Avoid exclamation marks, absolute marketing claims, defensive disclaimers, or verbose excuses on `Not assessed`.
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

	"github.com/Link2theWorld/kyuu/internal/core"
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
	NotifyEnforcement    NotificationKind = "enforcement"
	NotifyLiveFinding    NotificationKind = "live_finding"
)

type NotificationEvent struct {
	Kind          NotificationKind   `json:"kind"`
	MinimalDetail bool               `json:"minimal_detail,omitempty"`
	Language      string             `json:"language,omitempty"`
	Report        *AuditReport       `json:"report,omitempty"`
	Intrusion     *IntrusionAlert    `json:"intrusion,omitempty"`
	Late          bool               `json:"late,omitempty"` // Intrusion is not from the last hour
	Recon         *ReconDigest       `json:"recon,omitempty"`
	Enforcement   *EnforcementNotice `json:"enforcement,omitempty"`
	Finding       *Finding           `json:"finding,omitempty"`
}

type Notifier interface {
	ID() string
	Notify(ctx context.Context, event NotificationEvent) error
}
```

See `internal/notifiers/ntfy.go` (`76 LoC`) for a production notifier resolving bearer credentials from `security.Vault` and mapping `INTRUSION`/`CRITICAL`/`HIGH`/`RECON` events to priority headers.

`FormatNotification` renders an event in `event.Language`, which the configured channels take from `notifiers.language`. A text that a notifier adds belongs in `internal/wording/messages.go`, in all four languages.

On-call channels must not page for audits. `internal/notifiers/pagerduty.go` (`89 LoC`) returns `nil` without sending for every `ev.Kind` other than `core.NotifyIntrusionAlert`; follow the same pattern for Opsgenie-style or SMS channels. `internal/notifiers/teams.go` (`98 LoC`) shows a Workflows Adaptive Card payload, and `internal/notifiers/webhook.go` (`90 LoC`) shows `X-Kyuu-Signature: sha256=<hex>` HMAC signing.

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

	"github.com/Link2theWorld/kyuu/internal/core"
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

### Complete working example: egress rule over `egress.connection` (`81 LoC`)

The rule below flags containers that open direct outbound SMTP connections (ports `25`, `465`, `587`) to public IPs, a common spam and exfiltration pattern. It reads only the canonical `egress.connection` schema (Section 7), so it works with any collector that emits that kind. Numeric fields are read through a helper because facts loaded back from SQLite decode JSON numbers as `float64`:

```go
package egressplus

import (
	"context"
	"fmt"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const ruleID = "egress.direct_smtp"

var smtpPorts = map[int]bool{25: true, 465: true, 587: true}

func numField(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return 0
}

func strField(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// DirectSMTPRule returns a deterministic core.Rule.
func DirectSMTPRule() core.Rule {
	return core.RuleFunc{RuleID: ruleID, ModuleName: "module-3-egress", Fn: evaluate}
}

func evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	var out []core.Finding
	for _, f := range eval.FactsOfKind("egress.connection") {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		port := numField(f.Data["port"])
		container := strField(f.Data["container"])
		public, _ := f.Data["is_public_ip"].(bool)
		if smtpPorts[port] == false || public == false || container == "" {
			continue
		}
		ip := strField(f.Data["ip"])
		finding := core.Finding{
			RuleID:   ruleID,
			Module:   "module-3-egress",
			Title:    fmt.Sprintf("Direct SMTP egress · %s → %s:%d", container, ip, port),
			Severity: core.RiskMedium,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:  "container",
				ID:    f.TargetID + ":container:" + container,
				Name:  container,
				Host:  f.TargetID,
				Scope: core.AssetScopeHost,
			},
			Reachability: core.Reachability{Level: core.ReachUnknown, Sources: []string{"egress.connection"}},
			Remediation:  core.RemediationPlan{TemplateID: "EGRESS-02/block-anomalous-egress"},
			Status:       core.StatusNew,
			FirstSeenAt:  eval.Now,
			LastSeenAt:   eval.Now,
		}
		finding.SetEvidence(map[string]any{
			"container":        container,
			"destination_ip":   ip,
			"port":             port,
			"connection_count": numField(f.Data["connection_count"]),
		})
		finding.EnsureFingerprint(fmt.Sprintf("%s:%d", ip, port))
		out = append(out, finding)
	}
	return out, nil
}
```

Register it with `reg.RegisterRule(egressplus.DirectSMTPRule())`. The finding reuses the built-in `EGRESS-02/block-anomalous-egress` template, which reads `container`, `destination_ip` and `port` from the evidence, so no new remediation commands are introduced.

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

Built-in collectors and detection modules share the canonical `Fact.Kind` schemas below. Reusing these schemas ensures custom collectors automatically feed KYUU's N-day, Identity, Secrets, Egress, Cloud, Kubernetes, Cross-Audit, Zero Trust, and Trap Recommendation rules. Integer fields are Go `int` when produced in memory and decode as `float64` after a SQLite round trip, so rules should accept both.

A collector that observes a target from outside (a network probe, an internet scan database) sets `Data["vantage"] = "external"`. Such facts count as exposure evidence for ZT-02 but never as a host inspection, so they cannot make ZT-01 or ZT-06 pass. Facts from the built-in L0 collector (`target.l0`) are treated this way automatically.

### Host, container, and repository facts (v0.1, `internal/collectors/facts_builder.go`)

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `host.meta` | `<target_id>` | `host_id` (string), `hostname` (string), `public_ip` (string), `os_id` (string), `os_version` (string), `ecosystem` (string), `login_history_days` (int or nil), `earliest_observed_at` (string). With a login also `kernel` (string, the release that runs), `package_services_read` (bool), `package_lists_at` (RFC 3339, when the host fetched the lists of its package sources) |
| `collector.unread` | `<target_id>` | `unread` (`[]string`, what a collector other than that of the host was not allowed to read) |
| `host.user` | `<username>` | `username` (string), `uid` (int), `gid` (int), `home` (string), `shell` (string), `groups` (`[]string`), `interactive_shell` (bool), `forced_command_only` (bool), `nopasswd` (bool), `last_login_at` (RFC3339 string or nil), `inactive_days` (int or nil), `history_days` (int or nil), optional `sudo_all` (bool, every command as root), `sudoers_file` (string, of the `NOPASSWD` rule), `has_password`, `empty_password`, `expired` (bool), `expire_day` (string, days since 1970), `programs` (`[]string`, running now), `cron_jobs`, `user_services` (bool) |
| `host.authorized_key` | `<user>:<path>:<fingerprint>` | `username` (string), `path` (string), `key_type` (string), `public_key` (string), `fingerprint` (string), `comment` (string), `forced_command` (string), optional `file_attributes`, `dir_attributes` (string, `i` and `a` of `chattr`), `used_by_kyuu` (bool, the key that KYUU logs in with) |
| `host.sudoer` | `<file>:<principal>:<idx>` | `file` (string), `principal` (string), `nopasswd` (bool), `commands` (`[]string`) |
| `host.package` | `<manager>:<name>:<version>` | `name` (string), `source` (string), `version` (string), `ecosystem` (string), `manager` (string), `running` (bool), `listening_port` (int or nil). When they apply also `source_version` (string, when the source package has another version), `module` (string, module stream of an rpm: `nginx:1.24`), `third_party` (bool, an rpm that somebody else than the distribution built), `held` (bool), `offered` (string, newer source version in the package sources), `services` (`[]string`, systemd units that run its code) |
| `host.socket` | `<proto>:<bind>:<port>:<proc>` | `proto` (string), `bind_address` (string), `interface` (string), `port` (int), `process` (string), `service` (string), `package` (string), `version` (string), `auth_enabled` (bool), `has_auth_info` (bool), `tunnel` (string), `firewall_allowed` (bool), `external_verified` (bool), optional `signup_open` (bool, self-hosted AI chat UIs), `container_port` (int, the port inside the container that publishes it), `service_guess` (bool, only the port number names the service), `behind_nat` (bool, the internet reaches the private `bind_address` under a public one, as on cloud servers) |
| `host.tunnel` | `<kind>:<iface>:<upstream>` | `kind` (`tailscale` / `wireguard` / `cloudflare_tunnel`), `interface` (string), `addresses` (`[]string`), `process` (string), `upstream` (string), `hostname` (string), `active` (bool) |
| `host.proxy_route` | `<proxy>:<cfg>:<host>:<path>:<up>:<idx>` | `proxy_kind` (`caddy` / `nginx` / `traefik` / `npm`), `config_path` (string), `host` (string), `listen` (string), `path` (string), `entrypoints` (`[]string`), `upstream` (string), `public` (bool) |
| `host.web_server` | `<server>:<container>:<main_config_path>` | A running web server, from its settings: `server` (`nginx`, `apache`, `caddy`), `exe`, `main_config_path` (string, as the server sees it); optional `container`, `engine`, `version`, `include_path` (string), `rejects` (bool, knows `ssl_reject_handshake`), `others` (`[]string`, files that accounts besides root can change), `version_shown` (bool), `version_lines[]`, `tls[]` (each address with TLS: `listen`, `port`, `public`, `names`, the website that answers those who name none, `certificate_names`), `routes[]` (what a visitor from anywhere is passed on to: `name`, `port`, `tls`, `path`, `public`, `to` (`[]string`), `config_path`, `line`, `fits`, `match`, `sum`, `silent` if it does not say who the visitor is), `believes` (`[]string`, networks whose word it takes for the address of a visitor), `visitors_hidden` (who is in its access log in place of the visitors: `kind` (`cloudflare`, `local`, `network`), `from` (`[]string`), `log`, `requests`, `browsers`), `strict`, `options` (bool, Caddy knows `trusted_proxies_strict`, has options for its servers), `logs_peer` (`stock` or `own`, log formats of an Apache before 2.4.52 that show who connects) |
| `container.runtime` | `<container_name>` | `name` (string), `image` (string), `compose_path` (string), `user` (string), `running_as_root` (bool), `privileged` (bool), `docker_sock_mounted` (bool), `sensitive_host_mounts` (`[]string`), `dangerous_caps` (`[]string`), `ports` (`[]string`), optional `paas_platform` (`coolify` / `dokploy` / `portainer`), `network_mode` (string), optional `ai_config` (map of whitelisted self-hosted AI service settings with normalized values only, from `core.AIConfigFromEnv`), `ai_env_complete` (bool, false when a Compose `env_file` was not read), `auto_remove` (bool, started with `docker run --rm`), `known_value_names` (`[]string`, variables with a password that images and manuals use), `read_only_mounts` (`[]string`, those of `sensitive_host_mounts`), and from the SSH collector `engine`, `container_id`, `compose_project`, `compose_service`, `compose_dir`, `service_unit` and `service_file` of the systemd service that makes a container of Podman (string), `compose_files`, `compose_env_files`, `compose_unset` (variables that only the shell can have set), `compose_lines` (`<file>:<line>:<text>` of the service, names of variables only), `uses` (devices, interfaces and containers of its own that the programs of a container with extra rights have; all `[]string`) |
| `container.inventory` | `<source>` | `source` (`docker_proxy` / `containers_inspect`), `count` (int). Records that a container inventory was read, including an empty one; ZT-06 is `Not assessed` without it or a `container.runtime` fact |
| `repo.dependency` | `<manifest>:<package>@<version>` | `manifest_path` (string), `ecosystem` (string), `scope` (`repo`), `package` (string), `version` (string, the installed one); when known: `spec` (string, what the manifest asks for), `pinned` (string, the version in `spec` when it allows no other), `section` (string, of package.json), `tool` (`npm`, `pnpm`, `yarn`, `yarn-berry`, `bun`, `go`, `pip`), `tool_version` (string), `tool_path` (string), `lock_file` (string), `venv_path` (string), `workspace`, `installed`, `without_dev`, `builds`, `vendored`, `replaced`, `generated` (bool, present when true), `owner_uid` (int), `own_home` (bool), `services` ([]string, systemd units that run the program) |
| `secret.metadata` | `<location>:<line>:<key_name>` | `location` (string), `line` (int), `key_name` (string), `secret_kind` (string), `scope` (`host` or `repo`), `value_sha256` (64-char hex digest), `estimated_age_days` (int) |
| `secret.credential_file` | `<path>` | `path`, `file_class`, `home_user`, `mode`, `uid`, `gid`, `size_bytes`, `mtime_unix`, `estimated_age_days`, `world_readable`, `group_readable`, `world_accessible`, `parent_dirs[]` (`path`, `mode`, `uid`, `gid`), `entries[]` (`key_name`, `line`, `status` [`inline` / `ref` / `encrypted`], `value_kind`, `secret_kind`, `fingerprint` [`sha256:` + 16 hex]), `entry_count`, `inline_count`, `ref_count`, `encrypted_count`, `truncated`, `scan_mode` |
| `secret.app_file` | `<path>` | A `.env` or Compose file of an application. The fields of `secret.credential_file`, and `opened` (bool, false for a file closed to other accounts), `in_repository` (bool), `repo_path` (the git repository that tracks it), `repo_differs` (bool, the repository has another version), `env_file_used` (bool), `group_name`, `used_by` (`[]string`, accounts besides the owner that work with it), `shared_group_name`, `platform_path`, `platform_mode`, `platform_used_by`, `websites[]` (`url`, `public`, `server`, `config_path`, `line`) |
| `external.exposure` | `<source>:<public_ip>` | `public_ip` (string), `source` (`shodan_internetdb` or `external_probe`), `open_ports` (`[]int`), `verified_at` (RFC3339 string) |
| `trust.github_key` | `<github_user>:<fingerprint>` | `github_user` (string), `org` (string, v0.2), `key_type` (string), `public_key` (string), `fingerprint` (string) |

`service` is a slug from `core.Services` in `internal/core/services.go`. That table says how a service is recognised by process, unit, program and container image, what a stranger can do with it, and whether it asks for a login. A new service is one entry there, and `TestEveryServiceIsRecognised` and `TestEveryServiceIsReported` cover it.

### Egress facts (v0.2, `internal/egress`)

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `egress.policy` | `<backend>` or `docker_network:<name>` | `source` (`iptables` / `nftables` / `ufw` / `docker_network`), `active` (bool), `default_policy` (string), `unrestricted_outbound` (bool), `unrestricted_cidrs` (`[]string`), `rule_count` (int), `rules` (`[]string`, normalized summaries), `is_core_host` (bool); Docker networks add `network_id`, `network_name`, `driver` (string), `internal`, `ip_masquerade` (bool), `subnets`, `containers` (`[]string`) |
| `egress.connection` | `<proto>:<ip>:<domain>:<port>:<container>:<process>` | `ip`, `domain`, `proto`, `container`, `process` (string), `port` (int), `connection_count` (int), `max_duration_seconds` (int), `had_prior_dns` (bool, absent when the target has no log of DNS lookups), `is_public_ip` (bool), `observed_endpoints` (`[]string`), `first_seen`, `last_seen` (RFC3339 string), `sources` (`[]string`) |
| `egress.dns` | `<domain>` | `domain` (string), `containers` (`[]string`), `resolved_ips` (`[]string`), `first_seen`, `last_seen` (RFC3339 string) |
| `cloud.security_group` | `<provider>:<group_id>` | `group_id`, `group_name` (string), `attached_host` (target ID string), `is_core_host` (bool), and either `unrestricted_outbound` / `unrestricted_egress` / `allow_all_outbound` (bool) with `unrestricted_cidrs` (`[]string`), or `egress_rules` / `outbound_rules` (list of `direction`, `action`, `cidr`, `protocol`, `port`) |

### Cloudflare facts (v0.2, `internal/cloudflare`)

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `cloudflare.dns_record` | `<zone_id>:<type>:<name>:<record_id>` | `zone_id`, `zone_name`, `record_id`, `name`, `record_type`, `target` (string; `[TXT_OMITTED]` for TXT), `proxied`, `proxiable` (bool), `ttl` (int), `origin_ip_exposed` (bool, unproxied `A` / `AAAA`), `access_protected` (bool, absent when the token may not read Cloudflare Access) |
| `cloudflare.zone_security` | `<zone_id>` | `zone_id`, `zone_name`, `ssl_mode`, `security_level` (string), `always_use_https`, `waf_enabled`, `managed_ruleset_enabled` (bool), `custom_waf_rule_count` (int) |

### Cloud facts (v0.3, `internal/cloud`)

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `cloud.firewall_rule` | `<provider>:<firewall_id>:<direction>:<idx>:<cidr_idx>:<cidr>` | `provider` (`aws` / `hetzner` / `digitalocean` / `vultr` / `gcp`), `account_id`, `region`, `firewall_id`, `firewall_name`, `direction`, `protocol`, `cidr`, `action` (string), `from_port`, `to_port` (int), `open_to_world` (bool), `attached_targets` (`[]string`). For the command that deletes the rule: `rule_sources`, `rule_allowed` (`[]string`), `rule_ports`, `rule_description` (string), `rule_number` (int). `unattached` (bool) is true when the firewall guards nothing |
| `cloud.public_ip` | `<provider>:<ip>` | `provider`, `account_id`, `region`, `resource_id`, `resource_name`, `public_ip`, `ip_version` (string), `attached_to` (string) |
| `cloud.iam_user` | `<provider>:<account_id>:<username>` | `provider`, `account_id`, `username`, `email` (string), `active`, `console_access` (bool). `privileged` and `mfa_enabled` (bool) are left out when the provider does not say |
| `cloud.iam_access_key` | `<provider>:<account_id>:<username>:<fp16>` | `provider`, `account_id`, `username`, `email` (string), `key_id` (masked string), `key_fingerprint` (SHA-256 hex), `active` (bool), `created_at` (string), `age_days` (int), `last_used_days` (int, `-1` when unknown), `privileged` (left out when unknown), `sts_oidc_enabled` (bool); GCP adds `project_id`, AWS `last_used_at`, `last_used_service` (string) or `never_used` (bool), and `vault_names` (`[]string`, the vault keys of the access key that KYUU itself signs in with) |
| `cloud.iam_federation` | `<provider>:<account_id>` | `provider`, `account_id` (string), `sts_oidc_enabled` (bool), `oidc_providers` (`[]string`), `federated_roles_count`, `long_lived_keys_count` (int) |

### Windows host facts (v0.5, `internal/collectors`)

The Windows collector (`scripts/kyuu-windows-collect.ps1`, output format `kyuu-windows/1`) also emits `host.meta` (`platform: windows`), `host.user`, `host.network`, `host.tunnel`, `host.socket` (with `rules_let_in` when the firewall is off or lets every connection in: whether a rule would still let the port in once the firewall blocks), `host.package` (`manager: windows`), and `secret.credential_file`.

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `windows.firewall_profile` | `<profile>` | `profile`, `enabled`, `profile_enabled`, `active`, `service_running`, `default_inbound`, `default_outbound`, `allow_inbound_rules`, `local_rules` (false when only the rules of a group policy count), `by_policy` |
| `windows.firewall_rule` | `<rule_id>` | `rule_id`, `display_name`, `action`, `profiles` (`[]string`), `protocol`, `local_ports` (`[]string`), `remote_addresses` (`[]string`), `remote_any`, `program`, `service`, `edge_traversal` |
| `windows.rdp` | `rdp` | `enabled`, `listening`, `port`, `listen_ports`, `service_state`, `nla_required`, `user_authentication`, `security_layer`, `min_encryption`, optional `enabled_by_policy`, `nla_by_policy`, `security_layer_by_policy` |
| `windows.smb` | `smb` | `listening`, `listen_ports`, `server_state`, `config_status`, `smb1_enabled`, `smb1_basis`, `smb1_driver_present`, `smb1_driver_start`, `smb1_client_driver_start`, `smb2_enabled`, `signing_required`, `encrypt_data` |
| `windows.winrm` | `winrm` | `listening`, `listen_ports`, `listeners` (`[]object`: `address`, `transport`, `port`, `enabled`), `listener_count`, `service_state`, `allow_unencrypted`, `basic_auth`, optional `policy_managed` |
| `windows.defender` | `defender` | `installed`, `available`, `service_enabled`, `antivirus_enabled`, `realtime_enabled`, `realtime_disabled_by_preference`, `on_access_enabled`, `ioav_enabled`, `behavior_monitor_enabled`, `tamper_protected`, `running_mode`, `status_state`, `version`, `signature_age_days`, `exclusions_visible`, `exclusions` (`[]string`), `exclusion_path_count`, `exclusion_process_count`, `exclusion_extension_count`, `third_party_av` (`[]string`), `third_party_av_known` |
| `windows.service` | `<name>` (lowercase) | `name`, `display_name`, `start_mode`, `state`, `delayed_start`, `run_as`, `run_as_sid`, `run_as_privileged`, `binary_path`, `quoted`, `binary_exists`, `command_line`, `payload_path`, `acl_checked`, `user_writable`, `writable_by`, `writable_basis`, `writable_paths` (`[]string`), `weaknesses` (`[]object`: `basis`, `path`, `sids`) |
| `windows.scheduled_task` | `<task_path><task_name>` (lowercase) | `task_path`, `task_name`, `state`, `author`, `run_as`, `run_as_sid`, `run_as_group`, `run_as_privileged`, `run_level`, `logon_type`, `triggers` (`[]string`), `actions` (`[]object`: `type`, `execute`, `arguments`, `working_directory`, `binary_path`, `binary_exists`, `payload_path`), `acl_checked`, `user_writable`, `writable_by`, `writable_basis`, `writable_paths` (`[]string`), `weaknesses` (`[]object`: `basis`, `path`, `sids`) |
| `windows.local_group` | `<sid>` | `sid`, `name`, `members` (`[]object`: `name`, `sid`, `object_class`, `source`, `local`), `member_count` |
| `windows.collection` | `collection` | `format`, `mode`, `elevated`, `collector_user`, `ps_version`, `complete`, `sections` (`[]object`: `name`, `state` [`ok` / `partial` / `denied` / `unavailable`], `detail`, `records`, `truncated`), `missing_sections`, `unknown_sections`, `duplicate_sections`, `dropped_lines` |

### Org and identity-provider facts (v0.2–v0.3, `internal/cloud`)

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `org.member` | `<provider>:<org>:<username>` | `provider` (`github` / `gitlab`), `org`, `username`, `email`, `role` (string), `privileged`, `active`, `suspended`, `offboarded` (bool). `mfa_enabled` and its opposite `two_factor_disabled` (bool) are left out when the service does not say. `server` (string, a server of your own), GitLab adds `grace_hours` (int) |
| `org.outside_collaborator` | `<provider>:<org>:<username>` | `provider`, `org`, `username`, `server` (string), `mfa_enabled`, `two_factor_disabled` (bool, left out when the service does not say) |
| `org.deploy_key` | `<provider>:<repo>:<key_id>` | `provider`, `org`, `repo`, `key_id`, `title`, `key_type`, `fingerprint`, `created_at`, `server` (string), `read_only`, `read_write` (bool); GitHub adds `public_key`, `last_used_at` |
| `org.member_ssh_key` | `<provider>:<org>:<username>:<fingerprint>` | `provider`, `org`, `username`, `email`, `key_type`, `public_key`, `fingerprint` (string), `active`, `offboarded` (bool) |
| `idp.user` | `<provider>:<email>` | `provider` (`google_workspace` / `entra_id` / `okta`), `user_id`, `username`, `email`, `status` (string), `aliases` (`[]string`), `offboarded`, `privileged` (bool), `mfa_enabled` (bool, left out when the provider does not say); Workspace adds `mfa_enforced` (bool) and `ssh_fingerprints` (`[]string`); Entra ID adds `tenant_id` |
| `ad.domain` | `domain` | `domain_id`, `domain`, `domain_sid`, `users_total`, `users_enabled`, `computers_total`, `policy_known`, `policy_min_length`, `policy_lockout_threshold`, `policy_complexity`, `policy_reversible`, `policy_max_age_days` (0 when passwords never expire), `maq_known`, `machine_account_quota`, `protected_users_found`, `krbtgt_found`, `krbtgt_sid`, `krbtgt_age_days`, `laps_eligible_count`, `laps_missing_count`, `laps_missing_host` (`[]string`), `unresolved_groups` (`[]string`), `degraded_checks` (`[]string`). Target `ad:<id>` |
| `ad.group` | `<group_key>` | `group_key`, `group_label`, `group_name`, `group_sid`, `default_empty`, `member_count`, `enabled_member_count`, `non_default_member_count`, `member_user` (`[]string`), `member_truncated`, `nested_group_count`, `nested_group_name` (`[]string`), `foreign_member_count`, `broad_principal`, `unresolved_member_count` |
| `ad.user` | `<sid>` | `username`, `sid`, `rid`, `enabled`, `uac`, `uac_flags` (`[]string`), `privileged`, `privileged_groups` (`[]string`), `protected_group_member`, `protected_users_member`, `admin_count`, `spn_count`, `last_logon_age_days`, `password_age_days`, `created_age_days`, `critical_system_object`, `kerberos_enc_types`, `spn_service` (`[]string`), `upn_user`. Only accounts a rule can use are kept; disabled accounts keep `username`, `sid`, `rid`, `enabled`, `uac`, `critical_system_object`, and `upn_user` |
| `ad.computer` | `<sid>` | `hostname`, `account_name`, `sid`, `rid`, `enabled`, `uac`, `uac_flags` (`[]string`), `domain_controller`, `unconstrained_delegation`, `os`. Emitted for enabled non-DC computers with unconstrained delegation |

### Kubernetes facts (v0.3, `internal/k8s`)

Each fact also has `cluster`, `cluster_version`, such as `v1.33.4+k3s1`, and `cluster_uid`, the UID of the namespace `kube-system`, or empty when the account of KYUU may not read it (string). `installed_by` is what writes an object again, such as `Helm` or `Argo CD`, and `installed_from` the release, application or file (string).

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `k8s.pod` | `<cluster>:<namespace>/<name>` | `namespace`, `name`, `workload_kind`, `workload_name` (what a person changes to change the pod: the Deployment behind its ReplicaSet, the CronJob behind its Job), `service_account` (string), `installed_by`, `installed_from` (string), `by_operator` (an object of an operator made it), `is_system_namespace`, `host_network`, `host_pid`, `host_ipc` (bool), `container_rights` (for each container that runs as long as the pod: `name`, `image`, `sidecar`, `root`, `privileged`, `caps`, `mounts` (`path`, `at`, `read_only`, `shared`)). Pods that have ended are left out |
| `k8s.workload` | `<cluster>:<namespace>/<kind>/<name>` | `namespace`, `kind` (`Deployment` / `DaemonSet` / `StatefulSet` / `CronJob`), `name`, `service_account`, `installed_by`, `installed_from` (string), `replicas` (for a DaemonSet the number of nodes), `min_ready_seconds` (int), `update_strategy` (string, of a DaemonSet or StatefulSet), plus the same host namespace fields and `container_rights` as `k8s.pod` |
| `k8s.service` | `<cluster>:<namespace>/<name>` | `namespace`, `name`, `service_type`, `external_traffic_policy`, `load_balancer_class`, `installed_by`, `installed_from` (string), `ports`, `node_ports` (of each port, or 0) (`[]int`), `health_check_node_port` (int), `external_ips`, `load_balancer_addrs`, `source_ranges` (`[]string`), `without_node_ports`, `tunnel_isolated`, `is_system_namespace` (bool) |
| `k8s.ingress` | `<cluster>:<namespace>/<name>:<rule_idx>:<path_idx>` | `namespace`, `name`, `ingress_class`, `host`, `path`, `backend_service`, `auth_mechanism` (string), `backend_port` (int), `tls_enabled`, `auth_configured`, `rate_limit_configured`, `tunnel_isolated`, `is_system_namespace` (bool) |
| `k8s.cluster_role_binding` | `<cluster>:<name>` | `name`, `role_kind`, `role_name`, `installed_by`, `installed_from`, `collector_account` (the account that KYUU reads with, as `<namespace>/<name>`) (string), `is_cluster_admin`, `has_wildcard_permissions`, `of_cluster` (the cluster brings it along) (bool), `subjects` (`[]string`: `User:<name>`, `Group:<name>` or `ServiceAccount:<namespace>/<name>`) |
| `k8s.secret_meta` | `<cluster>:<namespace>/<name>` | `namespace`, `secret_name`, `secret_type`, `created_at` (string), `secret_age_days`, `mount_count` (int), `mounted_by_pods`, `env_used_by_pods` (`[]string`), `is_system_namespace` (bool). Never contains Secret values |

### Zero Trust probe and static facts (v0.2–v0.3, `internal/ztv2`)

| `Fact.Kind` | `Fact.Key` format | `Fact.Data` fields |
|---|---|---|
| `zt04.eastwest_probe` | `<source_node>-><host>:<port>` | `source_node`, `target_host`, `target_kind` (`database` / `internal_api`), `service` (string), `target_port`, `latency_ms` (int), `reachable` (bool), and for a connection that was made `source_address`, `target_address` (string). Emitted only when the opt-in TCP-handshake collector is enabled |
| `zt05.route_auth` | `<proxy>:<path>:<idx>:<host><route>` | `proxy_kind`, `config_path`, `host`, `path`, `upstream`, `auth_mechanism` (string), `public`, `requires_auth`, `auth_configured`, `requires_rate_limit`, `rate_limit_configured` (bool), `line` (int, where a login or a limit goes) |
| `zt05.auth_policy` | `<path>:<line>:<idx>:<policy_kind>` | `config_path`, `policy_kind`, `subject_name`, `setting_name` (as the file writes it, empty for code), `finding_reason` (string), `line` (int), `expiry_enabled`, `accepts_expired`, `rate_limit_enabled` (bool) |

Collectors that perform any active check (such as `zt04.eastwest_probe`) must default to disabled and return no facts until the operator enables them. Collectors for `zt05.*` must stay static and must not open network sockets.

### Safe vs prohibited evidence keys (`core.ValidateEvidence`)

`core.ValidateEvidence` rejects map keys containing `secret`, `password`, `passwd`, `pwd`, `private_key`, `privkey`, `api_key`, `apikey`, `access_key`, `client_secret`, `token`, `credential`, `plaintext`, or `raw_value` **unless** the key uses an approved metadata name or suffix:

- **Allowed metadata keys and suffixes:** `secret_kind`, `secret_type`, `secret_hash`, `secret_fingerprint`, `secret_age_days`, `secret_var`, `secret_key_name`, `key_fingerprint`, `pubkey_fingerprint`, `public_key`, `ssh_public_key`, `token_id`, `decoy_token_id`, `token_type`, `nopasswd`, `password_auth`, `has_password`, `empty_password`, or any key ending in `_fingerprint`, `_hash`, `_sha256`, `_type`, `_kind`, `_location`, `_path`, `_file`, `_line`, `_age_days`, `_name`, `_var`, `_count`, `_enabled`, or `_id`.
- **Automatic guard:** `core.NewFact` and `Finding.SetEvidence` pass data through `core.SanitizeEvidence`, redacting any accidental URI credential (`scheme://user:[REDACTED:sha256:...]@host`) or high-entropy key pattern (`AKIA...`, `ghp_...`, `sk-...`, `-----BEGIN ... PRIVATE KEY-----`). Call `core.ValidateEvidence(fact.Data)` in unit tests to verify your plugin emits clean metadata.

---

## 8. Testing and contribution workflow

1. Add unit tests alongside your plugin verifying deterministic output, context cancellation, `MinimalDetail` compliance, and `core.ValidateEvidence(data) == nil`.
2. Run the full race-enabled test suite, static build check, and offline 3-host golden-set demo:

```sh
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -o ./bin/kyuu ./cmd/kyuu
./bin/kyuu demo --no-llm
./bin/kyuu demo --team --no-llm
```

3. Commit with a conventional-commit message and open a pull request (see [CONTRIBUTING.md](../CONTRIBUTING.md)):

```sh
git commit -m "feat(collectors): add kernel ASLR sysctl collector"
```
