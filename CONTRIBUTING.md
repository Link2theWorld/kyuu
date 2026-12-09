# Contributing to KYUU

KYUU is an open blue-team framework built for solo defenders and lean engineering teams. We welcome community contributions across collectors, deterministic detection rules, notification channels, remediation templates, and canary trap plugins.

## Language & Style Principles

- **English-first:** Default documentation, CLI output, alert cards, issue templates, and code comments are written in English (with localization hooks reserved for UI strings).
- **Facts and actions only:** Keep user-facing text concise and factual. Avoid exclamation marks, marketing superlatives ("100%", "guaranteed"), or defensive disclaimers.
- **Deterministic core:** Detection, reachability classification, Zero Trust scoring, and Top-5 ranking must remain completely deterministic. Optional LLM integrations explain findings in plain language and select remediation templates, never altering severity or hiding findings.
- **Read-only by default & strictly no hack-back:** Collectors only read state; remediation and trap deployment produce auditable scripts/bundles for human execution. Active counter-attacks or hack-back logic are strictly prohibited.

## License & Developer Certificate of Origin (DCO)

KYUU is licensed exclusively under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (see [LICENSE](LICENSE)).

- **No CLA & no dual-licensing:** Contributors retain copyright to their work. We do not require a Contributor License Agreement, and KYUU will remain solely under AGPL-3.0 without proprietary dual-licensing.
- **DCO sign-off required:** Every commit must include a `Signed-off-by` trailer certifying under the [Developer Certificate of Origin v1.1](https://developercertificate.org/) that you have the right to submit the contribution under AGPL-3.0.

Sign off commits automatically with `-s`:

```bash
git commit -s -m "feat(notifier): add Matrix webhook notifier"
```

This appends a trailer matching your Git author identity:

```text
Signed-off-by: Jane Doe <jane@example.com>
```

## Plugin Architecture Overview

KYUU exposes five ergonomic Go plugin interfaces in `internal/core/plugins.go`, managed through a thread-safe `core.Registry`:

1. **`Collector`** — Reads structured facts (`core.Fact`) from a target source without storing raw secret values.
2. **`Rule`** — Evaluates collected facts deterministically and emits `core.Finding` items.
3. **`Notifier`** — Delivers audit reports, high-confidence intrusion alerts, or daily recon digests to external tools.
4. **`RemediationTemplate`** — Renders human-auditable remediation commands from deterministic finding facts.
5. **`TrapPlugin`** — Issues decoy artifacts/deployment bundles and parses incoming canary trigger events.

Adding a new `Collector` or `Notifier` is designed to take well under **100 lines of Go code** (excluding tests).

---

## Guide 1: Adding a Collector Plugin (<100 LoC)

A `Collector` implements `ID() string` and `Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error)`. Use `core.NewFact` to stamp deterministic content hashes automatically so unchanged facts are deduplicated in SQLite.

```go
package collectors

import (
	"context"
	"os"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

type HostnameCollector struct{}

func (c *HostnameCollector) ID() string { return "host.hostname" }

func (c *HostnameCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(target.LocalRoot + "/etc/hostname")
	if err != nil {
		return nil, err
	}
	hostname := strings.TrimSpace(string(raw))
	fact := core.NewFact(c.ID(), target.ID, "host_identity", hostname, map[string]any{
		"hostname": hostname,
	})
	return []core.Fact{fact}, nil
}

// Register into a core.Registry:
// registry.RegisterCollector(&HostnameCollector{})
```

### Collector Checklist
- Never store plaintext secret values (API keys, passwords, private keys) in `Fact.Data` or `Finding.Evidence`; record only key names, file locations, and SHA-256 fingerprints.
- Respect `ctx.Done()` cancellation and keep operations strictly read-only.

---

## Guide 2: Adding a Notifier Plugin (<100 LoC)

A `Notifier` implements `ID() string` and `Notify(ctx context.Context, event core.NotificationEvent) error`. Always honor `MinimalDetail` mode (emitting only risk counts and IDs when enabled) and defang decoy URLs so chat link-preview bots never trigger internal canaries.

```go
package notifiers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/Link2theWorld/kyuu/internal/core"
)

type WebhookNotifier struct {
	Endpoint      string
	MinimalDetail bool
	Client        *http.Client
}

func (n *WebhookNotifier) ID() string { return "custom-webhook" }

func (n *WebhookNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	payload := map[string]any{
		"kind": ev.Kind,
	}
	if n.MinimalDetail && ev.Report != nil {
		payload["findings_count"] = len(ev.Report.PushFindings)
		payload["zero_trust"] = ev.Report.ZeroTrust.Summary()
	} else {
		payload["event"] = ev
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := n.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

// Register into a core.Registry:
// registry.RegisterNotifier(&WebhookNotifier{Endpoint: url})
```

## Running Tests

Before submitting a pull request, ensure all tests pass with the Go race detector enabled and that pure-Go static builds succeed:

```bash
go test -race ./...
CGO_ENABLED=0 go build ./...
```
