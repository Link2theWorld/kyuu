# Contributing to KYUU

KYUU is a source-available, self-hosted CTEM (continuous threat exposure management) platform built for solo defenders and lean engineering teams. We welcome community contributions across collectors, deterministic detection rules, notification channels, remediation templates, and canary trap plugins.

## Language & Style Principles

- **English-first:** Default documentation, CLI output, alert cards, issue templates, and code comments are written in English (with localization hooks reserved for UI strings).
- **Facts and actions only:** Keep user-facing text concise and factual. Avoid exclamation marks, marketing superlatives ("100%", "guaranteed"), or defensive disclaimers.
- **Deterministic core:** Detection, reachability classification, Zero Trust scoring, and Top-5 ranking must remain completely deterministic. Optional LLM integrations explain findings in plain language and select remediation templates, never altering severity or hiding findings.
- **Read-only by default & strictly no hack-back:** Collectors only read state; remediation and trap deployment produce auditable scripts/bundles for human execution. Active counter-attacks or hack-back logic are strictly prohibited.

## License

KYUU is licensed under [MINTNC-1.0](LICENSE). The source is public, but this is not an open source license. [Who can use it](https://link2theworld.github.io/mintnc/guide/who-can-use-mintnc/)

By submitting a pull request, you agree to license your contribution under MINTNC-1.0. You retain copyright to your work. No Contributor License Agreement (CLA) or `Signed-off-by` trailer is required.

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

## Merging a Pull Request

Changes reach `main` through a pull request. A maintainer merges it by hand once both required checks pass:

- **Vet, Test & Pre-Merge Security Gate:** builds, tests, and scans the change.
- **Release age:** checks every GitHub Action, Go module, and container image the change adds or updates.

### Actions and dependencies

A release that was tampered with is mostly found within days. Anything new or updated therefore has to be:

1. **Locked.** Actions to a full commit ID with the release in a comment, images to a digest, Go modules through `go.mod` and `go.sum`.
2. **Released at least 7 days ago.** This includes indirect Go modules and the Go version itself.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

Two cases need a maintainer, who checks the release and adds the `release-date-checked` label:

- **Security fixes** do not wait 7 days.
- **Releases without a known date**, such as `gcr.io/distroless` images.

The label counts for the commits it was added to. After another push, remove it and add it again.

The programs in `demo/` and the images in `internal/fixlab/testdata/` are old on purpose and are not checked. Do not update them.

## Releases

Push a version tag such as `v0.7.0` to publish a signed release.

Automatic patch releases are off. To turn them on, set the repository variable
`AUTO_RELEASE` to `true`. Pushes to `main` queue before testing; after the gate
passes, CI then tags the tested commit with the next patch after the highest
stable `vMAJOR.MINOR.PATCH` tag and dispatches the signed release workflow on
that tag. Reruns never assign a new patch to a commit already included in the
latest tag. PRs and manual CI runs do not publish.

If dispatch fails, rerun the CI job to reuse the tag. If the release build
fails, rerun that release workflow. Run `sh ci/test-auto-release.sh` locally
to exercise tagging and retries without contacting GitHub.
