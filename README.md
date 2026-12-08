# KYUU

Open-source blue-team framework for solo operators and low-budget defenders, built on cost asymmetry.

KYUU compiles to a single static Go binary (or runs as a single non-root container) for self-managed Linux servers, VPS instances, and Docker hosts, including self-hosted PaaS setups such as Coolify, Dokploy, and Portainer. Pure managed PaaS environments without host access (such as Vercel or Render) are outside v0.1 scope.

---

## Why cost asymmetry

Automated scanners and AI penetration agents probe public infrastructure at near-zero marginal cost. Solo operators and small engineering teams rarely have the budget for commercial vulnerability platforms or the time to maintain multi-node ELK, Wazuh, and SIEM stacks.

Borrowing from cryptography, where encryption is cheap and brute-force recovery is expensive, KYUU applies an asymmetric filter to every capability: one hour of defender setup forces days of attacker effort, and low-cost decoys placed next to weak paths force intruders to slow down and verify every step.

| Capability | Defender effort | Cost imposed on the attacker |
|---|---|---|
| Exposure reduction | Run one audit and close or move exposed ports behind Tailscale or Cloudflare Tunnel | Automated sweeps lose direct entry points and must shift to higher-cost methods |
| Reachable N-day patching | Fix only the Top 5 reachable vulnerabilities | Public one-click exploit scripts fail against exposed services |
| Shadow account and key audit | Weekly automated diff against registered identities | Forgotten SSH keys, `NOPASSWD` sudoers, `docker`-group accounts, and static tokens are removed |
| Pragmatic Zero Trust (6 laws) | Incremental hardening across six concrete laws | Compromising one container or host no longer grants lateral movement across everything |
| Two-tier canary traps | Deploy fake `.env` files, runbooks, and reverse-proxy decoy routes | Every post-exploitation action risks immediate high-confidence detection |

### Explicit non-goals

- Not an enterprise SIEM or SOAR platform
- Not a compliance checklist or report generator
- Zero cluster dependencies (no Elasticsearch, Kafka, or Neo4j)
- Strictly no active counter-attack or hack-back logic

---

## Instant tryout (`kyuu demo`)

Evaluate KYUU immediately against the built-in 3-host golden target lab (`host-01`, `host-02`, `host-03`) without connecting production servers or running a Docker daemon.

1. Build the static single binary (requires Go 1.27.4 or later, pure-Go SQLite with `CGO_ENABLED=0`):

```sh
CGO_ENABLED=0 go build -trimpath -o ./bin/kyuu ./cmd/kyuu
```

2. Run the offline audit and full intrusion simulation:

```sh
./bin/kyuu demo --no-llm
./bin/kyuu demo --simulate-intrusion --no-llm
```

`kyuu demo --simulate-intrusion` evaluates all 3 fixture hosts against the bundled offline OSV, CISA KEV, and FIRST EPSS seed databases, detects 14 deterministic findings, computes the Zero Trust score across assessed laws, ranks the Top 5 push items, generates 3 canary trap recommendations, verifies self-test exclusion, aggregates external scanner hits into a daily recon digest, and renders an internal decoy `INTRUSION` alert card:

```text
 KYUU · 3 hosts · 2026-12-08
 Zero trust 55/100 · 3/6  ▓▓▓ ▓▓▓ /// /// /// ▓▓▓

 ● CRITICAL  Jenkins 2.441 on 0.0.0.0:8080 · CVE-2024-23897    host-02
 ● HIGH      Orphan SSH key · deploy_old                       host-01
 ● CRITICAL  Redis 6379 open to the internet                   host-02
 ○ MEDIUM    SSH 22 open to the internet · host-01             host-01
 ○ MEDIUM    golang.org/x/net v0.17.0 · CVE-2023-45288         host-03
 +9
```

To launch the live intentionally misconfigured Docker Compose target lab inside an isolated VM or firewalled workstation:

```sh
./bin/kyuu demo --docker
```

See [demo/README.md](demo/README.md) for the golden-set host breakdown and safety notice.

---

## 10-minute cold start

Follow these steps to connect a Linux and Docker host, receive your first finding card on Telegram, ntfy, Email, Discord, or Slack, and deploy two-tier canary traps.

### Step 1: Build or pull `kyuu` (0–1 min)

Build a static binary locally:

```sh
CGO_ENABLED=0 go build -trimpath -o ./bin/kyuu ./cmd/kyuu
```

Or build the single non-root distroless container image:

```sh
docker build -t kyuu:v0.1 .
```

### Step 2: Initialize configuration and encrypted vault (1–3 min)

Generate a dedicated read-only SSH keypair for KYUU collection and run `kyuu init`:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/kyuu_ro_ed25519 -N "" -C "kyuu-control"
export KYUU_PASSPHRASE="replace-with-strong-master-passphrase"
./bin/kyuu init
```

The interactive wizard prompts for target hosts, trusted GitHub usernames or SSH public key fingerprints, notification channels (ntfy, Telegram, Email, Discord, Slack), optional LLM settings (local Ollama, OpenAI-compatible API, or `--no-llm`), and optional external reachability verification.

You can also initialize non-interactively in scripts:

```sh
./bin/kyuu init --non-interactive \
  --config kyuu.yaml \
  --host "host-01=kyuu-ro@203.0.113.10:22" \
  --ssh-key ~/.ssh/kyuu_ro_ed25519 \
  --github-user "alice" \
  --ntfy-url "https://ntfy.sh/kyuu-ops-example" \
  --llm-provider none \
  --external-view none \
  --write-target-script ./onboarding
```

All credentials (SSH private keys, webhook URLs, bot tokens, and LLM API keys) are encrypted with Argon2id + AES-256-GCM inside `.kyuu/vault.enc` (`0600`). `kyuu.yaml` stores only vault key references, never plaintext secrets.

### Step 3: Onboard target Linux and Docker hosts in read-only mode (3–5 min)

Copy `scripts/kyuu-target-init.sh` and `scripts/kyuu-readonly-collect.sh` (or the scripts exported by `--write-target-script`) to each target Linux server and run as root:

```sh
sudo sh ./scripts/kyuu-target-init.sh \
  --pubkey "$(cat ~/.ssh/kyuu_ro_ed25519.pub)" \
  --with-docker-proxy
```

Use `--dry-run` first to preview every host action without modifying the server. The onboarding script enforces four read-only boundaries:

1. Creates system user `kyuu-ro` with password login disabled and zero membership in `sudo`, `wheel`, or `docker`.
2. Installs `/usr/local/bin/kyuu-readonly-collect.sh` owned by `root:root` (`0755`) so `kyuu-ro` cannot alter the collection script.
3. Locks `~kyuu-ro/.ssh/authorized_keys` (`0600`) with `command="/usr/local/bin/kyuu-readonly-collect.sh",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`.
4. Installs `/etc/sudoers.d/kyuu-ro` (`0440`, verified via `visudo -cf`) whitelisting only fixed read-only inspection commands (`ss -tulnp`, `ufw status verbose`, `iptables -S`, `nft list ruleset`, `lastlog`, and `kyuu-readonly-collect.sh --read-protected`), and optionally deploys loopback-only `tecnativa/docker-socket-proxy` (`127.0.0.1:2375:2375`) with `POST=0`. Mounting `/var/run/docker.sock:ro` directly does not block write API calls and grants host root equivalence, so KYUU rejects direct `unix://` Docker socket URLs.

If collecting Docker runtime metadata over SSH, forward or expose the loopback `docker-socket-proxy` endpoint only over an authenticated tunnel or localhost port forward (`http://127.0.0.1:2375`).

### Step 4: Run your first audit and inspect findings (5–7 min)

Run a full deterministic audit and push your first summary card to configured notification channels:

```sh
./bin/kyuu audit --config kyuu.yaml
```

Inspect any finding by its 8-character short ID (for example `7f3e2a91`), expand optional AI prose, accept a temporary risk with a mandatory expiration window, or allowlist a false positive:

```sh
./bin/kyuu show 7f3e2a91
./bin/kyuu show 7f3e2a91 --ai
./bin/kyuu show 7f3e2a91 --accept --expires 720h
./bin/kyuu show 7f3e2a91 --allowlist
```

### Step 5: Plan, deploy, and self-test two-tier canaries (7–10 min)

Generate a canary trap deployment bundle placed alongside detected weak paths:

```sh
./bin/kyuu trap plan \
  --callback-mode cloudflare_worker \
  --callback-url "https://kyuu-canary.example.workers.dev" \
  --output-dir ./trap-bundles/latest
```

KYUU holds zero write credentials on your hosts. Review the generated decoy files, unified diff preview, `deploy.sh`, and `rollback.sh` inside `./trap-bundles/latest`, execute `deploy.sh` on the target host (or commit the files to your infrastructure repository), and run an authenticated end-to-end callback self-test:

```sh
./bin/kyuu trap test --callback-url "https://kyuu-canary.example.workers.dev"
```

Self-test events are cryptographically signed and recorded as `self_test`, producing zero false intrusion alerts and zero recon digest noise.

### Step 6: Run continuous monitoring (`kyuu serve`)

Start the background service to run scheduled delta audits (`--only-new`), ingest canary callbacks in real time, publish daily external recon digests, and prune aged records past the retention window:

```sh
./bin/kyuu serve --listen 127.0.0.1:8787 --interval 168h
```

---

## Six design red lines

1. **Zero heavy dependencies (SQLite-only):** State lives in embedded pure-Go SQLite (`modernc.org/sqlite`) with WAL mode enabled. No Elasticsearch, Kafka, or Neo4j clusters are required. Control-plane daemon memory stays under 150 MB and scan peak memory stays under 512 MB (excluding optional local LLM processes such as Ollama).
2. **Deterministic-first, optional LLM (`--no-llm` parity):** Discovery, distro-backport vulnerability matching, reachability grading, Zero Trust scoring, and Top-5 ranking are executed purely by deterministic rules. Passing `--no-llm` yields the exact same findings, fingerprints, remediation commands, and push order, substituting template prose for LLM explanations.
3. **Read-only by default, zero write credentials:** KYUU holds only restricted read-only collection credentials. Every state-changing action (remediation commands, firewall changes, account lockdowns, canary deployment bundles) is emitted as a human-reviewed command block, diff, or script and logged to an append-only SHA-256 hash-chain Audit Ledger (`.kyuu/audit_ledger.jsonl`).
4. **Raw data stays local:** External LLMs never receive raw files, full configuration bodies, or raw logs, and plaintext secret values are never stored in SQLite, emitted in reports, or sent to an LLM. Outbound LLM prompts pass through two-layer minimization using category-preserving semantic placeholders (`IP_PUB_01`, `IP_PRIV_01`, `IP_CF_01`, `IP_LOOPBACK`, `HOST_01`, `DOMAIN_01`, `USER_01`, `PATH_01`), with encrypted mappings restored locally. Optional `minimal_detail` notification mode omits hostnames, IPs, and file paths from third-party chat platforms.
5. **Collected data treated as untrusted:** Log entries, `User-Agent` strings, canary HTTP payloads, container labels, and repository contents may be controlled by an attacker. Untrusted inputs are truncated, escaped, wrapped inside explicit non-instruction delimiters, validated against strict JSON schemas, and prevented from altering severity, ranking, or deterministic remediation commands.
6. **Parasitic workflow integration:** Findings and alerts flow directly into Telegram, ntfy, Email, Discord, Slack, GitHub Issues, SARIF, and JSONL pipelines rather than requiring operators to check a separate console every day.

---

## CLI reference

Global flags can be passed before or after any subcommand:

| Global flag | Environment variable | Default | Description |
|---|---|---|---|
| `--config <path>` | — | `kyuu.yaml` | Path to YAML configuration file |
| `--no-llm` | — | `false` | Disable all LLM calls; use deterministic template explanations with identical findings and ranking |
| `--no-color` | `NO_COLOR` | auto-detect TTY | Emit plain text without ANSI color sequences |
| `--passphrase <str>` | `KYUU_PASSPHRASE` | interactive TTY prompt | Master passphrase unlocking `.kyuu/vault.enc` |

Subcommands:

```text
kyuu demo [--work-dir <dir>] [--simulate-intrusion] [--docker]

kyuu init [--non-interactive]
          [--host <id=user@host:port>] [--ssh-key <path>] [--fixture-dir <dir>] [--local-root <dir>]
          [--github-user <user>] [--trusted-key <pubkey-or-fp>]
          [--ntfy-url <url>] [--ntfy-token <tok>] [--discord-webhook <url>] [--slack-webhook <url>]
          [--telegram-token <tok>] [--telegram-chat <id>] [--github-token <tok>]
          [--llm-provider <none|ollama|openai>] [--llm-url <url>]
          [--llm-model <model>] [--llm-api-key <key>]
          [--external-view <none|shodan_internetdb|external_probe|both>]
          [--probe-endpoint <url>] [--write-target-script <dir>]

kyuu audit [--only-new] [--notify] [--no-notify]
           [--export-jsonl <path>] [--export-sarif <path>]
           [--create-github-issue <id> --github-repo <owner/repo>]

kyuu show <id> [--ai] [--json]
               [--accept --expires <dur>] [--allowlist [--expires <dur>]]

kyuu trap plan [--output-dir <dir>]
               [--callback-mode <cloudflare_worker|thinkst_canarytokens|direct_serve>]
               [--callback-url <url>]

kyuu trap test [--trap-id <id>] [--callback-url <url>]

kyuu serve [--listen <addr>] [--interval <dur>] [--once] [--flush-recon]

kyuu ask "<query>" [--limit <n>] [--json]

kyuu version
kyuu help
```

`kyuu ask` translates natural-language search queries (for example `kyuu ask "Find stale SSH keys and any public databases"`) into read-only structured filters over stored findings and never executes write operations.

---

## External view tradeoffs

By default, KYUU infers exposure locally from socket bind addresses (`0.0.0.0` vs `127.0.0.1`), host firewall rules, Docker port mappings, reverse-proxy routes, and private mesh or tunnel interfaces (Tailscale, WireGuard, Cloudflare Tunnel). Operators who want external confirmation of inferred public ports choose explicitly during `kyuu init`; KYUU does not enable external queries without explicit user selection.

| Mode (`external_view.mode`) | Default | Factual summary | Operational and privacy tradeoffs |
|---|---|---|---|
| `none` | Yes | `Disabled · local socket and firewall inference only` | Zero external network probes and zero IP disclosure to third parties; internet-bound listeners classify as `public_inferred` |
| `shodan_internetdb` | No | `Shodan InternetDB · non-commercial · weekly · sends IP` | Zero infrastructure setup and no API key; free for non-commercial use only (commercial use requires a Shodan enterprise license), data refreshes weekly so recently closed ports may still appear open for up to 7 days, and target public IPs are sent to Shodan |
| `external_probe` | No | `External probe · real-time · private · requires second host` | Real-time passive TCP connect check (no authentication or application payload) from a user-operated second VPS or external probe endpoint; sends zero data to third parties, requires maintaining a second host |
| `both` | No | Combines `shodan_internetdb` and `external_probe` | Carries both sets of tradeoffs above |

---

## Two-tier canaries, legal boundaries, and data retention

### Internal vs external decoys

All KYUU traps trigger strictly **on active use** (calling a decoy API key, invoking a callback URL, or querying a canary hostname) rather than on file reads, avoiding false alarms from backup agents, antivirus scanners, and file indexers.

| Tier | Built-in plugins | Placement | Meaning when triggered | Alert behavior |
|---|---|---|---|---|
| **Internal** (`internal`) | `trap.fake_env`, `trap.fake_ops_doc`, `trap.aws_canary` | Inside hosts and app directories alongside detected weak paths (fake `.env`, fake recovery runbook, zero-permission AWS IAM / Thinkst token) | An actor has accessed host files and actively attempted to use internal credentials or endpoints | Immediate `INTRUSION` alert (`Decoy used · <host>`), 5-line Attacker Intel Brief, and response checklist (`Isolate host` · `Rotate credentials` · `Review logins` · `Block source`) |
| **External** (`external`) | `trap.proxy_route` | Public Caddy, Nginx, or Traefik routes (`/.env`, `/admin-backup`, `/.git/config`) | Automated internet background scanning, not host compromise | Never fires an intrusion alert; aggregated into the daily `RECON` digest by source ASN, hit count, top path, and 7-day delta |

Callback ingestion supports three modes:

- **`cloudflare_worker` (recommended):** Deploys `workers/cloudflare-canary/worker.js` to your own Cloudflare account, enriching source IP/ASN metadata and forwarding HMAC-SHA256 signed events (`X-Kyuu-Timestamp`, `X-Kyuu-Signature`) to `kyuu serve`. Any Cloudflare deployment token used during setup is ephemeral and never persisted to disk.
- **`thinkst_canarytokens`:** Integrates with self-hosted open-source Thinkst Canarytokens. Because DNS-based canaries require an authoritative DNS server, DNS canary tokens require `thinkst_canarytokens` mode.
- **`direct_serve`:** Receives callbacks directly on a publicly reachable `kyuu serve` listener.

False-positive safeguards defang all decoy URLs (`hxxps[://]...`) in outbound cards so chat link-preview crawlers cannot trigger decoys, classify known public secret-validation services (GitHub Secret Scanning, GitGuardian, TruffleHog) as `public_scanner_leak` rather than host intrusions, and exclude authenticated `kyuu trap test` probes.

### Strictly no hack-back

KYUU decoys and honeypots perform passive deception and telemetry recording only. The codebase contains zero counter-scanning, zero offensive payloads, and zero automated retaliation against source IP addresses.

### Data retention and GDPR / local regulations

Attacker source IP addresses, HTTP headers, and request summaries constitute personal data under regulations such as the EU General Data Protection Regulation (GDPR). KYUU enforces a **90-day default retention period** (`storage.retention_days: 90` in `kyuu.yaml`), automatically pruning aged `trap_events`, `redaction_maps`, stale `facts`, old `fixed` findings, and historical `token_usage` rows. Adjust `storage.retention_days` in `kyuu.yaml` to comply with applicable local data-protection laws.

---

## Notifications and exports

### Notification channels

| Channel (`type`) | Setup via `kyuu init` / `kyuu.yaml` | Delivery format and severity signaling |
|---|---|---|
| **ntfy** (`ntfy`) | `--ntfy-url` or `endpoint` + `options.topic` (optional bearer `secret_vault_ref`) | Plain-text cards to self-hosted ntfy or `ntfy.sh` with `Priority` headers (`5` `INTRUSION`, `4` `CRITICAL`, `3` `HIGH` / audit, `2` recon) |
| **Telegram** (`telegram`) | `--telegram-token` (stored in Vault) + `--telegram-chat` (`options.chat_id`) | Bot API push cards (`INTRUSION` 🟥, `CRITICAL` 🟧, `HIGH` 🟨, `PASS` ✅, text labels for remaining severities) |
| **Email** (`email`) | SMTP (`endpoint` + `options.from` / `options.to`) or Resend API (`secret_vault_ref`) | Plain-text RFC 5322 email with `[INTRUSION]`, `[CRITICAL]`, `[HIGH]`, `[AUDIT]`, and `[RECON]` subject prefixes |
| **Discord** (`discord`) | `--discord-webhook` (stored in Vault via `secret_vault_ref`) | Webhook Embed cards with status color bars (`0xBA1A1A` `INTRUSION`, `0x8B5000` `CRITICAL` / `HIGH`, neutral otherwise) |
| **Slack** (`slack`) | `--slack-webhook` (stored in Vault via `secret_vault_ref`) | Incoming Webhook Block Kit cards (`#BA1A1A` `INTRUSION`, `#8B5000` `CRITICAL` / `HIGH`, neutral otherwise, plus linked issue URLs) |

- **Minimal detail mode:** Set `notifiers.minimal_detail: true` globally or per channel to send only risk severities, counts, Zero Trust summary, and short finding IDs to third-party chat servers while keeping hostnames, IPs, and file paths local (`kyuu show <id>`).

### Issue tracking, SARIF v2.1.0, and JSONL exports

- **GitHub Issues:** `kyuu audit --create-github-issue <id> --github-repo <owner/repo>` opens a structured issue with deterministic remediation commands, severity labels (`kyuu:intrusion`, `kyuu:critical`, `kyuu:high`, `kyuu:medium`, `kyuu:low`), and sanitized evidence, updating the finding status to `ticketed`. The GitHub token comes from `kyuu init --github-token <tok>` (stored in the encrypted vault) or the `KYUU_GITHUB_TOKEN`, `GITHUB_TOKEN`, or `GH_TOKEN` environment variables.
- **SARIF v2.1.0 (repository scope only):** `kyuu audit --export-sarif kyuu.sarif` exports findings where `asset.scope == "repo"` (repository and Compose plaintext credential metadata, Dockerfile/Compose privilege misconfigurations, and `package.json` / `go.mod` / `requirements.txt` dependency vulnerabilities). Host-layer findings (`asset.scope == "host"`, such as `/etc/passwd`, `sshd`, or host sockets) are excluded from SARIF output. **GitHub Code Scanning availability:** Uploading SARIF to GitHub `Security -> Code scanning` is free on public repositories; private repositories require a paid **GitHub Code Security** license.
- **JSONL:** `kyuu audit --export-jsonl findings.jsonl` writes all findings as newline-delimited JSON (`0600` permissions) with secret-value sanitization enforced, ready for `n8n`, `Zapier`, `Make`, or `Grafana` ingestion.

---

## Documentation and roadmap

- [Architecture Specification](docs/ARCHITECTURE.md) — Pipeline diagram, Finding lifecycle state machine, two-layer semantic placeholder redaction, prompt-injection boundary, and Zero Trust 6-law scoring model (`55/100 · 3/6`).
- [Plugin Developer Guide](docs/PLUGIN_GUIDE.md) — Practical `<100 LoC` Go tutorials for `core.Collector` and `core.Notifier`, plus contracts for `core.Rule`, `core.RemediationTemplate`, `core.TrapPlugin`, and canonical `Fact.Kind` schemas.
- [Contributing Guide](CONTRIBUTING.md) — English-first copy style rules, DCO sign-off workflow, and test verification commands.
- [Demo Lab Guide](demo/README.md) — Offline 3-host golden set (`host-01`, `host-02`, `host-03`) and isolated Docker Compose lab.

| Release | Focus | Scope summary |
|---|---|---|
| **v0.1** | Solo defender baseline | Single binary/container + SQLite + encrypted Vault + SHA-256 Audit Ledger; Module 1 reachable N-days (OSV/distro + KEV + EPSS + Top-5 push); Module 2 shadow accounts, orphan SSH keys, and static credential metadata; Module 4 Zero Trust laws `ZT-01` (partial), `ZT-02`, `ZT-06`; Module 5 two-tier canaries; Module 6 redacted optional LLM + `--no-llm`; Telegram / ntfy / Email / Discord / Slack + GitHub Issues / SARIF / JSONL + `kyuu demo` |
| **v0.2** | Egress audit and lean teams | Module 3 egress firewall baseline and outbound allowlist drafts; Cloudflare read-only exposure and human-approved expiring Managed Challenge; interactive Slack Socket Mode and Discord Gateway bots; Linear issue sync; GitHub Org 2FA audit (`ZT-03` partial, `ZT-04`); CI gates; minimal Web Dashboard; cosign release signatures and SBOM |
| **v0.3** | Multi-cloud identity and tarpit | Isolated experimental AI tarpit honeypot plugin with hard token budgets; read-only AWS / Hetzner / DigitalOcean / Vultr / GCP firewall and IAM key-age checks (`ZT-01` full); Google Workspace / Entra ID / Okta offboarding and MFA cross-checks (`ZT-03` full); `ZT-05` static auth checks; read-only MCP Server; K3s / Kubernetes collection |

---

## License and governance

KYUU is licensed exclusively under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [LICENSE](LICENSE) for the full text.

- Self-hosting and internal operational use are free of charge without feature restrictions and do not require open-sourcing your own application code. If you modify KYUU and offer it to others over a network as a hosted service, AGPL-3.0 requires making your modified KYUU source code available under AGPL-3.0.
- Contributions are governed by the **Developer Certificate of Origin (DCO)** via `git commit -s`. Contributors retain copyright to their contributions; there is no Contributor License Agreement (CLA) and no proprietary dual-licensing.
