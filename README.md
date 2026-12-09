<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/kyuu-logo-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/kyuu-logo.png">
  <img src="docs/brand/kyuu-logo.png" width="160" alt="KYUU — Self-Hosted Blue Team and DFIR Framework">
</picture>

# KYUU — Self-Hosted Blue Team & DFIR Framework

**Single-binary Go security auditor, canary trap engine, isolated AI tarpit, and cryptographic DFIR toolkit for Linux, VPS, Docker, and homelab servers.**

[![Latest Release](https://img.shields.io/github/v/release/Link2theWorld/kyuu?style=flat&color=B83A73)](https://github.com/Link2theWorld/kyuu/releases/latest)
[![CI](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml/badge.svg)](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Link2theWorld/kyuu)](go.mod)
[![SQLite Only](https://img.shields.io/badge/dependencies-zero%20(SQLite%20embedded)-2ea44f)](docs/ARCHITECTURE.md)
[![GitHub Stars](https://img.shields.io/github/stars/Link2theWorld/kyuu?style=flat&color=B83A73)](https://github.com/Link2theWorld/kyuu/stargazers)

**English** | [简体中文](README.zh-CN.md)

[Try in 30s](#try-kyuu-in-30-seconds) · [v0.4 Multi-Agent DFIR](#zero-config-multi-agent-defense--dfir-v04) · [Compare](#how-kyuu-compares) · [Architecture](#architecture) · [MCP Server](#read-only-mcp-server) · [Docs](#documentation-and-roadmap)

</div>

---

**Low-cost defense that forces attackers to pay far more.** Built for solo developers, site owners, homelab operators, and lean engineering teams without a dedicated security engineer.

KYUU inspects Linux servers, VPS instances, Docker hosts, Coolify/Dokploy/Portainer stacks, Kubernetes clusters, cloud accounts, and identity providers over **read-only SSH and read-only APIs**. It ranks the N-day vulnerabilities that are actually reachable, finds orphan SSH keys and offboarded users, scores pragmatic Zero Trust across 6 concrete laws, drafts outbound egress allowlists, plants two-tier canary traps, traps automated scanners in an isolated AI tarpit, and seals Ed25519-signed DFIR evidence bundles.

No Elasticsearch. No Kafka. No Neo4j. No host agent required. One static Go binary + embedded SQLite (`<150 MB` daemon RAM).

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/dashboard-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/dashboard-light.png">
  <img src="docs/brand/dashboard-dark.png" width="900" alt="KYUU Embedded Web Dashboard showing canary intrusion alert, Zero Trust 6-law score, and ranked priority findings">
</picture>

<sub>Embedded read-only Web Dashboard served directly from the single Go binary (`kyuu serve --dashboard`) — zero external CDNs, fonts, or cluster backends.</sub>

</div>

---

## Try KYUU in 30 seconds

### Option 1: Download a signed prebuilt binary (Linux / macOS)

No Go toolchain required. Release binaries include CycloneDX 1.5 SBOMs, `SHA256SUMS`, and cosign signatures.

```sh
# Linux (amd64) — swap linux_amd64 for linux_arm64, darwin_arm64, or darwin_amd64
curl -fL "https://github.com/Link2theWorld/kyuu/releases/download/v0.4.0/kyuu_v0.4.0_linux_amd64" -o kyuu
chmod +x kyuu

# Run the offline 3-host golden lab with a simulated canary intrusion (no servers or Docker needed)
./kyuu demo --simulate-intrusion --no-llm
```

### Option 2: Run the 15-person SaaS team scenario offline

Evaluates Hetzner + AWS + Cloudflare + Docker/Coolify + K3s + GitHub Org + Google Workspace across all 6 Zero Trust laws:

```sh
./kyuu demo --team --no-llm
```

### Option 3: Zero-config single-target defense (`v0.4`)

Point KYUU at any domain, IP, SSH host, or local directory with zero `kyuu.yaml` setup:

```sh
export KYUU_PASSPHRASE="replace-with-strong-passphrase"
./kyuu defend ./demo/fixtures/host-01 --no-llm --trace
```

<details>
<summary><strong>Build from source or run via Docker</strong></summary>

```sh
# Pure-Go static binary (CGO_ENABLED=0, embedded SQLite)
CGO_ENABLED=0 go build -trimpath -o ./bin/kyuu ./cmd/kyuu

# Or install via go install
CGO_ENABLED=0 go install github.com/Link2theWorld/kyuu/cmd/kyuu@latest

# Or build the non-root distroless container image
docker build -t kyuu:v0.4.0 .

# Or launch the intentionally misconfigured Docker Compose target lab inside an isolated VM
./kyuu demo --docker
```

</details>

### What `kyuu demo --simulate-intrusion` outputs

```text
 KYUU · 3 hosts · 2026-12-08
 Zero trust 55/100 · 3/6  ▓▓▓ ▓▓▓ /// /// /// ▓▓▓

 ● CRITICAL  Jenkins 2.441 on 0.0.0.0:8080 · CVE-2024-23897    host-02
 ● HIGH      Orphan SSH key · deploy_old                       host-01
 ● CRITICAL  Redis 6379 open to the internet                   host-02
 ○ MEDIUM    SSH 22 open to the internet · host-01             host-01
 ○ MEDIUM    golang.org/x/net v0.17.0 · CVE-2023-45288         host-03
 +9

  INTRUSION   Decoy used · host-01
  Decoy       trap.fake_env · /home/deploy_old/.env.prod.bak
  Source IP   198.51.100.44 · AS64512 Transit-Edge-Net · NL
  Request     POST /canary/internal/tok_b39619e3d4b7c9db2416b63a/sync

 Isolate host · Rotate credentials · Review logins · Block source
```

Findings route straight to the tools you already check: **Telegram, ntfy, Email, Discord, Slack, Microsoft Teams, PagerDuty, Linear, GitHub Issues, GitLab Issues, Jira Cloud, SARIF v2.1.0, and JSONL**.

---

## Why cost asymmetry

Automated scanners and AI penetration agents probe public infrastructure at near-zero marginal cost. Solo operators and small teams rarely have the budget for commercial vulnerability platforms or the time to operate multi-node ELK, Wazuh, and SIEM clusters.

Borrowing from cryptography, where encryption is cheap and brute-force recovery is expensive, every KYUU capability enforces an asymmetric cost ratio:

| Capability | Defender effort | Cost imposed on the attacker |
|---|---|---|
| **Exposure reduction** | Run one audit and move exposed ports behind Tailscale or Cloudflare Tunnel | Automated sweeps lose direct entry points and must shift to higher-cost paths |
| **Reachable N-day patching** | Fix only the Top 5 reachable vulnerabilities (OSV distro backports + CISA KEV + EPSS) | Public one-click exploit scripts fail against internet-facing services |
| **Shadow account & key audit** | Automated diff against GitHub/GitLab Org members, trusted keys, and IdP offboarding | Forgotten SSH keys, offboarded users, `NOPASSWD` sudoers, and stale cloud keys disappear |
| **Pragmatic Zero Trust (6 laws)** | Incremental hardening across six concrete, measurable laws | Compromising one container or host no longer grants lateral movement |
| **Egress allowlists** | Review one generated `ufw` or `nftables` outbound allowlist with rollback script | Reverse shells, cryptominers, and data exfiltration hit outbound policy walls |
| **Two-tier canary traps** | Plant fake `.env`, recovery runbooks, and reverse-proxy decoy routes | Every post-exploitation action risks immediate high-confidence `INTRUSION` detection |
| **Isolated AI tarpit** | One DMZ container with a hard daily LLM token cap | Automated scanners and AI agents burn time and tokens on endless fake admin panels and MFA loops |
| **Multi-agent DFIR (`v0.4`)** | Run `kyuu defend <target>` or `kyuu forensics capture` over ephemeral read-only SSH | Volatile evidence is sealed into Ed25519 + Merkle + STIX 2.1 bags before containment |

### Explicit non-goals

- Not an enterprise SIEM or SOAR platform
- Not a compliance checklist or PDF audit generator
- Zero cluster dependencies (no Elasticsearch, Kafka, ClickHouse, or Neo4j)
- Strictly no active counter-attack or hack-back logic

---

## How KYUU compares

KYUU is designed for operators who want broad defensive coverage from a single binary without running an agent fleet or SIEM cluster. It complements—rather than replaces—dedicated CI scanners and edge IPS tools:

| Capability | **KYUU** | Wazuh / ELK SIEM | Trivy / Vuls | Lynis | CrowdSec | OpenCanary / Canarytokens |
|---|---|---|---|---|---|---|
| **Deployment footprint** | Single Go binary + SQLite (`<150 MB` RAM) | Multi-node indexer + manager + host agents | CLI / CI scanner | Host shell script | Host agent + LAPI | Dedicated honeypot / server |
| **Agentless read-only SSH audit** | Yes (forced-command & ephemeral `sh -s`) | Requires host agent | Vuls: Yes · Trivy: Repo/image | Local execution | Requires host agent | No |
| **Reachable N-day ranking (KEV + EPSS)** | Yes (socket + firewall + proxy + cloud SG) | CVE inventory | Yes (image/OS/repo) | Partial | No | No |
| **Orphan SSH keys & IdP offboarding cross-audit** | Yes (Host + GitHub/GitLab + Workspace/Entra/Okta) | Custom rules | No | Local checks | No | No |
| **Egress allowlist generator (`ufw`/`nftables`)** | Yes (with rollback scripts) | No | No | No | No | No |
| **Two-tier canary traps + AI tarpit** | Built-in (+ Thinkst integration) | No | No | No | No | Canarytokens / honeypot |
| **Cryptographic DFIR evidence bags (Ed25519 + STIX 2.1)** | Built-in (`kyuu forensics`) | Log storage | No | No | No | No |
| **Read-only MCP server (Claude / Cursor / Gemini)** | Built-in (redacted) | No | No | No | No | No |
| **Works well alongside** | CrowdSec, Thinkst Canarytokens, Trivy in CI | Enterprise SOCs | CI image scanning | CIS benchmarks | Edge IP blocking | Dedicated deception grids |

---

## Zero-config multi-agent defense & DFIR (v0.4)

`kyuu defend <target>` requires **no pre-existing `kyuu.yaml`**. It automatically resolves domains, URLs, IPs, CIDRs (capped at 64 hosts), SSH targets, and local paths across three progressive levels (`L0` passive external recon → `L1` agentless read-only SSH streamed over `sh -s` in RAM with zero remote disk writes → `L2` reverse-proxy and Docker topology discovery).

Six specialized blue-team agents coordinate over a shared thread-safe blackboard (`--no-llm` executes the identical deterministic playbooks):

- **`commander`** — Commits the execution DAG and dynamically re-plans when compromise indicators appear.
- **`surface`** — Maps external exposure, reachable N-days (KEV/EPSS), egress, cloud SGs, and L2 topology.
- **`identity`** — Audits SSH keys, shadow accounts, `NOPASSWD` sudoers, `docker`-group privilege paths, and secret blast radius.
- **`deception`** — Recommends stack-matched Tier-1 internal canaries and Tier-2 tarpit lures.
- **`forensics`** — Captures volatile DFIR telemetry (deleted/`memfd` binaries, web-shell lineage, `/etc/ld.so.preload`, persistence, container upperdir diffs), correlates a UTC MITRE ATT&CK timeline + OASIS STIX 2.1 bundle, and seals an **Ed25519 + SHA-256 Merkle `.kyuu-evidence.tar.gz`** bag.
- **`response`** — Enforces **Forensic-Freeze-Before-Contain** (no firewall block, container pause, or SSH key quarantine runs until volatile evidence is sealed), produces conflict-checked hardening commands, and anchors every action to a SHA-256 hash-chain Audit Ledger.

Mission modes auto-escalate monotonically: `posture_defense` → `intrusion_hunt` → `emergency_ir`.

```sh
# Capture and cryptographically verify a chain-of-custody DFIR evidence bag
./kyuu forensics capture ssh://ops@203.0.113.10:22 --ssh-key ~/.ssh/kyuu_ro_ed25519 --known-hosts ~/.ssh/known_hosts
./kyuu forensics verify ./evidence/host-01.kyuu-evidence.tar.gz
```

Read the full specification in [docs/MULTI_AGENT_DFIR.md](docs/MULTI_AGENT_DFIR.md).

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources["Read-Only Sources (Zero Write Credentials)"]
        S1["Linux / VPS / Docker<br/>(Forced-command SSH / sh -s)"]
        S2["Cloud & Edge<br/>(AWS, GCP, Hetzner, DO, Vultr, Cloudflare)"]
        S3["Identity & K8s<br/>(GitHub/GitLab Org, Workspace, Entra, Okta, K3s)"]
    end

    subgraph Core["KYUU Single Static Binary (Go + Embedded SQLite)"]
        C1["Deterministic Rules<br/>OSV + CISA KEV + EPSS<br/>6-Law Zero Trust + Egress + DFIR"]
        C2["v0.4 Multi-Agent Blackboard<br/>Commander · Surface · Identity<br/>Deception · Forensics · Response"]
        C3["Security Boundary<br/>Argon2id/AES-256-GCM Vault<br/>2-Layer Redactor · SHA-256 Ledger"]
    end

    subgraph Outputs["Parasitic Workflows & Deception"]
        O1["Chat & On-Call<br/>Telegram · Slack · Discord<br/>ntfy · Teams · PagerDuty · Email"]
        O2["DevSecOps & UI<br/>GitHub/GitLab/Jira/Linear<br/>CI SARIF · Web Dashboard · MCP"]
        O3["Active Defense & DFIR<br/>Two-Tier Canaries · AI Tarpit<br/>Ed25519 + STIX 2.1 Evidence Bags"]
    end

    Sources --> Core --> Outputs
```

### Six design red lines

1. **Zero heavy dependencies (SQLite-only):** Pure-Go embedded SQLite (`modernc.org/sqlite`) in WAL mode. Daemon stays under 150 MB RAM; scan peak stays under 512 MB.
2. **Deterministic-first, optional LLM (`--no-llm` parity):** Vulnerability matching, reachability grading, Zero Trust scoring, DFIR detection, and Top-5 ranking are 100% deterministic. `--no-llm` emits identical findings, fingerprints, remediation commands, and push order.
3. **Read-only by default, zero write credentials:** State-changing remediation, firewall rules, and canary deployments emit human-reviewed command blocks and rollback scripts anchored in an append-only SHA-256 Audit Ledger. (Opt-in Cloudflare Managed Challenge and v0.4 `--auto-contain` require explicit separate credentials/policies.)
4. **Raw data stays local:** External LLMs and MCP clients never receive raw files, configs, logs, or plaintext secrets. Outbound data passes through two-layer semantic redaction (`IP_PUB_01`, `HOST_01`, `USER_01`, `PATH_01`) with Vault-encrypted local restore.
5. **Collected data treated as untrusted:** Attacker-controlled `User-Agent` headers, logs, HTTP payloads, and container labels are truncated, escaped, wrapped in non-instruction delimiters, and schema-validated so prompt injection cannot alter severity or remediation commands.
6. **Parasitic workflow integration:** Alerts and tickets flow into chat, issue trackers, CI, and MCP clients your team already uses.

---

## Core capabilities

### 1. Reachable N-day exposure
- Offline OSV (with Debian, Ubuntu, and Alpine distro backport awareness), CISA KEV, and FIRST EPSS matching using `dpkg`, `apk`, `rpm`, and SemVer comparators.
- Deterministic reachability ladder across socket binds, Docker port maps, host firewalls, reverse-proxy routes, Tailscale/WireGuard/Cloudflare Tunnels, Cloudflare proxy state, and cloud security groups.
- Top-5 push cap (with every CISA KEV + publicly reachable finding always pushed) plus Caddy/Nginx/Cloudflare WAF virtual-patch drafts (`kyuu audit --mitigation-draft <id>`).

### 2. Shadow accounts, credentials & identity cross-audit
- Audits host accounts, `sudoers`, `docker`-group membership, login history, orphan SSH keys (matched by SHA-256 fingerprint, never comment), and static credential metadata (type, path, SHA-256 fingerprint, age — never the value).
- Cross-correlates GitHub Org, GitLab Group, Google Workspace, Microsoft Entra ID, and Okta offboarding against host SSH keys and cloud IAM keys into one path (`identity.offboarded_user_active_credential`).

### 3. Egress audit & outbound allowlists
- Audits `iptables`, `nftables`, `ufw`, Docker networks, cloud security groups, and active connection/DNS windows (`kyuu egress --window 72h`).
- Detects bare public IP connections from containers, suspicious long-lived connections, unauthorized external endpoints, and opt-in newly registered domains (`--enable-rdap`).
- Generates readable `ufw` and `nftables` minimal outbound allowlist scripts paired with rollback scripts.

### 4. Pragmatic Zero Trust (6 laws)
Scores are computed strictly over assessed laws and always displayed with coverage (`<score>/100 · <assessed>/6`):

| Law | Name | What is checked |
|---|---|---|
| `ZT-01` | Static passwords & long-lived keys | Host/repo plaintext secrets, cloud IAM access key age (`>90d`), STS/OIDC short-lived federation |
| `ZT-02` | Public management plane | Exposed SSH, databases, and admin panels across hosts, Cloudflare DNS, cloud SGs, and Kubernetes |
| `ZT-03` | Privileged account MFA | GitHub/GitLab Org admins, cloud consoles, and Workspace / Entra ID / Okta privileged MFA |
| `ZT-04` | East-west default trust | Opt-in zero-byte TCP handshake from edge/test node to internal databases and APIs (off by default) |
| `ZT-05` | Session & endpoint authentication | Static inspection of reverse-proxy and Ingress routes for auth/rate-limit middleware (zero requests sent) |
| `ZT-06` | Container & runtime least privilege | Root containers, privileged pods, `docker.sock` mounts, sensitive host mounts, and dangerous capabilities |

### 5. Two-tier canary traps & isolated AI tarpit
- **Internal decoys (`trap.fake_env`, `trap.fake_ops_doc`, `trap.aws_canary`):** Trigger strictly on active use (never on backup/AV file reads) to emit an immediate `INTRUSION` alert with a 5-line Attacker Intel Brief and response checklist. Defanged URLs (`hxxps[://]...`) prevent chat link-preview bots from false triggering.
- **External decoys (`trap.proxy_route`):** Public Caddy/Nginx/Traefik decoy paths (`/.env`, `/admin-backup`, `/.git/config`) never page on-call; they aggregate into a daily `RECON` digest by ASN and 7-day delta.
- **Callback ingestion:** Cloudflare Worker (`workers/cloudflare-canary/worker.js` with HMAC-SHA256 signing), self-hosted Thinkst Canarytokens, or direct `kyuu serve` listener.
- **Isolated AI tarpit (`kyuu tarpit`):** Standalone passive HTTP honeypot in a read-only, non-root DMZ container (`deploy/tarpit/docker-compose.isolated.yml`) serving fake admin panels, endless pagination, and MFA loops with a hard daily LLM token cap (`20000` default) and zero outbound traffic.

### 6. Pre-merge CI gate, ChatOps & Web Dashboard
- **CI Gate (`kyuu ci` / GitHub Action):** Blocks newly introduced plaintext secrets, KEV/high dependency CVEs, and privileged/`docker.sock` containers in Dockerfile, Compose, and Kubernetes manifests. Emits **SARIF v2.1.0** for GitHub Code Scanning and **CycloneDX 1.5 SBOMs**. Ready-made [action.yml](action.yml), [.github/workflows/kyuu-ci.yml](.github/workflows/kyuu-ci.yml), and [ci/gitlab-ci.kyuu.yml](ci/gitlab-ci.kyuu.yml).
- **ChatOps (`kyuu chatops`):** Outbound-only Slack Socket Mode and Discord Gateway bots with HMAC-SHA256 / Ed25519 signature verification, approver allowlists, one-click Linear/GitHub ticketing, and optional expiring Cloudflare Managed Challenge approvals.
- **Web Dashboard (`kyuu serve --dashboard`):** Embedded read-only UI (`GET`/`HEAD` only, strict CSP, `X-Frame-Options: DENY`, loopback-only unless Vault bearer token is set).

---

## Read-only MCP server

`kyuu mcp` exposes seven strictly read-only Model Context Protocol tools over `stdio` JSON-RPC 2.0 (or loopback `--listen`): `kyuu_list_findings`, `kyuu_get_finding`, `kyuu_zero_trust_score`, `kyuu_trap_status`, `kyuu_recon_digest`, `kyuu_egress_summary`, and `kyuu_ask`. Every response passes two-layer placeholder redaction (`HOST_XX`, `USER_XX`, `IP_*`, `DOMAIN_XX`, `PATH_XX`).

**Claude Code:**

```sh
claude mcp add kyuu -- kyuu mcp --config /home/ops/kyuu/kyuu.yaml --no-llm
```

**Cursor (`.cursor/mcp.json`) & Gemini CLI (`~/.gemini/settings.json`):**

```json
{
  "mcpServers": {
    "kyuu": {
      "command": "kyuu",
      "args": ["mcp", "--config", "/home/ops/kyuu/kyuu.yaml", "--no-llm"]
    }
  }
}
```

---

## Production quick start & reference

<details>
<summary><strong>10-minute production onboarding (read-only SSH host, vault, traps, continuous serve)</strong></summary>

### 1. Initialize configuration and encrypted vault

```sh
ssh-keygen -t ed25519 -f ~/.ssh/kyuu_ro_ed25519 -N "" -C "kyuu-control"
export KYUU_PASSPHRASE="replace-with-strong-master-passphrase"
./kyuu init
```

Non-interactive initialization:

```sh
./kyuu init --non-interactive \
  --config kyuu.yaml \
  --host "host-01=kyuu-ro@203.0.113.10:22" \
  --ssh-key ~/.ssh/kyuu_ro_ed25519 \
  --github-user "alice" \
  --ntfy-url "https://ntfy.sh/kyuu-ops-example" \
  --llm-provider none \
  --external-view none \
  --write-target-script ./onboarding
```

All secrets are encrypted with Argon2id + AES-256-GCM in `.kyuu/vault.enc` (`0600`). `kyuu.yaml` stores only vault references.

### 2. Onboard target Linux & Docker hosts in read-only mode

Copy `scripts/kyuu-target-init.sh` and `scripts/kyuu-readonly-collect.sh` to each target server and run (preview first with `--dry-run`):

```sh
sudo sh ./scripts/kyuu-target-init.sh \
  --pubkey "$(cat ~/.ssh/kyuu_ro_ed25519.pub)" \
  --with-docker-proxy
```

The script enforces four read-only boundaries:
1. Creates system user `kyuu-ro` with no password login and zero membership in `sudo`, `wheel`, or `docker`.
2. Installs `/usr/local/bin/kyuu-readonly-collect.sh` (`root:root`, `0755`).
3. Locks `~kyuu-ro/.ssh/authorized_keys` (`0600`) with `command="/usr/local/bin/kyuu-readonly-collect.sh",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`.
4. Installs `/etc/sudoers.d/kyuu-ro` (`0440`, validated with `visudo -cf`) whitelisting only fixed read-only inspection commands, and optionally deploys loopback-only `tecnativa/docker-socket-proxy` (`127.0.0.1:2375`, `POST=0`). KYUU rejects direct `unix:///var/run/docker.sock` URLs because `:ro` socket mounts do not block write API calls.

### 3. Run first audit, deploy traps, and start continuous monitoring

```sh
# Deterministic audit and Top-5 push
./kyuu audit --config kyuu.yaml
./kyuu show <8-char-id>

# Plan and self-test two-tier canary bundle
./kyuu trap plan --callback-mode cloudflare_worker --callback-url "https://kyuu-canary.example.workers.dev" --output-dir ./trap-bundles/latest
./kyuu trap test --callback-url "https://kyuu-canary.example.workers.dev"

# Continuous delta audits, canary ingestion, Web Dashboard, and ChatOps
./kyuu serve --listen 127.0.0.1:8787 --interval 168h --dashboard --chatops
```

</details>

<details>
<summary><strong>Full CLI command reference</strong></summary>

Global flags (accepted before or after subcommands): `--config <path>`, `--no-llm`, `--no-color` (`NO_COLOR`), `--passphrase <str>` (`KYUU_PASSPHRASE`).

```text
kyuu demo [--work-dir <dir>] [--simulate-intrusion] [--team] [--docker]

kyuu defend <target> [--mode <posture|hunt|ir>] [--auto-contain <observe|dry-run|auto>]
                     [--state-dir <dir>] [--forensics-dir <dir>]
                     [--ssh-key <path>] [--host-key-fp <fp>] [--known-hosts <path>]
                     [--docker-proxy <url>] [--llm-api-key <key>] [--enable-ct]
                     [--encrypt-forensics] [--trace] [--json]

kyuu forensics capture <target> [--output-dir <dir>] [--ssh-key <path>] [--known-hosts <path>] [--encrypt]
kyuu forensics verify <bundle.kyuu-evidence.tar.gz>

kyuu init [--non-interactive] [--host <id=user@host:port>] [--ssh-key <path>]
          [--github-user <user>] [--trusted-key <pubkey-or-fp>]
          [--ntfy-url <url>] [--discord-webhook <url>] [--slack-webhook <url>]
          [--telegram-token <tok> --telegram-chat <id>] [--github-token <tok>]
          [--llm-api-key <key>] [--llm-provider <auto|anthropic|openai|gemini|deepseek|openai_compatible|vllm|ollama|none>]
          [--external-view <none|shodan_internetdb|external_probe|both>] [--write-target-script <dir>]

kyuu audit [--only-new] [--notify] [--no-notify]
           [--export-jsonl <path>] [--export-sarif <path>]
           [--create-github-issue <id> --github-repo <owner/repo>]
           [--sync-linear] [--create-gitlab-issue <id> --gitlab-project <id>]
           [--create-jira-issue <id> --jira-project <key>] [--mitigation-draft <id>]

kyuu show <id> [--ai] [--json] [--accept --expires <dur|RFC3339>] [--allowlist [--expires <dur|RFC3339>]]
kyuu trap plan [--output-dir <dir>] [--callback-mode <cloudflare_worker|thinkst_canarytokens|direct_serve>] [--callback-url <url>]
kyuu trap test [--trap-id <id>] [--callback-url <url>]
kyuu egress [--output-dir <dir>] [--window <dur>] [--enable-rdap]
kyuu approve --ip <ip> --approver <id> [--action <managed_challenge|block>] [--ttl <dur>] [--submit-crowdsec]
kyuu chatops [--listen <addr>] [--slack-socket] [--discord-gateway]
kyuu ci [--repo <dir>] [--exclude <csv>] [--fail-on <CRITICAL|HIGH|MEDIUM>] [--export-sarif <path>] [--sbom <path>]
kyuu serve [--listen <addr>] [--interval <dur>] [--once] [--flush-recon] [--dashboard] [--dashboard-addr <addr>] [--chatops] [--auto-contain <observe|dry-run|auto>]
kyuu mcp [--listen <loopback-addr>]
kyuu tarpit [--listen <addr>] [--db <path>] [--daily-token-budget <int>] [--per-ip-rpm <int>]
kyuu ask "<query>" [--limit <n>] [--json]
kyuu version | kyuu help [topic]
```

</details>

<details>
<summary><strong>Supported infrastructure, cloud, IdP, LLM, and notification integrations</strong></summary>

- **Infrastructure & Cloud (read-only):** Linux (Debian/Ubuntu/Alpine/RHEL), Docker, Coolify, Dokploy, Portainer, K3s / Kubernetes (`PartialObjectMetadataList` for Secrets — values never read), Cloudflare (DNS/WAF exposure + opt-in expiring Managed Challenge), AWS, GCP, Hetzner, DigitalOcean, Vultr.
- **Identity & Orgs (read-only):** GitHub Org, GitLab Group, Google Workspace, Microsoft Entra ID, Okta.
- **Notifications & Ticketing:** ntfy, Telegram, Email (SMTP / Resend), Discord, Slack (Webhook + Socket Mode), Generic HMAC Webhook, Microsoft Teams Workflows (Adaptive Cards v1.4), PagerDuty (intrusion-only paging), Linear (auto-sync & auto-close), GitHub Issues, GitLab Issues, Jira Cloud, CrowdSec signal sharing.
- **Optional LLM Providers (`--no-llm` full parity):** Anthropic Claude, OpenAI, Google Gemini, DeepSeek, local Ollama, or any OpenAI-compatible/vLLM endpoint (`provider: auto` detects the provider from key format).
- **External View Modes (opt-in, default `none`):** Local socket/firewall inference by default; opt-in `shodan_internetdb`, self-hosted `external_probe`, or `both`.
- **Data Retention & Privacy:** 90-day automatic default retention (`storage.retention_days: 90`) for `trap_events`, `redaction_maps`, stale `facts`, and tarpit telemetry to support GDPR and local privacy compliance.

</details>

---

## Documentation and roadmap

| Document | Contents |
|---|---|
| [v0.4 Multi-Agent Defense & Cryptographic DFIR](docs/MULTI_AGENT_DFIR.md) | `kyuu defend`, L0→L1→L2 resolution, 6-agent blackboard, Ed25519 + STIX 2.1 evidence bags, and Forensic-Freeze-Before-Contain |
| [Architecture Specification](docs/ARCHITECTURE.md) | Pipeline diagram, Finding lifecycle, redaction & prompt-injection boundary, 6-law Zero Trust engine, egress, ChatOps, Dashboard, MCP, and tarpit isolation |
| [Plugin Developer Guide](docs/PLUGIN_GUIDE.md) | `<100 LoC` Go tutorials for `Collector`, `Notifier`, `Rule`, `RemediationTemplate`, and `TrapPlugin` |
| [Demo Lab Guide](demo/README.md) | Offline 3-host golden set, 15-person SaaS team fixture, and isolated Docker Compose lab |
| [Tarpit Deployment Guide](deploy/tarpit/README.md) | Isolated DMZ container, host firewall rules, daily LLM token caps, and retention |
| [Contributing Guide](CONTRIBUTING.md) | Style principles, `<100 LoC` plugin examples, DCO sign-off, and test commands |
| [Security Policy](SECURITY.md) | Vulnerability disclosure and reporting instructions |

| Release | Focus | Highlights |
|---|---|---|
| **v0.1** | Solo defender baseline | Single binary + SQLite + encrypted Vault + SHA-256 Audit Ledger; reachable N-days (OSV/KEV/EPSS + Top-5); orphan SSH keys & shadow accounts; Zero Trust (`ZT-01`, `ZT-02`, `ZT-06`); two-tier canaries; redacted optional LLM + `--no-llm`; `kyuu demo` |
| **v0.2** | Egress audit & lean teams | Egress analysis + `ufw`/`nftables` allowlist drafts; Cloudflare exposure + approved expiring Managed Challenge; WAF virtual-patch drafts; Slack/Discord ChatOps; Linear sync; GitHub/GitLab Org audit; CI gate + SARIF + SBOM + cosign; Web Dashboard; CrowdSec |
| **v0.3** | Multi-cloud, IdP & tarpit | Isolated experimental AI tarpit with token cap; AWS/Hetzner/DigitalOcean/Vultr/GCP & K3s/Kubernetes collectors; Workspace/Entra ID/Okta cross-audit; `ZT-05` static auth; read-only MCP server; Teams Workflows, PagerDuty, GitLab Issues, Jira Cloud |
| **v0.4** | Zero-config multi-agent DFIR | `kyuu defend <target>` (L0→L1→L2, zero config); 6-agent shared-blackboard orchestrator with monotonic auto-escalation; `kyuu forensics` Ed25519 + SHA-256 Merkle + STIX 2.1 evidence bags; Forensic-Freeze-Before-Contain auto-containment; Claude one-key auto-detect |

---

## Community & contributing

KYUU exposes five clean Go plugin interfaces (`Collector`, `Rule`, `Notifier`, `RemediationTemplate`, `TrapPlugin`) designed so adding a new collector or notifier takes under 100 lines of Go.

- Have a question or self-hosted setup to share? Open a thread in [GitHub Discussions](https://github.com/Link2theWorld/kyuu/discussions).
- Found a bug or want to request a collector/integration? File an [Issue](https://github.com/Link2theWorld/kyuu/issues).
- Want to contribute code? See [CONTRIBUTING.md](CONTRIBUTING.md) (`git commit -s` DCO sign-off; no CLA).

If KYUU helps harden your servers or homelab, consider starring the repository so other self-hosters and solo operators can discover it.

## License and governance

KYUU is licensed exclusively under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [LICENSE](LICENSE) for the full text.

- Self-hosting and internal operational use are free without feature restrictions and do not require open-sourcing your own application code. Modifying KYUU and offering it to others over a network requires sharing your modified KYUU source under AGPL-3.0.
- Contributions use the **Developer Certificate of Origin (DCO)** (`git commit -s`). Contributors retain copyright; there is no CLA and no proprietary dual-licensing.
