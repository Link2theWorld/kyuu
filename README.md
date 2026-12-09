<div align="center">

<img src="docs/brand/kyuu-mark.png" width="128" alt="KYUU logo">

# KYUU — open-source blue team framework for self-hosted servers

[![CI](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml/badge.svg)](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/Link2theWorld/kyuu)](go.mod)

</div>

**Open-source blue team framework for solo developers, site owners, homelab operators, and small teams without a dedicated security engineer.** Low-cost defense that forces attackers to pay far more.

KYUU audits self-managed Linux servers, VPS instances, and Docker hosts over read-only SSH. It ranks the N-day vulnerabilities that are actually reachable, finds orphan SSH keys and shadow accounts, scores pragmatic zero trust, drafts egress allowlists, and places canary traps next to weak paths. With a separate write identity, it blocks exposed AI service ports, out-of-band egress, and addresses that use internal decoys, and disables backdoored Open WebUI tools and LiteLLM keys; every action can be rolled back. Findings go to the tools you already use: Telegram, ntfy, Email, Discord, Slack, and GitHub Issues.

KYUU ships as a single static Go binary or a single non-root container, with embedded SQLite and no cluster dependencies. It covers self-hosted PaaS setups such as Coolify, Dokploy, and Portainer. From v0.2 it adds lean-team workflows (egress audit, Cloudflare, ChatOps, Linear, CI gates, Web Dashboard); from v0.3 it adds read-only multi-cloud, Kubernetes, and identity-provider cross-audits, a read-only MCP server, and an isolated experimental tarpit. Pure managed PaaS environments without host access (such as Vercel or Render) have no host to inspect and stay out of scope.

---

## Built from incident data and attacks on self-hosted AI infrastructure

KYUU is built on an analysis of public security incidents since 2024 and of attacks against self-hosted AI infrastructure (LLM gateways, chat UIs, model servers, MCP tooling) collected by the author's own sensors, including agent-like sources that are still being studied. Automated scanners find these services within minutes, and leaked credentials are tried within seconds, often from a different network than the one that found them. Each KYUU capability targets one step of that chain and makes it more expensive for the attacker. The experimental tarpit is aimed at automated and agent-like clients: it feeds them fake admin panels, endless pagination, and MFA loops, with a hard daily cap on LLM tokens.

## Why cost asymmetry

Automated scanners and AI penetration agents probe public infrastructure at near-zero marginal cost. Solo operators and small engineering teams rarely have the budget for commercial vulnerability platforms or the time to maintain multi-node ELK, Wazuh, and SIEM stacks.

Borrowing from cryptography, where encryption is cheap and brute-force recovery is expensive, KYUU applies an asymmetric filter to every capability: one hour of defender setup forces days of attacker effort, and low-cost decoys placed next to weak paths force intruders to slow down and verify every step.

| Capability | Defender effort | Cost imposed on the attacker |
|---|---|---|
| Exposure reduction | Run one audit and close or move exposed ports behind Tailscale or Cloudflare Tunnel | Automated sweeps lose direct entry points and must shift to higher-cost methods |
| Reachable N-day patching | Fix only the Top 5 reachable vulnerabilities | Public one-click exploit scripts fail against exposed services |
| Shadow account and key audit | Weekly automated diff against registered identities, Org members, and IdP status | Forgotten SSH keys, offboarded users, `NOPASSWD` sudoers, `docker`-group accounts, and stale cloud keys are removed |
| Pragmatic Zero Trust (6 laws) | Incremental hardening across six concrete laws | Compromising one container or host no longer grants lateral movement across everything |
| Egress allowlist | One reviewed `ufw` or `nftables` outbound allowlist | Reverse shells, miners, and data exfiltration must first bypass the outbound allowlist |
| Two-tier canary traps | Deploy fake `.env` files, runbooks, and reverse-proxy decoy routes | Every post-exploitation action risks immediate high-confidence detection |
| Tarpit honeypot (experimental) | One isolated container with a hard daily token budget | Automated agents spend time and tokens on fake endpoints |

### Explicit non-goals

- Not an enterprise SIEM or SOAR platform
- Not a compliance checklist or report generator
- Zero cluster dependencies (no Elasticsearch, Kafka, or Neo4j)
- Strictly no active counter-attack or hack-back logic

---

## Instant tryout (`kyuu demo`)

Build the static single binary (requires Go 1.27.4 or later, pure-Go SQLite with `CGO_ENABLED=0`):

```sh
CGO_ENABLED=0 go build -trimpath -o ./bin/kyuu ./cmd/kyuu
```

### Personal blue team (`kyuu demo`)

Evaluate KYUU against the built-in 3-host golden target lab (`host-01`, `host-02`, `host-03`) without connecting production servers or running a Docker daemon:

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

### Small SaaS team (`kyuu demo --team`)

`kyuu demo --team` runs the 15-person SaaS team scenario from `demo/team_fixtures/` (Hetzner + AWS + Cloudflare + Docker / Coolify + K3s + GitHub Org + Google Workspace). The same deterministic pipeline evaluates every v0.2 and v0.3 source offline:

```sh
./bin/kyuu demo --team --no-llm
```

The team scenario surfaces:

- An AWS IAM access key older than 180 days on a privileged user (`cloud.iam_stale_access_key`, `ZT-01`).
- A Google Workspace user marked offboarded whose SSH public key is still present in a host `authorized_keys` file (`identity.offboarded_user_active_credential`).
- A GitHub Org admin with 2FA disabled (`org.admin_2fa_disabled`, `ZT-03`).
- A privileged pod in the K3s cluster (`k8s.privileged_pod`, `ZT-06`).
- A business container with 14 long-lived connections to a bare public IP within 24 hours (`egress.bare_public_ip_connection`), plus a generated `ufw` and `nftables` outbound allowlist draft with rollback scripts.
- A Zero Trust summary with all six laws assessed (`<score>/100 · 6/6`).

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

Or install with Go:

```sh
CGO_ENABLED=0 go install github.com/Link2theWorld/kyuu/cmd/kyuu@latest
```

Or build the single non-root distroless container image:

```sh
docker build -t kyuu:v0.4.0 .
```

### Step 2: Initialize configuration and encrypted vault (1–3 min)

Generate a dedicated read-only SSH keypair for KYUU collection and run `kyuu init`:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/kyuu_ro_ed25519 -N "" -C "kyuu-control"
export KYUU_PASSPHRASE="replace-with-strong-master-passphrase"
./bin/kyuu init
```

The interactive wizard prompts for target hosts, trusted GitHub usernames or SSH public key fingerprints, notification channels (ntfy, Telegram, Email, Discord, Slack), optional LLM settings (one API key for Claude, OpenAI, Gemini, or DeepSeek, local Ollama, or `--no-llm`), and optional external reachability verification.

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

All credentials (SSH private keys, webhook URLs, bot tokens, cloud and IdP API tokens, and LLM API keys) are encrypted with Argon2id + AES-256-GCM inside `.kyuu/vault.enc` (`0600`). `kyuu.yaml` stores only vault key references, never plaintext secrets.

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

To let KYUU block on this host, add `--enforce --enforce-pubkey "<write key>"`; see [Direct blocking](#direct-blocking-v04).

If collecting Docker runtime metadata over SSH, forward or expose the loopback `docker-socket-proxy` endpoint only over an authenticated tunnel or localhost port forward (`http://127.0.0.1:2375`).

### Step 3b: Onboard Windows hosts (v0.4)

Windows Server 2019 or later and Windows 10 or 11 with OpenSSH Server. Domain controllers are not supported. The collector runs in Windows PowerShell 5.1 and only reads. In an elevated PowerShell on the host:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\kyuu-target-init.ps1 -Access Standard -Transport ForceCommand -PublicKey "ssh-ed25519 AAAA... kyuu-control"
```

| Option | Effect |
|---|---|
| `-Access Standard` | Regular user. Not collected: other users' process owners and profiles, scheduled tasks hidden from non-administrators, SMB server settings, WinRM service settings, Defender exclusions |
| `-Access Administrator` | Member of Administrators. Complete collection; the key carries administrator rights |
| `-Transport Stream` | KYUU sends the collector over stdin on each run; the key can run any command as `kyuu-ro` |
| `-Transport ForceCommand` | sshd runs only the installed collector; run the script again after updating KYUU |

Both options are required. `-WhatIf` lists the changes without making them. The script creates `kyuu-ro` with a random password that is never shown, adds a `Match User kyuu-ro` block to `sshd_config` (checked with `sshd -t`, original kept as `sshd_config.kyuu-backup`), and prints the host key and a `kyuu.yaml` entry. `kyuu init --write-target-script <dir>` exports both PowerShell scripts.

Set `platform: windows` on the target, or leave it empty to detect Windows from the SSH server banner. Offline tryout: `kyuu init --fixture-dir demo/windows_fixtures/win-01 --non-interactive && kyuu audit --no-llm`.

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

When the decoys span several hosts, each host gets its own `./trap-bundles/latest/<target-id>/` with its `deploy.sh`, `rollback.sh`, `diff.patch`, and `files/`; `manifest.json` stays at the top level.

Windows hosts get `deploy.ps1` and `rollback.ps1` (Windows PowerShell 5.1) in place of `deploy.sh` and `rollback.sh`.

KYUU holds zero write credentials on your hosts. Review the generated decoy files, unified diff preview, `deploy.sh`, and `rollback.sh` inside `./trap-bundles/latest`, execute `deploy.sh` on the target host (or commit the files to your infrastructure repository), and run an authenticated end-to-end callback self-test:

```sh
./bin/kyuu trap test --callback-url "https://kyuu-canary.example.workers.dev"
```

Self-test events are signed with HMAC-SHA256 and recorded as `self_test`, so they never produce intrusion alerts or recon digest entries.

### Step 6: Run continuous monitoring (`kyuu serve`)

Start the background service to run scheduled delta audits (`--only-new`), ingest canary callbacks in real time, publish daily external recon digests, revoke expired Cloudflare challenges, and prune aged records past the retention window:

```sh
./bin/kyuu serve --listen 127.0.0.1:8787 --interval 15m
```

A scheduled audit that cannot collect a source logs `KYUU serve · source failed · <source> · <error>` and the service keeps running. `kyuu serve --once` exits `1` after such a cycle.

Add `--dashboard` to mount the Web Dashboard and `--chatops` to start configured Slack and Discord bots in the same process (see [Team workflows](#team-workflows-v02)).

---

## Capabilities by module

Every module produces findings through deterministic rules. Optional LLM prose is added after ranking and never changes which findings exist or their order.

### Module 1: Reachable N-day exposure

- Offline OSV (including Debian, Ubuntu, and Alpine security data for backported fixes), CISA KEV, and FIRST EPSS matching with `dpkg`, `apk`, `rpm`, and SemVer comparators.
- Deterministic reachability ladder from socket binds, Docker port maps, host firewall rules, reverse-proxy routes, Tailscale / WireGuard / Cloudflare Tunnel interfaces, optional external view, Cloudflare proxy status (v0.2), and cloud security groups (v0.3).
- Top 5 push cap, with every KEV and publicly reachable finding always pushed.
- `kyuu intel sync` refreshes the bundled intelligence into `.kyuu/intel`: the CISA KEV catalog, OSV advisories for self-hosted AI packages (LiteLLM, Open WebUI, vLLM, Ollama, MCP Inspector), and FIRST EPSS scores for CVEs already known locally. `--inventory` adds the packages found by local scans to the OSV query and sends that package list to the OSV API. Audit summaries show `Intel <n> d old` once intelligence is older than 7 days; `kyuu intel status` shows each feed.
- Versions of self-hosted AI services come from container image tags (`ghcr.io/berriai/litellm:main-v1.55.3`) and, at L0, from the LiteLLM version header or the opt-in `--enable-version-probe` requests.
- Temporary virtual-patch drafts (v0.2): `kyuu audit --mitigation-draft <id>` renders a Caddy, Nginx, or Cloudflare WAF rule draft from template `NDAY-03/temporary-virtual-patch` for services that cannot be upgraded yet. Drafts are reviewed and applied by a human.

### Module 2: Shadow accounts, static credentials, and identity cross-audit

- Host accounts, `sudoers`, `docker` group, accumulated login history, orphan SSH keys, and static credential metadata (type, location, SHA-256 fingerprint, age; never the value).
- Credential files of AI tools and cloud CLIs (`secrets.credential_file`): Claude Code, Codex, MCP client configs (Cursor, VS Code, Claude Desktop, Windsurf), gcloud, AWS, Azure, OCI, kubeconfig (including k3s), `~/.git-credentials`, and unencrypted SSH keys. LiteLLM-style gateway `config.yaml` files are checked for a plaintext or default master key and provider keys (`secrets.llm_gateway_key`); `os.environ/...` counts as a reference. Key names, file mode, owner, age, and a fingerprint are computed on the host. A file that is world-readable or readable by an internet-facing AI service ranks higher. Hosts onboarded earlier need `kyuu-target-init.sh` re-run to install the updated collector.
- A key counts as orphaned only against a trust baseline (`--github-user`, `--trusted-key`, or Org import). Without one, keys are reported once per host as unverified. Removal commands match keys by SHA-256 fingerprint, never by comment.
- GitHub Org and GitLab Group audit (v0.2): members, admin 2FA, outside collaborators, read-write deploy keys, and automatic trusted-key import from active Org members.
- Identity providers (v0.3): Google Workspace, Microsoft Entra ID, and Okta suspended or offboarded users and privileged MFA status.
- Active Directory (v0.4, `ad.domains`): privileged groups, stale and weak privileged accounts, Kerberoastable and AS-REP roastable accounts, unconstrained delegation, krbtgt password age, machine account quota, LAPS coverage, password policy, DES-only Kerberos, Protected Users, and disabled AD accounts that still hold SSH keys on hosts. Read-only LDAP with a regular domain user: bind and search only. `kyuu ad check` tests the connection and bind.
- Cross-source correlation (v0.3): an offboarded IdP or Org identity that still owns a host SSH key, an active cloud IAM user, or an active access key becomes one finding with the full path (`identity.offboarded_user_active_credential`).

### Module 3: Egress audit (v0.2)

`kyuu egress` reads outbound policy and connection state without changing it:

- Outbound policy from `iptables`, `nftables`, `ufw`, Docker networks, and cloud security groups (v0.3), flagging core hosts with `0.0.0.0/0 Any` egress (`egress.allow_all_outbound`).
- Active connections and DNS from `ss` / `conntrack` snapshots or existing DNS / proxy logs over a configurable window (default `24h`).
- Anomalies: business containers connecting to bare public IPs (`egress.bare_public_ip_connection`), long-lived connections (`egress.suspicious_long_connection`), and unauthorized external endpoints (`egress.unauthorized_external_endpoint`). A script or binary fetched from a bare IP on a non-standard port is CRITICAL, for host processes too.
- Out-of-band capture services (`egress.oob_service_endpoint`): request bins, OAST domains, quick tunnels and DNS logs such as `webhook.site`, `*.trycloudflare.com` and `oast.fun`, seen in connection, DNS or proxy logs. HIGH; MEDIUM on hosts marked non-core. Callback labels that can carry data are not shown. The list is versioned data in [internal/egress/data/oob_services.yaml](internal/egress/data/oob_services.yaml); `egress.oob_services.extra` adds entries and `egress.oob_services.exempt` removes domains.
- Newly registered domain checks (`egress.newly_registered_domain`) query an external RDAP registry and stay off unless `--enable-rdap` is set: `RDAP domain age · disabled by default · queries external registry · sends domain`.
- Minimal outbound allowlist drafts: readable `ufw` and `nftables` scripts derived from observed legitimate dependencies (package mirrors, Docker Hub, payment and messaging callbacks), each paired with a rollback script and logged to the Audit Ledger. Out-of-band capture services are never allowed, including configured webhooks, unless exempted.

```sh
./bin/kyuu egress --output-dir ./egress-allowlist --window 72h
```

### Module 4: Pragmatic Zero Trust (6 laws)

The score is computed only over assessed laws and always shown with coverage. Laws without data display `Not assessed` and are excluded from the denominator.

| Law | Name | What is checked | Assessed from |
|---|---|---|---|
| `ZT-01` | Static passwords and long-lived keys | Host and repo plaintext secrets; AI tool, cloud CLI, and LLM gateway credential files; cloud IAM access key age over 90 days; STS / OIDC short-lived federation | v0.1 partial, v0.3 full |
| `ZT-02` | Public management plane | SSH, databases, admin panels, and self-hosted AI services (LLM gateways, chat UIs, model servers, MCP Inspector) exposed on hosts, Cloudflare DNS records, cloud security groups, and Kubernetes services | v0.1 |
| `ZT-03` | Privileged account MFA | GitHub / GitLab Org admins (v0.2); cloud console and Workspace / Entra ID / Okta privileged users (v0.3) | v0.2 partial, v0.3 full |
| `ZT-04` | East-west default trust | Opt-in TCP handshake from an edge or test node to internal databases and APIs. Zero bytes sent, zero authentication attempted. Off unless enabled | v0.2 |
| `ZT-05` | Session and endpoint authentication | Static inspection of proxy and Ingress routes for auth and rate-limit middleware, and JWT / API key expiry settings. Sends zero requests to endpoints | v0.3 |
| `ZT-06` | Container and runtime least privilege | Docker containers and Kubernetes pods running as root, privileged, with `docker.sock` or sensitive host mounts, or dangerous capabilities | v0.1 |

On Windows hosts, ZT-02 also covers RDP, WinRM, and SMB reachable from the internet and firewall profiles that are off; ZT-05 covers RDP without Network Level Authentication and SMBv1; ZT-06 covers Defender real-time protection that is off and services or scheduled tasks that run user-writable programs. A Windows host that did not collect every section a law reads is left out of that law, and its summary says how many hosts were partially collected.

ZT-02 also reads a few settings of self-hosted AI services from container environments: Open WebUI `ENABLE_SIGNUP`, `DEFAULT_USER_ROLE` and `WEBUI_AUTH`, LiteLLM `STORE_MODEL_IN_DB` and admin UI SSO, and MCP Inspector `DANGEROUSLY_OMIT_AUTH`. Only the normalized setting is stored, never the value of any other variable. MCP Inspector and Ollama listeners reachable from a private network are reported as well, since neither has auth of its own by default.

A network probe alone (`kyuu defend <ip>` without host access) assesses ZT-02 only; ZT-01 and ZT-06 need a host inspection, and ZT-06 also needs a container inventory.

The 3-host personal demo reports `55/100 · 3/6`. The team demo assesses all six laws (`<score>/100 · 6/6`).

### Module 5: Canaries, approved blocks, and tarpit

- Two-tier canaries (v0.1): see [Two-tier canaries](#two-tier-canaries-legal-boundaries-and-data-retention).
- Approved Cloudflare challenge (v0.2): see [Cloudflare](#cloudflare-v02).
- Direct blocking (v0.4): see [Direct blocking](#direct-blocking-v04).
- CrowdSec signal (v0.2, optional): `kyuu approve --submit-crowdsec` shares the source IP of a confirmed internal decoy trigger with CrowdSec under scenario `kyuu/internal-canary-trigger`. Off by default; non-intrusion events are rejected.
- Experimental AI tarpit (v0.3): see [Experimental AI tarpit](#experimental-ai-tarpit-v03).

### Module 6: LLM boundary and local redaction

- Structured facts only, category-preserving placeholders (`IP_PUB_01`, `HOST_01`, `USER_01`, `PATH_01`), and encrypted local restore.
- Strict JSON schema output, template allowlist, untrusted-data delimiters, and `--no-llm` parity.
- `kyuu ask` translates natural-language queries into read-only filters.
- Providers: Claude through the Anthropic API, OpenAI, Gemini, DeepSeek, any OpenAI-compatible endpoint such as vLLM, and local Ollama. With `provider: auto`, KYUU reads the provider from the API key format and sends the key only to that provider. `base_url` and `model` override the defaults (`claude-opus-5-5`, `gpt-4o-mini`, `gemini-flash-latest`, `deepseek-chat`).

---

## Infrastructure and identity sources (v0.2, v0.3)

All sources use read-only API tokens stored in the vault. KYUU never calls write endpoints on these platforms, with the single opt-in Cloudflare exception described below.

| Source | Collector ID | Collected facts | Version |
|---|---|---|---|
| Cloudflare | `cloudflare.exposure` | DNS records, proxy status, origin IP exposure, SSL mode, WAF state | v0.2 |
| GitHub Org | `cloud.github_org` | Members, roles, 2FA, outside collaborators, deploy keys, member SSH keys | v0.2 |
| GitLab Group | `cloud.gitlab_group` | Members, roles, 2FA, deploy keys, member SSH keys | v0.2 |
| AWS | `cloud.aws` | Security group rules, public IPs, IAM users, access key age, MFA, OIDC federation | v0.3 |
| Hetzner, DigitalOcean, Vultr | `cloud.hetzner`, `cloud.digitalocean`, `cloud.vultr` | Firewall rules and public IPs | v0.3 |
| GCP | `cloud.gcp` | Firewall rules, public IPs, service account key age, workload identity federation | v0.3 |
| Google Workspace | `idp.google_workspace` | User status, offboarding, admin role, 2-Step Verification, SSH fingerprints | v0.3 |
| Microsoft Entra ID | `idp.entra_id` | User status, privileged roles, MFA registration | v0.3 |
| Okta | `idp.okta` | User status, admin roles, MFA factors | v0.3 |
| K3s / Kubernetes | `k8s.cluster` | Pods, workloads, services, Ingress auth annotations, ClusterRoleBindings, Secret metadata only | v0.3 |

The Kubernetes collector uses a read-only ServiceAccount and requests Secrets as `PartialObjectMetadataList`, so Secret values never reach KYUU.

### Cloudflare (v0.2)

- **Read-only exposure:** a read-only token lists DNS records and zone security settings. Unproxied `A` / `AAAA` records expose the origin IP; TXT record values are omitted before storage.
- **Approved Managed Challenge:** off by default. It requires a separate minimal-privilege WAF token (distinct from the read-only token), an approver allowlist, and a valid public source IP. The default action is `managed_challenge` with a 7-day expiry. Request, approval, and execution entries are appended to the Audit Ledger before the Cloudflare API is called, and `kyuu serve` revokes expired rules. [Direct blocking](#direct-blocking-v04) applies `block` rules through the same gate under the approver `kyuu:enforcement`.

```sh
./bin/kyuu approve --ip 198.51.100.23 --approver U024BE7LH
./bin/kyuu approve --ip 198.51.100.23 --approver U024BE7LH --action block --ttl 24h --submit-crowdsec
```

---

## Direct blocking (v0.4)

`kyuu serve` turns findings and decoy events into blocking actions. A deterministic classifier decides each one: execute, ask, or refuse. Operator rules override the defaults, deny rules always win, and no rule overrides the anti-lockout guard.

| Action | Trigger | Executes without approval when |
|---|---|---|
| `restrict_service_port` | Self-hosted AI service reachable from the internet | HIGH or above, and the service has no auth by default (Ollama, MCP Inspector) or auth is off |
| `block_oob_egress` | A host reached an out-of-band capture service | HIGH or above, unless the host is marked sandbox, ephemeral, or non-core |
| `block_source` | An internal decoy was used | One verified address outside private, CGNAT, Cloudflare, and crawler ranges |
| `disable_chat_ui_item`, `block_gateway_key` | Backdoored Open WebUI tool or function, LiteLLM key minted by an unlisted creator | CRITICAL and reversible |

Other actions wait 24 hours for approval. External decoy hits, self-tests, and public secret scanners never produce an action.

The anti-lockout guard never blocks SSH ports, the KYUU host, target addresses, `allow_cidrs`, loopback, link-local, or multicast ranges, refuses networks wider than IPv4 /8 or IPv6 /32, and never cuts off `cloudflare.com` or `cfargotunnel.com`. The host script checks SSH ports, protected ranges, network width, and the address of its own SSH session again.

Firewall rules expire after `default_ttl` (24h) and are renewed while the finding remains. Each action is written to the Audit Ledger before it runs, and a failed step rolls back the steps already applied.

### Write channel

Create the write key on the KYUU host and store it in the vault:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/kyuu_enforce_ed25519 -N "" -C "kyuu-enforce"
./bin/kyuu vault set web_01_enforce_key < ~/.ssh/kyuu_enforce_ed25519
```

Then run the onboarding script on each target with `--enforce`:

```sh
sudo sh ./scripts/kyuu-target-init.sh \
  --pubkey "$(cat ~/.ssh/kyuu_ro_ed25519.pub)" \
  --enforce --enforce-pubkey "$(cat ~/.ssh/kyuu_enforce_ed25519.pub)"
```

The `kyuu-enforce` account has its own key, a root-owned forced command, and a sudoers entry that allows only `/usr/local/sbin/kyuu-enforce` as root without arguments. That script reads one typed request on stdin and changes only the `KYUU-IN`, `KYUU-OUT`, and `KYUU-FWD` chains. Set `enforce_key_vault_ref: web_01_enforce_key` on the target in `kyuu.yaml`; targets without it get `contain.sh` and `rollback.sh` drafts. Requires `iptables` (legacy or nft backend) with the `string`, `time`, and `conntrack` matches. Windows hosts get no host-level actions; a decoy used there is blocked at the Cloudflare edge only.

Open WebUI and LiteLLM actions use the admin keys in `enforcement.ai_apps`. Open WebUI backups are sealed with the vault key under `.kyuu/enforcement/backups`.

```yaml
enforcement:
  mode: auto            # auto, observe, dry_run
  rules:
    ask: ["block_source(*)"]
    deny: ["restrict_service_port(open-webui@gpu-01)"]
  allow_cidrs: ["198.51.100.0/24"]
  ai_apps:
    - {id: chat, type: open_webui, target_id: gpu-01, base_url: "https://chat.example.com", api_key_vault_ref: owui_admin}
```

```sh
./bin/kyuu enforce status
./bin/kyuu enforce list --pending
./bin/kyuu enforce approve enf_0123456789ab
./bin/kyuu enforce rollback enf_0123456789ab
./bin/kyuu enforce off      # observe mode, roll back every action, remove the KYUU chains
./bin/kyuu enforce on
```

Out-of-band blocking matches DNS queries on port 53, the TLS server name on port 443, and the HTTP `Host` header on port 80. QUIC, DNS over HTTPS or TLS, Encrypted Client Hello, and other ports are not matched. Hosts with `nftables` but no `iptables` command are not supported.

---

## Team workflows (v0.2)

### ChatOps

`kyuu chatops` (or `kyuu serve --chatops`) runs interactive bots that connect outbound, so no public callback URL is required:

- **Slack App (Socket Mode):** finding cards with `Create GitHub issue`, `Sync to Linear`, and `Allowlist` buttons; intrusion cards add `Approve Cloudflare block`.
- **Discord Bot (Gateway):** `/kyuu status` and `/kyuu trap`.
- **Request verification:** Slack HTTP payloads are verified with HMAC-SHA256 (`X-Slack-Signature`) and a 5-minute replay window; Discord interactions are verified with Ed25519 (`X-Signature-Ed25519`).
- **Approver allowlist and ledger:** every interactive mutation is checked against the approver allowlist and recorded in the Audit Ledger (approved or rejected) before it executes.

```sh
./bin/kyuu chatops --slack-socket --discord-gateway
```

### Issue tracking

- **Linear:** `kyuu audit --sync-linear` creates issues for active pushed findings with priority Urgent (`INTRUSION`, `CRITICAL`, KEV) or High (`HIGH`) and labels `security` and `zero-trust`. When a later audit marks a finding `fixed`, the matching issue (by fingerprint) moves to Done.
- **GitHub Issues:** `kyuu audit --create-github-issue <id> --github-repo <owner/repo>`.
- **GitLab Issues (v0.3):** `kyuu audit --create-gitlab-issue <id> --gitlab-project <id>`.
- **Jira Cloud (v0.3):** `kyuu audit --create-jira-issue <id> --jira-project <key>`.

All ticket bodies contain sanitized evidence and deterministic remediation commands only.

### CI gate, SBOM, and release signing

`kyuu ci` runs the same deterministic rules before merge and exits non-zero when a finding at or above `--fail-on` (default `HIGH`) is newly introduced:

- Plaintext long-lived secrets (`ci.plaintext_secret`)
- KEV and high-severity dependency vulnerabilities (`ci.vulnerable_dependency`)
- Privileged, root, `docker.sock`, sensitive-mount, and dangerous-capability containers in Dockerfile, Compose, and Kubernetes manifests (`ci.container_*`, `ci.k8s_host_namespace`)

```sh
./bin/kyuu ci --repo . --exclude demo,testdata --fail-on HIGH --export-sarif kyuu-ci.sarif
./bin/kyuu ci --sbom kyuu.cdx.json
```

Ready-made integrations: [.github/workflows/kyuu-ci.yml](.github/workflows/kyuu-ci.yml), the composite [action.yml](action.yml), and [ci/gitlab-ci.kyuu.yml](ci/gitlab-ci.kyuu.yml). Release binaries ship with a CycloneDX 1.5 SBOM, `SHA256SUMS`, and cosign signatures ([.github/workflows/release.yml](.github/workflows/release.yml)).

### Web Dashboard

`kyuu serve --dashboard` mounts a read-only Web Dashboard with the Myntra design tokens (light `#F5ECED`, dark `#161213`, accent `#B83A73`):

- Overview with the 6-segment Zero Trust bar, pinned `INTRUSION` cards, ranked findings, traps, and the recon digest.
- Finding detail at `/findings/<id>` with the deterministic fix block and folded `AI` prose shown as plain text without a copy button.
- All assets embedded in the binary; no external fonts, scripts, or CDNs.
- `GET` and `HEAD` only. Strict CSP (`default-src 'none'; script-src 'self'`), `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
- Without a configured token, only direct loopback connections are served. With a token (from the vault), requests need `Authorization: Bearer <token>` or the `HttpOnly`, `SameSite=Strict` session cookie.

```sh
./bin/kyuu serve --dashboard --dashboard-addr 127.0.0.1:8788
```

When `minimal_detail` is on, chat cards link to `kyuu show <id>` or the dashboard `/findings/<id>` instead of carrying host details.

---

## Read-only MCP server (v0.3)

`kyuu mcp` exposes KYUU's read-only queries as Model Context Protocol tools over `stdio` JSON-RPC 2.0 (or a loopback HTTP listener with `--listen`). It has no write, approval, trap-deployment, or scan tools.

| Tool | Returns |
|---|---|
| `kyuu_list_findings` | Ranked findings with filters |
| `kyuu_get_finding` | One finding by ID |
| `kyuu_zero_trust_score` | 6-law breakdown with coverage |
| `kyuu_trap_status` | Issued decoys and recent triggers (defanged) |
| `kyuu_recon_digest` | Daily recon statistics by ASN |
| `kyuu_egress_summary` | Outbound posture per host |
| `kyuu_ask` | Read-only natural-language query |

Every response passes the same redaction as LLM prompts: hosts, users, IPs, domains, and paths become `HOST_XX`, `USER_XX`, `IP_*`, `DOMAIN_XX`, and `PATH_XX`; secret values never appear.

Claude Code:

```sh
claude mcp add kyuu -- kyuu mcp --config /home/ops/kyuu/kyuu.yaml --no-llm
```

Cursor (`.cursor/mcp.json`) and Gemini CLI (`~/.gemini/settings.json`) use the same `mcpServers` shape:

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

## Experimental AI tarpit (v0.3)

`kyuu tarpit` is a standalone passive HTTP honeypot that serves fake errors, fake admin panels, endless paginated APIs, and MFA loops to automated scanners and AI agents. Agent detection is experimental.

- **Isolation:** runs only in its own container from [deploy/tarpit/docker-compose.isolated.yml](deploy/tarpit/docker-compose.isolated.yml) (UID `65532`, read-only root filesystem, all capabilities dropped, dedicated `/29` DMZ bridge, no `docker.sock`, no host mounts, no vault). A startup preflight refuses to run as root, with a container runtime socket, without `KYUU_TARPIT_ISOLATED=1`, or with lateral routes or mesh interfaces visible.
- **Cost cap:** templates and a 512-entry response cache answer first at zero token cost. Optional LLM synthesis is limited per source IP and by a hard daily token budget (default `20000`); when either limit is reached the tarpit falls back to static templates.
- **Strictly no hack-back:** the tarpit only answers inbound requests. It makes zero outbound probes, callbacks, or scans.
- **Retention:** sanitized telemetry (credential headers hashed, payloads truncated and escaped) is kept 90 days by default and pruned automatically.
- **Signals:** besides per-source cadence, the detector flags crawler User-Agent rotation from one source (`crawler_ua_rotation`), one deep path or decoy token replayed from 10 or more networks (IPv4 /24, IPv6 /48) within 5 minutes (`distributed_replay`), and probes of LLM gateway and model-server APIs (`ai_api_discovery`). `KYUU_TARPIT_CRAWLER_RANGES` loads local crawler IP range files to check claimed crawler identities; nothing is downloaded and no reverse DNS is queried. `KYUU_TARPIT_REPLAY_MIN_NETWORKS` and `KYUU_TARPIT_REPLAY_WINDOW` tune replay detection.

```sh
docker compose -f deploy/tarpit/docker-compose.isolated.yml up -d
```

Apply the host firewall rules in [deploy/tarpit/README.md](deploy/tarpit/README.md) before starting the container.

---

## Six design red lines

1. **Zero heavy dependencies (SQLite-only):** State lives in embedded pure-Go SQLite (`modernc.org/sqlite`) with WAL mode enabled. No Elasticsearch, Kafka, or Neo4j clusters are required. Control-plane daemon memory stays under 150 MB and scan peak memory stays under 512 MB (excluding optional local LLM processes such as Ollama).
2. **Deterministic-first, optional LLM (`--no-llm` parity):** Discovery, distro-backport vulnerability matching, reachability grading, Zero Trust scoring, and Top-5 ranking are executed purely by deterministic rules. Passing `--no-llm` yields the exact same findings, fingerprints, remediation commands, and push order, substituting template prose for LLM explanations.
3. **Read-only collection, separate write identity:** Collection uses only restricted read-only credentials. Writes go only through the `kyuu-enforce` identity the operator installs on each target, the opt-in Cloudflare WAF token, and the admin keys in `enforcement.ai_apps`. Every write has a rollback, firewall rules expire, and each action is appended to the SHA-256 hash-chain Audit Ledger (`.kyuu/audit_ledger.jsonl`) before it runs. Remediation commands, egress allowlists, account lockdowns, and canary deployment bundles remain human-reviewed command blocks, diffs, or scripts.
4. **Raw data stays local:** External LLMs and MCP clients never receive raw files, full configuration bodies, or raw logs, and plaintext secret values are never stored in SQLite, emitted in reports, or sent out. Outbound content passes through two-layer minimization using category-preserving semantic placeholders (`IP_PUB_01`, `IP_PRIV_01`, `IP_CF_01`, `IP_LOOPBACK`, `HOST_01`, `DOMAIN_01`, `USER_01`, `PATH_01`), with encrypted mappings restored locally. Optional `minimal_detail` notification mode omits hostnames, IPs, and file paths from third-party chat platforms.
5. **Collected data treated as untrusted:** Log entries, `User-Agent` strings, canary and tarpit HTTP payloads, container labels, Kubernetes annotations, and repository contents may be controlled by an attacker. Untrusted inputs are truncated, escaped, wrapped inside explicit non-instruction delimiters, validated against strict JSON schemas, and prevented from altering severity, ranking, or deterministic remediation commands.
6. **Parasitic workflow integration:** Findings and alerts flow directly into the chat, on-call, ticketing, and export tools a team already uses rather than requiring operators to check a separate console every day.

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
kyuu demo [--work-dir <dir>] [--simulate-intrusion] [--team] [--docker]

kyuu init [--non-interactive]
          [--host <id=user@host:port>] [--ssh-key <path>] [--fixture-dir <dir>] [--local-root <dir>]
          [--github-user <user>] [--trusted-key <pubkey-or-fp>]
          [--ntfy-url <url>] [--ntfy-token <tok>] [--discord-webhook <url>] [--slack-webhook <url>]
          [--telegram-token <tok>] [--telegram-chat <id>] [--github-token <tok>]
          [--llm-api-key <key>] [--llm-provider <auto|anthropic|openai|gemini|deepseek|openai_compatible|vllm|ollama|none>]
          [--llm-url <url>] [--llm-model <model>]
          [--external-view <none|shodan_internetdb|external_probe|both>]
          [--probe-endpoint <url>] [--write-target-script <dir>]

kyuu audit [--only-new] [--notify] [--no-notify]
           [--export-jsonl <path>] [--export-sarif <path>]
           [--create-github-issue <id> --github-repo <owner/repo>]
           [--sync-linear]
           [--create-gitlab-issue <id> --gitlab-project <id>]
           [--create-jira-issue <id> --jira-project <key>]
           [--mitigation-draft <id>]

kyuu show <id> [--ai] [--json]
               [--accept --expires <dur|RFC3339>] [--allowlist [--expires <dur|RFC3339>]]

kyuu trap plan [--output-dir <dir>]
               [--callback-mode <cloudflare_worker|thinkst_canarytokens|direct_serve|protocol_listener>]
               [--callback-url <url>]

kyuu trap test [--trap-id <id>] [--callback-url <url>]

kyuu trap listen [--postgres <addr|off>] [--smtp <addr|off>] [--max-conns <n>] [--daily-bytes <n>]

kyuu egress [--output-dir <dir>] [--window <dur>] [--enable-rdap]

kyuu approve --ip <ip> --approver <id> [--action <managed_challenge|block>] [--ttl <dur>] [--submit-crowdsec]

kyuu chatops [--listen <addr>] [--slack-socket] [--discord-gateway]

kyuu enforce status | list [--pending|--active] [--limit <n>] | approve <id> | deny <id> | rollback <id> | off | on [--json]

kyuu ci [--repo <dir>] [--exclude <csv>] [--fail-on <CRITICAL|HIGH|MEDIUM>] [--export-sarif <path>] [--sbom <path>]

kyuu serve [--listen <addr>] [--interval <dur>] [--once] [--flush-recon]
           [--dashboard] [--dashboard-addr <addr>] [--chatops]

kyuu mcp [--listen <loopback-addr>]

kyuu ad check [--domain <id>]

kyuu vault set <key> | list | delete <key>

kyuu tarpit [--listen <addr>] [--db <path>] [--daily-token-budget <int>] [--per-ip-rpm <int>]

kyuu ask "<query>" [--limit <n>] [--json]

kyuu intel sync [--inventory] [--osv-api <url>] [--kev-url <url>] [--epss-api <url>]
kyuu intel status

kyuu version
kyuu help [topic]
```

| Subcommand | Defaults |
|---|---|
| `kyuu egress` | `--window 24h`, RDAP off |
| `kyuu approve` | `--action managed_challenge`, `--ttl 168h` (7 days); disabled until a separate WAF token and approver allowlist are configured |
| `kyuu ci` | `--repo .`, `--exclude demo,testdata`, `--fail-on HIGH` |
| `kyuu mcp` | `stdio` transport; `--listen` accepts loopback addresses only |
| `kyuu tarpit` | `--listen 0.0.0.0:8090`, `--daily-token-budget 20000`, `--per-ip-rpm 30`; refuses to start outside the isolated container |
| `kyuu trap listen` | `--postgres 127.0.0.1:5432`, `--smtp 127.0.0.1:2525`, `--max-conns 32`, `--daily-bytes 8388608` |

`kyuu audit` exits `0` on success, `1` on an operational error, and `2` on a usage error. When an SSH target, an AD domain, or another configured source cannot be collected, the audit still stores and notifies the findings from the other sources, prints `Source failed · <source> · <error>`, leaves the status of findings that depend on the failed source unchanged, and exits `1`. Configuration, Vault, store, and ledger errors stop the audit.

`kyuu ask` translates natural-language search queries (for example `kyuu ask "Find stale SSH keys and any public databases"`) into read-only structured filters over stored findings and never executes write operations.

### Configuration sections (`kyuu.yaml`)

All v0.2 and v0.3 sections are optional (`omitempty`) and preserve full backward compatibility with v0.1 configuration files. Secrets and tokens always use `*_vault_ref` names resolved from `.kyuu/vault.enc`; store them with `kyuu vault set <key>`, which reads the value from stdin or a hidden prompt.

| Section | Version | Key fields |
|---|---|---|
| `targets` | v0.1 | `id`, `type` (`ssh` / `local` / `fixture`), `host`, `public_ip`, `ssh_user`, `ssh_port`, `private_key_vault_ref`, `platform` (`linux` / `windows`; empty: detected from the SSH server banner), `enforce_ssh_user` (default `kyuu-enforce`), `enforce_key_vault_ref`, `docker_proxy_url`, `repo_paths`, `compose_paths`, `proxy_config_paths` |
| `trust` | v0.1 | `github_users`, `trusted_ssh_key_fingerprints`, `trusted_ssh_public_keys` |
| `external_view` | v0.1 | `mode` (`none` / `shodan_internetdb` / `external_probe` / `both`), `probe_endpoint`, `probe_auth_vault_ref` |
| `llm` | v0.1 | `provider` (`none` / `auto` / `anthropic` / `openai` / `gemini` / `deepseek` / `openai_compatible` / `vllm` / `ollama`), `base_url`, `model`, `api_key_vault_ref`, `no_llm`, `daily_token_budget`, `monthly_token_budget` |
| `notifiers` | v0.1–v0.3 | `minimal_detail`, `channels[]` (`id`, `type`, `enabled`, `minimal_detail`, `endpoint`, `secret_vault_ref`, `options`) |
| `serve` | v0.1 | `listen_addr`, `audit_interval`, `canary_callback_url`, `canary_hmac_vault_ref` |
| `storage` | v0.1 | `db_path`, `vault_path`, `ledger_path`, `intel_dir`, `retention_days` (default `90`) |
| `egress` | v0.2 | `enabled`, `window`, `long_connection_threshold`, `suspicious_ports`, `infra_containers`, `approved_persistent_domains`, `approved_persistent_processes`, `approved_buckets`, `approved_endpoints`, `malicious_ips`, `malicious_domains`, `dns_resolvers`, `newly_registered_domain` (`enabled` [default `false`], `max_age_days`, `rdap_base_url`), `oob_services` (`extra[]` [`name`, `kind`, `domains`], `exempt[]`) |
| `cloudflare` | v0.2 | `enabled`, `api_base_url`, `read_only_token_vault_ref`, `zone_ids`, `waf` (`enabled` [default `false`], `zone_id`, `waf_token_vault_ref`, `allowed_approvers`, `default_action`, `default_ttl`), `crowdsec` (`enabled` [default `false`], `lapi_url`, `machine_id`, `password_vault_ref`, `token_vault_ref`, `scenario`) |
| `cloud` | v0.2–v0.3 | `accounts[]` (`id`, `provider` [`aws` / `hetzner` / `digitalocean` / `vultr` / `gcp`], `account_id`, `region`, `token_vault_ref`, `access_key_id_vault_ref`, `secret_key_vault_ref`, `session_token_vault_ref`), `orgs[]` (`provider` [`github` / `gitlab`], `name`, `token_vault_ref`, `pull_member_ssh_keys`), `idps[]` (`provider` [`google_workspace` / `entra_id` / `okta`], `customer`, `domain`, `tenant_id`, `org_name`, `token_vault_ref`) |
| `k8s` | v0.3 | `clusters[]` (`id`, `server_url`, `token_vault_ref`, `service_account_token_path`, `ca_cert_path`, `kubeconfig_path`) |
| `zero_trust` | v0.2–v0.3 | `east_west` (`enabled` [default `false`], `source_node`, `timeout_seconds`, `targets[]` [`host`, `port`, `service`, `kind`]), `static_auth` (`enabled` [default `false`], `paths[]`) |
| `ticketing` | v0.2–v0.3 | `linear` (`team_id`, `api_key_vault_ref`, `endpoint`, `done_state_id`, `minimum_severity`), `gitlab` (`base_url`, `project_id`, `token_vault_ref`, `confidential`), `jira` (`base_url`, `project_key`, `issue_type`, `email`, `token_vault_ref`) |
| `chatops` | v0.2 | `allowed_approvers[]`, `listen_addr`, `github_repo`, `slack` (`enabled`, `app_token_vault_ref`, `signing_secret_vault_ref`), `discord` (`enabled`, `bot_token_vault_ref`, `public_key_hex`, `public_key_vault_ref`) |
| `dashboard` | v0.2 | `listen_addr`, `auth_token_vault_ref`, `locale`, `theme`, `accent`, `accent_style` |
| `mcp` | v0.3 | `listen_addr`, `bearer_token_vault_ref` |
| `tarpit` | v0.3 | `listen_addr`, `db_path`, `daily_token_budget`, `per_ip_rpm`, `retention_days` (the isolated container normally uses CLI flags and `KYUU_TARPIT_*` environment variables without `kyuu.yaml`) |
| `offline_facts` | v0.2 | `paths[]` (pre-collected JSON fact snapshots for air-gapped environments or fixtures) |
| `traps` | v0.4 | `value_kinds` (default `http`; `postgres` and `smtp` are added when a listener host is set), `proxy_routes`, `per_source_values` (default `false`), `protocol_listener` (`public_host`, `postgres_addr`, `smtp_addr`, `postgres_port`, `smtp_port`, `max_conns`, `daily_bytes`) |
| `ad` | v0.4 | `domains[]` (`id`, `ldap_url`, `start_tls`, `allow_plaintext`, `base_dn`, `bind_dn`, `password_vault_ref`, `ca_cert_path`, `timeout` [default `30s`], `page_size` [default `500`]); `ldap://` needs `start_tls: true` or `allow_plaintext: true` |
| `enforcement` | v0.4 | `mode` (`auto` [default] / `observe` / `dry_run`), `rules` (`allow`, `ask`, `deny`: `kind`, `kind(arg)`, or `kind(arg@target)` with `*` and `?`), `allow_cidrs`, `default_ttl` (default `24h`), `max_ttl` (default and limit `168h`), `approval_ttl` (default `24h`), `ai_apps[]` (`id`, `type` [`open_webui` / `litellm`], `target_id`, `base_url`, `api_key_vault_ref`, `ca_cert_path`) |

---

## External view tradeoffs

By default, KYUU infers exposure locally from socket bind addresses (`0.0.0.0` vs `127.0.0.1`), host firewall rules, Docker port mappings, reverse-proxy routes, and private mesh or tunnel interfaces (Tailscale, WireGuard, Cloudflare Tunnel). Operators who want external confirmation of inferred public ports choose explicitly during `kyuu init`; KYUU does not enable external queries without explicit user selection.

| Mode (`external_view.mode`) | Default | Factual summary | Operational and privacy tradeoffs |
|---|---|---|---|
| `none` | Yes | `Disabled · local socket and firewall inference only` | Zero external network probes and zero IP disclosure to third parties; internet-bound listeners classify as `public_inferred` |
| `shodan_internetdb` | No | `Shodan InternetDB · non-commercial · weekly · sends IP` | Zero infrastructure setup and no API key; free for non-commercial use only (commercial use requires a Shodan enterprise license), data refreshes weekly so recently closed ports may still appear open for up to 7 days, and target public IPs are sent to Shodan |
| `external_probe` | No | `External probe · real-time · private · requires second host` | Real-time passive TCP connect check (no authentication or application payload) from a user-operated second VPS or external probe endpoint; sends zero data to third parties, requires maintaining a second host |
| `both` | No | Combines `shodan_internetdb` and `external_probe` | Carries both sets of tradeoffs above |

The same rule applies to other active or third-party checks: `ZT-04` east-west probes, RDAP domain lookups, and version requests to self-hosted AI services (`kyuu defend --enable-version-probe`) stay off until enabled.

---

## Two-tier canaries, legal boundaries, and data retention

### Internal vs external decoys

All KYUU traps trigger strictly **on active use** (calling a decoy API key, invoking a callback URL, or querying a canary hostname) rather than on file reads, avoiding false alarms from backup agents, antivirus scanners, and file indexers.

| Tier | Built-in plugins | Placement | Meaning when triggered | Alert behavior |
|---|---|---|---|---|
| **Internal** (`internal`) | `trap.fake_env`, `trap.fake_ops_doc`, `trap.aws_canary` | Inside hosts and app directories alongside detected weak paths (fake `.env`, fake recovery runbook, zero-permission AWS IAM / Thinkst token). Values can be HTTP callbacks, an OpenAI-style key, an LLM gateway master key, a Postgres `DATABASE_URL`, or SMTP credentials | An actor has accessed host files and actively attempted to use internal credentials or endpoints | Immediate `INTRUSION` alert (`Decoy used · <host>`), 5-line Attacker Intel Brief, and response checklist (`Isolate host` · `Rotate credentials` · `Review logins` · `Block source`) |
| **External** (`external`) | `trap.proxy_route` | Public Caddy, Nginx, or Traefik routes (default `/.env`, `/.env.production`, `/proc/self/environ`, `/config.yaml`, `/.aws/credentials`, `/backup/`; set with `traps.proxy_routes`) | Automated internet background scanning, not host compromise | Never fires an intrusion alert; aggregated into the daily `RECON` digest by source ASN, hit count, top path, and 7-day delta |

Callback ingestion supports four modes:

- **`cloudflare_worker` (recommended):** Deploys `workers/cloudflare-canary/worker.js` to your own Cloudflare account, enriching source IP/ASN metadata and forwarding HMAC-SHA256 signed events (`X-Kyuu-Timestamp`, `X-Kyuu-Signature`) to `kyuu serve`. Any Cloudflare deployment token used during setup is ephemeral and never persisted to disk.
- **`thinkst_canarytokens`:** Integrates with self-hosted open-source Thinkst Canarytokens. Because DNS-based canaries require an authoritative DNS server, DNS canary tokens require `thinkst_canarytokens` mode.
- **`direct_serve`:** Receives callbacks directly on a publicly reachable `kyuu serve` listener.
- **`protocol_listener`:** `kyuu trap listen` answers Postgres and SMTP logins for decoy `DATABASE_URL` and `SMTP_*` values. Postgres logins get errors and never data; SMTP accepts only decoy logins and discards every message without relaying. The listener makes no outbound connections and caps connections, bytes per day, and session length. It listens on loopback by default; exposing the decoy ports is up to you. A decoy login raises `INTRUSION`; other logins are recon.

With `traps.per_source_values: true` (`direct_serve` or `protocol_listener`), each value served on an external route is derived from the requesting network (IPv4 /24, IPv6 /48). A later use of that value appears in the `RECON` digest as `external_value_used` with the reading network, the using network, and the delay. It is not an intrusion: the value was public.

False-positive safeguards defang all decoy URLs (`hxxps[://]...`) in outbound cards so chat link-preview crawlers cannot trigger decoys, classify known public secret-validation services (GitHub Secret Scanning, GitGuardian, TruffleHog) as `public_scanner_leak` rather than host intrusions, and exclude authenticated `kyuu trap test` probes.

When an internal decoy is used from a verified address, [direct blocking](#direct-blocking-v04) drops that address on enforced targets and, with the Cloudflare WAF path enabled, blocks it at the edge. A verified address is the TCP peer KYUU saw, one signed by the decoy Worker or route proxy, or the caller of an authenticated CloudTrail or Thinkst AWS-key webhook; other addresses wait for approval. An on-call approver can also apply a 7-day Cloudflare Managed Challenge from Slack or with `kyuu approve`. Isolating the host and rotating real credentials remain the first actions.

### Strictly no hack-back

KYUU decoys, direct blocking, and the tarpit only deceive, record, and drop or challenge traffic on the operator's own hosts and edge. The codebase contains zero counter-scanning and zero offensive payloads, and opens no connection to source addresses.

### Data retention and GDPR / local regulations

Attacker source IP addresses, HTTP headers, and request summaries constitute personal data under regulations such as the EU General Data Protection Regulation (GDPR). KYUU enforces a **90-day default retention period** (`storage.retention_days: 90` in `kyuu.yaml`), automatically pruning aged `trap_events`, `redaction_maps`, stale `facts`, old `fixed` findings, and historical `token_usage` rows. The tarpit applies the same 90-day default to its own telemetry (`KYUU_TARPIT_RETENTION_DAYS`). Adjust both to comply with applicable local data-protection laws.

---

## Notifications and exports

### Notification channels

| Channel (`type`) | Version | Setup via `kyuu init` / `kyuu.yaml` | Delivery format and severity signaling |
|---|---|---|---|
| **ntfy** (`ntfy`) | v0.1 | `--ntfy-url` or `endpoint` + `options.topic` (optional bearer `secret_vault_ref`) | Plain-text cards to self-hosted ntfy or `ntfy.sh` with `Priority` headers (`5` `INTRUSION`, `4` `CRITICAL`, `3` `HIGH` / audit, `2` recon) |
| **Telegram** (`telegram`) | v0.1 | `--telegram-token` (stored in Vault) + `--telegram-chat` (`options.chat_id`) | Bot API push cards (`INTRUSION` 🟥, `CRITICAL` 🟧, `HIGH` 🟨, `PASS` ✅, text labels for remaining severities) |
| **Email** (`email`) | v0.1 | SMTP (`endpoint` + `options.from` / `options.to`) or Resend API (`secret_vault_ref`) | Plain-text RFC 5322 email with `[INTRUSION]`, `[CRITICAL]`, `[HIGH]`, `[AUDIT]`, and `[RECON]` subject prefixes |
| **Discord** (`discord`) | v0.1 | `--discord-webhook` (stored in Vault via `secret_vault_ref`) | Webhook Embed cards with status color bars (`0xBA1A1A` `INTRUSION`, `0x8B5000` `CRITICAL` / `HIGH`, neutral otherwise) |
| **Slack** (`slack`) | v0.1 | `--slack-webhook` (stored in Vault via `secret_vault_ref`) | Incoming Webhook Block Kit cards (`#BA1A1A` `INTRUSION`, `#8B5000` `CRITICAL` / `HIGH`, neutral otherwise, plus linked issue URLs) |
| **Generic webhook** (`webhook`) | v0.2 | `endpoint` or `secret_vault_ref` + optional `options.hmac_vault_ref` | Sanitized JSON payloads signed with `X-Kyuu-Signature: sha256=<hex>` |
| **Microsoft Teams** (`teams`) | v0.3 | Teams Workflows (Power Automate) webhook URL in `secret_vault_ref` | Adaptive Cards v1.4 through Workflows. Microsoft has announced retirement of Office 365 Connector incoming webhooks, so KYUU does not use them |
| **PagerDuty** (`pagerduty`) | v0.3 | Events API v2 routing key in `secret_vault_ref` | Triggers only on internal decoy `INTRUSION` alerts. Audit summaries and recon digests never page the on-call engineer |

- **Minimal detail mode:** Set `notifiers.minimal_detail: true` globally or per channel to send only risk severities, counts, Zero Trust summary, and short finding IDs to third-party chat servers while keeping hostnames, IPs, and file paths local (`kyuu show <id>` or the dashboard `/findings/<id>`).

### Issue tracking, SARIF v2.1.0, and JSONL exports

- **GitHub Issues:** `kyuu audit --create-github-issue <id> --github-repo <owner/repo>` opens a structured issue with deterministic remediation commands, severity labels (`kyuu:intrusion`, `kyuu:critical`, `kyuu:high`, `kyuu:medium`, `kyuu:low`), and sanitized evidence, updating the finding status to `ticketed`. The GitHub token comes from `kyuu init --github-token <tok>` (stored in the encrypted vault) or the `KYUU_GITHUB_TOKEN`, `GITHUB_TOKEN`, or `GH_TOKEN` environment variables.
- **Linear, GitLab Issues, Jira Cloud:** see [Issue tracking](#issue-tracking).
- **SARIF v2.1.0 (repository scope only):** `kyuu audit --export-sarif kyuu.sarif` and `kyuu ci --export-sarif kyuu-ci.sarif` export findings where `asset.scope == "repo"` (repository and Compose plaintext credential metadata, Dockerfile/Compose/Kubernetes manifest privilege misconfigurations, and `package.json` / `go.mod` / `requirements.txt` dependency vulnerabilities). Host-layer, cloud, and identity findings are excluded from SARIF output. **GitHub Code Scanning availability:** Uploading SARIF to GitHub `Security -> Code scanning` is free on public repositories; private repositories require a paid **GitHub Code Security** license.
- **JSONL:** `kyuu audit --export-jsonl findings.jsonl` writes all findings as newline-delimited JSON (`0600` permissions) with secret-value sanitization enforced, ready for `n8n`, `Zapier`, `Make`, or `Grafana` ingestion.

---

## Documentation and roadmap

- [Architecture Specification](docs/ARCHITECTURE.md) — Pipeline diagram, Finding lifecycle, redaction and prompt-injection boundary, 6-law Zero Trust engine, egress analyzer, cloud and identity correlation, ChatOps approval pipeline, Web Dashboard, MCP boundary, and tarpit isolation.
- [Plugin Developer Guide](docs/PLUGIN_GUIDE.md) — Practical `<100 LoC` Go tutorials for `core.Collector`, `core.Notifier`, and `core.Rule`, plus contracts for `core.RemediationTemplate`, `core.TrapPlugin`, and every canonical `Fact.Kind` schema.
- [Contributing Guide](CONTRIBUTING.md) — English-first copy style rules, DCO sign-off workflow, and test verification commands.
- [Demo Lab Guide](demo/README.md) — Offline 3-host golden set (`host-01`, `host-02`, `host-03`) and isolated Docker Compose lab.
- [Tarpit Deployment](deploy/tarpit/README.md) — Isolated container, host firewall rules, cost controls, and retention.

| Release | Focus | Scope summary |
|---|---|---|
| **v0.1** | Solo defender baseline | Single binary/container + SQLite + encrypted Vault + SHA-256 Audit Ledger; Module 1 reachable N-days (OSV/distro + KEV + EPSS + Top-5 push); Module 2 shadow accounts, orphan SSH keys, and static credential metadata; Module 4 Zero Trust laws `ZT-01` (partial), `ZT-02`, `ZT-06`; Module 5 two-tier canaries; Module 6 redacted optional LLM + `--no-llm`; Telegram / ntfy / Email / Discord / Slack + GitHub Issues / SARIF / JSONL + `kyuu demo` |
| **v0.2** | Egress audit and lean teams | Module 3 egress policy, connection and DNS analysis, and `ufw` / `nftables` allowlist drafts; Cloudflare read-only exposure and approved expiring Managed Challenge; Caddy / Nginx / Cloudflare WAF virtual-patch drafts; Slack Socket Mode and Discord Gateway bots with signature checks and approver allowlist; Linear sync and auto-close; GitHub / GitLab Org audit (`ZT-03` partial, `ZT-04`); CI gate; Web Dashboard; generic webhook; CrowdSec signal; cosign signatures and CycloneDX SBOM |
| **v0.3** | Multi-cloud identity and tarpit | Isolated experimental AI tarpit with hard token budget; read-only AWS / Hetzner / DigitalOcean / Vultr / GCP firewall and IAM checks (`ZT-01` full); Google Workspace / Entra ID / Okta offboarding and MFA cross-checks (`ZT-03` full); `ZT-05` static auth checks; read-only MCP server; Teams Workflows, PagerDuty, GitLab Issues, Jira Cloud; K3s / Kubernetes collection |

---

## License and governance

KYUU is licensed exclusively under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [LICENSE](LICENSE) for the full text.

- Self-hosting and internal operational use are free of charge without feature restrictions and do not require open-sourcing your own application code. If you modify KYUU and offer it to others over a network as a hosted service, AGPL-3.0 requires making your modified KYUU source code available under AGPL-3.0.
- Contributions are governed by the **Developer Certificate of Origin (DCO)** via `git commit -s`. Contributors retain copyright to their contributions; there is no Contributor License Agreement (CLA) and no proprietary dual-licensing.
