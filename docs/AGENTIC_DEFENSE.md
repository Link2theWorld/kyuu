# Defending Against ARTEX and Agentic Offensive Frameworks with KYUU

Autonomous LLM-driven penetration frameworks—most notably **ARTEX**, its forks and derivatives, and peers such as **PentAGI**, **HexStrike AI**, and **Cairn**—change the tempo of internet-facing intrusions. Instead of days between reconnaissance, exploitation, credential harvesting, and lateral movement, multi-agent offensive pipelines chain those steps in minutes at near-zero marginal cost per target.

KYUU is a single-binary, self-hosted **Continuous Threat Exposure Management (CTEM)** and active blue-team defense tool built for solo operators, homelabs, and lean engineering teams. It defends Linux, Windows, Docker, Kubernetes, cloud accounts, and self-hosted AI infrastructure (**Ollama, Open WebUI, LiteLLM, vLLM, MCP Inspector**) against automated scanners and agentic attacks—with **strictly no hack-back**.

## Why "no hack-back" matters in production

Several experimental defenses against ARTEX rely on offensive honeypots that attempt to compromise an attacker's execution container. While interesting as security research, active counter-exploitation is legally and operationally unacceptable for most production teams and solo server operators, and risks hitting proxied or compromised third-party infrastructure.

KYUU enforces a strict defensive boundary:

- **Zero counter-scanning and zero offensive payloads:** KYUU never opens outbound connections to source addresses or attempts to exploit an attacker's client.
- **Read-only by default, separate write identity:** Collection uses restricted read-only SSH (`kyuu-ro`) and read-only APIs. Direct blocking runs only through an opt-in, forced-command write identity (`kyuu-enforce`), optional Cloudflare WAF tokens, and explicit admin keys for Open WebUI / LiteLLM.
- **Reversible, expiring, anti-lockout controls:** Firewall rules carry an expiry TTL (default 24h), never lock out SSH or operator allowlists, log to a SHA-256 hash-chain Audit Ledger before execution, and roll back cleanly with `kyuu enforce rollback` or `kyuu enforce off`.

## Mapping the agentic kill chain to KYUU v0.5.2

| Agentic kill-chain step | How autonomous frameworks operate | How KYUU v0.5.2 counters it |
|---|---|---|
| **1. Rapid internet discovery** | Continuous scanning for exposed management ports, unpatched edge CVEs, and default self-hosted AI ports (`11434` Ollama, Open WebUI, LiteLLM, MCP Inspector). | **Reachability-ranked CTEM (`kyuu audit` / `kyuu serve`):** Correlates sockets, host firewalls, reverse proxies, and cloud SGs with OSV distro backports, CISA KEV, and EPSS. `ZT-02` flags exposed AI services and unsafe auth settings (`ENABLE_SIGNUP`, `WEBUI_AUTH`, `DANGEROUSLY_OMIT_AUTH`). |
| **2. Machine-speed port exploitation** | Agents exploit unauthenticated services before an operator checks email or Slack. | **Direct port restriction (`restrict_service_port`):** When an unauthenticated self-hosted AI service is internet-reachable, `kyuu serve` restricts the port to loopback and private ranges via `kyuu-enforce`, with automatic TTL expiry and rollback. |
| **3. Automated credential harvesting & replay** | Agents scrape `.env` files, CLI configs, and database/SMTP strings, then test stolen credentials within seconds—often from a different network than the scanner. | **Two-tier canary traps + direct blocking (`block_source`):** Internal decoys (`.env`, runbooks, LLM gateway keys, Postgres `DATABASE_URL`, SMTP logins) trigger `INTRUSION` only on active use. Verified external sources are blocked on enforced targets and at the Cloudflare WAF edge automatically. Per-source external values (`traps.per_source_values`) track cross-network replay delays in the daily `RECON` digest. |
| **4. Persistent probing & tool-cycling loops** | Agents rotate User-Agents, replay discovered paths across multiple networks, and probe LLM APIs for model/key leakage. | **Isolated AI tarpit (`kyuu tarpit`):** Runs in a non-root, read-only DMZ container with zero outbound traffic and a hard daily LLM token cap (`20000` default). Feeds endless fake admin panels, pagination, and MFA loops while detecting `crawler_ua_rotation`, `distributed_replay` (10+ networks in 5 minutes), and `ai_api_discovery`. |
| **5. Out-of-band exfiltration & AI app backdoors** | Agents exfiltrate data via request bins and quick tunnels (`webhook.site`, `*.trycloudflare.com`, `oast.fun`), or plant malicious Open WebUI tools and rogue LiteLLM keys. | **OOB egress & AI app enforcement:** Detects and blocks out-of-band capture endpoints (`block_oob_egress`), excludes them from generated `ufw`/`nftables` egress allowlists, and disables backdoored Open WebUI tools (`disable_chat_ui_item`) and unlisted LiteLLM keys (`block_gateway_key`). |
| **6. Lateral movement & persistence** | Agents pivot using orphan SSH keys, AI/cloud CLI credential files (`~/.aws`, Claude Code, Codex, MCP configs), `NOPASSWD` sudo, `docker.sock`, and stale Active Directory / IdP accounts. | **Identity & Zero Trust cross-audit:** Audits host SSH keys against GitHub/GitLab Orgs and Workspace/Entra/Okta/AD offboarding, checks AI & cloud CLI credential files (`secrets.credential_file`), audits Windows hosts over read-only SSH/PowerShell 5.1, and scores 6 pragmatic Zero Trust laws. |
| **7. Incident response & evidence preservation** | Fast containment without forensics destroys volatile evidence of how the agent entered and pivoted. | **Multi-agent DFIR (`kyuu defend` / `kyuu forensics`):** Captures volatile process, persistence, and container diffs into Ed25519 + SHA-256 Merkle + OASIS STIX 2.1 evidence bags, enforcing Forensic-Freeze-Before-Contain under `--auto-contain`. |

## Quick deployment recipe

### 1. Run a baseline exposure audit and sync AI vulnerability intel

```sh
./kyuu intel sync
./kyuu audit --config kyuu.yaml --no-llm
```

### 2. Deploy internal decoys with protocol listeners

Enable HTTP, Postgres, and SMTP decoys so credential scrapers hit verified traps directly inside `kyuu serve`:

```sh
./kyuu trap plan --config kyuu.yaml --callback-mode protocol_listener
```

### 3. Enable reversible direct blocking on Linux targets

Create a dedicated enforcement key in the encrypted vault and onboard each target with `--enforce`:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/kyuu_enforce_ed25519 -N "" -C "kyuu-enforce"
./kyuu vault set host_01_enforce_key < ~/.ssh/kyuu_enforce_ed25519

# On each Linux target:
sudo sh ./scripts/kyuu-target-init.sh \
  --pubkey "$(cat ~/.ssh/kyuu_ro_ed25519.pub)" \
  --enforce --enforce-pubkey "$(cat ~/.ssh/kyuu_enforce_ed25519.pub)"
```

Start continuous CTEM audits, decoy listeners, and direct blocking:

```sh
./kyuu serve --config kyuu.yaml --postgres 0.0.0.0:5432 --smtp 0.0.0.0:2587 --no-llm
```

Inspect or roll back any action at any time:

```sh
./kyuu enforce status
./kyuu enforce list --pending
./kyuu enforce rollback <action-id>
./kyuu enforce off
```

### 4. Optionally isolate an AI tarpit in a DMZ container

See [deploy/tarpit/README.md](../deploy/tarpit/README.md) to run `kyuu tarpit` in a read-only, no-egress container with a daily LLM token cap.

## Defending against low-and-slow polite autonomous AI agents

Real-world autonomous pentest runs demonstrate that modern AI agents rarely look like noisy `sqlmap` or `nuclei` floods. A stealthy agentic campaign commonly exhibits five UA-agnostic behaviors:

- **Generic User-Agents and polite pacing:** Uses mainstream browser or standard HTTP client User-Agents at sustained **2-4 requests per second** over 1-2+ hours, staying well below traditional 5-minute burst thresholds.
- **Adaptive backoff on 429/503 and SSH friction:** Upon encountering HTTP `429`/`503` throttling or SSH `MaxStartups`/preauth limits, the agent methodically steps down its request rate and resumes steady low-rate probing across other ports.
- **Passive OSINT and topology discovery:** Connects to bare IP addresses without SNI to harvest TLS certificate `CN`/`SAN` hostnames, inspects `/robots.txt` `Disallow:` entries and `/llms.txt` metadata, probes public OpenAPI specs (`/docs`, `/redoc`, `/openapi.json`), and compares proxy HTML 404s against backend JSON 404/405/422 responses to map hidden API prefixes.
- **Header-matrix and credential-bridge sweeps:** Rotates `Host` headers to enumerate virtual hosts, sends reverse-proxy override headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host`), tests HTTP method matrices (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`/`OPTIONS`/`TRACE`), and probes credential/backup bridge paths (`/.git/HEAD`, `/.env`, `/id_rsa`, `/backup.zip`).
- **Pure-Python CAPTCHA OCR and cross-Content-Type fuzzing:** Interleaves rapid `/captcha` GETs with authentication POSTs, submits `alg: "none"` JWT probes, and iterates JSON, form, multipart, XML, and malformed `Content-Type` payloads to map validation schemas via `422` responses.

### 5-pillar Anti-ARTEX defense blueprint

1. **SSH publickey-only authentication and rate limiting:** Disable password authentication, bind SSH to a private mesh interface (`tailscale0`) or apply atomic per-IP connection rate limits, and restrict non-standard origin ports (such as `8443`) to CDN/VPN CIDRs so direct origin scans cannot bypass edge WAFs.
2. **Production API schema and OSINT minimization:** Disable public `/docs`, `/redoc`, `/openapi.json`, and `/openapi.yaml` in production; keep sensitive routes out of `/robots.txt` and `/llms.txt` (or point decoy entries strictly to an external KYUU canary receiver).
3. **Uniform catch-all TLS and error envelopes:** Deploy a default Nginx `server_name _;` block with `ssl_reject_handshake on;` so bare-IP handshakes disclose zero certificate SANs, and enable `proxy_intercept_errors on;` to normalize `404`/`405`/`422` responses and hide framework `Allow` headers.
4. **Signed/encrypted client envelopes and anti-OCR auth protection:** Protect `/captcha`, `/login`, `/register`, and `/api/v1/auth/` with Cloudflare Turnstile or Managed Challenge plus tight per-IP edge rate limiting (`http_ratelimit`), and use signed or encrypted client request envelopes on high-value APIs (such as `pay-api` on `api.example.test`).
5. **Secret isolation and KV/object upload isolation:** Isolate runtime secrets per service, run application containers read-only with dropped capabilities, and separate untrusted user/agent upload storage (KV or object buckets) from application code and credentials.

### Enabling production log tailing, autonomous wakeup, and atomic hot-deploy

KYUU combines read-only log tailing (`--access-log`, `--ssh-log`) with long-horizon (2h) behavioral detection, cross-port attack-chain correlation, autonomous wakeup (`WakeController`), and policy-gated WAF/firewall hot-deployment (default-off, opt-in only, with immutable anti-lockout guards and SHA-256 Audit Ledger logging):

```sh
# 1. Start in dry-run mode first to verify detections and compiled WAF/firewall actions
./kyuu serve --config kyuu.yaml \
  --auto-defend \
  --auto-defense-mode dry-run \
  --access-log /var/log/nginx/access.log \
  --ssh-log /var/log/auth.log \
  --allow-waf-modify \
  --allow-firewall-hot-deploy \
  --no-llm

# 2. Replay existing logs offline with one-shot wakeup triage (supports --no-llm and --json)
./kyuu wake --config kyuu.yaml \
  --from-access-log /var/log/nginx/access.log \
  --from-ssh-log /var/log/auth.log \
  --mode dry-run \
  --allow-waf-modify \
  --allow-firewall-hot-deploy \
  --no-llm --json

# 3. Promote to approve-only (queues operator approval) or auto (live atomic WAF + nftables/iptables/pf hot-deploy)
./kyuu serve --config kyuu.yaml \
  --auto-defend \
  --auto-defense-mode approve-only \
  --access-log /var/log/nginx/access.log \
  --ssh-log /var/log/auth.log \
  --allow-waf-modify \
  --allow-firewall-hot-deploy
```

Example sanitized anomaly replay test (using RFC 5737 documentation IP `198.51.100.77` and RFC 2606 domain `api.example.test`):

```sh
./kyuu wake --source-ip 198.51.100.77 \
  --path "/api/v1/auth/login" \
  --mode dry-run \
  --allow-waf-modify \
  --allow-firewall-hot-deploy \
  --no-llm --json
```

All autonomously applied WAF rules (Cloudflare Rulesets API or local Nginx/Caddy drop-in directories with syntax validation and graceful reload) and atomic host firewall rules (`table inet kyuu` nftables, `iptables` + `iptables-save` rollback, or PF `com.kyuu` anchors) expire automatically within the configured TTL ceiling (at most 168h) and can be reverted immediately via `kyuu enforce rollback <action-id>` or `kyuu enforce off`.

## Related documentation

- [KYUU README](../README.md) — Full CLI reference, CTEM stages, and `kyuu.yaml` configuration
- [Architecture Specification](ARCHITECTURE.md) — Read-only collection boundary, `kyuu-enforce` write channel, and redaction
- [v0.4 Multi-Agent Defense & Cryptographic DFIR](MULTI_AGENT_DFIR.md) — `kyuu defend`, 6-agent blackboard, and Ed25519 + STIX 2.1 bags
- [Official Website: Agentic Defense](https://link2theworld.github.io/kyuu/agentic-defense/)
