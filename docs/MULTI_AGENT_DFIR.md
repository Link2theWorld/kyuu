# KYUU v0.4 — Zero-Config Multi-Agent Blue-Team Defense & Cryptographic DFIR

KYUU v0.4 extends KYUU's deterministic blue-team architecture with a **zero-configuration single-target defense workflow (`kyuu defend <target>`)**, a **six-role shared-blackboard multi-agent orchestrator**, **agentless read-only digital forensics & incident response (`kyuu forensics`)**, and **policy-gated emergency stop-bleeding containment** anchored to a tamper-evident SHA-256 Audit Ledger.

All v0.4 capabilities uphold KYUU's core security invariants:
- **Strictly Blue-Team & Read-Only Collection**: Zero exploit payloads, zero fuzzing, zero hack-back, and zero files written to remote targets during L0 external recon or L1 agentless SSH streaming.
- **Deterministic Ground Truth**: Every vulnerability, DFIR compromise finding, Zero Trust law score, and containment eligibility decision is produced by deterministic Go rules. `--no-llm` produces identical findings, Zero Trust scores, DFIR evidence bags, and containment actions.
- **Two-Layer Semantic Redaction**: External LLMs never receive raw files, logs, scripts, STIX bundles, IP addresses, hostnames, usernames, or filesystem paths. Layer 1 strips raw blobs; Layer 2 replaces identifiers with stable placeholders (`HOST_01`, `DOMAIN_01`, `IP_PUB_01`, `IP_PRIV_01`, `USER_01`, `PATH_01`) persisted in Vault-encrypted SQLite maps.
- **Forensic-Freeze-Before-Contain**: No firewall block, container pause/isolation, or account/SSH-key quarantine can execute until volatile host/container forensic telemetry has been cryptographically sealed into an Ed25519-signed `.kyuu-evidence.tar.gz` (`.enc`) evidence bag.

---

## 1. Architecture Overview

```text
                       kyuu defend <target>
                                │
                                ▼
              ┌───────────────────────────────────┐
              │   internal/target (Zero-Config)   │
              │  • L0 Passive External Recon      │
              │  • L1 Agentless SSH (sh -s RAM)   │
              │  • L1 Local / Fixture Read-Only   │
              │  • L2 Asset Topology Discovery    │
              └─────────────────┬─────────────────┘
                                │
                                ▼
              ┌───────────────────────────────────┐
              │   internal/agents (Orchestrator)  │
              │   Shared Thread-Safe Blackboard   │
              │                                   │
              │   Phase 1: CommanderAgent         │
              │     ├─► SurfaceAgent   (parallel) │
              │     ├─► IdentityAgent  (parallel) │
              │     └─► DeceptionAgent            │
              │                                   │
              │   Auto-Escalation / L2 Expansion  │
              │   Phase 2: CommanderAgent Re-plan │
              │     └─► ForensicsAgent            │
              │                                   │
              │   Final Stage: ResponseAgent      │
              └──┬──────────────┬──────────────┬──┘
                 │              │              │
                 ▼              ▼              ▼
      ┌────────────────┐ ┌──────────────┐ ┌───────────────────┐
      │ internal/traps │ │  internal/   │ │     internal/     │
      │ Stack-Matched  │ │  forensics   │ │    containment    │
      │ Canary Decoys  │ │ Ed25519+STIX │ │ Freeze -> Policy  │
      │ & Tarpit Lures │ │ Merkle Bag   │ │ Argv-Only Drivers │
      └────────────────┘ └──────┬───────┘ └─────────┬─────────┘
                                │                   │
                                └─────────┬─────────┘
                                          ▼
                         ┌─────────────────────────────────┐
                         │ security.Vault & security.Ledger│
                         │ AES-256-GCM + SHA-256 Hash Chain│
                         └─────────────────────────────────┘
```

### Package Structure

| Package | Responsibility |
| --- | --- |
| `internal/target` | Zero-config target resolution (`domain`, `url`, `ip`, `cidr` capped at 64 hosts, `ssh`, `local`, `fixture`), L0 passive external recon, L1 ephemeral SSH stdin streaming (`sh -s`), and L2 topology graph extraction. |
| `internal/forensics` | Embedded POSIX read-only DFIR script (`scripts/kyuu-forensic-collect.sh`), secret-scrubbing stream parser, read-only `docker-socket-proxy` upperdir diff analyzer, deterministic DFIR rules, UTC MITRE ATT&CK timeline builder, OASIS STIX 2.1 exporter, and Ed25519 + SHA-256 Merkle `.kyuu-evidence.tar.gz` (`.enc`) bundler/verifier. |
| `internal/containment` | Anti-lockout safety policy (`observe`, `dry_run`, `auto_contain`), mandatory `ForensicFreezer` gate, deterministic `0700` `contain.sh`/`rollback.sh` generator, and the enforcer behind `kyuu enforce`: every action is stored before it is sent and ends in the kernel at its expiry, and `kyuu serve` compares the records with the rules on the servers every minute. |
| `internal/agents` | Six-agent ReAct runtime (`commander`, `surface`, `identity`, `deception`, `forensics`, `response`), thread-safe `Blackboard`, monotonic mode auto-escalation, least-privilege `ToolRegistry`, prompt-injection guard, two-layer `llm.Redactor` bridge, and `--no-llm` deterministic playbooks. |
| `internal/app` (`v4_*.go`) | End-to-end `agents.Providers` bridges, `RunDefend`, `RunForensicsCapture`, `RunForensicsVerify`, and `IntrusionAutoResponder` hook for `kyuu serve`. |

---

## 2. Progressive Zero-Config Target Resolution (`L0 -> L1 -> L2`)

`kyuu defend <target>` requires **no pre-existing `kyuu.yaml`**. Ephemeral SQLite, Vault, and Audit Ledger state is bootstrapped automatically under `--state-dir` (or `.kyuu/defend/<slug>/`).

1. **L0 Zero-Credential External Recon (`KindDomain`, `KindURL`, `KindIP`, `KindCIDR`, `KindSSH` host)**:
   - Passive DNS posture (`A`, `AAAA`, `CNAME`, `NS`, `MX`, boolean SPF/DMARC flags without storing raw TXT secrets).
   - TLS certificate inspection (SANs, issuer, expiry, self-signed flags, TLS version) and opt-in `--enable-ct` Certificate Transparency subdomain discovery.
   - Cloudflare / CDN edge vs direct origin IP exposure classification.
   - Bounded passive TCP reachability and server-first banner / HTTP `HEAD` inspection across 20 high-risk ports (`22, 80, 443, 1234, 2375, 2379, 3000, 3306, 4000, 5432, 6274, 6277, 6379, 8000, 8080, 8443, 9000, 9200, 11434, 27017`) with per-op timeouts clamped to `<= 3s`.
   - Self-hosted AI services are named from unique ports and response headers. Opt-in `--enable-version-probe` asks their version endpoints (Ollama `/api/version`, Open WebUI `/api/config`) so N-day matching covers them.
2. **L1 Read-Only Host / Repo Inspection (`KindSSH`, `KindLocal`, `KindFixture`)**:
   - **Agentless Ephemeral SSH**: Connects via `golang.org/x/crypto/ssh` with mandatory host-key verification (`--known-hosts` or `--host-key-fp`) and streams POSIX read-only collection scripts over `sh -s` stdin in RAM — writing **zero files** on the remote disk and requiring no pre-installed agent. Supports `/usr/local/bin/kyuu-readonly-collect.sh` forced-command accounts automatically.
   - **Local & Fixture**: Inspects local repositories, Compose manifests, reverse-proxy configs, and simulated host rootfs fixtures in read-only mode.
3. **L2 Asset Topology Auto-Discovery**:
   - Correlates reverse-proxy `proxy_pass` / Caddy / Traefik upstreams, active socket peers, Docker networks, and TLS SAN subdomains into a typed `AssetGraph` (`root_target`, `edge_proxy`, `upstream_host`, `internal_db`, `container`, `subdomain`, `tunnel`).

---

## 3. Six-Agent Shared Blackboard & Dynamic Escalation

The `Orchestrator` coordinates six specialized blue-team agents over a shared thread-safe `Blackboard`:

| Agent Role | Max Steps | Core Responsibilities |
| --- | --- | --- |
| `commander` | 6 | Inspects target capabilities and L0 baseline to commit Phase 1 `ExecutionDAG`; dynamically re-plans Phase 2 when active compromise or new L2 topology nodes emerge. |
| `surface` | 4 | Drives L0 recon, expands L2 topology, and evaluates reachable N-day KEV/EPSS, egress, cloud/K8s, and Zero Trust public surface exposure with multi-hop paths. |
| `identity` | 4 | Drives L1 host collection, audits SSH keys, shadow/stale accounts, `NOPASSWD` sudoers, `docker`-group root equivalence, and static secret lateral blast radius. |
| `deception` | 4 | Places Tier-1 internal canaries with the same rules as `kyuu trap plan`, and fingerprints frameworks, reverse proxies, route prefixes, Compose directories, and databases for Tier-2 tarpit lures. |
| `forensics` | 4 | Captures volatile DFIR snapshots, correlates `socket -> PID -> binary -> persistence -> auth` into a UTC MITRE ATT&CK timeline + STIX 2.1 bundle, and seals `.kyuu-evidence.tar.gz` (`.enc`). |
| `response` | 4 | Synthesizes conflict-checked Top-5 + KEV+Public hardening steps (exempting canary callback egress), enforces forensic-freeze-before-contain, executes policy-gated containment, and anchors the Audit Ledger. |

### Monotonic Mission Mode Auto-Escalation

Missions start in `--mode posture` (`posture_defense`) by default and auto-escalate monotonically when deterministic indicators are uncovered:
- `posture_defense` -> `intrusion_hunt` -> `emergency_ir`
- Uncovering an active DFIR compromise rule (such as an unlinked `(deleted)` / `memfd:` process, web-server shell breakout, `/etc/ld.so.preload` hook, script added to the website of a container, or a connection to an address in `egress.malicious_ips`) or a Tier-1 internal canary `INTRUSION` alert immediately escalates the blackboard to `emergency_ir` and schedules `ForensicsAgent` + `ResponseAgent` containment.

---

## 4. Cryptographic DFIR Triage & Evidence Bags (`internal/forensics`)

### Deterministic DFIR Rules

| Rule ID | Severity | MITRE ATT&CK | Detection Scope |
| --- | --- | --- | --- |
| `forensics.deleted_or_memfd_binary` | `CRITICAL` | `T1620`, `T1055` | Running programs that have no file any more, that live in memory (`memfd:*`), or whose file lay in a directory for temporary files, logs or caches. |
| `forensics.old_version_running` | `LOW` | — | Running programs that an update has replaced. The new version starts with the next restart of the service. |
| `forensics.suspicious_shell_lineage` | `CRITICAL` | `T1059.004`, `T1190` | Interactive or command shells (`sh`, `bash`, `dash`, `nc`, `python`, `curl`) spawned by web servers, databases, or app runtimes. |
| `forensics.ld_preload_hook` | `CRITICAL` | `T1574.006` | Libraries in `/etc/ld.so.preload` that belong to no package. |
| `forensics.suspicious_persistence` | `MEDIUM`–`CRITICAL` | `T1053.003`, `T1543.002`, `T1546.004` | Scheduled tasks, services and login scripts that download a script and run it, run an encoded one, start a program from a temporary directory, or open a shell for another machine (`CRITICAL`); that load a library into other programs or replace `sudo` (`HIGH`). SUID programs that belong to no package and an `AuthorizedKeysCommand` outside `/usr` (`MEDIUM`, in a temporary directory `CRITICAL`). |
| `forensics.container_layer_tamper` | `MEDIUM`–`CRITICAL` | `T1505.003` | Containers with files that their image does not have, one finding for each container: scripts in web roots and `/etc/ld.so.preload` (`CRITICAL`); programs in temporary and system directories, sudo rules, SSH keys, and deleted logs of logins (`HIGH`); programs in system directories after a package manager ran (`MEDIUM`). Read through a read-only `docker-socket-proxy`. |
| `forensics.outbound_c2_process` | `HIGH` / `CRITICAL` | `T1071` | External connections. `CRITICAL` when the program has no file any more, runs from memory or from a temporary directory, or is a shell or transfer tool of a web server, and when the address is in `egress.malicious_ips`. `HIGH` for a public address on a port that backdoors and miners use, unless the program is a proxy with users or one that the port is there for. A public address alone is not reported. |
| `forensics.chat_ui_malicious_code` | `LOW`–`CRITICAL` | `T1059.006`, `T1505` | Open WebUI tools and functions whose code reads credentials, runs processes, downloads and executes, or sends data to out-of-band capture hosts. |
| `forensics.chat_ui_pipe_command_exec` | `CRITICAL` | `T1505.003`, `T1059.004`, `T1059.006` | Open WebUI pipes, filters, and actions that execute chat message content. |
| `forensics.llm_gateway_minted_key` | `HIGH` | `T1136`, `T1078` | LiteLLM keys created in the last 30 days by a creator missing from the user table (`--ai-export` only). |
| `forensics.llm_gateway_store_model_in_db` | `MEDIUM` | — | `STORE_MODEL_IN_DB` enabled and no `--ai-export` read: models, tools and keys in the database were not checked. |
| `forensics.llm_gateway_unapproved_model_route` | `MEDIUM`–`CRITICAL` | `T1567`, `T1552.005` | Model routes to hosts outside the provider defaults, private ranges, and `egress.approved_endpoints`; `MEDIUM` for a route in the config file. Out-of-band capture and cloud metadata hosts are `CRITICAL`. |
| `forensics.llm_gateway_callback_credential_exfil` | `HIGH` / `CRITICAL` | `T1552.001`, `T1567` | Callback settings pointing at out-of-band capture hosts and external-account credentials with an outside token URL or credential source (`CRITICAL`); token endpoints on unapproved hosts (`HIGH`). |
| `forensics.llm_gateway_mcp_stdio_command` | `LOW`–`CRITICAL` | `T1059`, `T1105`, `T1567` | MCP servers registered as stdio commands, `LOW` in the config file; shell use is `HIGH`, download-and-execute or out-of-band hosts `CRITICAL`. |
| `forensics.llm_gateway_custom_code` | `LOW`–`CRITICAL` | `T1059.006`, `T1505` | Custom auth, callback, and guardrail modules (`MEDIUM`, in the config file `LOW`); inline Python in gateway settings (`HIGH` / `CRITICAL`). |
| `forensics.webroot_script_suspicious` | `MEDIUM`–`CRITICAL` | `T1505.003` | Script files in host web roots, scored by content markers, directory, owner, name, and change time. |
| `forensics.windows_web_script` | `MEDIUM`–`CRITICAL` | `T1505.003` | The same scoring for IIS sites (`kyuu audit`). |
| `forensics.payment_page_script` | `HIGH` | `T1056.003` | Templates and browser scripts in host web roots that ask for card numbers and send data to an address in base64. Files that changed together with more than five others within an hour count as a release and are left out. Code that a shop keeps in its database is not read. |
| `forensics.agent_probe_artifact` | `MEDIUM` / `HIGH` | `T1105`, `T1136.001`, `T1610` | `artex-probe-*` files and accounts. `MEDIUM`: names such as `zz11694probe` and `zz11965_cfg` in temporary directories and web roots, and programs and running containers with the name `cairn-worker`. |
| `forensics.windows_probe_artifact` | `MEDIUM` / `HIGH` | `T1105` | The same files on Windows, and `C:\ProgramData\artx5v`. |
| `forensics.database_log_in_webroot` | `MEDIUM` / `HIGH` | `T1505.003` | MySQL or MariaDB log files with a script extension or inside a web root. |
| `forensics.tunnel_tool` | `LOW`–`CRITICAL` | `T1572`, `T1219`, `T1036.005` | chisel, frp, SoftEther, and AdaptixC2 server or client, as process, service, or file. |
| `forensics.kernel_thread_name_on_program` | `HIGH` | `T1036.004` | Programs that present a kernel thread name such as `[kworker/...]`. |
| `forensics.model_api_connection` | `LOW`–`HIGH` | `T1071.001` | Connections to hosted model APIs from processes that are not a known AI workload. |

`kyuu forensics capture` lists script files in web roots, pages that ask for card numbers, probe files, tunnel tools and database log settings. File content is reduced to a SHA-256 and marker names. Checks that did not run are shown as `Not assessed`, and parts of the host that could not be read as `Not read`. A capture without host data seals nothing and exits `1`. It needs a login with a shell: the `kyuu-ro` login that `kyuu init` sets up runs only the audit collector. The scan adds up to 60 seconds.

A capture prints the commands for each finding. They pause a program and keep a copy before anything ends it, turn lines into comments, move files to `/var/lib/kyuu-evidence` (mode `0700`), and have undo commands. Nothing touches a process whose start time differs from the one in the capture. Connections are refused for addresses in `egress.malicious_ips`, for ports that backdoors use, and for programs that hide. Where only the owner can judge, such as the settings of an application, the plan has notes in place of commands.

Shells that people, schedules, package managers and editors start are not reported as shells of a service.

Declare tunnel tools in use by program path in `egress.approved_persistent_processes`, and model API endpoints in `egress.approved_endpoints`.

Model API connections are named from the hosts file, the resolver cache, process arguments or connection logs. A destination known only by IP address is not attributed, except for published provider ranges.

### Self-hosted AI services

- Open WebUI `webui.db` is located through process environment, Docker and Podman volumes, and known paths, shipped with its `-wal` within a 64 MiB cap (collector option `--ai-db-cap`), and opened read-only on the KYUU host. When it is not shipped, rows are read on the target with `sqlite3 -readonly` if available.
- LiteLLM `config.yaml` and credential files are redacted on the target.
- Tool and function code is kept as a SHA-256, size, indicator names, and short redacted excerpts.
- Database-backed gateway state (keys, models, MCP servers, guardrails) is read from an operator export: `--ai-export <path>` (JSON, JSONL, CSV, YAML, or SQLite).
- `egress.approved_endpoints` extends the model route allowlist. Out-of-band capture hosts come from the egress list behind `egress.oob_service_endpoint`.

### Evidence Bag Format (`.kyuu-evidence.tar.gz` / `.enc`)

`SealEvidenceBundle` writes an immutable `0400` archive containing:
- `artifacts/<section>.raw` — dual-layer secret-scrubbed raw collection streams (`meta`, `processes`, `network_sockets`, `kernel_ebpf`, `persistence`, `container_diffs`, `auth_timeline`, `ai_services`)
- `snapshot.json` — structured sanitized host telemetry
- `timeline.json` — chronologically sorted UTC incident timeline with MITRE ATT&CK tags and causal chains
- `stix21.json` — RFC 4122-compliant OASIS STIX 2.1 JSON bundle (`indicator`, `observed-data`, `attack-pattern`, `incident`, `relationship`)
- `manifest.json` — sorted file inventory, chain-of-custody metadata, Ed25519 public key SHA-256 fingerprint, and domain-separated SHA-256 Merkle root (`0x00` leaf / `0x01` internal node prefixes)
- `manifest.sig` — Ed25519 signature over `manifest.json` (keypair managed inside `security.Vault`)

When `--encrypt` (or `--encrypt-forensics`) is set, the archive is wrapped in an authenticated AES-256-GCM envelope (`KYUU-EVIDENCE-ENC-V1`) via `security.Vault.EncryptBlob` binding `bundle_id` and `target_id` in AAD, and anchored as `forensics.bundle_sealed` in `security.Ledger`.

---

## 5. Policy-Gated Stop-Bleeding Containment (`internal/containment`)

| Mode | CLI Flag | Behavior |
| --- | --- | --- |
| `observe` (default) | `--auto-contain observe` | Freezes forensic evidence bag, validates actions against anti-lockout guards, writes `0700` `contain.sh` + `rollback.sh`, executes nothing. |
| `dry_run` | `--auto-contain dry-run` | Freezes forensic evidence bag, validates actions, writes `contain.sh` + `rollback.sh`, logs simulated drafts to Audit Ledger without mutating targets. |
| `auto_contain` | `--auto-contain auto` | Freezes forensic evidence bag **first** (halting if freeze fails), enforces anti-lockout guards, and blocks addresses as an action of `kyuu enforce`. Acts only when the target is the machine KYUU runs on (`/`) and a `kyuu.yaml` keeps the records. For a server that KYUU logs in to, for a copy in a directory, and with `--state-dir`, it writes the scripts, changes nothing, and the report says so. Accounts, SSH keys and containers are always left to `contain.sh`. |

### Anti-Lockout & Safety Invariants
- **Protected IPs/CIDRs**: Loopback (`127.0.0.0/8`, `::1`), unspecified, link-local, multicast, local host interface IPs, and operator-configured management CIDRs can never be blocked. Attacker-spoofable HTTP headers (`X-Forwarded-For`, `X-Real-IP`) are never read for block targets.
- **Protected Accounts**: `auto_contain` locks no account and ends no process. `contain.sh` locks an account only when it is named: `sh contain.sh lock=<account>`. Without that argument it lists the processes that would end. It refuses `root`, `kyuu-ro`, `kyuu`, system accounts (`UID < 1000`), accounts without a login shell or with a service of their own, the account of the person who runs it (also behind `sudo`), and an account without which nobody can log in with a key and become root. `rollback.sh` opens the account again. A quarantined SSH key is found by its exact SHA-256 fingerprint and commented out inside the file, which keeps its owner, mode and SELinux label.
- **Protected Containers**: `kyuu*` and `*docker-socket-proxy*` infrastructure containers can never be paused or disconnected.
- **Checked Values**: An address, a container name, an account or a key fingerprint gets into `contain.sh` only in its fixed form. The firewall is changed by `kyuu-enforce.sh`, which reads its request from standard input and checks every field again.
- **Mandatory Expiry & Rollback**: A block of an address has a bounded TTL (default `24h`, max `168h`) that the kernel keeps, also when `contain.sh` made it. `kyuu enforce rollback <id>` ends a block of the automatic mode before that, `rollback.sh` one of `contain.sh`.

---

## 6. CLI Usage Reference

### Zero-Config Single-Target Defense (`kyuu defend`)

```bash
# Passive L0 external recon + Zero Trust & deception planning on a domain or URL (no kyuu.yaml required)
kyuu defend https://app.example.com --no-llm

# Agentless L1 read-only SSH defense & DFIR triage (streams POSIX script over sh -s in RAM; zero target disk writes)
kyuu defend root@203.0.113.10:22 \
  --ssh-key ~/.ssh/id_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  --mode hunt \
  --auto-contain dry-run \
  --trace

# Single-key LLM reasoning (encrypted in ephemeral Vault; two-layer semantic redaction enforced)
kyuu defend ./host-fixture --llm-api-key "$OPENAI_API_KEY" --trace

# Full JSON MissionReport output
kyuu defend ./host-fixture --no-llm --json
```

### Standalone Cryptographic DFIR (`kyuu forensics`)

```bash
# Capture DFIR snapshot, run the DFIR rules, export STIX 2.1, seal encrypted Ed25519 bundle, and anchor to Audit Ledger
kyuu forensics capture root@203.0.113.10:22 \
  --ssh-key ~/.ssh/id_ed25519 \
  --known-hosts ~/.ssh/known_hosts \
  --state-dir ./.kyuu/ir-case-01 \
  --output-dir ./evidence \
  --stix-out ./evidence/incident.stix21.json \
  --encrypt

# Verify Ed25519 signature, file SHA-256 digests, Merkle root, and Audit Ledger hash-chain anchor
kyuu forensics verify ./evidence/<bundle-id>.kyuu-evidence.tar.gz.enc \
  --state-dir ./.kyuu/ir-case-01 \
  --check-ledger
```

### Canary `INTRUSION` Auto-Freeze & Auto-Contain (`kyuu serve`)

```bash
# Freeze a DFIR evidence bundle and write contain.sh and rollback.sh when an internal decoy is used
kyuu serve \
  --config kyuu.yaml \
  --auto-contain observe \
  --forensics-dir ./.kyuu/forensics
```
