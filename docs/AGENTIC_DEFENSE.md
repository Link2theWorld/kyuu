# Defending Against ARTEX and Agentic Offensive Frameworks with KYUU

Autonomous LLM-driven penetration frameworks—most notably **ARTEX**, its forks and derivatives, and peers such as **PentAGI**, **HexStrike AI**, and **Cairn**—change the tempo of internet-facing intrusions. Instead of days between reconnaissance, exploitation, credential harvesting, and lateral movement, multi-agent offensive pipelines chain those steps in minutes at near-zero marginal cost per target.

KYUU is a single-binary, self-hosted **Continuous Threat Exposure Management (CTEM)** and active blue-team defense tool built for solo operators, homelabs, and lean engineering teams. It defends Linux, Windows, Docker, Kubernetes, cloud accounts, and self-hosted AI infrastructure (**Ollama, Open WebUI, LiteLLM, vLLM, MCP Inspector**) against automated scanners and agentic attacks—with **strictly no hack-back**.

## Why "no hack-back" matters in production

Several experimental defenses against ARTEX rely on offensive honeypots that attempt to compromise an attacker's execution container. While interesting as security research, active counter-exploitation is legally and operationally unacceptable for most production teams and solo server operators, and risks hitting proxied or compromised third-party infrastructure.

KYUU enforces a strict defensive boundary:

- **Zero counter-scanning and zero offensive payloads:** KYUU never opens outbound connections to source addresses or attempts to exploit an attacker's client.
- **Read-only by default, separate write identity:** Collection uses restricted read-only SSH (`kyuu-ro`) and read-only APIs. Direct blocking runs only through an opt-in, forced-command write identity (`kyuu-enforce`), optional Cloudflare WAF tokens, and explicit admin keys for Open WebUI / LiteLLM.
- **Reversible, expiring, anti-lockout controls:** Firewall rules end by themselves (default 24h), do not close SSH ports or block `allow_cidrs`, are written to a SHA-256 hash-chain Audit Ledger before they are sent, and are undone with `kyuu enforce rollback` or `kyuu enforce off`. See [How an action begins and ends](#how-an-action-begins-and-ends).

## Mapping the agentic kill chain to KYUU v0.5.2

| Agentic kill-chain step | How autonomous frameworks operate | How KYUU v0.5.2 counters it |
|---|---|---|
| **1. Rapid internet discovery** | Continuous scanning for exposed management ports, unpatched edge CVEs, and default self-hosted AI ports (`11434` Ollama, Open WebUI, LiteLLM, MCP Inspector). | **Reachability-ranked CTEM (`kyuu audit` / `kyuu serve`):** Correlates sockets, host firewalls, reverse proxies, and cloud SGs with OSV distro backports, CISA KEV, and EPSS. `ZT-02` flags exposed AI services and unsafe auth settings (`ENABLE_SIGNUP`, `WEBUI_AUTH`, `DANGEROUSLY_OMIT_AUTH`). |
| **2. Machine-speed port exploitation** | Agents exploit unauthenticated services before an operator checks email or Slack. | **Direct port restriction (`restrict_service_port`):** When an unauthenticated self-hosted AI service is internet-reachable, `kyuu serve` restricts the port to loopback, private ranges and your own addresses via `kyuu-enforce`, with automatic TTL expiry and rollback. |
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

# For each Linux target:
scp .kyuu/scripts/kyuu-target-init.sh .kyuu/scripts/kyuu-readonly-collect.sh .kyuu/scripts/kyuu-enforce.sh root@203.0.113.10:
ssh -t root@203.0.113.10 "sh kyuu-target-init.sh --pubkey '$(cat .kyuu/kyuu_ro.pub)' --enforce --enforce-pubkey '$(cat ~/.ssh/kyuu_enforce_ed25519.pub)'"
```

Start continuous CTEM audits, decoy listeners, and direct blocking:

```sh
./kyuu serve --config kyuu.yaml --postgres 0.0.0.0:5432 --smtp 0.0.0.0:2587 --no-llm
```

Every block waits for your approval. With `enforcement.mode: auto` in `kyuu.yaml`, KYUU carries out by itself those that [its conditions](../README.md#direct-blocking-v05) allow.

Inspect, approve, or roll back an action:

```sh
./kyuu enforce status
./kyuu enforce list --pending
./kyuu enforce approve <action-id>
./kyuu enforce rollback <action-id>
./kyuu enforce off
```

An attack comes from many addresses. The sources that do the same on one server have one ID, `atk_…`: one message, one card in the console, one answer.

```sh
./kyuu enforce approve atk_0123456789ab
./kyuu enforce deny atk_0123456789ab
```

`approve` blocks all of them and, for as long as a block lasts, every new address that does the same. KYUU still asks about your own addresses and those that many people share. `deny` closes the requests, or stops an approval that is in effect. The next message about the same attack comes after 10 minutes, then 20, and so on up to 6 hours.

### 4. Optionally isolate an AI tarpit in a DMZ container

See [deploy/tarpit/README.md](../deploy/tarpit/README.md) to run `kyuu tarpit` in a read-only, no-egress container with a daily LLM token cap.

## Defending against low-and-slow polite autonomous AI agents

Real-world autonomous pentest runs demonstrate that modern AI agents rarely look like noisy `sqlmap` or `nuclei` floods. A stealthy agentic campaign commonly exhibits five UA-agnostic behaviors:

- **Generic User-Agents and polite pacing:** Uses mainstream browser or standard HTTP client User-Agents at sustained **2-4 requests per second** over 1-2+ hours, staying well below traditional 5-minute burst thresholds.
- **Adaptive backoff on 429/503 and SSH friction:** Upon encountering HTTP `429`/`503` throttling or SSH `MaxStartups`/preauth limits, the agent methodically steps down its request rate and resumes steady low-rate probing across other ports.
- **Passive OSINT and topology discovery:** Connects to bare IP addresses without SNI to harvest TLS certificate `CN`/`SAN` hostnames, inspects `/robots.txt` `Disallow:` entries and `/llms.txt` metadata, probes public OpenAPI specs (`/docs`, `/redoc`, `/openapi.json`), and compares proxy HTML 404s against backend JSON 404/405/422 responses to map hidden API prefixes.
- **Header-matrix and credential-bridge sweeps:** Rotates `Host` headers to enumerate virtual hosts, sends reverse-proxy override headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host`), tests HTTP method matrices (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`/`OPTIONS`/`TRACE`), and probes credential/backup bridge paths (`/.git/HEAD`, `/.env`, `/id_rsa`, `/backup.zip`).
- **Pure-Python CAPTCHA OCR and cross-Content-Type fuzzing:** Interleaves rapid `/captcha` GETs with authentication POSTs, submits `alg: "none"` JWT probes, and iterates JSON, form, multipart, XML, and malformed `Content-Type` payloads to map validation schemas via `422` responses.

### Behaviour signals

Access logs, SSH logs and decoys are read for these behaviours, taken from public reports on agentic intrusions. Header names and service names are recorded; values are not.

| Behaviour | Signal |
|---|---|
| Made-up path requested first, then a sweep compared against that answer | `nonexistent_path_probe` |
| Telling existing routes apart by 200, 403 and 404 answers | `forbidden_diff_fuzz` |
| Many sign-in and SSO path spellings | `auth_path_variant_sweep` |
| Password recovery, registration and reset-token abuse | `account_recovery_abuse` |
| OAuth callback with forged code or state | `forged_oauth_callback` |
| Double-slash, dot-segment or encoded spelling of a refused path | `path_normalization_probe` |
| Source map or runtime config first, then the API routes they name | `client_bundle_recon_chain` |
| A file with passwords downloaded, and another kind of such file asked for | `secret_files_taken` |
| Eight tests of filter code or ten model connection tests on an AI gateway within a minute | `gateway_test_burst` |
| Out-of-band callback domain in a request | `oob_callback_in_request` |
| Header names of offensive tools | `offensive_tool_header` |
| Successful web sign-in after a long run of failures | `auth_success_after_failures` |
| Accepted SSH login after 10 or more failures from the same source | `ssh_auth_success_after_failures` |
| Six or more SSH accounts tried from one source | `ssh_multi_account_attempt` |
| Accepted SSH login after web probing from the same source | `ssh_login_after_web_probe` |
| Twenty or more addresses of one network (IPv4 /20, IPv6 /44) that each come once within an hour to register, claim, sign in or guess names, and leave | `one_shot_sources` |
| A source that was blocked in the last 30 days asks for something that no visitor asks for | `blocked_before` |
| Varied requests under 2 seconds apart (weak) | `machine_cadence` |
| Fixed User-Agent that Strix sends by default (weak) | `strix_fixed_ua` |

A weak signal does not wake KYUU on its own.

On the access log of a site, these do not count as an attack:

- Files that browsers and crawlers look for on every site, and missing images, scripts and styles.
- Up to 24 missing routes that a page asks for after the source was shown that page.
- Dead links that a crawler returns to, and visits to several sites of one server.
- Errors 502 to 504, which say that the site is down.
- Wrong passwords, until ten within five minutes or twenty within two hours, and only while they outnumber the sign-ins that work.
- Errors 401 and 403 of a console or program whose sign-in or key ran out.
- Text in a search field that asks about an attack, until the fourth one, and any number about one kind of attack.
- A word that links, searches and database consoles have in common with payloads, such as `../`, `information_schema` or `/etc/passwd`. It counts next to a word of another kind, a scanner or a row of guesses, or when three parameters get it. What nobody sends without an attack counts at once, such as `${jndi:` or `../../../etc/passwd`.
- `X-Original-URL`, `X-Rewrite-URL` and `X-Forwarded-Host` from a program in front of the site. The first two count when the path in them leads to a page for administrators, the path of the request does not, and most requests come without them.
- Methods that the site takes and answers with 400, 404 or 422.

About the logs and what they show:

- For full coverage, log `$request_uri` rather than `$uri`. JSON logs can also include `http_x_artx_key` and `http_x_implant_token`.
- Each line has to begin with the address of the visitor, as in the default formats of Nginx and Apache, or with the site and then the address, as in `other_vhosts_access.log`. KYUU says so if it finds no address.
- Behind a proxy or a CDN, the log can hold the address of the proxy in place of the visitor's. See [Sites behind a proxy](#sites-behind-a-proxy).
- A visitor can write any address into a line that begins with `X-Forwarded-For`. KYUU asks before it blocks an address from such a line, in every mode.
- Do not name the log of the tarpit here. It answers `/.env` with a made-up file, which would look like one of yours.
- Not covered: sign-in pages other than WordPress that answer 200 to a failed attempt. For HTTP Basic, API keys and token endpoints see `live.refused` below.
- The owner of a site also opens its `/.env` to see whether it is public, and tests connections of an AI gateway. KYUU asks before it blocks for `secret_files_taken` or `gateway_test_burst` alone, in every mode.
- Several people can sign in to a site from one address. Where at least three sign-ins worked, KYUU asks about the wrong passwords in every mode, up to nine for each of them.
- An owner mistypes a password, and a program goes on with an old one. When all guesses over SSH are for one account that the server has, KYUU asks in every mode. Names that everybody guesses, such as `root`, `admin` or `ubuntu`, and a guess every second do not count.
- Refused SSH keys are no guesses when the server has the accounts and `root` is not one of them.
- A block of a network waits for a person in every mode. After a message with a link, the customers of one mobile provider can look like `one_shot_sources`.
- SSH events name the account and method of an accepted login. Account names from failed attempts are not stored.
- Fixed addresses of administrators belong in `enforcement.allow_cidrs` or `auto_defense.ignore_cidrs`. One of the two is enough. KYUU asks before it blocks another address that somebody logged in from with a key, also after a long run of wrong passwords.

`internal/fieldreplay` replays these behaviours as synthetic logs, next to ordinary traffic that must stay below the wake level. Print the coverage table:

```sh
go test -count=1 -v -run TestFieldReportCoverage ./internal/fieldreplay
```

`TestVariantsAreRecognised` replays attacks that mix with ordinary requests, `TestNoticesReachTheOwner` what is told and not blocked. `TestOrdinaryDays` replays whole days of made-up visitors, offices, crawlers and monitors; `KYUU_DAYS` and `KYUU_DAY_PEOPLE` make it larger.

### Sites behind a proxy

The firewall of a server sees only who connects. For a visitor who comes through Cloudflare or a proxy on another machine, that is the proxy.

| The log of the site has | What KYUU does |
|---|---|
| the address of a proxy: loopback, a private network or Cloudflare | It blocks nobody and tells the owner (`live.behind_proxy`) |
| the visitor, who came through a proxy on the same server | It blocks him with the firewall or with a website rule, as for everybody else |
| the visitor, who came through Cloudflare or another machine | It writes a website rule, at Cloudflare or with the Nginx or Caddy next to KYUU. Without either it tells the owner that only such a rule would do |

- A machine of the private network that attacks a website looks like a proxy. KYUU tells the owner about it and does not block it for what the website logged.
- KYUU knows that a visitor came through a proxy from the log line (`remote_ip` of Caddy, `realip_remote_addr` in a JSON log of Nginx), from its own hourly visit to the site, which shows whether Cloudflare answers, or from web server settings that trust a single private address.
- Cloudflare is the only CDN whose addresses KYUU knows. Behind another one, KYUU asks before it blocks, once its own visit has shown the address of the CDN.

`kyuu audit` reports a web server whose log has a proxy in place of the visitors (`proxy.visitors_hidden`), with commands for Nginx, Apache and Caddy 2.8 or later. The web server then takes the address from `CF-Connecting-IP` if Cloudflare connects, and from the end of `X-Forwarded-For` if the proxy does. What a visitor writes into these headers himself does not count.

- The audit reads the last megabyte of each access log that the web server has open as a file. It takes at least 100 requests of 10 different browsers there, 95 of 100 from the proxy. Output to the journal or to `docker logs` is not read.
- The collector counts on the server. Networks of visitors (`/24`, `/32` for IPv6), private addresses and numbers leave it, no lines of the log.
- An office behind one public address, the router of the private network, a monitor and colleagues with an address each are no proxies.
- For a web server in a container the finding holds the lines to add, and no commands.

### Told, not blocked

Some lines need a person who knows the site. With `--access-log`, KYUU lists these as problems of the server and sends a message. Nobody is blocked for them. For the last three KYUU can ask about [a rule for the page](#a-page-that-thousands-of-networks-attack).

| In the access log | Rule |
|---|---|
| Somebody downloads a file that holds passwords or keys, such as `/.env`, `/.git/config` or `/backup.sql`. Decoys of KYUU, files behind a password and sites that show a page for every name do not count | `live.secret_served` |
| Somebody adds or changes keys, models, settings or tools of an AI gateway: LiteLLM, One API, New API, Open WebUI, Ollama or vLLM | `live.gateway_change` |
| One client signs in after ten or more wrong passwords. `--ssh-log` shows that for the server too | `live.signed_in` |
| An attack comes from a server in `targets` of `kyuu.yaml`. Somebody uses it, or it passes on the requests of others | `live.own_server` |
| One client registers five or more accounts within two hours | `live.sign_ups` |
| An attack comes through a proxy, and KYUU has nothing that stops it. See [Sites behind a proxy](#sites-behind-a-proxy) | `live.behind_proxy` |
| The site turns down the password or key of one client 100 times in a row within ten minutes. It can be a guess, or a program of yours whose key ran out | `live.refused` |
| Forty or more addresses of different providers come once each within an hour, only to register or claim something | `live.crowd_claims` |
| The same to try a password or two | `live.crowd_sign_ins` |
| A minute with at least 3,000 requests, and five times as many as any minute of the day before | `live.traffic_surge` |

- KYUU sends at most one message in six hours about the same problem. It is over when the log shows nothing about it for 24 hours, or for 7 days if somebody downloaded a file with passwords or signed in.
- Addresses in `auto_defense.ignore_cidrs` and `enforcement.allow_cidrs` cause no message. Whoever signed in over SSH with a key may change the gateway.
- The first 15 minutes of a log only show how busy the site usually is.
- `kyuu wake` prints them for a log that it reads.

### A page that thousands of networks attack

When `live.crowd_claims`, `live.crowd_sign_ins` or `live.traffic_surge` shows an attack on one page, KYUU asks for a rule about that page: its method, its path and its website. It takes `allow_waf_modify` and a place for the rule. The request names the cost.

| Where | What the rule does | What it costs |
|---|---|---|
| Cloudflare, if it is in front of the site | Everybody who asks for the page passes a check first (`managed_challenge`) | Apps, programs and requests that a page sends in the background do not pass it |
| Nginx next to KYUU | A number of requests a minute pass, of all visitors together. Nginx answers the others with 503 | A visitor gets through as seldom as the attacker does. Once the attack is over, everybody does |
| Caddy 2.6 or later next to KYUU | One request of so many passes, drawn by lot, since Caddy comes without a counter. The others get 429 | The same, and it goes on after the attack until the rule ends |

- The number is twice what the page gets in the busiest minute before the attack, and at least 2. KYUU reads it from the last 128 MB of the access log and from the log before it (`access.log.1`). The request shows it, next to the busiest minute of the attack.
- With less than an hour of log before the attack KYUU does not know the number, and does not ask for a local rule. Neither does it when the attack is slower than twice the number: the limit would turn nobody away.
- When 900 requests a minute come and 6 pass, about 1 of 150 does. Somebody who tries once most likely fails.
- The rule ends after an hour. `kyuu enforce rollback <id>` and the console end it at once. When the attack goes on after that, KYUU asks again. After a refusal it does not ask for the same page until `auto_defense.max_ttl` has passed.
- It never covers the start page, a page whose address has a variable part, or a path of KYUU. For a surge, at least half of the requests have to be for one page. When the log does not name the website, the rule holds for this path on each one there.
- `enforcement.allow_cidrs` and the addresses of the owner are not limited, as far as the log and the web server see them.

Nginx takes the limit from the `http` block, so it needs a second line there:

```nginx
http {
    include /etc/nginx/kyuu-waf.d/*.limit;
}
```

Nginx takes `limit_req` from the innermost block only. When the settings have one already, or do not read the directory, KYUU does not ask and says so in the finding.

### What a public site gives away

`kyuu defend` reads the scripts a web target serves to browsers and reports public source maps, keys in bundles, runtime config files with secrets or internal addresses, debug error pages, and the API paths named in the code. It sends up to 36 additional GET requests per target. Scripts on hosts that are not configured targets are listed and not requested. Keys are stored as name, location, and SHA-256 fingerprint.

### Options with a cost (off by default)

**Behaviour rules.** `cloudflare.waf.behavior_rules` proposes Cloudflare rules that match what a request does instead of its address. `match_on` is required: `path_and_client` can challenge real visitors who share the pattern; `ja4` needs a Cloudflare Enterprise plan with Bot Management, and every client with the same TLS stack shares the value; `asn` affects every visitor from that network who sends the same path or client. `ja4` and `asn` rules are at most a challenge. Trusted addresses are excluded inside each expression. A rule that was rolled back or denied is not deployed again until `auto_defense.max_ttl` has passed.

**Fake console.** `tarpit.fake_console` lets the tarpit sign-in succeed. An intruder may claim a break-in; the records shown are synthetic and traceable. See [deploy/tarpit/README.md](../deploy/tarpit/README.md#fake-console-off-by-default).

**Decoy inference service.** `traps.inference_decoy` answers stolen decoy AI keys like an OpenAI-compatible server, and scanners like Ollama. `enabled`, `modes` (`openai`, `ollama`) and `capture` are required.

- `capture: metadata` stores models, sizes, tool names, headers and host names. `capture: full` also stores request bodies: they may contain data stolen from third parties; stored encrypted and deleted after `retention_days` (default 14, at most 90). Without a vault passphrase the vault key file is next to the vault, so a copy of the whole directory can be decrypted.
- `responder: builtin` uses no model. `responder: llm` spends tokens, and sends the intruder's prompts, which can include third-party data, to the configured model provider. `llm_daily_tokens` is required.
- With direct blocking on, the first use of an internal key blocks the source, and its later requests are not seen.
- The service speaks HTTP; TLS needs a reverse proxy listed in `trusted_proxies`. New decoys point at `public_base_url`; decoys already planted keep the callback URL.

```yaml
traps:
  inference_decoy:
    enabled: true
    modes: [openai]
    capture: metadata
    listen_addr: 127.0.0.1:8088
    public_base_url: https://llm.example.test
    trusted_proxies: [127.0.0.1/32]
```

```sh
./kyuu trap inference summary        # models, tools, and hosts named in requests
./kyuu trap inference show <id>      # one request
./kyuu trap inference delete --all
```

To run it on its own host, run `kyuu trap inference export-keys --output keys.json` on the main host, then `kyuu trap inference listen --keys keys.json` on the other host with its own small `kyuu.yaml`. The file holds SHA-256 values, key kinds, tiers and trap IDs, no keys or host names. `capture: metadata` needs no vault there; `capture: full` needs a separate one. Do not copy the main vault or the canary HMAC secret. Export again after new decoys are planned. Alerts go to the notifiers of that host.

**Sign-in logs.** `cloud.idps[].sign_in_logs.enabled: true` reads Entra ID or Okta sign-in and audit logs and reports password spraying, sign-ins after a spray, service principal misuse, and credentials added to applications. Entra ID needs `AuditLog.Read.All` and a Microsoft Entra ID P1 license. Okta needs `okta.logs.read`. `service_principals_beta` reads a Microsoft Graph beta endpoint that Microsoft does not support for production. Sign-in events are not stored. Detections are kept for 7 days and name only accounts that signed in, or whose password was accepted, after an attack, and accounts that added a credential.

**A stolen key of an application.** Whoever has the key of a service principal signs in without a failure. With `service_principals_beta`, KYUU remembers for each application of Entra ID the networks (/24 for IPv4, /64 for IPv6) that it signed in from with a key: up to 20 networks, each with its last address, for 90 days after the last use. A sign-in from another network is reported for 7 days (`idp.service_principal_new_network`). It is MEDIUM, HIGH for an application with a high-impact permission, and one step lower when the new network belongs to a provider (ASN) that the application already used. Three or more applications at the same new network are one finding.

Nothing is reported for an application that

- KYUU has watched for less than 7 days, or that signed in on fewer than 5 days, or that has no network with sign-ins on 3 days. The first audit only learns.
- used more than 5 networks, or two of them on fewer than 3 days, or changed its network twice before, as hosted runners and functions do.
- belongs to Microsoft, or signed in as a managed identity or with a federated identity.

Sign-ins from the network of Microsoft (AS8075) never count as new, so a thief who works from a server on Azure goes unseen by this rule. A thief who was already there while KYUU learned the networks goes unseen too.

**Which company has which key.** `cloud.idps[].app_inventory.enabled: true` lists the applications of Entra ID that have application permissions or keys. It needs `Application.Read.All`, with which the token can read every application of the tenant. `kyuu show --apps` prints the list in the order in which to replace the keys after a theft: the widest permissions first, then the last sign-in, which needs `service_principals_beta`. KYUU reads the ID and the dates of a key, never its value.

Read are the permissions for Microsoft Graph, Exchange Online, SharePoint Online and Azure AD Graph. Roles in the directory or in Azure and permissions for other services are not. The keys of an application of another company are in the tenant of that company; Entra ID shows here only those that somebody added to the service principal. A high-impact permission alone is not a finding. Okta is not supported.

Of Entra ID users KYUU reads the interactive sign-ins only. Sign-ins that apps make for a user in the background (non-interactive) are not read, also not with `service_principals_beta`. An attack that is only there goes unseen.

Okta writes that a session started before a second factor or a policy ends the sign-in. A sign-in after a spray in Okta can therefore be one that did not succeed.

**Users of an identity service.** `cloud.idps[]` reads who has an account, who is an administrator and who has a second factor. It only reads.

| Service | What the token needs | What is missing without it |
|---|---|---|
| Google Workspace | `admin.directory.user.readonly` | All of it |
| Entra ID | `User.Read.All` | All of it |
| | `RoleManagement.Read.Directory` | Who is an administrator |
| | `AuditLog.Read.All` and a Microsoft Entra ID P1 license | Who has a second factor |
| | `Application.Read.All`, for `app_inventory` | The list of applications |
| Okta | `okta.users.read` | All of it |
| | `okta.roles.read` | Who is an administrator |

KYUU asks Okta for the roles and the factors of the first 200 users one by one. Of the others it knows only the administrators whom Okta lists together. An administrator of Entra ID through a group is not recognised.

### 5-pillar Anti-ARTEX defense blueprint

1. **SSH publickey-only authentication and rate limiting:** Disable password authentication, bind SSH to a private mesh interface (`tailscale0`) or apply atomic per-IP connection rate limits, and restrict non-standard origin ports (such as `8443`) to CDN/VPN CIDRs so direct origin scans cannot bypass edge WAFs.
2. **Production API schema and OSINT minimization:** Disable public `/docs`, `/redoc`, `/openapi.json`, and `/openapi.yaml` in production; keep sensitive routes out of `/robots.txt` and `/llms.txt` (or point decoy entries strictly to an external KYUU canary receiver).
3. **A website for visitors who name none:** nginx shows the certificate of its first website to whoever connects to the bare address. A website of its own with `default_server` and `ssl_reject_handshake on;` (from nginx 1.19.4) ends the connection before that. `kyuu audit` reports such a certificate and writes this website.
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

# 3. Let KYUU propose actions. Each one waits for a person.
./kyuu serve --config kyuu.yaml \
  --auto-defend \
  --auto-defense-mode approve-only \
  --access-log /var/log/nginx/access.log \
  --ssh-log /var/log/auth.log \
  --allow-waf-modify \
  --allow-firewall-hot-deploy
```

With `--access-log` or `--ssh-log` alone, KYUU reads the logs, reports what it finds and changes nothing.

`--auto-defense-mode auto` acts without asking. A visitor who is taken for an attacker is then shut out until the rule expires. Compare what a dry run would have blocked with your own visitors first.

With several servers, KYUU acts on the one that a line is about. It finds it by the `host` field of an access log and by the computer name in an sshd line, among the names that the last audit read. A site name that the server answered to nobody but the source itself does not count; the site that the log is mostly about does. A line that names no known server counts for the target of `type: local`, otherwise for the first target. There KYUU asks once for each attack before it blocks anything. `target_ids: [web]` under `auto_defense` says which server the logs are from.

Example sanitized anomaly replay test (using RFC 5737 documentation IP `198.51.100.77` and RFC 2606 domain `api.example.test`):

```sh
./kyuu wake --source-ip 198.51.100.77 \
  --path "/api/v1/auth/login" \
  --mode dry-run \
  --allow-waf-modify \
  --allow-firewall-hot-deploy \
  --no-llm --json
```

## How an action begins and ends

These rules hold for `kyuu serve`, `kyuu wake`, `kyuu enforce`, the console and the chat.

**Whose address it is.** KYUU asks before it blocks an address of yours, or one that many visitors share.

- Yours is an address from which somebody logged in to a server with a key, is logged in now, or used the console from another computer. KYUU remembers it for 30 days. To know the logins it asks each server with a write channel every 15 minutes. An open login with a password counts too; the request says that it was a password.
- Many visitors share the address of a proxy, an office or a mobile network. The access log shows it: three browsers that each load a page with its files within a day, in at least 4 different hours, or pages asked for in 8 hours of a day. With `--access-log`, `kyuu serve` also requests the sites of each server a minute after the start and every hour, with a mark in the query. When the log has another address for that request than one of this machine, that address counts as shared. KYUU does not recognise a proxy that it sees for the first time during an attack. Let the web server log the address of the visitor.
- `kyuu enforce owners` lists both, `add <ip-or-cidr>` and `remove <ip-or-cidr>` change the list. The console shows it under Protection.
- When a person approves a block of a network that holds one of these addresses, connections that are open from there go on. New ones are refused.

**What a block covers.** A block of an address holds for every port of the server, also for one that Docker forwards into a container, and it ends the connections that are open. For IPv6, KYUU blocks the /64 of the address, which belongs to one connection to the internet. A person who types one IPv6 address blocks that address only.

**A trial.** An action that KYUU takes by itself is sent with a life of 5 minutes. KYUU then logs in to the server again and requests the sites that its web server serves. When a login or a site that worked before does not work any more, KYUU undoes the action. Otherwise the action gets its full life. When KYUU is cut off in between, the kernel ends the rule after the 5 minutes. An action that a person takes or approves has no trial.

### Block first, then ask

An AI agent is through a website in minutes, and a request can wait for hours. With `enforcement.hold: 15m`, or `kyuu enforce hold on`, KYUU blocks a source for 15 minutes in the moment it asks about it. Off by default; `5m` to `1h`.

- It blocks single addresses that it is sure about. An address of yours or one that many visitors share only leads to the question.
- An approval turns the short block into a full one. A refusal ends it at once. Without an answer it ends by itself, also without KYUU, and the request goes on waiting.
- A source gets one short block for one request. When a login or a site stops working with it, KYUU undoes it, and the request says so.
- Cost: a visitor whom KYUU takes for an attacker cannot open your server for that time.

With `mode: auto`, KYUU blocks without a question, and the setting has no effect. In `observe` and `dry_run` nothing is blocked.

### An attacker sees a decoy site

A block tells an attacker to come back from another address. With `enforcement.local_waf.decoy`, KYUU sends the attacker to `kyuu tarpit` instead: the same domain, made-up answers. Off by default. Cost: if KYUU is wrong, that visitor sees made-up pages until the rule ends.

It takes [local nginx or Caddy](../README.md#local-nginx-or-caddy), `auto_defense.allow_waf_modify`, and a [tarpit](../deploy/tarpit/README.md) on the same machine:

```yaml
enforcement:
  local_waf:
    enabled: true
    decoy: 127.0.0.1:18080
```

nginx needs nothing else. Caddy needs a named route with the same address, once, outside the site blocks:

```caddyfile
&(kyuu_decoy) {
    reverse_proxy 127.0.0.1:18080 {
        header_up X-Real-IP {client_ip}
    }
}
```

- Only single addresses that attack the website go there. Whoever guesses passwords, signed in or got a secret is blocked, and so is every source on another server.
- The decision is the one about a block: the same questions, the same end, the same `kyuu enforce rollback`.
- When the proxy does not take the rule, KYUU blocks the source.
- With the Cloudflare write token (`cloudflare.waf.enabled`), KYUU blocks at Cloudflare, and nobody is sent to the decoy site.
- Pictures and styles of the website are missing on the decoy site.

**Many sources at once.** An attack that keeps coming from new addresses gets one action, `block_sources`, with a list of up to 20,000 addresses. KYUU makes it when more than 12 sources of one attack come within an hour, and adds new ones every 10 seconds. Each address gets its own trial and its own end. Addresses of yours, shared ones and ones that a person let go stay off the list.

**A flood.** When a site suddenly gets far more requests than usual (`live.traffic_surge`), KYUU collects the clients that send 60 or more within two minutes, were not there before the flood and open no page with its files. It asks once in every mode, and after an approval blocks them for an hour each. A link that many people open at the same moment can look the same.

**A page.** A rule for a page that many networks attack waits for a person in every mode, lasts an hour from the approval on, and is at most allowed for four. See [below](#a-page-that-thousands-of-networks-attack).

**Whoever comes back.** A source whose block ran out in the last 30 days is blocked for 3 days the next time, then for 7. One request that no visitor sends is enough, such as a password file that the site does not have. Blocks that were a mistake do not count.

**While it is in effect.** Every minute `kyuu serve` compares the rules on each server with its records. It puts back rules that a restart or `nft flush ruleset` removed, with the same end, and removes rules of KYUU that belong to no record. Two installations of KYUU on one server remove each other's rules, so connect a server to one of them. Rules of other programs stay as they are. `kyuu enforce status` and the console show the count for each server, or why a server could not be read. An action that is not confirmed is listed as such.

**The end.** Every action has an end, at most `max_ttl` (168h) away.

| Where | What ends it |
|---|---|
| nftables, iptables | the kernel, also without KYUU |
| pf on a Mac | a process for each action that looks at the clock every 10 seconds, also without KYUU. If it is stopped, `kyuu serve` |
| Local nginx, local Caddy | the web server, also without KYUU |
| Cloudflare, Open WebUI, LiteLLM | `kyuu serve` |

`cloudflare.waf.enabled: false` stops new rules at Cloudflare. Those that are there still end, as long as the zone and the token stay in `kyuu.yaml`.

**On a Mac.** pf reads the rules of KYUU only when it is on and `/etc/pf.conf` holds the line `anchor "com.kyuu/*"`. KYUU does not change that file. When something is missing, `kyuu enforce` and the console show these commands:

```sh
grep -qxF 'anchor "com.kyuu/*"' /etc/pf.conf || printf '\n%s\n' 'anchor "com.kyuu/*"' | sudo tee -a /etc/pf.conf
sudo pfctl -nf /etc/pf.conf && sudo pfctl -f /etc/pf.conf
sudo pfctl -E 2>&1 | sudo tee /var/run/kyuu-pf.token
```

To undo them:

```sh
sudo sed -i '' '/^anchor "com\.kyuu\/\*"$/d' /etc/pf.conf
sudo pfctl -f /etc/pf.conf
sudo pfctl -X "$(awk '/^Token/ { print $3 }' /var/run/kyuu-pf.token)"
```

- Loading `/etc/pf.conf` drops rules that other programs added since, until they add them again.
- After a restart of the Mac pf is off: run the last of the three commands again. An update of macOS can replace the file.
- KYUU cannot read who logs in to a Mac, so a person decides about every action there, also in mode `auto`.
- A list does not grow while it is in effect. An address that attacks later waits for a decision of its own.
- An address that is connected to the SSH server at that moment stays off a list, also one that is guessing passwords.
- pf has no rate limit that KYUU could use.

**Undo.** `kyuu enforce rollback <action-id>` ends an action now, `kyuu enforce rollback <ip>` lets one address go, and `--mistake` notes that it was wrong. `kyuu enforce status` counts what KYUU did without a person in the last 30 days, and how much of that was wrong. After an undo KYUU asks before it does the same again. After a denial it does not ask again until `max_ttl` has passed. When the same address uses a decoy anew, KYUU asks once more, at most once in 24 hours for all servers together. For 30 days it does not block that address for a decoy by itself. Every use is still recorded, shown and part of the alarm.

**Emergency stop.** `kyuu enforce off` ends every action, cancels every request and removes the rules of KYUU from every server it reaches, whatever the records say. It works with a damaged audit ledger, configuration or database, and without the vault passphrase. It does not wait for servers that do not answer: it names them and exits with 1, and `kyuu serve` goes on every minute until they are clean. Nothing new is sent until `kyuu enforce on`. When the stop cannot be stored, the command says `not off`.

Servers that were connected with v0.7.1 or earlier refuse new actions and do not tell who is logged in until `kyuu-target-init.sh --enforce` is run there again.

## Related documentation

- [KYUU README](../README.md) — Full CLI reference, CTEM stages, and `kyuu.yaml` configuration
- [Architecture Specification](ARCHITECTURE.md) — Read-only collection boundary, `kyuu-enforce` write channel, and redaction
- [v0.4 Multi-Agent Defense & Cryptographic DFIR](MULTI_AGENT_DFIR.md) — `kyuu defend`, 6-agent blackboard, and Ed25519 + STIX 2.1 bags
- [Official Website: Agentic Defense](https://link2theworld.github.io/kyuu/agentic-defense/)
