<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/kyuu-logo-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/kyuu-logo.png">
  <img src="docs/brand/kyuu-logo.png" width="140" alt="KYUU — self-hosted continuous threat exposure management (CTEM)">
</picture>

# KYUU — looks after your servers

**Where can an attacker get in, what do you fix first, and how? KYUU tells you.**

Self-hosted server security (CTEM), free, with public source code, on your own computer.

[![Latest Release](https://img.shields.io/github/v/release/Link2theWorld/kyuu?style=flat&color=B83A73)](https://github.com/Link2theWorld/kyuu/releases/latest)
[![CI](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml/badge.svg)](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml)
[![License: MINTNC-1.0](https://img.shields.io/badge/License-MINTNC--1.0-10b981.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

[What it does](#what-it-does) · [Get started](#get-started) · [Questions](#questions) · [More it can do](#more-it-can-do) · [For security people](#for-security-people) · [Website](https://link2theworld.github.io/kyuu/)

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/en/overview-dark.webp"><img src="docs/images/en/overview-light.webp" width="900" alt="The overview of KYUU: an intrusion, the security score, alerts and servers"></picture>

</div>

## What it does

<table>
<tr>
<td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/en/alerts-dark.webp"><img src="docs/images/en/alerts-light.webp" width="100%" alt="Alerts, the most urgent first"></picture><br><b>Finds problems</b><br>It logs in to your servers and looks, without changing anything. The most urgent problem comes first.</td>
<td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/en/fix-dark.webp"><img src="docs/images/en/fix-light.webp" width="100%" alt="The steps and the command that fix a problem"></picture><br><b>Shows the fix</b><br>Every problem says how to fix it. Most come with a command to copy.</td>
</tr>
<tr>
<td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/en/intrusions-dark.webp"><img src="docs/images/en/intrusions-light.webp" width="100%" alt="The path of an intrusion and what to do"></picture><br><b>Catches intruders</b><br>It leaves fake passwords on your servers. Whoever uses one has broken in, and you hear about it at once.</td>
<td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/en/chat-dark.webp"><img src="docs/images/en/chat-light.webp" width="100%" alt="The chat handles an intrusion"></picture><br><b>Does what you ask</b><br>Tell it in plain words. Connect the AI you already use, or none.</td>
</tr>
</table>

It can also keep attackers out. It asks you first, each block ends by itself, and you can undo it at any time.

```mermaid
flowchart LR
    A["Your computer<br/>KYUU runs here"] -- "logs in and looks, changes nothing" --> B["Your servers"]
    A -- "tells you when something happens" --> C["Your phone and mail"]
```

## Get started

You need a Mac or Linux computer and a server of your own. On Windows, [start here](#windows). No server? [Look at the sample](#demo) first.

### 1. Download

Open a terminal, paste this line, and press Enter. It picks the right version by itself, about 60 MB.

```sh
curl -fL "https://github.com/Link2theWorld/kyuu/releases/download/v1.0.1/kyuu_v1.0.1_$(uname -s | tr A-Z a-z)_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" -o kyuu && chmod +x kyuu
```

### 2. Open

```sh
./kyuu serve --dashboard --dashboard-interactive
```

Open <http://127.0.0.1:8787> in your browser. Keep the terminal open: KYUU stops when you close it.

### 3. Add your server

<div align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/en/add-dark.webp"><img src="docs/images/en/add-light.webp" width="760" alt="Add a server: address, login and port"></picture></div>

1. Choose "Add a server". Enter its address and your login, and choose a passphrase. **Remember the passphrase**: KYUU asks for it at the next start.
2. The page shows a command. Open a second terminal, paste it, and type your passwords there.
3. At the first login the terminal shows the fingerprint of the server. Compare it, then type `yes`.
4. Go back to the page. The first check starts by itself.

When it does not work, the page says why and what to do.

<details id="demo">
<summary><b>No server? Look at the sample</b></summary>

Three made-up servers, one of them with an intrusion. Nothing of yours is touched.

```sh
(export KYUU_PASSPHRASE="kyuu-demo-ephemeral-passphrase"
./kyuu demo --work-dir ./lab --simulate-intrusion --no-llm
./kyuu --config ./lab/kyuu.yaml serve --dashboard --dashboard-interactive)
```

Open <http://127.0.0.1:8787> in your browser. Afterwards press Ctrl+C and delete the folder `lab`.

</details>

<details id="levels">
<summary><b>New to all this? Play the levels</b></summary>

<div align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/en/level-dark.webp"><img src="docs/images/en/level-light.webp" width="760" alt="The first question: what is a server?"></picture></div>

Guard a small town for five nights by picking answers to picture questions. Then fix the first problem on your own server.

After step 2, open <http://127.0.0.1:8787/levels>.

The record page shows a rank from what you did on real servers, and saves it as a picture without names or addresses. The leaderboard is read from the project website only when you ask for it. To join it, you send a public GitHub issue yourself.

</details>

<details id="windows">
<summary><b>On Windows</b></summary>

KYUU has no Windows version. It runs in WSL, the Linux that comes with Windows.

1. Open PowerShell as administrator and run the command below. Restart when it asks, then open Ubuntu from the Start menu and choose an account and a password:

   ```powershell
   wsl --install
   ```

2. Run all other commands in the window of Ubuntu, with [the steps for Linux](#1-download).
3. Open <http://localhost:8787> in the browser of Windows. KYUU stops when the window of Ubuntu is closed.

If the key file for your servers is in Windows, copy it first. Replace `you` with your Windows user name:

```sh
mkdir -p ~/.ssh && cp /mnt/c/Users/you/.ssh/id_ed25519 ~/.ssh/ && chmod 600 ~/.ssh/id_ed25519
```

</details>

<details id="move">
<summary><b>Several servers, or fail2ban on them</b></summary>

Choose **Assets → Move in**. KYUU reads `~/.ssh/config`, connects all the servers you choose with one command, and asks what becomes of fail2ban: keep it, use KYUU instead, or use both. You can undo all of it.

If you prefer the keyboard, the round button at the top right switches the console to typing.

[How moving in works](docs/MOVE.md)

</details>

<details id="systems">
<summary><b>Supported systems</b></summary>

| | |
|---|---|
| Computer that runs KYUU | macOS 13 or later, Linux. Windows 10 (2004 or later) and 11 [through WSL](#windows) |
| Servers that KYUU checks | Ubuntu, Debian, Fedora, and other Linux. Windows Server 2019 or later, Windows 10 and 11 ([connected in a terminal](#3b-onboard-windows-hosts), no domain controllers) |

Every fix was [tried](docs/FIXES.md) on Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, and Fedora 45.

</details>

<details id="verify">
<summary><b>Check that the download is genuine</b></summary>

`SHA256SUMS` is signed by KYUU's release workflow. Check the signature, then check the binary against it:

```sh
base="https://github.com/Link2theWorld/kyuu/releases/download/v1.0.1"
curl -fL -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"

cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Link2theWorld/kyuu/.github/workflows/release.yml@refs/tags/v1.0.1" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

# Use the same platform name as the download; on macOS use `shasum -a 256 -c -`
grep ' kyuu_v1.0.1_linux_amd64$' SHA256SUMS | awk '{print $1"  kyuu"}' | sha256sum -c -
```

Both commands must print `Verified OK` and `kyuu: OK`.

</details>

## Questions

<details>
<summary><b>Does it change my servers?</b></summary>

A check changes nothing. Connecting a server adds a read-only account, `kyuu-ro`, and a few scripts that look.

You run the fixes yourself. Blocking is off until you turn it on, and then asks you each time unless you choose otherwise.

</details>

<details>
<summary><b>What does it cost?</b></summary>

KYUU is free. If you connect an AI, it runs on your own account, and that company charges you.

</details>

<details>
<summary><b>Who can use it?</b></summary>

Every person, also to earn money. For a company it depends on where it is registered and run: those in mainland China, Hong Kong, Singapore, India and other listed places cannot use it, and neither can people who work for them as part of that work. [The full list](https://link2theworld.github.io/mintnc/guide/who-can-use-mintnc/)

</details>

<details>
<summary><b>Do I need an AI?</b></summary>

No. Finding problems, ranking them, fixes, alerts and blocking all work without one.

</details>

<details>
<summary><b>Who gets my data?</b></summary>

KYUU sends the project nothing. Results and keys stay on your computer.

Looking for new versions, comparing known flaws, notifications and an AI each wait until you turn them on. [What each one sends, and to whom](docs/PRIVACY.md)

</details>

<details>
<summary><b>Can it lock me out?</b></summary>

KYUU never closes an SSH port. It asks before it blocks an address from which you logged in with a key lately. Each block ends by itself, after 24 hours unless you change that.

An address it has not seen yet can be blocked, for example after many wrong passwords. To lift every block at once:

```sh
./kyuu enforce off
```

</details>

<details>
<summary><b>What happens when my computer is off?</b></summary>

While it is off or asleep, KYUU checks nothing and sends no alerts. Blocks that are already on a server stay and end by themselves.

To keep KYUU running, put it on a computer that stays on and [let it start by itself](docs/UPKEEP.md#always-on--一直开着).

</details>

<details>
<summary><b>How do I get rid of it?</b></summary>

[Remove KYUU](docs/UNINSTALL.md) from your servers and your computer.

</details>

More: [all questions](docs/FAQ.md) · [when something goes wrong](docs/TROUBLESHOOTING.md)

## More it can do

<details id="notify">
<summary><b>Tell me when something happens</b></summary>

Open **Settings → Notifications** and choose one: a push to your phone (ntfy), Telegram, Discord, Slack, Teams, or your mailbox.

Findings route straight to the tools you already check: **Telegram, ntfy, Email, Discord, Slack, Microsoft Teams, PagerDuty, Linear, GitHub Issues, GitLab Issues, Jira Cloud, SARIF v2.1.0, JSONL, and self-contained HTML reports**.

Messages come in English, Chinese, Korean, or Japanese (`notifiers.language: en | zh-CN | ko | ja`).

</details>

<details id="block">
<summary><b>Keep attackers out</b></summary>

Open **Protection**, choose "Turn on blocking" and a server, and run the command from the page in a terminal. It adds one more account to the server, `kyuu-enforce`, which can only change firewall rules.

| Mode | What happens |
|---|---|
| Read only | Nothing is blocked |
| Ask me first (default) | Every block waits for your OK |
| Automatic | KYUU blocks when it is sure, then tells you. Otherwise it asks |

[All rules and settings of blocking](#direct-blocking)

</details>

<details id="decoys">
<summary><b>Place decoys</b></summary>

Open "Intrusions", choose "Place decoys", pick the servers, and type their passwords in the terminal. KYUU puts one file on each server, with a fake login for another one. It adds no account. When somebody tries that login, KYUU alerts you. No public address is needed.

- KYUU reads the login logs every 2 minutes. While the computer sleeps it sees nothing. Afterwards it reads what it missed, up to 14 days.
- Works on Linux with the systemd journal. The log level of SSH must be INFO or more detailed.
- Each file holds the address of another server of yours. Leave out servers that must not know of each other.
- A login by you or by an AI of yours raises the alert too.
- It finds only people who try the login, and does not replace updates.
- A file that somebody changed stays on the server when its decoy goes. The page and the terminal name it.
- Remove the decoys before you go back to an older version.

</details>

<details id="cloudflare">
<summary><b>Connect Cloudflare</b></summary>

On the Assets page, choose "Add" → "Cloudflare". Step 1 opens Cloudflare's token form with the read permissions filled in; KYUU checks the token and lists your active sites. For most tokens Cloudflare does not tell whether they can also write, so take the form as it is filled in. Step 2 (optional) takes a separate blocking token (`Firewall Services: Edit` and `Zone → Zone WAF → Edit`) for one site. Tokens stay in the encrypted vault and never enter `kyuu.yaml` or the audit ledger. Each site appears next to your servers with the attacks that Cloudflare stopped in 24 hours and 7 days. In the chat, ask who attacks the site, or have an address blocked at Cloudflare; blocking works for one site. Once blocking is connected, "Try a block" in the same window blocks an address that nobody uses (`192.0.2.1`), checks that the rule is there, and removes it.

</details>

<details id="chat">
<summary><b>Connect an AI and use the chat</b></summary>

Choose it on the **Chat** page: the Claude Code, Codex or Antigravity you are signed in to on this computer, Ollama, or an API key.

Ask in plain words, and a team of agents checks servers, follows a suspicious process, reads the source code of your program, blocks an address, or fixes an alert. Three modes: read only, ask me first (the default), and automatic. Reading code sends it to the AI you chose. [What the agents can do](docs/ARCHITECTURE.md#tools)

</details>

<details id="abuse">
<summary><b>Report attackers</b></summary>

`kyuu abuse` finds attackers in your logs, asks the address registries where their networks take reports, and writes a letter to each with the log lines. You read them, change them, and send them, in the terminal or on the Protection page of the console, from your own mailbox or straight from the server on port 25. On the page you pick a day, a period or one recorded event, or you ask for it in Chat, and set up the mailbox there too. Nothing leaves before you agree. Setup in [docs/ABUSE_REPORTS.md](docs/ABUSE_REPORTS.md).

</details>

<details id="sites">
<summary><b>Help people find my website</b></summary>

Open **Assets → Sites** and choose a website. KYUU lists what search engines and AI cannot see, and Claude Code or Codex changes it in a copy. Only the changes you choose reach your folder.

[How a website is found](docs/SITES.md)

</details>

<details id="token">
<summary><b>Open the console from elsewhere, and set a token</b></summary>

If KYUU runs on another machine, run this on your computer first, with the account and address of that machine:

```sh
ssh -L 8787:127.0.0.1:8787 root@203.0.113.20
```

Without a token, the console opens only on the computer of KYUU, at `127.0.0.1` or `localhost`, and through such a tunnel. The account of the tunnel has to be one that can log in to the system, not one with `nologin` as its shell. Before you put anything in front of it that passes on requests, such as nginx, Caddy, frp or a forwarded port, set a token of 16 characters or more. Otherwise strangers can get in.

Set a token as well when other people have accounts on this computer. Without one, any of those accounts can open the same address and see your servers and their problems, and with `--dashboard-interactive` change settings.

```sh
./kyuu vault set console_token
```

```yaml
dashboard:
    auth_token_vault_ref: console_token
```

After the next start, every browser signs in with the token, and signs in again when KYUU was restarted. The reverse proxy has to serve HTTPS and pass on the host name and the address of the visitor. Without the address, the wrong guesses of strangers make you wait too:

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
}
```

</details>

<details id="upkeep">
<summary><b>Backups, upgrades, always on</b></summary>

**Settings** in the interactive console looks for new versions, compares the software of your servers with known flaws every day, and makes and restores encrypted backups. Each daily request waits for your choice, and the page says what it sends. It can also write a daily summary, and it shows how much of the disk KYUU takes. The same backup from a terminal:

```sh
./kyuu backup create kyuu.backup
./kyuu backup restore kyuu.backup   # on another computer, or after a loss; stop kyuu serve first
```

[Keeping KYUU in order](docs/UPKEEP.md) also says how KYUU starts by itself and how to upgrade it. To take it off again, see [Remove KYUU](docs/UNINSTALL.md).

</details>

## For security people

<details id="full">
<summary><b>What KYUU is, in full</b></summary>

**Read-only checks that putthe problems attackers can reach first, with the commands that fix them.** Built for solo developers, site owners, homelab operators, and lean engineering teams without a dedicated security engineer.

KYUU inspects Linux and Windows servers, VPS instances, Docker hosts, Coolify/Dokploy/Portainer stacks, 1Panel and BT Panel servers, self-hosted AI services, Kubernetes clusters, cloud accounts, identity providers, and Active Directory over **read-only SSH and read-only APIs**. It ranks the N-day vulnerabilities that are actually reachable, finds orphan SSH keys and offboarded users, scores pragmatic Zero Trust across 6 concrete laws, drafts outbound egress allowlists, plants two-tier canary traps, traps automated scanners in an isolated AI tarpit, and seals Ed25519-signed DFIR evidence bundles. With a separate write identity, it blocks exposed AI service ports, out-of-band egress, and addresses that use internal decoys, and disables backdoored Open WebUI tools and LiteLLM keys; every action can be rolled back.

No Elasticsearch. No Kafka. No Neo4j. No host agent required. One static Go binary + embedded SQLite (`~50 MB` RAM at rest).

### Build from source or run in Docker

```sh
# Pure-Go static binary (CGO_ENABLED=0, embedded SQLite)
CGO_ENABLED=0 go build -trimpath -o ./bin/kyuu ./cmd/kyuu

# Or install via go install
CGO_ENABLED=0 go install github.com/Link2theWorld/kyuu/cmd/kyuu@latest

# Or build the non-root distroless container image
docker build -t kyuu:v1.0.1 .

# Or launch the intentionally misconfigured Docker Compose target lab inside an isolated VM
./kyuu demo --docker
```

</details>

<details id="reference">
<summary><b>Connect servers in a terminal, step by step</b></summary>

Replace `203.0.113.10` with the address of the server. If you do not log in there as `root`, replace `root` with an account that has `sudo`. Start with [1. Download](#1-download).

### 2. Initialize configuration and encrypted vault

```sh
./kyuu init
```

Enter the address of the server after `Target SSH host` (`203.0.113.10:2222` when SSH uses another port), press Enter at the other questions, and choose a passphrase for the vault, which the terminal does not show. KYUU asks for it again at each start unless `KYUU_PASSPHRASE` is set. To add a server later, run `kyuu init` again; the other settings stay.

KYUU creates an SSH key pair: the private key goes into the encrypted vault, the public key into `.kyuu/kyuu_ro.pub`. To use a key of your own, enter its path at the key question. At the end, `kyuu init` prints the commands of steps 3 to 5 with your address, port, and public key filled in.

Non-interactive initialization:

```sh
export KYUU_PASSPHRASE="replace-with-strong-master-passphrase"
./kyuu init --non-interactive \
  --config kyuu.yaml \
  --host "host-01=kyuu-ro@203.0.113.10:22" \
  --github-user "alice" \
  --ntfy-url "https://ntfy.sh/kyuu-ops-example" \
  --llm-provider none \
  --external-view none
```

All secrets are encrypted with Argon2id + AES-256-GCM in `.kyuu/vault.enc` (`0600`). `kyuu.yaml` stores only vault references.

### 3. Run the onboarding script on the server

```sh
scp .kyuu/scripts/kyuu-target-init.sh .kyuu/scripts/kyuu-readonly-collect.sh .kyuu/scripts/kyuu-look.sh root@203.0.113.10:
```

Copies the onboarding script, the collector and the single-look script to the server.

```sh
ssh -t root@203.0.113.10 "sh kyuu-target-init.sh --pubkey '$(cat .kyuu/kyuu_ro.pub)'"
```

Creates the account `kyuu-ro` on the server, and installs `sudo` if the server lacks it. As another user than `root`, put `sudo` before `sh`. Add `--dry-run` to preview the changes.

The script enforces four read-only boundaries:
1. Creates system user `kyuu-ro` with no password login and zero membership in `sudo`, `wheel`, or `docker`.
2. Installs `/usr/local/bin/kyuu-readonly-collect.sh` and `/usr/local/bin/kyuu-look.sh` (`root:root`, `0755`).
3. Locks `~kyuu-ro/.ssh/authorized_keys` (`0600`) with `command="/usr/local/bin/kyuu-readonly-collect.sh",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`.
4. Installs `/etc/sudoers.d/kyuu-ro` (`0440`, validated with `visudo -cf`) whitelisting only fixed read-only inspection commands, and with `--with-docker-proxy` deploys loopback-only `tecnativa/docker-socket-proxy` (`127.0.0.1:2375`, `POST=0`). KYUU rejects direct `unix:///var/run/docker.sock` URLs because `:ro` socket mounts do not block write API calls.

**Honeypots on a server:** name their logs with `--decoy-log '/srv/honeypot/*.jsonl'`, once for each path or glob. The script writes them to `/etc/kyuu/decoy-logs`, one on each line, which can also be edited by hand. The file and its directory must belong to root, and only root may be able to change them. Each line of a log is one JSON object with:

| Field | First of these names |
| --- | --- |
| Time, ISO 8601 or seconds since 1970 | `ts`, `timestamp`, `time`, `@timestamp` |
| Address of the attacker | `ip`, `src_ip`, `src_host`, `remote_addr` |
| Port of the honeypot | `port`, `dst_port`, `dest_port`, `local_port` |
| What was asked for | `method` and `path`, or `eventid`, `event`, `kind` |
| Tags | `tags`, a list of strings |

Each audit sums up the last 24 hours on the server: addresses, counts, tags and the beginning of up to 5 requests. Bodies stay there. The page **Intrusions** shows the result apart from intrusions. KYUU reads at most the last 30 MB of a log, 60 MB in all and 20 logs, and follows no links.

Two more lines are for fake keys that a honeypot gives to its visitors: `--decoy-keys '/srv/honeypot/keys.jsonl'` names the list of those given away, and `--decoy-uses '/srv/listener/*.jsonl'` the log of the listener that they lead to. In `/etc/kyuu/decoy-logs` they are written as `keys PATH` and `uses PATH`. Both have one JSON object on each line:

| Field | First of these names |
| --- | --- |
| Time | as above |
| Fake key in `keys`, a record without one does not count | `key`, `canary`, `token`, `id` |
| Fake key in `uses`, a record without one does not count | `tag`, `canary`, `token`, `key`, `initiator_pub` |
| Address and port in `uses` | as above |
| Service in `uses` | `chan`, `service`, `protocol`, `event`, `kind` |

KYUU counts the keys and lists the addresses that used one. The keys stay on the server. It reads at most 8 MB of `keys` and 100 MB of `uses`.

To let KYUU block on this host, add `--enforce --enforce-pubkey "<write key>"`; see [Direct blocking](#direct-blocking).

### 3b. Onboard Windows hosts

Windows Server 2019 or later and Windows 10 or 11 with OpenSSH Server. Domain controllers are not supported. The collector runs in Windows PowerShell 5.1 and only reads. In an elevated PowerShell on the host, with the line from `.kyuu/kyuu_ro.pub` as the public key:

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

### 4. Record and compare the host key

```sh
ssh-keyscan -p 22 203.0.113.10 >> ~/.ssh/known_hosts
```

Records the host key of the server. KYUU compares it at every connection and refuses a different one.

```sh
ssh-keygen -l -F 203.0.113.10
```

Shows the recorded fingerprints. For a port other than 22: `-F "[203.0.113.10]:2222"`.

```sh
for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
```

Run this one on the server. For the same key type, both `SHA256` fingerprints must be equal. `kyuu init` sets `known_hosts_path` to `~/.ssh/known_hosts`, or to the file given with `--known-hosts`.

### 5. Run the first audit

```sh
./kyuu audit
```

Checks the server over the read-only account, prints the five most urgent findings, and pushes them to the configured channels.

```sh
./kyuu show afab9c92
```

Prints a finding and how to fix it. The ID is at the end of its line. `./kyuu show` lists every finding.

```sh
./kyuu intel sync --inventory && ./kyuu audit
```

Looks up the software of the server for known holes and audits again. The first command sends the system version and the names and versions of the packages to osv.dev, and for a server on Fedora its release to fedoraproject.org.

### 6. Open the web console

```sh
./kyuu serve --dashboard
```

Serves the console at <http://127.0.0.1:8787>. KYUU audits at start and then every 15 minutes (`--interval`). With `--dashboard-interactive`, the page can add servers, and "Check again" starts an audit. Ctrl+C stops it. A scheduled audit that cannot collect a source logs `KYUU serve · source failed · <source> · <error>` and the service keeps running. The overview page names the source and the reason. `kyuu serve --once` exits `1` after such a cycle.

When `kyuu init` adds a server or a trusted login key meanwhile, KYUU starts again with the new `kyuu.yaml` by itself. If it does not have the passphrase of the vault yet, it asks for it in its terminal. Other changes to `kyuu.yaml` wait for the next start.

### 7. Deploy traps and ChatOps

```sh
# Plan and self-test two-tier canary bundle
./kyuu trap plan --callback-mode cloudflare_worker --callback-url "https://sync-relay.example.workers.dev" --output-dir ./trap-bundles/latest
./kyuu trap test

# Continuous delta audits, canary ingestion, Web Dashboard, and ChatOps
./kyuu serve --listen 127.0.0.1:8787 --interval 15m --dashboard --chatops
```

`--callback-url` is the public address of the Worker that the printed command deploys. Without it, the decoys call `kyuu serve` itself at `serve.canary_callback_url`; with neither, no decoys are planned. The address is written into the decoys, so choose a name that does not say what it is.

With a public `serve.canary_callback_url`, with `signing_secret_vault_ref` or a public key for the buttons of Slack or Discord, or with `auto_defense.webhook_enabled`, that port is open to strangers. Without a token, the console leaves it and takes the next free one, `127.0.0.1:8788` for example. The start prints it. `dashboard.listen_addr` sets a fixed one. Change the port of an `ssh -L` tunnel to match.

When the decoys span several hosts, each host gets its own `./trap-bundles/latest/<target-id>/` with its `deploy.sh`, `rollback.sh`, `diff.patch`, and `files/`; `manifest.json` stays at the top level.

Windows hosts get `deploy.ps1` and `rollback.ps1` (Windows PowerShell 5.1) in place of `deploy.sh` and `rollback.sh`.

`kyuu trap test` prints `Not tested` and exits `1` for a callback address that it did not contact. `--callback-url` gives the address to contact.

</details>

<details>
<summary><b>More demos, and defending one target</b></summary>

```sh
# Three hosts with a simulated intrusion, in the terminal
./kyuu demo --simulate-intrusion --no-llm

# A 15-person team: Hetzner, AWS, Cloudflare, Docker/Coolify, K3s, GitHub Org and Google Workspace, all six Zero Trust laws
./kyuu demo --team --no-llm
```

Point KYUU at any domain, IP, SSH host, or local directory without a `kyuu.yaml`:

```sh
export KYUU_PASSPHRASE="replace-with-strong-passphrase"
./kyuu defend ./demo/fixtures/host-01 --no-llm --trace
```

What the first one prints:

```text
 KYUU · 3 hosts · 2026-12-08
 Zero trust 47/100 · 3/6  ▓▓▓ ▓▓▓ /// /// /// ▓▓▓

 ● CRITICAL  Jenkins 2.441 on 0.0.0.0:8080 · CVE-2024-23897    host-02    afab9c92
 ● HIGH      Orphan SSH key · deploy_old                       host-01    bcff90f1
 ● HIGH      Jenkins 8080 open to the internet                 host-02    ee945636
 ● CRITICAL  Redis 6379 open to the internet                   host-02    6c6ffcf2
 ○ MEDIUM    SSH 22 open to the internet · host-01             host-01    5677d96d
 +10

  INTRUSION   Decoy used · host-01

 Time          2026-12-08T09:12:44Z
 Decoy         trap.fake_env · /home/deploy_old/.env.prod.bak
 Source IP     198.51.100.44
 ASN           AS64512 Transit-Edge-Net · NL
 Credential    svc_live_tok_c06... (sha256:75b81a9ee6c82d1d)

   User-Agent: python-requests/2.31.0
   Request: POST /relay/internal/tok_c064c017ae2a99eab8cc3722/sync

 Isolate host · Block source · Rotate credentials · Review logins
```

</details>

<details id="ctem">
<summary><b>The five stages of CTEM</b></summary>

KYUU runs the five stages of continuous threat exposure management (CTEM). `kyuu serve` repeats them with delta audits, so new exposures show up as they appear.

| Stage | In KYUU |
|---|---|
| **Scoping** | List hosts, clusters, cloud accounts, and identity providers in `kyuu.yaml`, or point `kyuu defend` at one domain, IP, SSH host, or directory. |
| **Discovery** | Read-only SSH and API collection: listening services, packages, SSH keys and sudoers, org and IdP members, self-hosted AI services, and outbound connections. |
| **Prioritization** | N-day CVEs matched with OSV distro backports, CISA KEV, and EPSS, ranked by reachability; the Top 5 are pushed first. |
| **Validation** | Each finding is checked against the listening socket, firewall, reverse proxy, and cloud security group. Canary traps and the AI tarpit show which exposures attackers actually touch. |
| **Mobilization** | Remediation commands, egress allowlists with rollback, issues in GitHub, GitLab, Jira, and Linear, a pre-merge CI gate, and approved, expiring blocks through `kyuu-enforce`. |

</details>

<details id="agentic">
<summary><b>Against ARTEX and other agentic attack frameworks</b></summary>

Autonomous LLM-driven penetration frameworks such as **ARTEX** (and its community forks and peers such as PentAGI, HexStrike, and Cairn) compress reconnaissance, vulnerability exploitation, credential harvesting, and lateral movement from days into minutes. Traditional alert queues are too slow, while offensive "hack-back" honeypots carry legal and blast-radius risks that production teams cannot accept.

KYUU counters automated and agentic intrusions across the full exposure lifecycle with **strictly no hack-back**:

| Agentic attack stage | How KYUU raises cost and breaks the chain |
|---|---|
| **Machine-speed recon & AI stack probing** | Ranks genuinely internet-reachable N-days (OSV + CISA KEV + EPSS) and audits exposed **Ollama, Open WebUI, LiteLLM, vLLM, and MCP Inspector** instances (`ZT-02`), plus auth misconfigurations (`ENABLE_SIGNUP`, `WEBUI_AUTH`, `DANGEROUSLY_OMIT_AUTH`). |
| **Exposed AI ports & weak entry points** | `kyuu serve` restricts unauthenticated internet-facing AI ports via the separate `kyuu-enforce` write identity, after approval by default, with anti-lockout guards, expiring TTLs, and one-command rollback (`kyuu enforce rollback`). |
| **Automated credential harvesting & replay** | Plants two-tier internal canaries (`.env`, runbooks, LLM gateway master keys, Postgres `DATABASE_URL`, SMTP logins). When a verified external address touches an internal decoy, KYUU blocks it at the host and Cloudflare WAF edge, after approval by default. |
| **Autonomous agent probing loops** | `kyuu tarpit` runs in an isolated DMZ container with zero outbound access and a hard daily LLM token cap, feeding fake admin panels, endless pagination, and MFA loops while flagging crawler User-Agent rotation (`crawler_ua_rotation`), multi-network token replay (`distributed_replay`), and AI API discovery (`ai_api_discovery`). |
| **Bypass tricks & credential guessing** | Access and SSH logs are read for made-up baseline paths, 200/403 differential probing, sign-in route sweeps, password-recovery abuse, forged OAuth callbacks, path-spelling bypass attempts, and a successful sign-in after a long run of failures ([signal list](docs/AGENTIC_DEFENSE.md#behaviour-signals)). |
| **Slow sign-up abuse, gateway changes & floods** | Tells you, without blocking anybody, when one client registers account after account, a stranger changes the AI gateway, or traffic jumps ([list](docs/AGENTIC_DEFENSE.md#told-not-blocked)). |
| **Out-of-band exfiltration & persistence** | Flags and blocks out-of-band capture services (`webhook.site`, `*.trycloudflare.com`, `oast.fun`), disables backdoored Open WebUI tools and unlisted LiteLLM keys, audits AI/cloud CLI credential files, and cross-checks Active Directory / IdP offboarding. |
| **Post-compromise forensics** | Seals volatile host and container telemetry into Ed25519 + SHA-256 Merkle + OASIS STIX 2.1 evidence bags (`kyuu forensics`) before containment, anchoring every enforcement action to a SHA-256 hash-chain Audit Ledger. |

Read the full threat mapping and deployment guide in [docs/AGENTIC_DEFENSE.md](docs/AGENTIC_DEFENSE.md) or on the [KYUU Agentic Defense page](https://link2theworld.github.io/kyuu/agentic-defense/).

KYUU is built on an analysis of public security incidents since 2024 and of attacks against self-hosted AI infrastructure (LLM gateways, chat UIs, model servers, MCP tooling) collected by the author's own sensors, including automated and agent-like sources. Automated scanners and autonomous agents find these services within minutes, and leaked credentials are tried within seconds, often from a different network than the one that found them. Each KYUU capability targets one step of that chain and makes it more expensive for the attacker. The experimental tarpit is aimed at automated and agentic clients: it feeds them fake admin panels, endless pagination, and MFA loops, with a hard daily cap on LLM tokens.

</details>

<details>
<summary><b>What it takes, and what it costs an attacker</b></summary>

Automated scanners and AI penetration agents probe public infrastructure at near-zero marginal cost. Solo operators and small teams rarely have the budget for commercial vulnerability platforms or the time to operate multi-node ELK, Wazuh, and SIEM clusters.

KYUU favours measures that take little effort to run and that an attacker has to work around. The table says what each one takes and what it stops. It puts no number on either:

| Capability | What you do | What it does to an attacker |
|---|---|---|
| **Exposure reduction** | Run one audit and move exposed ports behind Tailscale or Cloudflare Tunnel | Automated sweeps no longer reach those ports and have to find another way in |
| **Reachable N-day patching** | Fix only the Top 5 reachable vulnerabilities (OSV distro backports + CISA KEV + EPSS) | Public exploit scripts for these vulnerabilities no longer work |
| **Shadow account & key audit** | Automated diff against GitHub/GitLab Org members, trusted keys, and IdP offboarding | Forgotten SSH keys, offboarded users, `NOPASSWD` sudoers, and stale cloud keys disappear |
| **Pragmatic Zero Trust (6 laws)** | Incremental hardening across six concrete, measurable laws | It is harder to move on from one compromised container or host |
| **Egress allowlists** | Review one generated `ufw` or `nftables` outbound allowlist with rollback script | Reverse shells, cryptominers, and exfiltration cannot connect to addresses that are not on the list |
| **Two-tier canary traps** | Plant fake `.env`, recovery runbooks, and reverse-proxy decoy routes | Using a decoy after getting in raises an `INTRUSION` alert |
| **Isolated AI tarpit** | One DMZ container with a hard daily LLM token cap | Automated scanners and AI agents spend time and tokens on fake admin panels, endless pagination, and MFA loops |
| **Multi-agent DFIR** | Run `kyuu defend <target>` or `kyuu forensics capture` over ephemeral read-only SSH | Volatile evidence is sealed into Ed25519 + Merkle + STIX 2.1 bags before containment |
| **Direct blocking** | Install a separate `kyuu-enforce` write identity on each target | Exposed AI service ports are restricted, out-of-band egress is dropped, and a verified address that used an internal decoy is blocked |

**What KYUU is not**

- Not an enterprise SIEM or SOAR platform
- Not a compliance checklist or PDF audit generator
- Zero cluster dependencies (no Elasticsearch, Kafka, ClickHouse, or Neo4j)
- Strictly no active counter-attack or hack-back logic

</details>

<details id="compare">
<summary><b>KYUU next to Wazuh, Trivy, Lynis, CrowdSec and OpenCanary</b></summary>

KYUU is designed for operators who want broad defensive coverage from a single binary without running an agent fleet or SIEM cluster. It complements—rather than replaces—dedicated CI scanners and edge IPS tools:

| Capability | **KYUU** | Wazuh / ELK SIEM | Trivy / Vuls | Lynis | CrowdSec | OpenCanary / Canarytokens |
|---|---|---|---|---|---|---|
| **Deployment footprint** | Single Go binary + SQLite (`~50 MB` RAM at rest) | Multi-node indexer + manager + host agents | CLI / CI scanner | Host shell script | Host agent + LAPI | Dedicated honeypot / server |
| **Agentless read-only SSH audit** | Yes (forced-command & ephemeral `sh -s`) | Requires host agent | Vuls: Yes · Trivy: Repo/image | Local execution | Requires host agent | No |
| **Reachable N-day ranking (KEV + EPSS)** | Yes (socket + firewall + proxy + cloud SG) | CVE inventory | Yes (image/OS/repo) | Partial | No | No |
| **Orphan SSH keys & IdP offboarding cross-audit** | Yes (Host + GitHub/GitLab + Workspace/Entra/Okta) | Custom rules | No | Local checks | No | No |
| **Egress allowlist generator (`ufw`/`nftables`)** | Yes (with rollback scripts) | No | No | No | No | No |
| **Two-tier canary traps + AI tarpit** | Built-in (+ Thinkst integration) | No | No | No | No | Canarytokens / honeypot |
| **Cryptographic DFIR evidence bags (Ed25519 + STIX 2.1)** | Built-in (`kyuu forensics`) | Log storage | No | No | No | No |
| **Read-only MCP server (Claude Code / Codex / Antigravity CLI / Cursor)** | Built-in (redacted) | No | No | No | No | No |
| **Works well alongside** | CrowdSec, Thinkst Canarytokens, Trivy in CI | Enterprise SOCs | CI image scanning | CIS benchmarks | Edge IP blocking | Dedicated deception grids |

</details>

<details id="core">
<summary><b>Everything it checks</b></summary>

The commands that KYUU proposes for a Linux server are tried on real systems first: does the problem go away, does the service still work, can you still log in, does the undo work. [See the results](docs/FIXES.md).

### 1. Reachable N-day exposure
- Offline OSV (with the advisories of Debian, Ubuntu, Red Hat, Rocky Linux, AlmaLinux, and Alpine), the security updates of Fedora, CISA KEV, and FIRST EPSS matching using `dpkg`, `apk`, `rpm`, Composer, and SemVer comparators.
- Deterministic reachability ladder across socket binds, Docker port maps, host firewalls, reverse-proxy routes, Tailscale/WireGuard/Cloudflare Tunnels, Cloudflare proxy state, and cloud security groups.
- Top-5 push cap (with every CISA KEV + publicly reachable finding always pushed) plus Caddy/Nginx/Cloudflare WAF virtual-patch drafts (`kyuu audit --mitigation-draft <id>`).
- `kyuu intel sync` refreshes the bundled intelligence into `.kyuu/intel`: the CISA KEV catalog, OSV advisories for self-hosted AI packages (LiteLLM, Open WebUI, vLLM, Ollama, MCP Inspector) and web shops (Magento, WooCommerce, PrestaShop), and FIRST EPSS scores for CVEs already known locally. `--inventory` adds the packages found by local scans to the OSV query and sends the system versions and that package list to the OSV API. For servers on Fedora it also fetches the security updates of their release from Fedora, which learns the release and no package; the first time takes minutes. Without it, packages are only compared with the bundled advisories. An audit lists under `Not read` which software of a server nobody compared, and which systems get no advisories, such as Ubuntu 20.04 and CentOS 9. Audit summaries show `Intel <n> d old` once intelligence is older than 7 days; `kyuu intel status` shows each feed.
- Versions of self-hosted AI services come from container image tags (`ghcr.io/berriai/litellm:main-v1.55.3`) and, at L0, from the LiteLLM version header or the opt-in `--enable-version-probe` requests.
- Magento Open Source, Adobe Commerce, WooCommerce, PrestaShop, and the packages in `composer.lock`, in the directories of the websites that nginx and Apache serve. Two patches of Adobe that leave the version as it is, for CVE-2026-75650 and CVE-2026-48356, are recognized by their code. Other patches of that kind are not. `kyuu ci` and local scans of a repository do not read `composer.lock`.
- nginx and Apache websites that run PHP scripts from the upload directory of Magento, WordPress, or PrestaShop (`proxy.scripts_in_uploads`). When the settings leave it open whether a script runs, nothing is reported. Caddy is not checked.

### 2. Shadow accounts, credentials & identity cross-audit
- Audits host accounts, `sudoers`, `docker`-group membership, login history, and orphan SSH keys.
- Passwords and keys in `.env` and Compose files, wherever applications are deployed. A file that only its owner and the programs that need it can read is not reported. Reported are files that every account can read (`secrets.static_env_token`, `secrets.plaintext_compose_credential`), that a git repository with a copy elsewhere tracks (`secrets.in_git`), or that nginx, Apache or Caddy hands to visitors (`secrets.on_website`), and containers that run with a password from a manual (`secrets.default_password`). The collector prints key names, owner, and mode, never a value. It opens a file that is closed to other accounts only when a git repository has the same version of it.
- Credential files of AI tools and cloud CLIs (`secrets.credential_file`): Claude Code, Codex, MCP client configs (Cursor, VS Code, Claude Desktop, Windsurf), gcloud, AWS, Azure, OCI, kubeconfig (including k3s), `~/.git-credentials`, and unencrypted SSH keys. LiteLLM-style gateway `config.yaml` files are checked for a plaintext or default master key and provider keys (`secrets.llm_gateway_key`); `os.environ/...` counts as a reference. Key names, file mode, owner, age, and a fingerprint are computed on the host. A file is reported when every account or an internet-facing AI service can read it. Hosts onboarded earlier need `kyuu-target-init.sh` re-run to install the updated collector.
- A key counts as orphaned only against a trust baseline (`--github-user`, `--trusted-key`, or Org import). Without one, keys are reported once per host as unverified. Removal commands match the key itself, never its comment.
- Cross-correlates GitHub Org, GitLab Group, Google Workspace, Microsoft Entra ID, and Okta offboarding against host SSH keys and cloud IAM keys into one path (`identity.offboarded_user_active_credential`).
- Sign-in logs (off by default, `cloud.idps[].sign_in_logs`): password spraying, sign-ins after a spray, service principal misuse, and credentials added to applications in Entra ID and Okta, and for Entra ID applications that sign in with a valid key from a new network. Needs an extra read permission; Entra ID also needs a P1 license.
- Applications of Entra ID (off by default, `cloud.idps[].app_inventory`): which company runs each one, its permissions, keys and last sign-in, listed by `kyuu show --apps`. Needs `Application.Read.All`.
- Active Directory (v0.5, `ad.domains`): privileged groups, stale and weak privileged accounts, Kerberoastable and AS-REP roastable accounts, unconstrained delegation, krbtgt password age, machine account quota, LAPS coverage, password policy, DES-only Kerberos, Protected Users, and disabled AD accounts that still hold SSH keys on hosts. Read-only LDAP with a regular domain user: bind and search only. `kyuu ad check` tests the connection and bind.

### 3. Egress audit & outbound allowlists
- Audits `iptables`, `nftables`, `ufw`, Docker networks, cloud security groups, and active connection/DNS windows (`kyuu egress --window 72h`).
- Detects bare public IP connections from containers, suspicious long-lived connections, unauthorized external endpoints, and opt-in newly registered domains (`--enable-rdap`). A script or binary fetched from a bare IP on a non-standard port is CRITICAL, for host processes too.
- Out-of-band capture services (`egress.oob_service_endpoint`): request bins, OAST domains, quick tunnels and DNS logs such as `webhook.site`, `*.trycloudflare.com` and `oast.fun`, seen in connection, DNS or proxy logs. HIGH; MEDIUM on hosts marked non-core. Callback labels that can carry data are not shown. The list is versioned data in [internal/egress/data/oob_services.yaml](internal/egress/data/oob_services.yaml); `egress.oob_services.extra` adds entries and `egress.oob_services.exempt` removes domains.
- Tunnel tools (`egress.tunnel_tool`) and connections to hosted model APIs from hosts that run no known AI workload (`egress.model_api_connection`). Declare the ones in use in `egress.approved_persistent_processes` and `egress.approved_endpoints`.
- Generates readable `ufw` and `nftables` minimal outbound allowlist scripts paired with rollback scripts. Out-of-band capture services are never allowed, including configured webhooks, unless exempted.

### 4. Pragmatic Zero Trust (6 laws)
Scores are computed strictly over assessed laws and always displayed with coverage (`<score>/100 · <assessed>/6`):

| Law | Name | What is checked |
|---|---|---|
| `ZT-01` | Static passwords & long-lived keys | Host/repo plaintext secrets, AI tool / cloud CLI / LLM gateway credential files, cloud IAM access key age (`>90d`) |
| `ZT-02` | Public management plane | Exposed SSH, databases, admin panels, and self-hosted AI services (LLM gateways, chat UIs, model servers, MCP Inspector) across hosts, Cloudflare DNS, cloud SGs, and Kubernetes |
| `ZT-03` | Privileged account MFA | GitHub/GitLab Org admins, cloud consoles, and Workspace / Entra ID / Okta privileged MFA |
| `ZT-04` | East-west default trust | Opt-in zero-byte TCP handshake from edge/test node to internal databases and APIs (off by default) |
| `ZT-05` | Session & endpoint authentication | Static inspection of reverse-proxy and Ingress routes for auth/rate-limit middleware (zero requests sent) |
| `ZT-06` | Container & runtime least privilege | Containers that can take over their host: `privileged`, `docker.sock`, writable system directories, dangerous capabilities; the same for the pods of Kubernetes, and in a cluster also the keys of the cluster |

On Windows hosts, ZT-02 also covers RDP, WinRM, and SMB reachable from the internet and firewall profiles that are off; ZT-05 covers RDP without Network Level Authentication and SMBv1; ZT-06 covers Defender real-time protection that is off and services or scheduled tasks that run user-writable programs. A Windows host that did not collect every section a law reads is left out of that law, and its summary says how many hosts were partially collected.

ZT-02 also reports admin panels, and databases without a login, that strangers open through a website of nginx, Apache or Caddy.

ZT-02 also reads whether a self-hosted AI service in a container asks who is there: Open WebUI with its login off or with sign-up open at every start, LiteLLM without a master key or with the example key `sk-1234`, and MCP Inspector with `DANGEROUSLY_OMIT_AUTH`. Each setting is stored as a fixed word, never as its value. MCP Inspector and Ollama listeners reachable from a private network are reported as well: Ollama has no login, and MCP Inspector gives its token to everybody who opens its page.

`kyuu defend` also reads the scripts a site serves to browsers (ZT-05): public source maps, keys in bundles, runtime config files, debug error pages, and API paths named in the code. Up to 36 GET requests per target; scripts on hosts that are not configured targets are listed and not requested.

A network probe alone (`kyuu defend <ip>` without host access) assesses ZT-02 only; ZT-01 and ZT-06 need a host inspection, and ZT-06 also needs a container inventory.

### 5. Two-tier canary traps & isolated AI tarpit
- **Internal decoys (`trap.fake_env`, `trap.fake_ops_doc`, and from Go `trap.aws_canary`):** Trigger strictly on active use (never on backup/AV file reads) to emit an immediate `INTRUSION` alert with a 5-line Attacker Intel Brief and response checklist. Values can be HTTP callbacks, an OpenAI-style key, an LLM gateway master key, a Postgres `DATABASE_URL`, or SMTP credentials. Defanged URLs (`hxxps[://]...`) prevent chat link-preview bots from false triggering.
- **External decoys (`trap.proxy_route`):** Public Caddy/Nginx/Traefik decoy paths (default `/.env`, `/.env.production`, `/proc/self/environ`, `/config.yaml`, `/.aws/credentials`, `/backup/`; set with `traps.proxy_routes`) never page on-call; they aggregate into a daily `RECON` digest by ASN and 7-day delta.
- **Callback ingestion:** Cloudflare Worker (`workers/cloudflare-canary/worker.js` with HMAC-SHA256 signing), self-hosted Thinkst Canarytokens, direct `kyuu serve` listener, or Postgres / SMTP protocol listener.
- **Protocol listener (`protocol_listener`):** `kyuu serve --postgres <addr> --smtp <addr>` answers Postgres and SMTP logins for decoy `DATABASE_URL` and `SMTP_*` values. Postgres logins get errors and never data; SMTP accepts only decoy logins and discards every message without relaying. The listener makes no outbound connections and caps connections, bytes per day, and session length. Exposing the decoy ports is up to you. Decoys point at ports 5432 and 587 (`traps.protocol_listener.postgres_port`, `smtp_port`); to listen on 587 as a non-root user, grant `CAP_NET_BIND_SERVICE` (systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE`) or forward 587 to a higher port. A decoy login raises `INTRUSION` and reaches direct blocking; other logins are recon. `kyuu trap listen` answers the same logins in a separate process and only alerts.
- **Per-source values:** With `traps.per_source_values: true` (`direct_serve` or `protocol_listener`), each value served on an external route is derived from the requesting network (IPv4 /24, IPv6 /48). A later use of that value appears in the `RECON` digest as `external_value_used` with the reading network, the using network, and the delay. It is not an intrusion: the value was public. With `auto_defense` on, any use except a key check or a request for the backup link also wakes it.
- **Decoy depth:** With `traps.decoy_depth: true` as well, the backup link listed on the `/backup/` route answers with a small gzip SQL dump instead of an expired-URL error. The dump holds a second per-source key and an admin URL that appear nowhere else. Each value use in the digest carries its depth: 0 for a value in a route body, 1 for the backup link, 2 for the key inside the archive.
- **Decoy inference service (`traps.inference_decoy`, off by default):** Answers stolen decoy AI keys like an OpenAI-compatible server, and scanners like Ollama, and records what is sent. With `capture: full`, request bodies may contain data stolen from third parties; they are stored encrypted and deleted after `retention_days`. Setup in [docs/AGENTIC_DEFENSE.md](docs/AGENTIC_DEFENSE.md#options-with-a-cost-off-by-default).
- **After a decoy fires:** When an internal decoy is used from a verified address, [direct blocking](#direct-blocking) drops that address on enforced targets and, with the Cloudflare WAF path enabled, blocks it at the edge. A verified address is the TCP peer KYUU saw, one signed by the decoy Worker or route proxy, or the caller of an authenticated CloudTrail or Thinkst AWS-key webhook; other addresses wait for approval. An on-call approver can also apply a 7-day Cloudflare Managed Challenge from Slack, Discord, or with `kyuu approve`. Isolating the host and rotating real credentials remain the first actions.
- **Isolated AI tarpit (`kyuu tarpit`):** Standalone passive HTTP honeypot in a read-only, non-root DMZ container (`deploy/tarpit/docker-compose.isolated.yml`) serving fake admin panels, endless pagination, and MFA loops with a hard daily LLM token cap (`20000` default) and zero outbound traffic. Routes, wording and tokens differ per deployment. `tarpit.fake_console` (off by default) lets the sign-in succeed and shows synthetic, traceable records; an intruder may claim a break-in.
- **Tarpit signals:** Besides per-source cadence, the detector flags crawler User-Agent rotation from one source (`crawler_ua_rotation`), one deep path or decoy token replayed from 10 or more networks (IPv4 /24, IPv6 /48) within 5 minutes (`distributed_replay`), and probes of LLM gateway and model-server APIs (`ai_api_discovery`). `KYUU_TARPIT_CRAWLER_RANGES` loads local crawler IP range files to check claimed crawler identities; nothing is downloaded and no reverse DNS is queried. `KYUU_TARPIT_REPLAY_MIN_NETWORKS` and `KYUU_TARPIT_REPLAY_WINDOW` tune replay detection.
- **Strictly no hack-back:** KYUU decoys, direct blocking, and the tarpit only deceive, record, and drop or challenge traffic on the operator's own hosts and edge. The codebase contains zero counter-scanning and zero offensive payloads, and opens no connection to source addresses.

### 6. Pre-merge CI gate, ChatOps & Web Dashboard
- **CI Gate (`kyuu ci` / GitHub Action):** Blocks newly introduced plaintext secrets, KEV/high dependency CVEs, and privileged/`docker.sock` containers in Dockerfile, Compose, and Kubernetes manifests. Emits **SARIF v2.1.0** for GitHub Code Scanning and **CycloneDX 1.5 SBOMs**. Ready-made [action.yml](action.yml), [.github/workflows/kyuu-ci.yml](.github/workflows/kyuu-ci.yml), and [ci/gitlab-ci.kyuu.yml](ci/gitlab-ci.kyuu.yml). The gate fails on a path that it cannot read.
- **ChatOps (`kyuu chatops`):** Outbound-only Slack Socket Mode and Discord Gateway bots with HMAC-SHA256 / Ed25519 signature verification, approver allowlists, one-click Linear/GitHub ticketing, and optional expiring Cloudflare Managed Challenge approvals. Pending blocks can be approved or denied under the message in Slack and Discord; [setup for Discord](docs/ARCHITECTURE.md#buttons-in-discord).
- **Web console (`kyuu serve --dashboard`):** Overview, intrusions, alerts, assets, and protection. Read-only by default (`GET`/`HEAD` only, strict CSP, `X-Frame-Options: DENY`, loopback-only unless Vault bearer token is set).
- **Levels (`/levels`):** Five nights of picture questions for people without a background in security, then the first fix on their own server. The console opens before any server is connected. The record page shows a rank from what is done on real servers, and saves it as a picture without names or addresses. The leaderboard is read from the project website when you ask for it. Joining opens a public GitHub issue that you send yourself.
- **Incidents:** Attacks with the same address, decoy, network or uncommon tool are put into one incident, marked as probably the same people, with the clues listed. An attack can be taken out by hand. Each incident has its own conversation: later attacks join it, and it is archived once every step is done.
- **Chat (`--dashboard-interactive`):** Ask in plain words and the agent team checks servers, follows a suspicious process on a server step by step, reads the source code of your program, blocks an address, or fixes an alert, with live progress. Three modes: read only, ask me first (the default), and automatic. Blocks can be undone. Reading code sends it to the AI you chose; [details](docs/ARCHITECTURE.md#tools). The request is split into tasks, and only the agents it needs run. Works with the Claude Code, Codex, or Antigravity CLI you are signed in to, Ollama, an API key entered on the page, or the built-in rules. The answer appears while it is written, and you can add to your message while the agents work. You choose the model from the newest that your AI offers, and a newer version takes its place by itself. How long it thinks follows the task. A command-line client keeps the conversation in its own history, with names and addresses masked.

</details>

<details id="dfir">
<summary><b>Multi-agent defense and signed evidence</b></summary>

`kyuu defend <target>` requires **no pre-existing `kyuu.yaml`**. It automatically resolves domains, URLs, IPs, CIDRs (capped at 64 hosts), SSH targets, and local paths across three progressive levels (`L0` passive external recon → `L1` agentless read-only SSH streamed over `sh -s` in RAM with zero remote disk writes → `L2` reverse-proxy and Docker topology discovery). The ID or the address of a server in `kyuu.yaml` uses the login configured there.

Six specialized blue-team agents coordinate over a shared thread-safe blackboard (`--no-llm` executes the identical deterministic playbooks):

- **`commander`** — Commits the execution DAG and dynamically re-plans when compromise indicators appear.
- **`surface`** — Maps external exposure, reachable N-days (KEV/EPSS), egress, cloud SGs, and L2 topology.
- **`identity`** — Audits SSH keys, shadow accounts, `NOPASSWD` sudoers, `docker`-group privilege paths, and secret blast radius.
- **`deception`** — Places Tier-1 internal canaries with the same rules as `kyuu trap plan` and recommends stack-matched Tier-2 tarpit lures.
- **`forensics`** — Captures volatile DFIR telemetry (deleted/`memfd` binaries, web-shell lineage, `/etc/ld.so.preload`, persistence, container upperdir diffs), correlates a UTC MITRE ATT&CK timeline + OASIS STIX 2.1 bundle, and seals an **Ed25519 + SHA-256 Merkle `.kyuu-evidence.tar.gz`** bag.
- **`response`** — Enforces **Forensic-Freeze-Before-Contain** (no firewall block, container pause, or SSH key quarantine runs until volatile evidence is sealed), produces conflict-checked hardening commands, and anchors every action to a SHA-256 hash-chain Audit Ledger.

Mission modes auto-escalate monotonically: `posture_defense` → `intrusion_hunt` → `emergency_ir`.

```sh
# Capture and cryptographically verify a chain-of-custody DFIR evidence bag
./kyuu forensics capture ssh://ops@203.0.113.10:22 --ssh-key ~/.ssh/id_ed25519 --known-hosts ~/.ssh/known_hosts
./kyuu forensics verify ./evidence/host-01.kyuu-evidence.tar.gz
```

Read the full specification in [docs/MULTI_AGENT_DFIR.md](docs/MULTI_AGENT_DFIR.md).

</details>

<details id="direct-blocking">
<summary><b>Direct blocking: rules, settings, Cloudflare, nginx and Caddy</b></summary>

`kyuu serve` turns findings and decoy events into blocking actions. A deterministic classifier decides each one: execute, ask, or refuse. Operator rules override the defaults, deny rules always win, and no rule overrides the anti-lockout guard.

| Action | Trigger | With `mode: auto`, executes without approval when |
|---|---|---|
| `restrict_service_port` | Self-hosted AI service reachable from the internet | HIGH or above, and the service has no auth by default (Ollama, MCP Inspector) or auth is off |
| `block_oob_egress` | A host reached an out-of-band capture service | HIGH or above, unless the host is marked sandbox, ephemeral, or non-core |
| `block_source` | An internal decoy was used, or an attack in the logs | One verified address outside private, CGNAT, Cloudflare, and crawler ranges, and neither yours nor shared by many visitors |
| `block_sources` | More than 12 sources of one attack within an hour, or a flood | The same holds for each address. A flood always asks once |
| `disable_chat_ui_item`, `block_gateway_key` | Backdoored Open WebUI tool or function, LiteLLM key minted by an unlisted creator | CRITICAL and reversible |

Other actions wait 24 hours for approval, and without `mode: auto` every action does. With `hold: 15m`, KYUU blocks a sure attacker for that time while it waits, see [Block first, then ask](docs/AGENTIC_DEFENSE.md#block-first-then-ask). External decoy hits, self-tests, and public secret scanners never produce an action. Postgres and SMTP decoy logins are blocked only when `kyuu serve` answers them (`--postgres`, `--smtp`), not `kyuu trap listen`.

The anti-lockout guard does not block SSH ports, the KYUU host, target addresses, `allow_cidrs`, loopback, link-local, or multicast ranges, refuses networks wider than IPv4 /8 or IPv6 /32, and does not cut off `cloudflare.com` or `cfargotunnel.com`. The host script checks SSH ports, protected ranges, network width, and the address of its own SSH session again.

KYUU asks before it blocks an address of yours: one that somebody logged in from with a key, is logged in from now, or used the console from. It asks as well about an address that many visitors share. `kyuu enforce owners` lists both.

An action that KYUU takes by itself begins with a trial of 5 minutes and is undone when a login or a site of the server stops working. Firewall rules end after `default_ttl` (24h), also without KYUU. Those that KYUU added by itself for a finding are renewed while the finding remains. Every minute `kyuu serve` compares the rules on the servers with its records. Details in [How an action begins and ends](docs/AGENTIC_DEFENSE.md#how-an-action-begins-and-ends).

Each action is written to the Audit Ledger before it runs, and a failed step rolls back the steps already applied. Direct blocking does not seal an evidence bundle first; `--auto-contain` does.

### Write channel

Create the write key on the KYUU host and store it in the vault:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/kyuu_enforce_ed25519 -N "" -C "kyuu-enforce"
./kyuu vault set web_01_enforce_key < ~/.ssh/kyuu_enforce_ed25519
```

Then run the onboarding script on each target with `--enforce`:

```sh
scp .kyuu/scripts/kyuu-target-init.sh .kyuu/scripts/kyuu-readonly-collect.sh .kyuu/scripts/kyuu-look.sh .kyuu/scripts/kyuu-enforce.sh root@203.0.113.10:
ssh -t root@203.0.113.10 "sh kyuu-target-init.sh --pubkey '$(cat .kyuu/kyuu_ro.pub)' --enforce --enforce-pubkey '$(cat ~/.ssh/kyuu_enforce_ed25519.pub)'"
```

The `kyuu-enforce` account has its own key, a root-owned forced command, and a sudoers entry that allows only `/usr/local/sbin/kyuu-enforce` as root without arguments. That script reads one typed request on stdin and changes only rules of KYUU: the `nftables` table `inet kyuu`, or, on a server without `nft`, the `iptables` chains `KYUU-IN`, `KYUU-OUT`, and `KYUU-FWD`. Set `enforce_key_vault_ref: web_01_enforce_key` on the target in `kyuu.yaml`; targets without it get `contain.sh` and `rollback.sh` drafts. After an update of KYUU, run the onboarding script with `--enforce` again. Windows hosts get no host-level actions; a decoy used there is blocked at the Cloudflare edge only.

Open WebUI and LiteLLM actions use the admin keys in `enforcement.ai_apps`. Open WebUI backups are sealed with the vault key under `.kyuu/enforcement/backups`.

```yaml
enforcement:
  mode: approve_only    # observe, dry_run, approve_only, auto
  rules:
    ask: ["block_source(*)"]
    deny: ["restrict_service_port(open-webui@gpu-01)"]
  allow_cidrs: ["198.51.100.0/24"]
  ai_apps:
    - {id: chat, type: open_webui, target_id: gpu-01, base_url: "https://chat.example.com", api_key_vault_ref: owui_admin}
```

```sh
./kyuu enforce status
./kyuu enforce list --pending
./kyuu enforce approve enf_0123456789ab
./kyuu enforce approve atk_0123456789ab   # all sources of an attack, and new ones that do the same
./kyuu enforce rollback enf_0123456789ab
./kyuu enforce rollback 203.0.113.7        # lets one address go, also from a list
./kyuu enforce owners   # your addresses, and those of many visitors
./kyuu enforce hold on  # block a sure attacker for 15 minutes while KYUU waits for your answer
./kyuu enforce off      # observe mode, roll back every action, remove the rules of KYUU
./kyuu enforce on
```

**Queued WAF rules.** `kyuu enforce approve <id>` applies a queued WAF rule. The approver must be listed in `cloudflare.waf.allowed_approvers` and `auto_defense.allow_waf_modify` must be true. `enforcement.mode` must be `auto` or `approve_only`. The rule is compiled again under the current configuration. If it differs from the queued rule, nothing is applied and a new action is queued. `applying` means the write is not confirmed; KYUU looks the rule up again after 2 minutes. Web console approvals use the identities `web:session`, `web:bearer`, and, without a login token, `web:loopback`; list them to allow approval from the console. While `kyuu enforce off` or a stricter mode from the console is in effect, automatic defense follows it for WAF rules too.

Out-of-band blocking matches DNS queries on port 53, the TLS server name on port 443, and the HTTP `Host` header on port 80. QUIC, DNS over HTTPS or TLS, Encrypted Client Hello, and other ports are not matched. It needs the `iptables` command with the `string` match.

### Cloudflare edge

The approved Managed Challenge (`kyuu approve`, v0.2) is off by default. It requires a separate minimal-privilege WAF token (distinct from the read-only token), an approver allowlist, and a valid public source IP. The default action is `managed_challenge` with a 7-day expiry. Request, approval, and execution entries are appended to the Audit Ledger before the Cloudflare API is called, and `kyuu serve` revokes expired rules. Direct blocking applies `block` rules through the same gate under the approver `kyuu:enforcement`.

**IP List blocking (optional).** In Cloudflare, create a dedicated, empty custom IP List (e.g. `kyuu_blocked`) and one enabled zone WAF custom rule with action **Block** and expression `ip.src in $kyuu_blocked`. Do not share that list with other zones, rules, or automation. Set `cloudflare.waf.ip_list.enabled: true`, `account_id`, `list_id`, `list_name`, and `token_vault_ref` under `cloudflare.waf.ip_list`. The separate list token needs **Account Filter Lists Edit** and **Zone WAF Read** to verify the backing rule; the existing WAF token retains **Zone WAF Edit** for per-IP challenges. With list mode enabled, approved `block` actions add items; `managed_challenge` retains the per-rule path. Leave list mode off to keep using per-IP WAF rules for both actions. Cloudflare's [plan quotas](https://developers.cloudflare.com/waf/tools/lists/#availability) limit lists and items across the account, and its [Lists API](https://developers.cloudflare.com/waf/tools/lists/lists-api/#rate-limiting-for-lists-api-requests) allows only one in-flight list write per account. A per-IP WAF rule carries its end time and stops by itself; a list item has none, so `kyuu serve` has to run to lift it. KYUU reports errors without falling back to a per-IP block. When the answer to a block is lost, `kyuu serve` looks for the item for 10 minutes and removes it.

**Behaviour rules (optional).** `cloudflare.waf.behavior_rules` proposes rules that match what a request does instead of its address. Off by default; `match_on` is required. `path_and_client` can challenge real visitors who share the pattern, `ja4` needs a Cloudflare Enterprise plan with Bot Management, and `asn` affects every visitor from that network who sends the same path or client. Details in [docs/AGENTIC_DEFENSE.md](docs/AGENTIC_DEFENSE.md#options-with-a-cost-off-by-default).

**Under Attack (optional).** Set `cloudflare.waf.under_attack.enabled: true` and `cloudflare.waf.under_attack.token_vault_ref` to a distinct **Zone Settings Edit** token. An allowlisted operator can run `kyuu approve --action under_attack --ttl 30m --approver <id>` to temporarily enable the setting, with no source IP. No automatic trigger activates it. KYUU records the previous setting before the write, restores it on expiry, and does not overwrite a later change away from Under Attack. To roll back a tracked Under Attack setting or IP List item early, run `kyuu approve --rollback <request-id> --approver <id>`. Run `kyuu serve` with the same database directory and credentials; it checks expiry every minute. Keep the zone, token and list settings and the local state until any active mitigation has been rolled back or expired. The `enabled` switches stop new writes only: with them off, KYUU still removes what it wrote.

**Logins of Cloudflare Access (optional).** Give the read-only token **Access: Apps and Policies Read**. KYUU then leaves out the names of management pages that Access protects.

**Security events (optional).** With `cloudflare.enabled` and `cloudflare.security_events.enabled` enabled, give the existing read-only token the permission **Analytics: Read** for the zones. This works on every plan. Each audit imports the sampled security events of the preceding hour, at most the newest 10,000 per zone, and says when there were more. KYUU stores the minimized `cloudflare.security_event` facts (no request URLs, query strings, or headers) and records `cloudflare.security_event_correlation` facts when the same source address appears in canary or tarpit telemetry within five minutes. To enable tarpit matching, set `cloudflare.security_events.tarpit_snapshot_path` to an exported, consistent SQLite snapshot of the isolated tarpit's telemetry database; KYUU opens it read-only. Matches are contextual evidence, not proof of actor identity and not triggers for writes.

### Local nginx or Caddy

KYUU can write WAF rules for the nginx or Caddy (2.6 or later) on its own host. Off by default.

```yaml
enforcement:
  local_waf:
    enabled: true
    engine: nginx                         # nginx, caddy, auto
    snippet_dir: /etc/nginx/kyuu-waf.d    # holds nothing but the rules of KYUU
    config_path: /etc/nginx/nginx.conf
```

The configuration of each site has to read that directory:

- nginx, in the `server` block: `include /etc/nginx/kyuu-waf.d/*.conf;`
- nginx, in the `http` block: `include /etc/nginx/kyuu-waf.d/*.limit;`, for [limits on one page](docs/AGENTIC_DEFENSE.md#a-page-that-thousands-of-networks-attack)
- Caddy, in the site block: `import /etc/caddy/kyuu-waf.d/*.caddy`

A client that is blocked on every page gets status 429 with `Retry-After`, the seconds until the block ends.

**A decoy site in place of a block (optional).** With `decoy: 127.0.0.1:18080`, KYUU sends a sure attacker of the website to `kyuu tarpit` instead of blocking it. Cost: if KYUU is wrong, that visitor sees made-up pages until the rule ends. Details in [An attacker sees a decoy site](docs/AGENTIC_DEFENSE.md#an-attacker-sees-a-decoy-site).

KYUU checks the configuration, reloads the proxy, and gives the rule files the owner and the mode of `config_path`. It refuses a rule that the proxy does not read or could never match. Both end a rule by themselves; `kyuu serve` then removes its file.

</details>

<details id="mcp">
<summary><b>Read-only MCP server, and analysis with a coding CLI</b></summary>

`kyuu mcp` exposes seven strictly read-only Model Context Protocol tools over `stdio` JSON-RPC 2.0 (or loopback `--listen`): `kyuu_list_findings`, `kyuu_get_finding`, `kyuu_zero_trust_score`, `kyuu_trap_status`, `kyuu_recon_digest`, `kyuu_egress_summary`, and `kyuu_ask`. Every response passes two-layer placeholder redaction (`HOST_XX`, `USER_XX`, `IP_*`, `DOMAIN_XX`, `PATH_XX`).

### Connect a coding CLI

Run from your normal audit directory after `kyuu init`. Pick one installed client, or specify `all`. Preview registrations with `kyuu connect all --dry-run`.

```sh
kyuu connect claude-code
kyuu connect codex
kyuu connect antigravity
```

The native MCP manager registers the current binary with absolute config and storage paths, forced stdio and `--no-llm`. Claude Code uses local project scope. Codex and Antigravity use their client defaults. With multiple installed clients, bare `kyuu connect` lists choices. Restart the client after registration. A passphrase-protected vault still needs its existing unlock mechanism in the MCP process. For Codex, add `env_vars = ["KYUU_PASSPHRASE"]` under `[mcp_servers.kyuu]` if using the environment. Keep secret values out of client configuration.

### Use a local CLI for inference

Sign in to the selected CLI first. Choose `claude-code` (claude), `codex` (codex), or `antigravity` (agy). The existing `claude` alias still selects the Anthropic API. No API key or endpoint is needed for a CLI provider.

```sh
kyuu init --llm-provider antigravity
kyuu ask "Show critical findings" --provider codex
kyuu defend ./demo/fixtures/host-01 --provider claude-code
```

Set `llm.provider` and `llm.no_llm: false` in an existing configuration, removing API-only fields. Use `--llm-model` to override the client's model. Each call sends the redacted request via stdin to a fresh process. Client sign-in, network access, logging and usage charges follow that client's settings. Codex runs without the apps connected to your ChatGPT account, such as mail and files. Token budgets count what KYUU sends, by estimate. The console chat leaves the limits of a CLI to its subscription. `--no-llm` disables inference. Registration and inference are independent.

Run `kyuu ask` with `--json` to check `llm_used`. A true value means KYUU used the model’s filter plan. A false value means KYUU used the local parser, which also handles budget limits, client errors and invalid replies.

**Cursor (`.cursor/mcp.json`)**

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

</details>

<details id="architecture">
<summary><b>Architecture and six design red lines</b></summary>

```mermaid
flowchart LR
    subgraph Sources["Read-Only Collection"]
        S1["Linux / Windows / VPS / Docker<br/>(Forced-command SSH / sh -s)"]
        S2["Cloud & Edge<br/>(AWS, GCP, Hetzner, DO, Vultr, Cloudflare)"]
        S3["Identity & K8s<br/>(GitHub/GitLab Org, Workspace, Entra, Okta, AD, K3s)"]
    end

    subgraph Core["KYUU Single Static Binary (Go + Embedded SQLite)"]
        C1["Deterministic Rules<br/>OSV + CISA KEV + EPSS<br/>6-Law Zero Trust + Egress + DFIR"]
        C2["Multi-Agent Blackboard<br/>Commander · Surface · Identity<br/>Deception · Forensics · Response"]
        C3["Security Boundary<br/>Argon2id/AES-256-GCM Vault<br/>2-Layer Redactor · SHA-256 Ledger"]
    end

    subgraph Outputs["Parasitic Workflows & Deception"]
        O1["Chat & On-Call<br/>Telegram · Slack · Discord<br/>ntfy · Teams · PagerDuty · Email"]
        O2["DevSecOps & UI<br/>GitHub/GitLab/Jira/Linear<br/>CI SARIF · Web Dashboard · MCP"]
        O3["Active Defense & DFIR<br/>Two-Tier Canaries · AI Tarpit<br/>Direct Blocking (Separate Write Identity)<br/>Ed25519 + STIX 2.1 Evidence Bags"]
    end

    Sources --> Core --> Outputs
```

### Six design red lines

1. **Zero heavy dependencies (SQLite-only):** Pure-Go embedded SQLite (`modernc.org/sqlite`) in WAL mode. The daemon takes about 50 MB of RAM at rest and 80 MB with a dozen servers, 85 MB while it reads 200 log lines a second, and up to 190 MB in a flood of 5,000 a second; scan peak stays under 512 MB.
2. **Deterministic-first, optional LLM (`--no-llm` parity):** Vulnerability matching, reachability grading, Zero Trust scoring, DFIR detection, and Top-5 ranking are 100% deterministic. `--no-llm` emits identical findings, fingerprints, remediation commands, and push order.
3. **Read-only collection, separate write identity:** Collection uses only restricted read-only credentials. Writes go only through the `kyuu-enforce` identity the operator installs on each target, the opt-in Cloudflare WAF token, the admin keys in `enforcement.ai_apps`, and opt-in `--auto-contain` on the host KYUU runs on. Every write has a rollback, firewall rules expire, and each action is appended to the SHA-256 hash-chain Audit Ledger (`.kyuu/audit_ledger.jsonl`) before it runs. Remediation commands, egress allowlists, account lockdowns, and canary deployment bundles remain human-reviewed command blocks, diffs, or scripts.
4. **Raw data stays local:** Raw files, configs and logs stay out of audits, reports, `kyuu ask` and MCP. An agent in the chat reads single processes, log lines and files, and [source code](docs/FAQ.md#can-the-agents-change-my-servers) after you name a folder; what it reads goes to the AI you chose, with the secrets that KYUU recognises masked. Outbound data passes through two-layer semantic redaction (`IP_PUB_01`, `HOST_01`, `USER_01`, `PATH_01`) with Vault-encrypted local restore.
5. **Collected data treated as untrusted:** Attacker-controlled `User-Agent` headers, logs, HTTP payloads, and container labels are truncated, escaped, wrapped in non-instruction delimiters, and schema-validated so prompt injection cannot alter severity or remediation commands.
6. **Parasitic workflow integration:** Alerts and tickets flow into chat, issue trackers, CI, and MCP clients your team already uses.

</details>

<details id="cli">
<summary><b>All commands</b></summary>

Global flags (accepted before or after subcommands): `--config <path>`, `--no-llm`, `--no-color` (`NO_COLOR`), `--passphrase <str>` (`KYUU_PASSPHRASE`).

```text
kyuu demo [--work-dir <dir>] [--simulate-intrusion] [--team] [--docker]

kyuu defend <target> [--mode <posture|hunt|ir>] [--auto-contain <observe|dry-run|auto>]
                     [--state-dir <dir>] [--forensics-dir <dir>]
                     [--ssh-key <path>] [--host-key-fp <fp>] [--known-hosts <path>]
                     [--docker-proxy <url>] [--llm-api-key <key>] [--enable-ct]
                     [--enable-version-probe] [--encrypt-forensics] [--trace] [--json]

kyuu forensics capture <target> [--output-dir <dir>] [--ssh-key <path>] [--known-hosts <path>] [--encrypt]
kyuu forensics verify <bundle.kyuu-evidence.tar.gz>

kyuu init [--non-interactive] [--host <id=user@host:port>] [--ssh-key <path>] [--known-hosts <path>]
          [--fixture-dir <dir>] [--github-user <user>] [--trusted-key <pubkey-or-fp>]
          [--ntfy-url <url>] [--discord-webhook <url>] [--slack-webhook <url>]
          [--telegram-token <tok> --telegram-chat <id>] [--message-language <en|zh-CN|ko|ja>]
          [--github-token <tok>]
          [--llm-api-key <key>] [--llm-provider <auto|anthropic|openai|gemini|deepseek|openai_compatible|vllm|ollama|claude-code|codex|antigravity|none>]
          [--external-view <none|shodan_internetdb|external_probe|both>] [--write-target-script <dir>]
kyuu init --ssh-key-only [--ssh-key <path>] [--write-target-script <dir>]

kyuu move [--json]
kyuu move <server>... | --all | --undo <server>...
kyuu move [--fail2ban <replace|both|return> [<server>...]] [--never-block <all|address,...>]

kyuu audit [--only-new] [--notify] [--no-notify]
           [--export-jsonl <path>] [--export-sarif <path>] [--export-html <path>]
           [--create-github-issue <id> --github-repo <owner/repo>]
           [--sync-linear] [--create-gitlab-issue <id> --gitlab-project <id>]
           [--create-jira-issue <id> --jira-project <key>] [--mitigation-draft <id>]

kyuu show [--json]
kyuu show --apps [--json]
kyuu show <id> [--ai] [--json] [--accept --expires <dur|RFC3339>] [--allowlist [--expires <dur|RFC3339>]]
kyuu trap plan [--output-dir <dir>] [--callback-mode <cloudflare_worker|thinkst_canarytokens|direct_serve|protocol_listener>] [--callback-url <url>]
kyuu trap test [--trap-id <id>] [--callback-url <url>]
kyuu trap listen [--postgres <addr|off>] [--smtp <addr|off>] [--max-conns <n>] [--daily-bytes <n>]
kyuu trap inference listen [--listen <addr>] [--keys <file>]
kyuu trap inference list [--limit <n>] | show <id> | summary | delete <id>|--all | purge | export-keys --output <file>
kyuu egress [--output-dir <dir>] [--window <dur>] [--enable-rdap]
kyuu approve --ip <ip> --approver <id> [--action <managed_challenge|block>] [--ttl <dur>] [--submit-crowdsec]
kyuu chatops [--listen <addr>] [--slack-socket] [--discord-gateway]
kyuu enforce status | list [--pending|--active] [--limit <n>] | approve <id> | deny <id> | rollback <id> [--mistake] | owners [add|remove <ip-or-cidr>] | hold on|off | off | on [--json]
kyuu abuse prepare [--from-access-log <path>] [--from-ssh-log <path>] [--since <dur>] | list | show <id> | send <id>...|--all | done <id>... | drop <id>... | check [--new-key] [--json]
kyuu ci [--repo <dir>] [--exclude <csv>] [--fail-on <CRITICAL|HIGH|MEDIUM>] [--export-sarif <path>] [--sbom <path>]
kyuu serve [--listen <addr>] [--interval <dur>] [--once] [--flush-recon] [--dashboard] [--dashboard-addr <addr>] [--dashboard-interactive] [--chatops] [--postgres <addr|off>] [--smtp <addr|off>] [--auto-contain <observe|dry-run|auto>]
kyuu connect [claude-code|codex|antigravity|all] [--dry-run]
kyuu mcp [--stdio | --listen <loopback-addr>] [--storage-root <dir>]
kyuu ad check [--domain <id>]
kyuu vault set <key> | list | delete <key>
kyuu tarpit [--listen <addr>] [--db <path>] [--daily-token-budget <int>] [--per-ip-rpm <int>] [--fake-console --fake-console-accept <list> [--decoy-credentials-file <path>]]
             [--like <file>] [--client-ip-header <name>]
kyuu tarpit learn <url> [--out <file>]
kyuu tarpit entries [--db <path>] [--seed-file <path>] [--json]
kyuu tarpit trace [--db <path>] [--seed-file <path>] [--file <path>|-] [--json] [<text>]
kyuu tarpit decoy-hashes [--out <path>]
kyuu ask "<query>" [--limit <n>] [--json] [--provider <cli>] [--llm-model <model>]
kyuu intel sync [--inventory] [--osv-api <url>] [--kev-url <url>] [--epss-api <url>]
kyuu intel status
kyuu backup create <file> | restore <file> [--json]
kyuu version | kyuu help [topic]
```

| Subcommand | Defaults |
|---|---|
| `kyuu init` | `--ssh-key ~/.ssh/kyuu_ro_ed25519` when the file exists, otherwise a new key pair; `--ssh-key-only` adds the key and leaves `kyuu.yaml` unchanged |
| `kyuu egress` | `--window 24h`, RDAP off |
| `kyuu approve` | `--action managed_challenge`, `--ttl 168h` (7 days); disabled until a separate WAF token and approver allowlist are configured |
| `kyuu ci` | `--repo .`, `--exclude demo,testdata`, `--fail-on HIGH` |
| `kyuu mcp` | `stdio` transport; `--listen` accepts loopback addresses only |
| `kyuu tarpit` | `--listen 0.0.0.0:8090`, `--daily-token-budget 20000`, `--per-ip-rpm 30`; refuses to start outside the isolated container |
| `kyuu serve` | `--interval 15m`, the first audit runs at start; `--postgres` and `--smtp` default to `traps.protocol_listener.postgres_addr` and `smtp_addr`; off when unset |
| `kyuu trap listen` | `--postgres 127.0.0.1:5432`, `--smtp 127.0.0.1:2525`, `--max-conns 32`, `--daily-bytes 8388608` |
| `kyuu trap inference listen` | `--listen 127.0.0.1:8088` |

`kyuu audit` exits `0` on success, `1` on an operational error, and `2` on a usage error. When an SSH target, an AD domain, or another configured source cannot be collected, the audit still stores and notifies the findings from the other sources, prints `Source failed · <source> · <error>`, leaves the status of findings that depend on the failed source unchanged, and exits `1`. Configuration, Vault, store, and ledger errors stop the audit.

`kyuu defend`, `egress`, `trap plan`, `wake`, `forensics capture`, `ad check`, `intel`, and `ci` also finish what they can, name each source that they could not read, and exit `1`. `kyuu show`, `ask`, and `tui --snapshot` answer from the last audit and exit `1` when it missed a source or when there is none. Under `--json`, the result goes to stdout and a `partial_failure` error that names the sources goes to stderr. A JSONL export of an audit that did not read everything ends with a record of `failed_sources` and `unread`.

`Not read · <target> · <part>` names a part of a host that was not read, such as a file that needs root. It does not change the exit code.

</details>

<details id="config">
<summary><b>All settings in kyuu.yaml</b></summary>

All v0.2, v0.3, and v0.5 sections are optional (`omitempty`) and preserve full backward compatibility with v0.1 configuration files. Secrets and tokens always use `*_vault_ref` names resolved from `.kyuu/vault.enc`; store them with `kyuu vault set <key>`, which reads the value from stdin or a hidden prompt.

| Section | Version | Key fields |
|---|---|---|
| `targets` | v0.1 | `id`, `type` (`ssh` / `local` / `fixture`), `host`, `public_ip`, `ssh_user`, `ssh_port`, `private_key_vault_ref` (default `ssh_private_key`), `known_hosts_path`, `platform` (`linux` / `windows`; empty: detected from the SSH server banner), `enforce_ssh_user` (default `kyuu-enforce`), `enforce_key_vault_ref`, `docker_proxy_url`, `repo_paths`, `compose_paths`, `proxy_config_paths` (paths on the KYUU host; `compose_paths` of an `ssh` target: on the server, for its fix commands) |
| `trust` | v0.1 | `github_users`, `trusted_ssh_key_fingerprints`, `trusted_ssh_public_keys` |
| `external_view` | v0.1 | `mode` (`none` / `shodan_internetdb` / `external_probe` / `both`), `probe_endpoint`, `probe_auth_vault_ref` |
| `llm` | v0.1 | `provider` (`none` / `auto` / `anthropic` / `openai` / `gemini` / `deepseek` / `openai_compatible` / `vllm` / `ollama` / `claude-code` / `codex` / `antigravity`), `base_url`, `model`, `api_key_vault_ref`, `no_llm`, `daily_token_budget`, `monthly_token_budget` |
| `notifiers` | v0.1–v0.3 | `minimal_detail`, `language` (of all messages and chat replies: `en`, `zh-CN`, `ko`, or `ja`, default `en`; also of the tags in e-mail subjects), `channels[]` (`id`, `type`, `enabled`, `minimal_detail`, `endpoint`, `secret_vault_ref`, `options`; `buttons: "true"` under `options` of a Slack channel puts Approve and Deny under requests, for `chatops.slack`; a Discord channel sends through a webhook, or with `channel_id` as the bot of `chatops.discord`, and then `buttons` may also list `approve`, `github`, `linear`, `allowlist`, `cloudflare`) |
| `serve` | v0.1 | `listen_addr`, `audit_interval`, `canary_callback_url`, `canary_hmac_vault_ref` |
| `storage` | v0.1 | `db_path`, `vault_path`, `ledger_path`, `intel_dir`, `retention_days` (default `90`) |
| `egress` | v0.2 | `enabled`, `window`, `long_connection_threshold`, `suspicious_ports`, `infra_containers`, `approved_persistent_domains`, `approved_persistent_processes`, `approved_buckets`, `approved_endpoints`, `malicious_ips`, `malicious_domains`, `dns_resolvers`, `newly_registered_domain` (`enabled` [default `false`], `max_age_days`, `rdap_base_url`), `oob_services` (`extra[]` [`name`, `kind`, `domains`], `exempt[]`) |
| `cloudflare` | v0.2 | `enabled`, `api_base_url`, `read_only_token_vault_ref`, `zone_ids`, `waf` (`enabled` [default `false`], `zone_id`, `waf_token_vault_ref`, `allowed_approvers`, `default_action`, `default_ttl`, `behavior_rules` [`enabled` (default `false`), `match_on` (`path_and_client` / `ja4` / `asn`; required), `action`, `ttl`, `max_active` (default `3`)]), `crowdsec` (`enabled` [default `false`], `lapi_url`, `machine_id`, `password_vault_ref`, `token_vault_ref`, `scenario`) |
| `cloud` | v0.2–v0.3 | `accounts[]` (`id`, `provider` [`aws` / `hetzner` / `digitalocean` / `vultr` / `gcp`], `account_id`, `region`, `token_vault_ref`, `access_key_id_vault_ref`, `secret_key_vault_ref`, `session_token_vault_ref`), `orgs[]` (`provider` [`github` / `gitlab`], `name`, `token_vault_ref`, `pull_member_ssh_keys`), `idps[]` (`provider` [`google_workspace` / `entra_id` / `okta`], `customer`, `domain`, `tenant_id`, `org_name`, `token_vault_ref`, `sign_in_logs` [`enabled` (default `false`), `lookback`, `max_events`, `service_principals_beta`, `thresholds`], `app_inventory` [`enabled` (default `false`), `entra_id` only]) |
| `k8s` | v0.3 | `clusters[]` (`id`, `server_url`, `token_vault_ref`, `service_account_token_path`, `ca_cert_path`, `kubeconfig_path`) |
| `zero_trust` | v0.2–v0.3 | `east_west` (`enabled` [default `false`], `source_node`, `timeout_seconds`, `targets[]` [`host`, `port`, `service`, `kind`]), `static_auth` (`enabled` [default `false`], `paths[]`) |
| `ticketing` | v0.2–v0.3 | `linear` (`team_id`, `api_key_vault_ref`, `endpoint`, `done_state_id`, `minimum_severity`), `gitlab` (`base_url`, `project_id`, `token_vault_ref`, `confidential`), `jira` (`base_url`, `project_key`, `issue_type`, `email`, `token_vault_ref`) |
| `chatops` | v0.2 | `allowed_approvers[]`, `listen_addr`, `github_repo`, `slack` (`enabled`, `app_token_vault_ref`, `signing_secret_vault_ref`), `discord` (`enabled`, `bot_token_vault_ref`, `public_key_hex`, `public_key_vault_ref`) |
| `dashboard` | v0.2 | `listen_addr`, `auth_token_vault_ref`, `locale` (`en` / `zh` / `ko` / `ja`; default: browser language), `theme` (`light` [default] / `dark`), `accent`, `accent_style`, `interactive` (default `false`) |
| `mcp` | v0.3 | `listen_addr`, `bearer_token_vault_ref` |
| `tarpit` | v0.3 | `listen_addr`, `db_path`, `daily_token_budget`, `per_ip_rpm`, `retention_days`, `fake_console` (`enabled` [default `false`], `accept` [`decoy_credentials` / `weak_passwords`; required], `decoy_credentials_file`) (the isolated container normally uses CLI flags and `KYUU_TARPIT_*` environment variables without `kyuu.yaml`) |
| `upkeep` | v0.13 | `check_releases`, `compare_advisories` (both off until somebody chooses), `compare_exposed_every` and `compare_every` (how often, daily when missing), `report_unfixed` (also the worst flaws that have no update yet, default `false`), `digest` (a daily summary, off when missing: `morning` [`5` to `11`], `evening` [`17` to `23`], `send` [to the channels, default `false`], `ai` [default `false`], `language`), `ping_url_vault_ref` (address of a monitoring service that KYUU calls every 5 minutes) |
| `offline_facts` | v0.2 | `paths[]` (pre-collected JSON fact snapshots for air-gapped environments or fixtures) |
| `traps` | v0.5 | `value_kinds` (default `http`; `postgres` and `smtp` are added when a listener host is set), `proxy_routes`, `per_source_values` (default `false`), `decoy_depth` (default `false`, needs `per_source_values`), `protocol_listener` (`public_host`, `postgres_addr`, `smtp_addr`, `postgres_port`, `smtp_port`, `max_conns`, `daily_bytes`), `inference_decoy` (`enabled` [default `false`], `modes` [`openai` / `ollama`; required], `capture` [`metadata` / `full`; required], `listen_addr`, `public_base_url`, `trusted_proxies`, `retention_days` [default `14`], `max_request_bytes`, `daily_bytes`, `max_conns`, `responder` [`builtin` / `llm`], `llm_daily_tokens`, `openai_models`, `ollama_models`) |
| `ad` | v0.5 | `domains[]` (`id`, `ldap_url`, `start_tls`, `allow_plaintext`, `base_dn`, `bind_dn`, `password_vault_ref`, `ca_cert_path`, `timeout` [default `30s`], `page_size` [default `500`]); `ldap://` needs `start_tls: true` or `allow_plaintext: true` |
| `enforcement` | v0.5 | `mode` (`approve_only` [default] / `auto` / `observe` / `dry_run`; the web console can switch to a stricter mode, never a looser one; `auto_defense` does no more than this either), `rules` (`allow`, `ask`, `deny`: `kind`, `kind(arg)`, or `kind(arg@target)` with `*` and `?`), `allow_cidrs`, `default_ttl` (default `24h`), `max_ttl` (default and limit `168h`), `approval_ttl` (default `24h`), `hold` (`5m` to `1h`, or `off` [default]), `ai_apps[]` (`id`, `type` [`open_webui` / `litellm`], `target_id`, `base_url`, `api_key_vault_ref`, `ca_cert_path`), `local_waf` (`enabled` [default `false`], `engine` [`auto` (default) / `nginx` / `caddy`], `snippet_dir`, `config_path`, `binary_path`, `decoy` [address of the decoy site; default empty]) |

</details>

<details id="integrations">
<summary><b>Everything it connects to</b></summary>

- **Infrastructure & Cloud (read-only):** Linux (Debian/Ubuntu/Alpine/RHEL), Windows Server 2019+ and Windows 10/11 (OpenSSH, PowerShell 5.1), Docker, Coolify, Dokploy, Portainer, 1Panel, BT Panel, self-hosted AI services (LiteLLM, Open WebUI, vLLM, Ollama, MCP Inspector), K3s / Kubernetes (`PartialObjectMetadataList` for Secrets — values never read), Cloudflare (DNS/WAF exposure), AWS, GCP, Hetzner, DigitalOcean, Vultr.
- **Identity & Orgs (read-only):** GitHub Org, GitLab Group, Google Workspace, Microsoft Entra ID, Okta, Active Directory (LDAP).
- **Write paths (opt-in):** Cloudflare WAF (expiring Managed Challenge through `kyuu approve`, `block` rules from direct blocking), `nftables` or `iptables` on Linux targets through the `kyuu-enforce` identity, and the Open WebUI and LiteLLM admin APIs (`enforcement.ai_apps`).
- **Notifications & Ticketing:** ntfy, Telegram, Email (SMTP / Resend), Discord, Slack (Webhook + Socket Mode), Generic HMAC Webhook, Microsoft Teams Workflows (Adaptive Cards v1.4), PagerDuty (intrusion-only paging), Linear (auto-sync & auto-close), GitHub Issues, GitLab Issues, Jira Cloud, CrowdSec signal sharing.
- **Optional LLM Providers (`--no-llm` full parity):** Signed-in Claude Code, Codex or Antigravity CLI, Anthropic Claude, OpenAI, Google Gemini API, DeepSeek, local Ollama, or any OpenAI-compatible/vLLM endpoint (`provider: auto` detects the provider from key format).
- **External View Modes (opt-in, default `none`):** Local socket/firewall inference by default; opt-in `shodan_internetdb`, self-hosted `external_probe`, or `both`. The same rule applies to other active or third-party checks: `ZT-04` east-west probes, RDAP domain lookups, and version requests to self-hosted AI services (`kyuu defend --enable-version-probe`) stay off until enabled.
- **Data Retention & Privacy:** `trap_events`, `redaction_maps`, stale `facts`, daily summaries, and tarpit telemetry are deleted after 90 days by default to support GDPR and local privacy compliance. Change it under **Settings → KYUU itself** (`storage.retention_days`), and for the tarpit with `tarpit.retention_days`.

</details>

<details id="docs">
<summary><b>All documents</b></summary>

| Document | Contents |
|---|---|
| [Knowledge Base Index](docs/README.md) | Unified index of specs, operator guides, troubleshooting, FAQ & machine-readable GEO files ([llms.txt](llms.txt) / [llms-full.txt](llms-full.txt)) |
| [Defending Against ARTEX & Agentic Frameworks](docs/AGENTIC_DEFENSE.md) | How KYUU's CTEM audits, direct blocking, AI tarpit, OOB egress drops, and Ed25519 DFIR counter autonomous offensive agents without hack-back |
| [v0.4 Multi-Agent Defense & Cryptographic DFIR](docs/MULTI_AGENT_DFIR.md) | `kyuu defend`, L0→L1→L2 resolution, 6-agent blackboard, Ed25519 + STIX 2.1 evidence bags, self-hosted AI service forensics, and Forensic-Freeze-Before-Contain |
| [Architecture Specification](docs/ARCHITECTURE.md) | Pipeline diagram, Finding lifecycle, Windows collection and write channel, redaction & prompt-injection boundary, 6-law Zero Trust engine, egress, ChatOps, Dashboard, MCP, and tarpit isolation |
| [Plugin Developer Guide](docs/PLUGIN_GUIDE.md) | `<100 LoC` Go tutorials for `Collector`, `Notifier`, `Rule`, `RemediationTemplate`, and `TrapPlugin` |
| [Fixes Tried on Real Systems](docs/FIXES.md) & [Fix Lab](docs/FIXLAB.md) | What became of each fix on Ubuntu, Debian, and Fedora: audit, fix, audit again, restart, undo. One command runs it again |
| [Checks of Source Code](docs/CODE_CHECKS.md) | Gitleaks, Semgrep, and Trivy in containers without a network: versions, limits, what stays unchecked |
| [Abuse Reports](docs/ABUSE_REPORTS.md) | `kyuu abuse`: who is reported, what the letters say, and how they leave |
| [Moving in](docs/MOVE.md) | The servers in `~/.ssh/config` at once, what becomes of fail2ban, undo, and the console with the keyboard alone |
| [Keeping KYUU in order](docs/UPKEEP.md) | New versions, known flaws, backups, upgrades, starting by itself, and what tells you when KYUU stops |
| [What leaves your computer](docs/PRIVACY.md) & [Remove KYUU](docs/UNINSTALL.md) | What is sent, when, and to whom; taking KYUU off servers and computer |
| [How a website is found](docs/SITES.md) | What keeps a website out of search results and AI answers, and how Claude Code or Codex changes its source code |
| [Operator Troubleshooting](docs/TROUBLESHOOTING.md) & [FAQ](docs/FAQ.md) | `kyuu-enforce` rollback, SSH `known_hosts`, Docker proxy, Windows partial collection, MCP vault unlock, and bilingual Q&A |
| [Demo Lab Guide](demo/README.md) | Offline 3-host golden set, 15-person SaaS team fixture, and isolated Docker Compose lab |
| [Tarpit Deployment Guide](deploy/tarpit/README.md) | Isolated DMZ container, host firewall rules, daily LLM token caps, and retention |
| [Contributing Guide](CONTRIBUTING.md) | Style principles, `<100 LoC` plugin examples, and test commands |
| [Security Policy](SECURITY.md) | Vulnerability disclosure and reporting instructions |

</details>

<details id="releases">
<summary><b>Releases</b></summary>

| Release | Focus | Highlights ||---|---|---|
| **v0.1** | Solo defender baseline | Single binary + SQLite + encrypted Vault + SHA-256 Audit Ledger; reachable N-days (OSV/KEV/EPSS + Top-5); orphan SSH keys & shadow accounts; Zero Trust (`ZT-01`, `ZT-02`, `ZT-06`); two-tier canaries; redacted optional LLM + `--no-llm`; `kyuu demo` |
| **v0.2** | Egress audit & lean teams | Egress analysis + `ufw`/`nftables` allowlist drafts; Cloudflare exposure + approved expiring Managed Challenge; WAF virtual-patch drafts; Slack/Discord ChatOps; Linear sync; GitHub/GitLab Org audit; CI gate + SARIF + SBOM + cosign; Web Dashboard; CrowdSec |
| **v0.3** | Multi-cloud, IdP & tarpit | Isolated experimental AI tarpit with token cap; AWS/Hetzner/DigitalOcean/Vultr/GCP & K3s/Kubernetes collectors; Workspace/Entra ID/Okta cross-audit; `ZT-05` static auth; read-only MCP server; Teams Workflows, PagerDuty, GitLab Issues, Jira Cloud |
| **v0.4** | Zero-config multi-agent DFIR | `kyuu defend <target>` (L0→L1→L2, zero config); 6-agent shared-blackboard orchestrator with monotonic auto-escalation; `kyuu forensics` Ed25519 + SHA-256 Merkle + STIX 2.1 evidence bags; Forensic-Freeze-Before-Contain auto-containment; Claude one-key auto-detect |
| **v0.5** | Self-hosted AI infrastructure & direct blocking | Exposure, auth settings, versions, and credential files of self-hosted AI services (LiteLLM, Open WebUI, vLLM, Ollama, MCP Inspector); `kyuu intel sync`; out-of-band egress detection; direct blocking through a separate `kyuu-enforce` write identity with anti-lockout guard, expiry, and rollback; read-only Windows host audit; Active Directory LDAP audit; Postgres/SMTP decoy listener and per-source decoy values; tarpit replay and User-Agent rotation signals; per-host trap bundles; `kyuu vault`; source failure isolation in `kyuu audit` and `kyuu serve` |
| **v1.0** | Moving in | Connects all servers of `~/.ssh/config` with one command and takes over from fail2ban, with undo; the console works with the keyboard alone; Fedora. What came between: [release notes](docs/releases/) |

</details>

## Community

KYUU exposes five clean Go plugin interfaces (`Collector`, `Rule`, `Notifier`, `RemediationTemplate`, `TrapPlugin`) designed so adding a new collector or notifier takes under 100 lines of Go.

- Have a question or self-hosted setup to share? Open a thread in [GitHub Discussions](https://github.com/Link2theWorld/kyuu/discussions).
- Found a bug or want to request a collector/integration? File an [Issue](https://github.com/Link2theWorld/kyuu/issues).
- Want to contribute code? See [CONTRIBUTING.md](CONTRIBUTING.md) (no CLA).

If KYUU helps you, give it a **star** so that others find it.

## License

Starting with [v1.0.1](docs/releases/v1.0.1.md), KYUU is licensed under [MINTNC-1.0](LICENSE). The source is public, but this is not an open source license: people and eligible companies may use, change and sell KYUU, and the state bodies and companies listed in the license may not. [Who can use it](https://link2theworld.github.io/mintnc/guide/who-can-use-mintnc/)

Releases v0.5.2 through v1.0.0 remain available under [Apache-2.0](https://github.com/Link2theWorld/kyuu/blob/v1.0.0/LICENSE), and v0.3.0 through v0.5.1 under [AGPL-3.0-only](https://github.com/Link2theWorld/kyuu/blob/v0.5.1/LICENSE). The parts KYUU is built from keep their own licenses. See [NOTICE](NOTICE).

Contributors retain copyright and license their contributions under MINTNC-1.0. No contributor license agreement is required.
