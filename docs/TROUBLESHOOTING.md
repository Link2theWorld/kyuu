# Operator Troubleshooting Guide

Quick diagnostic solutions for common onboarding, audit, enforcement, MCP, and tarpit issues in KYUU (`v0.10.0`).

---

## 1. Emergency Rollback or Disabling Direct Blocking (`kyuu-enforce`)

Every host block applied by `kyuu-enforce` ends by itself (default 24h) and has an Audit Ledger entry. To undo blocks immediately:

```sh
# Inspect active or pending enforcement actions
./kyuu enforce status
./kyuu enforce list --active
./kyuu enforce list --pending

# Roll back one specific action. --mistake notes that it was wrong
./kyuu enforce rollback <action-id>

# Stop everything: switch to observe mode, roll back every action, and remove the rules of KYUU from every server
./kyuu enforce off
```

`kyuu enforce off` exits with 1 and names each server that it did not reach. `kyuu serve` goes on with those every minute. To end the rules on such a server by hand, log in there and run as root:

```sh
printf 'KYUU-ENFORCE/1\nop=off\nend\n' | /usr/local/sbin/kyuu-enforce
```

The machine that KYUU runs on (`type: local`) does not have that file. Go to the working directory of KYUU and run as root:

```sh
printf 'KYUU-ENFORCE/1\nop=off\nend\n' | sh .kyuu/scripts/kyuu-enforce.sh
```

- **`unknown_key`, `invalid_op`, or `invalid_kind`, and new actions are refused:** the server has the script of v0.7.1 or earlier. Run `kyuu-target-init.sh --enforce` there again.
- **Blocks that `--auto-contain auto` of v0.7.1 or earlier left behind** (`iptables -S | grep kyuu-contain`) have no end. `kyuu enforce off` removes them, and so does a restart of the server.
- **Firewall:** `kyuu-enforce` uses `nftables`, or `iptables` where there is no `nft`. `block_oob_egress` needs `iptables` with the `string` match.
- **`Set kyuu4_… doesn't exist` from `iptables-restore`:** the rules were saved while `ipset` held a list of blocked addresses. Without `nft`, KYUU uses `ipset` for more than 256 addresses. Delete the lines with `KYUU-` from the saved file. Save rules after `kyuu enforce off`.

---

## 2. SSH Host Key Verification Fails on Target Onboarding

KYUU enforces strict `known_hosts` verification and never accepts unknown SSH host keys blindly:

```sh
# Record the server host key (use -F "[host]:port" for non-22 ports)
ssh-keyscan -p 22 <target-ip> >> ~/.ssh/known_hosts
ssh-keygen -l -F <target-ip>

# Compare with the fingerprints printed on the target server
for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
```

Ensure `known_hosts_path` in `kyuu.yaml` points to that file.

---

## 3. Older Onboarded Targets Missing AI Credential Checks

Hosts onboarded with an earlier KYUU release may still run an older `/usr/local/bin/kyuu-readonly-collect.sh` (or Windows `ForceCommand` collector). Re-run `scripts/kyuu-target-init.sh` (Linux) or `kyuu-target-init.ps1` (Windows) after upgrading KYUU to update the forced-command collector.

---

## 4. Docker Collection Rejects `unix:///var/run/docker.sock`

By design, KYUU refuses direct `unix:///var/run/docker.sock` paths because read-only (`:ro`) bind mounts do **not** block write calls over the Docker API socket. Re-run onboarding with `--with-docker-proxy` to deploy loopback-only `tecnativa/docker-socket-proxy` (`127.0.0.1:2375`, `POST=0`).

---

## 5. Windows Target Reported as "Partially Collected"

Running `kyuu-target-init.ps1` with `-Access Standard` intentionally restricts inspection to regular-user scope (skipping other users' process owners/profiles, admin-only scheduled tasks, SMB/WinRM server settings, and Defender exclusions). Any Zero Trust law needing an uncollected section excludes that host and notes partial collection in the summary. Use `-Access Administrator` only if you want full collection and accept the higher key privilege. Domain controllers are not supported.

---

## 6. `kyuu audit` Exits `1` Because One Target Failed

When an SSH target, Active Directory domain, or cloud source fails during `kyuu audit`, KYUU still stores and notifies findings from all healthy sources, logs `Source failed · <source> · <error>`, leaves findings belonging to the failed source unchanged, and exits `1` so schedulers know collection was incomplete. In `kyuu serve`, daemon execution continues across source failures.

Until an audit reads the source again, `kyuu show`, `kyuu ask`, `kyuu tui`, and the web console name it, and its hosts do not count in the score. A `fixture` target fails with `no host data in "<dir>"` when its directory holds no host snapshot.

---

## 7. `kyuu tarpit` Refuses to Start Directly on the Host

By design, `kyuu tarpit` refuses to start outside its isolated container environment. Launch it using the read-only, non-root, zero-egress DMZ compose stack in [`deploy/tarpit/docker-compose.isolated.yml`](../deploy/tarpit/docker-compose.isolated.yml) (see [`deploy/tarpit/README.md`](../deploy/tarpit/README.md)).

---

## 8. MCP Client Cannot Unlock Encrypted Vault

`kyuu connect claude-code|codex|antigravity` registers the binary with `--no-llm` and keeps plaintext secrets out of client config files. If `.kyuu/vault.enc` uses a passphrase, ensure the unlock mechanism is available to the MCP process (for Codex, add `env_vars = ["KYUU_PASSPHRASE"]` under `[mcp_servers.kyuu]`, without hardcoding the passphrase value in config).

---

## 9. Audit Summary Prints `Intel <n> d old`

KYUU flags bundled OSV/KEV/EPSS feeds once older than 7 days. Refresh them with:

```sh
./kyuu intel status
./kyuu intel sync
# Add --inventory to also query OSV for packages observed in local scans
```
