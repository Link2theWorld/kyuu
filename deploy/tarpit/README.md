# KYUU Isolated AI Tarpit Honeypot Deployment

Experimental passive HTTP deception plugin (v0.3). The tarpit delays automated scanners and AI pentest agents using deterministic fake schemas, endless cursor pagination, and MFA challenge loops while recording sanitized request telemetry.

## Isolation architecture

The tarpit never runs inside the main KYUU control-plane container and never mounts `vault.enc`, SSH collector keys, or `/var/run/docker.sock`.

Startup preflight (`internal/tarpit/isolation.go`) refuses execution when any of the following conditions exist:

- Process UID or EUID is `0` (`root`).
- `/var/run/docker.sock` or another container runtime socket is present, or `DOCKER_HOST` is set.
- `KYUU_TARPIT_ISOLATED=1` is unset.
- Host filesystem mounts, Kubernetes ServiceAccount tokens, SSH private keys, or KYUU Vault files are visible.
- Host/mesh network interfaces (`docker0`, `tailscale0`, `wg0`, `cni0`) or unisolated RFC1918 / CGNAT lateral routes exist.

`docker-compose.isolated.yml` runs the service as UID/GID `65532:65532` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 64`, `mem_limit: 128m`, and a dedicated `/29` DMZ bridge (`br-kyuu-dmz`, `198.19.254.0/29`) with inter-container communication and IP masquerading disabled.

## Mandatory host firewall rules (egress and lateral pivot block)

Apply host firewall rules on `br-kyuu-dmz` before starting the container so the honeypot can reply to inbound HTTP requests forwarded from `127.0.0.1:18080` while remaining unable to initiate outbound connections to internal subnets, cloud metadata, or the internet.

### iptables (`DOCKER-USER`)

```sh
sudo iptables -I DOCKER-USER 1 -i br-kyuu-dmz -d 10.0.0.0/8 -j DROP
sudo iptables -I DOCKER-USER 2 -i br-kyuu-dmz -d 172.16.0.0/12 -j DROP
sudo iptables -I DOCKER-USER 3 -i br-kyuu-dmz -d 192.168.0.0/16 -j DROP
sudo iptables -I DOCKER-USER 4 -i br-kyuu-dmz -d 100.64.0.0/10 -j DROP
sudo iptables -I DOCKER-USER 5 -i br-kyuu-dmz -d 169.254.0.0/16 -j DROP
sudo iptables -I DOCKER-USER 6 -i br-kyuu-dmz -m conntrack --ctstate NEW -j DROP
sudo iptables -I DOCKER-USER 7 -i br-kyuu-dmz -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
```

### nftables

```nft
table inet kyuu_tarpit_dmz {
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "br-kyuu-dmz" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } drop
    iifname "br-kyuu-dmz" ip6 daddr { fc00::/7, fe80::/10 } drop
    iifname "br-kyuu-dmz" ct state new drop
    iifname "br-kyuu-dmz" ct state established,related accept
  }
}
```

## Reverse proxy forwarding

Routes, wording and tokens differ per deployment and depend on `<db>.seed` (mode 0600). `kyuu tarpit` prints the routes at startup. Forward those paths, or a dedicated canary virtual host, from your reverse proxy to `127.0.0.1:18080`:

```caddyfile
handle /api/v3/infra/* {
    reverse_proxy 127.0.0.1:18080
}
```

Keep the seed file with the database: without it, earlier tracking values cannot be traced.

Start the isolated container:

```sh
docker compose -f deploy/tarpit/docker-compose.isolated.yml up -d
```

## Fake console (off by default)

`tarpit.fake_console.enabled: true` with `accept: [decoy_credentials, weak_passwords]` lets the sign-in succeed and shows an admin console. `accept` is required.

- **Cost:** an intruder may claim a break-in. The records shown are synthetic.
- `decoy_credentials` accepts credentials KYUU issued in decoys. `kyuu tarpit decoy-hashes --out <file>` exports their SHA-256 digests; set `decoy_credentials_file` to that file.
- `weak_passwords` accepts 2 of 16 common default pairs, chosen by the seed.
- Every record holds a value tied to the session that read it. `kyuu tarpit trace --db <path> --file <leak>` names that session.
- The console is read-only and stores no submitted password.

## Cost controls

- Deterministic static and procedural templates (`/.env`, `/.git/config`, API documentation, GraphQL, paginated collections, sign-in and verification routes) and a bounded 512-entry LRU response cache run first at zero LLM token cost.
- `KYUU_TARPIT_NO_LLM=1` is enabled by default.
- When optional dynamic LLM synthesis is enabled for novel unmapped routes, usage is gated by both per-source-IP call/token rate limits and a hard daily token cap (`KYUU_TARPIT_DAILY_TOKEN_CAP=20000`). Reaching either limit triggers instant fallback to deterministic static templates.
- Scanner versus AI-agent cadence labels (`experimental_agent_suspected`, `automated_scanner`, `background_probe`) are experimental metadata.

## Legal and privacy boundaries

- Strictly passive: the tarpit serves HTTP responses only and initiates zero outbound probes, callbacks, reverse scans, or active fingerprinting against source IPs.
- Secret hashing and sanitization: inbound `Authorization`, `Cookie`, `X-API-Key`, and credential fields are hashed (`sha256:<16hex>`) and untrusted strings are truncated and escaped before storage.
- Data retention: source IP addresses and request summaries may constitute personal data under regulations such as GDPR. Retention defaults to `90` days (`KYUU_TARPIT_RETENTION_DAYS=90`) and prunes expired rows automatically; adjust retention to match local requirements.
