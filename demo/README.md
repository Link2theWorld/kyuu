# KYUU demo lab and golden-set fixtures

Intentionally misconfigured 3-host target environment and offline vulnerability seed bundle for `kyuu demo`, deterministic regression tests, and plugin development.

## Layout

| Path | Purpose |
|---|---|
| `demo/docker-compose.yml` | Live Docker Compose target lab reproducing the 3-host Hetzner + Coolify scenario |
| `demo/lab/` | Lab configs for unauthenticated Redis, Coolify app `compose.yml` / `.env`, and Caddy / Nginx / Traefik reverse proxies |
| `demo/fixtures/` | Daemon-free deterministic snapshots of `host-01`, `host-02`, and `host-03` plus `manifest.json` expected findings |
| `demo/intel/` | Offline OSV (`osv_seed.json`), CISA KEV (`kev_seed.json`), and FIRST EPSS (`epss_seed.json`) seed data |

## Safety notice

* `demo/docker-compose.yml` binds intentional misconfigurations (`0.0.0.0:8080` mock KEV responder and `0.0.0.0:6379` unauthenticated Redis) to reproduce public exposure rules. Run the live Compose lab only inside a firewalled local workstation or isolated VM.
* The port `8080` container serves a harmless static HTTP header mock (`X-Jenkins: 2.441`) rather than real vulnerable software.
* All credentials in `demo/` are synthetic placeholders (`kyuu_synth_*` and RFC/AWS documentation examples).
* `kyuu demo` runs offline against `demo/fixtures/` and `demo/intel/` when no Docker daemon is used.

## Quick start

Run offline golden-set evaluation (no Docker daemon required):

```sh
kyuu demo --no-llm
```

Start the live Docker Compose target lab on an isolated machine:

```sh
docker compose -f demo/docker-compose.yml up -d
docker compose -f demo/docker-compose.yml ps
```

Tear down the lab:

```sh
docker compose -f demo/docker-compose.yml down -v
```

## Golden-set scenario (`host-01`, `host-02`, `host-03`)

Reference evaluation timestamp: `2026-12-08T12:00:00Z`.
Trusted registered identity: GitHub user `alice` (`SHA256:KyuuTrustedAliceEd25519KeyFingerprint000001`).

### `host-01` (`203.0.113.10` · Ubuntu 24.04)

* **`deploy_old` shadow root path**: Inactive 98 days (`2026-09-01`), member of `docker` group (root-equivalent), holds an unregistered orphan SSH public key in `~/.ssh/authorized_keys`, while SSH (`0.0.0.0:22`) is open to the internet.
* **`dev_temp` legacy sudoer**: Matches legacy naming pattern (`dev`/`temp`) and holds `NOPASSWD: ALL` in `/etc/sudoers.d/90-dev-temp`.
* **`alice` negative control**: Registered trusted admin with matching SSH public key and recent login (`2026-12-08`). Must not trigger orphan-key or stale-account findings.

### `host-02` (`203.0.113.20` · Debian 12 `bookworm`)

* **Public KEV service (`0.0.0.0:8080`)**: `jenkins` `2.441` listening on `0.0.0.0:8080`, externally verified reachable, affected by `CVE-2024-23897` (CISA KEV, EPSS `0.97420`, CVSS `9.8`). The open port is a finding of its own (`ZT-02`).
* **Public unauthenticated Redis (`0.0.0.0:6379`)**: `redis-server` bound to `0.0.0.0:6379` with `protected-mode no` and no `requirepass`, externally verified reachable (`ZT-02`).
* **12-day login history window (`history 12 d`)**: System auth/login logs begin `2026-11-26T00:00:00Z` (12 days of history). Legacy account `backup_test` has no recorded login in that window, verifying `Last login: unknown · history 12 d`.
* **Tailscale negative control (`100.64.0.2:3000`)**: Grafana listens exclusively on `tailscale0` (`100.64.0.2:3000`). Must classify as `internal_only` and must not trigger public exposure (`ZT-02`).
* **Distro-backport negative controls (`dpkg/status`)**: `openssh-server` (`1:9.2p1-2+deb12u3`, backported fix for `CVE-2024-6387`) and `nginx` (`1.22.1-9+deb12u1`, backported fix for `CVE-2023-44487`). Distro-aware OSV matching must suppress both false positives.
* **Non-public / non-running CVEs (Top-5 ranking controls)**: `postgresql-15` (`15.5-0+deb12u1` on `127.0.0.1:5432`, `local_only`, `CVE-2024-0985`) and `curl` (`7.88.1-10+deb12u4`, `installed_not_running`, `CVE-2024-2398`).

### `host-03` (`203.0.113.30` · Ubuntu 24.04 · Docker + Coolify)

* **Coolify app plaintext secrets (`ZT-01`, `repo`/`host`)**: `/data/coolify/applications/acme-saas/compose.yml` and `.env` contain synthetic plaintext PostgreSQL credentials and long-lived static API/JWT tokens. Secret values are fingerprinted (SHA-256) and never emitted in findings or reports.
* **Container least-privilege violations (`ZT-06`)**: Two containers (`acme-worker` and `acme-ops-agent`) run with `privileged: true` and `user: "0:0"`; `acme-ops-agent` also mounts `/var/run/docker.sock` and `/etc:/host/etc:ro`.
* **Reverse proxies & Cloudflare Tunnel negative control**: `Caddyfile`, `nginx.conf`, and `traefik.yml` route `app.acme.example` to `acme-web:3000`; Coolify admin UI listens on `127.0.0.1:8000` behind `cloudflared` (`local_only`), avoiding public management panel false positives.
* **Application dependency manifests**: `package.json` (`semver` `7.3.8` `CVE-2022-25883`, `axios` `1.5.1` `CVE-2023-45857`) and `go.mod` (`golang.org/x/net` `v0.17.0` `CVE-2023-45288`).

## Expected Zero Trust score

* **Score**: `47/100 · 3/6` (only assessed laws `ZT-01`, `ZT-02`, and `ZT-06` enter the denominator; `ZT-03`, `ZT-04`, and `ZT-05` are `not_assessed`).
* See `demo/fixtures/manifest.json` for exact per-law breakdown, expected golden-set findings, negative assertions, and Top-5 push ordering.
