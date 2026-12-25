// Sample data. Servers, alerts, scores and decoys come from `kyuu demo --simulate-intrusion`.
// Probe counts by hour, day and country are made up so the charts have something to draw.
const ALERTS = [
  { id: 'cdd284b2', u: 'now', host: 'host-02', raw: 'Jenkins 2.441 on 0.0.0.0:8080 · CVE-2024-23897', cmd: ['sudo apt-get update', 'sudo apt-get install --only-upgrade -y jenkins'] },
  { id: '6c6ffcf2', u: 'now', host: 'host-02', raw: 'Redis 6379 open to the internet', cmd: ["sudo sed -i 's/^bind .*/bind 127.0.0.1 ::1/' /etc/redis/redis.conf", 'sudo systemctl restart redis-server'] },
  { id: 'bcff90f1', u: 'soon', host: 'host-01', raw: 'Orphan SSH key · deploy_old', cmd: ["sudo ssh-keygen -lf '/home/deploy_old/.ssh/authorized_keys'", 'sudo gpasswd -d deploy_old docker'] },
  { id: '2d77a1f2', u: 'soon', host: 'host-01', raw: 'Passwordless sudo account · dev_temp', cmd: ['sudo rm -f /etc/sudoers.d/90-dev-temp', 'sudo visudo -c', 'sudo usermod -L dev_temp'] },
  { id: '5f5972fe', u: 'soon', host: 'host-03', raw: '2 privileged containers and docker.sock mount · compose.yml', cmd: ["sed -i 's/privileged: true/privileged: false/g' /data/coolify/applications/acme-saas/compose.yml", 'docker compose -f /data/coolify/applications/acme-saas/compose.yml up -d'] },
  { id: '402a7427', u: 'soon', host: 'host-03', raw: 'Plaintext DB password · compose.yml', cmd: ['docker compose -f /data/coolify/applications/acme-saas/compose.yml up -d'] },
  { id: '5677d96d', u: 'later', host: 'host-01', raw: 'SSH 22 open to the internet · host-01', cmd: ['sudo ufw allow in on tailscale0 to any port 22 proto tcp', 'sudo ufw delete allow 22/tcp', 'sudo systemctl reload ssh'] },
  { id: '0f8d0090', u: 'later', host: 'host-02', raw: 'Legacy account · backup_test', cmd: ['sudo usermod -L -s /usr/sbin/nologin backup_test', 'sudo chage -E 0 backup_test'] },
  { id: '0cb0aa52', u: 'later', host: 'host-03', raw: 'Long-lived static tokens · .env', cmd: ['chmod 600 /data/coolify/applications/acme-saas/.env', 'openssl rand -hex 32'] },
  { id: '0d73c569', u: 'later', host: 'host-02', raw: 'postgresql-15 15.5-0+deb12u1 · CVE-2024-0985', cmd: ['sudo apt-get update', 'sudo apt-get install --only-upgrade -y postgresql-15'] },
  { id: 'ced2a411', u: 'later', host: 'host-03', raw: 'golang.org/x/net v0.17.0 · CVE-2023-45288', cmd: ['go get golang.org/x/net@v0.23.0', 'go mod tidy'] },
  { id: '688de761', u: 'later', host: 'host-03', raw: 'semver 7.3.8 · CVE-2022-25883', cmd: ['npm install semver@7.5.2'] },
  { id: '76211c78', u: 'later', host: 'host-03', raw: 'axios 1.5.1 · CVE-2023-45857', cmd: ['npm install axios@1.6.0'] },
  { id: '68321e2b', u: 'later', host: 'host-02', raw: 'curl 7.88.1-10+deb12u4 · CVE-2024-2398', cmd: ['sudo apt-get update', 'sudo apt-get install --only-upgrade -y curl'] },
];

const SERVERS = [
  { id: 'host-01', os: 'Ubuntu', open: [{ n: 'pSsh', port: 22, a: '5677d96d' }], inside: [{ n: 'Docker', port: 2375 }], apps: [] },
  { id: 'host-02', os: 'Debian', open: [{ n: 'Redis', port: 6379, a: '6c6ffcf2' }, { n: 'Jenkins', port: 8080, a: 'cdd284b2' }, { n: 'pWeb', port: 80 }], inside: [{ n: 'pSsh', port: 22 }, { n: 'Grafana', port: 3000 }, { n: 'PostgreSQL', port: 5432 }], apps: [] },
  { id: 'host-03', os: 'Ubuntu', open: [{ n: 'pWeb', port: 443 }, { n: 'pWeb', port: 80 }], inside: [{ n: 'pSsh', port: 22 }, { n: 'Coolify', port: 8000 }], apps: ['acme-web', 'acme-worker', 'acme-postgres', 'acme-ops-agent'] },
];

const HOURS = [1, 0, 2, 1, 0, 0, 1, 3, 2, 1, 0, 1, 4, 6, 3, 1, 0, 2, 1, 3, 5, 2, 4, 3];
const DAYS = [18, 24, 15, 31, 27, 38, 46];
const SOURCES = [['US', 21], ['DE', 11], ['NL', 6], ['SG', 5], ['BR', 3]];
const EVENTS = [
  { min: 8, kind: 'intrusion', ip: '198.51.100.44', cc: 'NL', path: '/home/deploy_old/.env.prod.bak' },
  { min: 16, kind: 'probe', ip: '203.0.113.199', cc: 'DE', path: '/backup/' },
  { min: 17, kind: 'probe', ip: '198.51.100.82', cc: 'US', path: '/.env' },
  { min: 18, kind: 'probe', ip: '198.51.100.81', cc: 'US', path: '/.env' },
  { min: 74, kind: 'probe', ip: '198.51.100.81', cc: 'US', path: '/.aws/credentials' },
  { min: 131, kind: 'probe', ip: '203.0.113.72', cc: 'SG', path: '/config.yaml' },
];

export function load(state) {
  const intr = state === 'intrusion';
  const safe = state === 'safe';
  const probes = HOURS.reduce((a, b) => a + b, 0);
  return {
    state,
    intrusion: intr ? { host: 'host-01', ip: '198.51.100.44', cc: 'NL', min: 8, file: '.env.prod.bak' } : null,
    alerts: safe ? [] : ALERTS,
    servers: SERVERS.map((s) => (safe ? { ...s, open: s.open.filter((d) => !d.a) } : s)),
    sites: ['app.acme.example', 'internal-assets.acme.example'],
    score: safe ? 96 : 55,
    laws: safe ? [95, 100, 92, 94, 96, 99] : [65, 50, null, null, null, 50],
    hours: HOURS,
    days: DAYS,
    probes,
    sources: SOURCES,
    events: EVENTS.filter((e) => intr || e.kind !== 'intrusion'),
    decoys: [
      { n: 'dEnv', host: 'host-01', path: '/home/deploy_old/.env.prod.bak', used: intr, hits: intr ? 1 : 0 },
      { n: 'dDoc', host: 'host-03', path: 'OPS-DB-RECOVERY.md', used: false, hits: 0 },
      { n: 'dWeb', host: 'host-03', path: '/.env  /backup/  /config.yaml', used: false, hits: probes },
    ],
  };
}
