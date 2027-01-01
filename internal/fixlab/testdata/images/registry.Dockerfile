# The part of the internet that npm, pnpm, Yarn, Go and pip need, for the fix lab. /srv/registry holds the packages, and
# the container serves them on port 4873. /programs holds the package managers the way a server gets them.
FROM golang:1.24-alpine AS go
RUN again() { "$@" || "$@" || "$@"; } \
 && for v in 0.17.0 0.23.0; do mkdir /m && cd /m && go mod init m && again go get golang.org/x/net@v$v && again go mod download all && cd / && rm -r /m || exit 1; done \
 && cd /usr/local/go && rm -rf test api doc src/cmd && find src \( -name testdata -o -name '*_test.go' \) -prune -exec rm -r {} +
FROM node:22-slim
COPY --from=go /usr/local/go /programs/usr/lib/go
COPY --from=go /go/pkg/mod/cache/download /srv/registry/go
RUN npm install -g --silent --fetch-retries 5 --prefix /programs/usr/lib/node npm@10 pnpm@9 yarn@1 && cp /usr/local/bin/node /programs/usr/lib/node/bin/
COPY <<'EOF' /registry.js
const fs = require('fs'), path = require('path'), root = '/srv/registry'
const npm = { semver: ['7.3.8', '7.5.2'], 'lru-cache': ['6.0.0'], yallist: ['4.0.0'], ms: ['2.1.2'] }
const pypi = {
  idna: ['2.10', '3.7'], requests: ['2.25.1', '2.27.1'], certifi: ['2024.7.4'], chardet: ['4.0.0'],
  'charset-normalizer': ['2.0.12'], urllib3: ['1.26.20'], pip: ['21.3.1'],
}
const get = async url => { const r = await fetch(url).catch(() => fetch(url)); if (!r.ok) throw new Error(url + ': ' + r.status); return r }
const save = async (file, url) => {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, Buffer.from(await (await get(url)).arrayBuffer()))
}
async function download() {
  for (const [name, versions] of Object.entries(npm)) {
    const all = await (await get('https://registry.npmjs.org/' + name)).json(), some = {}
    for (const v of versions) {
      some[v] = all.versions[v]
      await save(`${root}/npm/${name}/${v}.tgz`, some[v].dist.tarball)
      some[v].dist = { integrity: some[v].dist.integrity, shasum: some[v].dist.shasum, tarball: `http://REGISTRY/npm/${name}/${v}.tgz` }
    }
    const time = Object.fromEntries(versions.map(v => [v, all.time[v]]))
    fs.writeFileSync(`${root}/npm/${name}/index.json`, JSON.stringify({ name, 'dist-tags': { latest: versions.at(-1) }, versions: some, time }))
  }
  for (const [name, versions] of Object.entries(pypi)) for (const v of versions) {
    const { urls } = await (await get(`https://pypi.org/pypi/${name}/${v}/json`)).json()
    const wheel = urls.find(u => u.filename.endsWith('none-any.whl'))
    await save(`${root}/pypi/${name}/${wheel.filename}`, wheel.url)
  }
}
if (process.argv[2] === 'download') download()
else require('http').createServer((q, s) => {
  const file = path.join(root, decodeURIComponent(q.url.split('?')[0]))
  if (!fs.existsSync(file)) s.writeHead(404).end()
  else if (!fs.statSync(file).isDirectory()) fs.createReadStream(file).pipe(s)
  else if (fs.existsSync(file + '/index.json')) s.setHeader('Content-Type', 'application/json').end(fs.readFileSync(file + '/index.json', 'utf8').replaceAll('REGISTRY', q.headers.host))
  else s.setHeader('Content-Type', 'text/html').end(fs.readdirSync(file).map(f => `<a href="${f}">${f}</a>`).join('\n'))
}).listen(4873)
EOF
RUN node /registry.js download
CMD ["node", "/registry.js"]
