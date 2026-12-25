package tarpit

import (
	"slices"
	"strings"
	"time"
)

// An answer with 200 to /.env does not mean that the site gave a file away: many sites show their start page, or a page about
// the missing one, for every name. The names that a site turns down and the sizes of its answers tell.

const (
	signalSecretFilesTaken = "secret_files_taken"
	signalGatewayTestBurst = "gateway_test_burst"
)

const (
	// minFileBytes is more than the stubs that some APIs answer with.
	minFileBytes = 32
	// minMissingNames is how many names in a folder a site turns down before another answer there is the file. Some servers
	// turn down one name, such as .git, and answer with a page for all others.
	minMissingNames = 2
	// minFileAnswers is how many names with answers of different sizes tell the same without any refusal.
	minFileAnswers = 3

	maxFileSites   = 256
	maxPageSizes   = 64  // remembered for one site
	maxSiteFiles   = 128 // remembered for one site
	maxFileClients = 32  // remembered for one site
	maxClientFiles = 16  // remembered for one client

	// gateway_test_burst: the console of an AI gateway sends one test for each click. The gateway runs the code and opens the
	// connection in it.
	gatewayTestWindow  = time.Minute
	minCodeTests       = 8
	minConnectionTests = 10
)

// secretName is what the name of a file with passwords or keys tells.
type secretName struct {
	kind   string // files of one kind count once
	public bool   // sites publish files of that name on purpose as well
}

const (
	kindGateway = "gateway" // the settings of an AI gateway
	kindBackup  = "backup"
	kindCompose = "compose"
)

var secretNames = map[string]secretName{
	".git/config": {kind: "git"}, ".git-credentials": {kind: "git-credentials"}, ".netrc": {kind: "netrc"},
	".aws/credentials": {kind: "aws"}, ".kube/config": {kind: "kube"}, ".pgpass": {kind: "pgpass"}, ".htpasswd": {kind: "htpasswd"},
	".vscode/sftp.json": {kind: "sftp"}, "sftp-config.json": {kind: "sftp"},
	"id_rsa": {kind: "ssh"}, "id_dsa": {kind: "ssh"}, "id_ecdsa": {kind: "ssh"}, "id_ed25519": {kind: "ssh"},
	".ssh/id_rsa": {kind: "ssh"}, ".ssh/id_dsa": {kind: "ssh"}, ".ssh/id_ecdsa": {kind: "ssh"}, ".ssh/id_ed25519": {kind: "ssh"},
	"litellm_config.yaml": {kind: kindGateway}, "litellm_config.yml": {kind: kindGateway},
	"config.yaml": {kindGateway, true}, "config.yml": {kindGateway, true},
	"docker-compose.yaml": {kindCompose, true}, "docker-compose.yml": {kindCompose, true},
}

// backupNames are the names of archives and database dumps of a whole site, without a date.
var backupNames = map[string]bool{
	"backup": true, "backups": true, "database": true, "db": true, "dump": true, "mysql": true, "mysqldump": true,
	"site": true, "sql": true, "web": true, "website": true, "www": true, "wwwroot": true,
}

// appFolders are the folders of a site in which people put an app. Code hosts, documentation and collections of settings
// show files with secret names in other folders, on purpose.
var appFolders = map[string]bool{
	"admin": true, "api": true, "app": true, "backend": true, "backup": true, "backups": true, "config": true, "core": true,
	"crm": true, "current": true, "dev": true, "docker": true, "html": true, "laravel": true, "new": true, "old": true,
	"portal": true, "prod": true, "production": true, "public": true, "server": true, "shop": true, "site": true, "src": true,
	"staging": true, "test": true, "web": true, "www": true,
}

// exampleWords are in the names of settings that hold no secrets.
var exampleWords = map[string]bool{
	"ci": true, "default": true, "defaults": true, "dist": true, "example": true, "examples": true, "sample": true,
	"schema": true, "template": true, "test": true, "tpl": true,
}

// splitFolder cuts the folder of an app off a canonical path.
func splitFolder(path string) (folder, rest string) {
	rest = strings.TrimPrefix(path, "/")
	if first, inner, ok := strings.Cut(rest, "/"); ok && appFolders[first] {
		return first, inner
	}
	return "", rest
}

// secretNameOf returns the zero secretName for other files, and for files that are neither at the top of the site nor in the
// folder of an app.
func secretNameOf(path string) secretName {
	folder, rest := splitFolder(path)
	if folder == "config" && rest == "yaml" { // LiteLLM shows its settings there
		return secretName{kindGateway, true}
	}
	if n, ok := secretNames[rest]; ok || strings.Contains(rest, "/") {
		return n
	}
	example := slices.ContainsFunc(segmentWords(rest), func(w string) bool { return exampleWords[w] })
	switch stem, ext, _ := strings.Cut(rest, "."); {
	case example:
	case stem == "" && (ext == "env" || strings.HasPrefix(ext, "env") && strings.Contains("._-~", ext[3:4])):
		return secretName{kind: "environment"}
	case strings.Contains(rest, "config.php") && !strings.HasSuffix(rest, ".php"): // PHP does not show the original
		return secretName{kind: "php"}
	case (backupNames[strings.TrimRight(stem, "0123456789-_")] || strings.HasPrefix(folder, "backup")) && isArchive(ext):
		return secretName{kind: kindBackup}
	}
	return secretName{}
}

func isArchive(ext string) bool {
	switch ext[strings.LastIndexByte(ext, '.')+1:] {
	case "sql", "zip", "gz", "tar", "tgz", "7z", "rar", "bak":
		return true
	}
	return false
}

// refusals holds names that do not exist, by folder, up to minMissingNames. Those that begin with a dot have their own list,
// since servers have rules of their own for them.
type refusals map[string][]string

// add takes in the path of something that does not exist, and reports whether it tells more than was known. Rules of a server
// can turn down files with an extension and the routes of an API as well, so those tell nothing about other names.
func (r refusals) add(path string) bool {
	folder, rest := splitFolder(path)
	name, inner, _ := strings.Cut(rest, "/")
	switch {
	case name == "", name == ".well-known":
		return false
	case name[0] == '.':
		folder += "/."
	case inner != "", strings.Contains(name, "."), folder == "" && isAPIRoute([]string{name}):
		return false
	}
	names := r[folder]
	if len(names) >= minMissingNames || slices.Contains(names, name) {
		return false
	}
	r[strings.Clone(folder)] = append(names, strings.Clone(name))
	return true
}

// tell reports whether the site does not show a page for every name like that of the file.
func (r refusals) tell(path string) bool {
	folder, rest := splitFolder(path)
	return len(r[folder]) >= minMissingNames || strings.HasPrefix(rest, ".") && len(r[folder+"/."]) >= minMissingNames
}

// refusedOf returns what a client asked for and does not exist.
func refusedOf(events []longHorizonProbe) refusals {
	r := make(refusals)
	for i := range events {
		if events[i].missing() {
			r.add(events[i].normalizedRoute)
		}
	}
	return r
}

func (e *longHorizonProbe) missing() bool {
	return (e.statusReturned == 404 || e.statusReturned == 410) && (e.method == "GET" || e.method == "HEAD")
}

// GivenFile is a file with passwords or keys that a site gave away.
type GivenFile struct {
	Path   string
	Client string // see core.ClientKey, empty if a proxy hides the clients
	At     time.Time
}

// fileWatch finds out which files with passwords or keys the sites in the access logs give away, and to whom.
type fileWatch struct {
	sites map[string]*siteFiles
	turn  uint64
}

// siteFiles is what one site answered.
type siteFiles struct {
	named   bool // by the log. Otherwise the answers can come from several sites
	missing refusals
	pages   []pageSize          // the latest last
	files   map[string]siteFile // by path
	clients []*fileClient       // that asked for files, the latest last
	turn    uint64
}

// pageSize is the size of an answer. A site that shows one page for every name answers with it again and again.
type pageSize struct {
	size  int
	path  uint64
	often bool // for more than one name, or for the start page
}

type siteFile struct {
	locked bool   // needs a password
	first  string // the client that had got it when the owner first heard of it
}

type fileClient struct {
	key   string
	hides bool        // it is a proxy that sends the requests of many clients
	files []askedFile // one for each path, the latest last
}

// askedFile is a file that a client asked for, or a route of an AI gateway that it used as an administrator.
type askedFile struct {
	secretName
	path, shown string // canonical, and as the client wrote it
	agent       uint64
	at          time.Time
	size        int // of the answer, 0 without the file
	real, told  bool
}

// name tells two answers apart. The files of one kind can have the same content.
func (f *askedFile) name() string {
	if f.kind == "" {
		return f.path
	}
	return f.kind
}

// observe takes in the last of the events of a client. It returns the files that turn out to be given away with it, which can
// be those of earlier requests, and the clients that turn out to have got a secret and to look for more, or to use it.
func (w *fileWatch) observe(obs *ProbeObservation, m *RequestMarkers, client string, events []longHorizonProbe, cutoff time.Time) (given []GivenFile, takers []string) {
	e := &events[len(events)-1]
	s := w.site(e.host, obs.Log)
	f := askedFile{secretName: secretNameOf(m.CanonicalPath), path: m.CanonicalPath, shown: obs.Path, agent: markerHash(obs.UserAgent), at: e.ts}
	if e.method == "GET" && (e.statusReturned == 200 || e.statusReturned == 206) {
		f.size = obs.ResponseBytes
	}
	news := e.missing() && s.missing.add(f.path)
	c := s.client(client)
	switch {
	case f.kind != "":
		site := s.files[f.path]
		if e.statusReturned == 401 {
			site.locked = true
			s.setFile(f.path, site)
		}
		if obs.HasUser && (site.locked || hasSignedIn(events)) {
			return nil, nil
		}
		if c == nil {
			c = s.newClient(client, obs.SharedSource)
		}
		if f.size < minFileBytes {
			f.size = 0
		}
		c.ask(f)
	case c != nil && m.refererKey == 0 && usesGateway(e.method, f.path, e.statusReturned):
		f.size = max(obs.ResponseBytes, 1)
		c.ask(f)
	case !e.missing():
		if f.size > 0 && !e.field.has(fieldStatic) {
			s.showed(f.path, f.size)
		}
		return nil, nil
	}

	known, judged := s.missing, s.clients
	if !s.named {
		known = nil
		if !obs.SharedSource {
			known = refusedOf(events)
		}
	}
	if !s.named || !news { // nothing new about the other clients
		judged = nil
		if c != nil {
			judged = []*fileClient{c}
		}
	}
	for _, c := range judged {
		if s.judge(c, known, cutoff) {
			takers = append(takers, c.key)
		}
		given = append(given, s.tell(c)...)
	}
	return given, takers
}

// hasSignedIn reports whether the client got something with the name of a user that it had been turned down for before. A web
// server that needs no password logs any name.
func hasSignedIn(events []longHorizonProbe) bool {
	asked := make(map[string]bool)
	for i := range events {
		switch ev := &events[i]; {
		case ev.statusReturned == 401:
			asked[ev.normalizedRoute] = true
		case ev.hasUser && asked[ev.normalizedRoute] && ev.statusReturned < 400:
			return true
		}
	}
	return false
}

// judge finds out which answers to a client are files. It reports a client that got a secret and asked for another one, or
// that uses the AI gateway whose settings it got.
func (s *siteFiles) judge(c *fileClient, known refusals, cutoff time.Time) bool {
	var got []*askedFile // without the pages of the site
	names, asked, wanted := make(map[string]bool), make(map[string]bool), make(map[string]bool)
	unheard := false // wants a secret that the owner has not heard of from somebody else
	for i := range c.files {
		f := &c.files[i]
		if f.at.Before(cutoff) {
			continue
		}
		if f.kind != "" {
			asked[f.kind] = true
		}
		if f.secret() {
			wanted[f.kind] = true
			first := s.files[f.path].first
			unheard = unheard || first == "" || first == c.key
		}
		if f.size > 0 && !s.isPage(f.size) {
			got = append(got, f)
			names[f.name()] = true
		}
	}
	page := func(f *askedFile) bool {
		return slices.ContainsFunc(got, func(o *askedFile) bool { return o.name() != f.name() && alike(o.size, f.size) })
	}
	pages := slices.ContainsFunc(got, page)
	var settings *askedFile
	secrets, sure := make(map[string]bool), false // sure that one of them is no page
	for _, f := range got {
		f.real = f.real || known.tell(f.path) || !c.hides && !page(f) && (pages || len(names) >= minFileAnswers)
		if f.secret() {
			secrets[f.kind] = true
			sure = sure || f.real
		}
		if f.kind == kindGateway && f.real {
			settings = f
		}
	}
	if c.hides {
		return false
	}
	if !pages && len(secrets) >= 2 { // whatever the site does, only one of them can be a page
		sure = true
	}
	return unheard && len(wanted) >= 2 && sure || settings != nil && slices.ContainsFunc(got, func(f *askedFile) bool {
		return f.kind == "" && (f.agent == settings.agent || len(asked) >= 2)
	})
}

// alike reports whether answers of these sizes to different names can be the same page. It can contain the name, and what a
// big page shows changes.
func alike(x, y int) bool {
	big := max(x, y)
	near := max(64, big/20)
	if big > 8<<10 {
		near = big / 4
	}
	return max(x-y, y-x) <= near
}

// secret reports a file that nobody publishes on purpose.
func (f *askedFile) secret() bool { return f.kind != "" && !f.public }

// tell returns the files for the owner that the client got.
func (s *siteFiles) tell(c *fileClient) []GivenFile {
	var out []GivenFile
	for i := range c.files {
		f := &c.files[i]
		if !f.real || f.told || !f.secret() {
			continue
		}
		f.told = true
		if site := s.files[f.path]; site.first == "" {
			site.first = c.key
			s.setFile(f.path, site)
		}
		g := GivenFile{Path: f.path, Client: strings.TrimPrefix(c.key, unsureMark), At: f.at}
		if strings.EqualFold(f.shown, f.path) {
			g.Path = f.shown
		}
		if c.hides {
			g.Client = ""
		}
		out = append(out, g)
	}
	return out
}

func (w *fileWatch) site(host, log string) *siteFiles {
	key := host
	if key == "" {
		key = "log " + log
	}
	w.turn++
	s := w.sites[key]
	if s == nil {
		if len(w.sites) >= maxFileSites {
			quiet, turn := "", w.turn
			for k, other := range w.sites {
				if other.turn < turn {
					quiet, turn = k, other.turn
				}
			}
			delete(w.sites, quiet)
		}
		if w.sites == nil {
			w.sites = make(map[string]*siteFiles)
		}
		s = &siteFiles{named: host != "", missing: make(refusals), files: make(map[string]siteFile)}
		w.sites[strings.Clone(key)] = s
	}
	s.turn = w.turn
	return s
}

func (s *siteFiles) setFile(path string, f siteFile) {
	if _, ok := s.files[path]; !ok && len(s.files) >= maxSiteFiles {
		clear(s.files)
	}
	s.files[strings.Clone(path)] = f
}

// showed remembers the size of an answer that is not a file with passwords or keys.
func (s *siteFiles) showed(path string, size int) {
	p := pageSize{size: size, path: markerHash(path), often: path == "/"}
	if i := slices.IndexFunc(s.pages, func(o pageSize) bool { return o.size == size }); i >= 0 {
		p.often = p.often || s.pages[i].often || s.pages[i].path != p.path
		s.pages = slices.Delete(s.pages, i, i+1)
	} else if len(s.pages) >= maxPageSizes {
		s.pages = slices.Delete(s.pages, 0, 1)
	}
	s.pages = append(s.pages, p)
}

func (s *siteFiles) isPage(size int) bool {
	return slices.ContainsFunc(s.pages, func(p pageSize) bool { return p.size == size && p.often })
}

func (s *siteFiles) client(key string) *fileClient {
	i := slices.IndexFunc(s.clients, func(c *fileClient) bool { return c.key == key })
	if i < 0 {
		return nil
	}
	c := s.clients[i]
	s.clients = append(slices.Delete(s.clients, i, i+1), c)
	return c
}

func (s *siteFiles) newClient(key string, hides bool) *fileClient {
	if len(s.clients) >= maxFileClients {
		s.clients = slices.Delete(s.clients, 0, 1)
	}
	c := &fileClient{key: strings.Clone(key), hides: hides}
	s.clients = append(s.clients, c)
	return c
}

// ask remembers what a client asked for, and the latest answer with the file.
func (c *fileClient) ask(f askedFile) {
	if i := slices.IndexFunc(c.files, func(o askedFile) bool { return o.path == f.path }); i >= 0 {
		if f.size == 0 && c.files[i].size > 0 {
			return
		}
		c.files = slices.Delete(c.files, i, i+1)
	} else if len(c.files) >= maxClientFiles {
		c.files = slices.Delete(c.files, 0, 1)
	}
	f.path, f.shown = strings.Clone(f.path), strings.Clone(f.shown)
	c.files = append(c.files, f)
}

// gatewayAdminRoutes show what only the administrator of an AI gateway needs.
var gatewayAdminRoutes = map[string]bool{
	"/key/list": true, "/key/info": true, "/model/info": true, "/v1/model/info": true, "/v2/model/info": true,
	"/user/list": true, "/user/info": true, "/team/list": true, "/spend/logs": true, "/global/spend/logs": true,
	"/get/config/callbacks": true, "/config/list": true, "/credentials": true,
}

func usesGateway(method, path string, status int) bool {
	return status >= 200 && status < 300 && (gatewayAdminRoutes[path] || GatewayChange(method, path) != "")
}

// gatewayTestLimits are the requests within gatewayTestWindow that make a burst.
var gatewayTestLimits = map[string]int{"/guardrails/test_custom_code": minCodeTests, "/health/test_connection": minConnectionTests}

// isGatewayTestBurst reports whether the last request is one of many tests that nobody clicks for.
func isGatewayTestBurst(events []longHorizonProbe) bool {
	last := &events[len(events)-1]
	limit := gatewayTestLimits[last.normalizedRoute]
	if limit == 0 {
		return false
	}
	tests := 0
	for i := range events {
		ev := &events[i]
		if ev.normalizedRoute == last.normalizedRoute && ev.method == "POST" && !isRejectedStatus(ev.statusReturned) && last.ts.Sub(ev.ts) < gatewayTestWindow {
			tests++
		}
	}
	return tests >= limit
}
