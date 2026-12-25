package tarpit

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// An answer with 200 to /.env does not mean that the site gave a file away: many sites show their start page, or a page about
// the missing one, for every name. The names that a site turns down and the sizes of its answers tell.

const (
	signalSecretFilesTaken = "secret_files_taken"
	signalGatewayTestBurst = "gateway_test_burst"

	// The scores of both, see DetectionAssessment.MaybeOwner.
	secretFilesScore, gatewayTestsScore, gatewayTestsAgentScore = 45, 40, 35
)

const (
	// minFileBytes is more than the stubs that some APIs answer with.
	minFileBytes = 32
	// A site that turned down this many names shows no page for every name. At the top of a site, servers turn down some names,
	// such as /metrics, and answer with a page for all others. They have rules of their own for names that begin with a dot.
	minMissingNames, minMissingInFolder, minMissingDots = 5, 2, 2
	// minFileAnswers is how many names with answers of different sizes tell the same without any refusal.
	minFileAnswers = 3
	// minPageNames is how many names an answer was for before other sizes close to its own are the same page as well.
	minPageNames = 3
	// maxCopies is how many files of one kind have the size of another one before they are a page.
	maxCopies = 3
	// samePage is by how much the size of a page changes that shows the time or gets compressed.
	samePage = 24
	// minPageBytes and maxPageGrowth are for the page of a site that sends it compressed to browsers, and in full to programs.
	minPageBytes, maxPageGrowth = 200, 8

	// staysSignedIn is how long a browser sends a password with every request without asking for it again.
	staysSignedIn = 12 * time.Hour

	maxFileSites   = 256
	maxPageSizes   = 64  // remembered for one site
	maxSiteFiles   = 128 // remembered for one site
	maxSiteUsers   = 64  // remembered for one site
	maxFileClients = 32  // remembered for one site
	maxClientFiles = 16  // remembered for one client

	// gateway_test_burst: the console of an AI gateway sends one test for each click. The gateway runs the code and opens the
	// connection in it.
	gatewayTestWindow  = time.Minute
	minCodeTests       = 8
	minConnectionTests = 10
)

// refusals holds names that do not exist, by folder. Those that begin with a dot have their own list.
type refusals map[string][]string

// add takes in the path of something that does not exist, and reports whether it tells more than was known. Rules of a server
// can turn down files with an extension and the routes of an API as well, so those tell nothing about other names.
func (r refusals) add(path string) bool {
	folder, rest := splitFolder(path)
	name, inner, _ := strings.Cut(rest, "/")
	limit := minMissingNames
	switch {
	case name == "", name == ".well-known":
		return false
	case name[0] == '.':
		folder, limit = folder+"/.", minMissingDots
	case inner != "", strings.Contains(name, "."), folder == "" && isAPIRoute([]string{name}):
		return false
	}
	names := r[folder]
	if len(names) >= limit || slices.Contains(names, name) {
		return false
	}
	r[strings.Clone(folder)] = append(names, strings.Clone(name))
	return true
}

// tell reports whether the site shows no page for every name like that of the file, and whether that is sure.
func (r refusals) tell(path string) (known, sure bool) {
	folder, rest := splitFolder(path)
	limit := minMissingNames
	if folder != "" {
		limit = minMissingInFolder
	}
	sure = strings.HasPrefix(rest, ".") && len(r[folder+"/."]) >= minMissingDots
	return sure || len(r[folder]) >= limit, sure
}

func (e *longHorizonProbe) missing() bool {
	return (e.statusReturned == 404 || e.statusReturned == 410) && e.reads()
}

func (e *longHorizonProbe) reads() bool { return e.method == "GET" || e.method == "HEAD" }

// GivenFile is a file with passwords or keys that a site gave away.
type GivenFile struct {
	Path     string
	Client   string // see core.ClientKey, empty if a proxy hides the clients
	At       time.Time
	WithName bool // the client sent the name of a user with the request
}

// fileWatch finds out which files with passwords or keys the sites in the access logs give away, and to whom.
type fileWatch struct {
	sites map[string]*siteFiles
	turn  uint64
}

// siteFiles is what one site answered.
type siteFiles struct {
	named   bool // by the log. Otherwise the answers can come from several sites
	gateway bool // it is an AI gateway
	missing refusals
	pages   []pageSize           // the latest last
	files   map[string]siteFile  // by path, or by the folder of a repository
	locked  map[string]bool      // paths that need a password
	users   map[string]time.Time // clients that got something with a password, and their last request with it
	clients []*fileClient        // that asked for files, the latest last
	turn    uint64
}

// pageSize is the size of an answer. A site that shows one page for every name answers with it again and again.
type pageSize struct {
	size  int
	names []uint64 // up to minPageNames
	start bool     // of the start page
}

// common reports a page that many names lead to.
func (p *pageSize) common() bool { return len(p.names) >= minPageNames }

type siteFile struct {
	first string // the client that had got it when the owner first heard of it
	shown string // the path that the owner heard of then
}

type fileClient struct {
	key   string
	hides bool        // it is a proxy that sends the requests of many clients
	bot   bool        // it calls itself a crawler
	files []askedFile // one for each path, the latest last
}

// askedFile is a file that a client asked for, or a route of an AI gateway that it used as an administrator.
type askedFile struct {
	secretName
	path, shown string // canonical or the folder of a repository, and for the owner
	agent       uint64
	at          time.Time
	size        int  // of the answer, 0 without the file
	part        bool // and not the whole file
	user        bool // asked for with the name of a user
	stray       bool // see ProbeObservation.Site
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
	e, before := &events[len(events)-1], events[:len(events)-1]
	host := e.host
	if obs.Site != "" {
		host = normalizeDetectorHost(obs.Site)
	}
	s, path := w.site(host, obs.Log), m.FilePath()
	f := askedFile{secretName: secretNameOf(path, host), path: path, shown: path, at: e.ts, user: obs.HasUser, stray: host != e.host}
	if strings.EqualFold(obs.Path, path) {
		f.shown = obs.Path
	}
	if agent := strings.TrimSpace(obs.UserAgent); agent != "" && agent != "-" {
		f.agent = markerHash(agent)
	}
	if f.folder {
		f.path = path[:strings.Index(path, f.kind)+len(f.kind)]
	}
	if (e.method == "GET" || e.method == "POST" && f.kind != "") && (e.statusReturned == 200 || e.statusReturned == 206) {
		f.size, f.part = obs.ResponseBytes, e.statusReturned == 206
	}
	if e.reads() && e.statusReturned == 401 {
		s.lock(path)
	}
	news := e.missing() && !f.stray && s.missing.add(path)
	signedIn := obs.HasUser && s.signedIn(client, e, before)
	c := s.client(client)
	switch {
	case f.kind != "" && (signedIn || obs.HasUser && s.covered(path) || s.locked[path] && answered(e.statusReturned) || f.kind == kindBackup && linked(path, m, before)):
		if !news {
			return nil, nil
		}
	case f.kind != "":
		if c == nil {
			c = s.newClient(client, obs.SharedSource)
		}
		c.ask(f)
	case usesGateway(e.method, path, e.statusReturned):
		if !f.stray {
			news, s.gateway = !s.gateway, true
		}
		if c != nil && (m.refererKey == 0 || !servedTo(before, m.refererKey)) { // not from the console of the gateway
			c.ask(f)
		}
	case !e.missing():
		if f.size > 0 && !f.part && !f.stray && !e.field.has(fieldStatic) && !e.field.has(fieldAPI) {
			s.showed(path, f.size)
		}
		return nil, nil
	}

	judged := s.clients
	if !news { // nothing new about the other clients
		judged = nil
		if c != nil {
			judged = []*fileClient{c}
		}
	}
	for _, c := range judged {
		c.bot = c.bot || c.key == client && e.crawler
		if s.judge(c, cutoff) && !c.bot {
			takers = append(takers, c.key)
		}
		given = append(given, s.tell(c)...)
	}
	return given, takers
}

// linked reports a download that a page of the site led to, other than its start page or the list of the files in the folder.
func linked(path string, m *RequestMarkers, before []longHorizonProbe) bool {
	folder := path[:max(1, strings.LastIndexByte(path, '/'))]
	return m.refererKey != 0 && m.refererKey != markerHash("/") && m.refererKey != markerHash(folder) && servedTo(before, m.refererKey)
}

// lock remembers a path that needs a password.
func (s *siteFiles) lock(path string) {
	if len(s.locked) < maxSiteFiles {
		s.locked[strings.Clone(path)] = true
	}
}

// covered reports whether the file or a folder above it needs a password.
func (s *siteFiles) covered(path string) bool {
	for path != "" && !s.locked[path] {
		path = path[:strings.LastIndexByte(path, '/')]
	}
	return path != "" || s.locked["/"]
}

// signedIn reports whether the client got something with the name of a user that it had been turned down for before. A web
// server that needs no password logs any name.
func (s *siteFiles) signedIn(client string, e *longHorizonProbe, before []longHorizonProbe) bool {
	last, known := s.users[client]
	if !known || e.ts.Sub(last) >= staysSignedIn {
		if e.statusReturned >= 400 || !slices.ContainsFunc(before, func(o longHorizonProbe) bool {
			return o.statusReturned == 401 && o.method == e.method && o.normalizedRoute == e.normalizedRoute
		}) {
			return false
		}
		if len(s.users) >= maxSiteUsers {
			maps.DeleteFunc(s.users, func(_ string, last time.Time) bool { return e.ts.Sub(last) >= staysSignedIn })
		}
		if len(s.users) >= maxSiteUsers {
			clear(s.users)
		}
		client = strings.Clone(client)
	}
	s.users[client] = e.ts
	return true
}

// judge finds out which answers to a client are files. It reports a client that got a secret and asked for another one, or
// that uses the AI gateway whose settings it got.
func (s *siteFiles) judge(c *fileClient, cutoff time.Time) bool {
	var got []*askedFile           // without the pages of the site
	names := make(map[string]bool) // of those
	uses := make(map[string]bool)  // the routes of the gateway
	asked, wanted := make(map[string]bool), make(map[string]bool)
	for i := range c.files {
		f := &c.files[i]
		if f.at.Before(cutoff) {
			continue
		}
		if f.kind == "" {
			uses[strings.TrimPrefix(strings.TrimPrefix(f.path, "/v1"), "/v2")] = true
			continue
		}
		if asked[f.kind] = true; s.secret(f) && !f.user {
			wanted[f.kind] = true
		}
		if f.size >= minFileBytes && !s.isPage(f) {
			got = append(got, f)
			names[f.name()] = true
		}
	}
	page := func(f *askedFile, same func(x, y int) bool) bool {
		copies := 0
		for _, o := range got {
			if o == f || o.part || f.part || !same(o.size, f.size) {
				continue
			}
			if copies++; o.name() != f.name() || copies >= maxCopies {
				return true
			}
		}
		return false
	}
	pages := slices.ContainsFunc(got, func(f *askedFile) bool { return page(f, alike) })
	var settings *askedFile
	secrets, real, unheard := make(map[string]bool), false, false
	for _, f := range got {
		known, sure := s.missing.tell(f.path)
		if f.stray {
			known = false
		} else if !s.named || !sure { // the names can have been those of another site, or the exceptions
			known = known && !s.maybePage(f)
		}
		f.real = known && !page(f, near) || !c.hides && !page(f, alike) && (pages || len(names) >= minFileAnswers)
		if f.kind == kindGateway && f.real {
			settings = f
		}
		if s.secret(f) && !f.user {
			secrets[f.kind] = true
			real = real || f.real
			first := s.files[f.path].first
			unheard = unheard || first == "" || first == c.key
		}
	}
	if c.hides {
		return false
	}
	if !pages && len(secrets) >= 2 { // whatever the site does, only one of them can be a page
		real = true
	}
	return unheard && len(wanted) >= 2 && real || settings != nil && (len(uses) >= 2 || len(uses) == 1 && len(asked) >= 2 ||
		slices.ContainsFunc(c.files, func(f askedFile) bool { return f.kind == "" && f.agent != 0 && f.agent == settings.agent }))
}

// near reports whether answers of these sizes to different names are the same page, on a site that has others.
func near(x, y int) bool { return max(x-y, y-x) <= samePage }

// alike reports whether answers of these sizes to different names can be the same page. It can contain the name, and what a
// big page shows changes.
func alike(x, y int) bool {
	big := max(x, y)
	limit := max(64, big/20)
	if big > 4<<10 {
		limit = big / 4
	}
	return max(x-y, y-x) <= limit
}

// secret reports a file that nobody publishes on purpose.
func (s *siteFiles) secret(f *askedFile) bool { return f.kind != "" && (!f.public || s.gateway) }

// tell returns the files for the owner that the client got.
func (s *siteFiles) tell(c *fileClient) []GivenFile {
	var out []GivenFile
	for i := range c.files {
		f := &c.files[i]
		if !f.real || f.told || !s.secret(f) {
			continue
		}
		f.told = true
		site := s.files[f.path]
		if site.first == "" {
			site = siteFile{first: c.key, shown: f.shown}
			s.setFile(f.path, site)
		}
		g := GivenFile{Path: f.shown, Client: strings.TrimPrefix(c.key, unsureMark), At: f.at, WithName: f.user}
		if f.folder { // the owner has to hide all of it, and need not hear of each file
			g.Path = site.shown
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
		s = &siteFiles{named: host != "", missing: make(refusals), files: make(map[string]siteFile), locked: make(map[string]bool), users: make(map[string]time.Time)}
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
	switch path[strings.LastIndexByte(path, '/')+1:] {
	case "index.html", "index.htm", "index.php", "index.nginx-debian.html":
		path = path[:max(1, strings.LastIndexByte(path, '/'))]
	}
	p := pageSize{size: size}
	if i := slices.IndexFunc(s.pages, func(o pageSize) bool { return o.size == size }); i >= 0 {
		p = s.pages[i]
		s.pages = slices.Delete(s.pages, i, i+1)
	} else if len(s.pages) >= maxPageSizes {
		rare := slices.IndexFunc(s.pages, func(o pageSize) bool { return !o.start && len(o.names) == 1 })
		s.pages = slices.Delete(s.pages, max(rare, 0), max(rare, 0)+1)
	}
	p.start = p.start || path == "/"
	if name := markerHash(path); !p.common() && !slices.Contains(p.names, name) {
		p.names = append(p.names, name)
	}
	s.pages = append(s.pages, p)
}

// isPage reports an answer as big as the start page, or as one that several names led to.
func (s *siteFiles) isPage(f *askedFile) bool {
	return !f.part && slices.ContainsFunc(s.pages, func(p pageSize) bool {
		return p.size == f.size && (p.start || len(p.names) > 1) || near(p.size, f.size) && (p.start || p.common())
	})
}

// maybePage reports an answer that can be a page of the site which others got compressed.
func (s *siteFiles) maybePage(f *askedFile) bool {
	return slices.ContainsFunc(s.pages, func(p pageSize) bool {
		return p.common() && p.size >= minPageBytes && f.size > p.size && f.size <= maxPageGrowth*p.size
	})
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
		o := c.files[i]
		switch {
		case f.size == 0 && o.size > 0:
			return
		case f.part && o.part: // the next part of it
			f.size, f.told = f.size+o.size, o.told
		case f.folder:
			f.size, f.told = max(f.size, o.size), o.told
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
		turnedDown := isRejectedStatus(ev.statusReturned) || ev.statusReturned == 429 || siteDown(ev.statusReturned)
		if ev.normalizedRoute == last.normalizedRoute && ev.method == "POST" && !turnedDown && last.ts.Sub(ev.ts) < gatewayTestWindow {
			tests++
		}
	}
	return tests >= limit
}
