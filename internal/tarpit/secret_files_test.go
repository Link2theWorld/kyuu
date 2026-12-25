package tarpit

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSecretNames(t *testing.T) {
	for path, want := range map[string]secretName{
		"/.env": {kind: "environment"}, "/.env.production": {kind: "environment"}, "/.env.bak": {kind: "environment"}, "/backend/.env": {kind: "environment"},
		"/.git/config": {kind: "git"}, "/api/.git/config": {kind: "git"}, "/.aws/credentials": {kind: "aws"}, "/.ssh/id_rsa": {kind: "ssh"},
		"/wp-config.php.bak": {kind: "php"}, "/wp-config.php~": {kind: "php"}, "/config.php.old": {kind: "php"},
		"/backup.sql": {kind: kindBackup}, "/backup-2026-04-01.tar.gz": {kind: kindBackup}, "/www.zip": {kind: kindBackup},
		"/backups/customers-7f3a.tar.gz": {kind: kindBackup}, "/litellm_config.yaml": {kind: kindGateway},
		"/config.yaml": {kindGateway, true}, "/config/yaml": {kindGateway, true}, "/docker-compose.yml": {kindCompose, true},

		// published on purpose, or made for others to copy
		"/.env.example": {}, "/.env.sample": {}, "/backend/.env.template": {}, "/.gitignore": {}, "/.well-known/security.txt": {},
		"/user/project/raw/main/.env": {}, "/docs/.env": {}, "/examples/.aws/credentials": {}, "/environment": {}, "/.envoy.yaml": {},
		"/downloads/release.zip": {}, "/release-2.4.zip": {}, "/config.json": {}, "/config.php": {}, "/wp-config.php": {},
		"/backup": {}, "/backups/": {}, "/": {}, "": {},
	} {
		if got := secretNameOf(path); got != want {
			t.Errorf("%s: %+v, want %+v", path, got, want)
		}
	}
}

// visit is a request to app.example.test, unless it has another host.
type visit struct {
	from, path   string
	status, size int
	ProbeObservation
}

const (
	visitor  = "203.0.113.9"
	stranger = "198.51.100.7"
	second   = "198.51.100.8"
)

// observeVisits sends one request after the other, a second apart. It returns "file client second" for each file that was
// given away, and the clients that took secrets.
func observeVisits(visits ...visit) (given, takers []string) {
	d := NewCadenceDetector(DetectorConfig{ProductionAccessLogMode: true})
	start := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	for i, v := range visits {
		obs := v.ProbeObservation
		obs.SourceIP, obs.Path, obs.StatusCode, obs.ResponseBytes, obs.Timestamp = v.from, v.path, v.status, v.size, start.Add(time.Duration(i)*time.Second)
		if obs.Method == "" {
			obs.Method = "GET"
		}
		if obs.Host == "" {
			obs.Host = "app.example.test"
		} else if obs.Host == "-" {
			obs.Host = ""
		}
		a := d.Observe(obs)
		for _, g := range a.Given {
			given = append(given, fmt.Sprintf("%s %s %v", g.Path, g.Client, g.At.Sub(start).Seconds()))
		}
		if hasSignal(a, signalSecretFilesTaken) && !slices.Contains(takers, v.from) {
			takers = append(takers, v.from)
		}
	}
	return given, takers
}

func see(from, path string, status, size int) visit {
	return visit{from: from, path: path, status: status, size: size}
}

func (v visit) with(obs ProbeObservation) visit {
	v.ProbeObservation = obs
	return v
}

func TestSecretFiles(t *testing.T) {
	refuses := []visit{see(visitor, "/old-page", 404, 146), see(visitor, "/jobs", 404, 146)}
	unnamed := ProbeObservation{Host: "-", Log: "/var/log/nginx/access.log"}
	for _, tc := range []struct {
		name   string
		visits []visit
		given  []string
		takers []string
	}{
		{"the site turns down other names", append(refuses, see(stranger, "/.env", 200, 733)), []string{"/.env 198.51.100.7 2"}, nil},
		{"the site turns them down later", append([]visit{see(stranger, "/.env", 200, 733)}, refuses...), []string{"/.env 198.51.100.7 0"}, nil},
		{"every download", append(refuses, see(stranger, "/.env", 200, 733), see(stranger, "/.env", 200, 733), see(second, "/.env", 200, 733)),
			[]string{"/.env 198.51.100.7 2", "/.env 198.51.100.7 3", "/.env 198.51.100.8 4"}, nil},
		{"nothing is known about the site", []visit{see(stranger, "/.env", 200, 733)}, nil, nil},
		{"one name turned down is a rule of the server", []visit{see(visitor, "/old-page", 404, 146), see(stranger, "/.env", 200, 733)}, nil, nil},
		{"only files and routes of the API turned down", []visit{see(visitor, "/a.js", 404, 146), see(visitor, "/b.css", 404, 146), see(visitor, "/api/x", 404, 20), see(visitor, "/api/y", 404, 20),
			see(stranger, "/.env", 200, 733)}, nil, nil},
		{"turned down in another folder", append(refuses, see(stranger, "/backend/.env", 200, 733)), nil, nil},
		{"turned down in the same folder", []visit{see(visitor, "/backend/a", 404, 146), see(visitor, "/backend/b", 404, 146), see(stranger, "/backend/.env", 200, 733)},
			[]string{"/backend/.env 198.51.100.7 2"}, nil},
		{"the start page for every name", []visit{see(visitor, "/", 200, 1911), see(stranger, "/.env", 200, 1911), see(stranger, "/.git/config", 200, 1911), see(stranger, "/backup.sql", 200, 1911)}, nil, nil},
		{"another size of the start page", []visit{see(visitor, "/", 200, 1911), see(stranger, "/.env", 200, 5432), see(stranger, "/.git/config", 200, 5432), see(stranger, "/backup.sql", 200, 5432)}, nil, nil},
		{"a page with the name in it", []visit{see(stranger, "/.env", 200, 3010), see(stranger, "/.git/config", 200, 3024), see(stranger, "/litellm_config.yaml", 200, 3040)}, nil, nil},
		{"a big page that changes", []visit{see(stranger, "/.env", 200, 48211), see(stranger, "/.git/config", 200, 52900), see(stranger, "/backup.sql", 200, 45020)}, nil, nil},
		{"a page for all names but one", []visit{see(stranger, "/.git/config", 200, 5432), see(stranger, "/.aws/credentials", 200, 5432), see(stranger, "/.env", 200, 733)},
			[]string{"/.env 198.51.100.7 2"}, []string{stranger}},
		{"two files of different sizes", []visit{see(stranger, "/.env", 200, 733), see(stranger, "/.git/config", 200, 281)}, nil, []string{stranger}},
		{"three files of different sizes", []visit{see(stranger, "/.env", 200, 733), see(stranger, "/.git/config", 200, 281), see(stranger, "/backup.sql", 200, 90211)},
			[]string{"/.env 198.51.100.7 0", "/.git/config 198.51.100.7 1", "/backup.sql 198.51.100.7 2"}, []string{stranger}},
		{"one file, and another name", append(refuses, see(stranger, "/.env", 200, 733), see(stranger, "/.aws/credentials", 404, 146)), []string{"/.env 198.51.100.7 2"}, []string{stranger}},
		{"two names for one kind of file", append(refuses, see(stranger, "/.env", 200, 733), see(stranger, "/.env.production", 404, 146)), []string{"/.env 198.51.100.7 2"}, nil},
		{"spelled in another way", append(refuses, see(stranger, "/.ENV", 200, 733), see(second, "/x/../.env", 200, 733)), []string{"/.ENV 198.51.100.7 2", "/.env 198.51.100.8 3"}, nil},
		{"published on purpose", append(refuses, see(stranger, "/config.yaml", 200, 1620), see(stranger, "/docker-compose.yml", 200, 2413), see(stranger, "/.env.example", 200, 911)), nil, nil},
		{"only asked for the size", append(refuses, see(stranger, "/.env", 200, 733).with(ProbeObservation{Method: "HEAD"})), nil, nil},
		{"next to nothing in it", append(refuses, see(stranger, "/.env", 200, 11)), nil, nil},
		{"moved", append(refuses, see(stranger, "/.env", 301, 162)), nil, nil},

		{"a decoy of KYUU", append(refuses, see(stranger, "/.env", 200, 733).with(ProbeObservation{OwnDecoy: true}), see(stranger, "/.git/config", 200, 281).with(ProbeObservation{OwnDecoy: true})), nil, nil},
		{"behind a password", append(refuses, see(stranger, "/.env", 401, 179), see(stranger, "/.env", 200, 733).with(ProbeObservation{HasUser: true})), nil, nil},
		{"behind the password for something else", append(refuses, see(stranger, "/backup.sql", 401, 179), see(stranger, "/backup.sql", 200, 90211).with(ProbeObservation{HasUser: true}),
			see(stranger, "/.env", 200, 733).with(ProbeObservation{HasUser: true})), nil, nil},
		{"with a name that nobody asked for", append(refuses, see(stranger, "/.env", 200, 733).with(ProbeObservation{HasUser: true})), []string{"/.env 198.51.100.7 2"}, nil},
		{"the owner looks at what others got", append(refuses, see(stranger, "/.env", 200, 733), see(stranger, "/.git/config", 200, 281), see(second, "/.env", 200, 733), see(second, "/.git/config", 200, 281)),
			[]string{"/.env 198.51.100.7 2", "/.git/config 198.51.100.7 3", "/.env 198.51.100.8 4", "/.git/config 198.51.100.8 5"}, []string{stranger}},
		{"through a proxy", append(refuses, see("172.18.0.4", "/.env", 200, 733).with(ProbeObservation{SharedSource: true}), see("172.18.0.4", "/.git/config", 200, 281).with(ProbeObservation{SharedSource: true})),
			[]string{"/.env  2", "/.git/config  3"}, nil},
		{"through a proxy, on an unknown site", []visit{see("172.18.0.4", "/.env", 200, 733).with(ProbeObservation{SharedSource: true}), see("172.18.0.4", "/.git/config", 200, 281).with(ProbeObservation{SharedSource: true}),
			see("172.18.0.4", "/backup.sql", 200, 90211).with(ProbeObservation{SharedSource: true})}, nil, nil},

		{"sites without names, others turned down", []visit{see(visitor, "/old-page", 404, 146).with(unnamed), see(visitor, "/jobs", 404, 146).with(unnamed), see(stranger, "/.env", 200, 733).with(unnamed)}, nil, nil},
		{"sites without names, turned down itself", []visit{see(stranger, "/old-page", 404, 146).with(unnamed), see(stranger, "/jobs", 404, 146).with(unnamed), see(stranger, "/.env", 200, 733).with(unnamed)},
			[]string{"/.env 198.51.100.7 2"}, nil},

		{"the gateway with what is in its settings", append(refuses, see(stranger, "/config.yaml", 200, 412), see(stranger, "/model/info", 200, 3361)), nil, []string{stranger}},
		{"the gateway with another program", append(refuses, see(stranger, "/config.yaml", 200, 412).with(ProbeObservation{UserAgent: "clash-verge/v2.4.3"}),
			see(stranger, "/model/info", 200, 3361).with(ProbeObservation{UserAgent: "axios/1.7.9"})), nil, nil},
		{"the gateway does not answer", append(refuses, see(stranger, "/config.yaml", 200, 412), see(stranger, "/model/info", 401, 40)), nil, nil},
		{"the console of the gateway", append(refuses, see(stranger, "/config.yaml", 200, 412),
			see(stranger, "/model/info", 200, 3361).with(ProbeObservation{Markers: RequestMarkers{CanonicalPath: "/model/info", RawPath: "/model/info", refererKey: 1}})), nil, nil},
	} {
		given, takers := observeVisits(tc.visits...)
		if !slices.Equal(given, tc.given) || !slices.Equal(takers, tc.takers) {
			t.Errorf("%s:\n given %q\n  want %q\n takers %q\n   want %q", tc.name, given, tc.given, takers, tc.takers)
		}
	}
}

// The signal stays with the client for the rest of the window.
func TestTakingSecretsIsRemembered(t *testing.T) {
	d := NewCadenceDetector(DetectorConfig{ProductionAccessLogMode: true})
	at := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	get := func(after time.Duration, path string, status, size int) DetectionAssessment {
		at = at.Add(after)
		return d.Observe(ProbeObservation{SourceIP: stranger, Host: "app.example.test", Method: "GET", Path: path, StatusCode: status, ResponseBytes: size, Timestamp: at})
	}
	get(0, "/.env", 200, 733)
	get(time.Second, "/.git/config", 200, 281)
	if a := get(time.Hour, "/", 200, 1911); !hasSignal(a, signalSecretFilesTaken) {
		t.Errorf("an hour later: %v", a.Signals)
	}
	if a := get(3*time.Hour, "/", 200, 1911); hasSignal(a, signalSecretFilesTaken) {
		t.Errorf("four hours later: %v", a.Signals)
	}
}

func TestFileWatchBounds(t *testing.T) {
	var w fileWatch
	at := time.Date(2026, 4, 20, 14, 0, 0, 0, time.UTC)
	ask := func(host, client, path string, size int) {
		obs := ProbeObservation{Path: path, ResponseBytes: size}
		m := RequestMarkers{CanonicalPath: path}
		w.observe(&obs, &m, client, []longHorizonProbe{{ts: at, method: "GET", host: host, normalizedRoute: path, statusReturned: 200}}, at.Add(-time.Hour))
	}
	for i := range 3 * maxFileSites {
		ask(fmt.Sprintf("%d.example.test", i), stranger, "/.env", 733)
		ask("busy.example.test", visitor, "/", 1911)
	}
	for i := range 3 * maxSiteFiles {
		ask("busy.example.test", fmt.Sprint("client ", i), "/.env", 733)
		ask("busy.example.test", stranger, fmt.Sprintf("/.env.%d", i), 700+i)
		ask("busy.example.test", visitor, fmt.Sprint("/page-", i), 100*i)
	}
	if len(w.sites) != maxFileSites {
		t.Errorf("%d sites", len(w.sites))
	}
	busy := w.sites["busy.example.test"]
	if busy == nil || len(busy.clients) != maxFileClients || len(busy.pages) != maxPageSizes || len(busy.files) > maxSiteFiles {
		t.Fatalf("the busy site: %+v", busy)
	}
	if c := busy.client(stranger); c == nil || len(c.files) != maxClientFiles {
		t.Errorf("the busy client: %+v", c)
	}
}

func TestGatewayTestBurst(t *testing.T) {
	tests := func(path string, n int, gap float64, status int) []fieldReq {
		var reqs []fieldReq
		for i := range n {
			reqs = append(reqs, post(float64(i)*gap, path, status))
		}
		return reqs
	}
	for _, tc := range []struct {
		name string
		reqs []fieldReq
		want bool
	}{
		{"code, one test after the other", tests("/guardrails/test_custom_code", minCodeTests, 3, 200), true},
		{"code that does not run", tests("/guardrails/test_custom_code", minCodeTests, 3, 500), true},
		{"code by hand", tests("/guardrails/test_custom_code", 20, 12, 200), false},
		{"code without the master key", tests("/guardrails/test_custom_code", 20, 1, 401), false},
		{"connections, one test after the other", tests("/health/test_connection", minConnectionTests, 3, 200), true},
		{"the connections of all models", tests("/health/test_connection", minConnectionTests-1, 3, 200), false},
		{"another route", tests("/v1/chat/completions", 20, 1, 200), false},
	} {
		if got := hasSignal(lastAssessment(tc.reqs), signalGatewayTestBurst); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestOriginForm(t *testing.T) {
	for in, want := range map[string]string{
		"/a?b": "/a?b", "http://app.example.test/.env?x=http://y/": "/.env?x=http://y/", "HTTPS://app.example.test": "/",
		"http://app.example.test?q=/": "/?q=/", "app.example.test:443": "app.example.test:443", "": "", "/http://x/y": "/http://x/y",
	} {
		if got := OriginForm(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if m := InspectRequest(RequestInspection{RawTarget: "http://app.example.test/%2eenv"}); !strings.HasSuffix(m.CanonicalPath, "/.env") {
		t.Errorf("%+v", m)
	}
}
