package forensics

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// hostStream builds a collector stream. procs are PROC records, socks ss lines, units persistence records.
type hostStream struct {
	procs, socks, persist, host []string
	noHost, noEnd               bool
}

func (h hostStream) String() string {
	var b strings.Builder
	w := func(s ...string) {
		for _, l := range s {
			b.WriteString(l + "\n")
		}
	}
	w("===KYUU_FORENSIC:meta===", "hostname=web01", "started_at=2026-12-20T11:59:00Z", "completed_at=2026-12-20T12:00:00Z")
	w("===KYUU_FORENSIC:processes===")
	w(h.procs...)
	w("===KYUU_FORENSIC:network_sockets===", "[connections]")
	w(h.socks...)
	w("===KYUU_FORENSIC:persistence===")
	w(h.persist...)
	if !h.noHost {
		w("===KYUU_FORENSIC:host_artifacts===", "HA_SCAN\tversion=1\tstat=gnu\tconfigs_denied=0\tcontainers_denied=0")
		w(h.host...)
		w("HA_NAMED_STATE\tstatus=ok", "HA_NAME_STATE\tresolver_cache=read")
		if !h.noEnd {
			w("HA_END\tlimits=none")
		}
	}
	w("===KYUU_FORENSIC:end===")
	return b.String()
}

func proc(pid, ppid, uid int, user, comm, exe, args string) string {
	return fmt.Sprintf("PROC\tpid=%d\tppid=%d\tuid=%d\tuser=%s\tstart=x\tetime=01:00\tcomm=%s\texe=%s\tflags=none\tsha256=none\targs=%s", pid, ppid, uid, user, comm, exe, args)
}

func estab(remote, name string, pid int) string {
	return fmt.Sprintf(`tcp ESTAB 0 0 192.0.2.10:51000 %s users:(("%s",pid=%d,fd=7))`, remote, name, pid)
}

func webRoot(id int, path, source string) string {
	return fmt.Sprintf("HA_ROOT\tid=%d\tpath=%s\tsource=%s\towner=deploy\tstatus=ok\tfiles=1\tskipped_names=0\tdeploy_times=", id, path, source)
}

func webScript(path, owner string, mtime, ctime time.Time, markers string) string {
	return fmt.Sprintf("HA_FILE\tmtime=%d\tctime=%d\tmode=644\towner=%s\tuid=1000\tsize=2048\tsha256=%s\tmarkers=%s\tpath=%s",
		mtime.Unix(), ctime.Unix(), owner, strings.Repeat("ab", 32), markers, path)
}

func analyzeHost(t *testing.T, h hostStream, cfg *core.Config) (AnalysisResult, map[string][]core.Finding) {
	t.Helper()
	snap, _, err := ParseForensicStream("web01", h.String())
	if err != nil {
		t.Fatalf("ParseForensicStream: %v", err)
	}
	res := AnalyzeSnapshotWithConfig(snap, nil, nil, cfg)
	by := make(map[string][]core.Finding)
	for _, f := range res.Findings {
		by[f.RuleID] = append(by[f.RuleID], f)
	}
	return res, by
}

var newHostRuleIDs = []string{
	RuleWebrootScriptID, RulePaymentPageScriptID, RuleAgentProbeArtifactID, RuleDatabaseLogInWebrootID, RuleTunnelToolID,
	RuleKernelThreadNameID, RuleModelAPIConnectionID,
}

func wantNoHostFindings(t *testing.T, by map[string][]core.Finding) {
	t.Helper()
	for _, id := range newHostRuleIDs {
		for _, f := range by[id] {
			t.Errorf("unexpected %s %s: %s\n%v", f.Severity, id, f.Title, f.Evidence)
		}
	}
}

func one(t *testing.T, by map[string][]core.Finding, id string, sev core.RiskLevel) core.Finding {
	t.Helper()
	if len(by[id]) != 1 {
		t.Fatalf("%s: got %d findings, want 1: %+v", id, len(by[id]), by[id])
	}
	f := by[id][0]
	if f.Severity != sev {
		t.Fatalf("%s severity = %s, want %s (evidence %v)", id, f.Severity, sev, f.Evidence)
	}
	if len(ExtractFindingMITRE(f)) == 0 || f.Remediation.TemplateID == "" || f.Explanation == "" {
		t.Fatalf("%s: incomplete finding: %+v", id, f)
	}
	// Containment turns these keys into blocks and account locks.
	for _, k := range []string{"remote_addr", "remote_ip", "source_ip", "client_ip", "container_id", "user", "username", "account", "uid", "ioc_host", "ssh_key_fingerprint"} {
		if _, ok := f.Evidence[k]; ok {
			t.Errorf("%s: evidence key %q reaches containment", id, k)
		}
	}
	return f
}

// wordpressListing is a WordPress site deployed by one account, with uploads, an updated plugin and
// files that WordPress writes itself.
func wordpressListing() []string {
	release := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)
	update := time.Date(2026, 11, 20, 3, 0, 0, 0, time.UTC)
	root := "/var/www/html"
	out := []string{webRoot(1, root, "nginx:/etc/nginx/sites-enabled/default")}
	for i := range 300 {
		out = append(out, webScript(fmt.Sprintf("%s/wp-includes/class-%d.php", root, i), "deploy", release, release, "none"))
	}
	for i := range 40 {
		out = append(out, webScript(fmt.Sprintf("%s/wp-content/plugins/forms/inc/part-%d.php", root, i), "www-data", update, update, "none"))
	}
	late := update.Add(9 * 24 * time.Hour)
	return append(out,
		webScript(root+"/index.php", "deploy", release, release, "none"),
		webScript(root+"/wp-admin/images/index.php", "deploy", release, release, "none"),
		webScript(root+"/wp-content/plugins/forms/images/captcha.php", "www-data", update, update, "none"),
		webScript(root+"/wp-content/plugins/forms/uploads/handler.php", "www-data", update, update, "php_request_input"),
		webScript(root+"/wp-content/plugins/backup/run.php", "deploy", release, release, "php_exec_call,php_request_input"),
		webScript(root+"/wp-config.php", "www-data", late, late, "none"),
		webScript(root+"/wp-content/themes/site/functions.php", "deploy", late, late, "none"),
		webScript(root+"/wp-content/mu-plugins/s3.php", "deploy", late, late, "none"),
		webScript(root+"/wp-content/cache/meta/wp-cache-1.php", "www-data", late, late, "none"),
		strings.Replace(webScript(root+"/wp-content/uploads/index.php", "www-data", late, late, "none"), "size=2048", "size=28", 1),
		strings.Replace(webScript(root+"/wp-content/uploads/2026/11/index.php", "www-data", late, late, "none"), "size=2048", "size=28", 1),
	)
}

func TestHostArtifactsNegativeSites(t *testing.T) {
	release := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)
	late := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

	laravel := []string{webRoot(1, "/var/www/shop", "default")}
	for i := range 400 {
		laravel = append(laravel, webScript(fmt.Sprintf("/var/www/shop/vendor/pkg/src/File%d.php", i), "deploy", release, release, "none"))
	}
	for i := range 6 {
		laravel = append(laravel, webScript(fmt.Sprintf("/var/www/shop/storage/framework/views/%032x.php", i), "www-data", late, late, "none"))
	}
	laravel = append(laravel,
		webScript("/var/www/shop/public/index.php", "deploy", release, release, "none"),
		webScript("/var/www/shop/bootstrap/cache/services.php", "www-data", late, late, "none"),
		webScript("/var/www/shop/vendor/phpunit/src/Util/PHP/eval-stdin.php", "deploy", release, release, "php_eval_call"),
		webScript("/var/www/shop/vendor/acme/images/thumb.php", "deploy", release, release, "php_exec_call"),
		webScript("/var/www/shop/app/Http/Controllers/HomeController.php", "deploy", late, late, "none"),
		webScript("/var/www/shop/database/step1.php", "deploy", release, release, "none"),
		webScript("/var/www/shop/database/step2.php", "deploy", release, release, "none"),
	)

	tomcat := []string{webRoot(1, "/opt/tomcat9/webapps", "tomcat:/opt/tomcat9/conf/server.xml")}
	for i := range 30 {
		tomcat = append(tomcat, webScript(fmt.Sprintf("/opt/tomcat9/webapps/examples/jsp/ex%c/page.jsp", 'a'+i%26), "root", release, release, "jsp_request_input"))
	}
	tomcat = append(tomcat,
		webScript("/opt/tomcat9/webapps/ROOT/index.jsp", "root", release, release, "none"),
		webScript("/opt/tomcat9/webapps/manager/WEB-INF/jsp/sessionsList.jsp", "root", release, release, "none"),
		webScript("/opt/tomcat9/webapps/shop.war", "tomcat", late, late, "none"),
		webScript("/opt/tomcat9/webapps/shop/cart.jsp", "tomcat", late, late, "jsp_request_input"),
	)

	for name, listing := range map[string][]string{"wordpress": wordpressListing(), "laravel": laravel, "tomcat": tomcat} {
		t.Run(name, func(t *testing.T) {
			res, by := analyzeHost(t, hostStream{host: listing}, nil)
			wantNoHostFindings(t, by)
			if got := res.Snapshot.HostArtifacts.WebScripts; got != HostCheckAssessed {
				t.Fatalf("web script status = %s", got)
			}
		})
	}
}

func TestWebrootScriptFindings(t *testing.T) {
	release := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)
	shell := time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC)
	up := "/var/www/html/wp-content/uploads/2026/12"
	cases := []struct {
		name  string
		files []string
		sev   core.RiskLevel // "" means no finding
	}{
		{"shell in uploads", []string{webScript(up+"/a.php", "www-data", shell, shell, "php_request_to_exec,php_request_input")}, core.RiskCritical},
		{"shell in the root with a copied time", []string{webScript("/var/www/html/wp-info.php", "deploy", release, release, "php_request_callable")}, core.RiskHigh},
		{"dated family in the root", []string{
			webScript("/var/www/html/cl1217.php", "deploy", shell, shell, "none"),
			webScript("/var/www/html/f1217a.php", "deploy", shell, shell, "none"),
		}, core.RiskHigh},
		{"one old name alone", []string{webScript("/var/www/html/ab0412.php", "deploy", release.Add(30*24*time.Hour), release.Add(30*24*time.Hour), "none")}, core.RiskMedium},
		{"numbered name from the release", []string{webScript("/var/www/html/cl1217.php", "deploy", release, release, "none")}, ""},
		{"tool prefix", []string{webScript("/var/www/html/artx_s5.php", "deploy", shell, shell, "none")}, core.RiskHigh},
		{"no content in uploads", []string{webScript(up+"/report.php", "www-data", shell, shell, "none")}, core.RiskMedium},
		{"unread content in uploads", []string{webScript(up+"/report.php", "www-data", shell, shell, "unread")}, core.RiskMedium},
		{"database log", []string{webScript("/var/www/html/x.php", "mysql", shell, shell, "database_log_header")}, core.RiskHigh},
		{"other language markers", []string{webScript("/var/www/html/search.php", "deploy", release, release, "jsp_process,jsp_request_input")}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, by := analyzeHost(t, hostStream{host: append(wordpressListing(), tc.files...)}, nil)
			if tc.sev == "" {
				wantNoHostFindings(t, by)
				return
			}
			f := one(t, by, RuleWebrootScriptID, tc.sev)
			if f.Evidence["file_count"] != len(tc.files) {
				t.Fatalf("file_count = %v, want %d", f.Evidence["file_count"], len(tc.files))
			}
			if tc.name == "unread content in uploads" && !strings.Contains(f.Explanation, "Not assessed") {
				t.Fatalf("explanation hides unread content: %s", f.Explanation)
			}
		})
	}
}

func TestHostArtifactsMissingSectionIsNotAssessed(t *testing.T) {
	res, by := analyzeHost(t, hostStream{noHost: true}, nil)
	wantNoHostFindings(t, by)
	if res.Snapshot.HostArtifacts != nil {
		t.Fatal("HostArtifacts set without the section")
	}
	for _, c := range res.Snapshot.HostArtifactCoverage() {
		if c.Status != HostCheckNotAssessed || c.Label() != "Not assessed" {
			t.Errorf("%s = %s", c.Check, c.Status)
		}
	}
	found := false
	for _, f := range res.Facts {
		if f.Kind == FactForensicHostArtifactScan {
			found = true
			if f.Data["web_scripts"] != HostCheckNotAssessed || f.Data["collected"] != false {
				t.Fatalf("scan fact = %v", f.Data)
			}
		}
	}
	if !found {
		t.Fatal("no scan fact")
	}

	// A stream that was cut off before the end is partial.
	res, _ = analyzeHost(t, hostStream{noEnd: true}, nil)
	if got := res.Snapshot.HostArtifacts.WebScripts; got != HostCheckPartial {
		t.Fatalf("cut stream web scripts = %s", got)
	}
	// So is one that hit a limit or could not read a root.
	for _, line := range []string{"HA_LIMIT\tname=time", "HA_ROOT\tid=1\tpath=/srv/www\tsource=default\towner=root\tstatus=denied\tfiles=0"} {
		res, _ = analyzeHost(t, hostStream{host: []string{line}}, nil)
		if got := res.Snapshot.HostArtifacts.WebScripts; got != HostCheckPartial {
			t.Errorf("%q: web scripts = %s", line, got)
		}
	}
}

func TestHostArtifactFactsRoundTrip(t *testing.T) {
	shell := time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC)
	h := hostStream{host: append(wordpressListing(),
		webScript("/var/www/html/wp-content/uploads/a.php", "www-data", shell, shell, "php_request_to_exec"),
		"HA_NAMED\tkind=file\tmtime=1797000000\tctime=1797000000\tmode=600\towner=www-data\tsize=9\tsha256=none\tpath=/tmp/artex-probe-10412",
		"HA_ACCOUNT\tname=artex-probe-7\tuid=1005\thome=/\tshell=/bin/sh",
		"HA_DBCONF\tpath=/etc/my.cnf\tstatus=ok",
		"HA_DBLOG\tpath=/etc/my.cnf\tline=3\tkey=general_log_file\tvalue=/var/www/html/x.php",
		"HA_NAME\tsource=hosts\taddr=203.0.113.9\thost=api.deepseek.com",
	)}
	snap, facts, err := ParseForensicStream("web01", h.String())
	if err != nil {
		t.Fatal(err)
	}
	// Facts are stored as JSON between runs.
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	var stored []core.Fact
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	got, want := SnapshotFromFacts("web01", stored).HostArtifacts, snap.HostArtifacts.clone()
	for i := range want.Roots {
		want.Roots[i].deploys = nil
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, want)
	}
	if want.ScriptsListed < 300 || len(want.Scripts) != 1 {
		t.Fatalf("kept %d of %d scripts", len(want.Scripts), want.ScriptsListed)
	}
}

func TestProbeAndDatabaseLogFindings(t *testing.T) {
	h := hostStream{
		procs: []string{proc(900, 1, 27, "mysql", "mysqld", "/usr/sbin/mysqld", "/usr/sbin/mysqld --general-log-file=/srv/data/q.jsp")},
		host: []string{
			webRoot(1, "/var/www/html", "default"),
			"HA_NAMED\tkind=file\tmtime=1797000000\tctime=1797000000\tmode=600\towner=www-data\tsize=9\tsha256=none\tpath=/tmp/artex-probe-10412",
			"HA_ACCOUNT\tname=artex-probe-7\tuid=1005\thome=/\tshell=/bin/sh",
			"HA_DBCONF\tpath=/etc/my.cnf\tstatus=ok",
			"HA_DBLOG\tpath=/etc/my.cnf\tline=2\tkey=general_log\tvalue=1",
			"HA_DBLOG\tpath=/etc/my.cnf\tline=3\tkey=general_log_file\tvalue=/var/www/html/log/x.php",
			"HA_DBLOG\tpath=/etc/my.cnf\tline=4\tkey=slow_query_log_file\tvalue=/var/www/html/slow.txt",
		},
	}
	_, by := analyzeHost(t, h, nil)
	if n := len(by[RuleAgentProbeArtifactID]); n != 2 {
		t.Fatalf("probe findings = %d", n)
	}

	// Numbered names count in temporary directories and websites, and pictures and settings of others do not.
	named := func(kind, p string) string {
		return "HA_NAMED\tkind=" + kind + "\tmtime=1797000000\tctime=1797000000\tmode=600\towner=www-data\tsize=9\tsha256=none\tpath=" + p
	}
	container := func(name, image, running string) string {
		return "HA_CONTAINER\tname=" + name + "\timage=" + image + "\trunning=" + running
	}
	_, workers := analyzeHost(t, hostStream{
		procs: []string{
			proc(901, 1, 33, "www-data", "cairn-worker", "/var/tmp/cairn-worker", "/var/tmp/cairn-worker --id 4"),
			proc(902, 1, 0, "root", "vim", "/usr/bin/vim", "vim cairn-worker.md"),
			proc(903, 1, 0, "root", "grep", "/usr/bin/grep", "grep cairn-worker /var/log/syslog"),
		},
		host: []string{
			webRoot(1, "/srv/shop/pub", "nginx"),
			named("file", "/tmp/zz9911probe"), named("file", "/srv/shop/pub/media/zz11965_cfg"), named("dir", "/var/tmp/zz11694probe"),
			named("file", "/opt/zz11694probe"), named("file", "/srv/shop/pub/media/zz11694.jpg"), named("file", "/tmp/zz-top.jpg"),
			named("file", "/tmp/zz1.log"), named("file", "/srv/99-zz.conf"), named("dir", "/tmp/zz1234"),
			container("cairn-worker-1", "registry.example/cairn-worker:2", "yes"), container("cairn-worker-2", "cairn-worker", ""),
			container("docs", "registry.example/not-cairn-workers:1", "yes"),
		},
	}, nil)
	got := map[string]int{}
	for _, f := range workers[RuleAgentProbeArtifactID] {
		if f.Severity != core.RiskMedium {
			t.Errorf("%s: %s", f.Severity, f.Title)
		}
		n, _ := f.Evidence["file_count"].(int)
		got[f.Asset.Type] += max(n, 1)
	}
	if want := map[string]int{"file": 3, "process": 1, "container": 1}; !reflect.DeepEqual(got, want) {
		t.Errorf("numbered names and workers = %v, want %v", got, want)
	}
	sev := map[string]core.RiskLevel{}
	for _, f := range by[RuleDatabaseLogInWebrootID] {
		sev[f.Evidence["log_path"].(string)] = f.Severity
	}
	want := map[string]core.RiskLevel{
		"/var/www/html/log/x.php": core.RiskHigh, "/var/www/html/slow.txt": core.RiskMedium, "/srv/data/q.jsp": core.RiskHigh,
	}
	if !reflect.DeepEqual(sev, want) {
		t.Fatalf("database log findings = %v", sev)
	}

	// The packaged defaults are not findings.
	_, by = analyzeHost(t, hostStream{host: []string{
		webRoot(1, "/var/www/html", "default"),
		"HA_DBCONF\tpath=/etc/mysql/my.cnf\tstatus=ok",
		"HA_DBLOG\tpath=/etc/mysql/my.cnf\tline=3\tkey=general_log_file\tvalue=/var/log/mysql/mysql.log",
		"HA_DBLOG\tpath=/etc/mysql/my.cnf\tline=4\tkey=slow_query_log_file\tvalue=slow.log",
	}}, nil)
	wantNoHostFindings(t, by)
}

func approvedConfig(processes, endpoints []string) *core.Config {
	cfg := &core.Config{}
	cfg.Egress.ApprovedPersistentProcesses = processes
	cfg.Egress.ApprovedEndpoints = endpoints
	return cfg
}

func TestTunnelToolSeverityAndApproval(t *testing.T) {
	frp := hostStream{
		procs: []string{proc(700, 1, 0, "root", "frpc", "/usr/local/bin/frpc", "/usr/local/bin/frpc -c /etc/frp/frpc.toml")},
		socks: []string{estab("203.0.113.20:7000", "frpc", 700)},
		persist: []string{
			"SYSTEMD_UNIT\tpath=/etc/systemd/system/frpc.service\tsha256=none\tmtime=1780000000",
			"SYSTEMD_DIRECTIVE\tpath=/etc/systemd/system/frpc.service\tentry=ExecStart=/usr/local/bin/frpc -c /etc/frp/frpc.toml",
		},
	}
	_, by := analyzeHost(t, frp, nil)
	f := one(t, by, RuleTunnelToolID, core.RiskMedium)
	if f.Evidence["tool"] != "frp" || !strings.Contains(f.Explanation, "approved_persistent_processes") {
		t.Fatalf("finding = %+v", f)
	}

	// A declared tunnel gives no finding at all, by name or by path.
	for _, entry := range []string{"frpc", "/usr/local/bin/frpc"} {
		_, by = analyzeHost(t, frp, approvedConfig([]string{entry}, nil))
		wantNoHostFindings(t, by)
		if n := len(by[RuleOutboundC2ProcessID]); n != 0 {
			t.Fatalf("%s: declared tunnel reported as outbound C2 (%d)", entry, n)
		}
	}
	// Another path is not covered by a path entry, and a name does not cover a temporary directory.
	moved := hostStream{procs: []string{
		proc(400, 1, 33, "www-data", "php-fpm8.2", "/usr/sbin/php-fpm8.2", "php-fpm: pool www"),
		proc(700, 400, 33, "www-data", "frpc", "/tmp/frpc", "/tmp/frpc -c /tmp/frpc.toml"),
	}}
	for _, entry := range []string{"frpc", "/usr/local/bin/frpc"} {
		_, by = analyzeHost(t, moved, approvedConfig([]string{entry}, nil))
		one(t, by, RuleTunnelToolID, core.RiskCritical)
	}

	cases := []struct {
		name string
		h    hostStream
		sev  core.RiskLevel
	}{
		{"renamed chisel", hostStream{procs: []string{proc(5, 1, 0, "root", "nginx-helper", "/usr/lib/nginx-helper", "/usr/lib/nginx-helper client 203.0.113.5:443 R:socks")}}, core.RiskHigh},
		{"operator server", hostStream{procs: []string{proc(5, 1, 0, "root", "adaptixserver", "/opt/a/adaptixserver", "./adaptixserver -profile profile.yaml")}}, core.RiskHigh},
		{"installed file only", hostStream{host: []string{"HA_NAMED\tkind=file\tmtime=1700000000\tctime=1700000000\tmode=755\towner=root\tsize=9\tsha256=none\tpath=/usr/local/bin/chisel"}}, core.RiskLow},
		{"file in a temporary directory", hostStream{host: []string{"HA_NAMED\tkind=file\tmtime=1700000000\tctime=1700000000\tmode=755\towner=root\tsize=9\tsha256=none\tpath=/tmp/.x/hamcore.se2"}}, core.RiskHigh},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, by := analyzeHost(t, tc.h, nil)
			one(t, by, RuleTunnelToolID, tc.sev)
		})
	}

	// Ordinary programs whose arguments resemble a tool.
	_, by = analyzeHost(t, hostStream{procs: []string{
		proc(5, 1, 0, "root", "vpnclient", "/opt/cisco/vpnclient", "vpnclient connect office"),
		proc(6, 1, 0, "root", "docker", "/usr/bin/docker", "docker run client R:latest"),
		proc(7, 1, 0, "root", "consul", "/usr/bin/consul", "/usr/bin/consul agent -server -config-file /etc/consul.json"),
		proc(8, 1, 1000, "dev", "vim", "/usr/bin/vim", "vim /home/dev/chisel/README.md"),
		proc(9, 1, 1000, "dev", "bash", "/usr/bin/bash", "bash -c frpc -c frpc.toml"),
	}}, nil)
	wantNoHostFindings(t, by)
}

func TestKernelThreadNameOnProgram(t *testing.T) {
	_, by := analyzeHost(t, hostStream{procs: []string{
		proc(20, 2, 0, "root", "kworker/0:2", "unknown", "[kworker/0:2]"),
		proc(21, 1, 1000, "app", "ruby", "/usr/bin/ruby", "[worker] idle"),
		proc(4000, 1, 33, "www-data", "a", "memfd:a (deleted)", "[kworker/0:2]"),
	}}, nil)
	f := one(t, by, RuleKernelThreadNameID, core.RiskHigh)
	if f.Evidence["pid"] != 4000 {
		t.Fatalf("pid = %v", f.Evidence["pid"])
	}
}

func TestModelAPIConnection(t *testing.T) {
	names := []string{
		"HA_NAME\tsource=resolver_cache\taddr=203.0.113.9\thost=api.deepseek.com",
		"HA_NAME\tsource=resolver_cache\taddr=203.0.113.10\thost=open.bigmodel.cn",
		"HA_NAME\tsource=resolver_cache\taddr=203.0.113.11\thost=api.openai.com",
		"HA_NAME\tsource=resolver_cache\taddr=203.0.113.11\thost=shop.example.com",
	}
	curl := proc(50, 1, 1000, "ops", "agentd", "/usr/local/bin/agentd", "agentd")
	h := hostStream{
		procs: []string{curl, proc(51, 1, 1000, "ops", "agentd", "/usr/local/bin/agentd", "agentd")},
		socks: []string{estab("203.0.113.9:443", "agentd", 50), estab("203.0.113.9:443", "agentd", 51), estab("203.0.113.99:443", "agentd", 50)},
		host:  names,
	}
	_, by := analyzeHost(t, h, nil)
	f := one(t, by, RuleModelAPIConnectionID, core.RiskMedium)
	if f.Evidence["connection_count"] != 2 || f.Evidence["destination_host"] != "api.deepseek.com" || f.Evidence["name_source"] != nameFromCache {
		t.Fatalf("evidence = %v", f.Evidence)
	}

	// Declared endpoints and programs.
	for _, cfg := range []*core.Config{approvedConfig(nil, []string{"api.deepseek.com"}), approvedConfig(nil, []string{"203.0.113.9:443"}), approvedConfig([]string{"agentd"}, nil)} {
		_, by = analyzeHost(t, h, cfg)
		wantNoHostFindings(t, by)
	}

	sev := func(name string, h hostStream, want core.RiskLevel) {
		t.Run(name, func(t *testing.T) {
			h.host = names
			_, by := analyzeHost(t, h, nil)
			if want == "" {
				if n := len(by[RuleModelAPIConnectionID]); n != 0 {
					t.Fatalf("got %d findings", n)
				}
				return
			}
			one(t, by, RuleModelAPIConnectionID, want)
		})
	}
	php := proc(400, 1, 33, "www-data", "php-fpm8.2", "/usr/sbin/php-fpm8.2", "php-fpm: pool www")
	sev("web application", hostStream{procs: []string{php}, socks: []string{estab("203.0.113.9:443", "php-fpm8.2", 400)}}, core.RiskLow)
	sev("child of the web application", hostStream{
		procs: []string{php, proc(401, 400, 33, "www-data", "agentd", "/usr/bin/agentd", "agentd")},
		socks: []string{estab("203.0.113.10:443", "agentd", 401)},
	}, core.RiskHigh)
	sev("temporary directory", hostStream{
		procs: []string{proc(401, 1, 0, "root", "x", "/dev/shm/x", "x")}, socks: []string{estab("203.0.113.9:443", "x", 401)},
	}, core.RiskHigh)
	sev("address shared with another site", hostStream{
		procs: []string{curl}, socks: []string{estab("203.0.113.11:443", "agentd", 50)},
	}, core.RiskLow)
	sev("coding assistant started by an editor", hostStream{
		procs: []string{
			proc(60, 1, 1000, "dev", "node", "/home/dev/.vscode-server/node", "node server-main.js"),
			proc(61, 60, 1000, "dev", "claude", "/home/dev/.local/bin/claude", "claude"),
		}, socks: []string{estab("203.0.113.9:443", "claude", 61)},
	}, core.RiskMedium)
	sev("address without a name", hostStream{procs: []string{curl}, socks: []string{estab("203.0.113.99:443", "agentd", 50)}}, "")
	sev("Open WebUI", hostStream{
		procs: []string{
			proc(70, 1, 1000, "webui", "python3", "/opt/webui/bin/python3", "python3 -m uvicorn open_webui.main:app"),
			proc(71, 70, 1000, "webui", "python3", "/opt/webui/bin/python3", "python3 -c spawn_main"),
			proc(72, 1, 1000, "webui", "python3", "/usr/bin/python3", "python3 sync.py"),
		},
		socks: []string{estab("203.0.113.11:443", "python3", 70), estab("203.0.113.11:443", "python3", 71), estab("203.0.113.11:443", "python3", 72)},
	}, "")
	sev("name in the arguments", hostStream{
		procs: []string{proc(80, 1, 0, "root", "agentd", "/opt/agentd", "agentd --base-url https://api.deepseek.com/v1")},
		socks: []string{estab("203.0.113.99:443", "agentd", 80)},
	}, core.RiskMedium)
}

func TestModelAPIPublishedRange(t *testing.T) {
	m, err := egress.NewModelAPIMatcher("test", []egress.ModelAPI{{Name: "Example", Domains: []string{"api.example.test"}, Prefixes: []string{"198.51.100.0/28"}}})
	if err != nil {
		t.Fatal(err)
	}
	d, ok := modelDestinationFor(m, nil, "198.51.100.3", ProcessRecord{})
	if !ok || d.host != "api.example.test" || d.basis != nameFromProviderIP {
		t.Fatalf("destination = %+v, %v", d, ok)
	}
	if _, ok := modelDestinationFor(m, nil, "198.51.100.30", ProcessRecord{}); ok {
		t.Fatal("address outside the range matched")
	}
}

func TestToolArgumentsAreRedacted(t *testing.T) {
	h := hostStream{procs: []string{
		proc(5, 1, 0, "root", "chisel", "/usr/bin/chisel", "chisel client --auth ops:Vm9sdA9x --keyfile a1b2c3 203.0.113.5:443 R:socks"),
		proc(6, 1, 0, "root", "frpc", "/usr/bin/frpc", "frpc tcp -s 203.0.113.5 -t s3cr3tTok -l 22"),
		proc(7, 1, 0, "root", "curl", "/usr/bin/curl", "curl -H x-api-key: abc-Secret-1 https://api.deepseek.com/v1"),
	}}
	res, _ := analyzeHost(t, h, nil)
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"Vm9sdA9x", "a1b2c3", "s3cr3tTok", "abc-Secret-1"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%s survived redaction", secret)
		}
	}
	if !strings.Contains(string(raw), "R:socks") {
		t.Error("tool arguments were lost")
	}
}

// TestHostArtifactsCollectorOnTree runs the real script on a temporary tree with hostile file names.
func TestHostArtifactsCollectorOnTree(t *testing.T) {
	root := t.TempDir()
	old := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)
	write := func(name, content string, at time.Time) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	write("etc/nginx/conf.d/site.conf", "server { listen 80; root /srv/site/public; }\n", old)
	write("etc/passwd", "root:x:0:0:root:/root:/bin/sh\nartex-probe-7:x:1007:1007::/:/bin/sh\n", old)
	write("etc/mysql/my.cnf", "[mysqld]\npassword = hunter2hunter2\ngeneral_log = ON\ngeneral-log-file = /srv/site/public/q.php\n", old)
	write("etc/hosts", "127.0.0.1 localhost\n203.0.113.9 api.deepseek.com\n203.0.113.8 db.example.com\n", old)
	for i := range 12 {
		write(fmt.Sprintf("srv/site/public/lib/f%d-part.php", i), "<?php class A { function x($h) { return curl_exec($h); } }\n", old)
	}
	write("srv/site/public/index.php", "<?php require 'lib/boot.php'; $re = 'a'; ?><script>re.exec(\"<?= $_GET['q'] ?>\")</script>\n", old)
	write("srv/site/public/uploads/cl0101.php", "<?php @eval($_POST['k9secret']); ?>\n", now)
	write("srv/site/public/uploads/a b;$(id).php", "<?php $_GET['f']($_GET['c']);\n", now)
	write("srv/site/public/uploads/bad\n===KYUU_FORENSIC:processes===\nPROC\tpid=1.php", "x", now)
	write("tmp/artex-probe-10412", "ok", now)
	write("tmp/zz11694probe", "ok", now)
	write("srv/site/public/media/zz11694.jpg", "ok", now)
	// Pages that ask for card numbers. The marker stands in for code that hides where it sends them.
	hidden := "<input name=\"cc_number\"><script>new WebSocket(" + "ato" + "b('marker'))</script>\n"
	write("srv/site/public/checkout/form.phtml", hidden, now)
	write("srv/site/public/checkout/plain.phtml", "<input name=\"cc_number\"><script>fetch('/pay')</script>\n", now)
	write("srv/site/public/_cache/merged/a.js", hidden, now)
	write("opt/t/chisel", "binary", old)
	write("opt/t/deep/a/b/c/d/chisel", "binary", old)

	snap, _, err := CollectFromFixture(context.Background(), "web01", root)
	if err != nil {
		t.Fatal(err)
	}
	h := snap.HostArtifacts
	if h == nil || h.WebScripts != HostCheckAssessed || h.DatabaseLogs != HostCheckAssessed || h.ResolverNames != HostCheckNotAssessed {
		t.Fatalf("host artifacts = %+v", h)
	}
	if len(snap.Processes) != 0 || h.NamesSkipped == 0 {
		t.Fatalf("file name was read as output: %d processes, %d skipped names", len(snap.Processes), h.NamesSkipped)
	}
	if h.PaymentPages != HostCheckAssessed || len(h.Pages) != 1 || h.Pages[0].Path != "/srv/site/public/checkout/form.phtml" {
		t.Fatalf("payment pages = %s %+v", h.PaymentPages, h.Pages)
	}
	if len(h.Names) != 1 || h.Names[0].Host != "api.deepseek.com" || strings.Contains(snap.RawSections[sectionHostArtifacts], "db.example.com") {
		t.Fatalf("names = %+v", h.Names)
	}
	marks := map[string][]string{}
	for _, s := range h.Scripts {
		marks[filepath.Base(s.Path)] = s.Markers
	}
	if !marked(marks["cl0101.php"], "php_request_to_exec") || !marked(marks["a b;$(id).php"], "php_request_callable") {
		t.Fatalf("scripts = %v", marks)
	}
	if _, ok := marks["index.php"]; ok {
		t.Fatal("JavaScript exec call in index.php was taken for a command")
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2hunter2", "k9secret"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%s left the host", secret)
		}
	}

	res := AnalyzeSnapshot(snap)
	got := map[string]int{}
	for _, f := range remediation.AttachRemediations(nil, res.Findings, res.Facts) {
		got[f.RuleID]++
		if len(f.Remediation.Before) == 0 || strings.Contains(strings.Join(append(f.Remediation.Commands, f.Remediation.Undo...), "\n"), "$(id)") {
			t.Errorf("%s: %+v", f.Title, f.Remediation)
		}
	}
	for id, n := range map[string]int{RuleWebrootScriptID: 1, RuleAgentProbeArtifactID: 3, RulePaymentPageScriptID: 1, RuleDatabaseLogInWebrootID: 1, RuleTunnelToolID: 1} {
		if got[id] != n {
			t.Errorf("%s: %d findings, want %d", id, got[id], n)
		}
	}

	// The same page as part of a release.
	for i := range 6 {
		write(fmt.Sprintf("srv/site/public/checkout/part%d.phtml", i), "<p></p>\n", now)
	}
	if snap, _, err = CollectFromFixture(context.Background(), "web01", root); err != nil {
		t.Fatal(err)
	}
	if h := snap.HostArtifacts; h.PaymentPages != HostCheckAssessed || len(h.Pages) != 0 {
		t.Errorf("payment pages after a release = %s %+v", h.PaymentPages, h.Pages)
	}
}

// A public peer alone is not a compromise: every server has programs that call public services.
func TestOutboundConnectionSeverity(t *testing.T) {
	app := proc(60, 1, 1000, "app", "billing", "/srv/billing/billing", "billing")
	php := proc(400, 1, 33, "www-data", "php-fpm8.2", "/usr/sbin/php-fpm8.2", "php-fpm: pool www")
	cases := []struct {
		name string
		h    hostStream
		want core.RiskLevel // empty: no finding of this rule
	}{
		{"ordinary program", hostStream{procs: []string{app}, socks: []string{estab("203.0.113.50:443", "billing", 60)}}, ""},
		{"web application", hostStream{procs: []string{php}, socks: []string{estab("203.0.113.50:443", "php-fpm8.2", 400)}}, ""},
		{"named model API", hostStream{
			procs: []string{app}, socks: []string{estab("203.0.113.51:443", "billing", 60)},
			host: []string{"HA_NAME\tsource=resolver_cache\taddr=203.0.113.51\thost=api.openai.com"},
		}, ""},
		{"backdoor port", hostStream{procs: []string{app}, socks: []string{estab("203.0.113.50:4444", "billing", 60)}}, core.RiskHigh},
		{"temporary directory", hostStream{
			procs: []string{proc(61, 1, 0, "root", "x", "/dev/shm/x", "x")}, socks: []string{estab("203.0.113.50:443", "x", 61)},
		}, core.RiskCritical},
		{"started by the web server", hostStream{
			procs: []string{php, proc(401, 400, 33, "www-data", "agentd", "/usr/bin/agentd", "agentd")},
			socks: []string{estab("203.0.113.50:443", "agentd", 401)},
		}, core.RiskCritical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, by := analyzeHost(t, tc.h, nil)
			got := by[RuleOutboundC2ProcessID]
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %s: %s", got[0].Severity, got[0].Title)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tc.want {
				t.Fatalf("findings = %+v, want one %s", got, tc.want)
			}
			if active := got[0].Evidence["active_compromise"]; active != (tc.want == core.RiskCritical) {
				t.Errorf("active_compromise = %v", active)
			}
		})
	}
}
