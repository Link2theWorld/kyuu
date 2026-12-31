package collectors_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}

func fastTestVault(t *testing.T) *security.Vault {
	t.Helper()
	vPath := filepath.Join(t.TempDir(), "vault.enc")
	v, err := security.OpenVault(vPath, "kyuu-test-master-passphrase", security.WithArgon2Params(security.Argon2Params{
		Time:      1,
		MemoryKiB: 8 * 1024,
		Threads:   1,
	}))
	if err != nil {
		t.Fatalf("open test vault: %v", err)
	}
	return v
}

func TestFixtureCollector_DefaultDisablesExternalView(t *testing.T) {
	root := repoRoot(t)
	defaultCfg := core.DefaultConfig() // ExternalView.Mode == ExternalViewNone
	fc := collectors.NewFixtureCollector(&defaultCfg)

	for _, hostID := range []string{"host-01", "host-02", "host-03"} {
		facts, err := fc.Collect(context.Background(), core.TargetConfig{
			ID:          hostID,
			Type:        core.TargetTypeFixture,
			FixturePath: filepath.Join(root, "demo", "fixtures", hostID),
		})
		if err != nil {
			t.Fatalf("collect %s: %v", hostID, err)
		}
		if len(facts) == 0 {
			t.Fatalf("expected facts for %s", hostID)
		}
		for _, f := range facts {
			if f.Kind == collectors.FactExternalExposure {
				t.Fatalf("%s: unexpected external.exposure fact when ExternalView is disabled", hostID)
			}
			if f.Kind == collectors.FactHostSocket {
				if ev, _ := f.Data["external_verified"].(bool); ev {
					t.Fatalf("%s: socket %s marked external_verified=true when ExternalView is disabled", hostID, f.Key)
				}
			}
			if err := core.ValidateEvidence(f.Data); err != nil {
				t.Fatalf("%s: fact %s (%s) failed ValidateEvidence: %v", hostID, f.Kind, f.Key, err)
			}
		}
	}
}

func TestFixtureCollector_CanonicalFactsAndSecretHygiene(t *testing.T) {
	root := repoRoot(t)
	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	fc := collectors.NewFixtureCollector(&cfg)

	var allFacts []core.Fact
	for _, hostID := range []string{"host-01", "host-02", "host-03"} {
		facts, err := fc.Collect(context.Background(), core.TargetConfig{
			ID:          hostID,
			Type:        core.TargetTypeFixture,
			FixturePath: filepath.Join(root, "demo", "fixtures", hostID),
		})
		if err != nil {
			t.Fatalf("collect %s: %v", hostID, err)
		}
		allFacts = append(allFacts, facts...)
	}

	eval := core.NewEvalContext(allFacts, &cfg, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))

	// 1. Verify all 12 canonical Fact.Kinds are present across the 3-host golden fixture set.
	requiredKinds := []string{
		collectors.FactHostMeta,
		collectors.FactHostUser,
		collectors.FactHostAuthKey,
		collectors.FactHostSudoer,
		collectors.FactHostPackage,
		collectors.FactHostSocket,
		collectors.FactHostTunnel,
		collectors.FactHostProxyRoute,
		collectors.FactContainerRuntime,
		collectors.FactRepoDependency,
		credfile.FactKindAppFile,
		collectors.FactExternalExposure,
	}
	for _, kind := range requiredKinds {
		if got := eval.FactsOfKind(kind); len(got) == 0 {
			t.Errorf("missing canonical Fact.Kind %q", kind)
		}
	}

	// 2. Check host-01 dev_temp nopasswd boolean & deploy_old inactive_days + fingerprint.
	foundDevTemp := false
	foundDeployOld := false
	for _, uf := range eval.TargetFacts("host-01", collectors.FactHostUser) {
		switch uf.Data["username"] {
		case "dev_temp":
			foundDevTemp = true
			if np, ok := uf.Data["nopasswd"].(bool); !ok || !np {
				t.Errorf("expected dev_temp nopasswd=true bool, got %#v", uf.Data["nopasswd"])
			}
		case "deploy_old":
			foundDeployOld = true
			if days, ok := uf.Data["inactive_days"].(int); !ok || days != 98 {
				t.Errorf("expected deploy_old inactive_days=98, got %#v", uf.Data["inactive_days"])
			}
		case "kyuu-ro":
			if fcOnly, _ := uf.Data["forced_command_only"].(bool); !fcOnly {
				t.Errorf("expected kyuu-ro forced_command_only=true")
			}
			if inter, _ := uf.Data["interactive_shell"].(bool); inter {
				t.Errorf("expected kyuu-ro interactive_shell=false")
			}
		}
	}
	if !foundDevTemp || !foundDeployOld {
		t.Fatalf("missing expected host-01 users (dev_temp=%v deploy_old=%v)", foundDevTemp, foundDeployOld)
	}

	// 3. Check host-02 backup_test login history (12 d) and Redis unauthenticated socket.
	foundBackupTest := false
	for _, uf := range eval.TargetFacts("host-02", collectors.FactHostUser) {
		if uf.Data["username"] == "backup_test" {
			foundBackupTest = true
			if uf.Data["last_login_at"] != nil {
				t.Errorf("expected backup_test last_login_at=nil, got %#v", uf.Data["last_login_at"])
			}
			if hd, ok := uf.Data["history_days"].(int); !ok || hd != 12 {
				t.Errorf("expected backup_test history_days=12, got %#v", uf.Data["history_days"])
			}
		}
	}
	if !foundBackupTest {
		t.Errorf("missing backup_test user on host-02")
	}

	foundRedis := false
	for _, sf := range eval.TargetFacts("host-02", collectors.FactHostSocket) {
		if sf.Data["port"] == 6379 {
			foundRedis = true
			if hasAuth, _ := sf.Data["has_auth_info"].(bool); !hasAuth {
				t.Errorf("expected redis socket has_auth_info=true")
			}
			if authOn, _ := sf.Data["auth_enabled"].(bool); authOn {
				t.Errorf("expected redis socket auth_enabled=false")
			}
			if extV, _ := sf.Data["external_verified"].(bool); !extV {
				t.Errorf("expected redis socket external_verified=true when external_probe enabled")
			}
		}
	}
	if !foundRedis {
		t.Errorf("missing redis 6379 socket on host-02")
	}

	// 4. Check host-03 container compose_path correlation and Coolify recognition.
	containers := eval.TargetFacts("host-03", collectors.FactContainerRuntime)
	if len(containers) != 4 {
		t.Fatalf("expected 4 containers on host-03, got %d", len(containers))
	}
	for _, cf := range containers {
		if cf.Data["compose_path"] != "/data/coolify/applications/acme-saas/compose.yml" {
			t.Errorf("container %s compose_path = %#v, want /data/coolify/applications/acme-saas/compose.yml",
				cf.Key, cf.Data["compose_path"])
		}
		if cf.Data["paas_platform"] != "coolify" {
			t.Errorf("container %s paas_platform = %#v, want coolify", cf.Key, cf.Data["paas_platform"])
		}
	}

	// 5. Strict secret hygiene check: zero raw synthetic secret values in any Fact JSON.
	rawJSON, err := json.Marshal(allFacts)
	if err != nil {
		t.Fatalf("marshal facts: %v", err)
	}
	forbiddenStrings := []string{
		"kyuu_synth_pg_pw_DO_NOT_USE_9f8a7b6c5d4e",
		"kyuu_synth_jwt_longlived_secret_0123456789abcdef0123456789abcdef",
		"kyuu_synth_admin_longlived_tok_feedfacecafebeef0011223344556677",
	}
	for _, secret := range forbiddenStrings {
		if bytes.Contains(rawJSON, []byte(secret)) {
			t.Fatalf("Red Line 4 violation: raw secret %q leaked into emitted Facts", secret)
		}
	}
}

func TestCollectorOutputParser_FixturesAndShellScript(t *testing.T) {
	root := repoRoot(t)
	for _, hostID := range []string{"host-01", "host-02", "host-03"} {
		outPath := filepath.Join(root, "demo", "fixtures", hostID, "collector_output.txt")
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read %s: %v", outPath, err)
		}
		facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: hostID}, string(raw))
		if err != nil {
			t.Fatalf("parse %s collector_output.txt: %v", hostID, err)
		}
		if len(facts) < 5 {
			t.Fatalf("expected rich facts for %s, got %d", hostID, len(facts))
		}
		for _, f := range facts {
			if err := core.ValidateEvidence(f.Data); err != nil {
				t.Fatalf("%s parsed fact %s failed ValidateEvidence: %v", hostID, f.Kind, err)
			}
		}
	}

	// Verify live compatibility with scripts/kyuu-readonly-collect.sh --fixture-root on host-03.
	scriptPath := filepath.Join(root, "scripts", "kyuu-readonly-collect.sh")
	fixtureDir := filepath.Join(root, "demo", "fixtures", "host-03")
	cmd := exec.Command("/bin/sh", scriptPath, "--fixture-root", fixtureDir)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("run kyuu-readonly-collect.sh --fixture-root: %v", err)
	}
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "host-03"}, string(out))
	if err != nil {
		t.Fatalf("parse live script stdout: %v", err)
	}
	eval := core.NewEvalContext(facts, nil, time.Now().UTC())
	if n := len(eval.FactsOfKind(credfile.FactKindAppFile)); n != 2 {
		t.Errorf("%d .env and Compose files from kyuu-readonly-collect.sh, want 2", n)
	}
	if len(eval.FactsOfKind(collectors.FactHostProxyRoute)) == 0 {
		t.Errorf("expected host.proxy_route facts from kyuu-readonly-collect.sh")
	}
}

func TestLocalCollector_RootfsAndLabProxies(t *testing.T) {
	root := repoRoot(t)
	lc := collectors.NewLocalCollector()
	lc.Now = func() time.Time { return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC) }

	// Inspect host-02 raw directory tree directly via LocalCollector
	facts02, err := lc.Collect(context.Background(), core.TargetConfig{
		ID:        "host-02",
		Type:      core.TargetTypeLocal,
		LocalRoot: filepath.Join(root, "demo", "fixtures", "host-02"),
	})
	if err != nil {
		t.Fatalf("local collect host-02: %v", err)
	}
	eval02 := core.NewEvalContext(facts02, nil, lc.Now())
	if pkgs := eval02.FactsOfKind(collectors.FactHostPackage); len(pkgs) != 7 {
		t.Fatalf("expected 7 dpkg packages on host-02, got %d", len(pkgs))
	}

	// Inspect host-03 raw directory tree (manifests, compose, proxy configs, containers_inspect.json)
	facts03, err := lc.Collect(context.Background(), core.TargetConfig{
		ID:        "host-03",
		Type:      core.TargetTypeLocal,
		LocalRoot: filepath.Join(root, "demo", "fixtures", "host-03"),
	})
	if err != nil {
		t.Fatalf("local collect host-03: %v", err)
	}
	eval03 := core.NewEvalContext(facts03, nil, lc.Now())
	if deps := eval03.FactsOfKind(collectors.FactRepoDependency); len(deps) != 5 {
		t.Fatalf("expected 5 deduplicated repo.dependency facts on host-03, got %d", len(deps))
	}
	if cnts := eval03.FactsOfKind(collectors.FactContainerRuntime); len(cnts) != 4 {
		t.Fatalf("expected 4 container.runtime facts on host-03, got %d", len(cnts))
	}

	// Test additional parsers: Alpine apk, iptables -S, requirements.txt, Dockerfile, go.mod replace, and demo/lab proxies
	caddyRaw, err := os.ReadFile(filepath.Join(root, "demo", "lab", "proxies", "Caddyfile"))
	if err != nil {
		t.Fatalf("read lab Caddyfile: %v", err)
	}
	caddyRoutes := collectors.ParseCaddyfile("/etc/caddy/Caddyfile", string(caddyRaw))
	if len(caddyRoutes) < 2 {
		t.Fatalf("expected >=2 Caddy routes (public + loopback), got %d", len(caddyRoutes))
	}

	nginxRaw, err := os.ReadFile(filepath.Join(root, "demo", "lab", "proxies", "nginx.conf"))
	if err != nil {
		t.Fatalf("read lab nginx.conf: %v", err)
	}
	nginxRoutes := collectors.ParseNginxConf("/etc/nginx/nginx.conf", string(nginxRaw))
	if len(nginxRoutes) != 1 || nginxRoutes[0].Upstream != "http://127.0.0.1:3000" || !nginxRoutes[0].Public {
		t.Fatalf("unexpected nginx route resolution: %+v", nginxRoutes)
	}

	apkPkgs := collectors.ParseApkInstalled("P:busybox\nV:1.36.1-r29\no:busybox\n\nP:ssl_client\nV:1.36.1-r29\no:busybox\n\n", "Alpine:v3.20")
	if len(apkPkgs) != 2 || apkPkgs[1].Source != "busybox" {
		t.Fatalf("unexpected apk parse result: %+v", apkPkgs)
	}

	pyDeps := collectors.ParseRequirementsTxt("/app/requirements.txt", "requests[socks]==2.31.0 ; python_version >= '3.8'\nFlask_Login>=0.6.2\n# comment\n-r base.txt\n")
	if len(pyDeps) != 2 || pyDeps[0].Package != "requests" || pyDeps[1].Package != "flask-login" {
		t.Fatalf("unexpected requirements.txt parse: %+v", pyDeps)
	}

	dfDeps := collectors.ParseDockerfile("/app/Dockerfile", "FROM golang:1.22-alpine AS builder\nFROM scratch\nFROM alpine:3.20\nCOPY --from=builder /bin/app /bin/app\n")
	if len(dfDeps) != 2 || dfDeps[0].Package != "golang" || dfDeps[1].Package != "alpine" {
		t.Fatalf("unexpected Dockerfile parse: %+v", dfDeps)
	}

	goDeps := collectors.ParseGoMod("/app/go.mod", "module example.com/m\nrequire golang.org/x/net v0.17.0\nreplace golang.org/x/net => golang.org/x/net v0.23.0\n")
	if len(goDeps) != 1 || goDeps[0].Version != "v0.23.0" {
		t.Fatalf("expected go.mod replace to resolve v0.23.0, got %+v", goDeps)
	}
}

func generateTestEd25519SSHKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatalf("parse ssh private key: %v", err)
	}
	return signer, string(pemBytes)
}

func TestSSHCollector_ForcedCommandAndDockerSocketProxy(t *testing.T) {
	root := repoRoot(t)
	fixtureOut, err := os.ReadFile(filepath.Join(root, "demo", "fixtures", "host-01", "collector_output.txt"))
	if err != nil {
		t.Fatalf("read collector_output.txt: %v", err)
	}

	hostSigner, _ := generateTestEd25519SSHKey(t)
	clientSigner, clientPEM := generateTestEd25519SSHKey(t)
	keys := []byte("===KYUU_SECTION:authorized_keys===\n")
	writeSigner, writePEM := generateTestEd25519SSHKey(t)
	fixtureOut = bytes.Replace(fixtureOut, keys, append(keys, "[user=root path=/root/.ssh/authorized_keys]\n"+string(ssh.MarshalAuthorizedKey(clientSigner.PublicKey()))+
		"[user=kyuu-enforce path=/home/kyuu-enforce/.ssh/authorized_keys]\n"+string(ssh.MarshalAuthorizedKey(writeSigner.PublicKey()))...), 1)

	// Start in-process forced-command SSH server simulating kyuu-ro restricted account.
	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == "kyuu-ro" && bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	serverCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, serverCfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, requests, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(ch ssh.Channel, in <-chan *ssh.Request) {
						defer ch.Close()
						for req := range in {
							if req.Type == "exec" {
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								// Forced command ignores client payload and emits fixed read-only snapshot.
								_, _ = ch.Write(fixtureOut)
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}(ch, requests)
				}
			}(conn)
		}
	}()

	// Start read-only docker-socket-proxy HTTP server recognizing Dokploy/Portainer containers.
	dockerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("docker proxy received non-GET request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "read-only proxy", http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/containers/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"Id":"abc123456789","Names":["/dokploy-app"],"Image":"nginx:1.27-alpine","Labels":{"dokploy.app":"web","traefik.enable":"true","traefik.http.routers.web.rule":"Host(`+"`web.example.com`"+`)"}}]`)
		case "/containers/abc123456789/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Id":"abc123456789","Name":"/dokploy-app","Image":"sha256:9d6b58feebd2dbd3c56ab5853333d627cc6e281011cfd6050fa4bcf2072c9496","Config":{"User":"101:101","Image":"nginx:1.27-alpine","Labels":{"dokploy.app":"web"}},"HostConfig":{"Privileged":false,"NetworkMode":"dokploy-network","CapAdd":[],"Binds":[]}}`)
		case "/images/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"Id":"sha256:111","RepoTags":["nginx:1.27-alpine"]}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer dockerSrv.Close()

	vault := fastTestVault(t)
	if err := vault.Set("ssh-host01-key", clientPEM); err != nil {
		t.Fatalf("vault set: %v", err)
	}

	if err := vault.Set("ssh-host01-write", writePEM); err != nil {
		t.Fatalf("vault set: %v", err)
	}

	hostStr, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var sshPort int
	_, _ = fmt.Sscanf(portStr, "%d", &sshPort)

	knownHostsFile := filepath.Join(t.TempDir(), "known_hosts")
	khLine := fmt.Sprintf("[%s]:%d %s", hostStr, sshPort, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))))
	if err := os.WriteFile(knownHostsFile, []byte(khLine+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	sshCol := collectors.NewSSHCollector(vault)

	// Without KnownHostsPath or HostKeyCallback, SSHCollector must fail closed.
	_, err = sshCol.Collect(context.Background(), core.TargetConfig{
		ID:                 "host-01",
		Type:               core.TargetTypeSSH,
		Host:               hostStr,
		SSHPort:            sshPort,
		PrivateKeyVaultRef: "ssh-host01-key",
	})
	if !errors.Is(err, collectors.ErrHostKeyVerificationRequired) {
		t.Fatalf("expected ErrHostKeyVerificationRequired, got %v", err)
	}

	// Direct unix docker.sock URL must be rejected.
	dpCol := collectors.NewDockerProxyCollector(nil)
	_, err = dpCol.Collect(context.Background(), core.TargetConfig{
		ID:             "host-01",
		DockerProxyURL: "unix:///var/run/docker.sock",
	})
	if !errors.Is(err, collectors.ErrDirectDockerSocketForbidden) {
		t.Fatalf("expected ErrDirectDockerSocketForbidden, got %v", err)
	}

	// Valid known_hosts + Vault key + read-only docker-socket-proxy succeeds.
	facts, err := sshCol.Collect(context.Background(), core.TargetConfig{
		ID:                 "host-01",
		Type:               core.TargetTypeSSH,
		Host:               hostStr,
		SSHPort:            sshPort,
		SSHUser:            "kyuu-ro",
		PrivateKeyVaultRef: "ssh-host01-key",
		EnforceKeyVaultRef: "ssh-host01-write",
		KnownHostsPath:     knownHostsFile,
		DockerProxyURL:     dockerSrv.URL,
	})
	if err != nil {
		t.Fatalf("SSHCollector.Collect failed: %v", err)
	}
	eval := core.NewEvalContext(facts, nil, time.Now().UTC())
	cnts := eval.FactsOfKind(collectors.FactContainerRuntime)
	if len(cnts) != 1 || cnts[0].Data["paas_platform"] != "dokploy" || cnts[0].Data["image"] != "nginx:1.27-alpine" {
		t.Fatalf("expected dokploy container runtime fact, got %+v", cnts)
	}
	if routes := eval.FactsOfKind(collectors.FactHostProxyRoute); len(routes) != 1 {
		t.Fatalf("expected traefik label proxy route fact, got %+v", routes)
	}
	authorized := eval.FactsOfKind(collectors.FactHostAuthKey)
	if len(authorized) < 2 {
		t.Fatalf("%d authorized keys", len(authorized))
	}
	for _, k := range authorized {
		own := k.Data["fingerprint"] == ssh.FingerprintSHA256(clientSigner.PublicKey()) || k.Data["fingerprint"] == ssh.FingerprintSHA256(writeSigner.PublicKey())
		if (k.Data["used_by_kyuu"] == true) != own {
			t.Errorf("key %v of the login = %v, marked %v", k.Data["fingerprint"], own, k.Data["used_by_kyuu"])
		}
	}
}

func TestExternalViewCollector_ModesAndStrictDefaultSkip(t *testing.T) {
	var shodanHits int32
	shodanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&shodanHits, 1)
		if r.URL.Path == "/203.0.113.20" {
			_, _ = io.WriteString(w, `{"ip":"203.0.113.20","ports":[80,8080,6379]}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer shodanSrv.Close()

	// 1. Strictly skipped when Mode == ExternalViewNone
	noneCfg := core.DefaultConfig()
	noneCfg.ExternalView.ShodanBaseURL = shodanSrv.URL
	extNone := collectors.NewExternalViewCollector(&noneCfg, nil)
	facts, err := extNone.Collect(context.Background(), core.TargetConfig{ID: "host-02", PublicIP: "203.0.113.20"})
	if err != nil || len(facts) != 0 || atomic.LoadInt32(&shodanHits) != 0 {
		t.Fatalf("expected ExternalViewNone to perform zero queries, got facts=%d hits=%d err=%v",
			len(facts), atomic.LoadInt32(&shodanHits), err)
	}

	// 2. Shodan InternetDB mode + passive TCP probe mode ("both")
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp probe target: %v", err)
	}
	defer probeLn.Close()

	var bytesReceivedByTarget int32
	go func() {
		conn, err := probeLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 16)
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, _ := conn.Read(buf)
		atomic.AddInt32(&bytesReceivedByTarget, int32(n))
	}()

	_, openPortStr, _ := net.SplitHostPort(probeLn.Addr().String())
	var openPort int
	_, _ = fmt.Sscanf(openPortStr, "%d", &openPort)

	bothCfg := core.DefaultConfig()
	bothCfg.ExternalView.Mode = core.ExternalViewBoth
	bothCfg.ExternalView.ShodanBaseURL = shodanSrv.URL

	extBoth := collectors.NewExternalViewCollector(&bothCfg, nil)
	extBoth.ProbePorts = []int{openPort}
	// Redirect direct TCP probe dial to our local ephemeral listener so no external network traffic occurs.
	extBoth.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, probeLn.Addr().String())
	}

	facts, err = extBoth.Collect(context.Background(), core.TargetConfig{ID: "host-02", PublicIP: "203.0.113.20"})
	if err != nil {
		t.Fatalf("ExternalViewCollector both failed: %v", err)
	}
	if len(facts) != 2 {
		t.Fatalf("expected 2 external.exposure facts (shodan + probe), got %d", len(facts))
	}
	if atomic.LoadInt32(&bytesReceivedByTarget) != 0 {
		t.Fatalf("passive TCP probe must send zero payload bytes, sent %d", atomic.LoadInt32(&bytesReceivedByTarget))
	}

	// 3. HTTP probe endpoint with Vault auth token
	vault := fastTestVault(t)
	_ = vault.Set("probe-token", "secret-probe-bearer-123")
	httpProbeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-probe-bearer-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"open_tcp_ports":[22,443],"checked_at":"2026-12-08T11:58:00Z"}`)
	}))
	defer httpProbeSrv.Close()

	httpProbeCfg := core.DefaultConfig()
	httpProbeCfg.ExternalView.Mode = core.ExternalViewExternalProbe
	httpProbeCfg.ExternalView.ProbeEndpoint = httpProbeSrv.URL
	httpProbeCfg.ExternalView.ProbeAuthVaultRef = "probe-token"

	reg := core.NewRegistry()
	if err := collectors.RegisterAll(reg, collectors.WithConfig(&httpProbeCfg), collectors.WithVault(vault)); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}
	extPlugin, ok := reg.Collector("external_view")
	if !ok {
		t.Fatalf("external_view collector not registered")
	}
	pFacts, err := extPlugin.Collect(context.Background(), core.TargetConfig{ID: "host-01", PublicIP: "203.0.113.10"})
	if err != nil || len(pFacts) != 1 {
		t.Fatalf("HTTP probe collect failed: facts=%d err=%v", len(pFacts), err)
	}
}
