package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/wording"
	"github.com/Link2theWorld/kyuu/scripts"
)

// setupPoll is how often kyuu serve looks whether the command for a new server is done. The tests wait less.
var setupPoll = 500 * time.Millisecond

// vaultKey is the passphrase of the vault for the parts of kyuu serve that store a secret from the page: what one of them
// got from the person, the others do not ask for again.
type vaultKey struct {
	g GlobalOptions

	mu         sync.Mutex
	passphrase string // when it is newer than the one in g
}

func (k *vaultKey) known() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.passphrase
}

// asks returns what a form asks for: "new" for a new vault, "old" for a locked one, or "".
// Without a terminal that can ask for it at the next start, a new vault gets a passphrase that KYUU makes, as with kyuu init.
func (k *vaultKey) asks(vaultPath string) string {
	if k.known() != "" || knownPassphrase(k.g, vaultPath) != "" {
		return ""
	}
	if _, err := os.Stat(vaultPath); err == nil {
		return "old"
	}
	if canAsk(k.g) {
		return "new"
	}
	return ""
}

// open opens the vault, or creates it with create, using the passphrase that is known or the one typed on the page.
func (k *vaultKey) open(cfg *core.Config, typed string, create bool) (*security.Vault, error) {
	g := k.g
	g.NonInteractive = true
	g.Passphrase = firstNonEmpty(k.known(), g.Passphrase)
	if k.asks(cfg.Storage.VaultPath) != "" {
		if g.Passphrase = strings.TrimSpace(typed); g.Passphrase == "" {
			return nil, &dashboard.CodedError{Code: dashboard.CodePassphrase, Err: security.ErrEmptyPassphrase}
		}
	}
	vault, passphrase, err := openVaultIfNeeded(g, cfg, create)
	if errors.Is(err, security.ErrVaultDecryptFailed) {
		return nil, &dashboard.CodedError{Code: dashboard.CodePassphrase, Err: err}
	}
	if errors.Is(err, errShortPassphrase) {
		return nil, &dashboard.CodedError{Code: dashboard.CodeTooShort, Err: err}
	}
	if err == nil && passphrase != "" {
		k.mu.Lock()
		k.passphrase = passphrase
		k.mu.Unlock()
	}
	return vault, err
}

// setupDesk is what the desks for servers, for Cloudflare and for trusted keys share: they write kyuu.yaml, and serve
// starts again.
type setupDesk struct {
	key     *vaultKey
	g       GlobalOptions
	cfg     *core.Config // of the running serve
	st      *store.Store
	load    func(GlobalOptions) (*core.Config, error)
	restart func(*serveConfig)
	changed func()
	say     func(string)

	mu sync.Mutex
}

func (d *setupDesk) restartWithConfig() error {
	cfg, err := d.load(d.g)
	if err != nil {
		return err
	}
	d.restart(&serveConfig{cfg: cfg, passphrase: firstNonEmpty(d.key.known(), d.g.Passphrase)})
	return nil
}

func (d *setupDesk) clearUnusedAuditState(ctx context.Context, cfg *core.Config) error {
	if hasAuditSources(cfg) {
		return nil
	}
	// No audit follows that would leave out the results of the last removed source.
	gone, err := d.st.FactTargets(ctx)
	if err == nil {
		err = errors.Join(d.st.SetUncovered(ctx, gone), d.st.ReplaceFailedSources(ctx, nil, nil))
	}
	return err
}

// serverDesk connects servers from the Web Console, see dashboard.ServerDesk. The person runs a script that logs in to
// the server with their own rights. KYUU never sees their password, and tries no login before the script is done: a
// server may shut out an address whose logins fail.
type serverDesk struct {
	*setupDesk
	pending *pendingServer
}

type pendingServer struct {
	dashboard.PendingServer
	done  string // the script writes the host keys of the server to this file at its end
	state string // the script empties this file when it begins, and writes into it when it fails, see connectFailure
	known bool   // kyuu.yaml has the server: its setup is repeated
	// With Block: the name of the key of the write channel in the vault, and the public half of it.
	ref, enforce string
}

func (p *pendingServer) is(t core.TargetConfig) bool {
	return t.Type == core.TargetTypeSSH && strings.EqualFold(t.Host, p.Host) && cmp.Or(t.SSHPort, 22) == p.Port
}

var (
	hostName  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	loginName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
)

func (d *serverDesk) ServerSetup() dashboard.ServerSetup {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := dashboard.ServerSetup{Passphrase: d.key.asks(d.cfg.Storage.VaultPath), Connected: []dashboard.ConnectedServer{}}
	for _, t := range d.cfg.Targets {
		if t.Type != core.TargetTypeSSH || isWindowsTarget(t) {
			continue
		}
		address := t.Host
		if port := cmp.Or(t.SSHPort, 22); port != 22 {
			address = net.JoinHostPort(t.Host, strconv.Itoa(port))
		}
		out.Connected = append(out.Connected, dashboard.ConnectedServer{ID: t.ID, Address: address})
	}
	if d.pending != nil {
		p := d.pending.PendingServer
		out.Pending = &p
	}
	return out
}

func (d *serverDesk) ConnectServer(_ context.Context, req dashboard.ServerRequest) error {
	p, err := readServerRequest(req)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg, _, err := initConfig(d.g.configFile())
	if err != nil {
		return err
	}
	target := core.TargetConfig{ID: "new", Type: core.TargetTypeSSH, Host: p.Host, SSHPort: p.Port}
	if i := slices.IndexFunc(cfg.Targets, p.is); i >= 0 {
		target, p.known = cfg.Targets[i], true
	}

	vault, err := d.key.open(&cfg, req.Passphrase, true)
	if err != nil {
		return err
	}
	key, err := loginKey(vault, cfg.Targets, target)
	if err != nil {
		return err
	}
	if err := vault.Save(); err != nil {
		return err
	}
	return d.prepare(&cfg, p, key, req.Lang)
}

// loginKey returns the key that KYUU checks target with, and stores a new one.
func loginKey(vault *security.Vault, configured []core.TargetConfig, target core.TargetConfig) (sshKey, error) {
	keys, err := planSSHKeys(vault, configured, []core.TargetConfig{target}, "", nil)
	if err != nil {
		return sshKey{}, err
	}
	_, err = storeSSHKey(vault, keys[target.ID])
	return keys[target.ID], err
}

// AllowBlocking prepares the write channel of a connected server. Its key is one of its own: whoever has the key of the
// checks can change nothing, and the key of one server opens no other. kyuu.yaml names it when the command is done.
func (d *serverDesk) AllowBlocking(_ context.Context, req dashboard.ServerRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg, err := core.LoadConfig(d.g.configFile())
	if err != nil {
		return err
	}
	i := slices.IndexFunc(cfg.Targets, func(t core.TargetConfig) bool {
		return t.ID == req.ID && t.Type == core.TargetTypeSSH && !isWindowsTarget(t)
	})
	if i < 0 {
		return &dashboard.CodedError{Code: dashboard.CodeNotServer, Err: fmt.Errorf("app: no server %q that can block", req.ID)}
	}
	target := cfg.Targets[i]
	req.Host, req.Port = net.JoinHostPort(target.Host, strconv.Itoa(cmp.Or(target.SSHPort, 22))), 0
	p, err := readServerRequest(req)
	if err != nil {
		return err
	}
	p.known, p.Block = true, target.ID
	vault, err := d.key.open(cfg, req.Passphrase, true)
	if err != nil {
		return err
	}
	key, err := loginKey(vault, cfg.Targets, target)
	if err != nil {
		return err
	}
	ref, blocks, err := blockingKey(vault, cfg.Targets, target)
	if err != nil {
		return err
	}
	if err := vault.Save(); err != nil {
		return err
	}
	p.ref, p.enforce = ref, blocks.authorizedKey()
	return d.prepare(cfg, p, key, req.Lang)
}

// blockingKey returns the key that KYUU blocks with on target, and its name in the vault: the one from before, or a new one.
func blockingKey(vault *security.Vault, configured []core.TargetConfig, target core.TargetConfig) (string, sshKey, error) {
	if ref := strings.TrimSpace(target.EnforceKeyVaultRef); vault.Has(ref) {
		key, err := storedSSHKey(vault, ref)
		return ref, key, err
	}
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, target.ID) + "_enforce_key"
	ref := name
	for n := 2; slices.ContainsFunc(configured, func(t core.TargetConfig) bool {
		return t.ID != target.ID && (t.EnforceKeyVaultRef == ref || t.PrivateKeyVaultRef == ref)
	}); n++ {
		ref = fmt.Sprintf("%s_%d", name, n)
	}
	if key, err := storedSSHKey(vault, ref); err == nil { // of an attempt that did not end
		return ref, key, nil
	}
	key, err := generateSSHKey()
	if err != nil {
		return "", sshKey{}, err
	}
	return ref, key, vault.Set(ref, key.pem)
}

// prepare writes the script of p.
func (d *serverDesk) prepare(cfg *core.Config, p *pendingServer, key sshKey, lang string) error {
	// The command also works in another directory.
	home, err := filepath.Abs(filepath.Dir(cfg.Storage.VaultPath))
	if err != nil {
		return err
	}
	scripts := filepath.Join(home, "scripts")
	if _, _, err := WriteTargetOnboardingScripts(scripts); err != nil {
		return err
	}
	// A script of an earlier attempt may still run. It goes on in its own file and ends without a result.
	script := filepath.Join(home, "connect.sh")
	old, _ := filepath.Glob(filepath.Join(home, "connect-*.done*"))
	for _, file := range append(old, script) {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	attempt, err := randomHexBytes(8)
	if err != nil {
		return err
	}
	p.done = filepath.Join(home, "connect-"+attempt+".done")
	p.state = p.done + ".state"
	p.Script = connectScript(p, key, scripts, lang)
	if err := os.WriteFile(script, []byte(p.Script), 0o700); err != nil {
		return err
	}
	p.Command = "sh " + shellArg(script)
	d.pending = p
	return nil
}

// readServerRequest checks what was typed into the form: it becomes part of a script. The address can hold the login and
// the port as well.
func readServerRequest(req dashboard.ServerRequest) (*pendingServer, error) {
	noAddress := func(err error) error { return &dashboard.CodedError{Code: dashboard.CodeNotServer, Err: err} }
	t, err := parseHostTargetSpec(req.Host)
	if err == nil && t.ID != "" {
		err = errors.New("app: the page names no servers")
	}
	if err != nil {
		return nil, noAddress(err)
	}
	p := &pendingServer{}
	p.Host, p.Port, p.Login = t.Host, t.SSHPort, firstNonEmpty(t.SSHUser, strings.TrimSpace(req.Login), "root")
	if req.Port != 0 && p.Port == 22 {
		p.Port = req.Port
	}
	if net.ParseIP(p.Host) == nil && !hostName.MatchString(p.Host) || !loginName.MatchString(p.Login) || p.Port < 1 || p.Port > 65535 {
		return nil, noAddress(errors.New("app: not the address of a server"))
	}
	if file := strings.TrimSpace(req.KeyFile); file != "" {
		file, err := filepath.Abs(collectors.ExpandHome(file))
		if err == nil {
			_, err = readFileLimit(file, 1)
		}
		if err != nil || strings.ContainsAny(file, "\r\n\x00") {
			return nil, &dashboard.CodedError{Code: dashboard.CodeNoKeyFile, Err: errors.New("app: the key file cannot be read")}
		}
		p.KeyFile = file
	}
	return p, nil
}

// What the script says: before the login, at its end, and when a step fails. The program ssh asks in English.
var connectCopy = map[string][3]string{
	"zh": {"正在登录 %s。问 yes/no 时输入 yes；要密码时输入这台服务器的密码，输入时屏幕不显示。", "接好了。回到 KYUU 的页面。", "没有接上，原因在上面，KYUU 的页面上写了怎么办。改好后再运行一次这条命令。"},
	"en": {"Logging in to %s. Answer yes to the question about the host. The password of the server stays hidden while you type.", "Connected. Go back to the page of KYUU.", "Not connected. The reason is above, and the page of KYUU says what to do. Run the command again after the fix."},
	"ko": {"%s에 로그인합니다. yes/no를 물으면 yes를 입력하세요. 서버 비밀번호는 입력해도 화면에 보이지 않습니다.", "연결했습니다. KYUU 페이지로 돌아가세요.", "연결하지 못했습니다. 원인은 위에 있고, 해결 방법은 KYUU 페이지에 있습니다. 고친 뒤 이 명령을 다시 실행하세요."},
	"ja": {"%s にログインします。yes/no を聞かれたら yes と入力します。サーバーのパスワードは、入力しても画面に表示されません。", "接続しました。KYUU のページに戻ってください。", "接続できませんでした。理由は上に、対処は KYUU のページに出ています。直してから、このコマンドをもう一度実行します。"},
}

// connectScript returns the script that sets up the server of p for key. All its steps share one login. The first step
// opens it and reads the host keys, which KYUU trusts because the person trusted this login.
func connectScript(p *pendingServer, key sshKey, scripts, lang string) string {
	say, ok := connectCopy[lang]
	if !ok {
		say = connectCopy["en"]
	}
	login, copyTo := p.Login+"@"+p.Host, p.Login+"@"+p.Host+":"
	if strings.Contains(p.Host, ":") {
		copyTo = p.Login + "@[" + p.Host + "]:"
	}
	sudo := "sudo "
	if p.Login == "root" {
		sudo = ""
	}
	with := `-o ControlPath="$link/ssh"`
	if p.KeyFile != "" {
		with += " -o IdentitiesOnly=yes -i " + shellArg(p.KeyFile)
	}
	adds, copies, setup := "", shellArg(filepath.Join(scripts, lookScriptName)), targetInitScriptName+" --pubkey "+shellArg(key.authorizedKey())
	if p.enforce != "" {
		adds = "\n# Also adds the account " + core.DefaultEnforceSSHUser + ". That one can only change firewall rules, through one script."
		copies += " " + shellArg(filepath.Join(scripts, enforceScriptName))
		setup += " --enforce --enforce-pubkey " + shellArg(p.enforce)
	}
	return fmt.Sprintf(`#!/bin/sh
# Made by KYUU. Adds the account %[1]s to the server. That account can only run the read-only collector.%[15]s
set -eu
umask 077
done=%[2]s
link=$(mktemp -d /tmp/kyuu.XXXXXX)
step=login
end() {
    status=$?
    if [ "$status" -ne 0 ]; then
        [ "$step" != login ] || wait
        # The page of KYUU says what to do about it.
        { echo "$step $status"; tail -c 2000 "$link/said" || true; } > "$done.why" 2>/dev/null && mv "$done.why" "$done.state" || true
        printf '\n%%s\n' %[4]s
    fi
    ssh -o ControlPath="$link/ssh" -O exit %[3]s 2>/dev/null || true
    rm -rf "$link" "$done.new"
}
trap end EXIT
trap 'exit 130' INT TERM HUP
: > "$done.state"
printf '%%s\n' %[5]s

# 1. Log in and read the identity of the server. What ssh says goes to the terminal, and into a file for end.
mkfifo "$link/words"
tee "$link/said" < "$link/words" >&2 &
ssh -p %[6]d %[7]s -o ControlMaster=yes -o ControlPersist=300 -o ConnectTimeout=20 %[3]s 'cat /etc/ssh/ssh_host_*_key.pub 2>/dev/null || true' 2> "$link/words" > "$done.new"
# 2. Copy the scripts to the server.
step=copy
scp -q -P %[6]d %[7]s %[8]s %[9]s %[13]s %[10]s
# 3. Run the first of them there. It adds the account. The copies then go.
step=setup
ssh -t -p %[6]d %[7]s %[3]s %[11]s
ssh -p %[6]d %[7]s %[3]s %[14]s || true

mv "$done.new" "$done"
printf '\n%%s\n' %[12]s
`,
		collectors.DefaultSSHCollectorUser, shellArg(p.done), shellArg(login), shellArg(say[2]), shellArg(fmt.Sprintf(say[0], login)),
		p.Port, with, shellArg(filepath.Join(scripts, targetInitScriptName)), shellArg(filepath.Join(scripts, collectScriptName)), shellArg(copyTo),
		shellArg(sudo+"sh "+setup), shellArg(say[1]), copies, shellArg("rm -f "+strings.Join([]string{targetInitScriptName, collectScriptName, lookScriptName, enforceScriptName}, " ")), adds)
}

// connectFailure says why the script of connectScript failed: "" while it runs, or a name for which servers.js has copy.
// state is what the script left: the step, its exit status, and in the next lines what ssh said.
func connectFailure(state, login string) string {
	first, said, _ := strings.Cut(state, "\n")
	step, status, ok := strings.Cut(first, " ")
	switch {
	case !ok:
		return ""
	case status == "130":
		return "stopped"
	case step == "copy":
		return "copy"
	case step == "setup" && login != "root" && (status == "1" || status == "127"):
		return "sudo"
	case step == "setup":
		return "setup"
	case strings.Contains(said, "IDENTIFICATION HAS CHANGED"):
		return "host_key_changed"
	case strings.Contains(said, "Host key verification failed"):
		return "host_key"
	case strings.Contains(said, "Permission denied"), strings.Contains(said, "Too many authentication failures"):
		return "login"
	}
	return firstNonEmpty(wording.Unreached(said), "other")
}

// watch adds the pending server once its script is done.
func (d *serverDesk) watch(ctx context.Context) {
	tick := time.NewTicker(setupPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		d.mu.Lock()
		if p := d.pending; p != nil {
			if hostKeys, err := os.ReadFile(p.done); err == nil {
				if err := d.add(ctx, p, hostKeys); err != nil {
					d.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
					p.Failed = true
				} else {
					d.pending = nil
				}
				_, _ = os.Remove(p.done), os.Remove(p.state) // a second run of the script tries again
				d.changed()
			} else if state, err := readFileLimit(p.state, 4096); err == nil {
				why := connectFailure(string(state), p.Login)
				if why != "" {
					_ = os.Remove(p.state)
				}
				if why != p.Why || p.Failed {
					p.Why, p.Failed = why, false
					d.changed()
				}
			}
		}
		d.mu.Unlock()
	}
}

func (d *serverDesk) add(ctx context.Context, p *pendingServer, hostKeys []byte) error {
	addr := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	if err := recordHostKeys(resolveKnownHostsPath(""), addr, hostKeys); err != nil {
		return err
	}
	// The server took the login, so the key that the person named is theirs.
	var own []string
	if fingerprint := loginKeyFingerprint(p.KeyFile); fingerprint != "" {
		own = append(own, fingerprint)
	}
	if p.known {
		if err := d.trust(own...); err != nil {
			return err
		}
		if p.Block != "" {
			if err := d.mayBlock(p); err != nil {
				return err
			}
		}
		return d.restartWithConfig()
	}
	g := d.g
	g.Passphrase, g.NonInteractive, g.Stdout = d.key.known(), true, io.Discard
	g.NoLLM = false // it is an option of this process, and kyuu.yaml keeps its own
	if _, err := RunInit(ctx, g, InitOptions{NonInteractive: true, Hosts: []string{collectors.DefaultSSHCollectorUser + "@" + addr}, TrustedKeys: own}); err != nil {
		return err
	}
	return d.restartWithConfig()
}

// mayBlock names the key of the write channel in kyuu.yaml.
func (d *serverDesk) mayBlock(p *pendingServer) error {
	file := d.g.configFile()
	cfg, err := core.LoadConfig(file)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(cfg.Targets, func(t core.TargetConfig) bool { return t.ID == p.Block && p.is(t) })
	if i < 0 {
		return fmt.Errorf("app: %s is no longer in kyuu.yaml", p.Block)
	}
	cfg.Targets[i].EnforceKeyVaultRef, cfg.Targets[i].EnforceSSHUser = p.ref, "" // the script adds the usual account
	return core.SaveConfig(file, cfg)
}

// recordHostKeys adds the host keys of addr to the known_hosts file at path, unless the file has one for it. A key that
// differs from the recorded one stays out: the audit reports that.
func recordHostKeys(path, addr string, hostKeys []byte) error {
	known, err := collectors.LoadKnownHosts(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if known != nil && len(known.HostKeyAlgorithms(addr, nil)) > 0 {
		return nil
	}
	var lines strings.Builder
	for line := range strings.Lines(string(hostKeys)) {
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
			lines.WriteString(knownhosts.Line([]string{addr}, key) + "\n")
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	text := lines.String()
	last := make([]byte, 1)
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		if _, err := f.ReadAt(last, info.Size()-1); err == nil && last[0] != '\n' {
			text = "\n" + text
		}
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

func (d *serverDesk) MoveServer(_ context.Context, req dashboard.ServerMove) error {
	p, err := readServerRequest(dashboard.ServerRequest{Host: req.Host, Port: req.Port})
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	file := d.g.configFile()
	cfg, err := core.LoadConfig(file)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(cfg.Targets, func(t core.TargetConfig) bool { return t.Type == core.TargetTypeSSH && t.ID == req.ID })
	if at < 0 {
		return fmt.Errorf("app: no server %q", req.ID)
	}
	t := &cfg.Targets[at]
	if p.is(*t) {
		return nil
	}
	if slices.ContainsFunc(cfg.Targets, p.is) {
		return &dashboard.CodedError{Code: dashboard.CodeSameHost, Err: errors.New("app: another server has this address")}
	}
	from, to := net.JoinHostPort(t.Host, strconv.Itoa(cmp.Or(t.SSHPort, 22))), net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	if err := carryHostKeys(resolveKnownHostsPath(t.KnownHostsPath), from, to); err != nil {
		return err
	}
	if t.PublicIP == t.Host {
		if t.PublicIP = ""; net.ParseIP(p.Host) != nil {
			t.PublicIP = p.Host
		}
	}
	t.Host, t.SSHPort = p.Host, p.Port
	if err := core.SaveConfig(file, cfg); err != nil {
		return err
	}
	return d.restartWithConfig()
}

// carryHostKeys has KYUU expect at the address to the identity that the known_hosts file at path has for from. The next
// login fails when another server answers there.
func carryHostKeys(path, from, to string) error {
	known, err := collectors.LoadKnownHosts(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // the audit asks for the identity
	}
	if err != nil {
		return err
	}
	var lines []byte
	expected := map[string]bool{}
	for _, key := range known.Keys(from) {
		expected[string(key.Marshal())] = true
		lines = append(lines, ssh.MarshalAuthorizedKey(key)...)
	}
	there := known.Keys(to)
	if len(expected) > 0 && len(there) > 0 && !slices.ContainsFunc(there, func(k ssh.PublicKey) bool { return expected[string(k.Marshal())] }) {
		return &dashboard.CodedError{Code: dashboard.CodeOtherHost, Err: fmt.Errorf("app: %s is another server in %s", to, path)}
	}
	if len(lines) == 0 {
		return nil
	}
	return recordHostKeys(path, to, lines)
}

func (d *serverDesk) RemoveServer(ctx context.Context, id, lang string) (dashboard.ServerCleanup, error) {
	var cleanup dashboard.ServerCleanup
	open, err := d.st.ListEnforcementRecords(ctx, core.EnforcementFilter{})
	if err != nil {
		return cleanup, err
	}
	if slices.ContainsFunc(open, func(r core.EnforcementRecord) bool { return r.TargetID == id && r.Open() }) {
		return cleanup, &dashboard.CodedError{Code: dashboard.CodeHasBlocks, Err: fmt.Errorf("app: KYUU still blocks something on %s", id)}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	file := d.g.configFile()
	cfg, err := core.LoadConfig(file)
	if err != nil {
		return cleanup, err
	}
	at := slices.IndexFunc(cfg.Targets, func(t core.TargetConfig) bool { return t.Type == core.TargetTypeSSH && t.ID == id })
	if at < 0 {
		return cleanup, fmt.Errorf("app: no server %q", id)
	}
	if !isWindowsTarget(cfg.Targets[at]) {
		if cleanup, err = writeCleanup(cfg, cfg.Targets[at], lang); err != nil {
			return cleanup, err
		}
	}
	cfg.Targets = slices.Delete(cfg.Targets, at, at+1)
	if err := core.SaveConfig(file, cfg); err != nil {
		return cleanup, err
	}
	if err := d.clearUnusedAuditState(ctx, cfg); err != nil {
		return cleanup, err
	}
	return cleanup, d.restartWithConfig()
}

// What the script of a removal asks and says: the account, the key file, a wrong account, its end, and a failure.
var cleanupCopy = map[string][5]string{
	"zh": {"用哪个账号登录 %s？直接回车就是 root：", "你的密钥文件（用密码登录就直接回车）：", "账号名不对。", "清干净了，服务器上不再有 KYUU 的东西。", "没有清完，原因在上面。改好后再运行一次这条命令。"},
	"en": {"Log in to %s as (Enter for root):", "Your key file (Enter if you use a password):", "This is not the name of an account.", "Done. Nothing of KYUU is left on the server.", "Not finished. The reason is above. Run the command again after the fix."},
	"ko": {"%s에 로그인할 계정 (Enter를 누르면 root):", "내 키 파일 (비밀번호로 로그인하면 Enter):", "계정 이름이 아닙니다.", "정리했습니다. 서버에 KYUU가 남긴 것이 없습니다.", "정리를 마치지 못했습니다. 원인은 위에 있습니다. 고친 뒤 이 명령을 다시 실행하세요."},
	"ja": {"%s にログインするアカウント（Enter だけで root）:", "自分の鍵ファイル（パスワードでログインするなら Enter）:", "アカウント名ではありません。", "片付きました。サーバーに KYUU のものは残っていません。", "片付けが終わっていません。理由は上に出ています。直してから、このコマンドをもう一度実行します。"},
}

// writeCleanup writes the script that takes off a server what KYUU put on it, and returns the command that runs it. The
// Mac app opens connect.sh in a terminal, so that one leads there as well.
func writeCleanup(cfg *core.Config, t core.TargetConfig, lang string) (dashboard.ServerCleanup, error) {
	home, err := filepath.Abs(filepath.Dir(cfg.Storage.VaultPath))
	if err != nil {
		return dashboard.ServerCleanup{}, err
	}
	name := strings.Map(func(r rune) rune {
		if r < 0x80 && (r == '-' || r == '.' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return r
		}
		return '_'
	}, t.ID)
	file := filepath.Join(home, "remove-"+name+".sh")
	command := "sh " + shellArg(file)
	if err := os.WriteFile(file, []byte(cleanupScript(t, lang)), 0o700); err != nil {
		return dashboard.ServerCleanup{}, err
	}
	err = os.WriteFile(filepath.Join(home, "connect.sh"), []byte("#!/bin/sh\nexec "+command+"\n"), 0o700)
	return dashboard.ServerCleanup{Command: command, Script: scripts.TargetRemove}, err
}

// cleanupScript logs in to t with the rights of the person, whom KYUU does not know, and runs kyuu-target-remove.sh there.
func cleanupScript(t core.TargetConfig, lang string) string {
	say, ok := cleanupCopy[lang]
	if !ok {
		say = cleanupCopy["en"]
	}
	return fmt.Sprintf(`#!/bin/sh
# Made by KYUU. Logs in to the server with your own account, and takes off what KYUU put on it.
set -eu
printf '%%s ' %[1]s
read -r login || true
login=${login:-root}
case "$login" in
    -* | *[!A-Za-z0-9_.-]*)
        printf '%%s\n' %[3]s >&2
        exit 2
        ;;
esac
printf '%%s ' %[2]s
read key || true # a file that is dragged into the terminal comes with backslashes
set -- -t -p %[6]d
case "$key" in
    '') ;;
    '~/'*) set -- "$@" -o IdentitiesOnly=yes -i "$HOME/${key#??}" ;;
    *) set -- "$@" -o IdentitiesOnly=yes -i "$key" ;;
esac
sudo='sudo '
[ "$login" != root ] || sudo=
if ssh "$@" "$login"@%[7]s "$sudo"%[8]s; then
    printf '\n%%s\n' %[4]s
else
    printf '\n%%s\n' %[5]s
    exit 1
fi
`, shellArg(fmt.Sprintf(say[0], t.Host)), shellArg(say[1]), shellArg(say[2]), shellArg(say[3]), shellArg(say[4]),
		cmp.Or(t.SSHPort, 22), shellArg(t.Host), shellArg("sh -c "+shellArg(scripts.TargetRemove)))
}

// isSample reports whether cfg is that of kyuu demo. Its servers are files that come with KYUU.
func isSample(cfg *core.Config) bool {
	return len(cfg.Targets) > 0 && !slices.ContainsFunc(cfg.Targets, func(t core.TargetConfig) bool {
		return t.Type != core.TargetTypeFixture || !strings.HasSuffix(path.Dir(filepath.ToSlash(t.FixturePath)), "demo/fixtures")
	})
}
