package app

import (
	"cmp"
	"context"
	"encoding/json"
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
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/remediation"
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
	enforcer *containment.Enforcer
	pending  *pendingServer

	decoys *pendingDecoys
	placed func() // tells loginWatch of a server with new scripts
	bring  *pendingBring

	terminal *moveTerminal // set while kyuu move runs, and not kyuu serve

	waysAt   time.Time // of what waysNow keeps
	wayList  []dashboard.DecoyWay
	wayHosts map[string]*remediation.Host
}

// pendingServer waits for its command, also when kyuu serve starts again meanwhile: a file keeps it, without any secret.
type pendingServer struct {
	dashboard.PendingServer
	Since   time.Time `json:"since"`
	Attempt string    `json:"attempt"`       // is in the names of done and state
	Ref     string    `json:"ref,omitempty"` // with Block: the name of the key of the write channel in the vault

	enforce string // the public half of that key
	done    string // the script writes the host keys of the server to this file at its end
	state   string // the script empties this file when it begins, and writes into it when it fails, see connectFailure
}

// pendingFor is how long KYUU waits for the person to run the command.
const pendingFor = 7 * 24 * time.Hour

func (p *pendingServer) is(t core.TargetConfig) bool {
	return t.Type == core.TargetTypeSSH && strings.EqualFold(t.Host, p.Host) && cmp.Or(t.SSHPort, 22) == p.Port
}

var (
	hostName  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	loginName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
	attemptID = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func (d *serverDesk) ServerSetup() dashboard.ServerSetup {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := dashboard.ServerSetup{Passphrase: d.key.asks(d.cfg.Storage.VaultPath), Connected: []dashboard.ConnectedServer{}, Ways: []dashboard.DecoyWay{}}
	for _, t := range d.cfg.Targets {
		if t.Type == core.TargetTypeLocal && isHere(t.LocalRoot) {
			out.Here = append(out.Here, t.ID)
		}
		if t.Type != core.TargetTypeSSH || isWindowsTarget(t) {
			continue
		}
		out.Connected = append(out.Connected, dashboard.ConnectedServer{ID: t.ID, Address: shownAddress(t.Host, t.SSHPort)})
	}
	if d.pending != nil {
		p := d.pending.PendingServer
		out.Pending = &p
	}
	if ways, _, err := d.waysNow(context.Background()); err == nil {
		out.Ways = slices.Clone(ways)
	}
	if d.decoys != nil && !(d.decoys.Finished && d.g.nowUTC().Sub(d.decoys.Ended) > decoysShown) {
		p := d.decoys.PendingDecoys
		p.Servers = slices.Clone(p.Servers)
		out.Decoys = &p
	}
	if d.bring != nil && !d.bring.past(d.g.nowUTC()) {
		p := d.bring.PendingBring
		p.Servers = slices.Clone(p.Servers)
		out.Bring = &p
	}
	out.Fail2ban, out.Never = d.fail2ban(context.Background())
	return out
}

// shownAddress names the port only when it is not the usual one.
func shownAddress(host string, port int) string {
	if port = cmp.Or(port, 22); port != 22 {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return host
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
		target = cfg.Targets[i]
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
	return d.prepare(p, key, req.Lang)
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
	p.Block = target.ID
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
	p.Ref, p.enforce = ref, blocks.authorizedKey()
	return d.prepare(p, key, req.Lang)
}

// blockingKey returns the key that KYUU blocks with on target, and its name in the vault: the one from before, or a new one.
func blockingKey(vault *security.Vault, configured []core.TargetConfig, target core.TargetConfig) (string, sshKey, error) {
	if ref := strings.TrimSpace(target.EnforceKeyVaultRef); vault.Has(ref) {
		key, err := storedSSHKey(vault, ref)
		return ref, key, err
	}
	name := enforceKeyName(target.ID)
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

// enforceKeyName is the usual name in the vault of the key that KYUU blocks with on the server id.
func enforceKeyName(id string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, id) + "_enforce_key"
}

// home is the directory of the scripts that a person runs. Their commands also work in another directory.
func (d *serverDesk) home() (string, error) {
	if d.terminal != nil {
		return d.terminal.dir, nil
	}
	return filepath.Abs(filepath.Dir(d.cfg.Storage.VaultPath))
}

// place fills in what follows from the directory and the attempt.
func (p *pendingServer) place(home string) {
	p.done = filepath.Join(home, "connect-"+p.Attempt+".done")
	p.state = p.done + ".state"
	p.Command = "sh " + shellArg(filepath.Join(home, connectScriptName))
}

const (
	connectScriptName = "connect.sh"
	pendingFileName   = "connect.json"
)

// setupName is the name of what a command for servers works with. It has the attempt.
var setupName = regexp.MustCompile(`^(?:connect-([0-9a-f]{16})\.done(?:\.(?:new|why|state))?|(?:decoys|bring)-([0-9a-f]{16}))$`)

// setupFiles lists the files of the commands for servers by their attempt.
func setupFiles(home string) map[string][]string {
	out := map[string][]string{}
	entries, _ := os.ReadDir(home)
	for _, e := range entries {
		if m := setupName.FindStringSubmatch(e.Name()); m != nil {
			out[m[1]+m[2]] = append(out[m[1]+m[2]], filepath.Join(home, e.Name()))
		}
	}
	return out
}

// unused lists what commands left behind before a time. The files of a command that KYUU waits for, or that the page
// offers to run again, are not among them.
func (d *serverDesk) unused(before time.Time) (out []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	home, err := d.home()
	if err != nil {
		return nil
	}
	for attempt, paths := range setupFiles(home) {
		if d.pending != nil && d.pending.Attempt == attempt || d.decoys != nil && d.decoys.Attempt == attempt || d.bring != nil && d.bring.Attempt == attempt {
			continue
		}
		for _, path := range paths {
			if info, err := os.Lstat(path); err == nil && info.ModTime().Before(before) {
				out = append(out, path)
			}
		}
	}
	return out
}

// keep stores the pending server for the next start of kyuu serve.
func (d *serverDesk) keep() error {
	home, err := d.home()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(d.pending)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(home, pendingFileName), raw, 0o600)
}

// drop ends the wait. The command goes too, because nobody would hear of what it does.
func (d *serverDesk) drop() {
	if p := d.pending; p != nil {
		_, _ = os.Remove(p.done), os.Remove(p.state)
	}
	d.pending = nil
	if home, err := d.home(); err == nil {
		_, _ = os.Remove(filepath.Join(home, pendingFileName)), os.Remove(filepath.Join(home, connectScriptName))
	}
}

// resume goes on with the server that an earlier run of kyuu serve waited for. A file that makes no sense goes.
func (d *serverDesk) resume() {
	home, err := d.home()
	if err != nil {
		return
	}
	raw, err := readFileLimit(filepath.Join(home, pendingFileName), 64<<10)
	if err != nil {
		return
	}
	p, was := &pendingServer{}, ""
	err = json.Unmarshal(raw, p)
	if err == nil && attemptID.MatchString(p.Attempt) && loginName.MatchString(p.Login) && p.Host != "" && p.Port > 0 {
		was = p.Command
		p.place(home)
	}
	d.pending = p
	if _, err := os.Stat(filepath.Join(home, connectScriptName)); err != nil || was == "" || was != p.Command {
		d.drop()
	}
}

// prepare writes the script of p.
func (d *serverDesk) prepare(p *pendingServer, key sshKey, lang string) error {
	home, err := d.home()
	if err != nil {
		return err
	}
	scripts := filepath.Join(home, "scripts")
	if _, _, err := WriteTargetOnboardingScripts(scripts); err != nil {
		return err
	}
	// A script of an earlier attempt may still run. It goes on in its own file and ends without a result.
	script := filepath.Join(home, connectScriptName)
	old, _ := filepath.Glob(filepath.Join(home, "connect-*.done*"))
	for _, file := range append(old, script) {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if p.Attempt, err = randomHexBytes(8); err != nil {
		return err
	}
	p.Since = d.g.nowUTC()
	p.place(home)
	p.Script = connectScript(p, key, scripts, lang)
	if err := os.WriteFile(script, []byte(p.Script), 0o700); err != nil {
		return err
	}
	d.pending = p
	return d.keep()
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

// connectScript returns the script that sets up the server of p for key.
func connectScript(p *pendingServer, key sshKey, scripts, lang string) string {
	say, ok := connectCopy[lang]
	if !ok {
		say = connectCopy["en"]
	}
	login := p.Login + "@" + p.Host
	c := setupScript{
		does: "Adds the account " + collectors.DefaultSSHCollectorUser + " to the server. That account can only run the read-only collector.",
		host: p.Host, port: p.Port, login: p.Login, keyFile: p.KeyFile, done: p.done,
		begin: fmt.Sprintf(say[0], login), end: say[1], fail: say[2],
		files: []string{filepath.Join(scripts, lookScriptName)},
		run:   "sh " + targetInitScriptName + " --pubkey " + shellArg(key.authorizedKey()),
	}
	if p.enforce != "" {
		c.does += "\n# Also adds the account " + core.DefaultEnforceSSHUser + ". That one can only change firewall rules, through one script."
		c.files = append(c.files, filepath.Join(scripts, enforceScriptName))
		c.run += " --enforce --enforce-pubkey " + shellArg(p.enforce)
	}
	if p.Login != "root" {
		// The status 1 is then that of sudo, see connectFailure.
		c.run = "sudo sh -c " + shellArg(c.run+" || exit 3")
	}
	return c.text(scripts)
}

// setupScript runs kyuu-target-init.sh on a server with the rights of the person.
type setupScript struct {
	does             string // for whoever reads the script
	alias            string // the name of the server in the SSH settings of the person. These then say how to get there
	host             string
	port             int
	login, keyFile   string
	done             string // see pendingServer.done
	begin, end, fail string // what it says
	files            []string
	only             []string // in place of files and of kyuu-target-init.sh
	run              string   // on the server
	tidy             string   // what else it does after a failure
	stays            string   // what it says in place of end when an old file is still there, see kyuu-target-init.sh
}

// text returns the script. All its steps share one login. The first step opens it and reads the host keys, which KYUU
// trusts because the person trusted this login.
func (c setupScript) text(scripts string) string {
	login, copyTo, port := c.login+"@"+c.host, c.login+"@"+c.host+":", strconv.Itoa(c.port)
	if strings.Contains(c.host, ":") {
		copyTo = c.login + "@[" + c.host + "]:"
	}
	sshPort, scpPort := "-p "+port, "-P "+port
	if c.alias != "" {
		login, copyTo, sshPort, scpPort = c.alias, c.alias+":", "-T", "-q"
	}
	files, run := "", shellArg(c.run)
	last := `mv "$done.new" "$done"
printf '\n%s\n' ` + shellArg(c.end)
	if c.stays != "" {
		run += ` || { status=$?; [ "$status" -eq 6 ] || exit "$status"; stays=1; }`
		last = `trap '' INT TERM HUP # it is done, so nothing may say otherwise now
[ -z "${stays:-}" ] || echo ` + staysMark + ` > "$done.new"
mv "$done.new" "$done"
if [ -z "${stays:-}" ]; then printf '\n%s\n' ` + shellArg(c.end) + `; else printf '\n%s\n' ` + shellArg(c.stays) + `; fi`
	}
	copied := c.only
	if copied == nil {
		copied = append([]string{filepath.Join(scripts, targetInitScriptName), filepath.Join(scripts, collectScriptName)}, c.files...)
	}
	for _, file := range copied {
		files += shellArg(file) + " "
	}
	return fmt.Sprintf(`#!/bin/sh
# Made by KYUU. %[1]s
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
%[13]s    fi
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
ssh %[6]s %[7]s -o ControlMaster=yes -o ControlPersist=300 -o ConnectTimeout=20 %[3]s 'cat /etc/ssh/ssh_host_*_key.pub 2>/dev/null || true' 2> "$link/words" > "$done.new"
# 2. Copy the scripts to the server.
step=copy
scp -q %[14]s %[7]s %[8]s%[9]s
# 3. Run the first of them there. It adds the account. The copies then go.
step=setup
ssh %[6]s -t %[7]s %[3]s %[10]s
ssh %[6]s %[7]s %[3]s %[12]s || true

%[11]s
`,
		c.does, shellArg(c.done), shellArg(login), shellArg(c.fail), shellArg(c.begin),
		sshPort, c.with(), files, shellArg(copyTo), run, last, shellArg(c.removal()), c.tidy, scpPort)
}

// with returns the options with which ssh shares the login.
func (c setupScript) with() string {
	with := `-o ControlPath="$link/ssh"`
	if c.alias != "" {
		with += " -o RemoteCommand=none -o ClearAllForwardings=yes"
	}
	if c.keyFile != "" {
		with += " -o IdentitiesOnly=yes -i " + shellArg(c.keyFile)
	}
	return with
}

// removal returns the command that takes the copies off the server.
func (c setupScript) removal() string {
	copies := []string{targetInitScriptName, collectScriptName, lookScriptName, enforceScriptName, fileListName}
	for _, file := range append(slices.Clone(c.files), c.only...) {
		copies = appendUniqueString(copies, filepath.Base(file))
	}
	return "rm -f " + strings.Join(copies, " ")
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
		if d.pending != nil && ctx.Err() == nil {
			d.look(ctx)
		}
		if d.decoys != nil && ctx.Err() == nil {
			d.lookDecoys(ctx)
		}
		if d.bring != nil && ctx.Err() == nil {
			d.lookBring(ctx)
		}
		d.mu.Unlock()
	}
}

// look sees how far the script of the pending server is.
func (d *serverDesk) look(ctx context.Context) {
	p := d.pending
	if hostKeys, err := os.ReadFile(p.done); err == nil {
		if d.key.asks(d.cfg.Storage.VaultPath) == "old" {
			return // kyuu serve starts again with the passphrase
		}
		if err = d.add(ctx, p, hostKeys); err == nil {
			d.keepWay(ctx, p)
			d.drop() // before the next start, which would wait for it again
			err = d.restartWithConfig()
		} else {
			if ctx.Err() != nil {
				return // the next start adds it
			}
			_, _ = os.Remove(p.done), os.Remove(p.state) // a second run of the script tries again
			p.Failed = true
			_ = d.keep()
		}
		if err != nil {
			d.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
		}
		d.changed()
		return
	}
	if state, err := readFileLimit(p.state, 4096); err == nil {
		why := connectFailure(string(state), p.Login)
		if why != "" {
			_ = os.Remove(p.state)
		}
		if why != p.Why || p.Failed {
			p.Why, p.Failed = why, false
			_ = d.keep()
			d.changed()
		}
		return
	}
	if d.g.nowUTC().Sub(p.Since) > pendingFor {
		d.drop()
		d.changed()
	}
}

// add writes the pending server into kyuu.yaml, or what its script changed about a server that is there.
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
	cfg, _, err := initConfig(d.g.configFile())
	if err != nil {
		return err
	}
	if p.Block != "" || slices.ContainsFunc(cfg.Targets, p.is) {
		if err := d.trust(own...); err != nil || p.Block == "" {
			return err
		}
		return d.mayBlock(ctx, p)
	}
	g := d.g
	g.Passphrase, g.NonInteractive, g.Stdout = firstNonEmpty(d.key.known(), g.Passphrase), true, io.Discard
	g.NoLLM = false // it is an option of this process, and kyuu.yaml keeps its own
	_, err = RunInit(ctx, g, InitOptions{NonInteractive: true, Hosts: []string{collectors.DefaultSSHCollectorUser + "@" + addr}, TrustedKeys: own})
	return err
}

// keepWay remembers how the person logged in, for the next time that they have to, and that the server has the script that
// says who tried to log in.
func (d *serverDesk) keepWay(ctx context.Context, p *pendingServer) {
	cfg, err := core.LoadConfig(d.g.configFile())
	if err != nil {
		return
	}
	if i := slices.IndexFunc(cfg.Targets, p.is); i >= 0 {
		_ = errors.Join(d.st.SaveLoginWay(ctx, cfg.Targets[i].ID, p.Login, p.KeyFile), d.st.WatchLogins(ctx, cfg.Targets[i].ID))
		d.waysAt = time.Time{}
	}
}

// mayBlock names the key of the write channel in kyuu.yaml.
func (d *serverDesk) mayBlock(ctx context.Context, p *pendingServer) error {
	file := d.g.configFile()
	cfg, err := core.LoadConfig(file)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(cfg.Targets, func(t core.TargetConfig) bool { return t.ID == p.Block && p.is(t) })
	if i < 0 {
		return fmt.Errorf("app: %s is no longer in kyuu.yaml", p.Block)
	}
	// The page is not to judge the new channel by the last look through the old one.
	if err := d.enforcer.ForgetCheck(ctx, p.Block); err != nil {
		return err
	}
	cfg.Targets[i].EnforceKeyVaultRef, cfg.Targets[i].EnforceSSHUser = p.Ref, "" // the script adds the usual account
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

func (d *serverDesk) MoveServer(ctx context.Context, req dashboard.ServerMove) error {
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
	named := shownAddress(decoyAddress(*t), t.SSHPort)
	if t.PublicIP == t.Host {
		if t.PublicIP = ""; net.ParseIP(p.Host) != nil {
			t.PublicIP = p.Host
		}
	}
	if err := d.dropAbout(ctx, *t); err != nil {
		return err
	}
	t.Host, t.SSHPort = p.Host, p.Port
	if err := core.SaveConfig(file, cfg); err != nil {
		return err
	}
	if named != shownAddress(decoyAddress(*t), t.SSHPort) {
		// The decoys still say the old address, where another server may answer one day.
		if err := d.st.RepointLoginDecoys(ctx, t.ID, named); err != nil {
			return err
		}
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

// dropAbout ends the wait for a command about t, which is about to get another address or to go.
func (d *serverDesk) dropAbout(ctx context.Context, t core.TargetConfig) error {
	if d.pending != nil && (d.pending.Block == t.ID || d.pending.is(t)) {
		d.drop()
	}
	if p := d.bring; p != nil && !p.complete() && slices.ContainsFunc(p.Jobs, func(j bringJob) bool { return j.is(t) }) {
		d.dropBring()
	}
	if d.decoys == nil {
		return nil
	}
	d.lookDecoys(ctx)
	if d.decoys != nil && !d.decoys.complete() && slices.ContainsFunc(d.decoys.Servers, func(s dashboard.DecoyStep) bool { return s.ID == t.ID }) {
		return d.dropDecoys(ctx)
	}
	return nil
}

func (d *serverDesk) RemoveServer(ctx context.Context, req dashboard.ServerRemoval) (cleanup dashboard.ServerCleanup, err error) {
	return cleanup, d.forget(ctx, []dashboard.ServerRemoval{req}, func(cfg *core.Config, gone []leaving) error {
		if isWindowsTarget(gone[0].target) {
			return nil
		}
		cleanup, err = writeCleanup(cfg, gone[0].target, gone[0].way, removeDecoys(gone[0].decoys), req.Lang)
		return err
	})
}

// leaving is a server that KYUU is about to forget.
type leaving struct {
	target core.TargetConfig
	way    dashboard.DecoyLogin // how the person logs in there, as far as KYUU knows
	decoys []core.LoginDecoy
}

// forget removes servers from kyuu.yaml. write writes the commands that take KYUU off them.
func (d *serverDesk) forget(ctx context.Context, reqs []dashboard.ServerRemoval, write func(*core.Config, []leaving) error) error {
	file := d.g.configFile()
	find := func() (cfg *core.Config, at []int, err error) {
		if cfg, err = core.LoadConfig(file); err != nil {
			return nil, nil, err
		}
		for _, req := range reqs {
			i := slices.IndexFunc(cfg.Targets, func(t core.TargetConfig) bool { return t.Type == core.TargetTypeSSH && t.ID == req.ID })
			if i < 0 {
				return nil, nil, fmt.Errorf("app: no server %q", req.ID)
			}
			at = append(at, i)
		}
		return cfg, at, nil
	}
	if _, _, err := find(); err != nil {
		return err
	}
	// Without the lock: the server may take a while to answer, and the page needs the lock.
	for _, req := range reqs {
		if err := d.leave(ctx, req); err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg, at, err := find()
	if err != nil {
		return err
	}
	all, err := d.st.LoginDecoys(ctx)
	if err != nil {
		return err
	}
	ways, _, err := d.waysNow(ctx)
	if err != nil {
		return err
	}
	var gone []leaving
	for _, i := range at {
		t := cfg.Targets[i]
		if err := d.dropAbout(ctx, t); err != nil {
			return err
		}
		l := leaving{target: t, way: dashboard.DecoyLogin{Login: "root"}, decoys: decoysOn(all, t.ID, d.g.nowUTC())}
		if i := slices.IndexFunc(ways, func(w dashboard.DecoyWay) bool { return w.ID == t.ID && w.Sure }); i >= 0 {
			l.way = ways[i].DecoyLogin
		}
		gone = append(gone, l)
	}
	if err := write(cfg, gone); err != nil {
		return err
	}
	cfg.Targets = slices.DeleteFunc(cfg.Targets, func(t core.TargetConfig) bool {
		return slices.ContainsFunc(gone, func(l leaving) bool { return l.target.ID == t.ID })
	})
	if err := core.SaveConfig(file, cfg); err != nil {
		return err
	}
	for _, l := range gone {
		if err := d.forgetDecoys(ctx, l.target.ID, l.decoys); err != nil {
			return err
		}
	}
	if err := d.clearUnusedAuditState(ctx, cfg); err != nil {
		return err
	}
	return d.restartWithConfig()
}

// leave ends what KYUU does on a server that is to be removed. While the server answers, the person undoes the blocks first.
func (d *serverDesk) leave(ctx context.Context, req dashboard.ServerRemoval) error {
	recs, err := d.st.ListEnforcementRecords(ctx, core.EnforcementFilter{})
	if err != nil {
		return err
	}
	now := d.g.nowUTC()
	blocks := slices.ContainsFunc(recs, func(r core.EnforcementRecord) bool {
		// The server ends a block by itself when its time is over.
		return r.TargetID == req.ID && r.Open() && (r.ExpiresAt == nil || now.Before(*r.ExpiresAt))
	})
	locked := d.key.asks(d.cfg.Storage.VaultPath) != "" // then KYUU cannot tell whether the server answers
	if !blocks || req.Anyway && !locked {
		if err := d.enforcer.Leave(ctx, req.ID, d.actor()); err != nil {
			return &dashboard.CodedError{Code: dashboard.CodeHasBlocks, Err: err}
		}
		return nil
	}
	checks, err := d.enforcer.Checks(ctx)
	if err != nil {
		return err
	}
	code := dashboard.CodeHasBlocks
	i := slices.IndexFunc(checks, func(ck core.ServerCheck) bool { return ck.Server == req.ID })
	if !locked {
		noAnswer, noFirewall := i < 0, false
		if i >= 0 {
			noAnswer, noFirewall = containment.CannotUndo(checks[i])
		}
		switch {
		case noAnswer:
			code = dashboard.CodeBlocksStay
		case noFirewall:
			code = dashboard.CodeNoFirewall
		}
	}
	return &dashboard.CodedError{Code: code, Err: fmt.Errorf("app: KYUU still blocks something on %s", req.ID)}
}

// What the script of a removal asks and says: the account, the key file, a wrong account, its end, a failure, the end when
// something stays, see cleanupOnServer, and the question for the key file where KYUU knows it.
var cleanupCopy = map[string][7]string{
	"zh": {"用哪个账号登录 %s？直接回车就是 %s：", "你的密钥文件（用密码登录就直接回车）：", "账号名不对。", "清干净了，服务器上不再有 KYUU 的东西。", "没有清完，原因在上面。改好后再运行一次这条命令。", "KYUU 的账号和脚本删掉了。上面以 Kept 开头的还留在服务器上。", "你的密钥文件（直接回车就是 %s）："},
	"en": {"Log in to %s as (Enter for %s):", "Your key file (Enter if you use a password):", "This is not the name of an account.", "Done. Nothing of KYUU is left on the server.", "Not finished. The reason is above. Run the command again after the fix.", "The account and the scripts of KYUU are gone. What the lines with Kept name is still on the server.", "Your key file (Enter for %s):"},
	"ko": {"%s에 로그인할 계정 (Enter를 누르면 %s):", "내 키 파일 (비밀번호로 로그인하면 Enter):", "계정 이름이 아닙니다.", "정리했습니다. 서버에 KYUU가 남긴 것이 없습니다.", "정리를 마치지 못했습니다. 원인은 위에 있습니다. 고친 뒤 이 명령을 다시 실행하세요.", "KYUU의 계정과 스크립트를 지웠습니다. 위에서 Kept로 시작하는 줄에 나온 것은 서버에 남아 있습니다.", "내 키 파일 (Enter를 누르면 %s):"},
	"ja": {"%s にログインするアカウント（Enter だけで %s）:", "自分の鍵ファイル（パスワードでログインするなら Enter）:", "アカウント名ではありません。", "片付きました。サーバーに KYUU のものは残っていません。", "片付けが終わっていません。理由は上に出ています。直してから、このコマンドをもう一度実行します。", "KYUU のアカウントとスクリプトは消えました。上の Kept で始まる行のものは、サーバーに残っています。", "自分の鍵ファイル（Enter だけで %s）:"},
}

func cleanupSays(lang string) [7]string {
	if say, ok := cleanupCopy[lang]; ok {
		return say
	}
	return cleanupCopy["en"]
}

// writeCleanup writes the script that takes off a server what KYUU put on it, and returns the command that runs it. first are
// commands for the server that go before kyuu-target-remove.sh, see removeDecoys. The Mac app opens remove.sh in a terminal,
// which leads there.
func writeCleanup(cfg *core.Config, t core.TargetConfig, way dashboard.DecoyLogin, first, lang string) (dashboard.ServerCleanup, error) {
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
	if err := os.WriteFile(file, []byte(cleanupScript(t, way, first, lang)), 0o700); err != nil {
		return dashboard.ServerCleanup{}, err
	}
	err = os.WriteFile(filepath.Join(home, "remove.sh"), []byte("#!/bin/sh\nexec "+command+"\n"), 0o700)
	return dashboard.ServerCleanup{Command: command, Script: cleanupOnServer(first)}, err
}

// cleanupOnServer returns what runs on the server. It ends with 6 when it said that something stays there.
func cleanupOnServer(first string) string {
	return first + scripts.TargetRemove + `[ -z "${kept:-}" ] || exit 6` + "\n"
}

// cleanupScript logs in to t with the rights of the person, and runs kyuu-target-remove.sh there. It offers the account and
// the key file in way.
func cleanupScript(t core.TargetConfig, way dashboard.DecoyLogin, first, lang string) string {
	say := cleanupSays(lang)
	key := say[1]
	if way.KeyFile != "" {
		key = fmt.Sprintf(say[6], way.KeyFile)
	}
	return fmt.Sprintf(`#!/bin/sh
# Made by KYUU. Logs in to the server with your own account, and takes off what KYUU put on it.
set -eu
printf '%%s ' %[1]s
read -r login || true
login=${login:-%[10]s}
case "$login" in
    -* | *[!A-Za-z0-9_.-]*)
        printf '%%s\n' %[3]s >&2
        exit 2
        ;;
esac
printf '%%s ' %[2]s
read key || true # a file that is dragged into the terminal comes with backslashes
[ -n "$key" ] || key=%[11]s
set -- -t -p %[6]d
case "$key" in
    '') ;;
    '~/'*) set -- "$@" -o IdentitiesOnly=yes -i "$HOME/${key#??}" ;;
    *) set -- "$@" -o IdentitiesOnly=yes -i "$key" ;;
esac
sudo='sudo '
[ "$login" != root ] || sudo=
status=0
ssh "$@" "$login"@%[7]s "$sudo"%[8]s || status=$?
case "$status" in
    0) printf '\n%%s\n' %[4]s ;;
    6) printf '\n%%s\n' %[9]s ;;
    *)
        printf '\n%%s\n' %[5]s
        exit 1
        ;;
esac
`, shellArg(fmt.Sprintf(say[0], t.Host, way.Login)), shellArg(key), shellArg(say[2]), shellArg(say[3]), shellArg(say[4]),
		cmp.Or(t.SSHPort, 22), shellArg(t.Host), shellArg("sh -c "+shellArg(cleanupOnServer(first))), shellArg(say[5]), way.Login, shellArg(way.KeyFile))
}

// isSample reports whether cfg is that of kyuu demo. Its servers are files that come with KYUU.
func isSample(cfg *core.Config) bool {
	return len(cfg.Targets) > 0 && !slices.ContainsFunc(cfg.Targets, func(t core.TargetConfig) bool {
		return t.Type != core.TargetTypeFixture || !strings.HasSuffix(path.Dir(filepath.ToSlash(t.FixturePath)), "demo/fixtures")
	})
}
