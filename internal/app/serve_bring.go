package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	bringScriptName = "bring.sh"
	bringFileName   = "bring.json"
	bringDirPrefix  = "bring-"

	bringShown = 10 * time.Minute // how long the page shows what became of a command

	bringConnect = "connect"
	bringBlock   = "block"
	bringRemove  = "remove"

	cleanupName = "kyuu-target-remove.sh"
)

// pendingBring waits for one command for several servers, like pendingServer. Each has a script and a file for its result.
type pendingBring struct {
	dashboard.PendingBring
	Since   time.Time  `json:"since"`
	Ended   time.Time  `json:"ended"`
	Attempt string     `json:"attempt"`
	Jobs    []bringJob `json:"jobs"` // one for each of Servers

	dir string
}

type bringJob struct {
	Name    string `json:"name"` // in the SSH settings of the person, or ""
	Host    string `json:"host"`
	Port    int    `json:"port"`
	KeyFile string `json:"key_file"`
	Ref     string `json:"ref"`     // with "block": the name of the key of the write channel in the vault
	Replace bool   `json:"replace"` // and whether KYUU takes the place of fail2ban

	first        string // with "remove": commands for the server that go before kyuu-target-remove.sh
	key, enforce string // the public halves of the keys
}

func (j bringJob) is(t core.TargetConfig) bool {
	return (&pendingServer{PendingServer: dashboard.PendingServer{Host: j.Host, Port: j.Port}}).is(t)
}

func (p *pendingBring) done(n int) string { return filepath.Join(p.dir, strconv.Itoa(n+1)+".done") }

func (p *pendingBring) complete() bool {
	return !slices.ContainsFunc(p.Servers, func(s dashboard.BringStep) bool { return !s.Known || s.Step != "done" })
}

func (p *pendingBring) past(now time.Time) bool {
	return p.Finished && p.complete() && now.Sub(p.Ended) > bringShown
}

func (d *serverDesk) FindServers(ctx context.Context) (dashboard.FoundServers, error) {
	d.mu.Lock()
	configured := slices.Clone(d.cfg.Targets)
	d.mu.Unlock()
	return dashboard.FoundServers{File: sshConfigFile, Servers: append([]dashboard.FoundServer{}, findServers(ctx, configured)...)}, nil
}

// chosenServers returns the named servers from the SSH settings, and those that were typed, a line for each.
func chosenServers(found []dashboard.FoundServer, names []string, lines string) ([]dashboard.FoundServer, error) {
	noServer := func(what string) error {
		return &dashboard.CodedError{Code: dashboard.CodeNotServer, Err: fmt.Errorf("app: %q is no server that KYUU can connect", what)}
	}
	var out []dashboard.FoundServer
	add := func(s dashboard.FoundServer) {
		if !slices.ContainsFunc(out, func(o dashboard.FoundServer) bool { return o.Host == s.Host && o.Port == s.Port }) {
			out = append(out, s)
		}
	}
	for _, name := range names {
		i := slices.IndexFunc(found, func(s dashboard.FoundServer) bool { return s.Name == name })
		if i < 0 || found[i].No != "" && found[i].No != "connected" {
			return nil, noServer(name)
		}
		add(found[i])
	}
	for line := range strings.Lines(lines) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		p, err := readServerRequest(dashboard.ServerRequest{Host: line})
		if err != nil {
			return nil, noServer(line)
		}
		add(dashboard.FoundServer{Host: p.Host, Port: p.Port, Login: p.Login})
	}
	if len(out) == 0 {
		return nil, noServer("")
	}
	return out, nil
}

// planBring is the plan to connect servers. cfg gets no change, and the vault the key that KYUU logs in with.
func planBring(cfg *core.Config, vault *security.Vault, chosen []dashboard.FoundServer) (*pendingBring, error) {
	p := &pendingBring{}
	p.Do = bringConnect
	taken := func(id string) bool {
		return slices.ContainsFunc(cfg.Targets, func(t core.TargetConfig) bool { return t.ID == id }) ||
			slices.ContainsFunc(p.Servers, func(s dashboard.BringStep) bool { return s.ID == id })
	}
	for _, s := range chosen {
		job := bringJob{Name: s.Name, Host: s.Host, Port: s.Port, KeyFile: s.KeyFile}
		id, target := s.Name, core.TargetConfig{ID: "new", Type: core.TargetTypeSSH, Host: s.Host, SSHPort: s.Port}
		if i := slices.IndexFunc(cfg.Targets, job.is); i >= 0 {
			target = cfg.Targets[i]
			id = target.ID
		} else if id == "" || taken(id) {
			id = shownAddress(s.Host, s.Port)
		}
		key, err := loginKey(vault, cfg.Targets, target)
		if err != nil {
			return nil, err
		}
		job.key = key.authorizedKey()
		p.Jobs = append(p.Jobs, job)
		p.Servers = append(p.Servers, dashboard.BringStep{ID: id, Address: shownAddress(s.Host, s.Port), Login: s.Login, Step: "wait"})
	}
	return p, vault.Save()
}

func (d *serverDesk) BringServers(ctx context.Context, req dashboard.BringRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg, _, err := initConfig(d.g.configFile())
	if err != nil {
		return err
	}
	chosen, err := chosenServers(findServers(ctx, cfg.Targets), req.Names, req.Lines)
	if err != nil {
		return err
	}
	vault, err := d.key.open(&cfg, req.Passphrase, true)
	if err != nil {
		return err
	}
	p, err := planBring(&cfg, vault, chosen)
	if err != nil {
		return err
	}
	return d.prepareBring(p, req.Lang)
}

// prepareBring writes the scripts of p, in place of those before.
func (d *serverDesk) prepareBring(p *pendingBring, lang string) error {
	home, err := d.home()
	if err != nil {
		return err
	}
	d.dropBring()
	p.Since = d.g.nowUTC()
	if err := p.write(home, lang, d.terminal == nil); err != nil {
		return errors.Join(err, clearBring(home))
	}
	d.bring = p
	return d.keepBring()
}

// What the scripts say at the end: with one server, for one that is connected, one where KYUU can block now and one that
// KYUU is off, and a failure. With all, how many are done, which are not, and where to go on, which kyuu move leaves out.
var bringCopy = map[string][7]string{
	"zh": {"%s 接好了。", "%s 设置好了。", "%s 清干净了。", "%s 没做完，原因在上面。", "做完了 %s 台。", "没做完：%s", "回到 KYUU 的页面。"},
	"en": {"%s: connected.", "%s: set up.", "%s: cleared.", "%s: not done. The reason is above.", "%s done.", "Not done: %s", "Go back to the page of KYUU."},
	"ko": {"%s: 연결했습니다.", "%s: 설정했습니다.", "%s: 정리했습니다.", "%s: 마치지 못했습니다. 원인은 위에 있습니다.", "%s대를 마쳤습니다.", "마치지 못함: %s", "KYUU 페이지로 돌아가세요."},
	"ja": {"%s：接続しました。", "%s：設定しました。", "%s：片付きました。", "%s：終わりませんでした。理由は上に出ています。", "%s 台が終わりました。", "終わらなかったもの：%s", "KYUU のページに戻ってください。"},
}

// write writes the scripts for p below home. back is whether the person goes back to the page afterwards.
func (p *pendingBring) write(home, lang string, back bool) error {
	assets := filepath.Join(home, "scripts")
	if _, _, err := WriteTargetOnboardingScripts(assets); err != nil {
		return err
	}
	var err error
	if p.Attempt, err = randomHexBytes(8); err != nil {
		return err
	}
	p.place(home)
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return err
	}
	say, ok := bringCopy[lang]
	if !ok {
		say = bringCopy["en"]
	}
	first := ""
	var names []string
	for i, s := range p.Servers {
		if p.Do == bringRemove {
			dir := filepath.Join(p.dir, strconv.Itoa(i+1))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, cleanupName), []byte(cleanupOnServer(p.Jobs[i].first)), 0o600); err != nil {
				return err
			}
		}
		script := p.script(i, assets, lang)
		first = firstNonEmpty(first, script)
		names = append(names, s.ID)
		if err := os.WriteFile(filepath.Join(p.dir, strconv.Itoa(i+1)+".sh"), []byte(script), 0o700); err != nil {
			return err
		}
	}
	end := say[6]
	if !back {
		end = ""
	}
	all := batchScript(p.dir, names, say[4], say[5], end)
	p.Script = all + "\n" + first
	return os.WriteFile(filepath.Join(home, bringScriptName), []byte(all), 0o700)
}

// place fills in what follows from the directory and the attempt.
func (p *pendingBring) place(home string) {
	p.dir = filepath.Join(home, bringDirPrefix+p.Attempt)
	p.Command = "sh " + shellArg(filepath.Join(home, bringScriptName))
}

// script returns the script for the server number i.
func (p *pendingBring) script(i int, assets, lang string) string {
	begin, ok := connectCopy[lang]
	if !ok {
		begin = connectCopy["en"]
	}
	say, ok := bringCopy[lang]
	if !ok {
		say = bringCopy["en"]
	}
	s, job := p.Servers[i], p.Jobs[i]
	c := setupScript{
		does:  "Adds the account " + collectors.DefaultSSHCollectorUser + " to the server. That account can only run the read-only collector.",
		alias: job.Name, host: job.Host, port: job.Port, login: s.Login, keyFile: job.KeyFile, done: p.done(i),
		begin: fmt.Sprintf(begin[0], firstNonEmpty(job.Name, s.Login+"@"+job.Host)), end: fmt.Sprintf(say[0], s.ID), fail: fmt.Sprintf(say[3], s.ID),
		files: []string{filepath.Join(assets, lookScriptName)},
		run:   "sh " + targetInitScriptName + " --pubkey " + shellArg(job.key),
	}
	if job.Name != "" {
		c.keyFile = "" // the settings name it
	}
	if p.Do == bringRemove {
		c.does, c.end = "Takes off the server what KYUU put on it.", fmt.Sprintf(say[2], s.ID)
		c.stays = fmt.Sprintf(say[2], s.ID) + "\n" + cleanupSays(lang)[5]
		c.only, c.run = []string{filepath.Join(p.dir, strconv.Itoa(i+1), cleanupName)}, "sh "+cleanupName
		if s.Login != "root" {
			c.run = "sudo sh -c " + shellArg(c.run+`; status=$?; [ "$status" -ne 1 ] || status=3; exit "$status"`) // see connectFailure
		}
		return c.text(assets)
	}
	if p.Do == bringBlock {
		c.does += "\n# Also adds the account " + core.DefaultEnforceSSHUser + ". That one can only change firewall rules, through one script."
		c.end = fmt.Sprintf(say[1], s.ID)
		c.files = append(c.files, filepath.Join(assets, enforceScriptName))
		c.run += " --enforce --enforce-pubkey " + shellArg(job.enforce)
		if job.Replace {
			c.does += "\n# The same script may stop fail2ban once KYUU can block there, and start it again."
			c.run += " --replace-fail2ban"
		}
	}
	if s.Login != "root" {
		c.run = "sudo sh -c " + shellArg(c.run+" || exit 3") // see connectFailure
	}
	return c.text(assets)
}

// keepBring stores the pending command for the next start of kyuu serve.
func (d *serverDesk) keepBring() error {
	home, err := d.home()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(d.bring)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(home, bringFileName), raw, 0o600)
}

func (d *serverDesk) dropBring() {
	d.bring = nil
	if home, err := d.home(); err == nil {
		_ = errors.Join(os.RemoveAll(filepath.Join(home, bringFileName)), clearBring(home))
	}
}

// clearBring removes the command and the scripts of every attempt. Those of a command that still runs end without a result.
func clearBring(home string) error {
	err := os.RemoveAll(filepath.Join(home, bringScriptName))
	for _, paths := range setupFiles(home) {
		for _, path := range paths {
			if strings.HasPrefix(filepath.Base(path), bringDirPrefix) {
				err = errors.Join(err, os.RemoveAll(path))
			}
		}
	}
	return err
}

// resumeBring goes on with the command that an earlier run of kyuu serve waited for.
func (d *serverDesk) resumeBring() {
	home, err := d.home()
	if err != nil {
		return
	}
	raw, err := readFileLimit(filepath.Join(home, bringFileName), 1<<20)
	if err != nil {
		return
	}
	p := &pendingBring{}
	if err = json.Unmarshal(raw, p); err == nil && attemptID.MatchString(p.Attempt) && len(p.Servers) > 0 && len(p.Servers) == len(p.Jobs) {
		was := p.Command
		p.place(home)
		if _, err := os.Stat(p.dir); err == nil && was == p.Command || p.Finished && p.complete() {
			d.bring = p
			return
		}
	}
	d.dropBring()
}

// steps reads how far the scripts are. It reports whether that changed.
func (p *pendingBring) steps() (changed bool) {
	_, err := os.Stat(filepath.Join(p.dir, "finished"))
	changed = p.Finished != (err == nil)
	p.Finished = err == nil
	for i := range p.Servers {
		s := &p.Servers[i]
		if s.Step == "done" {
			continue
		}
		step, why := "wait", ""
		if _, err := os.Stat(p.done(i)); err == nil {
			step = "done"
		} else if state, err := readFileLimit(p.done(i)+".state", 4096); err == nil {
			if step, why = "run", connectFailure(string(state), s.Login); why != "" {
				step = "failed"
			}
		}
		if step != s.Step || why != s.Why {
			s.Step, s.Why, changed = step, why, true
		}
	}
	return changed
}

// fresh lists the servers that are done and not in kyuu.yaml yet.
func (p *pendingBring) fresh() (out []int) {
	for i, s := range p.Servers {
		if s.Step == "done" && !s.Known {
			out = append(out, i)
		}
	}
	return out
}

// lookBring sees how far the command for several servers is. What it did goes into kyuu.yaml at its end, so that kyuu serve
// starts again only once.
func (d *serverDesk) lookBring(ctx context.Context) {
	p, now := d.bring, d.g.nowUTC()
	if p.past(now) {
		d.dropBring()
		d.changed()
		return
	}
	if p.Finished && p.complete() {
		return
	}
	changed, late := p.steps(), now.Sub(p.Since) > pendingFor // the terminal can have been closed in the middle
	ready := p.fresh()
	if len(ready) > 0 && (p.Finished || late || len(ready) == len(p.Servers)) && d.key.asks(d.cfg.Storage.VaultPath) != "old" {
		err := d.takeIn(ctx, p, ready)
		if err != nil {
			if ctx.Err() != nil {
				return // the next start goes on
			}
			d.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
			for _, i := range ready { // the next run of the command tries again
				_ = os.Remove(p.done(i))
				p.Servers[i].Step, p.Servers[i].Why = "failed", "other"
			}
		}
		p.Finished, p.Ended = p.Finished || p.complete(), now
		if err := d.keepBring(); err != nil {
			d.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
		}
		if err == nil {
			if err := d.restartWithConfig(); err != nil {
				d.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
			}
		}
		d.changed()
		return
	}
	if changed {
		if p.Finished {
			p.Ended = now
		}
		_ = d.keepBring()
		d.changed()
	} else if late {
		d.dropBring()
		d.changed()
	}
}

// takeIn writes what the command did with the servers at ready into kyuu.yaml.
func (d *serverDesk) takeIn(ctx context.Context, p *pendingBring, ready []int) error {
	g := d.g
	g.Passphrase = firstNonEmpty(d.key.known(), g.Passphrase)
	own, err := p.addTo(ctx, g, ready)
	if err != nil {
		return err
	}
	if err := d.trust(own...); err != nil {
		return err
	}
	cfg, err := core.LoadConfig(g.configFile())
	if err != nil {
		return err
	}
	for _, i := range ready {
		s, job := &p.Servers[i], p.Jobs[i]
		at := slices.IndexFunc(cfg.Targets, job.is)
		if at < 0 {
			return fmt.Errorf("app: %s is not in kyuu.yaml", s.ID)
		}
		s.ID, s.Known = cfg.Targets[at].ID, true
		if p.Do == bringBlock {
			err = errors.Join(err, d.enforcer.ForgetCheck(ctx, s.ID))
			if job.Replace {
				err = errors.Join(err, d.enforcer.ReplaceFail2ban(ctx, s.ID))
			}
		}
		_ = errors.Join(d.st.SaveLoginWay(ctx, s.ID, s.Login, job.KeyFile), d.st.WatchLogins(ctx, s.ID))
	}
	d.waysAt = time.Time{}
	return err
}

// addTo adds the servers at ready to kyuu.yaml, or the key with which KYUU blocks there. It returns the fingerprints of the
// keys that the person logs in with.
func (p *pendingBring) addTo(ctx context.Context, g GlobalOptions, ready []int) (own []string, err error) {
	var hosts []string
	for _, i := range ready {
		job := p.Jobs[i]
		hostKeys, err := readFileLimit(p.done(i), 1<<20)
		if err != nil {
			return nil, err
		}
		if err := recordHostKeys(resolveKnownHostsPath(""), job.address(), hostKeys); err != nil {
			return nil, err
		}
		if fingerprint := loginKeyFingerprint(job.KeyFile); fingerprint != "" {
			own = appendUniqueString(own, fingerprint)
		}
	}
	cfg, _, err := initConfig(g.configFile())
	if err != nil {
		return nil, err
	}
	for _, i := range ready {
		job := p.Jobs[i]
		at := slices.IndexFunc(cfg.Targets, job.is)
		switch {
		case p.Do == bringBlock && at < 0:
			return nil, fmt.Errorf("app: %s is no longer in kyuu.yaml", p.Servers[i].ID)
		case p.Do == bringBlock:
			cfg.Targets[at].EnforceKeyVaultRef, cfg.Targets[at].EnforceSSHUser = job.Ref, "" // the script adds the usual account
		case at < 0:
			name := ""
			if id := p.Servers[i].ID; job.Name != "" && id == job.Name && !slices.ContainsFunc(cfg.Targets, func(t core.TargetConfig) bool { return t.ID == id }) {
				name = id + "="
			}
			hosts = append(hosts, name+collectors.DefaultSSHCollectorUser+"@"+job.address())
		}
	}
	if p.Do == bringBlock {
		return own, core.SaveConfig(g.configFile(), &cfg)
	}
	if len(hosts) == 0 {
		return own, nil
	}
	g.NonInteractive, g.Stdout = true, io.Discard
	g.NoLLM = false // it is an option of this process, and kyuu.yaml keeps its own
	_, err = RunInit(ctx, g, InitOptions{NonInteractive: true, Hosts: hosts})
	return own, err
}

func (j bringJob) address() string { return net.JoinHostPort(j.Host, strconv.Itoa(j.Port)) }

/* ---------- fail2ban ---------- */

// fail2ban lists the servers with a fail2ban, as the last check of their firewall or the last audit saw it, and what these
// never block, without what KYUU never blocks either.
func (d *serverDesk) fail2ban(ctx context.Context) ([]dashboard.Fail2banServer, []dashboard.NeverBlocked) {
	servers, never := []dashboard.Fail2banServer{}, []dashboard.NeverBlocked{}
	facts, err := d.st.ListFacts(ctx, "", collectors.FactHostFail2ban)
	if err != nil {
		return servers, never
	}
	checks, err := d.enforcer.Checks(ctx)
	if err != nil {
		return servers, never
	}
	owners, err := d.enforcer.Owners(ctx)
	if err != nil {
		return servers, never
	}
	var known []netip.Prefix
	for _, o := range owners {
		if p, err := core.ParseAddrOrPrefix(o.Address); err == nil && !o.Removed {
			known = append(known, p)
		}
	}
	if trusted, err := d.cfg.TrustedCIDRs(); err == nil {
		known = append(known, trusted...)
	}
	for _, t := range d.cfg.Targets {
		if t.Type != core.TargetTypeSSH {
			continue
		}
		s := dashboard.Fail2banServer{ID: t.ID, Blocks: t.EnforceKeyVaultRef != ""}
		at := slices.IndexFunc(facts, func(f core.Fact) bool { return f.TargetID == t.ID })
		if at >= 0 {
			s.State = containment.Fail2banRuns
		}
		if i := slices.IndexFunc(checks, func(ck core.ServerCheck) bool { return ck.Server == t.ID }); i >= 0 && !checks[i].At.IsZero() {
			s.State, s.Failed = checks[i].Fail2ban, checks[i].Fail2banError != ""
		}
		if s.Waits = s.Blocks && s.State != containment.Fail2banStopped && d.enforcer.WantsFail2ban(ctx, t.ID); s.State != "" {
			servers = append(servers, s)
		}
		if at < 0 {
			continue
		}
		for _, address := range stringsOf(facts[at].Data["ignore"]) {
			if x, ok := neverBlocked(address, known); ok {
				i := slices.IndexFunc(never, func(n dashboard.NeverBlocked) bool { return n.Address == x.Address })
				if i < 0 {
					i, never = len(never), append(never, x)
				}
				never[i].Servers = appendUniqueString(never[i].Servers, t.ID)
			}
		}
	}
	slices.SortStableFunc(never, func(a, b dashboard.NeverBlocked) int {
		return cmp.Or(cmp.Compare(a.No, b.No), -cmp.Compare(len(a.Servers), len(b.Servers)))
	})
	return servers, never
}

var computerName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9])?$`)

// neverBlocked reads an address that fail2ban never blocks. ok is false for what KYUU never blocks either, and for what
// makes no sense.
func neverBlocked(address string, known []netip.Prefix) (dashboard.NeverBlocked, bool) {
	p, err := core.ParseAddrOrPrefix(address)
	if err != nil {
		return dashboard.NeverBlocked{Address: address, No: "name"}, computerName.MatchString(address)
	}
	p = p.Masked()
	if a := p.Addr(); !a.IsGlobalUnicast() || a.IsPrivate() || slices.ContainsFunc(known, func(k netip.Prefix) bool { return k.Bits() <= p.Bits() && k.Contains(a) }) {
		return dashboard.NeverBlocked{}, false
	}
	x := dashboard.NeverBlocked{Address: p.String()}
	if p.IsSingleIP() {
		x.Address = p.Addr().String()
	}
	if !containment.OwnerNetwork(x.Address) {
		x.No = "wide"
	}
	return x, true
}

func stringsOf(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (d *serverDesk) SettleFail2ban(ctx context.Context, req dashboard.Fail2banRequest) error {
	d.mu.Lock()
	servers, never := d.fail2ban(ctx)
	d.mu.Unlock() // the servers may take a while to answer, and the page needs the lock
	for _, address := range req.Never {
		if !slices.ContainsFunc(never, func(n dashboard.NeverBlocked) bool { return n.Address == address && n.No == "" }) {
			return &dashboard.CodedError{Code: dashboard.CodeNotAddress, Err: fmt.Errorf("app: no fail2ban names %q", address)}
		}
	}
	var chosen []dashboard.Fail2banServer
	for _, id := range req.IDs {
		i := slices.IndexFunc(servers, func(s dashboard.Fail2banServer) bool { return s.ID == id })
		if i < 0 {
			return &dashboard.CodedError{Code: dashboard.CodeNotServer, Err: fmt.Errorf("app: no fail2ban runs on %q", id)}
		}
		chosen = append(chosen, servers[i])
	}
	// The addresses go first: from then on nobody else has to remember them.
	for _, address := range req.Never {
		if _, err := d.enforcer.AddOwner(ctx, address, d.actor()); err != nil {
			return err
		}
	}
	switch req.Do {
	case "":
		return nil
	case dashboard.Fail2banReturn:
		var errs []error
		for _, s := range chosen {
			errs = append(errs, d.enforcer.ReturnFail2ban(ctx, s.ID, d.actor()))
		}
		return errors.Join(errs...)
	case dashboard.Fail2banReplace, dashboard.Fail2banBoth:
	default:
		return fmt.Errorf("app: unknown decision %q", req.Do)
	}
	var ask []string
	for _, s := range chosen {
		switch {
		case req.Do == dashboard.Fail2banBoth && s.Blocks:
			if s.State == containment.Fail2banStopped || s.Waits {
				if err := d.enforcer.ReturnFail2ban(ctx, s.ID, d.actor()); err != nil {
					return err
				}
			}
		case req.Do == dashboard.Fail2banReplace && s.State == containment.Fail2banFree:
			if err := d.enforcer.ReplaceFail2ban(ctx, s.ID); err != nil {
				return err
			}
			d.enforcer.CheckServer(ctx, s.ID)
		default:
			ask = append(ask, s.ID)
		}
	}
	if len(ask) == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.prepareBlocking(ctx, ask, req)
}

// prepareBlocking writes the command that lets KYUU block on the servers ids.
func (d *serverDesk) prepareBlocking(ctx context.Context, ids []string, req dashboard.Fail2banRequest) error {
	cfg, err := core.LoadConfig(d.g.configFile())
	if err != nil {
		return err
	}
	ways, _, err := d.waysNow(ctx)
	if err != nil {
		return err
	}
	vault, err := d.key.open(cfg, req.Passphrase, true)
	if err != nil {
		return err
	}
	found := findServers(ctx, nil)
	p := &pendingBring{}
	p.Do = bringBlock
	for _, t := range cfg.Targets {
		if !slices.Contains(ids, t.ID) {
			continue
		}
		way := dashboard.DecoyLogin{Login: "root"}
		if i := slices.IndexFunc(ways, func(w dashboard.DecoyWay) bool { return w.ID == t.ID && w.Login != "" }); i >= 0 {
			way = ways[i].DecoyLogin
		}
		job := jobFor(t, way, found)
		job.Replace = req.Do == dashboard.Fail2banReplace
		key, err := loginKey(vault, cfg.Targets, t)
		if err != nil {
			return err
		}
		ref, blocks, err := blockingKey(vault, cfg.Targets, t)
		if err != nil {
			return err
		}
		job.key, job.Ref, job.enforce = key.authorizedKey(), ref, blocks.authorizedKey()
		p.Jobs = append(p.Jobs, job)
		p.Servers = append(p.Servers, dashboard.BringStep{ID: t.ID, Address: shownAddress(t.Host, t.SSHPort), Login: way.Login, Step: "wait"})
	}
	if err := vault.Save(); err != nil {
		return err
	}
	return d.prepareBring(p, req.Lang)
}

// UndoBring ends what KYUU does on the servers, and starts the fail2ban that it stopped there. The command then takes its
// accounts and files off them.
func (d *serverDesk) UndoBring(ctx context.Context, req dashboard.UndoRequest) error {
	for _, address := range req.Never {
		if _, err := d.enforcer.RemoveOwner(ctx, address, d.actor()); err != nil && !errors.Is(err, containment.ErrOwnerNotListed) {
			return err
		}
	}
	var gone []dashboard.ServerRemoval
	for _, id := range req.IDs {
		gone = append(gone, dashboard.ServerRemoval{ID: id, Lang: req.Lang})
	}
	if len(gone) == 0 {
		return nil
	}
	found := findServers(ctx, nil)
	return d.forget(ctx, gone, func(_ *core.Config, servers []leaving) error {
		p := &pendingBring{}
		p.Do = bringRemove
		for _, l := range servers {
			job := jobFor(l.target, l.way, found)
			job.first = removeDecoys(l.decoys)
			p.Jobs = append(p.Jobs, job)
			p.Servers = append(p.Servers, dashboard.BringStep{ID: l.target.ID, Address: shownAddress(job.Host, job.Port), Login: l.way.Login, Step: "wait", Known: true})
		}
		return d.prepareBring(p, req.Lang)
	})
}

// jobFor is how the person gets to a server of kyuu.yaml. The SSH settings of the person can have more than the account and
// the key.
func jobFor(t core.TargetConfig, way dashboard.DecoyLogin, found []dashboard.FoundServer) bringJob {
	job := bringJob{Host: t.Host, Port: cmp.Or(t.SSHPort, 22), KeyFile: way.KeyFile}
	if i := slices.IndexFunc(found, func(s dashboard.FoundServer) bool {
		return job.Host == s.Host && job.Port == s.Port && way.Login == s.Login && s.No == ""
	}); i >= 0 {
		job.Name = found[i].Name
	}
	return job
}

func (d *serverDesk) actor() string {
	if d.terminal != nil {
		return EnforceOptions{}.actor()
	}
	return "dashboard"
}
