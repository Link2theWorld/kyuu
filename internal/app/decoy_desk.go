package app

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

const (
	decoysScriptName = "decoys.sh"
	decoysFileName   = "decoys.json"
	decoysDirPrefix  = "decoys-"
	fileListName     = "kyuu-target-init.list" // kyuu-target-init.sh reads it next to itself

	decoysShown   = 10 * time.Minute    // how long the page shows what became of a command
	namesCompared = 90 * 24 * time.Hour // how long KYUU looks for a decoy that is gone: whoever read it can still use it
	staysMark     = "stays"             // what a script leaves for an old decoy that is still there
	testAgain     = 5 * time.Minute     // a server may shut out an address whose logins fail, mostly after 5 in 10 minutes
	testWaits     = 20 * time.Second
	waysKept      = 30 * time.Second
)

// pendingDecoys waits for the command that places or removes decoys, like pendingServer. Each server has a script and, next
// to it, the list of files for it. The list holds the made-up name and password. Nothing else does, and it goes as soon as
// the server has it.
type pendingDecoys struct {
	dashboard.PendingDecoys
	Since   time.Time  `json:"since"`
	Ended   time.Time  `json:"ended"`
	Attempt string     `json:"attempt"`
	Jobs    []decoyJob `json:"jobs"` // one for each of Servers

	dir string
}

type decoyJob struct {
	Trap    string   `json:"trap"` // of the new decoy, or ""
	Takes   []string `json:"takes"`
	File    string   `json:"file"` // of the old decoy, or ""
	KeyFile string   `json:"key_file"`
}

func (p *pendingDecoys) done(n int) string { return filepath.Join(p.dir, strconv.Itoa(n+1)+".done") }

func (p *pendingDecoys) complete() bool {
	return !slices.ContainsFunc(p.Servers, func(s dashboard.DecoyStep) bool { return s.Step != "done" })
}

func noDecoyAt(id string) error {
	return &dashboard.CodedError{Code: dashboard.CodeNotServer, Err: fmt.Errorf("app: no server %q that can get a decoy", id)}
}

// whyNoDecoy says why a server can get no decoy, or returns "". KYUU reads the logins with the script and the account that
// kyuu-target-init.sh sets up on Linux.
func whyNoDecoy(t core.TargetConfig, h *remediation.Host) string {
	switch {
	case isWindowsTarget(t) || h != nil && h.Windows:
		return "windows"
	case t.SSHUser != "" && t.SSHUser != collectors.DefaultSSHCollectorUser:
		return "account"
	}
	return ""
}

// PlaceDecoys writes a script for each server and one that runs them all. The person runs it: KYUU itself can change nothing
// on a server that it only reads.
func (d *serverDesk) PlaceDecoys(ctx context.Context, req dashboard.DecoyRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.decoys != nil {
		d.lookDecoys(ctx) // the command before may have ended just now
	}
	cfg, err := core.LoadConfig(d.g.configFile())
	if err != nil {
		return err
	}
	ways, hosts, err := d.waysNow(ctx)
	if err != nil {
		return err
	}
	var chosen []core.TargetConfig
	var logins []*pendingServer
	for _, t := range cfg.Targets {
		if !slices.Contains(req.IDs, t.ID) {
			continue
		}
		if t.Type != core.TargetTypeSSH || whyNoDecoy(t, hosts[t.ID]) != "" {
			return noDecoyAt(t.ID)
		}
		way := dashboard.DecoyLogin{Login: "root"}
		if i := slices.IndexFunc(ways, func(w dashboard.DecoyWay) bool { return w.ID == t.ID }); i >= 0 {
			way = ways[i].DecoyLogin
		}
		if changed, ok := req.Ways[t.ID]; ok {
			way = changed
		}
		p, err := readServerRequest(dashboard.ServerRequest{Host: net.JoinHostPort(t.Host, strconv.Itoa(cmp.Or(t.SSHPort, 22))), Login: way.Login, KeyFile: way.KeyFile})
		if err != nil {
			return err
		}
		chosen, logins = append(chosen, t), append(logins, p)
	}
	for _, id := range req.IDs {
		if !slices.ContainsFunc(chosen, func(t core.TargetConfig) bool { return t.ID == id }) {
			return noDecoyAt(id)
		}
	}

	vault, err := d.key.open(cfg, req.Passphrase, true)
	if err != nil {
		return err
	}
	keys := make([]sshKey, len(chosen))
	for i, t := range chosen {
		if keys[i], err = loginKey(vault, cfg.Targets, t); err != nil {
			return err
		}
	}
	if err := vault.Save(); err != nil {
		return err
	}
	watches, err := d.st.LoginWatches(ctx)
	if err != nil {
		return err
	}
	// A command from before that did not end can still have placed a decoy. The new one takes that along.
	if err := d.dropDecoys(ctx); err != nil {
		return err
	}
	placed, err := d.st.LoginDecoys(ctx)
	if err != nil {
		return err
	}

	home, err := d.home()
	if err != nil {
		return err
	}
	p := &pendingDecoys{Since: d.g.nowUTC()}
	if p.Attempt, err = randomHexBytes(8); err != nil {
		return err
	}
	p.Off, p.dir = req.Off, filepath.Join(home, decoysDirPrefix+p.Attempt)
	p.Command = "sh " + shellArg(filepath.Join(home, decoysScriptName))
	d.decoys = p // so that dropDecoys takes back what follows
	if err := d.writeDecoys(ctx, p, cfg, chosen, logins, keys, placed, pointsTo(cfg, chosen, hosts, watches), hosts, home, req.Lang); err != nil {
		return errors.Join(err, d.dropDecoys(ctx))
	}
	return nil
}

func (d *serverDesk) writeDecoys(ctx context.Context, p *pendingDecoys, cfg *core.Config, chosen []core.TargetConfig, logins []*pendingServer, keys []sshKey,
	placed []core.LoginDecoy, next map[string]core.TargetConfig, hosts map[string]*remediation.Host, home, lang string) error {
	assets := filepath.Join(home, "scripts")
	if _, _, err := WriteTargetOnboardingScripts(assets); err != nil {
		return err
	}
	say, ok := decoyCopy[lang]
	if !ok {
		say = decoyCopy["en"]
	}
	first := ""
	for i, t := range chosen {
		job := decoyJob{KeyFile: logins[i].KeyFile, Takes: []string{}}
		list := "KYUU-FILES/1\n"
		mine := decoysOn(placed, t.ID, p.Since)
		for _, old := range mine {
			job.Takes = append(job.Takes, old.TrapID)
			take := "drop "
			if old.State == core.LoginDecoyPlaced {
				take, job.File = "take ", old.File
			}
			list += take + old.File + " " + old.ContentSum + "\n"
		}
		if !p.Off {
			decoy, content, err := d.newDecoy(ctx, t, next[t.ID], hosts[t.ID], mine, p.Since)
			if err != nil {
				return err
			}
			job.Trap = decoy.TrapID
			list += content
		}
		p.Jobs = append(p.Jobs, job)
		p.Servers = append(p.Servers, dashboard.DecoyStep{ID: t.ID, Step: "wait", Login: logins[i].Login})

		dir := filepath.Join(p.dir, strconv.Itoa(i+1))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, fileListName), []byte(list), 0o600); err != nil {
			return err
		}
		script := decoyScript(p, i, logins[i], keys[i], assets, lang)
		if first == "" {
			first = script
		}
		if err := os.WriteFile(filepath.Join(p.dir, strconv.Itoa(i+1)+".sh"), []byte(script), 0o700); err != nil {
			return err
		}
	}
	var names []string
	for _, s := range p.Servers {
		names = append(names, s.ID)
	}
	all := batchScript(p.dir, names, say[3], say[4], say[5])
	p.Script = all + "\n" + first
	if err := os.WriteFile(filepath.Join(home, decoysScriptName), []byte(all), 0o700); err != nil {
		return err
	}
	return d.keepDecoys()
}

// newDecoy makes up a login for the server at, which t gets. What it returns last goes into the list for t.
func (d *serverDesk) newDecoy(ctx context.Context, t, at core.TargetConfig, h *remediation.Host, mine []core.LoginDecoy, now time.Time) (core.LoginDecoy, string, error) {
	id, err := randomHexBytes(8)
	if err != nil {
		return core.LoginDecoy{}, "", err
	}
	token, err := randomHexBytes(12)
	if err != nil {
		return core.LoginDecoy{}, "", err
	}
	dir := "/etc/default/"
	if h != nil && h.OS == "alpine" {
		dir = "/etc/conf.d/"
	}
	bait := traps.NewLoginBait(decoyAddress(at), cmp.Or(at.SSHPort, 22), now)
	for slices.ContainsFunc(mine, func(old core.LoginDecoy) bool { return path.Base(old.File) == bait.File }) {
		bait = traps.NewLoginBait(decoyAddress(at), cmp.Or(at.SSHPort, 22), now)
	}
	decoy := core.LoginDecoy{
		TrapID: "trap_" + id, Server: t.ID, PointsTo: at.ID, NameSum: sha256Hex(bait.Name), File: dir + bait.File, ContentSum: sha256Hex(bait.Content),
		State: core.LoginDecoyWaiting, MadeAt: now,
	}
	// Whoever reads the traps, like an AI, learns nothing from this one that would give the decoy away.
	trap := core.IssuedTrap{TokenID: "login_" + token, PluginID: traps.PluginIDLogin, Tier: core.TrapTierInternal, TargetID: t.ID, Host: t.ID, CreatedAt: now}
	return decoy, fmt.Sprintf("put %s %d\n%s", decoy.File, bait.Changed.Unix(), bait.Content), d.st.SaveLoginDecoy(ctx, decoy, trap)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// decoyAddress is where a decoy says that the server is.
func decoyAddress(t core.TargetConfig) string { return cmp.Or(t.PublicIP, t.Host) }

// pointsTo gives each chosen server another one that its decoy names. They and the servers whose logins KYUU reads already
// stand in a circle, so that one server alone names itself.
func pointsTo(cfg *core.Config, chosen []core.TargetConfig, hosts map[string]*remediation.Host, watches map[string]core.LoginWatch) map[string]core.TargetConfig {
	circle := slices.Clone(chosen)
	for _, t := range cfg.Targets {
		if t.Type == core.TargetTypeSSH && readsLogins(watches[t.ID]) && whyNoDecoy(t, hosts[t.ID]) == "" &&
			!slices.ContainsFunc(chosen, func(c core.TargetConfig) bool { return c.ID == t.ID }) {
			circle = append(circle, t)
		}
	}
	slices.SortFunc(circle, func(a, b core.TargetConfig) int { return strings.Compare(a.ID, b.ID) })
	out := make(map[string]core.TargetConfig, len(circle))
	for i, t := range circle {
		out[t.ID] = circle[(i+1)%len(circle)]
	}
	return out
}

// readsLogins reports whether a decoy may point to a server that gets none itself.
func readsLogins(w core.LoginWatch) bool { return w.Watched && w.Error == "" }

// decoysOn returns the decoys whose files are on a server, or may be: a command that did not end does not say.
func decoysOn(all []core.LoginDecoy, server string, now time.Time) []core.LoginDecoy {
	return slices.DeleteFunc(slices.Clone(all), func(d core.LoginDecoy) bool {
		return d.Server != server || d.State == core.LoginDecoyRetired && (!d.PlacedAt.IsZero() || now.Sub(d.RetiredAt) > namesCompared)
	})
}

// What the scripts for decoys say: at the end with one server, for a decoy placed, one removed and a failure, and at the end
// of all, how many are done, which are not, and where to go on. The last is for an old decoy that stays.
var decoyCopy = map[string][7]string{
	"zh": {"%s 放好了。", "%s 撤掉了。", "%s 没做完，原因在上面。", "做完了 %s 台。", "没做完：%s", "回到 KYUU 的页面。", "%s 上的旧诱饵被人改过，还在原处：%s"},
	"en": {"%s: in place.", "%s: removed.", "%s: not done. The reason is above.", "%s done.", "Not done: %s", "Go back to the page of KYUU.", "%s: someone changed the old decoy, so it stays: %s"},
	"ko": {"%s: 놓았습니다.", "%s: 치웠습니다.", "%s: 마치지 못했습니다. 원인은 위에 있습니다.", "%s대를 마쳤습니다.", "마치지 못함: %s", "KYUU 페이지로 돌아가세요.", "%s: 누군가 이전 미끼를 바꿔서 그대로 두었습니다: %s"},
	"ja": {"%s：置きました。", "%s：撤去しました。", "%s：終わりませんでした。理由は上に出ています。", "%s 台が終わりました。", "終わらなかったもの：%s", "KYUU のページに戻ってください。", "%s：古いおとりは変更されていたため、残しました：%s"},
}

// decoyScript returns the script for the server number i.
func decoyScript(p *pendingDecoys, i int, login *pendingServer, key sshKey, assets, lang string) string {
	begin, ok := connectCopy[lang]
	if !ok {
		begin = connectCopy["en"]
	}
	say, ok := decoyCopy[lang]
	if !ok {
		say = decoyCopy["en"]
	}
	id := p.Servers[i].ID
	c := setupScript{
		does: "Puts one file on the server, and the scripts with which KYUU reads who tries to log in there.",
		host: login.Host, port: login.Port, login: login.Login, keyFile: login.KeyFile, done: p.done(i),
		begin: fmt.Sprintf(begin[0], login.Login+"@"+login.Host), end: fmt.Sprintf(say[0], id), fail: fmt.Sprintf(say[2], id),
		files: []string{filepath.Join(assets, lookScriptName), filepath.Join(p.dir, strconv.Itoa(i+1), fileListName)},
		run:   "sh " + targetInitScriptName + " --files --pubkey " + shellArg(key.authorizedKey()),
	}
	stays := c.end + "\n" + fmt.Sprintf(say[6], id, p.Jobs[i].File)
	if p.Off {
		c.does, c.end = "Takes the files off the server that an earlier command put there.", fmt.Sprintf(say[1], id)
		stays = fmt.Sprintf(say[6], id, p.Jobs[i].File)
	}
	if p.Jobs[i].File != "" {
		c.stays = stays
	}
	if c.login != "root" {
		// The status 1 is then that of sudo, and decoyFailure sees the others.
		c.run = "sudo sh -c " + shellArg(c.run+`; s=$?; [ "$s" -ne 1 ] || s=3; exit "$s"`)
	}
	c.tidy = fmt.Sprintf(`        trap '' INT TERM HUP
        # The copies go in any case. A login that is gone must not ask for a password again.
        [ "$step" = login ] || ssh -p %d %s -o ControlMaster=no -o BatchMode=yes %s %s 2>/dev/null </dev/null || true
`, c.port, c.with(), shellArg(c.login+"@"+c.host), shellArg(c.removal()))
	return c.text(assets)
}

// batchScript returns the script that runs those of several servers: 1.sh in dir for the first name, and so on. good, bad
// and back are what it says at its end.
func batchScript(dir string, names []string, good, bad, back string) string {
	names = slices.Clone(names)
	for i, name := range names {
		names[i] = "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
	}
	return fmt.Sprintf(`#!/bin/sh
# Made by KYUU. Does one server after the other. One that fails does not keep the others from their turn.
umask 077
cd %[1]s || exit 1
rm -f finished ./*.done.state
stopped='' good=0 bad='' n=0
trap 'stopped=1' INT TERM HUP
for server in %[2]s; do
    n=$((n + 1))
    if [ -e "$n.done" ]; then good=$((good + 1)); continue; fi
    if [ -n "$stopped" ]; then
        echo 'login 130' > "$n.done.state"
        bad="$bad $server"
        continue
    fi
    if sh "./$n.sh"; then good=$((good + 1)); else
        [ $? -ne 130 ] || stopped=1
        bad="$bad $server"
    fi
done
: > finished
echo
printf %[3]s "$good"
[ -z "$bad" ] || printf %[4]s "${bad# }"
printf '%%s\n' %[5]s
[ -z "$bad" ]
`, shellArg(dir), strings.Join(names, " "), shellArg(good+`\n`), shellArg(bad+`\n`), shellArg(back))
}

// decoyFailure says why the script for one server failed, like connectFailure.
func decoyFailure(state, login string) string {
	if first, _, _ := strings.Cut(state, "\n"); first == "setup 5" {
		return "taken"
	}
	return connectFailure(state, login)
}

// keepDecoys stores the pending decoys for the next start of kyuu serve.
func (d *serverDesk) keepDecoys() error {
	home, err := d.home()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(d.decoys)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(home, decoysFileName), raw, 0o600)
}

// dropDecoys ends the wait. Decoys that nobody reported count as gone, and KYUU still looks for their names.
func (d *serverDesk) dropDecoys(ctx context.Context) error {
	all, err := d.st.LoginDecoys(ctx)
	if err != nil {
		return err
	}
	for _, decoy := range all {
		if decoy.State == core.LoginDecoyWaiting {
			if err := d.st.SetLoginDecoyState(ctx, decoy.TrapID, core.LoginDecoyRetired, d.g.nowUTC()); err != nil {
				return err
			}
		}
	}
	d.decoys = nil
	home, err := d.home()
	if err != nil {
		return err
	}
	return errors.Join(os.RemoveAll(filepath.Join(home, decoysFileName)), clearDecoyFiles(home))
}

// clearDecoyFiles removes the command and the lists with the names.
func clearDecoyFiles(home string) error {
	err := os.RemoveAll(filepath.Join(home, decoysScriptName))
	for _, paths := range setupFiles(home) {
		for _, path := range paths {
			if strings.HasPrefix(filepath.Base(path), decoysDirPrefix) {
				err = errors.Join(err, os.RemoveAll(path))
			}
		}
	}
	return err
}

// resumeDecoys goes on with the decoys that an earlier run of kyuu serve waited for.
func (d *serverDesk) resumeDecoys(ctx context.Context) {
	home, err := d.home()
	if err != nil {
		return
	}
	p := &pendingDecoys{}
	raw, err := readFileLimit(filepath.Join(home, decoysFileName), 1<<20)
	if err == nil {
		err = json.Unmarshal(raw, p)
	}
	if err == nil && attemptID.MatchString(p.Attempt) && len(p.Servers) > 0 && len(p.Servers) == len(p.Jobs) {
		p.dir = filepath.Join(home, decoysDirPrefix+p.Attempt)
		if _, err := os.Stat(p.dir); err == nil && p.Command == "sh "+shellArg(filepath.Join(home, decoysScriptName)) || p.Finished && p.complete() {
			d.decoys = p
			return
		}
	}
	if err := d.dropDecoys(ctx); err != nil {
		d.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
	}
}

// lookDecoys sees how far the command for decoys is.
func (d *serverDesk) lookDecoys(ctx context.Context) {
	p, now := d.decoys, d.g.nowUTC()
	if p.Finished && p.complete() {
		if now.Sub(p.Ended) > decoysShown {
			d.endDecoys(ctx)
		}
		return
	}
	_, err := os.Stat(filepath.Join(p.dir, "finished"))
	finished := err == nil
	changed := finished != p.Finished // a second run can end before the next look, so the steps count too
	for i := range p.Servers {
		s := &p.Servers[i]
		if s.Step == "done" {
			continue
		}
		step, why := "wait", ""
		if said, err := readFileLimit(p.done(i), 1<<20); err == nil {
			if step = "done"; string(said) == staysMark+"\n" {
				why, s.File = "stays", p.Jobs[i].File
			}
		} else if state, err := readFileLimit(p.done(i)+".state", 4096); err == nil {
			if step, why = "run", decoyFailure(string(state), s.Login); why != "" {
				step = "failed"
			}
		}
		if step == s.Step && why == s.Why {
			continue
		}
		if step == "done" || why == "taken" {
			if err := d.decoyThere(ctx, i, step == "done"); err != nil {
				if ctx.Err() == nil && !store.Passing(err) {
					d.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
				}
				return // the next look tries again
			}
		}
		s.Step, s.Why, changed = step, why, true
	}
	if !changed {
		if now.Sub(p.Since) > pendingFor { // the command can have ended long ago, while KYUU did not run
			d.endDecoys(ctx)
		}
		return
	}
	if p.Finished = finished; finished {
		p.Ended = now
	}
	if err := d.keepDecoys(); err != nil {
		d.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
	}
	if finished && p.complete() {
		if home, err := d.home(); err == nil {
			_ = clearDecoyFiles(home)
		}
	}
	d.changed()
}

// decoyThere records that the server number i got its scripts, and lost its old decoys. With done it also got the new one.
func (d *serverDesk) decoyThere(ctx context.Context, i int, done bool) error {
	p, now := d.decoys, d.g.nowUTC()
	job, s := p.Jobs[i], p.Servers[i]
	for _, old := range job.Takes {
		if err := d.st.SetLoginDecoyState(ctx, old, core.LoginDecoyRetired, now); err != nil {
			return err
		}
	}
	if done && job.Trap != "" {
		if err := d.st.SetLoginDecoyState(ctx, job.Trap, core.LoginDecoyPlaced, now); err != nil {
			return err
		}
	}
	if err := errors.Join(d.st.SaveLoginWay(ctx, s.ID, s.Login, job.KeyFile), d.st.WatchLogins(ctx, s.ID)); err != nil {
		return err
	}
	d.waysAt = time.Time{}
	if done {
		_ = os.RemoveAll(filepath.Join(p.dir, strconv.Itoa(i+1)))
	}
	if d.placed != nil {
		d.placed()
	}
	return nil
}

func (d *serverDesk) endDecoys(ctx context.Context) {
	if err := d.dropDecoys(ctx); err == nil {
		d.changed()
	}
}

// waysNow returns how the person logs in to each server: as they did last, with a key of theirs that an administrator of the
// server has, or as root. It also returns the servers as the last audit saw them.
func (d *serverDesk) waysNow(ctx context.Context) ([]dashboard.DecoyWay, map[string]*remediation.Host, error) {
	now := d.g.nowUTC()
	if age := now.Sub(d.waysAt); !d.waysAt.IsZero() && age >= 0 && age < waysKept {
		return d.wayList, d.wayHosts, nil
	}
	watches, err := d.st.LoginWatches(ctx)
	if err != nil {
		return nil, nil, err
	}
	var facts []core.Fact
	for _, kind := range []string{collectors.FactHostMeta, collectors.FactHostUser, collectors.FactHostAuthKey, collectors.FactHostSSHD} {
		some, err := d.st.ListFacts(ctx, "", kind)
		if err != nil {
			return nil, nil, err
		}
		facts = append(facts, some...)
	}
	hosts, own := remediation.Hosts(facts), ownKeys()
	ways := []dashboard.DecoyWay{}
	for _, t := range d.cfg.Targets {
		if t.Type != core.TargetTypeSSH {
			continue
		}
		w := dashboard.DecoyWay{ID: t.ID, No: whyNoDecoy(t, hosts[t.ID])}
		way, sure := knownWay(watches[t.ID], hosts[t.ID], own)
		if w.No == "" {
			w.DecoyLogin, w.Sure = way, sure
			w.Read = readsLogins(watches[t.ID])
		}
		if h := hosts[t.ID]; !sure && w.No == "account" && h != nil {
			if a := h.Account(t.SSHUser); a != nil && a.Admin { // KYUU has no account of its own there
				way, sure = dashboard.DecoyLogin{Login: a.Name}, true
			}
		}
		if w.No != "windows" && sure {
			w.SSH = sshCommand(t, way, hosts[t.ID])
			addr, err := netip.ParseAddr(t.Host)
			w.Direct = err == nil && containment.IsPublicUnicast(addr)
		}
		ways = append(ways, w)
	}
	d.wayList, d.wayHosts, d.waysAt = ways, hosts, now
	return ways, hosts, nil
}

// sshCommand returns the command that logs in to t as the person does, or "" for a login that the server no longer takes.
func sshCommand(t core.TargetConfig, way dashboard.DecoyLogin, h *remediation.Host) string {
	if _, err := netip.ParseAddr(t.Host); err != nil && !hostName.MatchString(t.Host) || !loginName.MatchString(way.Login) {
		return ""
	}
	if h != nil {
		if a := h.Account(way.Login); a != nil && (a.Expired || noRootLogin(h) && a.Name == "root") {
			return ""
		}
	}
	command := "ssh "
	if port := cmp.Or(t.SSHPort, 22); port != 22 {
		command += "-p " + strconv.Itoa(port) + " "
	}
	if way.KeyFile != "" {
		command += "-o IdentitiesOnly=yes -i " + shellArg(way.KeyFile) + " "
	}
	return command + shellArg(way.Login+"@"+t.Host)
}

func noRootLogin(h *remediation.Host) bool {
	return h.SSHD != nil && (h.SSHD.RootLogin == "no" || h.SSHD.RootLogin == "forced-commands-only")
}

func knownWay(w core.LoginWatch, h *remediation.Host, own map[string]string) (dashboard.DecoyLogin, bool) {
	if w.Login != "" {
		if _, err := os.Stat(w.KeyFile); w.KeyFile != "" && err != nil {
			return dashboard.DecoyLogin{Login: w.Login}, true
		}
		return dashboard.DecoyLogin{Login: w.Login, KeyFile: w.KeyFile}, true
	}
	var found dashboard.DecoyLogin
	if h != nil {
		for _, a := range h.Accounts {
			if !a.Admin || a.Expired || !loginName.MatchString(a.Name) || a.Name == "root" && noRootLogin(h) {
				continue
			}
			for _, k := range a.Keys {
				if file := own[k.Fingerprint]; file != "" && !k.ForcedCommand && (found.Login == "" || a.Name == "root") {
					found = dashboard.DecoyLogin{Login: a.Name, KeyFile: file}
				}
			}
		}
	}
	if found.Login != "" {
		return found, true
	}
	return dashboard.DecoyLogin{Login: "root"}, false
}

// ownKeys returns the key files of the person by fingerprint. It reads only the public halves.
func ownKeys() map[string]string {
	out := map[string]string{}
	files, _ := filepath.Glob(filepath.Join(collectors.ExpandHome("~/.ssh"), "*.pub"))
	slices.Sort(files)
	for _, public := range files {
		file := strings.TrimSuffix(public, ".pub")
		if _, err := os.Stat(file); err != nil {
			continue
		}
		if fingerprint := loginKeyFingerprint(file); fingerprint != "" && out[fingerprint] == "" {
			out[fingerprint] = file
		}
	}
	return out
}

// TestDecoy logs in to the server that a decoy points to, with a name that is in no decoy, and looks for that in the log the
// way loginWatch does. Nothing of it counts as an intrusion.
func (d *serverDesk) TestDecoy(ctx context.Context, id string) (dashboard.DecoyTest, error) {
	var out dashboard.DecoyTest
	all, err := d.st.LoginDecoys(ctx)
	if err != nil {
		return out, err
	}
	i := slices.IndexFunc(all, func(l core.LoginDecoy) bool { return l.TrapID == id && l.State == core.LoginDecoyPlaced })
	if i < 0 {
		return out, noDecoyAt(id)
	}
	at := slices.IndexFunc(d.cfg.Targets, func(t core.TargetConfig) bool { return t.ID == all[i].PointsTo && t.Type == core.TargetTypeSSH })
	if at < 0 {
		out.Why = "gone"
		return out, nil
	}
	t := d.cfg.Targets[at]
	vault, err := d.key.open(d.cfg, "", false)
	if err != nil {
		out.Why = "locked"
		return out, nil
	}
	logins := newLoginReader(d.g, vault)
	last, err := d.testNow(ctx, t.ID)
	if err != nil {
		return out, err
	}

	name := traps.LoginName()
	names := map[string]core.LoginDecoy{sha256Hex(name): all[i]}
	began := time.Now()
	if err := logins.try(ctx, t, name); err != nil {
		if out.Why = whyUnread(err); out.Why == "unreachable" { // so it counts nothing
			err = d.st.SaveLoginTest(ctx, t.ID, last)
		} else {
			err = nil
		}
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, testWaits)
	defer cancel()
	for {
		read, err := logins.read(ctx, t, d.g.nowUTC().Add(-10*time.Minute))
		switch {
		case err == nil:
			out.Why = "not_seen"
			for _, use := range usesIn(read, names) {
				out = dashboard.DecoyTest{Seen: true, Seconds: int(math.Ceil(time.Since(began).Seconds())), From: use.Source}
				return out, nil
			}
		case out.Why == "" || ctx.Err() == nil:
			out.Why = whyUnread(err)
		}
		select {
		case <-ctx.Done():
			return out, nil
		case <-time.After(2 * time.Second):
		}
	}
}

// testNow records that KYUU is about to try a login at a server, and returns when it last did.
func (d *serverDesk) testNow(ctx context.Context, server string) (time.Time, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	watches, err := d.st.LoginWatches(ctx)
	if err != nil {
		return time.Time{}, err
	}
	now, last := d.g.nowUTC(), watches[server].TestedAt
	if ago := now.Sub(last); ago >= 0 && ago < testAgain { // the clock may have been set back
		return last, &dashboard.CodedError{Code: dashboard.CodeTriedLately, Err: fmt.Errorf("app: %s was tried less than %v ago", server, testAgain)}
	}
	return last, d.st.SaveLoginTest(ctx, server, now)
}

// loginDecoys tells the page where decoys are, and whether KYUU would see that somebody uses them.
func loginDecoys(st *store.Store, cfg *core.Config, now func() time.Time) func(context.Context) ([]dashboard.HomeLoginDecoy, error) {
	return func(ctx context.Context) ([]dashboard.HomeLoginDecoy, error) {
		all, err := st.LoginDecoys(ctx)
		if err != nil {
			return nil, err
		}
		watches, err := st.LoginWatches(ctx)
		if err != nil {
			return nil, err
		}
		known := func(id string) bool {
			return slices.ContainsFunc(cfg.Targets, func(t core.TargetConfig) bool { return t.ID == id })
		}
		var out []dashboard.HomeLoginDecoy
		for _, l := range all {
			if l.State != core.LoginDecoyPlaced || !known(l.Server) {
				continue
			}
			w := watches[l.PointsTo]
			view := dashboard.HomeLoginDecoy{
				ID: l.TrapID, Server: l.Server, PointsTo: l.PointsTo, File: l.File, Alone: l.Server == l.PointsTo,
				State: "on", PlacedAt: l.PlacedAt.Format(time.RFC3339),
			}
			if !w.ReadAt.IsZero() {
				view.ReadAt = w.ReadAt.Format(time.RFC3339)
			}
			switch {
			case !known(l.PointsTo):
				view.State, view.Why = "blind", "gone"
			case !w.Watched:
				view.State, view.Why = "blind", "old_script"
			case w.Error != "":
				view.State, view.Why = "blind", w.Error
			case now().Sub(w.ReadAt) > readLately:
				view.State = "checking"
			case now().Sub(w.CutAt) < cutShown:
				view.Why = "cut"
			}
			out = append(out, view)
		}
		return out, nil
	}
}

// removeDecoys returns the commands that take the decoys off a server. They set kept when one stays.
func removeDecoys(on []core.LoginDecoy) string {
	var b strings.Builder
	for _, l := range on {
		stays := ""
		if l.State == core.LoginDecoyPlaced { // of the others KYUU does not know that they were there
			stays = fmt.Sprintf(" elif [ -e %[1]s ] || [ -L %[1]s ]; then echo %[2]s; kept=1;", shellArg(l.File), shellArg("Kept: "+l.File+", which somebody changed."))
		}
		fmt.Fprintf(&b, `if [ -f %[1]s ] && [ ! -L %[1]s ] && [ "$(sha256sum < %[1]s | cut -c1-64)" = %[2]s ]; then rm -f %[1]s;%[3]s fi`+"\n", shellArg(l.File), shellArg(l.ContentSum), stays)
	}
	return b.String()
}

// forgetDecoys follows the removal of a server. Whoever read its decoys can still use them elsewhere.
func (d *serverDesk) forgetDecoys(ctx context.Context, server string, on []core.LoginDecoy) error {
	// The last command would still put a file there, or the page would offer to try again.
	if d.decoys != nil && slices.ContainsFunc(d.decoys.Servers, func(s dashboard.DecoyStep) bool { return s.ID == server }) {
		if err := d.dropDecoys(ctx); err != nil {
			return err
		}
	}
	for _, l := range on {
		if err := d.st.SetLoginDecoyState(ctx, l.TrapID, core.LoginDecoyRetired, d.g.nowUTC()); err != nil {
			return err
		}
	}
	return d.st.ForgetLogins(ctx, server)
}
