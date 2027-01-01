package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const moveDirPrefix = "kyuu-move-"

// MoveOptions are the arguments of kyuu move. Without any it only lists.
type MoveOptions struct {
	Servers []string // names from the SSH settings or addresses. With Fail2ban or Undo: servers in kyuu.yaml
	All     bool
	// Fail2ban is one of dashboard.Fail2banReplace, Fail2banBoth and Fail2banReturn.
	Fail2ban string
	Never    []string // addresses that KYUU is never to block, or "all" for what fail2ban never blocks
	Undo     bool
}

// MoveReport is what kyuu move found or did.
type MoveReport struct {
	dashboard.FoundServers
	Fail2ban []dashboard.Fail2banServer `json:"fail2ban"`
	Never    []dashboard.NeverBlocked   `json:"never"`
	Did      string                     `json:"did,omitempty"` // "connect", "block" or "remove"
	Steps    []dashboard.BringStep      `json:"steps,omitempty"`
	Kept     []string                   `json:"kept,omitempty"` // the addresses that KYUU never blocks from now on
}

// moveTerminal is the run of kyuu move that a serverDesk works for.
type moveTerminal struct {
	dir string // for its scripts, apart from those of a kyuu serve that runs meanwhile
}

// RunMove connects the servers in the SSH settings of the person, and takes over what their fail2ban was told.
func RunMove(ctx context.Context, g GlobalOptions, opts MoveOptions) (rep *MoveReport, err error) {
	if runtime.GOOS == "windows" {
		return nil, errors.New("app: kyuu move needs the ssh of Linux or macOS")
	}
	cfg, exists, err := initConfig(g.configFile())
	if err != nil {
		return nil, err
	}
	l := terminalLang(&cfg)
	settle := opts.Fail2ban != "" || len(opts.Never) > 0
	connect := !settle && !opts.Undo && (opts.All || len(opts.Servers) > 0)
	rep = &MoveReport{FoundServers: dashboard.FoundServers{File: sshConfigFile, Servers: append([]dashboard.FoundServer{}, findServers(ctx, cfg.Targets)...)}}
	if !exists && !connect { // there is nothing to open, and a list creates no files
		if settle || opts.Undo {
			return nil, fmt.Errorf("app: no servers in %s", g.configFile())
		}
		rep.list(g, l)
		return rep, nil
	}

	mutate := connect || settle || opts.Undo
	if mutate {
		_, passphrase, err := openVaultIfNeeded(g, &cfg, true)
		if err != nil {
			return nil, err
		}
		g.Passphrase = firstNonEmpty(passphrase, g.Passphrase)
	}
	rt, err := openEnforcement(g, EnforceOptions{}, mutate)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	quiet := func() {}
	desk := &serverDesk{enforcer: rt.enforcer, setupDesk: &setupDesk{key: &vaultKey{g: g}, g: g, cfg: &cfg, st: rt.store, changed: quiet,
		load: func(GlobalOptions) (*core.Config, error) { return &cfg, nil }, restart: func(*serveConfig) {},
		say: func(line string) { _, _ = fmt.Fprintln(g.stderr(), line) }}}
	rep.Fail2ban, rep.Never = desk.fail2ban(ctx)
	if !mutate {
		rep.list(g, l)
		return rep, nil
	}

	dir, err := os.MkdirTemp("", moveDirPrefix)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	desk.terminal = &moveTerminal{dir: dir}
	switch {
	case connect:
		err = desk.connectNamed(ctx, rep, opts, l)
	case opts.Undo:
		if len(opts.Servers) == 0 {
			return nil, errors.New("app: name the servers that KYUU is to leave")
		}
		err = desk.UndoBring(ctx, dashboard.UndoRequest{IDs: opts.Servers, Lang: l.Code()})
	default:
		err = desk.settleNamed(ctx, rep, opts, l)
	}
	if err != nil {
		return nil, err
	}
	if desk.bring != nil {
		if err := desk.runHere(ctx); err != nil {
			return nil, err
		}
		rep.Did, rep.Steps = desk.bring.Do, desk.bring.Servers
		if desk.cfg, err = core.LoadConfig(g.configFile()); err != nil { // as the command left it
			return nil, err
		}
	}
	rep.Fail2ban, rep.Never = desk.fail2ban(ctx)
	rep.say(g, l, opts)
	if left := rep.named(false); len(left) > 0 {
		return rep, fmt.Errorf("app: not done: %s", strings.Join(left, ", "))
	}
	return rep, nil
}

func (d *serverDesk) connectNamed(ctx context.Context, rep *MoveReport, opts MoveOptions, l wording.Lang) error {
	req := dashboard.BringRequest{Lang: l.Code()}
	if opts.All {
		for _, s := range rep.Servers {
			if s.No == "" {
				req.Names = append(req.Names, s.Name)
			}
		}
	}
	for _, name := range opts.Servers {
		if slices.ContainsFunc(rep.Servers, func(s dashboard.FoundServer) bool { return s.Name == name }) {
			req.Names = append(req.Names, name)
		} else {
			req.Lines += name + "\n"
		}
	}
	return d.BringServers(ctx, req)
}

func (d *serverDesk) settleNamed(ctx context.Context, rep *MoveReport, opts MoveOptions, l wording.Lang) error {
	req := dashboard.Fail2banRequest{Do: opts.Fail2ban, Lang: l.Code()}
	if req.Do != "" {
		if req.IDs = opts.Servers; len(req.IDs) == 0 {
			for _, s := range rep.Fail2ban {
				req.IDs = append(req.IDs, s.ID)
			}
		}
		if len(req.IDs) == 0 {
			return errors.New("app: KYUU knows no server with fail2ban. Run kyuu audit first")
		}
	}
	for _, address := range opts.Never {
		if address != "all" {
			req.Never = append(req.Never, address)
			continue
		}
		for _, n := range rep.Never {
			if n.No == "" {
				req.Never = append(req.Never, n.Address)
			}
		}
	}
	rep.Kept = req.Never
	return d.SettleFail2ban(ctx, req)
}

// runHere runs the command for several servers in this terminal, and writes what it did into kyuu.yaml.
func (d *serverDesk) runHere(ctx context.Context) error {
	p := d.bring
	cmd := exec.CommandContext(ctx, "sh", filepath.Join(d.terminal.dir, bringScriptName))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = d.g.stdin(), d.g.stderr(), d.g.stderr()
	// The scripts end the login that they share.
	cmd.Cancel, cmd.WaitDelay = func() error { return cmd.Process.Signal(os.Interrupt) }, 10*time.Second
	err := cmd.Run()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		return err
	}
	p.steps()
	if ready := p.fresh(); len(ready) > 0 {
		return d.takeIn(context.WithoutCancel(ctx), p, ready) // those are done, also when the person stops here
	}
	return ctx.Err()
}

// named lists the servers of the command that are done, or those that are not.
func (r *MoveReport) named(done bool) (out []string) {
	for _, s := range r.Steps {
		if (s.Step == "done") == done {
			out = append(out, s.ID)
		}
	}
	return out
}

// list says what there is to move.
func (r *MoveReport) list(g GlobalOptions, l wording.Lang) {
	print := func(format string, args ...any) { _, _ = fmt.Fprintf(g.stdout(), format+"\n", args...) }
	if len(r.Servers) == 0 {
		print(" KYUU move · %s", l.Say("moveNone", wording.Vars{"file": r.File, "cmd": "kyuu move root@203.0.113.10"}))
	} else {
		print(" KYUU move · %s", l.Say("moveFound", wording.Vars{"file": r.File, "n": len(r.Servers)}))
	}
	free := false
	for _, s := range r.Servers {
		why := map[string]string{"connected": "moveHas", "jump": "moveJump", "address": "moveOdd"}[s.No]
		if why != "" {
			why = l.Say(why, nil)
		}
		free = free || s.No == ""
		print("%s", strings.TrimRight(fmt.Sprintf("   %-20s  %-36s  %s", clean(s.Name), clean(s.Login+"@"+shownAddress(s.Host, s.Port)), why), " "))
	}
	if free {
		print(" %s", l.Label(l.Say("moveConnect", nil), "kyuu move --all | kyuu move <name>..."))
	}
	r.old(g, l)
}

func clean(s string) string { return core.SanitizeUntrustedText(s, 120) }

// old says what the servers had before KYUU, and how to move it.
func (r *MoveReport) old(g GlobalOptions, l wording.Lang) {
	if len(r.Fail2ban) == 0 && len(r.Never) == 0 {
		return
	}
	print := func(format string, args ...any) { _, _ = fmt.Fprintf(g.stdout(), format+"\n", args...) }
	print("\n %s", l.Say("moveOld", nil))
	open := false
	for _, s := range r.Fail2ban {
		state := "moveRuns"
		switch {
		case s.Failed:
			state = "moveFailed"
		case s.State == containment.Fail2banStopped:
			state = "moveReplaced"
		case s.Waits:
			state = "moveWaits"
		case s.Blocks:
			state = "moveBoth"
		default:
			open = true
		}
		print("   %-20s  %s", clean(s.ID), l.Say(state, nil))
	}
	if open {
		print(" %s", l.Label(l.Say("moveChoose", nil), "kyuu move --fail2ban replace | both"))
	}
	takes := false
	for i, n := range r.Never {
		if i == 0 {
			print(" %s", l.Say("moveNever", nil))
		}
		why := map[string]string{"name": "moveName", "wide": "moveWide"}[n.No]
		if why != "" {
			why = l.Say(why, nil)
		}
		takes = takes || why == ""
		print("%s", strings.TrimRight(fmt.Sprintf("   %-20s  %s  %s", clean(n.Address), l.List(n.Servers), why), " "))
	}
	if takes {
		print(" %s", l.Label(l.Say("moveTake", nil), "kyuu move --never-block all"))
	}
}

// say tells what kyuu move did, and how to go on.
func (r *MoveReport) say(g GlobalOptions, l wording.Lang, opts MoveOptions) {
	print := func(line string) { _, _ = fmt.Fprintf(g.stdout(), " KYUU move · %s\n", line) }
	if len(r.Kept) > 0 {
		print(l.Say("moveKept", wording.Vars{"list": l.List(r.Kept)}))
	}
	if done := r.named(true); len(done) > 0 {
		key := map[string]string{bringConnect: "moveConnected", bringBlock: "moveSet", bringRemove: "moveCleared"}[r.Did]
		print(l.Say(key, wording.Vars{"n": len(done), "list": l.List(done)}))
		if r.Did == bringConnect {
			print(l.Label(l.Say("moveCheck", nil), "kyuu audit"))
		}
	}
	if opts.Fail2ban != "" {
		if opts.Fail2ban == dashboard.Fail2banReplace {
			print(l.Say("moveServe", nil))
		}
		r.old(g, l)
	}
}
