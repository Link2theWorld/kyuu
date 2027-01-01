package containment

import (
	"context"
	"errors"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// What kyuu-enforce says about the fail2ban of a server, see core.ServerCheck.Fail2ban.
const (
	Fail2banRuns    = "on"
	Fail2banFree    = "free" // it runs, and the owner lets KYUU stop it
	Fail2banStopped = "kyuu" // by KYUU, which blocks in its place
)

const (
	enforcementStateFail2ban = "fail2ban:" // and the server: what its owner wants

	fail2banWanted = "wanted" // KYUU is to take the place of fail2ban as soon as it can block there
	fail2banDone   = "done"   // it did. A fail2ban that runs again was started by a person, and KYUU leaves it alone
)

// Ledger actions for the fail2ban of a server.
const (
	LedgerFail2banStopped = "enforcement.fail2ban_stopped"
	LedgerFail2banStarted = "enforcement.fail2ban_started"
)

// ReplaceFail2ban has KYUU take the place of fail2ban on a server. The next check that can read the firewall there does it,
// so that somebody always blocks. While KYUU only watches, fail2ban runs.
func (e *Enforcer) ReplaceFail2ban(ctx context.Context, server string) error {
	return e.cfg.Store.SetEnforcementState(ctx, enforcementStateFail2ban+server, fail2banWanted)
}

// CheckServer reads the rules on a server now instead of within the next minute.
func (e *Enforcer) CheckServer(ctx context.Context, server string) EnforcementReport {
	return e.check(ctx, server)
}

// ReturnFail2ban starts the fail2ban that KYUU stopped on a server. When that fails, every check tries again.
func (e *Enforcer) ReturnFail2ban(ctx context.Context, server, actor string) error {
	if err := e.cfg.Store.SetEnforcementState(ctx, enforcementStateFail2ban+server, ""); err != nil {
		return err
	}
	ck := e.lastCheck(ctx, server)
	err := e.switchFail2ban(ctx, &ck, EnforceFail2banOn, actor)
	return errors.Join(err, e.saveCheck(ctx, ck))
}

// WantsFail2ban reports whether KYUU is still to take the place of fail2ban on a server.
func (e *Enforcer) WantsFail2ban(ctx context.Context, server string) bool {
	wish, err := e.cfg.Store.EnforcementState(ctx, enforcementStateFail2ban+server)
	return err == nil && wish == fail2banWanted
}

func (e *Enforcer) switchFail2ban(ctx context.Context, ck *core.ServerCheck, op EnforceOp, actor string) error {
	rc, err := e.ask(ctx, ck.Server, EnforceRequest{Op: op})
	if err != nil {
		ck.Fail2banError = core.SanitizeUntrustedText(err.Error(), 240)
		return err
	}
	action := LedgerFail2banStarted
	if op == EnforceFail2banOff {
		action = LedgerFail2banStopped
	}
	ck.Fail2ban, ck.Fail2banError = rc.Fail2ban, ""
	_, err = writeLedger(e.cfg.Ledger, action, actor, "enforcement", map[string]string{"server": ck.Server})
	return err
}

// fail2banWaits reports whether the next check has something to do about fail2ban, as far as the last one can tell.
func (e *Enforcer) fail2banWaits(ctx context.Context, last core.ServerCheck) bool {
	wish, err := e.cfg.Store.EnforcementState(ctx, enforcementStateFail2ban+last.Server)
	if err != nil || last.Fail2ban == "" {
		return false
	}
	mode, err := e.EffectiveMode(ctx)
	if err != nil {
		return false
	}
	if last.Fail2ban == Fail2banStopped {
		return wish == "" || !adds(mode)
	}
	return wish == fail2banWanted && adds(mode)
}

// settleFail2ban brings the fail2ban of a server in line with what its owner wants and with the mode, after a check that
// read the firewall there.
func (e *Enforcer) settleFail2ban(ctx context.Context, ck *core.ServerCheck) error {
	key := enforcementStateFail2ban + ck.Server
	wish, err := e.cfg.Store.EnforcementState(ctx, key)
	if err != nil || wish == "" && ck.Fail2ban != Fail2banStopped {
		return err
	}
	mode, err := e.EffectiveMode(ctx)
	if err != nil {
		return err
	}
	next := wish
	switch {
	case !adds(mode) && wish != "":
		next = fail2banWanted // for when KYUU blocks again
	case wish == fail2banWanted && ck.Fail2ban != Fail2banStopped && ck.Fail2ban != "":
		if err := e.switchFail2ban(ctx, ck, EnforceFail2banOff, e.cfg.Actor); err != nil {
			return err
		}
		next = fail2banDone
	case wish == fail2banWanted:
		next = fail2banDone
	}
	if next != wish {
		err = e.cfg.Store.SetEnforcementState(ctx, key, next)
	}
	if ck.Fail2ban == Fail2banStopped && (!adds(mode) || wish == "") {
		err = errors.Join(err, e.switchFail2ban(ctx, ck, EnforceFail2banOn, e.cfg.Actor))
	}
	return err
}
