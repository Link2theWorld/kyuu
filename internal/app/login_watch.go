package app

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	loginsEvery  = 2 * time.Minute
	loginsRetry  = 15 * time.Minute // the longest wait after readings that failed
	loginsAtOnce = 8
	readLately   = 10 * time.Minute
	cutShown     = 24 * time.Hour
	usesKept     = 30 * 24 * time.Hour // a server says at most what happened in 14 days
)

// loginReader asks the servers over SSH with the same key as the audit.
type loginReader struct {
	read func(ctx context.Context, t core.TargetConfig, since time.Time) (target.TriedLogins, error)
	try  func(ctx context.Context, t core.TargetConfig, name string) error
}

func newLoginReader(g GlobalOptions, vault *security.Vault) loginReader {
	col := target.NewEphemeralSSHCollector(vault)
	return loginReader{
		read: func(ctx context.Context, t core.TargetConfig, since time.Time) (target.TriedLogins, error) {
			t, err := withSSHKey(g, vault, t)
			if err != nil {
				return target.TriedLogins{}, err
			}
			return col.Tried(ctx, t, since)
		},
		try: col.TryLogin,
	}
}

// whyUnread names for the page why KYUU could not read the logins of a server.
func whyUnread(err error) string {
	switch {
	case errors.Is(err, target.ErrLookNotInstalled):
		return "old_script"
	case errors.Is(err, collectors.ErrVaultRequired):
		return "locked"
	}
	switch wording.MissReason(err.Error()) {
	case "login", "no_key", "permission", "host_key", "host_key_changed":
		return "login"
	case "unreachable":
		return "unreachable"
	}
	return "no_log"
}

// loginUse is a login with the name of a decoy.
type loginUse struct {
	target.TriedLogin
	decoy core.LoginDecoy
}

// usesIn finds the decoys among the names that a server lists. The others are none of KYUU's business, and stay nowhere.
func usesIn(read target.TriedLogins, names map[string]core.LoginDecoy) []loginUse {
	var out []loginUse
	for _, row := range read.Rows {
		if decoy, ok := names[sha256Hex(row.Name)]; ok {
			out = append(out, loginUse{row, decoy})
		}
	}
	return out
}

// loginWatch looks every two minutes for somebody who uses a decoy of the page. The names in the decoys never leave this
// computer: the servers list the names that somebody tried, and KYUU compares them here.
type loginWatch struct {
	g        GlobalOptions
	targets  []core.TargetConfig
	st       *store.Store
	receiver *traps.Receiver
	logins   loginReader
	say      func(string)
	changed  func()
	placed   chan struct{}              // a server just got a decoy
	renew    func() (loginReader, bool) // with a key that came into the vault since

	mu     sync.Mutex
	failed map[string]int
	wait   map[string]time.Time
}

func (w *loginWatch) run(ctx context.Context) {
	tick := time.NewTicker(loginsEvery)
	defer tick.Stop()
	for {
		if err := w.round(ctx); err != nil && ctx.Err() == nil {
			w.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-w.placed: // with new scripts, so earlier failures say nothing
			w.mu.Lock()
			clear(w.wait)
			w.mu.Unlock()
			if logins, ok := w.renew(); ok {
				w.logins = logins
			}
		}
	}
}

// round asks each server with a decoy that points to it once.
func (w *loginWatch) round(ctx context.Context) error {
	now := w.g.nowUTC()
	decoys, err := w.st.LoginDecoys(ctx)
	if err != nil {
		return err
	}
	names := make(map[string]core.LoginDecoy, len(decoys))
	for _, d := range decoys {
		if d.State != core.LoginDecoyRetired || now.Sub(d.RetiredAt) < namesCompared {
			names[d.NameSum] = d
		}
	}
	if len(names) == 0 {
		return nil
	}
	watches, err := w.st.LoginWatches(ctx)
	if err != nil {
		return err
	}
	var (
		wg   sync.WaitGroup
		busy = make(chan struct{}, loginsAtOnce)
	)
	for _, t := range w.targets {
		if !watches[t.ID].Watched || t.Type != core.TargetTypeSSH || w.waits(t.ID, now) {
			continue
		}
		wg.Go(func() {
			busy <- struct{}{}
			defer func() { <-busy }()
			if err := w.look(ctx, t, watches[t.ID], names); err != nil && ctx.Err() == nil {
				w.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
			}
		})
	}
	wg.Wait()
	return w.st.PruneLoginUses(ctx, now.Add(-usesKept))
}

func (w *loginWatch) waits(server string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	until := w.wait[server]
	return now.Before(until) && until.Sub(now) <= loginsRetry // the clock may have been set back
}

// after records how a reading went, and returns when the next one is due.
func (w *loginWatch) after(server string, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed == nil {
		w.failed, w.wait = map[string]int{}, map[string]time.Time{}
	}
	if ok {
		delete(w.failed, server)
		delete(w.wait, server)
		return
	}
	w.failed[server]++
	// The rounds come every loginsEvery, so the wait ends a little before one.
	w.wait[server] = w.g.nowUTC().Add(min(loginsEvery<<min(w.failed[server]-1, 4), loginsRetry) - 10*time.Second)
}

// look reads the logins of one server since the last reading, and tells about each use of a decoy before it remembers that
// it did: after a crash KYUU says something twice rather than never.
func (w *loginWatch) look(ctx context.Context, t core.TargetConfig, last core.LoginWatch, names map[string]core.LoginDecoy) error {
	made := w.g.nowUTC()
	for _, d := range names {
		if d.PointsTo == t.ID && d.MadeAt.Before(made) {
			made = d.MadeAt
		}
	}
	since := last.ReadUntil.Add(-time.Minute)
	if last.ReadUntil.IsZero() {
		since = made.Add(-time.Hour)
	}
	read, err := w.logins.read(ctx, t, since)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		w.after(t.ID, false)
		if why := whyUnread(err); why != last.Error {
			err = w.st.SaveLoginRead(ctx, core.LoginWatch{Server: t.ID, Error: why})
			w.changed()
			return err
		}
		return nil
	}
	now := w.g.nowUTC()
	for _, use := range usesIn(read, names) {
		if read.Self != "" && core.ClientKey(use.Source) == core.ClientKey(read.Self) {
			// KYUU runs there too, so it may be the owner. A server that KYUU may not ask for its logins cannot tell.
			if err := w.seeOwner(ctx, t, read.Self, now); err != nil {
				return err
			}
		}
		if err := w.tell(ctx, t, use, now.Add(-max(read.Now.Sub(use.Last), 0))); err != nil {
			return err // the next round reads this again
		}
	}
	w.after(t.ID, true)
	next := core.LoginWatch{Server: t.ID, ReadUntil: read.Now, ReadAt: now, CutAt: last.CutAt}
	// The log of a new server is often shorter than the hour before its first decoy.
	if read.Cut && (!last.ReadUntil.IsZero() || now.Sub(made) > time.Hour) {
		next.CutAt = now
	}
	err = w.st.SaveLoginRead(ctx, next)
	if last.Error != "" || now.Sub(last.ReadAt) > readLately || next.CutAt.Sub(last.CutAt) > cutShown {
		w.changed()
	}
	return err
}

// seeOwner keeps KYUU from blocking its own address by itself, here and at Cloudflare.
func (w *loginWatch) seeOwner(ctx context.Context, t core.TargetConfig, source string, at time.Time) error {
	addr, err := netip.ParseAddr(source)
	if err != nil {
		return nil
	}
	address, ok := core.OwnerAddress(addr)
	if !ok {
		return nil
	}
	return w.st.SeeOwner(ctx, core.Owner{Address: address, How: core.OwnerByKey, Account: t.SSHUser, Server: t.ID, LastSeen: at})
}

func (w *loginWatch) tell(ctx context.Context, t core.TargetConfig, use loginUse, at time.Time) error {
	seen, err := w.st.SeenLoginUse(ctx, use.decoy.TrapID, t.ID, use.Source, use.Last)
	if err != nil || seen {
		return err
	}
	trap, err := w.st.GetTrap(ctx, use.decoy.TrapID)
	if err != nil {
		return err
	}
	from, err := w.serverAt(ctx, use.Source, t.ID)
	if err != nil {
		return err
	}
	w.receiver.LoginTried(ctx, *trap, traps.LoginUse{Source: use.Source, SeenOn: t.ID, FromServer: from, At: at, Logged: use.Last})
	return w.st.MarkLoginUse(ctx, use.decoy.TrapID, t.ID, use.Source, use.Last)
}

// serverAt returns the server of the owner that has an address, or "".
func (w *loginWatch) serverAt(ctx context.Context, source, seenOn string) (string, error) {
	addr, err := netip.ParseAddr(source)
	if err != nil {
		return "", nil
	}
	if addr.IsLoopback() {
		return seenOn, nil
	}
	for _, t := range w.targets {
		if slices.Contains(enforcementTargetAddrs([]core.TargetConfig{t}), addr) {
			return t.ID, nil
		}
	}
	var facts []core.Fact
	for _, kind := range []string{collectors.FactHostMeta, collectors.FactHostNetwork} {
		some, err := w.st.ListFacts(ctx, "", kind)
		if err != nil {
			return "", err
		}
		facts = append(facts, some...)
	}
	found, hosts := "", remediation.Hosts(facts)
	for _, t := range w.targets {
		if h := hosts[t.ID]; h != nil && h.Address == addr.String() {
			if found != "" { // they share the address of a gateway
				return "", nil
			}
			found = t.ID
		}
	}
	return found, nil
}

// blocksLogin reports whether KYUU may block the source of an alert without asking. For the use of a fake login it does not
// when the source is another server of the owner, or in the own network, where it may be the gateway, or when the login is
// from yesterday: the address may be somebody else's by now.
func blocksLogin(alert core.IntrusionAlert, now time.Time) bool {
	if alert.Trap.PluginID != traps.PluginIDLogin {
		return true
	}
	addr, err := netip.ParseAddr(alert.Event.SourceIP)
	return err == nil && alert.Event.Headers[core.LoginFromServerHeader] == "" && containment.IsPublicUnicast(addr) && now.Sub(alert.Event.TriggeredAt) <= 24*time.Hour
}
