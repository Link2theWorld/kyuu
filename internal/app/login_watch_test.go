package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

// Each use of a fake login is an intrusion once, also when the decoy is gone. Other names stay nowhere.
func TestLoginWatchTellsOfEachUse(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	st, err := store.Open(filepath.Join(dir, "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for id, d := range map[string]struct {
		name    string
		retired time.Duration // ago
	}{"here": {"restic-1000001", 0}, "gone": {"backup-1000002", 10 * day}, "old": {"borg-1000003", 100 * day}} {
		decoy := core.LoginDecoy{TrapID: id, Server: "tokyo", PointsTo: "paris", NameSum: sha256Hex(d.name), File: "/etc/default/" + id, ContentSum: "x", State: core.LoginDecoyWaiting, MadeAt: now.Add(-200 * day)}
		if err := st.SaveLoginDecoy(ctx, decoy, core.IssuedTrap{TokenID: "token-" + id, PluginID: traps.PluginIDLogin, Tier: core.TrapTierInternal, TargetID: "tokyo", Host: "tokyo", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := st.SetLoginDecoyState(ctx, id, core.LoginDecoyPlaced, now.Add(-200*day)); err != nil {
			t.Fatal(err)
		}
		if d.retired > 0 {
			if err := st.SetLoginDecoyState(ctx, id, core.LoginDecoyRetired, now.Add(-d.retired)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.WatchLogins(ctx, "paris"); err != nil {
		t.Fatal(err)
	}
	var got []core.IntrusionAlert
	receiver, err := traps.NewReceiver(traps.ReceiverConfig{Store: st, Now: func() time.Time { return now }, OnIntrusion: func(a core.IntrusionAlert) { got = append(got, a) }})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()

	ahead := 3 * time.Hour // the clock of the server
	var since time.Time
	var fails error
	use := func(name, source string, ago time.Duration) target.TriedLogin {
		return target.TriedLogin{Name: name, Source: source, Times: 1, First: now.Add(ahead - ago), Last: now.Add(ahead - ago)}
	}
	rows := []target.TriedLogin{use("restic-1000001", "203.0.113.9", 5*time.Minute), use("backup-1000002", "192.0.2.10", time.Hour), use("borg-1000003", "203.0.113.9", time.Hour), use("mirror-7654321", "203.0.113.9", time.Hour)}
	w := &loginWatch{
		g:       GlobalOptions{Now: func() time.Time { return now }},
		targets: []core.TargetConfig{{ID: "tokyo", Type: core.TargetTypeSSH, Host: "192.0.2.10"}, {ID: "paris", Type: core.TargetTypeSSH, Host: "192.0.2.20"}},
		st:      st, receiver: receiver, say: func(line string) { t.Error(line) }, changed: func() {},
		logins: loginReader{read: func(_ context.Context, asked core.TargetConfig, from time.Time) (target.TriedLogins, error) {
			if asked.ID != "paris" {
				t.Errorf("KYUU asks %s", asked.ID)
			}
			since = from
			return target.TriedLogins{Now: now.Add(ahead), Self: "198.51.100.7", Rows: rows}, fails
		}},
	}
	round := func(want int) {
		t.Helper()
		got = nil
		if err := w.round(ctx); err != nil {
			t.Fatal(err)
		}
		if len(got) != want {
			t.Fatalf("%d intrusions, want %d", len(got), want)
		}
	}
	round(2)
	for _, a := range got {
		if a.Trap.ID == "here" && (!a.Event.SourceVerified || !a.Event.TriggeredAt.Equal(now.Add(-5*time.Minute)) || a.Event.Headers[core.LoginSeenOnHeader] != "paris") {
			t.Errorf("event %+v", a.Event)
		}
		if a.Trap.ID == "gone" && a.Event.Headers[core.LoginFromServerHeader] != "tokyo" {
			t.Errorf("headers %v", a.Event.Headers)
		}
	}
	round(0)

	// Another server of the owner goes out from an address that is not the one in the config.
	meta := core.NewFact("ssh", "tokyo", "host.meta", "tokyo", map[string]any{"os_id": "debian"})
	host := core.NewFact("ssh", "tokyo", "host.network", "tokyo", map[string]any{"addresses": []string{"eth0 192.0.2.10/24", "eth0 2001:db8:5::7/64", "docker0 172.17.0.1/16"}})
	if _, err := st.ReplaceTargetsFacts(ctx, []string{"tokyo"}, []core.Fact{meta, host}); err != nil {
		t.Fatal(err)
	}
	for source, want := range map[string]string{"2001:db8:5::7": "tokyo", "2001:db8:5::8": "", "172.17.0.1": ""} {
		if from, err := w.serverAt(ctx, source, "paris"); err != nil || from != want {
			t.Errorf("%s is %q, %v, want %q", source, from, err, want)
		}
	}
	if own, err := serverOwners(st, w.targets)(ctx); err != nil || !slices.ContainsFunc(own, func(o core.Owner) bool { return o.Address == "2001:db8:5::/64" && o.Server == "tokyo" }) {
		t.Errorf("own servers %+v, %v", own, err)
	}

	// The laptop sleeps, and then the server does not answer for a while.
	read := now.Add(ahead)
	now, fails = now.Add(9*time.Hour), errors.New("dial tcp 192.0.2.20:22: i/o timeout")
	round(0)
	if watches, err := st.LoginWatches(ctx); err != nil || watches["paris"].Error != "unreachable" {
		t.Errorf("%+v, %v", watches, err)
	}
	now, fails = now.Add(time.Hour), nil
	rows[0].Last = now.Add(ahead - 30*time.Minute)
	round(1)
	if !since.Equal(read.Add(-time.Minute)) {
		t.Errorf("KYUU asks since %v, want a little before %v", since, read)
	}

	// The owner tries the file on the computer where KYUU runs. A person then decides about that address.
	if owners, err := st.Owners(ctx); err != nil || len(owners) != 0 {
		t.Errorf("owners %+v, %v", owners, err)
	}
	rows = append(rows, use("restic-1000001", "198.51.100.7", 0))
	round(1)
	if owners, err := st.Owners(ctx); err != nil || len(owners) != 1 || owners[0].Address != "198.51.100.7" {
		t.Errorf("owners %+v, %v", owners, err)
	}

	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"restic-1000001", "backup-1000002", "borg-1000003", "mirror-7654321"} {
			if strings.Contains(string(raw), name) {
				t.Errorf("%s has %s", file, name)
			}
		}
	}
}

func TestOldAndPrivateLoginsAreNotBlocked(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	for source, want := range map[string]bool{"203.0.113.9": true, "2001:db8::9": true, "10.0.0.4": false, "192.168.1.1": false, "100.64.0.1": false, "fd00::1": false, "127.0.0.1": false, "": false} {
		alert := core.IntrusionAlert{Trap: core.IssuedTrap{PluginID: traps.PluginIDLogin}, Event: core.TrapTriggerEvent{SourceIP: source, TriggeredAt: now.Add(-23 * time.Hour)}}
		if got := blocksLogin(alert, now); got != want {
			t.Errorf("%q: %v", source, got)
		}
		alert.Event.Headers = map[string]string{core.LoginFromServerHeader: "paris"}
		if blocksLogin(alert, now) {
			t.Errorf("%q of another server is blocked", source)
		}
		alert.Event.Headers = nil
		if alert.Event.TriggeredAt = now.Add(-25 * time.Hour); blocksLogin(alert, now) {
			t.Errorf("%q from yesterday is blocked", source)
		}
		if alert.Trap.PluginID = traps.PluginIDFakeEnv; !blocksLogin(alert, now) {
			t.Errorf("another decoy: %q is not blocked", source)
		}
	}
}
