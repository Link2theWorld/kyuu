package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestLoginDecoys(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	state := func(want string, active bool) {
		t.Helper()
		decoys, err := s.LoginDecoys(ctx)
		do(err)
		trap, err := s.GetTrap(ctx, "trap-1")
		do(err)
		if len(decoys) != 1 || decoys[0].State != want || trap.Active != active {
			t.Fatalf("decoys %+v, trap active %v", decoys, trap.Active)
		}
	}
	do(s.SaveLoginDecoy(ctx, core.LoginDecoy{TrapID: "trap-1", Server: "tokyo", PointsTo: "paris", NameSum: "ab", File: "/etc/default/restic-mirror", ContentSum: "cd", State: core.LoginDecoyWaiting, MadeAt: at},
		core.IssuedTrap{TokenID: "token-1", PluginID: "trap.login", Tier: core.TrapTierInternal, TargetID: "tokyo", Host: "tokyo", Active: true}))
	state(core.LoginDecoyWaiting, false)
	do(s.SetLoginDecoyState(ctx, "trap-1", core.LoginDecoyPlaced, at))
	state(core.LoginDecoyPlaced, true)
	do(s.SetLoginDecoyState(ctx, "trap-1", core.LoginDecoyRetired, at))
	do(s.SetLoginDecoyState(ctx, "trap-1", core.LoginDecoyPlaced, at)) // an old command that ends late
	state(core.LoginDecoyRetired, false)

	// Only a newer use from the same address is news, and a use on another server. The same second there is the same log:
	// somebody removed the server and added it again.
	do(s.MarkLoginUse(ctx, "trap-1", "paris", "203.0.113.9", at))
	do(s.MarkLoginUse(ctx, "trap-1", "paris", "203.0.113.9", at.Add(-time.Hour)))
	for _, use := range []struct {
		on, source string
		last       time.Time
		seen       bool
	}{
		{"paris", "203.0.113.9", at, true},
		{"paris", "203.0.113.9", at.Add(time.Second), false},
		{"tokyo", "203.0.113.9", at, true},
		{"tokyo", "203.0.113.9", at.Add(-time.Second), false},
		{"paris", "203.0.113.10", at, false},
	} {
		if seen, err := s.SeenLoginUse(ctx, "trap-1", use.on, use.source, use.last); err != nil || seen != use.seen {
			t.Errorf("%+v: %v, %v", use, seen, err)
		}
	}

	// A reading that fails does not move where the next one begins.
	do(s.SaveLoginWay(ctx, "paris", "debian", "/home/ada/.ssh/id"))
	do(s.WatchLogins(ctx, "paris"))
	do(s.SaveLoginRead(ctx, core.LoginWatch{Server: "paris", ReadUntil: at, ReadAt: at, CutAt: at}))
	do(s.SaveLoginRead(ctx, core.LoginWatch{Server: "paris", Error: "unreachable"}))
	do(s.SaveLoginWay(ctx, "paris", "root", ""))
	do(s.SaveLoginTest(ctx, "paris", at))
	watches, err := s.LoginWatches(ctx)
	want := core.LoginWatch{Server: "paris", Login: "root", Watched: true, ReadUntil: at, ReadAt: at, CutAt: at, Error: "unreachable", TestedAt: at}
	if err != nil || watches["paris"] != want {
		t.Fatalf("got %+v, %v", watches["paris"], err)
	}
}
