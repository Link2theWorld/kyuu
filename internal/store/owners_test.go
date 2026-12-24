package store

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestOwners(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	day := func(n int) time.Time { return time.Date(2026, 12, n, 8, 0, 0, 0, time.UTC) }
	see := func(address, how, account string, at time.Time) {
		t.Helper()
		if err := s.SeeOwner(ctx, core.Owner{Address: address, How: how, Account: account, LastSeen: at}); err != nil {
			t.Fatal(err)
		}
	}
	put := func(o core.Owner) {
		t.Helper()
		if err := s.PutOwner(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	want := func(want ...core.Owner) {
		t.Helper()
		if got, err := s.Owners(ctx); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%v\n got %+v\nwant %+v", err, got, want)
		}
	}

	see("203.0.113.7", core.OwnerByKey, "deploy", day(2))
	see("203.0.113.7", core.OwnerByConsole, "", day(5))
	see("203.0.113.7", core.OwnerByKey, "root", day(3)) // of another server, read later
	put(core.Owner{Address: "2001:db8:1::/64", How: core.OwnerByHand, FirstSeen: day(1), LastSeen: day(1)})
	see("2001:db8:1::/64", core.OwnerByKey, "deploy", day(4))
	want(
		core.Owner{Address: "203.0.113.7", How: core.OwnerByConsole, FirstSeen: day(2), LastSeen: day(5)},
		core.Owner{Address: "2001:db8:1::/64", How: core.OwnerByHand, Account: "deploy", FirstSeen: day(1), LastSeen: day(4)},
	)

	// A person removed it, and it stays removed while it is in use.
	put(core.Owner{Address: "203.0.113.7", How: core.OwnerByConsole, FirstSeen: day(6), LastSeen: day(5), Removed: true})
	see("203.0.113.7", core.OwnerByKey, "root", day(7))
	want(
		core.Owner{Address: "203.0.113.7", How: core.OwnerByKey, Account: "root", FirstSeen: day(2), LastSeen: day(7), Removed: true},
		core.Owner{Address: "2001:db8:1::/64", How: core.OwnerByHand, Account: "deploy", FirstSeen: day(1), LastSeen: day(4)},
	)

	// Visitors come from there. That is less than what is known about the owner, and more than what a person took off the list.
	see("203.0.113.8", core.SeenVisitors, "", day(1))
	see("203.0.113.8", core.SeenVisitors, "", day(3))
	see("203.0.113.8", core.OwnerByKey, "root", day(2)) // of a server that was read later
	see("203.0.113.8", core.SeenVisitors, "", day(4))
	see("203.0.113.9", core.SeenVisitors, "", day(1))
	put(core.Owner{Address: "203.0.113.9", How: core.SeenVisitors, FirstSeen: day(1), LastSeen: day(1), Removed: true})
	see("203.0.113.9", core.SeenVisitors, "", day(2))
	want(
		core.Owner{Address: "203.0.113.7", How: core.OwnerByKey, Account: "root", FirstSeen: day(2), LastSeen: day(7), Removed: true},
		core.Owner{Address: "2001:db8:1::/64", How: core.OwnerByHand, Account: "deploy", FirstSeen: day(1), LastSeen: day(4)},
		core.Owner{Address: "203.0.113.8", How: core.OwnerByKey, Account: "root", FirstSeen: day(1), LastSeen: day(2)},
		core.Owner{Address: "203.0.113.9", How: core.SeenVisitors, FirstSeen: day(1), LastSeen: day(2), Removed: true},
	)
	see("203.0.113.9", core.OwnerByKey, "root", day(3))
	if got, err := s.Owners(ctx); err != nil || got[2].Address != "203.0.113.9" || got[2].Removed {
		t.Fatalf("the owner logged in from there: %v %+v", err, got)
	}

	put(core.Owner{Address: "203.0.113.7", How: core.OwnerByHand, FirstSeen: day(8), LastSeen: day(8)})
	put(core.Owner{Address: "203.0.113.8", How: core.OwnerByHand, FirstSeen: day(8), LastSeen: day(8), Removed: true})
	see("203.0.113.9", core.OwnerByKey, "root", day(8))
	if err := s.ForgetOwners(ctx, day(9)); err != nil {
		t.Fatal(err)
	}
	want(
		core.Owner{Address: "203.0.113.7", How: core.OwnerByHand, FirstSeen: day(2), LastSeen: day(8)},
		core.Owner{Address: "2001:db8:1::/64", How: core.OwnerByHand, Account: "deploy", FirstSeen: day(1), LastSeen: day(4)},
	)
}
