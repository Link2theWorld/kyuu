package app

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// consoleUseEvery is how often the use of the console from one address is stored.
const consoleUseEvery = 10 * time.Minute

// noteConsoleUse returns what the console calls for each request of somebody who signed in: the address belongs to the
// owner, so KYUU does not block it by itself.
func noteConsoleUse(ctx context.Context, st *store.Store, now func() time.Time) func(netip.Addr) {
	var mu sync.Mutex
	stored := make(map[string]time.Time)
	return func(addr netip.Addr) {
		address, ok := core.OwnerAddress(addr)
		if !ok {
			return
		}
		at := now()
		mu.Lock()
		defer mu.Unlock()
		if at.Sub(stored[address]).Abs() < consoleUseEvery {
			return
		}
		if st.SeeOwner(ctx, core.Owner{Address: address, How: core.OwnerByConsole, LastSeen: at}) == nil {
			stored[address] = at
		}
	}
}

// noteVisitors stores that an address stands for many people.
func (s *AutoDefenseService) noteVisitors(ctx context.Context, v anomaly.Visitors) {
	if s.st == nil {
		return
	}
	if err := s.st.SeeOwner(ctx, core.Owner{Address: v.IP, How: core.SeenVisitors, LastSeen: v.At}); err != nil && s.out != nil {
		s.out(" KYUU auto-defense · an address of many visitors could not be stored: " + err.Error())
	}
}

// noteKeyLogin stores where a login came from that the log of sshd shows, for servers that KYUU cannot ask themselves.
func (s *AutoDefenseService) noteKeyLogin(ctx context.Context, l anomaly.KeyLogin) {
	switch l.Account {
	case "git", "gitea", "gitlab", "gitolite", "gitolite3", "gogs", "forgejo":
		return // everybody who has a repository there
	}
	addr, err := netip.ParseAddr(l.IP)
	if err != nil || s.st == nil {
		return
	}
	address, ok := core.OwnerAddress(addr)
	if !ok {
		return
	}
	server := firstNonEmpty(s.serverNamed(ctx, l.Host), l.Host)
	if err := s.st.SeeOwner(ctx, core.Owner{Address: address, How: core.OwnerByKey, Account: l.Account, Server: server, LastSeen: l.At}); err != nil && s.out != nil {
		s.out(" KYUU auto-defense · an SSH login with a key could not be stored: " + err.Error())
	}
}
