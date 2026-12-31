package traps

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

func TestLoginBait(t *testing.T) {
	name, file := regexp.MustCompile(`^[a-z][a-z0-9_-]*[0-9]{7}$`), regexp.MustCompile(`^[a-z]+-[a-z]+$`) // see scripts/kyuu-look.sh and kyuu-target-init.sh
	now := time.Now()
	for i := range 200 {
		host := []string{"198.51.100.20", "2001:db8::20"}[i%2]
		b := NewLoginBait(host, 2222, now)
		requireNoGiveaway(t, "the file", b.File+"\n"+b.Content)
		if !name.MatchString(b.Name) || len(b.Name) > 32 || !file.MatchString(b.File) || !strings.Contains(b.Content, b.Name) || !strings.Contains(b.Content, host) ||
			!strings.Contains(b.Content, "2222") || strings.ContainsAny(b.Content, "{}") {
			t.Fatalf("%+v", b)
		}
		if age := now.Sub(b.Changed); age < 200*24*time.Hour || age > 900*24*time.Hour {
			t.Fatalf("the file is %v old", age)
		}
	}
}

// Whoever read the file can still use it after KYUU took it away.
func TestLoginTriedIsAnIntrusion(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	trap := core.IssuedTrap{ID: "trap-1", TokenID: "token-1", PluginID: PluginIDLogin, Tier: core.TrapTierInternal, TargetID: "tokyo", Host: "tokyo"}
	if err := st.SaveTrap(context.Background(), trap); err != nil {
		t.Fatal(err)
	}
	var got []core.IntrusionAlert
	r, err := NewReceiver(ReceiverConfig{Store: st, OnIntrusion: func(a core.IntrusionAlert) { got = append(got, a) }})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	at := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	r.LoginTried(context.Background(), trap, LoginUse{Source: "203.0.113.9", SeenOn: "paris", At: at})
	if len(got) != 1 {
		t.Fatalf("%d alerts", len(got))
	}
	ev := got[0].Event
	if !ev.SourceVerified || ev.SourceIP != "203.0.113.9" || ev.Host != "tokyo" || ev.Headers[core.LoginSeenOnHeader] != "paris" || ev.Headers[core.LoginNoticedHeader] == "" || !ev.TriggeredAt.Equal(at) {
		t.Errorf("event %+v", ev)
	}
	if !strings.Contains(got[0].IntelBrief, "\nDecoy: fake SSH login · tried on paris\n") {
		t.Errorf("brief %s", got[0].IntelBrief)
	}
	stored, err := st.ListTrapEvents(context.Background(), store.TrapEventFilter{TrapID: "trap-1", Brief: true})
	if err != nil || len(stored) != 1 || stored[0].Kind != core.TrapEventIntrusion || stored[0].Headers[core.LoginSeenOnHeader] != "paris" {
		t.Errorf("stored %+v, %v", stored, err)
	}

	// KYUU reads the log again, and later finds the login in that of another server.
	time.Sleep(time.Millisecond)
	r.LoginTried(context.Background(), trap, LoginUse{Source: "203.0.113.9", SeenOn: "paris", At: at.Add(time.Second), Logged: at})
	r.LoginTried(context.Background(), trap, LoginUse{Source: "203.0.113.9", SeenOn: "oslo", At: at})
	if noticed := func(i int) string { return got[i].Event.Headers[core.LoginNoticedHeader] }; len(got) != 3 || got[1].Event.ID != ev.ID || noticed(1) != noticed(0) ||
		got[2].Event.ID == ev.ID || noticed(2) == noticed(0) {
		t.Errorf("the same use is news: %+v", got)
	}
}
