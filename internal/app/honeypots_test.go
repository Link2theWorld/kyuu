package app

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
)

// Honeypots never change how an audit ends. A server with the scripts of an older KYUU is not even asked.
func TestHoneypotsOfAnAudit(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ids := []string{"pot", "silent", "unreachable", "gave-up", "older"}
	var targets []core.TargetConfig
	var facts []core.Fact
	var before []core.HoneypotReading
	for _, id := range append(ids, "removed") {
		before = append(before, core.HoneypotReading{Server: id, ReadAt: time.Now(), Records: 1})
	}
	if err := st.ReplaceHoneypots(ctx, before, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		targets = append(targets, core.TargetConfig{ID: id, Type: core.TargetTypeSSH})
		facts = append(facts, core.NewFact("ssh", id, "host.meta", id, map[string]any{core.HostMetaDecoyLogs: id != "older"}))
	}
	round := newAuditRound()
	round.failedKeys["unreachable"] = true
	read := func(_ context.Context, t core.TargetConfig) (core.HoneypotReading, error) {
		switch t.ID {
		case "pot":
			return core.HoneypotReading{Server: "pot", ReadAt: time.Now(), Records: 2}, nil
		case "gave-up":
			return core.HoneypotReading{}, target.ErrNoDecoyList
		case "silent":
			return core.HoneypotReading{}, errors.New("no answer")
		}
		panic("asked " + t.ID)
	}
	if err := startHoneypots(ctx, targets, facts, round, read)().store(ctx, st); err != nil {
		t.Fatal(err)
	}
	after, err := st.Honeypots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range after {
		got = append(got, r.Server)
		if want := map[string]int{"pot": 2}[r.Server]; want != 0 && r.Records != want {
			t.Errorf("%s has %d records, want %d", r.Server, r.Records, want)
		}
	}
	if want := []string{"pot", "silent", "unreachable"}; !slices.Equal(got, want) {
		t.Errorf("servers = %v, want %v", got, want)
	}
}
