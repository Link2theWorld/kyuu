package store

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// An audit of kyuu serve stores what it found while a command adds an action. Both have to get through.
func TestTwoProcessesWriteAtOnce(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kyuu.db")
	open := func() *Store {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	serve, command := open(), open()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)

	audits := make(chan error, 1)
	go func() {
		for i := range 60 {
			var facts []core.Fact
			for n := range 20 {
				facts = append(facts, core.Fact{
					TargetID: "web-1", Kind: "os.package", Key: fmt.Sprintf("package-%d", n), CollectedAt: now,
					Data: map[string]any{"version": fmt.Sprint(i)},
				})
			}
			if _, err := serve.ReplaceTargetsFacts(ctx, []string{"web-1"}, facts); err != nil {
				audits <- fmt.Errorf("audit %d: %w", i, err)
				return
			}
		}
		audits <- nil
	}()
	for i := range 200 {
		if err := command.PutEnforcementRecord(ctx, core.EnforcementRecord{
			ID: fmt.Sprintf("enf_%012x", i), Key: "k", Kind: "block_source", TargetID: "web-1", Status: core.EnforcementActive, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Errorf("action %d: %v", i, err)
			break
		}
	}
	if err := <-audits; err != nil {
		t.Error(err)
	}
}

// `kyuu serve` and a command start at once after an upgrade, or on an empty directory.
func TestTwoProcessesOpenAtOnce(t *testing.T) {
	for round := range 20 {
		path := filepath.Join(t.TempDir(), "kyuu.db")
		if round%2 == 1 {
			st, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.db.Exec(`DROP TABLE enforcement_actions; DELETE FROM schema_migrations WHERE version = ?`, enforcementMigrationVersion); err != nil {
				t.Fatal(err)
			}
			_ = st.Close()
		}
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				st, err := Open(path)
				if err != nil {
					t.Errorf("round %d: %v", round, err)
					return
				}
				_ = st.Close()
			})
		}
		wg.Wait()
	}
}
