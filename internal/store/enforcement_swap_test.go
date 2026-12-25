package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestSwapEnforcementRecord(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kyuu.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()

	now := time.Date(2026, 4, 20, 16, 0, 0, 123, time.UTC)
	exp := now.Add(time.Hour)
	rec := core.EnforcementRecord{ID: "enf_000000000001", Key: "k", Kind: "waf_rule", Status: core.EnforcementPending, CreatedAt: now, UpdatedAt: now, ExpiresAt: &exp}
	if err := first.PutEnforcementRecord(ctx, rec); err != nil {
		t.Fatal(err)
	}
	a, _ := first.GetEnforcementRecord(ctx, rec.ID)
	b, _ := second.GetEnforcementRecord(ctx, rec.ID)

	next := a
	next.Status, next.UpdatedAt = core.EnforcementApplying, now.Add(time.Second)
	if ok, err := first.SwapEnforcementRecord(ctx, next, a); err != nil || !ok {
		t.Fatalf("first swap: %v %v", ok, err)
	}
	other := b
	other.Status, other.UpdatedAt = core.EnforcementRejected, now.Add(time.Second)
	if ok, err := second.SwapEnforcementRecord(ctx, other, b); err != nil || ok {
		t.Fatalf("a swap from a stale state succeeded: %v %v", ok, err)
	}
	got, err := second.GetEnforcementRecord(ctx, rec.ID)
	if err != nil || got.Status != core.EnforcementApplying || !got.UpdatedAt.Equal(next.UpdatedAt) {
		t.Fatalf("unexpected record %+v %v", got, err)
	}

	// A request that waited is carried out now. The list has it before what happened in between.
	between := rec
	between.ID, between.CreatedAt = "enf_000000000003", now.Add(time.Hour)
	if err := first.PutEnforcementRecord(ctx, between); err != nil {
		t.Fatal(err)
	}
	again := got
	again.Status, again.CreatedAt, again.UpdatedAt = core.EnforcementActive, now.Add(2*time.Hour), now.Add(2*time.Hour)
	if ok, err := first.SwapEnforcementRecord(ctx, again, got); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if recs, err := second.ListEnforcementRecords(ctx, core.EnforcementFilter{Key: "k", Limit: 1}); err != nil || len(recs) != 1 || recs[0].ID != rec.ID {
		t.Fatalf("the newest action is %+v %v", recs, err)
	}

	if ok, err := first.SwapEnforcementRecord(ctx, core.EnforcementRecord{ID: "enf_000000000002", Key: "k"}, core.EnforcementRecord{ID: "enf_000000000002"}); err != nil || ok {
		t.Fatalf("swap of a missing record: %v %v", ok, err)
	}
	if _, err := first.SwapEnforcementRecord(ctx, next, core.EnforcementRecord{ID: "enf_000000000002"}); err == nil {
		t.Fatal("swap between two records was accepted")
	}
}
