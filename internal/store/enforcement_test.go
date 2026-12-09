package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestEnforcementRecordsStore(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "kyuu.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	mk := func(id, key string, status core.EnforcementStatus, created time.Time) core.EnforcementRecord {
		exp := created.Add(24 * time.Hour)
		return core.EnforcementRecord{
			ID: id, Key: key, Kind: "block_source", TargetID: "web-1", Subject: "203.0.113.7", Status: status,
			Verdict: "execute", Reason: "decoy_used", CreatedAt: created, UpdatedAt: created, ExpiresAt: &exp,
			Receipts: map[string]string{"host.rules": "4"},
		}
	}
	recs := []core.EnforcementRecord{
		mk("enf_aaaa00000001", "block_source|web-1|203.0.113.7", core.EnforcementExpired, base),
		mk("enf_aaaa00000002", "block_source|web-1|203.0.113.7", core.EnforcementActive, base.Add(time.Second)),
		mk("enf_bbbb00000003", "restrict_service_port|web-1|11434", core.EnforcementPending, base.Add(1500*time.Millisecond)),
		mk("enf_cccc00000004", "block_oob_egress|web-1|interactsh", core.EnforcementActive, base.Add(2*time.Second)),
	}
	for _, r := range recs {
		if err := st.PutEnforcementRecord(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{ID: "enf_dddd00000005"}); err == nil {
		t.Fatal("record without key accepted")
	}

	got, err := st.GetEnforcementRecord(ctx, "enf_aaaa00000002")
	if err != nil || got.Status != core.EnforcementActive || got.Receipts["host.rules"] != "4" || !got.ExpiresAt.Equal(base.Add(24*time.Hour+time.Second)) {
		t.Fatalf("get exact: %+v %v", got, err)
	}
	if got, err := st.GetEnforcementRecord(ctx, "enf_bbbb"); err != nil || got.ID != "enf_bbbb00000003" {
		t.Fatalf("get prefix: %+v %v", got, err)
	}
	if _, err := st.GetEnforcementRecord(ctx, "enf_aaaa"); !errors.Is(err, ErrAmbiguousEnforcementID) {
		t.Fatalf("ambiguous prefix: %v", err)
	}
	for _, id := range []string{"enf_bbb", "enf_eeee", "", "enf_%", "enf____"} {
		if _, err := st.GetEnforcementRecord(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %q: %v", id, err)
		}
	}

	// Update in place.
	upd := recs[2]
	upd.Status = core.EnforcementActive
	upd.UpdatedAt = base.Add(time.Hour)
	if err := st.PutEnforcementRecord(ctx, upd); err != nil {
		t.Fatal(err)
	}

	ids := func(f core.EnforcementFilter) []string {
		t.Helper()
		list, err := st.ListEnforcementRecords(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, r := range list {
			out = append(out, r.ID)
		}
		return out
	}
	check := func(name string, got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %v, want %v", name, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: %v, want %v", name, got, want)
			}
		}
	}
	check("all", ids(core.EnforcementFilter{}), "enf_cccc00000004", "enf_bbbb00000003", "enf_aaaa00000002", "enf_aaaa00000001")
	check("active", ids(core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive}}), "enf_cccc00000004", "enf_bbbb00000003", "enf_aaaa00000002")
	check("pending", ids(core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending}}))
	check("key", ids(core.EnforcementFilter{Key: "block_source|web-1|203.0.113.7"}), "enf_aaaa00000002", "enf_aaaa00000001")
	check("key and status", ids(core.EnforcementFilter{Key: "block_source|web-1|203.0.113.7", Statuses: []core.EnforcementStatus{core.EnforcementExpired, core.EnforcementFailed}}), "enf_aaaa00000001")
	check("limit", ids(core.EnforcementFilter{Limit: 2}), "enf_cccc00000004", "enf_bbbb00000003")

	if v, err := st.EnforcementState(ctx, "mode"); err != nil || v != "" {
		t.Fatalf("unset state: %q %v", v, err)
	}
	if err := st.SetEnforcementState(ctx, "mode", "observe"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEnforcementState(ctx, "mode", "off"); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.EnforcementState(ctx, "mode"); v != "off" {
		t.Fatalf("state: %q", v)
	}
	if err := st.SetEnforcementState(ctx, "mode", ""); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.EnforcementState(ctx, "mode"); v != "" {
		t.Fatalf("cleared state: %q", v)
	}

	// Reopening keeps the records and re-runs migrations safely.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if got, err := st2.GetEnforcementRecord(ctx, "enf_cccc00000004"); err != nil || got.Key != "block_oob_egress|web-1|interactsh" {
		t.Fatalf("after reopen: %+v %v", got, err)
	}
}
